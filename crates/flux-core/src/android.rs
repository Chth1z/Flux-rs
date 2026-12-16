//! Pure parsers for Android system diagnostic files and query outputs.
//!
//! Zero I/O, zero `unsafe`, zero extra dependencies: every wire constant here
//! comes directly from AOSP source:
//!
//! * `BinaryXmlSerializer.java` / `BinaryXmlPullParser.java` /
//!   `FastDataInput.java` (`frameworks/libs/modules-utils`) for Android 12+
//!   ABX (`ABX\0`) serialization of `/data/system/users/0/settings_global.xml`,
//!   plus a plain-text XML fallback for non-ABX ROMs.
//! * `SettingsState.java` (`SettingsProvider`) for `<settings>` / `<setting>`
//!   tag and attribute names (`name`, `value`, `defaultValue`, `valueBase64`,
//!   `defaultValueBase64`, old-encoding `"null"`).
//! * `PackageManagerShellCommand.java` / `ResolveInfo.java` / `ServiceInfo.java`
//!   for `cmd package query-services --user 0 -a android.net.VpnService`
//!   (`BIND_VPN_SERVICE` advisory detection, `docs/spec/interaction.md`).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::rc::Rc;

use crate::admission::UidRange;
use crate::selector::{compose_uid, PackageIndex};

/// Exact warning emitted when Android Private DNS is not `off`.
pub const PRIVATE_DNS_WARNING: &str = "system private DNS is on; name resolution bypasses Flux";

/// Magic header for Android Binary XML version 0 (`PROTOCOL_MAGIC_VERSION_0`).
pub const ABX_MAGIC_V0: [u8; 4] = *b"ABX\0";

/// Maximum interned string table size in AOSP `FastDataInput` (`MAX_UNSIGNED_SHORT`).
const MAX_UNSIGNED_SHORT: usize = 0xFFFF;

/// Android `XmlPullParser` token IDs (lower nibble of ABX event byte).
const TOKEN_START_DOCUMENT: u8 = 0;
const TOKEN_END_DOCUMENT: u8 = 1;
const TOKEN_START_TAG: u8 = 2;
const TOKEN_END_TAG: u8 = 3;
const TOKEN_TEXT: u8 = 4;
const TOKEN_CDSECT: u8 = 5;
const TOKEN_ENTITY_REF: u8 = 6;
const TOKEN_IGNORABLE_WHITESPACE: u8 = 7;
const TOKEN_PROCESSING_INSTRUCTION: u8 = 8;
const TOKEN_COMMENT: u8 = 9;
const TOKEN_DOCDECL: u8 = 10;
const TOKEN_ATTRIBUTE: u8 = 15;

/// Android `BinaryXmlSerializer` data type tags (upper nibble of ABX event byte).
const TYPE_NULL: u8 = 1 << 4;
const TYPE_STRING: u8 = 2 << 4;
const TYPE_STRING_INTERNED: u8 = 3 << 4;
const TYPE_BYTES_HEX: u8 = 4 << 4;
const TYPE_BYTES_BASE64: u8 = 5 << 4;
const TYPE_INT: u8 = 6 << 4;
const TYPE_INT_HEX: u8 = 7 << 4;
const TYPE_LONG: u8 = 8 << 4;
const TYPE_LONG_HEX: u8 = 9 << 4;
const TYPE_FLOAT: u8 = 10 << 4;
const TYPE_DOUBLE: u8 = 11 << 4;
const TYPE_BOOLEAN_TRUE: u8 = 12 << 4;
const TYPE_BOOLEAN_FALSE: u8 = 13 << 4;

/// System Private DNS state observed from `/data/system/users/0/settings_global.xml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivateDnsMode {
    /// Explicitly disabled (`private_dns_mode = "off"`).
    Off,
    /// Explicitly active (`"opportunistic"`, `"hostname"`, or another non-`"off"` value).
    Active(String),
    /// Valid Android `<settings>` document with no explicit `private_dns_mode`
    /// row; Android 9+ defaults unset Private DNS to `"opportunistic"` (not `off`).
    DefaultOpportunistic,
}

impl PrivateDnsMode {
    /// Whether system Private DNS is explicitly turned off.
    pub fn is_off(&self) -> bool {
        matches!(self, Self::Off)
    }

    /// The warning emitted when Private DNS is not `off`.
    pub fn warning(&self) -> Option<&'static str> {
        if self.is_off() {
            None
        } else {
            Some(PRIVATE_DNS_WARNING)
        }
    }
}

/// Parses Android's `settings_global.xml` (ABX `ABX\0` or plain UTF-8 XML) and
/// extracts the effective `private_dns_mode` state without calling Binder
/// (`docs/spec/contract.md`, `docs/spec/interaction.md`).
///
/// Returns `None` when `bytes` is empty, malformed, truncated, or does not
/// represent an Android `<settings>` document so callers degrade cleanly to
/// silence on non-Android hosts or unreadable files.
pub fn parse_private_dns_mode(bytes: &[u8]) -> Option<PrivateDnsMode> {
    if bytes.starts_with(&ABX_MAGIC_V0) {
        parse_abx_private_dns_mode(bytes)
    } else {
        parse_text_xml_private_dns_mode(bytes)
    }
}

fn classify_setting_value(
    value: Option<&str>,
    value_base64: Option<&str>,
    default_value: Option<&str>,
    default_value_base64: Option<&str>,
) -> Option<PrivateDnsMode> {
    let effective = value
        .filter(|v| !v.eq_ignore_ascii_case("null") && !v.trim().is_empty())
        .or(value_base64)
        .or_else(|| {
            default_value.filter(|v| !v.eq_ignore_ascii_case("null") && !v.trim().is_empty())
        })
        .or(default_value_base64)?;

    let trimmed = effective.trim();
    if trimmed.eq_ignore_ascii_case("off") {
        Some(PrivateDnsMode::Off)
    } else {
        Some(PrivateDnsMode::Active(trimmed.to_string()))
    }
}

#[derive(Default)]
struct PrivateDnsFindings {
    explicit: Option<SettingCapture>,
    default_mode: Option<SettingCapture>,
}

impl PrivateDnsFindings {
    fn resolve(self) -> PrivateDnsMode {
        self.explicit
            .as_ref()
            .and_then(SettingCapture::classify)
            .or_else(|| {
                self.default_mode
                    .as_ref()
                    .and_then(SettingCapture::classify)
            })
            .unwrap_or(PrivateDnsMode::DefaultOpportunistic)
    }
}

enum Base64Value {
    Literal(&'static str),
    Text(Rc<str>),
}

impl Base64Value {
    fn as_label(&self) -> Option<&'static str> {
        match self {
            Self::Literal(label) => Some(label),
            Self::Text(raw) => classify_base64_attr(Some(raw)),
        }
    }
}

#[derive(Default)]
struct SettingCapture {
    active: bool,
    name: Option<Rc<str>>,
    value: Option<Rc<str>>,
    value_base64: Option<Base64Value>,
    default_value: Option<Rc<str>>,
    default_value_base64: Option<Base64Value>,
}

impl SettingCapture {
    fn reset(&mut self, is_setting: bool) {
        *self = Self {
            active: is_setting,
            ..Self::default()
        };
    }

    fn classify(&self) -> Option<PrivateDnsMode> {
        classify_setting_value(
            self.value.as_deref(),
            self.value_base64.as_ref().and_then(Base64Value::as_label),
            self.default_value.as_deref(),
            self.default_value_base64
                .as_ref()
                .and_then(Base64Value::as_label),
        )
    }

    /// Mirrors AOSP `ConnectivitySettingsUtils.getPrivateDnsMode()`: prefer
    /// `private_dns_mode`, falling back to `private_dns_default_mode` before
    /// assuming Android's `"opportunistic"` default (avoids false positives on
    /// China-domestic ROMs that ship `private_dns_default_mode="off"`).
    ///
    /// Classification (and any `trim()` / `String` allocation) is deferred to
    /// [`PrivateDnsFindings::resolve`] so repeated interned ABX references on
    /// captured attributes stay strictly `O(1)` per event.
    fn finish(&mut self, found: &mut PrivateDnsFindings) {
        if self.active {
            match self.name.as_deref() {
                Some("private_dns_mode") => {
                    found.explicit = Some(std::mem::take(self));
                    return;
                }
                Some("private_dns_default_mode") => {
                    found.default_mode = Some(std::mem::take(self));
                    return;
                }
                _ => {}
            }
        }
        self.reset(false);
    }

    fn record_attr(&mut self, attr_name: &str, attr_value: Option<String>) {
        if let Some(field) = self.field_for(attr_name) {
            self.record_field(field, attr_value.map(Rc::from));
        }
    }

    fn record_field(&mut self, field: AttrField, attr_value: Option<Rc<str>>) {
        match field {
            AttrField::Name => self.name = attr_value,
            AttrField::Value => self.value = attr_value,
            AttrField::ValueBase64 => self.value_base64 = attr_value.map(Base64Value::Text),
            AttrField::DefaultValue => self.default_value = attr_value,
            AttrField::DefaultValueBase64 => {
                self.default_value_base64 = attr_value.map(Base64Value::Text);
            }
        }
    }

    fn field_for(&self, attr_name: &str) -> Option<AttrField> {
        if !self.active {
            return None;
        }
        match attr_name {
            "name" => Some(AttrField::Name),
            "value" => Some(AttrField::Value),
            "valueBase64" => Some(AttrField::ValueBase64),
            "defaultValue" => Some(AttrField::DefaultValue),
            "defaultValueBase64" => Some(AttrField::DefaultValueBase64),
            _ => None,
        }
    }

    /// Records a raw ABX `TYPE_BYTES_BASE64` / `TYPE_BYTES_HEX` attribute.
    /// Unlike plain-text XML, ABX carries the already-decoded byte payload, so
    /// `"off"` is checked directly on the raw bytes for `TYPE_BYTES_BASE64`.
    fn record_abx_bytes(&mut self, field: AttrField, is_base64: bool, raw: &[u8]) {
        let label = if raw.is_empty() {
            None
        } else if is_base64 {
            if raw.trim_ascii().eq_ignore_ascii_case(b"off") {
                Some("off")
            } else {
                Some("<base64>")
            }
        } else {
            Some("<hex>")
        };
        match field {
            AttrField::Name => self.name = label.map(Rc::from),
            AttrField::Value => self.value = label.map(Rc::from),
            AttrField::ValueBase64 => self.value_base64 = label.map(Base64Value::Literal),
            AttrField::DefaultValue => self.default_value = label.map(Rc::from),
            AttrField::DefaultValueBase64 => {
                self.default_value_base64 = label.map(Base64Value::Literal);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum AttrField {
    Name,
    Value,
    ValueBase64,
    DefaultValue,
    DefaultValueBase64,
}

/// Classifies a plain-text XML `valueBase64` / `defaultValueBase64` attribute.
/// Raw text XML contains base64 text rather than decoded bytes, so it is never
/// compared directly against `"off"`.
fn classify_base64_attr(attr_value: Option<&str>) -> Option<&'static str> {
    (!attr_value?.trim().is_empty()).then_some("<base64>")
}

struct AbxReader<'a> {
    data: &'a [u8],
    pos: usize,
    interned: Vec<Rc<str>>,
}

impl<'a> AbxReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: ABX_MAGIC_V0.len(),
            interned: Vec::new(),
        }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_u8(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(byte)
    }

    fn read_u16_be(&mut self) -> Option<u16> {
        let slice = self.data.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_be_bytes([slice[0], slice[1]]))
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        let end = self.pos.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        self.pos = end;
        Some(())
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn read_utf(&mut self) -> Option<Cow<'a, str>> {
        let len = usize::from(self.read_u16_be()?);
        let raw = self.read_bytes(len)?;
        Some(decode_modified_utf8(raw))
    }

    fn skip_utf(&mut self) -> Option<()> {
        let len = usize::from(self.read_u16_be()?);
        self.skip(len)
    }

    /// Reads an interned ABX string as a refcounted handle (`O(1)` on repeated
    /// refs), avoiding `O(N^2)` `memcpy` amplification even on captured attrs.
    fn read_interned_utf(&mut self) -> Option<Rc<str>> {
        let index = usize::from(self.read_u16_be()?);
        if index == MAX_UNSIGNED_SHORT {
            let s: Rc<str> = Rc::from(self.read_utf()?.as_ref());
            if self.interned.len() < MAX_UNSIGNED_SHORT {
                self.interned.push(Rc::clone(&s));
            }
            Some(s)
        } else {
            self.interned.get(index).cloned()
        }
    }
}

/// Decodes Java Modified UTF-8 (`FastDataInput.readUTF`) without ever failing
/// on unrelated settings containing NUL (`0xC0 0x80`) or CESU-8 surrogates.
fn decode_modified_utf8(raw: &[u8]) -> Cow<'_, str> {
    if !raw.windows(2).any(|w| w == [0xC0, 0x80]) {
        if let Ok(s) = std::str::from_utf8(raw) {
            return Cow::Borrowed(s);
        }
    }
    let mut normalized = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if i + 1 < raw.len() && raw[i] == 0xC0 && raw[i + 1] == 0x80 {
            normalized.push(0);
            i += 2;
        } else {
            normalized.push(raw[i]);
            i += 1;
        }
    }
    Cow::Owned(String::from_utf8_lossy(&normalized).into_owned())
}

fn parse_abx_private_dns_mode(bytes: &[u8]) -> Option<PrivateDnsMode> {
    let mut reader = AbxReader::new(bytes);
    let mut saw_settings_root = false;
    let mut in_settings = false;
    let mut saw_end_document = false;
    let mut depth: usize = 0;
    let mut found = PrivateDnsFindings::default();
    let mut current = SettingCapture::default();

    while reader.remaining() > 0 {
        let event = reader.read_u8()?;
        let token = event & 0x0f;
        let dtype = event & 0xf0;

        match token {
            TOKEN_START_DOCUMENT => {
                current.finish(&mut found);
            }
            TOKEN_END_DOCUMENT => {
                current.finish(&mut found);
                saw_end_document = true;
                break;
            }
            TOKEN_START_TAG => {
                current.finish(&mut found);
                let tag = match dtype {
                    TYPE_STRING_INTERNED => reader.read_interned_utf()?,
                    TYPE_STRING => Rc::from(reader.read_utf()?.as_ref()),
                    _ => return None,
                };
                depth = depth.checked_add(1)?;
                if depth == 1 {
                    if !saw_settings_root {
                        if &*tag != "settings" {
                            return None;
                        }
                        saw_settings_root = true;
                        in_settings = true;
                    } else {
                        // Android 14-16 `SettingsState.writeStatePersistLPr()` emits
                        // trailing depth-1 sibling metadata blocks (such as
                        // `<namespaceHashes>...</namespaceHashes>`) after `</settings>`.
                        in_settings = false;
                    }
                }
                current.reset(in_settings && depth == 2 && &*tag == "setting");
            }
            TOKEN_END_TAG => {
                current.finish(&mut found);
                let tag = match dtype {
                    TYPE_STRING_INTERNED => reader.read_interned_utf()?,
                    TYPE_STRING => Rc::from(reader.read_utf()?.as_ref()),
                    _ => return None,
                };
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    if in_settings && &*tag != "settings" {
                        return None;
                    }
                    in_settings = false;
                }
            }
            TOKEN_ATTRIBUTE => {
                let field = {
                    let attr_name = reader.read_interned_utf()?;
                    current.field_for(&attr_name)
                };
                match dtype {
                    TYPE_NULL => {
                        if let Some(f) = field {
                            current.record_field(f, None);
                        }
                    }
                    TYPE_BOOLEAN_TRUE | TYPE_BOOLEAN_FALSE => {
                        if let Some(f) = field {
                            let val = if dtype == TYPE_BOOLEAN_TRUE {
                                "true"
                            } else {
                                "false"
                            };
                            current.record_field(f, Some(Rc::from(val)));
                        }
                    }
                    TYPE_STRING => match field {
                        None => reader.skip_utf()?,
                        Some(f) => {
                            let val = Rc::from(reader.read_utf()?.as_ref());
                            current.record_field(f, Some(val));
                        }
                    },
                    TYPE_STRING_INTERNED => {
                        let val = reader.read_interned_utf()?;
                        if let Some(f) = field {
                            current.record_field(f, Some(val));
                        }
                    }
                    TYPE_BYTES_HEX | TYPE_BYTES_BASE64 => {
                        let len = usize::from(reader.read_u16_be()?);
                        let raw = reader.read_bytes(len)?;
                        if let Some(f) = field {
                            current.record_abx_bytes(f, dtype == TYPE_BYTES_BASE64, raw);
                        }
                    }
                    TYPE_INT | TYPE_INT_HEX | TYPE_FLOAT => {
                        reader.skip(4)?;
                    }
                    TYPE_LONG | TYPE_LONG_HEX | TYPE_DOUBLE => {
                        reader.skip(8)?;
                    }
                    _ => return None,
                }
            }
            TOKEN_TEXT
            | TOKEN_CDSECT
            | TOKEN_ENTITY_REF
            | TOKEN_IGNORABLE_WHITESPACE
            | TOKEN_PROCESSING_INSTRUCTION
            | TOKEN_COMMENT
            | TOKEN_DOCDECL => {
                current.finish(&mut found);
                match dtype {
                    TYPE_NULL => {}
                    TYPE_STRING => reader.skip_utf()?,
                    TYPE_STRING_INTERNED => {
                        let _ = reader.read_interned_utf()?;
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }

    current.finish(&mut found);
    if !saw_settings_root || !saw_end_document || depth != 0 {
        return None;
    }
    Some(found.resolve())
}

fn parse_text_xml_private_dns_mode(bytes: &[u8]) -> Option<PrivateDnsMode> {
    let text = std::str::from_utf8(bytes).ok()?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let trimmed = text.trim_start();
    if !trimmed.starts_with('<') {
        return None;
    }

    let mut saw_settings_root = false;
    let mut in_settings = false;
    let mut depth: usize = 0;
    let mut found = PrivateDnsFindings::default();
    let mut rest = trimmed;

    while let Some(open) = rest.find('<') {
        rest = &rest[open + 1..];
        if let Some(after_comment) = rest.strip_prefix("!--") {
            let end = after_comment.find("-->")?;
            rest = &after_comment[end + 3..];
            continue;
        }
        if let Some(after_pi) = rest.strip_prefix('?') {
            let end = after_pi.find("?>")?;
            rest = &after_pi[end + 2..];
            continue;
        }
        if let Some(after_cdata) = rest.strip_prefix("![CDATA[") {
            let end = after_cdata.find("]]>")?;
            rest = &after_cdata[end + 3..];
            continue;
        }
        if let Some(after_close) = rest.strip_prefix('/') {
            let end = after_close.find('>')?;
            let close_name = after_close[..end].trim();
            depth = depth.checked_sub(1)?;
            if depth == 0 {
                if in_settings && close_name != "settings" {
                    return None;
                }
                in_settings = false;
            }
            rest = &after_close[end + 1..];
            continue;
        }
        if rest.starts_with('!') {
            let end = rest.find('>')?;
            rest = &rest[end + 1..];
            continue;
        }

        let (tag_body, after_tag) = split_xml_tag(rest)?;
        rest = after_tag;

        let tag_body = tag_body.trim();
        let self_closing = tag_body.ends_with('/');
        let tag_body = tag_body.strip_suffix('/').unwrap_or(tag_body).trim_end();
        let (tag_name, attrs) = match tag_body.find(|c: char| c.is_ascii_whitespace()) {
            Some(idx) => (&tag_body[..idx], &tag_body[idx..]),
            None => (tag_body, ""),
        };

        if depth == 0 {
            if !saw_settings_root {
                if tag_name != "settings" {
                    return None;
                }
                saw_settings_root = true;
                if !self_closing {
                    depth = 1;
                    in_settings = true;
                }
            } else {
                // Allow Android 14-16 trailing depth-1 sibling metadata blocks
                // (e.g. `<namespaceHashes>...</namespaceHashes>`) while never
                // capturing `<setting>` rows outside the primary `<settings>` root.
                in_settings = false;
                if !self_closing {
                    depth = 1;
                }
            }
        } else {
            if in_settings && depth == 1 && tag_name == "setting" {
                let mut capture = SettingCapture::default();
                capture.reset(true);
                parse_xml_attributes(attrs, &mut capture)?;
                capture.finish(&mut found);
            }
            if !self_closing {
                depth = depth.checked_add(1)?;
            }
        }
    }

    if !saw_settings_root || depth != 0 {
        return None;
    }
    Some(found.resolve())
}

fn split_xml_tag(input: &str) -> Option<(&str, &str)> {
    let mut quote: Option<u8> = None;
    for (idx, byte) in input.bytes().enumerate() {
        match quote {
            Some(q) if byte == q => quote = None,
            Some(_) => {}
            None if byte == b'"' || byte == b'\'' => quote = Some(byte),
            None if byte == b'>' => return Some((&input[..idx], &input[idx + 1..])),
            None => {}
        }
    }
    None
}

fn parse_xml_attributes(mut input: &str, capture: &mut SettingCapture) -> Option<()> {
    loop {
        input = input.trim_start();
        if input.is_empty() {
            return Some(());
        }
        let eq = input.find('=')?;
        let name = input[..eq].trim();
        let after_eq = input[eq + 1..].trim_start();
        let quote = after_eq.as_bytes().first().copied()?;
        if quote != b'"' && quote != b'\'' {
            return None;
        }
        let value_rest = &after_eq[1..];
        let end_quote = value_rest.find(quote as char)?;
        let raw_val = &value_rest[..end_quote];
        capture.record_attr(name, Some(unescape_xml(raw_val)));
        input = &value_rest[end_quote + 1..];
    }
}

fn unescape_xml(raw: &str) -> String {
    if !raw.contains('&') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp + 1..];
        if let Some(semi) = rest.bytes().take(10).position(|b| b == b';') {
            match &rest[..semi] {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                other => {
                    if let Some(ch) = decode_numeric_entity(other) {
                        out.push(ch);
                    } else {
                        out.push('&');
                        out.push_str(other);
                        out.push(';');
                    }
                }
            }
            rest = &rest[semi + 1..];
        } else {
            out.push('&');
        }
    }
    out.push_str(rest);
    out
}

fn decode_numeric_entity(entity: &str) -> Option<char> {
    let digits = entity.strip_prefix('#')?;
    let code = if let Some(hex) = digits
        .strip_prefix('x')
        .or_else(|| digits.strip_prefix('X'))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()?
    } else {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u32>().ok()?
    };
    // W3C XML 1.0 `[2] Char`: reject NUL (`0`), illegal C0 controls, and `FFFE`/`FFFF`.
    if (code < 0x20 && !matches!(code, 0x09 | 0x0A | 0x0D)) || matches!(code, 0xFFFE | 0xFFFF) {
        return None;
    }
    char::from_u32(code)
}

/// Parses the verbose output of `cmd package query-services --user 0 -a
/// android.net.VpnService` (AOSP `PackageManagerShellCommand.java` +
/// `ResolveInfo.dump` + `ServiceInfo.dump`), returning the set of package names
/// that declare a service guarded by `android.permission.BIND_VPN_SERVICE`.
pub fn parse_vpn_service_packages(output: &str) -> BTreeSet<String> {
    let mut packages = BTreeSet::new();
    let mut in_service = false;
    let mut in_app_info = false;
    let mut service_pkg: Option<&str> = None;
    let mut has_bind_vpn = false;

    let flush = |packages: &mut BTreeSet<String>, pkg: &mut Option<&str>, has_perm: &mut bool| {
        if *has_perm {
            if let Some(name) = pkg.take() {
                if !name.is_empty() {
                    packages.insert(name.to_string());
                }
            }
        }
        *pkg = None;
        *has_perm = false;
    };

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Service #") && trimmed.ends_with(':') {
            flush(&mut packages, &mut service_pkg, &mut has_bind_vpn);
            in_service = true;
            in_app_info = false;
            continue;
        }
        if !in_service {
            continue;
        }
        if trimmed == "ApplicationInfo:" {
            in_app_info = true;
            continue;
        }
        if !in_app_info {
            if let Some(pkg) = trimmed.strip_prefix("packageName=") {
                if service_pkg.is_none() {
                    let pkg = pkg.trim();
                    if !pkg.is_empty() {
                        service_pkg = Some(pkg);
                    }
                }
            } else if trimmed == "permission=android.permission.BIND_VPN_SERVICE" {
                has_bind_vpn = true;
            }
        }
    }
    flush(&mut packages, &mut service_pkg, &mut has_bind_vpn);
    packages
}

/// Emits advisory warnings for every `(user_id, package)` declaring
/// `BIND_VPN_SERVICE` whose resolved kernel UID is currently selected by
/// `ranges`.
pub fn vpn_provider_warnings(
    ranges: &[UidRange],
    packages: &PackageIndex,
    vpn_services: &BTreeSet<(u32, String)>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    for (user_id, pkg) in vpn_services {
        let Some(app_id) = packages.app_id(pkg) else {
            continue;
        };
        let Ok(uid) = compose_uid(*user_id, app_id) else {
            continue;
        };
        if ranges.iter().any(|range| range.contains(uid)) {
            warnings.push(format!(
                "{user_id}:{pkg} declares BIND_VPN_SERVICE; its outer socket will be captured"
            ));
        }
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal ABX v0 encoder matching AOSP `BinaryXmlSerializer` for tests.
    struct AbxBuilder {
        buf: Vec<u8>,
        interned: Vec<String>,
    }

    impl AbxBuilder {
        fn new() -> Self {
            let mut buf = Vec::new();
            buf.extend_from_slice(&ABX_MAGIC_V0);
            buf.push(TOKEN_START_DOCUMENT | TYPE_NULL);
            Self {
                buf,
                interned: Vec::new(),
            }
        }

        fn write_utf(&mut self, s: &str) {
            let bytes = s.as_bytes();
            self.buf
                .extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            self.buf.extend_from_slice(bytes);
        }

        fn write_interned(&mut self, s: &str) {
            if let Some(pos) = self.interned.iter().position(|x| x == s) {
                self.buf.extend_from_slice(&(pos as u16).to_be_bytes());
            } else {
                self.buf
                    .extend_from_slice(&(MAX_UNSIGNED_SHORT as u16).to_be_bytes());
                self.write_utf(s);
                self.interned.push(s.to_string());
            }
        }

        fn start_tag(&mut self, name: &str) {
            self.buf.push(TOKEN_START_TAG | TYPE_STRING_INTERNED);
            self.write_interned(name);
        }

        fn end_tag(&mut self, name: &str) {
            self.buf.push(TOKEN_END_TAG | TYPE_STRING_INTERNED);
            self.write_interned(name);
        }

        fn attr_str(&mut self, name: &str, value: &str) {
            self.buf.push(TOKEN_ATTRIBUTE | TYPE_STRING);
            self.write_interned(name);
            self.write_utf(value);
        }

        fn attr_null(&mut self, name: &str) {
            self.buf.push(TOKEN_ATTRIBUTE | TYPE_NULL);
            self.write_interned(name);
        }

        fn attr_interned(&mut self, name: &str, value: &str) {
            self.buf.push(TOKEN_ATTRIBUTE | TYPE_STRING_INTERNED);
            self.write_interned(name);
            self.write_interned(value);
        }

        fn attr_bool(&mut self, name: &str, value: bool) {
            self.buf.push(
                TOKEN_ATTRIBUTE
                    | if value {
                        TYPE_BOOLEAN_TRUE
                    } else {
                        TYPE_BOOLEAN_FALSE
                    },
            );
            self.write_interned(name);
        }

        fn attr_int(&mut self, name: &str, value: i32) {
            self.buf.push(TOKEN_ATTRIBUTE | TYPE_INT);
            self.write_interned(name);
            self.buf.extend_from_slice(&value.to_be_bytes());
        }

        fn attr_long(&mut self, name: &str, value: i64) {
            self.buf.push(TOKEN_ATTRIBUTE | TYPE_LONG);
            self.write_interned(name);
            self.buf.extend_from_slice(&value.to_be_bytes());
        }

        fn attr_bytes(&mut self, name: &str, bytes: &[u8]) {
            self.buf.push(TOKEN_ATTRIBUTE | TYPE_BYTES_HEX);
            self.write_interned(name);
            self.buf
                .extend_from_slice(&(bytes.len() as u16).to_be_bytes());
            self.buf.extend_from_slice(bytes);
        }

        fn finish(mut self) -> Vec<u8> {
            self.buf.push(TOKEN_END_DOCUMENT | TYPE_NULL);
            self.buf
        }
    }

    #[test]
    fn abx_parser_reads_off_opportunistic_hostname_and_skips_typed_attrs() {
        let make = |mode: Option<&str>| {
            let mut b = AbxBuilder::new();
            b.start_tag("settings");
            b.attr_int("version", 232);
            b.start_tag("setting");
            b.attr_str("id", "1");
            b.attr_str("name", "adb_enabled");
            b.attr_str("value", "1");
            b.attr_long("ts", 123456789);
            b.attr_bytes("sig", &[0xde, 0xad, 0xbe, 0xef]);
            b.attr_bool("defaultSysSet", true);
            b.end_tag("setting");
            if let Some(m) = mode {
                b.start_tag("setting");
                b.attr_str("id", "2");
                b.attr_str("name", "private_dns_mode");
                b.attr_str("value", m);
                b.attr_interned("package", "android");
                b.attr_bool("defaultSysSet", false);
                b.end_tag("setting");
            }
            b.end_tag("settings");
            b.finish()
        };

        let off = parse_private_dns_mode(&make(Some("off"))).unwrap();
        assert_eq!(off, PrivateDnsMode::Off);
        assert_eq!(off.warning(), None);

        let opp = parse_private_dns_mode(&make(Some("opportunistic"))).unwrap();
        assert_eq!(opp, PrivateDnsMode::Active("opportunistic".to_string()));
        assert_eq!(opp.warning(), Some(PRIVATE_DNS_WARNING));

        let host = parse_private_dns_mode(&make(Some("hostname"))).unwrap();
        assert_eq!(host, PrivateDnsMode::Active("hostname".to_string()));
        assert_eq!(host.warning(), Some(PRIVATE_DNS_WARNING));

        let unset = parse_private_dns_mode(&make(None)).unwrap();
        assert_eq!(unset, PrivateDnsMode::DefaultOpportunistic);
        assert_eq!(unset.warning(), Some(PRIVATE_DNS_WARNING));
    }

    #[test]
    fn abx_parser_rejects_truncated_corrupt_and_non_settings_documents() {
        assert_eq!(parse_private_dns_mode(b""), None);
        assert_eq!(parse_private_dns_mode(b"ABX\0\xff"), None);

        let mut non_settings = AbxBuilder::new();
        non_settings.start_tag("packages");
        non_settings.end_tag("packages");
        assert_eq!(parse_private_dns_mode(&non_settings.finish()), None);

        let mut valid = AbxBuilder::new();
        valid.start_tag("settings");
        valid.start_tag("setting");
        valid.attr_str("name", "private_dns_mode");
        valid.attr_str("value", "off");
        valid.end_tag("setting");
        valid.end_tag("settings");
        let full = valid.finish();
        // Truncate inside the string payload.
        assert_eq!(parse_private_dns_mode(&full[..full.len() - 7]), None);
    }

    #[test]
    fn abx_parser_tolerates_modified_utf8_nul_in_unrelated_settings() {
        let mut b = AbxBuilder::new();
        b.start_tag("settings");
        b.start_tag("setting");
        b.attr_str("name", "weird_oem_key");
        // Write raw Modified UTF-8 NUL (0xC0 0x80) inside value.
        b.buf.push(TOKEN_ATTRIBUTE | TYPE_STRING);
        b.write_interned("value");
        b.buf.extend_from_slice(&4u16.to_be_bytes());
        b.buf.extend_from_slice(&[b'a', 0xC0, 0x80, b'b']);
        b.end_tag("setting");
        b.start_tag("setting");
        b.attr_str("name", "private_dns_mode");
        b.attr_str("value", "off");
        b.end_tag("setting");
        b.end_tag("settings");
        assert_eq!(
            parse_private_dns_mode(&b.finish()),
            Some(PrivateDnsMode::Off)
        );
    }

    #[test]
    fn text_xml_parser_handles_plain_android_settings_and_fallbacks() {
        let xml_off = br#"<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<!-- comment with <setting name="private_dns_mode" value="hostname" /> -->
<settings version="200">
  <setting id="1" name="adb_enabled" value="1" />
  <setting id="2" name="private_dns_mode" value="off" defaultValue="opportunistic" />
</settings>"#;
        assert_eq!(parse_private_dns_mode(xml_off), Some(PrivateDnsMode::Off));

        let xml_default_off = br#"<settings version="200">
  <setting id="2" name="private_dns_mode" value="null" defaultValue="off" />
</settings>"#;
        assert_eq!(
            parse_private_dns_mode(xml_default_off),
            Some(PrivateDnsMode::Off)
        );

        let xml_hostname = br#"<settings version="200">
  <setting id="2" name="private_dns_mode" value="hostname" />
</settings>"#;
        assert_eq!(
            parse_private_dns_mode(xml_hostname),
            Some(PrivateDnsMode::Active("hostname".to_string()))
        );

        let xml_absent =
            br#"<settings version="200"><setting name="adb_enabled" value="1"/></settings>"#;
        assert_eq!(
            parse_private_dns_mode(xml_absent),
            Some(PrivateDnsMode::DefaultOpportunistic)
        );

        let xml_cn_default_off = br#"<settings version="200">
  <setting name="private_dns_default_mode" value="off" />
</settings>"#;
        assert_eq!(
            parse_private_dns_mode(xml_cn_default_off),
            Some(PrivateDnsMode::Off)
        );

        // China-domestic ROMs routinely carry both `private_dns_mode="null"`
        // (or empty) AND `private_dns_default_mode="off"`.
        for empty_val in ["null", ""] {
            let xml_both = format!(
                r#"<settings version="200">
  <setting name="private_dns_mode" value="{empty_val}" />
  <setting name="private_dns_default_mode" value="off" />
</settings>"#
            );
            assert_eq!(
                parse_private_dns_mode(xml_both.as_bytes()),
                Some(PrivateDnsMode::Off),
                "private_dns_mode={empty_val:?} must fall back to private_dns_default_mode=off"
            );
        }

        let xml_explicit_wins = br#"<settings version="200">
  <setting name="private_dns_default_mode" value="off" />
  <setting name="private_dns_mode" value="hostname" />
</settings>"#;
        assert_eq!(
            parse_private_dns_mode(xml_explicit_wins),
            Some(PrivateDnsMode::Active("hostname".to_string()))
        );

        let mut abx_cn = AbxBuilder::new();
        abx_cn.start_tag("settings");
        abx_cn.start_tag("setting");
        abx_cn.attr_str("name", "private_dns_mode");
        abx_cn.attr_null("value");
        abx_cn.end_tag("setting");
        abx_cn.start_tag("setting");
        abx_cn.attr_str("name", "private_dns_default_mode");
        abx_cn.attr_str("value", "off");
        abx_cn.end_tag("setting");
        abx_cn.end_tag("settings");
        assert_eq!(
            parse_private_dns_mode(&abx_cn.finish()),
            Some(PrivateDnsMode::Off)
        );

        assert_eq!(parse_private_dns_mode(b"not xml at all"), None);
        assert_eq!(parse_private_dns_mode(b"<packages></packages>"), None);
    }

    #[test]
    fn w3_8_text_xml_enforces_tag_depth_and_decodes_numeric_entities() {
        // Non-root `<settings/>` inside `<other>` or unclosed outer tag must return `None`.
        assert_eq!(
            parse_private_dns_mode(b"<other><settings/></other>"),
            None,
            "nested <settings/> inside <other> is not a root <settings> document"
        );
        assert_eq!(
            parse_private_dns_mode(
                b"<other><settings><setting name=\"private_dns_mode\" value=\"off\"/></settings>"
            ),
            None,
            "unclosed outer root element must return None"
        );

        // `<setting>` nested at depth 3 inside an inner wrapper must NOT override depth-2 `<setting>`.
        let nested_spoof = br#"<settings version="200">
  <setting name="private_dns_mode" value="hostname" />
  <nested>
    <setting name="private_dns_mode" value="off" />
  </nested>
</settings>"#;
        assert_eq!(
            parse_private_dns_mode(nested_spoof),
            Some(PrivateDnsMode::Active("hostname".to_string()))
        );

        // Numeric character entities (`&#111;&#102;&#102;` and `&#x6f;ff` == `"off"`).
        let numeric_off = br#"<settings version="200">
  <setting name="private_dns_mode" value="&#111;&#102;&#102;" />
</settings>"#;
        assert_eq!(
            parse_private_dns_mode(numeric_off),
            Some(PrivateDnsMode::Off)
        );

        let hex_off = br#"<settings version="200">
  <setting name="private_dns_mode" value="&#x6F;ff" />
</settings>"#;
        assert_eq!(parse_private_dns_mode(hex_off), Some(PrivateDnsMode::Off));

        // XML-illegal `&#0;` / `&#x0;` and Rust-`FromStr` `+` sign (`&#+111;ff`) must NOT decode.
        for bad_val in ["&#+111;ff", "&#x+6F;ff", "&#0;"] {
            let xml = format!(
                "<settings version=\"200\"><setting name=\"private_dns_mode\" value=\"{bad_val}\" /></settings>"
            );
            assert_eq!(
                parse_private_dns_mode(xml.as_bytes()),
                Some(PrivateDnsMode::Active(bad_val.to_string())),
                "{bad_val} must stay literal and never decode as valid numeric entity"
            );
        }
    }

    #[test]
    fn android_14_to_16_trailing_namespace_hashes_sibling_is_accepted_and_decoys_ignored() {
        // Real Android 14-16 ABX (`SM-S9180` SDK 36): `<settings version="231">...</settings><namespaceHashes>...</namespaceHashes>`.
        let mut abx = AbxBuilder::new();
        abx.start_tag("settings");
        abx.attr_int("version", 231);
        abx.start_tag("setting");
        abx.attr_str("id", "42");
        abx.attr_str("name", "private_dns_mode");
        abx.attr_str("value", "opportunistic");
        abx.end_tag("setting");
        abx.end_tag("settings");
        abx.start_tag("namespaceHashes");
        abx.start_tag("namespaceHash");
        abx.attr_str("namespace", "global");
        abx.attr_str("hash", "deadbeef");
        abx.end_tag("namespaceHash");
        // Decoy `<setting>` inside sibling `<namespaceHashes>` MUST be ignored.
        abx.start_tag("setting");
        abx.attr_str("name", "private_dns_mode");
        abx.attr_str("value", "off");
        abx.end_tag("setting");
        abx.end_tag("namespaceHashes");
        let parsed_abx = parse_private_dns_mode(&abx.finish()).expect("valid Android 16 ABX");
        assert_eq!(
            parsed_abx,
            PrivateDnsMode::Active("opportunistic".to_string())
        );
        assert_eq!(parsed_abx.warning(), Some(PRIVATE_DNS_WARNING));

        // Same structure in plain-text XML (including empty self-closing `<namespaceHashes/>` and non-empty sibling with decoy).
        let xml = br#"<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<settings version="231">
  <setting id="42" name="private_dns_mode" value="opportunistic" />
</settings>
<namespaceHashes>
  <namespaceHash namespace="global" hash="deadbeef" />
  <setting name="private_dns_mode" value="off" />
</namespaceHashes>"#;
        let parsed_xml = parse_private_dns_mode(xml).expect("valid Android 16 text XML");
        assert_eq!(
            parsed_xml,
            PrivateDnsMode::Active("opportunistic".to_string())
        );
        assert_eq!(parsed_xml.warning(), Some(PRIVATE_DNS_WARNING));

        // Unbalanced `<namespaceHashes>` or non-`<settings>` first element must still fail.
        assert_eq!(
            parse_private_dns_mode(
                br#"<settings version="231"><setting name="private_dns_mode" value="off"/></settings><namespaceHashes>"#
            ),
            None
        );
        assert_eq!(
            parse_private_dns_mode(
                br#"<namespaceHashes/><settings><setting name="private_dns_mode" value="off"/></settings>"#
            ),
            None
        );
    }

    #[test]
    fn parse_vpn_service_packages_requires_bind_vpn_service_permission() {
        let output = r#"3 services found:
  Service #0:
    priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=false
    ServiceInfo:
      name=com.wireguard.android.backend.GoBackend$VpnService
      packageName=com.wireguard.android
      enabled=true exported=true directBootAware=false
      permission=android.permission.BIND_VPN_SERVICE
      flags=0x0
      ApplicationInfo:
        packageName=com.wireguard.android
  Service #1:
    priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=false
    ServiceInfo:
      name=com.example.spoof.NotAVpnService
      packageName=com.example.spoof
      permission=null
      flags=0x0
      ApplicationInfo:
        packageName=com.example.spoof
  Service #2:
    ServiceInfo:
      name=io.nekohasekai.sfa.bg.VPNService
      packageName=io.nekohasekai.sfa
      permission=android.permission.BIND_VPN_SERVICE
      flags=0x0
"#;
        let pkgs = parse_vpn_service_packages(output);
        assert_eq!(
            pkgs,
            BTreeSet::from([
                "com.wireguard.android".to_string(),
                "io.nekohasekai.sfa".to_string(),
            ])
        );
        assert!(parse_vpn_service_packages("No services found\n").is_empty());
        assert!(parse_vpn_service_packages("").is_empty());
    }

    #[test]
    fn vpn_provider_warnings_cover_only_selected_user_packages() {
        let index = PackageIndex::parse(
            "com.wireguard.android 10200 0 /data/user/0/com.wireguard.android default 0\n\
             io.nekohasekai.sfa 10201 0 /data/user/0/io.nekohasekai.sfa default 0\n\
             com.example.browser 10202 0 /data/user/0/com.example.browser default 0\n",
        );
        // Select user 0 WireGuard (10200) and user 95 SFA (9510201), but not user 0 SFA (10201).
        let ranges = vec![UidRange::single(10_200), UidRange::single(9_510_201)];
        let vpn_services = BTreeSet::from([
            (0, "com.wireguard.android".to_string()),
            (0, "io.nekohasekai.sfa".to_string()),
            (95, "io.nekohasekai.sfa".to_string()),
            (0, "com.uninstalled.vpn".to_string()),
        ]);
        let warnings = vpn_provider_warnings(&ranges, &index, &vpn_services);
        assert_eq!(
            warnings,
            vec![
                "0:com.wireguard.android declares BIND_VPN_SERVICE; its outer socket will be captured",
                "95:io.nekohasekai.sfa declares BIND_VPN_SERVICE; its outer socket will be captured",
            ]
        );
    }

    #[test]
    fn seeded_fuzz_abx_and_text_xml_roundtrip_depth_and_corruption_safety() {
        struct Rng(u64);
        impl Rng {
            fn next_u64(&mut self) -> u64 {
                self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = self.0;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^ (z >> 31)
            }
            fn range(&mut self, upper: usize) -> usize {
                (self.next_u64() as usize) % upper
            }
        }

        let mut rng = Rng(0xF10C_A8D2_2026_0001);
        let modes = [
            None,
            Some("off"),
            Some("opportunistic"),
            Some("hostname"),
            Some("null"),
            Some(""),
        ];

        for iter in 0..1_000 {
            let primary = modes[rng.range(modes.len())];
            let default_mode = modes[rng.range(modes.len())];
            let expected = match primary.filter(|v| !v.is_empty() && *v != "null") {
                Some("off") => PrivateDnsMode::Off,
                Some(m) => PrivateDnsMode::Active(m.to_string()),
                None => match default_mode.filter(|v| !v.is_empty() && *v != "null") {
                    Some("off") => PrivateDnsMode::Off,
                    Some(m) => PrivateDnsMode::Active(m.to_string()),
                    None => PrivateDnsMode::DefaultOpportunistic,
                },
            };
            let spoof = if expected == PrivateDnsMode::Off {
                "hostname"
            } else {
                "off"
            };

            // 1. Valid ABX document with random typed attributes + depth-3 spoof `<setting>`
            // must round-trip `expected` and never match depth != 2 `<setting>`.
            let mut b = AbxBuilder::new();
            b.start_tag("settings");
            b.attr_int("version", 200 + (iter as i32));
            b.start_tag("wrapper");
            b.start_tag("setting");
            b.attr_str("name", "private_dns_mode");
            b.attr_str("value", spoof);
            b.end_tag("setting");
            b.end_tag("wrapper");
            if let Some(m) = primary {
                b.start_tag("setting");
                b.attr_long("ts", rng.next_u64() as i64);
                b.attr_str("name", "private_dns_mode");
                b.attr_str("value", m);
                b.attr_bool("sys", (iter & 1) == 0);
                b.end_tag("setting");
            }
            if let Some(dm) = default_mode {
                b.start_tag("setting");
                b.attr_bytes("blob", &[0x00, 0xFF, (iter & 0xFF) as u8]);
                b.attr_str("name", "private_dns_default_mode");
                b.attr_str("value", dm);
                b.end_tag("setting");
            }
            b.end_tag("settings");
            let valid_abx = b.finish();
            assert_eq!(
                parse_private_dns_mode(&valid_abx),
                Some(expected.clone()),
                "ABX round-trip failed at iter {iter}"
            );

            // Truncated ABX (before END_DOCUMENT) must return `None` without panicking.
            if valid_abx.len() > 5 {
                let cut = 4 + rng.range(valid_abx.len() - 4);
                assert_eq!(
                    parse_private_dns_mode(&valid_abx[..cut]),
                    None,
                    "truncated ABX at {cut}/{} unexpectedly succeeded",
                    valid_abx.len()
                );
            }

            // Corrupted / random ABX byte mutations: must never panic.
            let mut mutated = valid_abx.clone();
            let flips = 1 + rng.range(4);
            for _ in 0..flips {
                let pos = rng.range(mutated.len());
                mutated[pos] ^= (1u8 << rng.range(8)).max(1);
            }
            let _ = parse_private_dns_mode(&mutated);

            // Purely random ABX-prefixed or arbitrary byte buffers: must never panic.
            let raw_len = rng.range(96);
            let mut raw = Vec::with_capacity(raw_len + 4);
            if (iter & 1) == 0 {
                raw.extend_from_slice(&ABX_MAGIC_V0);
            }
            for _ in 0..raw_len {
                raw.push((rng.next_u64() & 0xFF) as u8);
            }
            let _ = parse_private_dns_mode(&raw);

            // 2. Valid text XML with comments, depth-3 spoof `<setting>`, and entity encoding.
            let encode_val = |v: &str, style: usize| -> String {
                match style % 3 {
                    1 => v
                        .chars()
                        .map(|c| format!("&#{};", u32::from(c)))
                        .collect::<String>(),
                    2 => v
                        .chars()
                        .map(|c| format!("&#x{:X};", u32::from(c)))
                        .collect::<String>(),
                    _ => v.to_string(),
                }
            };
            let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
            xml.push_str("<!-- <setting name=\"private_dns_mode\" value=\"off\"/> -->\n");
            xml.push_str("<settings version=\"200\">\n");
            xml.push_str(&format!(
                "  <wrapper><setting name=\"private_dns_mode\" value=\"{spoof}\" /></wrapper>\n"
            ));
            if let Some(m) = primary {
                let enc = encode_val(m, iter);
                if (iter & 2) == 0 {
                    xml.push_str(&format!(
                        "  <setting name=\"private_dns_mode\" value=\"{enc}\" />\n"
                    ));
                } else {
                    xml.push_str(&format!(
                        "  <setting name=\"private_dns_mode\" value=\"{enc}\"></setting>\n"
                    ));
                }
            }
            if let Some(dm) = default_mode {
                let enc = encode_val(dm, iter + 1);
                xml.push_str(&format!(
                    "  <setting name=\"private_dns_default_mode\" value='{enc}' />\n"
                ));
            }
            xml.push_str("</settings>");
            assert_eq!(
                parse_private_dns_mode(xml.as_bytes()),
                Some(expected),
                "text XML round-trip failed at iter {iter}: {xml}"
            );

            // Corrupted text XML & entity edge cases (`&#0;`, surrogates, overflow, `+`): zero panics.
            let mut xml_bytes = xml.into_bytes();
            let pos = rng.range(xml_bytes.len());
            xml_bytes[pos] = [b'<', b'>', b'/', b'"', b'\'', b'&', b'#', 0xFF][rng.range(8)];
            let _ = parse_private_dns_mode(&xml_bytes);
            let _ = parse_vpn_service_packages(&String::from_utf8_lossy(&xml_bytes));
        }

        for weird_entity in [
            "&#0;",
            "&#x0;",
            "&#xD800;",
            "&#xDFFF;",
            "&#x110000;",
            "&#99999999999999999999;",
            "&#+111;",
            "&#-1;",
            "&#xFFFE;",
            "&#xFFFF;",
        ] {
            let doc = format!(
                "<settings><setting name=\"private_dns_mode\" value=\"{weird_entity}\"/></settings>"
            );
            assert_eq!(
                parse_private_dns_mode(doc.as_bytes()),
                Some(PrivateDnsMode::Active(weird_entity.to_string()))
            );
        }
    }

    #[test]
    fn abx_bytes_base64_empty_and_off_and_bounded_unescape() {
        let build_setting = |dtype: u8, payload: &[u8], default_val: Option<&str>| {
            let mut b = AbxBuilder::new();
            b.start_tag("settings");
            b.start_tag("setting");
            b.attr_str("name", "private_dns_mode");
            b.buf.push(TOKEN_ATTRIBUTE | dtype);
            b.write_interned("valueBase64");
            b.buf
                .extend_from_slice(&(payload.len() as u16).to_be_bytes());
            b.buf.extend_from_slice(payload);
            if let Some(dv) = default_val {
                b.attr_str("defaultValue", dv);
            }
            b.end_tag("setting");
            b.end_tag("settings");
            b.finish()
        };

        assert_eq!(
            parse_private_dns_mode(&build_setting(TYPE_BYTES_BASE64, b"", None)),
            Some(PrivateDnsMode::DefaultOpportunistic)
        );
        assert_eq!(
            parse_private_dns_mode(&build_setting(TYPE_BYTES_BASE64, b"", Some("off"))),
            Some(PrivateDnsMode::Off)
        );
        assert_eq!(
            parse_private_dns_mode(&build_setting(TYPE_BYTES_HEX, b"", None)),
            Some(PrivateDnsMode::DefaultOpportunistic)
        );
        assert_eq!(
            parse_private_dns_mode(&build_setting(TYPE_BYTES_BASE64, b"off", Some("hostname"))),
            Some(PrivateDnsMode::Off)
        );
        assert_eq!(
            parse_private_dns_mode(&build_setting(
                TYPE_BYTES_BASE64,
                b"  OFF\n",
                Some("hostname")
            )),
            Some(PrivateDnsMode::Off)
        );
        assert_eq!(
            parse_private_dns_mode(&build_setting(TYPE_BYTES_BASE64, b"hostname", None)),
            Some(PrivateDnsMode::Active("<base64>".to_string()))
        );
        assert_eq!(
            parse_private_dns_mode(&build_setting(TYPE_BYTES_HEX, b"\xde\xad", None)),
            Some(PrivateDnsMode::Active("<hex>".to_string()))
        );
        // Plain-text XML `valueBase64="off"` is raw base64 text (not decoded bytes).
        let text_xml =
            b"<settings><setting name=\"private_dns_mode\" valueBase64=\"off\"/></settings>";
        assert_eq!(
            parse_private_dns_mode(text_xml),
            Some(PrivateDnsMode::Active("<base64>".to_string()))
        );
        // Repeated references to large interned ABX strings stay refcounted and linear
        // (including on captured `value` / `valueBase64` attributes and repeated rows).
        let mut bomb = AbxBuilder::new();
        bomb.start_tag("settings");
        bomb.start_tag("setting");
        let huge = "x".repeat(32_768);
        let spaces = " ".repeat(32_768);
        for _ in 0..4_096 {
            bomb.attr_interned("ignored_attr", &huge);
            bomb.attr_interned("value", &huge);
            bomb.attr_interned("valueBase64", &spaces);
        }
        bomb.end_tag("setting");
        for _ in 0..4_096 {
            bomb.start_tag("setting");
            bomb.attr_interned("name", "private_dns_mode");
            bomb.attr_interned("value", &spaces);
            bomb.attr_interned("valueBase64", &spaces);
            bomb.end_tag("setting");
        }
        bomb.start_tag("setting");
        bomb.attr_str("name", "private_dns_mode");
        bomb.attr_str("value", "off");
        bomb.end_tag("setting");
        bomb.end_tag("settings");
        assert_eq!(
            parse_private_dns_mode(&bomb.finish()),
            Some(PrivateDnsMode::Off)
        );

        assert_eq!(
            unescape_xml("&not_an_entity_at_all &amp; &#111;&#102;&#102;"),
            "&not_an_entity_at_all & off"
        );
        assert_eq!(unescape_xml("&#1114111;&#x10FFFF;"), "\u{10FFFF}\u{10FFFF}");
        let amps = "&".repeat(4096);
        assert_eq!(unescape_xml(&amps), amps);
    }
}
