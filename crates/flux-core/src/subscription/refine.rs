//! Node refinement pipeline, single-pass `O(1)`-alloc country group classifier,
//! tag cleanup, and deterministic collision disambiguation (§28.4).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use regex_lite::Regex;
use serde_json::Value;

use super::{NodePolicy, SubscriptionError};
use crate::engine_config::RefinedNode;

const INFRASTRUCTURE_TYPES: &[&str] = &["selector", "urltest", "direct", "block", "dns"];

/// All 30 built-in country group keys sorted lexicographically (`0..30` bit indices).
pub(super) const BUILTIN_COUNTRY_KEYS: [&str; 30] = [
    "AR", "AU", "BR", "CA", "CH", "DE", "DK", "ES", "FI", "FR", "HK", "ID", "IN", "IT", "JP", "KR",
    "MY", "NL", "NO", "PH", "PL", "RU", "SE", "SG", "TH", "TR", "TW", "UK", "US", "VN",
];

const BIT_AR: u32 = 1 << 0;
const BIT_AU: u32 = 1 << 1;
const BIT_BR: u32 = 1 << 2;
const BIT_CA: u32 = 1 << 3;
const BIT_CH: u32 = 1 << 4;
const BIT_DE: u32 = 1 << 5;
const BIT_DK: u32 = 1 << 6;
const BIT_ES: u32 = 1 << 7;
const BIT_FI: u32 = 1 << 8;
const BIT_FR: u32 = 1 << 9;
const BIT_HK: u32 = 1 << 10;
const BIT_ID: u32 = 1 << 11;
const BIT_IN: u32 = 1 << 12;
const BIT_IT: u32 = 1 << 13;
const BIT_JP: u32 = 1 << 14;
const BIT_KR: u32 = 1 << 15;
const BIT_MY: u32 = 1 << 16;
const BIT_NL: u32 = 1 << 17;
const BIT_NO: u32 = 1 << 18;
const BIT_PH: u32 = 1 << 19;
const BIT_PL: u32 = 1 << 20;
const BIT_RU: u32 = 1 << 21;
const BIT_SE: u32 = 1 << 22;
const BIT_SG: u32 = 1 << 23;
const BIT_TH: u32 = 1 << 24;
const BIT_TR: u32 = 1 << 25;
const BIT_TW: u32 = 1 << 26;
const BIT_UK: u32 = 1 << 27;
const BIT_US: u32 = 1 << 28;
const BIT_VN: u32 = 1 << 29;

const ENGLISH_SUBSTRINGS: &[(&[u8], u32)] = &[
    (b"argentina", BIT_AR),
    (b"australia", BIT_AU),
    (b"brazil", BIT_BR),
    (b"canada", BIT_CA),
    (b"switzerland", BIT_CH),
    (b"germany", BIT_DE),
    (b"denmark", BIT_DK),
    (b"spain", BIT_ES),
    (b"finland", BIT_FI),
    (b"france", BIT_FR),
    (b"hongkong", BIT_HK),
    (b"hong kong", BIT_HK),
    (b"indonesia", BIT_ID),
    (b"india", BIT_IN),
    (b"italy", BIT_IT),
    (b"japan", BIT_JP),
    (b"korea", BIT_KR),
    (b"malaysia", BIT_MY),
    (b"netherlands", BIT_NL),
    (b"norway", BIT_NO),
    (b"philippines", BIT_PH),
    (b"poland", BIT_PL),
    (b"russia", BIT_RU),
    (b"sweden", BIT_SE),
    (b"singapore", BIT_SG),
    (b"thailand", BIT_TH),
    (b"turkey", BIT_TR),
    (b"turkiye", BIT_TR),
    (b"taiwan", BIT_TW),
    (b"united kingdom", BIT_UK),
    (b"britain", BIT_UK),
    (b"united states", BIT_US),
    (b"america", BIT_US),
    (b"vietnam", BIT_VN),
];

fn iso_word_bit(lower_word: &[u8]) -> u32 {
    match lower_word {
        b"ar" => BIT_AR,
        b"au" | b"aus" => BIT_AU,
        b"br" => BIT_BR,
        b"ca" | b"can" => BIT_CA,
        b"ch" => BIT_CH,
        b"de" | b"deu" => BIT_DE,
        b"dk" => BIT_DK,
        b"es" => BIT_ES,
        b"fi" => BIT_FI,
        b"fr" | b"fra" => BIT_FR,
        b"hk" | b"hkg" => BIT_HK,
        b"id" => BIT_ID,
        b"in" => BIT_IN,
        b"it" => BIT_IT,
        b"jp" | b"jpn" => BIT_JP,
        b"kr" | b"kor" => BIT_KR,
        b"my" => BIT_MY,
        b"nl" => BIT_NL,
        b"no" => BIT_NO,
        b"ph" => BIT_PH,
        b"pl" => BIT_PL,
        b"ru" => BIT_RU,
        b"se" => BIT_SE,
        b"sg" | b"sgp" => BIT_SG,
        b"th" => BIT_TH,
        b"tr" => BIT_TR,
        b"tw" | b"twn" => BIT_TW,
        b"uk" | b"gb" | b"gbr" => BIT_UK,
        b"us" | b"usa" => BIT_US,
        b"vn" => BIT_VN,
        _ => 0,
    }
}

/// Zero-allocation single-pass classifier returning a 30-bit mask over
/// [`BUILTIN_COUNTRY_KEYS`] with 100% parity to Flux-original's 30 country
/// patterns (non-ASCII-letter bounded 2/3-letter ISO codes + full English
/// names + CJK country keywords).
pub(super) fn builtin_country_mask(tag: &str) -> u32 {
    let bytes = tag.as_bytes();
    let mut mask = 0u32;
    let mut max_alpha_run = 0usize;
    let mut has_non_ascii = false;

    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b >= 0x80 {
            has_non_ascii = true;
            i += 1;
            continue;
        }
        if b.is_ascii_alphabetic() {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            let len = i - start;
            if len > max_alpha_run {
                max_alpha_run = len;
            }
            if len == 2 {
                let w = [
                    bytes[start].to_ascii_lowercase(),
                    bytes[start + 1].to_ascii_lowercase(),
                ];
                mask |= iso_word_bit(&w);
            } else if len == 3 {
                let w = [
                    bytes[start].to_ascii_lowercase(),
                    bytes[start + 1].to_ascii_lowercase(),
                    bytes[start + 2].to_ascii_lowercase(),
                ];
                mask |= iso_word_bit(&w);
            }
            continue;
        }
        i += 1;
    }

    // Shortest English country substring word is 4 letters ("hong" in "hong kong";
    // all single-word names are >= 5 letters). Skip substring checks completely
    // when no ASCII word reaches 4 letters.
    if max_alpha_run >= 4 {
        let mut stack_buf = [0u8; 256];
        let mut heap_buf = Vec::new();
        let lower: &[u8] = if bytes.len() <= stack_buf.len() {
            for (dst, &src) in stack_buf[..bytes.len()].iter_mut().zip(bytes) {
                *dst = src.to_ascii_lowercase();
            }
            &stack_buf[..bytes.len()]
        } else {
            heap_buf.extend(bytes.iter().map(u8::to_ascii_lowercase));
            &heap_buf
        };
        for &(needle, bit) in ENGLISH_SUBSTRINGS {
            if (mask & bit) == 0 && contains_subslice(lower, needle) {
                mask |= bit;
            }
        }
    }

    if has_non_ascii {
        let mut prev2 = '\0';
        let mut prev1 = '\0';
        let mut saw_yin = false;
        for ch in tag.chars() {
            match ch {
                '港' => mask |= BIT_HK,
                '台' => mask |= BIT_TW,
                '日' => mask |= BIT_JP,
                '新' => mask |= BIT_SG,
                '美' => mask |= BIT_US,
                '韩' => mask |= BIT_KR,
                '英' => mask |= BIT_UK,
                '德' => mask |= BIT_DE,
                '法' => mask |= BIT_FR,
                '加' => mask |= BIT_CA,
                '澳' => mask |= BIT_AU,
                '俄' => mask |= BIT_RU,
                '荷' => mask |= BIT_NL,
                '印' => {
                    mask |= BIT_IN;
                    saw_yin = true;
                }
                '土' => mask |= BIT_TR,
                '意' => mask |= BIT_IT,
                '菲' => mask |= BIT_PH,
                '西' => {
                    mask |= BIT_ES;
                    if prev1 == '巴' {
                        mask |= BIT_BR;
                    }
                }
                '士' if prev1 == '瑞' => mask |= BIT_CH,
                '典' if prev1 == '瑞' => mask |= BIT_SE,
                '廷' if prev2 == '阿' && prev1 == '根' => mask |= BIT_AR,
                '南' if prev1 == '越' => mask |= BIT_VN,
                '国' if prev1 == '泰' => mask |= BIT_TH,
                '来' if prev1 == '马' => mask |= BIT_MY,
                '尼' if prev1 == '印' => mask |= BIT_ID,
                '兰' if prev1 == '波' => mask |= BIT_PL,
                '兰' if prev1 == '芬' => mask |= BIT_FI,
                '威' if prev1 == '挪' => mask |= BIT_NO,
                '麦' if prev1 == '丹' => mask |= BIT_DK,
                _ => {}
            }
            prev2 = prev1;
            prev1 = ch;
        }
        if saw_yin && (mask & BIT_ID) == 0 && tag.contains("印度尼西亚") {
            mask |= BIT_ID;
        }
    }

    mask
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// Decodes Unicode Regional Indicator pairs (`🇭🇰` -> `"HK"`, `🇬🇧` -> `"UK"`, …)
/// directly into a 30-bit [`BUILTIN_COUNTRY_KEYS`] bitmask with zero heap allocations.
pub(super) fn flag_emoji_mask(tag: &str) -> u32 {
    // Regional Indicator Symbols `U+1F1E6..=U+1F1FF` encode to `F0 9F 87 A6..BF`.
    if !contains_subslice(tag.as_bytes(), &[0xF0, 0x9F, 0x87]) {
        return 0;
    }
    let mut mask = 0u32;
    let mut prev_ri: Option<u8> = None;
    for ch in tag.chars() {
        let code = u32::from(ch);
        if (0x1F1E6..=0x1F1FF).contains(&code) {
            let letter = b'a' + (code - 0x1F1E6) as u8;
            if let Some(first) = prev_ri.take() {
                let pair = [first, letter];
                // Map `gb` flag to `uk`, and restrict strictly to 2-letter ISO codes
                // that match a built-in country key (`iso_word_bit` maps `gb` -> `BIT_UK`
                // and every 2-letter built-in key `ar`..`vn` to its bit!).
                mask |= iso_word_bit(&pair);
            } else {
                prev_ri = Some(letter);
            }
        } else {
            prev_ri = None;
        }
    }
    mask
}

impl NodePolicy {
    pub(super) fn groups_for(&self, pre_cleanup_tag: &str, final_tag: &str) -> Vec<String> {
        let mut builtin_mask =
            flag_emoji_mask(pre_cleanup_tag) | builtin_country_mask(pre_cleanup_tag);
        if final_tag != pre_cleanup_tag {
            builtin_mask |= builtin_country_mask(final_tag);
        }
        builtin_mask &= !self.overridden_builtin_mask;

        if self.custom_groups.is_empty() {
            let mut out = Vec::with_capacity(builtin_mask.count_ones() as usize);
            let mut bits = builtin_mask;
            while bits != 0 {
                let idx = bits.trailing_zeros() as usize;
                out.push(BUILTIN_COUNTRY_KEYS[idx].to_string());
                bits &= bits - 1;
            }
            return out;
        }

        let mut merged = BTreeSet::new();
        let mut bits = builtin_mask;
        while bits != 0 {
            let idx = bits.trailing_zeros() as usize;
            merged.insert(BUILTIN_COUNTRY_KEYS[idx].to_string());
            bits &= bits - 1;
        }
        for (group, regex) in &self.custom_groups {
            if regex.is_match(pre_cleanup_tag)
                || (final_tag != pre_cleanup_tag && regex.is_match(final_tag))
            {
                merged.insert(group.clone());
            }
        }
        merged.into_iter().collect()
    }

    pub(super) fn refine(
        &self,
        outbounds: Vec<Value>,
    ) -> Result<Vec<RefinedNode>, SubscriptionError> {
        self.refine_with_probes(outbounds).map(|(nodes, _)| nodes)
    }

    pub(super) fn refine_with_probes(
        &self,
        outbounds: Vec<Value>,
    ) -> Result<(Vec<RefinedNode>, usize), SubscriptionError> {
        let config = &self.config;
        let exclude = &self.exclude;
        let renames = &self.renames;
        let mut refined = Vec::new();
        let mut seen_tags = BTreeSet::new();
        let mut next_suffix = BTreeMap::<String, usize>::new();
        let mut group_cache = BTreeMap::<(String, String), Vec<String>>::new();
        let mut disambig_probes = 0usize;

        for (index, mut outbound) in outbounds.into_iter().enumerate() {
            let object =
                outbound
                    .as_object_mut()
                    .ok_or_else(|| SubscriptionError::InvalidOutbound {
                        index,
                        reason: "entry is not an object".to_string(),
                    })?;
            let kind = object.get("type").and_then(Value::as_str).ok_or_else(|| {
                SubscriptionError::InvalidOutbound {
                    index,
                    reason: "type is missing or is not a string".to_string(),
                }
            })?;

            // 1. Infrastructure never becomes a selectable provider node.
            if INFRASTRUCTURE_TYPES.contains(&kind) {
                continue;
            }
            let original_tag = object.get("tag").and_then(Value::as_str).ok_or_else(|| {
                SubscriptionError::InvalidOutbound {
                    index,
                    reason: "tag is missing or is not a string".to_string(),
                }
            })?;

            // 2. Exclusion deliberately observes the provider's original tag.
            if exclude
                .as_ref()
                .is_some_and(|pattern| pattern.is_match(original_tag))
            {
                continue;
            }

            // 3. Rename rules are ordered global substitutions.
            let mut tag = original_tag.to_string();
            for (pattern, replacement) in renames {
                tag = pattern.replace_all(&tag, replacement.as_str()).into_owned();
            }
            // Capture the post-rename tag before emoji stripping and truncation
            // so flag-only tags (`🇭🇰 BGP-01`) and long provider prefixes still
            // classify into the right regional group.
            let pre_cleanup_tag = tag.clone();

            // 4. Emoji removal precedes multiplier normalisation.
            if config.strip_emoji {
                tag = strip_emoji(&tag);
            }

            // 5. Canonical multiplier notation and whitespace. Flux-original uses
            // the protocol type if cleanup leaves an empty tag.
            tag = normalise_tag(&tag);
            if tag.is_empty() {
                tag = kind.to_string();
            }

            // 6. Match jq's character-counted ellipsis truncation, then
            // disambiguate colliding remote tags in amortized O(1) (`Tag #2`, `Tag #3`).
            let pre_disambig_tag = truncate_tag(&tag, config.max_tag_length);
            tag = pre_disambig_tag.clone();
            if !seen_tags.insert(tag.clone()) {
                let base = tag.clone();
                let counter = next_suffix.entry(base.clone()).or_insert(2);
                loop {
                    disambig_probes += 1;
                    let n = *counter;
                    *counter = n.checked_add(1).ok_or(SubscriptionError::ZeroNodes)?;
                    let candidate =
                        disambiguate_tag(&base, n, config.max_tag_length).ok_or_else(|| {
                            SubscriptionError::DuplicateTag {
                                first: base.clone(),
                                second: format!(
                                    "max_tag_length={} cannot fit unique tag #{n}",
                                    config.max_tag_length
                                ),
                            }
                        })?;
                    if seen_tags.insert(candidate.clone()) {
                        tag = candidate;
                        break;
                    }
                }
            }
            object.insert("tag".to_string(), Value::String(tag));

            // 7. Group using flag emoji + pre-cleanup tag + pre-disambiguation
            // truncated tag (never matching synthetic `#N` collision suffixes).
            let groups = group_cache
                .entry((pre_cleanup_tag, pre_disambig_tag))
                .or_insert_with_key(|(pre, clean)| self.groups_for(pre, clean))
                .clone();
            refined.push(RefinedNode { outbound, groups });
        }

        if refined.is_empty() {
            return Err(SubscriptionError::ZeroNodes);
        }
        Ok((refined, disambig_probes))
    }
}

pub(super) fn strip_emoji(tag: &str) -> String {
    if tag.is_ascii() {
        return tag.to_string();
    }
    tag.chars()
        .filter(|character| {
            let scalar = u32::from(*character);
            !matches!(
                scalar,
                0x1F1E6..=0x1F1FF
                    | 0x1F300..=0x1F5FF
                    | 0x1F600..=0x1F64F
                    | 0x1F680..=0x1F6FF
                    | 0x1F700..=0x1FAFF
                    | 0x20E3
                    | 0x23F0..=0x23FA
                    | 0x2600..=0x27BF
                    | 0x2B50
                    | 0x2B55
                    | 0xFE0F
                    | 0x200D
            )
        })
        .collect()
}

fn has_multiplier_trigger(tag: &str) -> bool {
    let bytes = tag.as_bytes();
    bytes.iter().any(u8::is_ascii_digit)
        && (bytes.iter().any(|&b| matches!(b, b'$' | b'x' | b'X'))
            || tag.contains('¥')
            || tag.contains('倍'))
}

fn collapse_whitespace(tag: &str) -> String {
    let bytes = tag.as_bytes();
    let needs_collapse = bytes.first().is_some_and(u8::is_ascii_whitespace)
        || bytes.last().is_some_and(u8::is_ascii_whitespace)
        || bytes.iter().any(|&b| b.is_ascii_whitespace() && b != b' ')
        || bytes.windows(2).any(|w| w == b"  ")
        || (!tag.is_ascii() && tag.chars().any(|c| c != ' ' && c.is_whitespace()));
    if !needs_collapse {
        return tag.to_string();
    }
    tag.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn normalise_tag(tag: &str) -> String {
    if !has_multiplier_trigger(tag) {
        return collapse_whitespace(tag);
    }
    static CURRENCY: OnceLock<Regex> = OnceLock::new();
    static SUFFIX: OnceLock<Regex> = OnceLock::new();
    let currency = CURRENCY.get_or_init(|| {
        Regex::new(r"[$¥]([0-9]+(\.[0-9]+)?)[ \t]*([xX]|倍率?)?")
            .expect("constant multiplier regex is valid")
    });
    let suffix = SUFFIX.get_or_init(|| {
        Regex::new(r"([0-9]+(\.[0-9]+)?)[ \t]*(倍率?|[xX])")
            .expect("constant multiplier regex is valid")
    });
    let tag = currency.replace_all(tag, "${1}x");
    let tag = suffix.replace_all(&tag, "${1}x");
    collapse_whitespace(&tag)
}

pub(super) fn truncate_tag(tag: &str, max_length: usize) -> String {
    if tag.chars().count() <= max_length {
        return tag.to_string();
    }
    if max_length <= 3 {
        return ".".repeat(max_length);
    }
    let mut truncated = tag.chars().take(max_length - 3).collect::<String>();
    truncated.push_str("...");
    truncated
}

pub(super) fn disambiguate_tag(base: &str, index: usize, max_length: usize) -> Option<String> {
    if max_length == 0 {
        return None;
    }
    let full_suffix = format!(" #{index}");
    let full_len = full_suffix.chars().count();
    if max_length > full_len {
        let prefix: String = base.chars().take(max_length - full_len).collect();
        return Some(format!("{}{full_suffix}", prefix.trim_end()));
    }
    let compact_suffix = format!("#{index}");
    let compact_len = compact_suffix.chars().count();
    if max_length > compact_len {
        let prefix: String = base.chars().take(max_length - compact_len).collect();
        return Some(format!("{}{compact_suffix}", prefix.trim_end()));
    }
    if max_length == compact_len {
        return Some(compact_suffix);
    }
    let b36 = format_base36(index);
    (b36.len() <= max_length).then_some(b36)
}

fn format_base36(mut value: usize) -> String {
    const DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    if value == 0 {
        return "0".to_string();
    }
    let mut buf = Vec::new();
    while value > 0 {
        buf.push(DIGITS[value % 36]);
        value /= 36;
    }
    buf.reverse();
    String::from_utf8(buf).expect("ASCII base36")
}
