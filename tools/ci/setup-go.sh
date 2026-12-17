#!/bin/sh
# Resolve an official Linux amd64 Go toolchain. A freeze list may pin the exact
# version via FLUX_GO_VERSION (e.g. go1.26.11); otherwise follow the latest
# stable release from https://go.dev/dl/?mode=json.
set -eu

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    printf '%s is required to resolve the Go toolchain\n' "$1" >&2
    exit 1
  }
}

cache_root=${FLUX_GO_CACHE:-${RUNNER_TOOL_CACHE:-$HOME/.cache/flux-go}}
go_bin=""

validate_go_version() {
  case "$1" in
    go|""|"."|".."|*..*|*[!A-Za-z0-9._-]*)
      printf 'Invalid Go version: %s\n' "$1" >&2
      exit 1
      ;;
    go*) ;;
    *)
      printf 'Invalid Go version: %s\n' "$1" >&2
      exit 1
      ;;
  esac
}

validate_go_filename() {
  case "$1" in
    ""|"."|".."|*..*|*[!A-Za-z0-9._-]*)
      printf 'Invalid Go archive filename: %s\n' "$1" >&2
      exit 1
      ;;
    go*.tar.gz) ;;
    *)
      printf 'Invalid Go archive filename: %s\n' "$1" >&2
      exit 1
      ;;
  esac
}

go_matches_version() {
  bin=$1
  want=$2
  out=$("$bin" version 2>/dev/null || true)
  IFS=' ' read -r w1 w2 actual _ <<EOF
$out
EOF
  [ "$w1" = "go" ] && [ "$w2" = "version" ] && [ "$actual" = "$want" ]
}

find_local_go() {
  want=$1
  if existing=$(command -v go 2>/dev/null); then
    if go_matches_version "$existing" "$want"; then
      go_bin=$(dirname "$existing")
      return 0
    fi
  fi
  candidate="$cache_root/$want/go/bin"
  if [ -x "$candidate/go" ] && go_matches_version "$candidate/go" "$want"; then
    go_bin="$candidate"
    return 0
  fi
  return 1
}

version=""
if [ -n "${FLUX_GO_VERSION:-}" ]; then
  validate_go_version "$FLUX_GO_VERSION"
  if find_local_go "$FLUX_GO_VERSION"; then
    version="$FLUX_GO_VERSION"
  fi
fi

if [ -z "$go_bin" ]; then
  need_cmd curl
  need_cmd jq

  if [ -n "${FLUX_GO_VERSION:-}" ]; then
    url='https://go.dev/dl/?mode=json&include=all'
    meta=$(curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 30 --max-time 60 --retry 3 "$url" | jq -r --arg ver "$FLUX_GO_VERSION" '
      [.[]
        | select(.version == $ver)
        | .version as $v
        | .files[]
        | select(.os == "linux" and .arch == "amd64" and .kind == "archive")
        | "\($v)\t\(.filename)\t\(.sha256)"
      ][0] // empty')
  else
    url='https://go.dev/dl/?mode=json'
    meta=$(curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 30 --max-time 60 --retry 3 "$url" | jq -r '
      [.[]
        | select(.stable == true)
        | .version as $v
        | .files[]
        | select(.os == "linux" and .arch == "amd64" and .kind == "archive")
        | "\($v)\t\(.filename)\t\(.sha256)"
      ][0] // empty')
  fi

  if [ -z "$meta" ]; then
    if [ -n "${FLUX_GO_VERSION:-}" ]; then
      printf 'No linux-amd64 Go archive found for version %s\n' "$FLUX_GO_VERSION" >&2
    else
      printf 'No stable linux-amd64 Go archive found in %s\n' "$url" >&2
    fi
    exit 1
  fi

  tab=$(printf '\t')
  IFS=$tab read -r version filename sha256 <<EOF
$meta
EOF

  [ -n "$version" ] && [ -n "$filename" ] && [ -n "$sha256" ] || {
    printf 'Incomplete Go release metadata: %s\n' "$meta" >&2
    exit 1
  }
  validate_go_version "$version"
  validate_go_filename "$filename"

  case "$sha256" in
    *[!0-9a-fA-F]*)
      printf 'Unexpected Go archive SHA-256: %s\n' "$sha256" >&2
      exit 1
      ;;
  esac
  [ "${#sha256}" -eq 64 ] || {
    printf 'Unexpected Go archive SHA-256 length: %s\n' "$sha256" >&2
    exit 1
  }

  if ! find_local_go "$version"; then
    need_cmd sha256sum
    need_cmd tar

    install_dir="$cache_root/$version"
    go_bin="$install_dir/go/bin"
    mkdir -p "$cache_root"
    tmp_tar="$cache_root/$filename.partial.$$"
    tmp_dir="$cache_root/$version.tmp.$$"
    cleanup() {
      rm -f "$tmp_tar"
      rm -rf "$tmp_dir"
    }
    trap cleanup EXIT HUP INT TERM

    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 30 --max-time 600 --retry 3 -o "$tmp_tar" "https://go.dev/dl/$filename"
    printf '%s  %s\n' "$sha256" "$tmp_tar" | sha256sum -c -
    if ! tar -tzf "$tmp_tar" | awk 'index($0, "go/") != 1 || /(^|\/)\.\.(\/|$)/ { exit 1 } END { if (NR == 0) exit 1 }'; then
      printf 'Unexpected member path in Go archive %s\n' "$filename" >&2
      exit 1
    fi
    if tar -tvzf "$tmp_tar" | grep -Eq '^[^-d]'; then
      printf 'Unexpected non-regular member in Go archive %s\n' "$filename" >&2
      exit 1
    fi
    mkdir -p "$tmp_dir"
    tar --no-same-owner --no-same-permissions -xzf "$tmp_tar" -C "$tmp_dir"
    test -x "$tmp_dir/go/bin/go"
    rm -rf "$install_dir"
    mv "$tmp_dir" "$install_dir"
    rm -f "$tmp_tar"
    trap - EXIT HUP INT TERM
  fi
fi

test -x "$go_bin/go"
if ! go_matches_version "$go_bin/go" "$version"; then
  printf 'Resolved Go binary at %s does not match %s\n' "$go_bin/go" "$version" >&2
  exit 1
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  printf 'go-bin=%s\n' "$go_bin" >> "$GITHUB_OUTPUT"
  printf 'go-version=%s\n' "$version" >> "$GITHUB_OUTPUT"
fi
printf 'Go: %s\n' "$version"
