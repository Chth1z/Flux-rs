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

find_local_go() {
  want=$1
  if existing=$(command -v go 2>/dev/null); then
    case "$("$existing" version 2>/dev/null || true)" in
      "go version $want "*)
        go_bin=$(dirname "$existing")
        return 0
        ;;
    esac
  fi
  candidate="$cache_root/$want/go/bin"
  if [ -x "$candidate/go" ]; then
    case "$("$candidate/go" version 2>/dev/null || true)" in
      "go version $want "*)
        go_bin="$candidate"
        return 0
        ;;
    esac
  fi
  return 1
}

version=""
if [ -n "${FLUX_GO_VERSION:-}" ]; then
  case "$FLUX_GO_VERSION" in
    */*|*..*)
      printf 'Invalid FLUX_GO_VERSION: %s\n' "$FLUX_GO_VERSION" >&2
      exit 1
      ;;
  esac
  if find_local_go "$FLUX_GO_VERSION"; then
    version="$FLUX_GO_VERSION"
  fi
fi

if [ -z "$go_bin" ]; then
  need_cmd curl
  need_cmd jq

  if [ -n "${FLUX_GO_VERSION:-}" ]; then
    url='https://go.dev/dl/?mode=json&include=all'
    meta=$(curl -fsSL --retry 3 "$url" | jq -r --arg ver "$FLUX_GO_VERSION" '
      [.[]
        | select(.version == $ver)
        | .version as $v
        | .files[]
        | select(.os == "linux" and .arch == "amd64" and .kind == "archive")
        | "\($v)\t\(.filename)\t\(.sha256)"
      ][0] // empty')
  else
    url='https://go.dev/dl/?mode=json'
    meta=$(curl -fsSL --retry 3 "$url" | jq -r '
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
    trap cleanup EXIT

    curl -fsSL --retry 3 -o "$tmp_tar" "https://go.dev/dl/$filename"
    printf '%s  %s\n' "$sha256" "$tmp_tar" | sha256sum -c -
    mkdir -p "$tmp_dir"
    tar -xzf "$tmp_tar" -C "$tmp_dir"
    test -x "$tmp_dir/go/bin/go"
    rm -rf "$install_dir"
    mv "$tmp_dir" "$install_dir"
    rm -f "$tmp_tar"
    trap - EXIT
  fi
fi

test -x "$go_bin/go"
case "$("$go_bin/go" version)" in
  "go version $version "*) ;;
  *)
    printf 'Resolved Go binary at %s does not match %s\n' "$go_bin/go" "$version" >&2
    exit 1
    ;;
esac

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  printf 'go-bin=%s\n' "$go_bin" >> "$GITHUB_OUTPUT"
  printf 'go-version=%s\n' "$version" >> "$GITHUB_OUTPUT"
fi
printf 'Go: %s\n' "$version"
