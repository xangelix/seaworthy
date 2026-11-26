#!/usr/bin/env bash
# Install a pinned release binary of a CI tool, verified against the SHA-256
# recorded below before anything is unpacked.
#
#   scripts/ci/install-tool.sh <tool> [<tool>...]
#   scripts/ci/install-tool.sh --list
#
# Tools: cargo-deny, cargo-fuzz, actionlint, zizmor, shellcheck.
#
# The binaries land in $SEAWORTHY_TOOLS_DIR (default: $RUNNER_TEMP/seaworthy-tools
# on GitHub Actions, target/tools elsewhere). On GitHub Actions the directory
# is appended to $GITHUB_PATH, so later steps find the tools by name. A tool
# already there is kept only when its own SHA-256 is the pinned binary's
# (the directory may be a cache: a swapped binary is fetched again), and a
# freshly unpacked one must match that pin too.
#
# Why not `cargo install` or a third-party installer action: a release binary
# whose digest is pinned in this file is the same bytes on every run, needs
# no compiler, and trusts nothing beyond the tool's own published release.
#
# Bumping a tool: change its version, URLs and digests together. Take each
# archive digest from the release's published checksum (a `.sha256` file, a
# checksums list, or the asset digest GitHub shows on the release page),
# download the asset, and check that `sha256sum` agrees; then pin the
# SHA-256 of the binary inside it (sha256sum of the unpacked member).
#
# Exit status: 0 = installed, 1 = download or verification failure,
# 2 = usage error or unsupported platform.
set -euo pipefail

die() { echo "install-tool: $1" >&2; exit "${2:-1}"; }

# ---- pins ------------------------------------------------------------------
# One line per tool and platform:
#   <tool> <platform> <version> <archive sha256> <url> <path of the binary inside the archive> <binary sha256>

PINS="
cargo-deny x86_64-linux 0.22.1 13f7e825e9cb811c2f8de63f29b0f45851dfb53004029f0f2501af524728364d https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.1/cargo-deny-0.22.1-x86_64-unknown-linux-musl.tar.gz cargo-deny-0.22.1-x86_64-unknown-linux-musl/cargo-deny 322e3f2f93a7e5087933246fab48ed287cc4539a43f4087f11843c722b1bd4df
cargo-deny aarch64-linux 0.22.1 0bac0838a1653ce693e4602b8634d15ca179edd2198e438af9c35ab1c551d509 https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.1/cargo-deny-0.22.1-aarch64-unknown-linux-musl.tar.gz cargo-deny-0.22.1-aarch64-unknown-linux-musl/cargo-deny ee8a62c13d8c44f3a740bc017ec69a56bcac22ae0de719d8ae79c8e9657be642
cargo-fuzz x86_64-linux 0.13.2 b5b704018b63e0f151c17a057ac53b5111e1db545d1b9f72fee79f08a545931c https://github.com/rust-fuzz/cargo-fuzz/releases/download/0.13.2/cargo-fuzz-0.13.2-x86_64-unknown-linux-musl.tar.gz cargo-fuzz f87d63fc80e4f897a32ead5df85bd67665afb6a63ed92bb0d2b0473e15295eba
actionlint x86_64-linux 1.7.12 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz actionlint c872d6db8c6bf83a8eaa704fc93999f027d55dffbc63b8a6abdccb47df5f4cd4
actionlint aarch64-linux 1.7.12 325e971b6ba9bfa504672e29be93c24981eeb1c07576d730e9f7c8805afff0c6 https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_arm64.tar.gz actionlint ac0323433c2853ec3fb978c611430c5b3dc5d43c58d1a1ec031b00ab572beb60
zizmor x86_64-linux 1.33.1 3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43 https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-x86_64-unknown-linux-gnu.tar.gz zizmor 14970ef52920b926a53cd858ca98dced1c85c5b06415cc8a9298a641a41cb772
zizmor aarch64-linux 1.33.1 aa487c792a7cbbe86e4f8dccd3b66de33b3b51813c090aaa0842d7ea08a3fc35 https://github.com/zizmorcore/zizmor/releases/download/v1.33.1/zizmor-aarch64-unknown-linux-gnu.tar.gz zizmor 9e28bef1be594d183839b699524fbc77ecf7fc743dbcccd7f98d0b7a33b2674f
shellcheck x86_64-linux 0.11.0 b7af85e41cc99489dcc21d66c6d5f3685138f06d34651e6d34b42ec6d54fe6f6 https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.gz shellcheck-v0.11.0/shellcheck 4da528ddb3a4d1b7b24a59d4e16eb2f5fd960f4bd9a3708a15baddbdf1d5a55b
shellcheck aarch64-linux 0.11.0 68a8133197a50beb8803f8d42f9908d1af1c5540d4bb05fdfca8c1fa47decefc https://github.com/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.aarch64.tar.gz shellcheck-v0.11.0/shellcheck 127f13925eadd52c341bca0ebaf9ab0dbd78c6468f30a8f262a528bf8de47546
"

# ---- helpers ---------------------------------------------------------------

platform() {
    local os arch
    os="$(uname -s)"
    arch="$(uname -m)"
    case "$arch" in
        x86_64 | amd64) arch=x86_64 ;;
        aarch64 | arm64) arch=aarch64 ;;
    esac
    case "$os" in
        Linux) echo "$arch-linux" ;;
        *) echo "$arch-$os" ;;
    esac
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

install_one() {
    local tool="$1" plat line version sha url member binary dest tmp archive got
    plat="$(platform)"
    line="$(printf '%s\n' "$PINS" | awk -v t="$tool" -v p="$plat" '$1 == t && $2 == p')"
    if [ -z "$line" ]; then
        if printf '%s\n' "$PINS" | awk -v t="$tool" '$1 == t { found = 1 } END { exit !found }'; then
            die "no pinned $tool build for $plat; install it with your package manager" 2
        fi
        die "unknown tool '$tool' (scripts/ci/install-tool.sh --list)" 2
    fi
    read -r _ _ version sha url member binary <<<"$line"
    [[ "$binary" =~ ^[0-9a-f]{64}$ ]] || die "$tool: no binary SHA-256 pinned" 2
    dest="$TOOLS_DIR/$tool"

    if [ -x "$dest" ] && [ ! -L "$dest" ] && [ "$(sha256_of "$dest")" = "$binary" ]; then
        echo "install-tool: $tool $version already in $TOOLS_DIR (sha256 verified)" >&2
        return 0
    fi

    tmp="$SCRATCH/$tool"
    mkdir "$tmp"
    archive="$tmp/archive.tar.gz"
    echo "install-tool: downloading $tool $version" >&2
    # https only (redirects too), bounded in time and size; the pin decides.
    curl --proto '=https' --tlsv1.2 --fail --silent --show-error --location \
        --retry 3 --retry-delay 2 --connect-timeout 30 --max-time 600 \
        --max-filesize $((64 * 1024 * 1024)) --output "$archive" "$url" \
        || die "download failed: $url"
    got="$(sha256_of "$archive")"
    if [ "$got" != "$sha" ]; then
        die "$tool $version: SHA-256 mismatch (expected $sha, got $got); refusing to install"
    fi
    mkdir "$tmp/unpacked"
    tar -xzf "$archive" -C "$tmp/unpacked" "$member" || die "$tool: '$member' not found in the archive"
    got="$(sha256_of "$tmp/unpacked/$member")"
    if [ "$got" != "$binary" ]; then
        die "$tool $version: the unpacked binary's SHA-256 is $got, not the pinned $binary; refusing to install"
    fi
    mkdir -p "$TOOLS_DIR"
    rm -f "$dest"
    install -m 0755 "$tmp/unpacked/$member" "$dest"
    echo "install-tool: $tool $version -> $dest (sha256 verified)" >&2
}

# ---- main ------------------------------------------------------------------

[ "$#" -gt 0 ] || die "usage: scripts/ci/install-tool.sh <tool>... | --list" 2

if [ "$1" = "--list" ]; then
    printf '%s\n' "$PINS" | awk 'NF { print $1, $3, $2 }'
    exit 0
fi

if [ -n "${SEAWORTHY_TOOLS_DIR:-}" ]; then
    TOOLS_DIR="$SEAWORTHY_TOOLS_DIR"
elif [ -n "${RUNNER_TEMP:-}" ]; then
    TOOLS_DIR="$RUNNER_TEMP/seaworthy-tools"
else
    TOOLS_DIR="$(git rev-parse --show-toplevel)/target/tools"
fi

SCRATCH="$(mktemp -d)"
trap 'rm -rf "$SCRATCH"' EXIT

for tool in "$@"; do
    install_one "$tool"
done

if [ -n "${GITHUB_PATH:-}" ]; then
    echo "$TOOLS_DIR" >>"$GITHUB_PATH"
fi
