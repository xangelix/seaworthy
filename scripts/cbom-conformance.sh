#!/usr/bin/env bash
# scripts/cbom-conformance.sh — seaworthy-cbom's records through real
# linkers: build the fixture program (crates/seaworthy-cbom/conformance)
# for every target this machine can build, in each profile, and check, on
# the built files, that:
#
#   - every use linked code refers to is listed (one on a branch the
#     program never takes included): a missing one would under-report;
#   - no use of a crate the program lists but never names is listed;
#   - the facade's header and the program's binding are there;
#   - the reader reports the scope the target and profile give, and where
#     that scope is `linked`, nothing else is listed.
#
#   scripts/cbom-conformance.sh
#
# Targets and what they must give (`seaworthy-cbom`'s README, "Scope"):
#
#   the host's own target, with its own linker (what CI runs on each OS):
#     x86_64-unknown-linux-gnu  rust-lld and GNU ld; dev, release, thin and
#                               fat LTO, stripped (cargo's strip, then
#                               `strip --strip-all`): linked
#     *-pc-windows-msvc         link.exe: dev and release compiled, thin
#                               LTO linked
#     *-apple-darwin            Apple's linker: dev, release and thin LTO
#                               linked
#   from a Linux host, when the toolchain has the target and the linker is
#   here:
#     x86_64-pc-windows-msvc    lld-link through cargo-xwin: as link.exe
#     x86_64-pc-windows-gnu     MinGW's GNU ld: dev and release compiled,
#                               thin LTO linked; and the named-header
#                               rule's negative case: a facade with the
#                               anonymous `header!` must be refused
#     aarch64-apple-darwin      ld64.lld against stub libraries (no Apple
#                               SDK): dev, release and thin LTO linked
#   on any host with the target:
#     wasm32-unknown-unknown    wasm-ld: dev, release and thin LTO compiled
#
# The host's own target is required: a skip there (a missing GNU ld or
# strip) fails the run under SEAWORTHY_CBOM_CONFORMANCE_REQUIRED=1 (CI). A
# cross target whose standard library the toolchain lacks (`rustup target
# list --installed`; this script never installs one), or whose linker is
# missing, is skipped with a note. RUSTUP_TOOLCHAIN chooses another
# installed toolchain (one with more targets).
#
# Requirements: bash 3.2 or newer (macOS's /bin/bash: no bash 4 features),
# rustup and cargo, git. Optional: binutils' strip and
# GNU ld (Linux), cargo-xwin with a populated cache, x86_64-w64-mingw32-gcc.
# Builds go to ${CARGO_TARGET_DIR:-target}/cbom-conformance.
set -euo pipefail
export PATH="$HOME/.cargo/bin:$PATH"

cd "$(git rev-parse --show-toplevel)"
fixture=crates/seaworthy-cbom/conformance
root="${CARGO_TARGET_DIR:-$PWD/target}/cbom-conformance"
required="${SEAWORTHY_CBOM_CONFORMANCE_REQUIRED:-0}"
mkdir -p "$root"

# Carriage returns stripped: Windows' tools end their lines with them.
installed="$(rustup target list --installed | tr -d '\r')"
sysroot="$(rustc --print sysroot | tr -d '\r')"
host="$(rustc -vV | tr -d '\r' | sed -n 's/^host: //p')"
failures=0
skips=0

skip() {
    echo "SKIPPED: $*" >&2
    skips=$((skips + 1))
    if [ "$required" = 1 ]; then
        echo "FAIL: SEAWORTHY_CBOM_CONFORMANCE_REQUIRED=1 and a target was skipped" >&2
        failures=$((failures + 1))
    fi
}

has_target() { grep -qx "$1" <<<"$installed"; }

# The checker, for the host.
cargo build --quiet --locked --manifest-path "$fixture/Cargo.toml" -p cbom-check \
    --target-dir "$root/check"
check="$root/check/debug/cbom-check"

# build <label> <target> <profile> <cargo…>: builds the program, prints its
# path. `features=<list>` before it adds cargo features. (No arrays: macOS's
# bash 3.2 calls an empty "${a[@]}" unbound under `set -u`.)
build() {
    local label=$1 target=$2 profile=$3
    shift 3
    "$@" build --quiet --locked --manifest-path "$fixture/Cargo.toml" -p acme-app \
        --target "$target" --profile "$profile" --target-dir "$root/$label" \
        ${features:+--features "$features"} >&2
    local dir=$profile
    [ "$profile" = dev ] && dir=debug
    local out="$root/$label/$target/$dir/acme-app"
    case "$target" in
        *windows*) out="$out.exe" ;;
        wasm32*) out="$out.wasm" ;;
    esac
    echo "$out"
}

# expect <binary> <linked|compiled> <lto on|off>
expect() {
    if ! "$check" "$1" "$2" "$3"; then
        failures=$((failures + 1))
    fi
}

# expect_refused <binary> <message>: the reader must refuse the binary, with
# <message> in its refusal (a negative case).
expect_refused() {
    local out
    if out="$("$check" "$1" linked off 2>&1)"; then
        echo "FAIL $1: the reader accepted a binary it must refuse"
        failures=$((failures + 1))
    elif grep -qF -- "$2" <<<"$out"; then
        echo "ok   $1: refused as it must be ($2)"
    else
        echo "FAIL $1: refused, but not for the expected reason:"
        echo "$out"
        failures=$((failures + 1))
    fi
}

lto_of() { case "$1" in thin | fat | stripped) echo on ;; *) echo off ;; esac; }

# The host's own target, with its own linker: what CI proves on each of
# Linux (rust-lld and GNU ld), Windows (Microsoft's link.exe) and macOS
# (Apple's linker).
case "$host" in
    x86_64-unknown-linux-gnu)
        for profile in dev release thin fat stripped; do
            bin="$(CARGO_ENCODED_RUSTFLAGS='' build "linux-lld-$profile" "$host" "$profile" cargo)"
            expect "$bin" linked "$(lto_of "$profile")"
        done
        if command -v strip >/dev/null; then
            cp "$root/linux-lld-release/$host/release/acme-app" "$root/stripped-all"
            strip --strip-all "$root/stripped-all"
            expect "$root/stripped-all" linked off
        else
            skip "binutils' strip (strip --strip-all over a release build)"
        fi
        if command -v ld.bfd >/dev/null; then
            for profile in dev release; do
                bin="$(CARGO_ENCODED_RUSTFLAGS='-Clinker-features=-lld' build "linux-bfd-$profile" "$host" "$profile" cargo)"
                expect "$bin" linked off
            done
        else
            skip "GNU ld (ld.bfd) for $host"
        fi
        ;;
    *-pc-windows-msvc)
        for profile in dev release thin; do
            bin="$(CARGO_ENCODED_RUSTFLAGS='' build "msvc-native-$profile" "$host" "$profile" cargo)"
            if [ "$(lto_of "$profile")" = on ]; then expect "$bin" linked on; else expect "$bin" compiled off; fi
        done
        ;;
    *-apple-darwin)
        for profile in dev release thin; do
            bin="$(CARGO_ENCODED_RUSTFLAGS='' build "macos-native-$profile" "$host" "$profile" cargo)"
            expect "$bin" linked "$(lto_of "$profile")"
        done
        ;;
    *)
        skip "the host $host: no expectations for its linker"
        ;;
esac

# The cross builds below run from a Linux host; skipping one is a note,
# never a failure (CI proves each on its own host).
cross_skip() { echo "SKIPPED (cross): $*" >&2; }

# Windows, MSVC: lld-link through cargo-xwin.
if [ "$host" != x86_64-unknown-linux-gnu ]; then
    :
elif ! has_target x86_64-pc-windows-msvc; then
    cross_skip "x86_64-pc-windows-msvc: the toolchain lacks the target"
elif ! command -v cargo-xwin >/dev/null; then
    cross_skip "x86_64-pc-windows-msvc: no cargo-xwin"
else
    for profile in dev release thin; do
        lto="$(lto_of "$profile")"
        bin="$(CARGO_ENCODED_RUSTFLAGS='' build "msvc-$profile" x86_64-pc-windows-msvc "$profile" cargo xwin)"
        if [ "$lto" = on ]; then expect "$bin" linked on; else expect "$bin" compiled off; fi
    done
fi

# Windows, GNU: MinGW's GNU ld.
if [ "$host" != x86_64-unknown-linux-gnu ]; then
    :
elif ! has_target x86_64-pc-windows-gnu; then
    cross_skip "x86_64-pc-windows-gnu: the toolchain lacks the target"
elif ! command -v x86_64-w64-mingw32-gcc >/dev/null; then
    cross_skip "x86_64-pc-windows-gnu: no x86_64-w64-mingw32-gcc"
else
    # The named-header rule's negative case first: a facade with the
    # anonymous `header!`, whose header no use refers to, loses it under
    # MinGW's GNU ld, and the reader must refuse the program's uses.
    bin="$(features=acme-crypto/anonymous-header CARGO_ENCODED_RUSTFLAGS='' build "gnu-anonymous-release" x86_64-pc-windows-gnu release cargo)"
    expect_refused "$bin" "whose header is not in the binary"
    for profile in dev release thin; do
        lto="$(lto_of "$profile")"
        bin="$(CARGO_ENCODED_RUSTFLAGS='' build "gnu-$profile" x86_64-pc-windows-gnu "$profile" cargo)"
        if [ "$lto" = on ]; then expect "$bin" linked on; else expect "$bin" compiled off; fi
    done
fi

# macOS: ld64.lld against stub libraries, without the Apple SDK.
if [ "$host" != x86_64-unknown-linux-gnu ]; then
    :
elif ! has_target aarch64-apple-darwin; then
    cross_skip "aarch64-apple-darwin: the toolchain lacks the target"
else
    lld="$sysroot/lib/rustlib/$host/bin/rust-lld"
    stubs="$root/macos-stubs"
    mkdir -p "$stubs"
    for lib in System c m iconv objc; do
        cat >"$stubs/lib$lib.tbd" <<EOF
--- !tapi-tbd
tbd-version:     4
targets:         [ arm64-macos, x86_64-macos ]
install-name:    '/usr/lib/lib$lib.dylib'
current-version: 1.0.0
...
EOF
    done
    flags="-Clinker=$lld"$'\x1f'"-Clinker-flavor=ld64.lld"$'\x1f'"-Clink-arg=-L$stubs"$'\x1f'"-Clink-arg=-undefined"$'\x1f'"-Clink-arg=dynamic_lookup"
    for profile in dev release thin; do
        bin="$(CARGO_ENCODED_RUSTFLAGS="$flags" build "macos-$profile" aarch64-apple-darwin "$profile" cargo)"
        expect "$bin" linked "$(lto_of "$profile")"
    done
fi

# wasm: custom sections, which no linker collects.
if ! has_target wasm32-unknown-unknown; then
    cross_skip "wasm32-unknown-unknown: the toolchain lacks the target"
else
    for profile in dev release thin; do
        bin="$(CARGO_ENCODED_RUSTFLAGS='' build "wasm-$profile" wasm32-unknown-unknown "$profile" cargo)"
        expect "$bin" compiled "$(lto_of "$profile")"
    done
fi

echo "cbom-conformance: $failures failure(s), $skips skip(s)"
[ "$failures" = 0 ]
