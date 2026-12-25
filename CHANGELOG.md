# Changelog

All notable changes to seaworthy are recorded here. Versions follow [semver](https://semver.org): public interfaces
and on-disk formats change only in a new major version.

## Unreleased (to be 1.1.0)

A minor version: no public interface is removed and no on-disk format changes. FIPS builds have one step to
take, and one strict policy admits more than it did; both are below.

- **FIPS builds move to AWS-LC FIPS 4.3.0, and must move in one step.** The FIPS allowlist holds
  `aws-lc-fips-sys` 0.14.6 (AWS-LC FIPS 4.3.0) and `aws-lc-rs` 1.20.0, and no older release. If your
  build enables `seaworthy-crypto/fips`, or your `seaworthy.toml` names a `fips-module`, then in the
  same change that takes this version:
  1. `cargo update -p aws-lc-fips-sys --precise 0.14.6`, then
     `cargo update -p aws-lc-rs --precise 1.20.0`;
  2. set `fips-module = "0.14.6"`.

  Otherwise the build, `seaworthy verify` or the lockfile check stops with an error that names the
  listed release. Builds without `fips` need `aws-lc-rs` 1.20.0 or later. Signatures, manifests and
  archives are unchanged: older and newer versions read each other's.
- A FIPS build refuses more environment variables that change how the module is compiled: `CPPFLAGS`
  (cc-rs passes it on since 1.12), `LDFLAGS`, and what Clang, GCC, MSVC, NASM, Go and Perl read by
  themselves (`CPATH`, `CCC_OVERRIDE_OPTIONS`, `CL` and others). [docs/fips.md](docs/fips.md) has the
  list. Unset the variable, or acknowledge it in `SEAWORTHY_FIPS_MODULE_BUILD_ACK`.
- The FIPS status texts are current: NIST validated AWS-LC FIPS 4.0.0 (certificates #5595 and
  #5596), and the linked 4.3.0 is from its update stream, not itself on a certificate.
- **Behavior change: `AlgorithmPolicy::CERTIFIED_ONLY` (`Posture::CertifiedOnly`) admits ML-DSA-87.**
  It admits what a CMVP certificate valid today lists, and since November 19, 2026 certificates #5595
  and #5596 (AWS-LC 4 4.0.0) list ML-DSA-87. A deployment that installs this policy to keep ML-DSA
  out must now name its algorithms instead (`SignatureSet`). `fips_policy::Module` gains `AwsLc4`,
  the validated version's record, beside the linked version's.
- **`seaworthy-cbom`**, a new crate: crypto-use records. A cryptography facade's macros write, at
  compile time and into sections of their own, what each use of the facade is for, what it
  protects, the key it runs under and why it must exist, beside the facade's header (its backend,
  module, algorithms and operations). The crate holds the format (`seaworthy-cbom:1`: magic
  `CBOM`, format major 1), its `const fn` encoder and record macros (`#![no_std]`, no
  dependencies), a fail-closed decoder, a reader for ELF, PE, Mach-O and wasm files that runs
  nothing, and the CycloneDX 1.7 mapping. `scripts/cbom-conformance.sh` proves the records through
  each linker; CI runs it on Linux, Windows and macOS.
- **SBOMs are CycloneDX 1.7** (were 1.6) and carry each binary's cryptography: `package` reads the
  records from every binary of an artifact into its `<artifact>.cdx.json` (uses, keys, algorithms,
  protocols, the module, and each binary's `seaworthy:crypto-scope`), and refuses malformed records
  and any use of the `test` purpose. Every binary's file component gains `seaworthy:crypto-scope`
  (`none` without records). `[defaults] crypto-declarations` names a reviewed file of third-party
  crates' cryptography (`seaworthy-crypto-declarations:1`), written as lower-confidence assets.
  Binaries of one artifact that describe a use differently (a FIPS core beside a standard build's
  helper) each get their own asset (`use:<path>@<install path>`), not a refusal.
- **`desktop.folder-verbs`**: entries in the menu file managers show for a folder ("Scan with Acme"),
  registered by the MSI (Explorer: folders, drives and an open folder's background) and the Linux
  packages (a KDE service menu). [docs/packaging.md](docs/packaging.md#folder-verbs) has the details.

## 1.0.0 (2026-12-11)

The first published release: `seaworthy`, `seaworthy-crypto`, `seaworthy-formats`, `seaworthy-fsguard`,
`seaworthy-launcher`, `seaworthy-levels`, `seaworthy-service` and `seaworthy-updater`, versioned in lockstep.
