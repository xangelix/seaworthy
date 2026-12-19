# seaworthy-cbom

*A reason beside every use of cryptography, carried by the binary, read without running it.*

A program routes its cryptography through a **facade** crate. Each of the facade's cryptographic
entry points takes a **use**: a constant, defined once with the facade's macro, saying what the
operation is for, what it protects, which key it runs under and why it must exist. The macro
writes the use into a small record in the binary; the facade writes a **header** (its backend,
module and certificate, its algorithms and operations, each operation's FIPS status in this
build). A reader takes the records from the built file, on any target, and writes them into a
CycloneDX document as its cryptography bill of materials (CBOM).

This crate is that format, and its one implementation:

| Part | Feature | What |
| --- | --- | --- |
| Vocabulary | always | `Purpose`, `KeyForm`, `CertificateStatus`, `Primitive`, `Mode`, `Padding`, `ProtocolType`, `CryptoFunctions`, `FipsFlags`, the field `tag`s |
| Encoder | always | `Header`, `Use`, `Binding` (and `Facade`, `Module`, `Algorithm`, `CipherSuite`, `Operation`): `const fn` builders, `encoded_len()` and `encode::<N>()` in `const` items, `try_` forms for run time |
| Macros | always | `use_record!`, `header!`, `binding!`, `site!`: each record in its target's section |
| Decoder | `alloc` | `decode::decode_section`, `decode::Cbom` (a binary's records checked against each other) |
| Reader | `read` | `read::read_binary`: the records of an ELF, PE, Mach-O or wasm file, and their `Scope` |
| Mapping | `cyclonedx` | `cyclonedx::Assets`: the records as CycloneDX 1.7 `cryptographic-asset` components |

The default build is `#![no_std]` with **no dependencies**, so a FIPS facade's build graph gains
no proc macro and no other crate. `read` adds `object` (read-side features only); `cyclonedx`
adds `serde_json`. The crate forbids unsafe code; its parsers deny indexing and unchecked
arithmetic and are fuzzed (`fuzz/`, target `cbom_records`).

## A facade on this crate

```rust,ignore
use core::marker::PhantomData;

#[doc(hidden)]
pub use seaworthy_cbom as __cbom;

pub trait Op { const ID: &'static str; }
pub struct HmacSha256;
impl Op for HmacSha256 { const ID: &'static str = "hmac.sha256"; }

// The header, `#[used]`; the named form also gives its reference.
seaworthy_cbom::header!(pub static HEADER = seaworthy_cbom::Header::new(
    seaworthy_cbom::Facade::new("acme-crypto", env!("CARGO_PKG_VERSION"))
        .with_backend("aws-lc-rs", "1.19.0")
        .with_uses_on_every_entry_point(),
    ALGORITHMS,
    OPERATIONS,
));

/// A use. It holds its record and the header, so the linker keeps both
/// exactly when linked code refers to the use.
pub struct CryptoUse<O: Op> {
    record: Option<&'static [u8]>,
    header: &'static Option<&'static [u8]>,
    _op: PhantomData<fn() -> O>,
}

#[macro_export]
macro_rules! crypto_use {
    ($vis:vis $name:ident : $op:ty, $purpose:ident, $protects:literal, $key:expr, $reason:literal) => {
        $vis static $name: $crate::CryptoUse<$op> = $crate::CryptoUse::__new(
            $crate::__cbom::use_record!($name, $crate::__cbom::Use::new(
                $crate::__cbom::site!($name), "acme-crypto", <$op as $crate::Op>::ID,
                $crate::__cbom::Purpose::$purpose, $protects, $key, $reason,
            )),
            &$crate::HEADER,
        );
    };
}

// Every cryptographic entry point takes its operation's use.
pub fn hmac_sha256(u: &'static CryptoUse<HmacSha256>, key: &[u8], msg: &[u8]) -> Tag {
    core::hint::black_box(u); // keeps the reference, and so the record, linked
    // …
}
```

A crate defining a use:

```rust,ignore
#![forbid(unsafe_code)] // allowed: the section attribute is the macro's

acme_crypto::crypto_use!(pub(crate) SESSION_TOKEN_MAC: acme_crypto::HmacSha256, Integrity,
    "session tokens", seaworthy_cbom::Key::Inventory("feature/acme/session-signing"),
    "binds a session to its user; a forged token would be a login");

let tag = acme_crypto::hmac_sha256(&SESSION_TOKEN_MAC, key, token);
```

An application binding a library's key slot: `seaworthy_cbom::binding!("acme_auth::crypto_uses::OPERATOR_KEY", "feature/acme/operator-key");`.

### The facade's rules

A facade built on this crate must:

1. **define its header with the named form**, once: `header!(pub static HEADER = Header::new(…))`;
2. **hold `&HEADER` in every use**, beside the use's own record (the `CryptoUse` above), so the
   linker keeps the header whenever it keeps a use: a linker that honours no `#[used]` across
   object files (MinGW's GNU ld, for every `*-windows-gnu` target) otherwise drops a header whose
   section nothing refers to, and the reader then refuses the binary's uses;
3. **pass the use through `core::hint::black_box`** at every cryptographic entry point, so the
   reference that keeps the use's record survives optimization.

The anonymous `header!(…)` is for a header no use belongs to; a facade's header is never one. The
conformance script holds the rule: on `x86_64-pc-windows-gnu`, a facade with the anonymous form
must be refused.

A description that breaks a rule of the format fails the build, with the rule as the message
(`evaluation panicked: seaworthy-cbom: a crypto use needs a reason`). The repository's conformance
fixture (`crates/seaworthy-cbom/conformance`) is a complete facade, library and program.

## The format (`seaworthy-cbom:1`)

**Frame.** Little-endian. A section holds records one after another; zero bytes between records
are a linker's padding and are skipped; anything else that is not a record's magic is an error.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `CBOM` (`43 42 4f 4d`) |
| 4 | 1 | format major: `1`. A reader refuses a major it does not know |
| 5 | 1 | kind: `1` facade, `2` algorithm, `3` operation, `4` use, `5` binding. A reader refuses a kind it does not know |
| 6 | 2 | the record's length, frame included (8 to 65 535) |
| 8 | … | fields: a tag (1 byte), a length (2 bytes), a value |

**Fields.** A tag means one thing in every kind. A reader skips a tag it does not know (and a
known tag in a kind that does not define it), so an addition is a new tag, never a new major. A
repeated tag is a list; any other tag appears at most once. The encoder writes fields in the
order of the tables below.

| Value | Encoding |
| --- | --- |
| text | UTF-8, 1 or more bytes, no control character (U+0000 to U+001F, U+007F): every text is one line |
| u8, u16, u32 | 1, 2, 4 bytes, little-endian, exactly |
| flag | u8: `0` or `1` |
| code | u8: the value's position in its list below, from 0 |
| date | text, `YYYY-MM-DD` |
| cipher suite | a sequence of texts, each a u16 length and its bytes: the suite's name, its IANA identifier (`0x13,0x02`), then one or more algorithm ids |

| Kind | Tag: field (encoding) — **required** |
| --- | --- |
| `1` facade | **`01` name**, **`02` version**, `03` enabled feature (text, a list); `04` backend crate, `05` its version (with `04`), `06` its library (with `04`); `07` module name, `08` its version (with `07`), `09` FIPS build (flag; absent: `0`), `0A` certificate status (code; absent: unknown), `0B` certificate number, `0C` date of the status statement (date), `0D` where it is published, **`0E` every cryptographic entry point takes a use (flag)**, `0F` the module's symbol prefix, `50` a level the module's validated certificate states (text, CycloneDX's `certificationLevel` spelling but `none` and `unknown`: `fips140-3-l1` … `cc-eal7+`, `other`; a list; only with the status validated); `08`–`0D`, `0F` and `50` only with `07` |
| `2` algorithm | **`01` facade**, **`10` id** (unique in the facade), **`11` name**; exactly one of `12` CycloneDX primitive (text, CycloneDX's spelling) and `1A` protocol type (text, CycloneDX 1.7's spelling); `13` parameter set, `14` mode, `15` padding (CycloneDX's spellings), `16` curve, `17` OID, `18` classical security level in bits (u16), `19` NIST quantum security level (u8, 0 to 6); a protocol's `1B` version (a list), `1C` cipher suite (a list), `1D` key-exchange group's algorithm id (a list, in preference order), `1E` certificate signature algorithm (a list) |
| `3` operation | **`01` facade**, **`20` id** (unique in the facade), **`21` an algorithm id it may run (a list, at least one)**, **`22` crypto functions (u16: bit *n* is CycloneDX's *n*-th `cryptoFunctions` value)**, **`23` FIPS flags (u8: bit 0 approved by the module's indicator, bit 1 listed on a validated certificate, bit 2 refused in this build)**, `24` a condition of the approval, `25` the key-use policy it applies |
| `4` use | **`01` facade**, **`20` operation**, **`30` crate** (its package name), **`31` its version**, **`32` the use's path** (`<crate>::<module>::<NAME>`, its id), **`33` purpose (code)**, **`34` the purpose's name** (a reader that does not know the code still reads it; a known code must carry its own name), **`35` protects** (at most 120 bytes), **`36` key form (code)**, `37` the key's text (required for every form but `none` and `ephemeral`, and absent for those: an inventory id, a slot's path, a data class, a use's path), `38` the path of the use that seals a data key (required for `data` and absent otherwise), **`39` reason** (at most 400 bytes), `3A` the specification that fixes the algorithm, **`3B` file**, **`3C` line (u32)**, **`3D` column (u32)** |
| `5` binding | **`3B` file**, **`3C` line (u32)**, **`40` slot's path**, **`41` key id**, **`42` the binding crate** |

| List | Codes, from 0 |
| --- | --- |
| purpose (`33`) | confidentiality, integrity, signature, authentication, key-establishment, key-derivation, password-storage, secret-digest, secret-generation, identifier, transport, interoperability, test |
| key form (`36`) | none, ephemeral, inventory, slot, data, derived |
| certificate status (`0A`) | unknown, none, in process, validated |
| crypto functions (`22`, bits) | generate, keygen, encrypt, decrypt, digest, tag, keyderive, sign, verify, encapsulate, decapsulate, other, unknown |

A reader refuses a code, a bit or a CycloneDX spelling it does not know (but a purpose's code),
a value of the wrong size, a malformed text, a field the record's other fields rule out, and more
than 8 MiB of records in one binary. Records hold no pointer, so they read the same on every
target with no relocation applied.

**A binary's records agree** (`decode::Cbom`): every use names a facade whose header the binary
carries and an operation that header states; every operation and protocol names algorithms of
its own header; ids are unique; a slot is bound to one key; two facades on one backend name the
same module. Identical records found twice count once.

### Sections

| Target | Header and bindings | Uses | The list is |
| --- | --- | --- | --- |
| ELF | `.cbom` | one section per use, `.cbom.<crate>.<NAME>` | `linked`: exactly the uses linked code refers to, in every profile, stripped or not |
| Mach-O | `__DATA,__cbom` | `__DATA,__cbom` | `linked`: the linker dead-strips per symbol |
| PE | `.cbom` | `.cbom` | `linked` with LTO; without it `compiled`: every use of each object the binary links |
| wasm | the custom section `.cbom` | the custom section `.cbom` | `compiled`: no wasm linker collects a custom section |

Header and binding records are `#[used]`. A use's record is kept by the linker exactly when
linked code refers to the use's constant. A reader takes every section named `.cbom` or starting
`.cbom.` (`__DATA,__cbom` on Mach-O; the custom section `.cbom` on wasm), and reports the
**scope** of the list (`read::BinaryCbom::scope`): `linked`, `compiled` (an upper bound), or
`declared` when a facade's header says not every entry point takes a use (the header's
operations are then the list). An ELF binary whose uses share a section (a facade not using
`use_record!`) is `compiled` without LTO. The binary does not say whether it was built with LTO:
the caller does (`Lto`), and without it a PE binary is `compiled`.

**Proven** by `scripts/cbom-conformance.sh` (every linked use present, one on a branch never
taken included; no use of a crate the program never names; the scope above), on Linux with
rust-lld and GNU ld (dev, release, thin and fat LTO, stripped twice), Windows with lld-link and
MinGW's GNU ld, macOS with ld64.lld against stub libraries, and wasm32 with wasm-ld; CI's
conformance job runs it on Windows with link.exe and on macOS with Apple's linker. **MinGW's GNU ld honours no `#[used]`** across
object files: a facade's typed use must hold the header's reference (`header!`'s named form, as
above), or the header of a facade whose section nothing else refers to is dropped, and the reader
then refuses the binary's uses (rule 2 above). Not proven here: `wasm-bindgen`'s output.

## The CycloneDX mapping

`cyclonedx::Assets` gathers each binary's records into CycloneDX 1.7 components and dependencies,
merged into the document that already lists the binary's files and crates:

- **a use**: a `cryptographic-asset`, bom-ref `use:<path>` (`use:<path>#<algorithm id>` per
  algorithm when its operation may run several), `assetType` `algorithm` or `protocol`, its
  `description` the reason, the algorithm's facts from the header, `executionEnvironment`
  `software-plain-ram`, `implementationPlatform` from the binary's architecture, the properties
  `seaworthy:operation`, `seaworthy:facade`, `seaworthy:purpose`, `seaworthy:protects`,
  `seaworthy:key`, `seaworthy:fixed-by`, `seaworthy:fips-approved` (and `seaworthy:fips-refused`,
  `seaworthy:fips-condition`, `seaworthy:key-use-policy`, `seaworthy:crate`), `evidence.identity`
  by `attestation` and `evidence.occurrences` at the definition;
- **a protocol**: `protocolProperties` with `type`, `version` (when it has one version; every one
  in `seaworthy:protocol-versions`), `cipherSuites` (the algorithms' `alg:<id>` refs, the IANA
  identifiers, and for TLS, DTLS and QUIC `tlsGroups` and `tlsSignatureSchemes`), and the groups as
  `relatedCryptographicAssets`; each algorithm a suite or group names is an `alg:<id>` asset, once;
- **certification**: `certificationLevel` is the levels the module's validated certificate states
  (field `50`: `fips140-3-l1`, …) for an operation the certificate lists in the module's FIPS build;
  `none` for a standard build, a module with no certificate or one in process, and an operation the
  certificate does not list; `unknown` where the facade states nothing, or states a validated
  certificate without its level;
- **the backend**: a `library` component (the document's own when it lists the crate), which
  `provides` every asset its facades' records give, with the properties `seaworthy:crypto-library`,
  `seaworthy:crypto-module`, `seaworthy:crypto-module-fips-build`, `seaworthy:crypto-module-status`
  (and its date, number and symbol prefix), and the certificate as a `certification-report`;
- **keys**: `key:<id>` for an inventory key or a bound slot (`seaworthy:key-slot` names the slot),
  `key-slot:<path>` for an unbound one, `key:data/<crate>/<class>` for data keys (`securedBy` the
  sealing use, depending on its key), each with `seaworthy:key-source`; a key's `type` and `size`
  only where its operations fix them (a cipher's or MAC's secret key, a signer's private or a
  verifier's public key; a cipher's key length); each use `dependsOn` its key, a derived one the
  use that derives it;
- **the binary**: its component `dependsOn` every asset, with `seaworthy:crypto-scope` and
  `seaworthy:crypto-records`;
- **the `declared` scope**: one asset per operation of the header, `op:<facade>/<id>`;
- **completeness**: a `compositions` entry per binary, `complete` when its records are present, its
  other dependencies listed completely and nothing declared beside them, `incomplete` otherwise;
- **third-party declarations** (`cyclonedx::Declaration`, from a reviewed file beside a workspace's
  dependency policy): `declared:<id>` by `manifest-analysis` at confidence 0.6, which its crate's
  component `provides`.

- **binaries that differ**: a document's binaries are built apart (a FIPS core beside a standard
  build's update helper), so one use can have two descriptions. A ref every binary that carries it
  describes the same way stays `use:<path>` (`alg:<id>`, `op:…`, `declared:<id>`); a ref they
  describe differently becomes `<ref>@<install path>` for each binary, the binary's component
  `dependsOn` its own, and the refs inside its assets (a suite's algorithms, a data key's sealing
  use) follow. A backend property the binaries disagree on (`seaworthy:crypto-module-fips-build`)
  goes on each binary's component instead of the library's.

Every list is sorted, so the same records give the same bytes. One binary that describes one ref
two ways (two of its facades stating one algorithm id differently) contradicts itself: an error,
never a silent choice.

## See also

[`docs/packaging.md`](../../docs/packaging.md#sboms) (the CBOM in each artifact's SBOM) ·
[`scripts/cbom-conformance.sh`](../../scripts/cbom-conformance.sh)
