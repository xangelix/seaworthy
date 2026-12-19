//! `cbom_records` — seaworthy-cbom's readers of untrusted bytes: the record
//! decoder over a section's bytes, the check of a binary's records against
//! each other, the CycloneDX mapping over whatever passes, and the ELF, PE,
//! Mach-O and wasm section readers over the bytes as a binary.
//!
//! Input: `[mode][bytes]`. Mode 0: `bytes` as a records section; mode 1:
//! `bytes` as a whole binary file. Invariants: nothing panics; zero padding
//! after a section changes nothing it decodes; the checked view of a
//! binary's records does not depend on the order the records came in (a
//! linker's choice); and the mapping of an accepted view is deterministic
//! and serializes.

use std::collections::BTreeMap;

use seaworthy_cbom::cyclonedx::{Assets, Binary};
use seaworthy_cbom::decode::{Cbom, decode_section};
use seaworthy_cbom::read::{read_binary, scan};
use seaworthy_cbom::{Architecture, Lto};

/// The document the mapping gives `cbom`, as JSON text.
fn mapped(cbom: &Cbom, scope: seaworthy_cbom::Scope) -> Option<String> {
    let mut assets = Assets::new();
    let binary = Binary::new("file:/fuzz", Some(cbom), scope, Architecture::X86_64);
    assets.add_binary(&binary, &|_, _| None).ok()?;
    let (mut components, mut dependencies) = (BTreeMap::new(), BTreeMap::new());
    let compositions = assets.merge_into(&mut components, &mut dependencies).ok()?;
    let dependencies: Vec<_> = dependencies.iter().map(|(r, d)| d.to_json(r)).collect();
    Some(
        serde_json::to_string(&(components, dependencies, compositions))
            .expect("the mapping serializes"),
    )
}

/// Runs one input (see the module docs for its layout).
pub fn run(data: &[u8]) {
    let Some((&mode, bytes)) = data.split_first() else {
        return;
    };
    if mode % 2 == 0 {
        let Ok(records) = decode_section(bytes) else {
            return;
        };
        let mut padded = bytes.to_vec();
        padded.extend([0u8; 9]);
        assert_eq!(
            decode_section(&padded).as_ref(),
            Ok(&records),
            "padding changes nothing"
        );
        let mut reversed = records.clone();
        reversed.reverse();
        let view = Cbom::from_records(records);
        assert_eq!(
            view,
            Cbom::from_records(reversed),
            "the view does not depend on the records' order"
        );
        if let Ok(cbom) = view {
            let once = mapped(&cbom, seaworthy_cbom::Scope::Linked);
            assert_eq!(once, mapped(&cbom, seaworthy_cbom::Scope::Linked), "deterministic");
        }
    } else {
        let _ = scan(bytes);
        if let Ok(Some(binary)) = read_binary(bytes) {
            let scope = binary.scope(Lto::Unknown);
            let _ = mapped(&binary.cbom, scope);
        }
    }
}
