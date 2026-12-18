//! `cbom-check <binary> <linked|compiled> <lto: on|off>`: reads the built
//! program's records and checks them against what its code links.
//!
//! Always: the facade's header and the binding are there; every use linked
//! code refers to (APP_LIVE, DEP_LIVE, DEP_BRANCH) is there, which a
//! missing one would under-report; the unreferenced crate's use is not;
//! and the reader reports the expected scope. `linked`: no other use is
//! there either. `compiled`: others may be (an upper bound).
use std::process::ExitCode;

use seaworthy_cbom::read::read_binary;
use seaworthy_cbom::{Lto, Scope};

const LINKED: &[&str] = &["APP_LIVE", "DEP_LIVE", "DEP_BRANCH"];
const NEVER: &[&str] = &["UNUSED_CRATE"];

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [path, expected, lto] = args.as_slice() else {
        eprintln!("usage: cbom-check <binary> <linked|compiled> <on|off>");
        return ExitCode::from(2);
    };
    let lto = if lto == "on" { Lto::On } else { Lto::Off };
    let expected = match expected.as_str() {
        "linked" => Scope::Linked,
        "compiled" => Scope::Compiled,
        other => {
            eprintln!("cbom-check: unknown scope {other}");
            return ExitCode::from(2);
        }
    };
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!("cbom-check: {path}: {e}");
            return ExitCode::from(2);
        }
    };
    let binary = match read_binary(&bytes) {
        Ok(Some(binary)) => binary,
        Ok(None) => {
            eprintln!("FAIL {path}: no records");
            return ExitCode::FAILURE;
        }
        Err(e) => {
            eprintln!("FAIL {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let names: Vec<&str> = binary
        .cbom
        .uses
        .iter()
        .map(|u| u.path.rsplit("::").next().unwrap_or_default())
        .collect();
    let mut failures = Vec::new();
    if binary.cbom.facade("acme-crypto").is_none() {
        failures.push("the facade's header is missing".to_owned());
    }
    if binary
        .cbom
        .binding("acme_dep::crypto_uses::WEBHOOK_KEY")
        .is_none()
    {
        failures.push("the binding is missing".to_owned());
    }
    for name in LINKED {
        if !names.contains(name) {
            failures.push(format!("{name} is linked but missing (under-reported)"));
        }
    }
    for name in NEVER {
        if names.contains(name) {
            failures.push(format!(
                "{name}, of a crate the program never names, is listed"
            ));
        }
    }
    let scope = binary.scope(lto);
    if scope != expected {
        failures.push(format!("the reader says {scope}, expected {expected}"));
    }
    let extra: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| !LINKED.contains(n))
        .collect();
    if expected == Scope::Linked && !extra.is_empty() {
        failures.push(format!("exact scope, but also lists {extra:?}"));
    }
    let summary = format!(
        "{path}: {:?}, {} section(s), uses {names:?}, scope {scope}",
        binary.format,
        binary.sections.len()
    );
    if failures.is_empty() {
        println!("ok   {summary}");
        ExitCode::SUCCESS
    } else {
        println!("FAIL {summary}");
        for failure in failures {
            println!("     {failure}");
        }
        ExitCode::FAILURE
    }
}
