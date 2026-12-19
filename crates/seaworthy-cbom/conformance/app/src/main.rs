//! The program: a use it calls, one it defines and never calls, its
//! dependency's live and rare-branch uses, and the binding of the
//! dependency's key slot.
#![forbid(unsafe_code)]

mod crypto_uses {
    use acme_crypto::{Sha256, crypto_use};
    use seaworthy_cbom::Key;

    crypto_use!(pub APP_LIVE: Sha256, Identifier, "content addresses of uploaded files",
        Key::None, "names a file by its bytes; a collision would merge two files");
    crypto_use!(pub APP_UNLINKED: Sha256, Identifier, "an export nothing calls",
        Key::None, "no linked code refers to it: it must not be listed");

    seaworthy_cbom::binding!(
        "acme_dep::crypto_uses::WEBHOOK_KEY",
        "feature/acme/webhook-signing"
    );
}

#[allow(dead_code)]
fn never_called(data: &[u8]) -> u64 {
    acme_crypto::sha256(&crypto_uses::APP_UNLINKED, data)
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    let a = acme_crypto::sha256(&crypto_uses::APP_LIVE, arg.as_bytes());
    let b = acme_dep::live(arg.as_bytes());
    if arg == "a branch the conformance run never takes" {
        println!("{}", acme_dep::rare_branch(arg.as_bytes()));
    }
    println!("{a:x} {b:x}");
}
