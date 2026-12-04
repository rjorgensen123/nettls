// SPDX-License-Identifier: MIT OR Apache-2.0
//! The provider installation — the crate's whole reason to exist.

use nettls::{install_crypto_provider, provider};

#[test]
fn install_is_idempotent() {
    // `CryptoProvider::install_default` can succeed only ONCE per process.
    // A second call must not panic, not return an error upwards, and not
    // leave the process without a provider — "already installed" is the
    // expected state, not an error condition.
    let first = install_crypto_provider();
    let second = install_crypto_provider();
    let third = install_crypto_provider();

    assert!(first, "the first call must install");
    assert!(!second, "the second call must see it is already done");
    assert!(!third);

    assert!(
        rustls::crypto::CryptoProvider::get_default().is_some(),
        "the process must have a default provider after the calls"
    );
}

#[test]
fn provider_gives_aws_lc_rs_suites_and_same_arc_every_time() {
    let a = provider();
    let b = provider();
    assert!(
        std::sync::Arc::ptr_eq(&a, &b),
        "provider() must not build a new one every time"
    );

    // Nine suites, all AEAD, all ECDHE — the aws-lc-rs provider's whole set.
    // If that count changes on an upgrade, it deserves a look, not a panic.
    assert_eq!(
        a.cipher_suites.len(),
        9,
        "unexpected suite list: {:?}",
        a.cipher_suites
    );

    // Sanity: that we actually got aws-lc-rs and not ring. With rustls'
    // `prefer-post-quantum` feature the provider puts the X25519MLKEM768
    // post-quantum hybrid FIRST; the ring provider has no MLKEM group at all.
    let groups: Vec<String> = a
        .kx_groups
        .iter()
        .map(|g| format!("{:?}", g.name()))
        .collect();
    assert_eq!(
        groups,
        ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"],
        "the kx-groups must be X25519MLKEM768, X25519, secp256r1, secp384r1 in this order: \
         the post-quantum hybrid first, because the first group is the most preferred one; \
         the classical groups after it for peers without the hybrid"
    );
}

/// The fence keeping the provider choice honest: aws-lc-rs must be IN the
/// lockfile (it is this crate's deliberate provider, with the post-quantum
/// hybrid key exchange). The "exactly one provider" half of the rule is
/// fenced in `deny.toml` (ring is banned there) — see the note in the body.
///
/// This could have been a CI check. It lives here as a
/// **test** instead, so it follows the crate and runs wherever the crate's
/// tests run — not just in one CI configuration someone can forget to copy.
///
/// If it fires: aws-lc-rs or aws-lc-sys is gone from the lockfile.
#[test]
fn our_provider_is_in_cargo_lock() {
    let lock = include_str!("../Cargo.lock");
    // aws-lc-rs is THE provider this crate uses (post-quantum hybrid key
    // exchange); it must be there.
    for required in ["aws-lc-sys", "aws-lc-rs"] {
        assert!(
            lock.contains(&format!("name = \"{required}\"")),
            "{required} missing from Cargo.lock; see the comment at the top of Cargo.toml."
        );
    }
    // Positive control: the test must not be able to go green because the file was empty.
    assert!(
        lock.contains("name = \"rustls\""),
        "Cargo.lock does not look as expected"
    );
    // NOTE: the lockfile cannot fence ring out by text: Cargo.lock lists the
    // ring package under rustls-webpki, whose `alloc` feature names it,
    // although ring is not built (`cargo tree -i ring` prints nothing). The ring
    // fence therefore lives where it can see ENABLED edges only: `deny.toml`
    // bans the ring crate, so a real second provider fails `cargo deny check
    // bans` in CI. (A second provider compiled in would otherwise fail-close
    // only the first time a TLS config is built without an explicit provider
    // and with no default installed — the kx-group test above is what proves
    // the active provider is aws-lc-rs.)
}
