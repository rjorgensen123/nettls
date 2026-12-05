// SPDX-License-Identifier: MIT OR Apache-2.0
//! Crypto provider: one choice, explicit, once.
//!
//! See the long comment in `Cargo.toml` for why this is the crate's reason to
//! exist. In short: rustls fails closed if zero or more than one provider is
//! compiled in, and the failure only surfaces the **first time a TLS config
//! is built without an explicit provider** — that is, potentially not until
//! production. By installing the provider explicitly and building all configs
//! with [`builder_with_provider`], the code is correct no matter what the
//! dependency tree gets up to.
//!
//! [`builder_with_provider`]: rustls::ServerConfig::builder_with_provider

use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;

static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();

/// The provider this crate uses: **aws-lc-rs**, built with rustls'
/// `prefer-post-quantum` feature.
///
/// The reason is post-quantum readiness: with `prefer-post-quantum`, the
/// provider offers the **X25519MLKEM768** hybrid key-exchange group
/// (classical X25519 + ML-KEM-768 combined) first on TLS 1.3. The
/// hybrid is secure as long as *either* part holds, which covers both
/// "classical broken by a large quantum computer" and "ML-KEM broken
/// cryptanalytically". Classical-only groups (X25519, secp256r1, secp384r1)
/// remain in this provider; the configs nettls builds use only the groups
/// their transport policy allows, X25519MLKEM768 alone by default
/// *(0.12.0)*. The cost is the C
/// build of aws-lc-sys, accepted deliberately: it needs a C compiler, and CMake
/// only for special builds such as FIPS or bindings generated at build time.
/// When aws-lc-sys finds a suitable AWS-LC already installed on the build host
/// (through the `OPENSSL_*` variables or pkg-config; new enough, with Rust
/// bindings), it links that one instead; `AWS_LC_SYS_USE_SYSTEM=0` turns this
/// off.
///
/// The same `Arc` is returned every time, so repeated calls are free.
pub fn provider() -> Arc<CryptoProvider> {
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .clone()
}

/// Installs the aws-lc-rs provider as the process-global default. **Idempotent.**
///
/// Call it first in `main()`. It can safely be called multiple times and from
/// multiple threads: `CryptoProvider::install_default` can only succeed once
/// per process, and "already installed" is deliberately swallowed here — it is
/// not an error, it is the expected state on call number two.
///
/// The function returns `bool`: `true` if *this* call installed the provider,
/// `false` if one already existed. The return value is pure information
/// (useful in a log); no consumer needs to react to it.
///
/// Note that the crate's own `server_config`/`pinned_client_config` do not
/// depend on this having been called — they use [`provider()`] explicitly. The
/// process-global installation is there for everything *else* in the process
/// that might call `rustls::ServerConfig::builder()` without a provider.
pub fn install_crypto_provider() -> bool {
    // `get_default().is_none()` first, to avoid building a provider we do not
    // need; `install_default` is authoritative in a race between threads
    // anyway, and if we lose that race the outcome is exactly what we would
    // have had.
    if CryptoProvider::get_default().is_some() {
        return false;
    }
    CryptoProvider::install_default(rustls::crypto::aws_lc_rs::default_provider()).is_ok()
}
