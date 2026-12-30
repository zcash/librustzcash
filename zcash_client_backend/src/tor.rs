//! Tor support for Zcash wallets.

use std::{fmt, io, path::Path, sync::Arc, time::Duration};

use arti_client::{TorClient, config::TorClientConfigBuilder};
use rustls::crypto::CryptoProvider;
use tor_rtcompat::tokio::TokioRustlsRuntime;
use tracing::debug;

#[cfg(feature = "tor-aws-lc-rs")]
use rustls::crypto::aws_lc_rs;
#[cfg(all(feature = "tor-ring", not(feature = "tor-aws-lc-rs")))]
use rustls::crypto::ring;

// `tor-custom-provider` (which every `tor*` feature enables) enables `tower` for the gRPC
// client in `grpc`, which also needs the `lightwalletd-tonic-tls-webpki-roots` feature. Cargo
// cannot enable a dependency only when two features are enabled, so without that feature the
// crate is linked but unused.
#[cfg(not(feature = "lightwalletd-tonic-tls-webpki-roots"))]
use tower as _;

#[cfg(feature = "lightwalletd-tonic-tls-webpki-roots")]
mod grpc;

pub mod http;

// Re-exported as this is currently the only `arti_client` type users would need to use
// our minimal client API.
pub use arti_client::DormantMode;

/// Returns the `rustls` provider that [`Client::create`] installs when the application has
/// not installed one: the provider that uses `aws-lc-rs`.
///
/// This provider offers the hybrid post-quantum key exchange `X25519MLKEM768` first, with
/// the `rustls` 0.23.48 or later that this crate requires.
#[cfg(feature = "tor-aws-lc-rs")]
fn fallback_provider() -> Option<CryptoProvider> {
    Some(aws_lc_rs::default_provider())
}

/// Returns the `rustls` provider that [`Client::create`] installs when the application has
/// not installed one: the provider that uses `ring`.
///
/// `rustls` deprecates this provider because it has no post-quantum key exchange. The
/// alternative that `rustls` supplies, `aws-lc-rs`, offers one. Both providers compile C
/// code for each target; `aws-lc-rs` builds a larger native library.
#[cfg(all(feature = "tor-ring", not(feature = "tor-aws-lc-rs")))]
#[allow(deprecated)]
fn fallback_provider() -> Option<CryptoProvider> {
    Some(ring::default_provider())
}

/// Returns `None`: without the `tor-ring` and `tor-aws-lc-rs` features, the application
/// installs the `rustls` provider.
#[cfg(not(any(feature = "tor-ring", feature = "tor-aws-lc-rs")))]
fn fallback_provider() -> Option<CryptoProvider> {
    None
}

/// Returns the `rustls` provider of the process, or the provider of [`fallback_provider`]
/// if the process has none.
///
/// Returns [`Error::MissingCryptoProvider`] if neither exists.
fn crypto_provider() -> Result<Arc<CryptoProvider>, Error> {
    CryptoProvider::get_default()
        .cloned()
        .or_else(|| fallback_provider().map(Arc::new))
        .ok_or(Error::MissingCryptoProvider)
}

/// Installs the provider of [`fallback_provider`] as the process default, as
/// [`Client::create`] does, for tests that create a Tor runtime without a [`Client`].
#[cfg(all(test, any(feature = "tor-ring", feature = "tor-aws-lc-rs")))]
pub(crate) fn install_fallback_provider() {
    let provider = fallback_provider().expect("a feature that selects a provider is enabled");
    // An error means that another test installed a provider first. That provider stays
    // in place.
    let _provider_already_installed = provider.install_default();
}

/// Deadlines applied to network operations performed by a [`Client`].
///
/// Without these, a server that accepts a connection and then goes silent would leave the
/// corresponding future pending forever. Tor circuits make this more likely than it is on
/// the clearnet: a half-open circuit can persist for a long time without the peer's TCP
/// stack ever delivering a reset.
///
/// Use [`Timeouts::default`] for values suitable for typical Tor circuit latency, or the
/// `with_*` methods to tune them.
#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    connect: Duration,
    request: Duration,
    response_body: Duration,
    grpc_keepalive_interval: Duration,
    grpc_keepalive_timeout: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(30),
            request: Duration::from_secs(60),
            response_body: Duration::from_secs(60),
            grpc_keepalive_interval: Duration::from_secs(30),
            grpc_keepalive_timeout: Duration::from_secs(20),
        }
    }
}

impl Timeouts {
    /// Sets the maximum time allowed to establish a usable connection to a server.
    ///
    /// This covers opening the Tor stream and, for HTTPS or gRPC-over-TLS endpoints,
    /// completing the TLS handshake.
    ///
    /// The default is 30 seconds.
    #[must_use]
    pub fn with_connect(mut self, timeout: Duration) -> Self {
        self.connect = timeout;
        self
    }

    /// Sets the maximum time allowed to send a request and receive its response headers.
    ///
    /// This does not bound the time taken to receive a response body; see
    /// [`Self::with_response_body`] for HTTP, and [`Self::with_grpc_keepalive`] for gRPC.
    ///
    /// The default is 60 seconds.
    #[must_use]
    pub fn with_request(mut self, timeout: Duration) -> Self {
        self.request = timeout;
        self
    }

    /// Sets the maximum time allowed to receive a complete HTTP response body.
    ///
    /// This is not applied to gRPC responses, because a gRPC response may be a
    /// long-running stream (such as `GetBlockRange`) for which no fixed deadline is
    /// appropriate. Use [`Self::with_grpc_keepalive`] to bound those instead.
    ///
    /// The default is 60 seconds.
    #[must_use]
    pub fn with_response_body(mut self, timeout: Duration) -> Self {
        self.response_body = timeout;
        self
    }

    /// Sets the HTTP/2 keep-alive parameters used for gRPC connections.
    ///
    /// A ping is sent every `interval` while a request is in flight, and the connection is
    /// closed if no acknowledgement is received within `timeout`. This is what detects a
    /// gRPC peer that stalls partway through streaming a response, which no request
    /// deadline can bound without also capping legitimately long streams.
    ///
    /// The defaults are a 30 second interval and a 20 second timeout.
    #[must_use]
    pub fn with_grpc_keepalive(mut self, interval: Duration, timeout: Duration) -> Self {
        self.grpc_keepalive_interval = interval;
        self.grpc_keepalive_timeout = timeout;
        self
    }
}

/// A Tor client that exposes capabilities designed for Zcash wallets.
#[derive(Clone)]
pub struct Client {
    inner: Arc<TorClient<TokioRustlsRuntime>>,
    timeouts: Timeouts,
}

impl Client {
    /// Creates and bootstraps a Tor client with default [`Timeouts`].
    ///
    /// The client's persistent data and cache are both stored in the given directory.
    /// Preserving the contents of this directory will speed up subsequent calls to
    /// `Client::create`.
    ///
    /// If the `with_permissions` closure does not make any changes (e.g. is
    /// passed as `|_| {}`), the default from [`arti_client`] will be used.
    /// This default will enable permissions checks unless the
    /// `ARTI_FS_DISABLE_PERMISSION_CHECKS` env variable is set.
    ///
    /// # TLS provider
    ///
    /// Tor requires a process-level `rustls` [`CryptoProvider`]. The client uses it for its
    /// TLS connections to Tor relays, and for the TLS connections that it makes through
    /// Tor, to HTTPS and `lightwalletd` servers. If the application has not
    /// installed one, this installs a provider of `rustls` as the process default:
    ///
    /// - With the `tor-aws-lc-rs` feature (enabled by the `tor` feature), the `aws-lc-rs`
    ///   provider. The client offers the hybrid key exchange group `X25519MLKEM768`
    ///   first, followed by classical groups.
    /// - Otherwise, with the `tor-ring` feature, the `ring` provider. The client offers
    ///   only classical groups. `rustls` deprecates this provider because it has no
    ///   post-quantum key exchange.
    /// - Otherwise, no provider: this returns [`Error::MissingCryptoProvider`].
    ///
    /// To use another provider, install it with [`CryptoProvider::install_default`] before
    /// the first call to this function, and before any other code in the process installs
    /// one. For example, an application that depends on `rustls` with its `aws-lc-rs`
    /// feature calls `rustls::crypto::aws_lc_rs::default_provider().install_default()`.
    /// The process default cannot be replaced once installed. An application that links
    /// only its own provider enables `tor-custom-provider` instead of `tor`, and an
    /// application that prefers `ring` enables `tor-ring` instead of `tor`, so that
    /// `aws-lc-rs` is not linked through this crate.
    ///
    /// The circuit encryption of Tor itself is not affected by this provider, and is
    /// classical.
    ///
    /// Returns an error if `tor_dir` does not exist, if no provider is available, or if
    /// bootstrapping fails.
    pub async fn create(
        tor_dir: &Path,
        with_permissions: impl FnOnce(&mut fs_mistrust::MistrustBuilder),
    ) -> Result<Self, Error> {
        Self::create_with_timeouts(tor_dir, with_permissions, Timeouts::default()).await
    }

    /// Creates and bootstraps a Tor client that applies the given [`Timeouts`] to its
    /// network operations.
    ///
    /// This is otherwise identical to [`Client::create`]; see its documentation for
    /// details of the other arguments.
    pub async fn create_with_timeouts(
        tor_dir: &Path,
        with_permissions: impl FnOnce(&mut fs_mistrust::MistrustBuilder),
        timeouts: Timeouts,
    ) -> Result<Self, Error> {
        if CryptoProvider::get_default().is_none() {
            let provider = fallback_provider().ok_or(Error::MissingCryptoProvider)?;
            // An error means that another thread installed a provider first. That
            // provider stays in place.
            let _provider_already_installed = provider.install_default();
        }

        let runtime = TokioRustlsRuntime::current()?;

        if !tokio::fs::try_exists(tor_dir).await? {
            return Err(Error::MissingTorDirectory);
        }

        let mut config_builder = TorClientConfigBuilder::from_directories(
            tor_dir.join("arti-data"),
            tor_dir.join("arti-cache"),
        );

        with_permissions(config_builder.storage().permissions());

        let config = config_builder
            .build()
            .expect("all required fields initialized");

        let client_builder = TorClient::with_runtime(runtime).config(config);

        debug!("Bootstrapping Tor");
        let inner = client_builder.create_bootstrapped().await?;
        debug!("Tor bootstrapped");

        Ok(Self { inner, timeouts })
    }

    /// Ensures the Tor client is bootstrapped.
    ///
    /// This should be called first inside every public method that makes network requests
    /// using the Tor client.
    ///
    /// `Client` ensures it cannot be constructed in an un-bootstrapped state, but Tor
    /// clients can become less bootstrapped over time (for example if it loses its
    /// internet connectivity, or if its directory information expires before it's able to
    /// replace it).
    async fn ensure_bootstrapped(&self) -> Result<(), Error> {
        if !self.inner.bootstrap_status().ready_for_traffic() {
            debug!("Re-bootstrapping Tor");
            self.inner.bootstrap().await?;
            debug!("Tor re-bootstrapped");
        }
        Ok(())
    }

    /// Returns a new isolated `tor::Client` handle.
    ///
    /// The two `tor::Client`s will share internal state and configuration, but their
    /// streams will never share circuits with one another.
    ///
    /// Use this method when you want separate parts of your program to each have a
    /// `tor::Client` handle, but where you don't want their activities to be linkable to
    /// one another over the Tor network.
    ///
    /// Calling this method is usually preferable to creating a completely separate
    /// `tor::Client` instance, since it can share its internals with the existing
    /// `tor::Client`.
    ///
    /// (Connections made with clones of the returned `tor::Client` may share circuits
    /// with each other.)
    ///
    /// The returned handle uses the same [`Timeouts`] as this one.
    #[must_use]
    pub fn isolated_client(&self) -> Self {
        Self {
            inner: self.inner.isolated_client(),
            timeouts: self.timeouts,
        }
    }

    /// Changes the client's current dormant mode, putting background tasks to sleep or
    /// waking them up as appropriate.
    ///
    /// This can be used to conserve CPU usage if you aren’t planning on using the client
    /// for a while, especially on mobile platforms.
    ///
    /// See the [`DormantMode`] documentation for more details.
    pub fn set_dormant(&self, mode: DormantMode) {
        self.inner.set_dormant(mode);
    }
}

/// Errors that can occur while creating or using a Tor [`Client`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The directory passed to [`Client::create`] does not exist.
    MissingTorDirectory,
    /// The process has no `rustls` [`CryptoProvider`], and none of the features that
    /// select a provider for [`Client::create`] to install is enabled.
    MissingCryptoProvider,
    #[cfg(feature = "lightwalletd-tonic-tls-webpki-roots")]
    /// An error occurred while using gRPC-over-Tor.
    Grpc(self::grpc::GrpcError),
    /// An error occurred while using HTTP-over-Tor.
    Http(self::http::HttpError),
    /// An IO error occurred while interacting with the filesystem.
    Io(io::Error),
    /// A Tor-specific error.
    Tor(arti_client::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::MissingTorDirectory => write!(f, "Tor directory is missing"),
            Error::MissingCryptoProvider => {
                write!(f, "no rustls CryptoProvider is installed or enabled")
            }
            #[cfg(feature = "lightwalletd-tonic-tls-webpki-roots")]
            Error::Grpc(e) => write!(f, "gRPC-over-Tor error: {e}"),
            Error::Http(e) => write!(f, "HTTP-over-Tor error: {e}"),
            Error::Io(e) => write!(f, "IO error: {e}"),
            Error::Tor(e) => write!(f, "Tor error: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::MissingTorDirectory | Error::MissingCryptoProvider => None,
            #[cfg(feature = "lightwalletd-tonic-tls-webpki-roots")]
            Error::Grpc(e) => Some(e),
            Error::Http(e) => Some(e),
            Error::Io(e) => Some(e),
            Error::Tor(e) => Some(e),
        }
    }
}

#[cfg(feature = "lightwalletd-tonic-tls-webpki-roots")]
impl From<self::grpc::GrpcError> for Error {
    fn from(e: self::grpc::GrpcError) -> Self {
        Error::Grpc(e)
    }
}

impl From<self::http::HttpError> for Error {
    fn from(e: self::http::HttpError) -> Self {
        Error::Http(e)
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<arti_client::Error> for Error {
    fn from(e: arti_client::Error) -> Self {
        Error::Tor(e)
    }
}

#[cfg(test)]
mod tests {
    use arti_client::TorClient;
    use tor_rtcompat::tokio::TokioRustlsRuntime;

    use super::Client;

    #[cfg(not(any(feature = "tor-ring", feature = "tor-aws-lc-rs")))]
    use super::Error;

    #[cfg(any(feature = "tor-ring", feature = "tor-aws-lc-rs"))]
    use {super::fallback_provider, rustls::NamedGroup};

    // Arti prefers native TLS when another dependency enables it. Check the relay
    // runtime at compile time without bootstrapping a client.
    const _: fn(&Client) -> &TorClient<TokioRustlsRuntime> = |client| &client.inner;

    #[cfg(feature = "tor-aws-lc-rs")]
    #[test]
    fn aws_lc_rs_fallback_offers_hybrid_post_quantum_key_exchange_first() {
        let provider = fallback_provider().expect("tor-aws-lc-rs selects a provider");

        let first_group = provider.kx_groups.first().map(|group| group.name());

        let exp_first_group = Some(NamedGroup::X25519MLKEM768);
        assert_eq!(first_group, exp_first_group);
    }

    #[cfg(all(feature = "tor-ring", not(feature = "tor-aws-lc-rs")))]
    #[test]
    fn ring_fallback_offers_only_classical_key_exchange() {
        let provider = fallback_provider().expect("tor-ring selects a provider");

        // The order of the groups is not part of what this test checks.
        let mut groups: Vec<_> = provider
            .kx_groups
            .iter()
            .map(|group| u16::from(group.name()))
            .collect();
        groups.sort_unstable();

        let mut exp_groups = [
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ]
        .map(u16::from);
        exp_groups.sort_unstable();
        assert_eq!(groups, exp_groups);
    }

    #[cfg(not(any(feature = "tor-ring", feature = "tor-aws-lc-rs")))]
    #[tokio::test]
    async fn create_without_a_provider_returns_missing_crypto_provider() {
        let tor_dir = tempfile::tempdir().unwrap();

        let result = Client::create(tor_dir.path(), |_| {}).await;

        assert!(matches!(result, Err(Error::MissingCryptoProvider)));
    }
}
