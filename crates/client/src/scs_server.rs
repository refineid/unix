// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The localhost SCS listener: TLS on 127.0.0.1:53952, one request
//! per connection, dispatched to the protocol crate.
//!
//! Up to `MAX_CONCURRENT_CONNECTIONS` connections are served
//! concurrently so fast queries such as `GET /version` stay responsive
//! while an operator answers a PIN prompt; excess connections are closed
//! immediately without spawning additional threads. Single-transaction
//! serialization is enforced by [`TransactionManager`]. A failed
//! connection is closed and the loop goes on; only the listener itself
//! failing ends the server.

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use refineid_scs::http::{Assembly, assemble};
use refineid_scs::{SigningBackend, TransactionManager};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::exit_status::ExitStatus;
use crate::scs_backend::{self, ScsBackend};
use crate::scs_identity;

/// The loopback address the server binds.
const LOOPBACK: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 1);

/// Bytes read per chunk from a connection.
const READ_CHUNK_LENGTH: usize = 8_192;

/// Maximum duration permitted for an individual chunk read or write.
const CHUNK_TIMEOUT: Duration = Duration::from_secs(10);

/// Total deadline for reading and assembling the complete HTTP request.
const TOTAL_REQUEST_DEADLINE: Duration = Duration::from_secs(60);

/// Maximum accepted request bytes (head + body).
const MAX_REQUEST_BYTES: usize =
    refineid_scs::values::HTTP_HEAD_MAXIMUM_LENGTH + refineid_scs::values::HTTP_BODY_MAXIMUM_LENGTH;

/// Maximum number of concurrent client connections served at once.
///
/// Bounding active worker threads prevents a local connection flood from
/// exhausting OS threads while keeping fast queries like `GET /version`
/// responsive during a blocking PIN prompt.
const MAX_CONCURRENT_CONNECTIONS: usize = 16;

/// Lock-free counter bounding live SCS connection threads.
struct ConnectionLimiter {
    active: AtomicUsize,
    limit: usize,
}

impl ConnectionLimiter {
    const fn new(limit: usize) -> Self {
        Self {
            active: AtomicUsize::new(0),
            limit,
        }
    }

    /// Acquire one worker slot, returning `None` when at capacity.
    fn try_acquire(&self) -> Option<ConnectionPermit<'_>> {
        let mut current = self.active.load(Ordering::Acquire);
        loop {
            if current >= self.limit {
                return None;
            }
            match self.active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(ConnectionPermit { limiter: self }),
                Err(observed) => current = observed,
            }
        }
    }

    /// Number of currently occupied worker slots.
    #[cfg(test)]
    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }
}

/// RAII guard releasing a connection slot on drop.
struct ConnectionPermit<'a> {
    limiter: &'a ConnectionLimiter,
}

impl Drop for ConnectionPermit<'_> {
    fn drop(&mut self) {
        self.limiter.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Serve the SCS on the loopback address until the listener fails.
///
/// Returns the process exit status. Errors on single connections are
/// reported under `verbose` and the loop goes on; a listener that
/// cannot bind or accept ends the server with its reason.
#[must_use]
pub fn serve(verbose: bool) -> std::process::ExitCode {
    let obtained = match scs_identity::obtain() {
        Ok(obtained) => obtained,
        Err(error) => {
            eprintln!("scs: {error}");
            return ExitStatus::RuntimeFailure.into();
        }
    };
    if obtained.generated {
        eprintln!(
            "scs: new localhost identity in {}",
            obtained.directory.display()
        );
        eprintln!(
            "scs: certificate fingerprint (SHA-256): {}",
            scs_identity::fingerprint_hex(&obtained.identity.cert_der)
        );
        if let Some(root) = &obtained.identity.root_cert_der {
            eprintln!(
                "scs: root CA fingerprint (SHA-256): {}",
                scs_identity::fingerprint_hex(root)
            );
        }
    }
    let config = match server_config(&obtained.identity) {
        Ok(config) => config,
        Err(error) => {
            eprintln!("scs: {error}");
            return ExitStatus::RuntimeFailure.into();
        }
    };
    let address = SocketAddr::new(IpAddr::V4(LOOPBACK), refineid_scs::values::PORT);
    let listener = match TcpListener::bind(address) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("scs: cannot listen on {address} (another SCS already running?): {error}");
            return ExitStatus::RuntimeFailure.into();
        }
    };
    if verbose {
        eprintln!("scs: listening on https://{address}");
    }
    let backend = ScsBackend::with_prompt(
        refineid_pcsc::PcscBackend,
        Box::new(scs_backend::prompt_pin),
    );
    let manager = TransactionManager::new();
    run_listener(&listener, &config, &backend, &manager, verbose, None)
}

/// Accept and serve connections until `limit` connections have been
/// accepted, or forever when `None`.
///
/// Connections are served concurrently up to [`MAX_CONCURRENT_CONNECTIONS`]
/// worker threads so fast queries like `GET /version` remain responsive
/// even while an operation or prompt is running on another connection.
fn run_listener(
    listener: &TcpListener,
    config: &Arc<rustls::ServerConfig>,
    backend: &dyn SigningBackend,
    manager: &TransactionManager,
    verbose: bool,
    limit: Option<u64>,
) -> std::process::ExitCode {
    run_listener_with_cap(
        listener,
        config,
        backend,
        manager,
        verbose,
        limit,
        MAX_CONCURRENT_CONNECTIONS,
    )
}

/// Accept loop parameterized by maximum concurrent worker threads.
fn run_listener_with_cap(
    listener: &TcpListener,
    config: &Arc<rustls::ServerConfig>,
    backend: &dyn SigningBackend,
    manager: &TransactionManager,
    verbose: bool,
    limit: Option<u64>,
    max_concurrent: usize,
) -> std::process::ExitCode {
    let limiter = ConnectionLimiter::new(max_concurrent);
    run_listener_with_limiter(listener, config, backend, manager, verbose, limit, &limiter)
}

/// Accept loop using an explicit [`ConnectionLimiter`].
fn run_listener_with_limiter(
    listener: &TcpListener,
    config: &Arc<rustls::ServerConfig>,
    backend: &dyn SigningBackend,
    manager: &TransactionManager,
    verbose: bool,
    limit: Option<u64>,
    limiter: &ConnectionLimiter,
) -> std::process::ExitCode {
    let mut accepted_count = 0_u64;
    std::thread::scope(|scope| {
        loop {
            if limit.is_some_and(|allowed| accepted_count >= allowed) {
                return ExitStatus::Ok.into();
            }
            let (stream, _) = match listener.accept() {
                Ok(accepted) => accepted,
                Err(error) => {
                    eprintln!("scs: accept failed: {error}");
                    return ExitStatus::RuntimeFailure.into();
                }
            };
            accepted_count += 1;
            let Some(permit) = limiter.try_acquire() else {
                if verbose {
                    eprintln!("scs: connection rejected: concurrency limit reached");
                }
                drop(stream);
                continue;
            };
            let limiter_permit = permit;
            scope.spawn(move || {
                let _permit = limiter_permit;
                let outcome = serve_one(stream, config, backend, manager, verbose);
                if verbose && let Err(error) = outcome {
                    eprintln!("scs: connection failed: {error}");
                }
            });
        }
    })
}

/// Serve one connection: the TLS handshake, one request, one answer,
/// close.
fn serve_one(
    stream: TcpStream,
    config: &Arc<rustls::ServerConfig>,
    backend: &dyn SigningBackend,
    manager: &TransactionManager,
    verbose: bool,
) -> std::io::Result<()> {
    let mut stream = stream;
    stream.set_read_timeout(Some(CHUNK_TIMEOUT))?;
    stream.set_write_timeout(Some(CHUNK_TIMEOUT))?;
    let mut connection = rustls::ServerConnection::new(config.clone())
        .map_err(|error| std::io::Error::other(format!("TLS accept: {error}")))?;
    let mut tls = rustls::Stream::new(&mut connection, &mut stream);
    let start = std::time::Instant::now();
    serve_exchange(&mut tls, backend, manager, verbose, start)
}

/// Read one request from the stream, dispatch it, and write the
/// answer back.
fn serve_exchange(
    tls: &mut rustls::Stream<'_, rustls::ServerConnection, TcpStream>,
    backend: &dyn SigningBackend,
    manager: &TransactionManager,
    verbose: bool,
    start: std::time::Instant,
) -> std::io::Result<()> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; READ_CHUNK_LENGTH];
    loop {
        if start.elapsed() >= TOTAL_REQUEST_DEADLINE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "total request-read deadline exceeded",
            ));
        }
        let remaining = TOTAL_REQUEST_DEADLINE.saturating_sub(start.elapsed());
        let _ = tls
            .sock
            .set_read_timeout(Some(remaining.min(CHUNK_TIMEOUT)));

        let read = tls.read(&mut chunk)?;
        if read == 0 {
            return Err(std::io::Error::other(
                "connection closed before the request",
            ));
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_REQUEST_BYTES {
            return Err(std::io::Error::other(
                "request body exceeds maximum allowed length",
            ));
        }
        match assemble(&buffer) {
            Assembly::Complete(exchange) => {
                if verbose {
                    eprintln!("scs: {} {}", exchange.request.method, exchange.request.path);
                }
                let answer = refineid_scs::dispatch(
                    &exchange.request,
                    &exchange.body,
                    std::time::SystemTime::now(),
                    backend,
                    manager,
                );
                let _ = tls.sock.set_write_timeout(Some(CHUNK_TIMEOUT));
                tls.write_all(&answer)?;
                tls.conn.send_close_notify();
                tls.flush()?;
                return Ok(());
            }
            Assembly::Invalid => {
                return Err(std::io::Error::other("malformed request"));
            }
            Assembly::NeedMoreData => {}
        }
    }
}

/// The TLS server configuration for `identity`.
fn server_config(
    identity: &scs_identity::ScsIdentity,
) -> Result<Arc<rustls::ServerConfig>, String> {
    use pkcs8::EncodePrivateKey as _;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let encoded = identity
        .key
        .to_pkcs8_der()
        .map_err(|_| "encode identity key".to_owned())?;
    // Moved into the key (From<Vec<u8>> takes ownership), so this
    // is the one live copy; it must stay for the server's lifetime
    // and rustls exposes no hook to scrub it at shutdown.
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(encoded.as_bytes().to_vec()));
    let mut certs = vec![CertificateDer::from(identity.cert_der.clone())];
    if let Some(root) = &identity.root_cert_der {
        certs.push(CertificateDer::from(root.clone()));
    }
    rustls::ServerConfig::builder_with_provider(provider.into())
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("configure TLS: {error}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map(Arc::new)
        .map_err(|error| format!("configure TLS: {error}"))
}

#[cfg(test)]
mod tests {
    use super::{ConnectionLimiter, run_listener, run_listener_with_limiter, server_config};
    use crate::test_util::{TestResult, check_true};
    use refineid_cms::signed_data::HashAlgorithm;
    use refineid_cms::testkit::{self, CertificateSpec, TestKey};
    use refineid_cms::x509::{OwnedCert, UnvalidatedSignature};
    use refineid_scs::{
        BackendFailure, HashAlg, SignPurpose, SignRequest, SigningBackend, VerifiedReply,
    };
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::time::Duration;

    /// A canned signing backend signing with a deterministic synthetic RSA-2048 key.
    struct ScriptedBackend {
        chain: Vec<OwnedCert>,
        key: TestKey,
    }

    impl ScriptedBackend {
        fn rsa_2048() -> Result<Self, Box<dyn core::error::Error>> {
            const SIGNER_SERIAL: u8 = 1;
            const FIRST_DAY: u8 = 1;
            const LAST_DAY: u8 = 20;
            let key = TestKey::rsa_2048();
            let spec = CertificateSpec {
                serial: SIGNER_SERIAL,
                subject: "scs-server-test",
                issuer: "scs-server-test",
                not_before: testkit::day(FIRST_DAY),
                not_after: testkit::day(LAST_DAY),
                extensions: Vec::new(),
            };
            let cert = OwnedCert::from_der(&testkit::certificate(&spec, &key, &key))
                .map_err(|e| format!("synthetic cert: {e}"))?;
            Ok(Self {
                chain: vec![cert],
                key,
            })
        }
    }

    /// A verifier pinning the exact server certificate and checking
    /// its handshake signatures: the test's trust-on-first-use.
    #[derive(Debug)]
    struct PinVerifier {
        pinned: Vec<u8>,
        verifying_key: p256::ecdsa::VerifyingKey,
    }

    impl rustls::client::danger::ServerCertVerifier for PinVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            if end_entity.as_ref() == self.pinned.as_slice() {
                Ok(rustls::client::danger::ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ))
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.verify_handshake(message, dss)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            _cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            self.verify_handshake(message, dss)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            vec![rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
        }
    }

    impl PinVerifier {
        /// Check the handshake signature against the pinned key.
        fn verify_handshake(
            &self,
            message: &[u8],
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            use p256::ecdsa::signature::Verifier as _;
            if dss.scheme != rustls::SignatureScheme::ECDSA_NISTP256_SHA256 {
                return Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::BadSignature,
                ));
            }
            // TLS carries ECDSA signatures in DER, not JWS raw form.
            let signature = p256::ecdsa::Signature::from_der(dss.signature()).map_err(|_| {
                rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
            })?;
            self.verifying_key
                .verify(message, &signature)
                .map(|()| rustls::client::danger::HandshakeSignatureValid::assertion())
                .map_err(|_| {
                    rustls::Error::InvalidCertificate(rustls::CertificateError::BadSignature)
                })
        }
    }

    impl SigningBackend for ScriptedBackend {
        fn certificate_chain(&self, _purpose: SignPurpose) -> Vec<OwnedCert> {
            self.chain.clone()
        }

        fn sign<'a>(
            &self,
            request: &'a SignRequest<'a>,
        ) -> Result<VerifiedReply<'a>, BackendFailure> {
            let hash = match request.hash() {
                HashAlg::Sha256 => HashAlgorithm::Sha256,
                HashAlg::Sha384 => HashAlgorithm::Sha384,
                HashAlg::Sha512 => HashAlgorithm::Sha512,
                HashAlg::Sha1 => {
                    return Err(BackendFailure::SigningUnavailable(
                        "unsupported hash".to_owned(),
                    ));
                }
            };
            let signature = self.key.sign_raw_with(hash, request.message().as_bytes());
            request.verify(UnvalidatedSignature::new(&signature))
        }
    }

    /// Serve one request on an ephemeral loopback port and answer it
    /// over real TLS.
    fn round_trip(request: &[u8]) -> Result<Vec<u8>, Box<dyn core::error::Error>> {
        let directory = crate::test_util::TempDir::new("scs-server")?;
        let obtained = crate::scs_identity::obtain_in(directory.path())?;
        let config = server_config(&obtained.identity)?;
        let backend = ScriptedBackend::rsa_2048()?;
        let manager = refineid_scs::TransactionManager::new();
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        let answer = std::thread::scope(|scope| -> Result<Vec<u8>, Box<dyn core::error::Error>> {
            let server = scope
                .spawn(|| run_listener(&listener, &config, &backend, &manager, false, Some(1)));
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            let verifier = Arc::new(PinVerifier {
                pinned: obtained.identity.cert_der.clone(),
                verifying_key: *obtained.identity.key.verifying_key(),
            });
            let client = rustls::ClientConfig::builder_with_provider(provider.into())
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth();
            let name = rustls::pki_types::ServerName::try_from("localhost")?.to_owned();
            let mut connection = rustls::ClientConnection::new(Arc::new(client), name)?;
            let mut socket = std::net::TcpStream::connect(address)?;
            let mut tls = rustls::Stream::new(&mut connection, &mut socket);
            tls.write_all(request)?;
            tls.flush()?;
            let mut answer = Vec::new();
            tls.read_to_end(&mut answer)?;
            let status = server.join().map_err(|_| "server thread")?;
            check_true(
                status == crate::exit_status::ExitStatus::Ok.into(),
                "server exits ok",
            )?;
            Ok(answer)
        })?;
        Ok(answer)
    }

    /// A version request round-trips over TLS.
    #[test]
    fn version_round_trip() -> TestResult {
        let answer = round_trip(b"GET /version HTTP/1.1\r\nContent-Length: 0\r\n\r\n")?;
        let text = core::str::from_utf8(&answer).map_err(|_| "response is text")?;
        check_true(text.starts_with("HTTP/1.1 200 OK\r\n"), "status")?;
        check_true(text.contains("\"version\":\"1.3\""), "version")
    }

    /// A JSON sign round-trips over TLS with the scripted backend.
    #[test]
    fn sign_round_trip() -> TestResult {
        let body = "{\"content\":\"eA==\",\"contentType\":\"data\",\"selector\":{\"keyusages\":[\"nonRepudiation\"]}}";
        let request = format!(
            "POST /sign HTTP/1.1\r\nOrigin: https://example.com\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        let answer = round_trip(request.as_bytes())?;
        let text = core::str::from_utf8(&answer).map_err(|_| "response is text")?;
        check_true(text.starts_with("HTTP/1.1 200 OK\r\n"), "status")?;
        check_true(text.contains("\"status\":\"ok\""), "signed")?;
        check_true(
            text.contains("\"signatureAlgorithm\":\"SHA256withRSA\""),
            "algorithm",
        )
    }

    /// A version request can be served while another connection is connected.
    #[test]
    fn concurrent_connections_stay_responsive() -> TestResult {
        let directory = crate::test_util::TempDir::new("scs-server-concurrent")?;
        let obtained = crate::scs_identity::obtain_in(directory.path())?;
        let config = server_config(&obtained.identity)?;
        let backend = ScriptedBackend::rsa_2048()?;
        let manager = refineid_scs::TransactionManager::new();
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        std::thread::scope(|scope| -> Result<(), Box<dyn core::error::Error>> {
            const CONCURRENT_TEST_LIMIT: u64 = 2;
            let server = scope.spawn(|| {
                run_listener(
                    &listener,
                    &config,
                    &backend,
                    &manager,
                    false,
                    Some(CONCURRENT_TEST_LIMIT),
                )
            });
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            let verifier = Arc::new(PinVerifier {
                pinned: obtained.identity.cert_der.clone(),
                verifying_key: *obtained.identity.key.verifying_key(),
            });
            let client_config = Arc::new(
                rustls::ClientConfig::builder_with_provider(provider.into())
                    .with_safe_default_protocol_versions()?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth(),
            );
            let name = rustls::pki_types::ServerName::try_from("localhost")?.to_owned();

            // Client 1 connects and performs TLS handshake, then pauses before sending request.
            let mut conn1 = rustls::ClientConnection::new(client_config.clone(), name.clone())?;
            let mut sock1 = std::net::TcpStream::connect(address)?;
            let mut tls1 = rustls::Stream::new(&mut conn1, &mut sock1);

            // Client 2 connects concurrently and requests /version.
            let mut conn2 = rustls::ClientConnection::new(client_config.clone(), name)?;
            let mut sock2 = std::net::TcpStream::connect(address)?;
            let mut tls2 = rustls::Stream::new(&mut conn2, &mut sock2);
            tls2.write_all(b"GET /version HTTP/1.1\r\nContent-Length: 0\r\n\r\n")?;
            tls2.flush()?;
            let mut answer2 = Vec::new();
            tls2.read_to_end(&mut answer2)?;
            let text2 = core::str::from_utf8(&answer2)?;
            check_true(
                text2.starts_with("HTTP/1.1 200 OK\r\n"),
                "concurrent status",
            )?;

            // Complete client 1's request.
            tls1.write_all(b"GET /version HTTP/1.1\r\nContent-Length: 0\r\n\r\n")?;
            tls1.flush()?;
            let mut answer1 = Vec::new();
            tls1.read_to_end(&mut answer1)?;
            let text1 = core::str::from_utf8(&answer1)?;
            check_true(text1.starts_with("HTTP/1.1 200 OK\r\n"), "client 1 status")?;

            let status = server.join().map_err(|_| "server thread")?;
            check_true(
                status == crate::exit_status::ExitStatus::Ok.into(),
                "server exits ok",
            )
        })?;
        Ok(())
    }

    /// Connections past the concurrency cap are dropped immediately without
    /// spawning extra threads, and slots are freed once active connections end.
    #[test]
    fn excess_connections_are_dropped_at_concurrency_cap() -> TestResult {
        let directory = crate::test_util::TempDir::new("scs-server-cap")?;
        let obtained = crate::scs_identity::obtain_in(directory.path())?;
        let config = server_config(&obtained.identity)?;
        let backend = ScriptedBackend::rsa_2048()?;
        let manager = refineid_scs::TransactionManager::new();
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let address = listener.local_addr()?;
        const CAP_TEST_ACCEPTED_LIMIT: u64 = 3;
        const CAP_TEST_CONCURRENCY: usize = 1;
        const PROBE_TIMEOUT_SECS: u64 = 2;
        const PROBE_BUFFER_LEN: usize = 16;
        const SLOT_RELEASE_POLL_MS: u64 = 5;

        let limiter = ConnectionLimiter::new(CAP_TEST_CONCURRENCY);
        std::thread::scope(|scope| -> Result<(), Box<dyn core::error::Error>> {
            let server = scope.spawn(|| {
                run_listener_with_limiter(
                    &listener,
                    &config,
                    &backend,
                    &manager,
                    false,
                    Some(CAP_TEST_ACCEPTED_LIMIT),
                    &limiter,
                )
            });
            let provider = rustls::crypto::aws_lc_rs::default_provider();
            let verifier = Arc::new(PinVerifier {
                pinned: obtained.identity.cert_der.clone(),
                verifying_key: *obtained.identity.key.verifying_key(),
            });
            let client_config = Arc::new(
                rustls::ClientConfig::builder_with_provider(provider.into())
                    .with_safe_default_protocol_versions()?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth(),
            );
            let name = rustls::pki_types::ServerName::try_from("localhost")?.to_owned();

            // Hold the single worker slot open with client 1 after completing TLS handshake.
            let mut conn1 = rustls::ClientConnection::new(client_config.clone(), name.clone())?;
            let mut sock1 = std::net::TcpStream::connect(address)?;
            let mut tls1 = rustls::Stream::new(&mut conn1, &mut sock1);
            // Send part of the HTTP request so the server thread has definitely entered serve_one.
            tls1.write_all(b"GET /version HTTP/1.1\r\n")?;
            tls1.flush()?;

            // Client 2 arrives while the cap (1) is saturated and must be closed cleanly.
            let mut sock2 = std::net::TcpStream::connect(address)?;
            sock2.set_read_timeout(Some(Duration::from_secs(PROBE_TIMEOUT_SECS)))?;
            let mut probe = [0_u8; PROBE_BUFFER_LEN];
            let read_res = sock2.read(&mut probe);
            let closed = matches!(read_res, Ok(0) | Err(_));
            check_true(closed, "excess connection is closed without spawning")?;

            // Finish client 1 and wait for its worker thread to release the slot.
            tls1.write_all(b"Content-Length: 0\r\n\r\n")?;
            tls1.flush()?;
            let mut answer1 = Vec::new();
            tls1.read_to_end(&mut answer1)?;
            let text1 = core::str::from_utf8(&answer1)?;
            check_true(text1.starts_with("HTTP/1.1 200 OK\r\n"), "client 1 ok")?;
            drop(sock1);

            let deadline = std::time::Instant::now() + Duration::from_secs(PROBE_TIMEOUT_SECS);
            while limiter.active() != 0 && std::time::Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(SLOT_RELEASE_POLL_MS));
            }
            check_true(limiter.active() == 0, "worker slot released after client 1")?;

            // Client 3 now succeeds after the slot is freed.
            let mut conn3 = rustls::ClientConnection::new(client_config, name)?;
            let mut sock3 = std::net::TcpStream::connect(address)?;
            let mut tls3 = rustls::Stream::new(&mut conn3, &mut sock3);
            tls3.write_all(b"GET /version HTTP/1.1\r\nContent-Length: 0\r\n\r\n")?;
            tls3.flush()?;
            let mut answer3 = Vec::new();
            tls3.read_to_end(&mut answer3)?;
            let text3 = core::str::from_utf8(&answer3)?;
            check_true(text3.starts_with("HTTP/1.1 200 OK\r\n"), "client 3 ok")?;

            let status = server.join().map_err(|_| "server thread")?;
            check_true(
                status == crate::exit_status::ExitStatus::Ok.into(),
                "server exits ok",
            )
        })?;
        Ok(())
    }
}
