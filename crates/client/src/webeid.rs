// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! Native Web eID (`eu.webeid`) protocol, validation, and card operations.
//!
//! Implements the native messaging host wire protocol spoken by the official
//! Web eID browser extension (`web-eid-webextension`) for Estonian TARA
//! (`www.eesti.ee`) and other Web eID relying parties:
//!
//! - 4-byte native-endian length-prefixed compact UTF-8 JSON frames on stdio.
//! - Startup version handshake (`{"version":"2.6.0"}`).
//! - Commands: `authenticate`, `get-signing-certificate`, `sign`, and `quit`.
//! - Counter-safe preflight inspection, 1-try retry floor enforcement,
//!   EstEID 2025 initial PIN 2 change enforcement (`DF 2F == 00`),
//!   atomic transactional PC/SC PIN sequence with serial + certificate
//!   re-check across the PIN prompt, card reset on exit, and fail-closed
//!   local signature verification against the card's certificate public key.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::Ipv6Addr;

use refineid_apdu::{Aid, CardTransport};
use refineid_auth::{
    AuthError, Pin1, Pin2, PinChangeRecord, PinOps as _, PinReferenceScheme, PinSlot, PinStatus,
    VerifyOutcome, check_retry_floor_with_scheme, read_pin_change_record_with_scheme,
};
use refineid_card_ops::CardOpsBackend;
use refineid_cms::container::{
    EcdsaP256, EcdsaP384, RsaPkcs1Sha256, RsaPkcs1Sha384, RsaPkcs1Sha512, Signature,
};
use refineid_cms::x509::{
    Certificate, EcCurve, OwnedCert, PublicKeyAlgorithm, extract_rsa_public_key,
};
use refineid_digest::{EcdsaPrehash, Sha256, Sha384, Sha512, UnvalidatedDigest};
use refineid_pcsc::{ReaderAccessCap, ReaderBackend, ReaderBackendOps as _};
use refineid_pkcs15::{CertSlot, ChipSerial, PKCS15_AID, Pkcs15Ops as _, render_chip_serial};
use refineid_sign::{
    KeyRef, P384PrehashInt, QualifiedUnlockError, SignError, SignOps as _, SignScheme, SigningKey,
};
use serde_json::{Value, json};

use crate::card_sign::{
    ResolvedKeyTarget, discover_authentication_certificate,
    discover_qualified_signature_certificate, is_slot_absent_error,
};

/// Protocol compatibility version advertised in the startup handshake to
/// `web-eid-webextension`.
pub const NATIVE_APP_VERSION: &str = "2.6.0";
/// Web eID authentication token format identifier.
pub const AUTH_TOKEN_FORMAT: &str = "web-eid:1.0";
/// RefineID provenance URI prefix embedded in `appVersion`.
const APP_VERSION_PREFIX: &str = "https://refineid.fi/releases/unix/";

/// Web eID error code returned when the user cancels a dialog.
pub const ERR_USER_CANCELLED: &str = "ERR_WEBEID_USER_CANCELLED";
/// Web eID error code returned when command arguments fail validation.
pub const ERR_INVALID_ARGUMENT: &str = "ERR_WEBEID_NATIVE_INVALID_ARGUMENT";
/// Web eID error code returned for fatal native / smart-card errors.
pub const ERR_NATIVE_FATAL: &str = "ERR_WEBEID_NATIVE_FATAL";

/// Native messaging frame length header width in bytes (`u32`).
const FRAME_HEADER_BYTES: usize = 4;
/// Minimum accepted native messaging JSON payload size (`web-eid-app`).
const MIN_MESSAGE_BYTES: usize = 5;
/// Maximum accepted native messaging JSON payload size (`web-eid-app`).
const MAX_MESSAGE_BYTES: usize = 8192;
/// Minimum Web eID `challengeNonce` length in ASCII characters (256-bit base64).
const MIN_CHALLENGE_NONCE_LEN: usize = 44;
/// Maximum Web eID `challengeNonce` length in ASCII characters.
const MAX_CHALLENGE_NONCE_LEN: usize = 128;
/// Maximum display length for an HTTPS origin shown in a consent dialog.
const MAX_ORIGIN_LEN: usize = 256;
/// Standard HTTPS default port rejected in non-canonical origin strings.
const HTTPS_DEFAULT_PORT: u16 = 443;
/// SHA-256 digest byte length.
const SHA256_BYTES: usize = 32;
/// SHA-384 digest byte length.
const SHA384_BYTES: usize = 48;
/// SHA-512 digest byte length.
const SHA512_BYTES: usize = 64;
/// Number of digests concatenated in the Web eID auth payload (`H(origin) || H(nonce)`).
const CONCATENATED_HASH_COUNT: usize = 2;
/// Standard Estonian eID pristine PIN retry limit.
const ESTONIAN_RETRY_LIMIT: u8 = 3;
/// Standard FINEID pristine PIN retry limit.
const FINEID_RETRY_LIMIT: u8 = 5;
/// Minimum length of a trailing CN identifier token stripped from display names.
const MIN_IDENTIFIER_LEN: usize = 6;
/// Maximum length of a trailing CN identifier token stripped from display names.
const MAX_IDENTIFIER_LEN: usize = 20;

/// Validated canonical HTTPS relying-party origin (`https://host[:port]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebEidOrigin(String);

impl WebEidOrigin {
    /// Parse and validate a canonical Web eID HTTPS origin string.
    ///
    /// # Errors
    /// Returns [`WebEidError`] (`ERR_WEBEID_NATIVE_INVALID_ARGUMENT`) when `raw`
    /// is not a canonical `https://host[:port]` origin.
    pub fn parse(raw: &str) -> Result<Self, WebEidError> {
        if raw.is_empty()
            || raw.len() > MAX_ORIGIN_LEN
            || !raw.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(WebEidError::invalid_argument("Invalid origin encoding"));
        }
        let Some(authority) = raw.strip_prefix("https://") else {
            return Err(WebEidError::invalid_argument(
                "Origin must use the https scheme",
            ));
        };
        if authority.is_empty()
            || authority.contains('/')
            || authority.contains('?')
            || authority.contains('#')
            || authority.contains('@')
            || authority.contains('\\')
        {
            return Err(WebEidError::invalid_argument(
                "Origin must contain only scheme, host, and optional port",
            ));
        }
        if let Some(rest) = authority.strip_prefix('[') {
            let Some((ipv6, tail)) = rest.split_once(']') else {
                return Err(WebEidError::invalid_argument("Malformed bracketed host"));
            };
            let Ok(addr) = ipv6.parse::<Ipv6Addr>() else {
                return Err(WebEidError::invalid_argument("Invalid IPv6 host in origin"));
            };
            if ipv6 != addr.to_string() {
                return Err(WebEidError::invalid_argument(
                    "Non-canonical IPv6 host in origin",
                ));
            }
            if let Some(port) = tail.strip_prefix(':') {
                validate_port(port)?;
            } else if !tail.is_empty() {
                return Err(WebEidError::invalid_argument(
                    "Trailing characters in origin",
                ));
            }
        } else {
            let host = if let Some((h, port)) = authority.split_once(':') {
                validate_port(port)?;
                h
            } else {
                authority
            };
            validate_hostname(host)?;
        }
        Ok(Self(raw.to_owned()))
    }

    /// Borrow the canonical HTTPS origin string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn validate_port(port: &str) -> Result<(), WebEidError> {
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WebEidError::invalid_argument("Invalid port in origin"));
    }
    if port.starts_with('0') {
        return Err(WebEidError::invalid_argument("Invalid port in origin"));
    }
    let parsed: u16 = port
        .parse()
        .map_err(|_| WebEidError::invalid_argument("Port out of range"))?;
    if parsed == 0 || parsed == HTTPS_DEFAULT_PORT {
        return Err(WebEidError::invalid_argument(
            "Default or zero port is not allowed in canonical origin",
        ));
    }
    Ok(())
}

fn validate_hostname(host: &str) -> Result<(), WebEidError> {
    if host.is_empty() || host.starts_with('.') || host.contains("..") {
        return Err(WebEidError::invalid_argument("Invalid host in origin"));
    }
    let trimmed_root = host.strip_suffix('.').unwrap_or(host);
    if trimmed_root.is_empty() {
        return Err(WebEidError::invalid_argument("Invalid host in origin"));
    }
    for label in trimmed_root.split('.') {
        if label.is_empty()
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(WebEidError::invalid_argument("Invalid hostname label"));
        }
    }
    Ok(())
}

/// Digest algorithm names accepted by Web eID `sign`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebEidHashFunction {
    /// SHA-256 (32 bytes).
    Sha256,
    /// SHA-384 (48 bytes).
    Sha384,
    /// SHA-512 (64 bytes).
    Sha512,
}

impl WebEidHashFunction {
    /// Parse a Web eID `hashFunction` wire string (`SHA-256`, `SHA-384`, `SHA-512`).
    ///
    /// # Errors
    /// Returns [`WebEidError`] (`ERR_WEBEID_NATIVE_INVALID_ARGUMENT`) on unsupported names.
    pub fn parse(raw: &str) -> Result<Self, WebEidError> {
        match raw {
            "SHA-256" => Ok(Self::Sha256),
            "SHA-384" => Ok(Self::Sha384),
            "SHA-512" => Ok(Self::Sha512),
            _ => Err(WebEidError::invalid_argument("Unsupported hash function")),
        }
    }

    /// Expected digest byte length.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => SHA256_BYTES,
            Self::Sha384 => SHA384_BYTES,
            Self::Sha512 => SHA512_BYTES,
        }
    }

    /// Wire name returned inside `signatureAlgorithm.hashFunction`.
    #[must_use]
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }
}

/// Validated Web eID native command received from the browser extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebEidCommand {
    /// Clean shutdown requested by the extension.
    Quit,
    /// Authenticate the cardholder to `origin` by signing `challenge_nonce`.
    Authenticate {
        /// Requesting HTTPS origin.
        origin: WebEidOrigin,
        /// Relying-party challenge nonce (44..=128 ASCII chars).
        challenge_nonce: String,
        /// Optional UI language hint.
        lang: Option<String>,
    },
    /// Return the card's qualified signing certificate and supported algorithms.
    GetSigningCertificate {
        /// Requesting HTTPS origin.
        origin: WebEidOrigin,
        /// Optional UI language hint.
        lang: Option<String>,
    },
    /// Sign a pre-computed document digest with the qualified signing key.
    Sign {
        /// Requesting HTTPS origin.
        origin: WebEidOrigin,
        /// DER-encoded signing certificate selected by the caller.
        certificate_der: Vec<u8>,
        /// Pre-computed digest bytes matching `hash_function`.
        hash: Vec<u8>,
        /// Digest algorithm used to produce `hash`.
        hash_function: WebEidHashFunction,
        /// Optional UI language hint.
        lang: Option<String>,
    },
}

impl WebEidCommand {
    /// Parse a decoded JSON object received over Web eID native messaging.
    ///
    /// # Errors
    /// Returns [`WebEidError`] (`ERR_WEBEID_NATIVE_INVALID_ARGUMENT`) on malformed commands.
    pub fn parse_value(root: &Value) -> Result<Self, WebEidError> {
        let obj = root
            .as_object()
            .ok_or_else(|| WebEidError::invalid_argument("Message must be a JSON object"))?;
        let command = obj
            .get("command")
            .and_then(Value::as_str)
            .ok_or_else(|| WebEidError::invalid_argument("Missing command name"))?;
        if command == "quit" {
            return Ok(Self::Quit);
        }
        let args = obj
            .get("arguments")
            .and_then(Value::as_object)
            .ok_or_else(|| WebEidError::invalid_argument("Missing arguments object"))?;

        match command {
            "authenticate" => parse_authenticate_args(args),
            "get-signing-certificate" => parse_get_signing_certificate_args(args),
            "sign" => parse_sign_args(args),
            _ => Err(WebEidError::invalid_argument("Unsupported Web eID command")),
        }
    }

    /// Requesting origin for interactive commands, or `None` for `Quit`.
    #[must_use]
    pub fn origin(&self) -> Option<&WebEidOrigin> {
        match self {
            Self::Quit => None,
            Self::Authenticate { origin, .. }
            | Self::GetSigningCertificate { origin, .. }
            | Self::Sign { origin, .. } => Some(origin),
        }
    }
}

fn optional_lang(args: &serde_json::Map<String, Value>) -> Option<String> {
    args.get("lang")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn required_string<'a>(
    args: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, WebEidError> {
    args.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| WebEidError::invalid_argument("Missing or empty required argument"))
}

fn parse_authenticate_args(
    args: &serde_json::Map<String, Value>,
) -> Result<WebEidCommand, WebEidError> {
    let origin = WebEidOrigin::parse(required_string(args, "origin")?)?;
    let challenge_nonce = required_string(args, "challengeNonce")?;
    let len = challenge_nonce.len();
    if !(MIN_CHALLENGE_NONCE_LEN..=MAX_CHALLENGE_NONCE_LEN).contains(&len)
        || !challenge_nonce.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(WebEidError::invalid_argument(
            "Challenge nonce length or encoding is invalid",
        ));
    }
    Ok(WebEidCommand::Authenticate {
        origin,
        challenge_nonce: challenge_nonce.to_owned(),
        lang: optional_lang(args),
    })
}

fn parse_get_signing_certificate_args(
    args: &serde_json::Map<String, Value>,
) -> Result<WebEidCommand, WebEidError> {
    let origin = WebEidOrigin::parse(required_string(args, "origin")?)?;
    Ok(WebEidCommand::GetSigningCertificate {
        origin,
        lang: optional_lang(args),
    })
}

fn parse_sign_args(args: &serde_json::Map<String, Value>) -> Result<WebEidCommand, WebEidError> {
    let origin = WebEidOrigin::parse(required_string(args, "origin")?)?;
    let cert_b64 = required_string(args, "certificate")?;
    let certificate_der = crate::text::base64_decode(cert_b64)
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(|| WebEidError::invalid_argument("Invalid base64 certificate"))?;
    let hash_b64 = required_string(args, "hash")?;
    let hash = crate::text::base64_decode(hash_b64)
        .ok_or_else(|| WebEidError::invalid_argument("Invalid base64 hash"))?;
    let hash_function = WebEidHashFunction::parse(required_string(args, "hashFunction")?)?;
    if hash.len() != hash_function.digest_len() {
        return Err(WebEidError::invalid_argument(
            "Hash length does not match hashFunction",
        ));
    }
    if UnvalidatedDigest::new(&hash).is_degenerate() {
        return Err(WebEidError::invalid_argument(
            "Hash must not be a degenerate sentinel digest",
        ));
    }
    Ok(WebEidCommand::Sign {
        origin,
        certificate_der,
        hash,
        hash_function,
        lang: optional_lang(args),
    })
}

/// Typed Web eID error mapped directly onto the extension's error JSON shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebEidError {
    /// Web eID wire error code (`ERR_WEBEID_*`).
    pub code: &'static str,
    /// Human-readable error message (never carrying PIN or cardholder PII).
    pub message: String,
}

impl WebEidError {
    /// Construct a user-cancelled error.
    #[must_use]
    pub fn user_cancelled() -> Self {
        Self {
            code: ERR_USER_CANCELLED,
            message: "User cancelled".to_owned(),
        }
    }

    /// Construct an invalid-argument error.
    #[must_use]
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self {
            code: ERR_INVALID_ARGUMENT,
            message: message.into(),
        }
    }

    /// Construct a fatal native/card error.
    #[must_use]
    pub fn fatal(message: impl Into<String>) -> Self {
        Self {
            code: ERR_NATIVE_FATAL,
            message: message.into(),
        }
    }

    /// Serialize into the Web eID native error JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        json!({
            "error": {
                "code": self.code,
                "message": self.message,
            }
        })
    }
}

impl fmt::Display for WebEidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for WebEidError {}

/// Supported on-card key profile for Web eID operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebEidKeyProfile {
    /// ECDSA on NIST P-384 (EstEID 2025, FINEID v4.0).
    EcdsaP384,
    /// ECDSA on NIST P-256.
    EcdsaP256,
    /// RSA PKCS#1 v1.5.
    RsaPkcs1,
}

impl WebEidKeyProfile {
    /// Determine key profile from a parsed X.509 certificate.
    ///
    /// # Errors
    /// Returns [`WebEidError`] (`ERR_WEBEID_NATIVE_FATAL`) on unsupported key algorithms.
    pub fn from_cert(cert: &Certificate<'_>) -> Result<Self, WebEidError> {
        match cert.spki.algorithm() {
            PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => Ok(Self::EcdsaP384),
            PublicKeyAlgorithm::Ec(EcCurve::Secp256r1) => Ok(Self::EcdsaP256),
            PublicKeyAlgorithm::Rsa { .. } => Ok(Self::RsaPkcs1),
            PublicKeyAlgorithm::Ec(_) | PublicKeyAlgorithm::Other => {
                Err(WebEidError::fatal("Unsupported card key algorithm"))
            }
        }
    }

    /// Whether this key profile and card scheme support signing `hash`.
    #[must_use]
    pub const fn supports_signing(
        self,
        scheme: PinReferenceScheme,
        hash: WebEidHashFunction,
    ) -> bool {
        match (self, scheme, hash) {
            (Self::EcdsaP384, _, _) => true,
            (Self::EcdsaP256, _, WebEidHashFunction::Sha256) => true,
            (Self::EcdsaP256, _, _) => false,
            (Self::RsaPkcs1, PinReferenceScheme::Organizational, WebEidHashFunction::Sha256) => {
                true
            }
            (Self::RsaPkcs1, PinReferenceScheme::Organizational, _) => false,
            (Self::RsaPkcs1, _, _) => true,
        }
    }

    /// JWS algorithm name used in Web eID `authenticate` tokens.
    #[must_use]
    pub const fn auth_jws_algorithm(self) -> &'static str {
        match self {
            Self::EcdsaP384 => "ES384",
            Self::EcdsaP256 => "ES256",
            Self::RsaPkcs1 => "RS256",
        }
    }

    /// Hash function used for `H(H(origin) || H(challengeNonce))`.
    #[must_use]
    pub const fn auth_hash_function(self) -> WebEidHashFunction {
        match self {
            Self::EcdsaP384 => WebEidHashFunction::Sha384,
            Self::EcdsaP256 | Self::RsaPkcs1 => WebEidHashFunction::Sha256,
        }
    }

    /// Web eID `signatureAlgorithm` descriptor for `sign` and `get-signing-certificate`.
    #[must_use]
    pub fn signature_algorithm_json(self, hash: WebEidHashFunction) -> Value {
        match self {
            Self::EcdsaP384 | Self::EcdsaP256 => json!({
                "cryptoAlgorithm": "ECC",
                "hashFunction": hash.wire_name(),
                "paddingScheme": "NONE",
            }),
            Self::RsaPkcs1 => json!({
                "cryptoAlgorithm": "RSA",
                "hashFunction": hash.wire_name(),
                "paddingScheme": "PKCS1.5",
            }),
        }
    }

    /// Supported signing algorithms advertised by `get-signing-certificate`
    /// for `scheme`, derived from [`Self::supports_signing`].
    #[must_use]
    pub fn supported_signing_algorithms_json(self, scheme: PinReferenceScheme) -> Vec<Value> {
        const CANDIDATES: &[WebEidHashFunction] = &[
            WebEidHashFunction::Sha256,
            WebEidHashFunction::Sha384,
            WebEidHashFunction::Sha512,
        ];
        CANDIDATES
            .iter()
            .copied()
            .filter(|&hash| self.supports_signing(scheme, hash))
            .map(|hash| self.signature_algorithm_json(hash))
            .collect()
    }
}

/// Counter-safe card preview gathered before showing a Web eID UI prompt.
#[derive(Debug, Clone)]
pub struct WebEidCardPreview {
    /// Bound chip serial (`EF.TokenInfo`), verified again before signing.
    pub serial: ChipSerial,
    /// Cardholder display line extracted from the certificate subject.
    pub holder_name: String,
    /// DER-encoded certificate for this command's key slot.
    pub cert_der: Vec<u8>,
    /// Card's resolved PIN reference numbering scheme.
    pub scheme: PinReferenceScheme,
    /// Key target selected for signing.
    pub key_target: ResolvedKeyTarget,
    /// Optional discovered application AID (e.g. EstEID 2025).
    pub discovered_aid: Option<Aid>,
    /// PIN slot gating the requested key (`Pin1` for auth, `Pin2` for sign).
    pub pin_slot: PinSlot,
    /// Key profile of the certificate public key.
    pub key_profile: WebEidKeyProfile,
    /// Remaining PIN retries reported by the preflight probe, if known.
    pub retries_left: Option<u8>,
    /// Pristine retry limit for the card's scheme (`3` for EstEID, `5` for FINEID).
    pub retry_limit: u8,
}

/// Outcome of one PIN-verified Web eID signing or authentication attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebEidExecutionOutcome {
    /// Completed successfully with the JSON payload to send back to the extension.
    Succeeded(Value),
    /// The card refused the PIN; retries remain above the 1-try floor so the UI may retry.
    WrongPin {
        /// Remaining retries reported by the card after the failed attempt.
        retries_left: u8,
    },
}

/// Native messaging handshake payload written immediately on startup.
#[must_use]
pub fn handshake_message() -> Value {
    json!({ "version": NATIVE_APP_VERSION })
}

/// RefineID provenance URI embedded in authentication tokens.
#[must_use]
pub fn app_version_uri() -> String {
    format!("{APP_VERSION_PREFIX}{}", crate::VERSION)
}

/// Read one native-messaging frame from `reader`.
///
/// # Errors
/// Returns [`WebEidError`] on truncated/out-of-range frames or invalid JSON.
pub fn read_native_message<R: Read>(reader: &mut R) -> Result<Option<WebEidCommand>, WebEidError> {
    let mut header = [0u8; FRAME_HEADER_BYTES];
    let mut read_total = 0usize;
    while read_total < FRAME_HEADER_BYTES {
        match reader.read(&mut header[read_total..]) {
            Ok(0) => {
                if read_total == 0 {
                    return Ok(None);
                }
                return Err(WebEidError::fatal("Truncated native message header"));
            }
            Ok(n) => read_total += n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(WebEidError::fatal("Failed reading native message header")),
        }
    }
    let length = u32::from_ne_bytes(header) as usize;
    if !(MIN_MESSAGE_BYTES..=MAX_MESSAGE_BYTES).contains(&length) {
        return Err(WebEidError::invalid_argument(
            "Native message length is out of range",
        ));
    }
    let mut body = vec![0u8; length];
    reader
        .read_exact(&mut body)
        .map_err(|_| WebEidError::fatal("Failed reading native message body"))?;
    let parsed: Value = serde_json::from_slice(&body)
        .map_err(|_| WebEidError::invalid_argument("Malformed JSON payload"))?;
    WebEidCommand::parse_value(&parsed).map(Some)
}

/// Write one length-prefixed compact JSON frame to `writer` and flush.
///
/// # Errors
/// Returns `io::Error` if serialization or writing fails.
pub fn write_native_message<W: Write>(writer: &mut W, payload: &Value) -> io::Result<()> {
    let body = serde_json::to_vec(payload)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    let len = u32::try_from(body.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Response exceeds u32 length"))?;
    writer.write_all(&len.to_ne_bytes())?;
    writer.write_all(&body)?;
    writer.flush()
}

/// Compute `H(UTF8(origin)) || H(UTF8(challenge_nonce))` as specified by Web eID v1.0.
#[must_use]
pub fn authentication_signed_payload(
    origin: &WebEidOrigin,
    challenge_nonce: &str,
    hash_function: WebEidHashFunction,
) -> Vec<u8> {
    match hash_function {
        WebEidHashFunction::Sha256 => {
            let mut out = Vec::with_capacity(SHA256_BYTES * CONCATENATED_HASH_COUNT);
            out.extend_from_slice(Sha256::of(origin.as_str().as_bytes()).as_bytes());
            out.extend_from_slice(Sha256::of(challenge_nonce.as_bytes()).as_bytes());
            out
        }
        WebEidHashFunction::Sha384 => {
            let mut out = Vec::with_capacity(SHA384_BYTES * CONCATENATED_HASH_COUNT);
            out.extend_from_slice(Sha384::of(origin.as_str().as_bytes()).as_bytes());
            out.extend_from_slice(Sha384::of(challenge_nonce.as_bytes()).as_bytes());
            out
        }
        WebEidHashFunction::Sha512 => {
            let mut out = Vec::with_capacity(SHA512_BYTES * CONCATENATED_HASH_COUNT);
            out.extend_from_slice(Sha512::of(origin.as_str().as_bytes()).as_bytes());
            out.extend_from_slice(Sha512::of(challenge_nonce.as_bytes()).as_bytes());
            out
        }
    }
}

/// Build the Web eID `get-signing-certificate` response payload from `preview`.
#[must_use]
pub fn signing_certificate_response(preview: &WebEidCardPreview) -> Value {
    json!({
        "certificate": refineid_doc_sign::base64::encode(&preview.cert_der),
        "supportedSignatureAlgorithms": preview
            .key_profile
            .supported_signing_algorithms_json(preview.scheme),
    })
}

/// Counter-safe card inspection for `command` before prompting the user.
///
/// # Errors
/// Returns [`WebEidError`] on card absence, retry-floor refusal, unchanged
/// EstEID initial PIN 2, certificate mismatch, or unsupported key algorithm.
pub fn inspect_for_command<B>(
    backend: &B,
    command: &WebEidCommand,
) -> Result<WebEidCardPreview, WebEidError>
where
    B: ReaderBackend,
    B::Transport: CardTransport,
{
    let is_signing = matches!(
        command,
        WebEidCommand::GetSigningCertificate { .. } | WebEidCommand::Sign { .. }
    );
    let reader = backend
        .pick_single_reader(None)
        .map_err(|_| WebEidError::fatal("No supported identity card found in a reader"))?;
    let mut transport = backend
        .open_exclusive(&reader, ReaderAccessCap::Read)
        .map_err(|_| WebEidError::fatal("Could not open smart card session"))?;
    let serial = read_live_serial(&mut transport)?;
    let scheme = transport
        .resolve_pin_reference_scheme()
        .map_err(|_| WebEidError::fatal("Could not determine card PIN scheme"))?;
    let (cert_der, key_target, discovered_aid) =
        resolve_credential(&mut transport, is_signing, scheme)?;
    select_key_context(&mut transport, is_signing, scheme, discovered_aid.as_ref())?;

    let pin_slot = if is_signing {
        PinSlot::Pin2
    } else {
        PinSlot::Pin1
    };
    let status = transport
        .pin_status_with_scheme(scheme, pin_slot)
        .map_err(|_| WebEidError::fatal("Could not read PIN retry counter"))?;
    if check_retry_floor_with_scheme(pin_slot.into(), status, scheme).is_err() {
        return Err(WebEidError::fatal(
            "PIN retry counter is too low; reset the PIN in RefineID first.",
        ));
    }
    refineid_auth::activation::require_activated(
        &mut transport,
        scheme,
        None,
        Some((pin_slot, status)),
    )
    .map_err(map_auth_error)?;
    if is_signing && scheme == PinReferenceScheme::Estonian {
        match read_pin_change_record_with_scheme(&mut transport, scheme, PinSlot::Pin2) {
            Ok(PinChangeRecord::Unchanged) => {
                return Err(WebEidError::fatal(
                    "Change PIN 2 in RefineID before signing.",
                ));
            }
            Ok(PinChangeRecord::Changed | PinChangeRecord::Unreadable) => {}
            Err(_) => return Err(WebEidError::fatal("Could not verify PIN 2 state")),
        }
    }

    let owned = OwnedCert::from_der(&cert_der)
        .map_err(|_| WebEidError::fatal("Card certificate could not be parsed"))?;
    let cert = owned.view();
    let key_profile = WebEidKeyProfile::from_cert(&cert)?;

    if let WebEidCommand::Sign {
        certificate_der,
        hash,
        hash_function,
        ..
    } = command
    {
        if *certificate_der != cert_der {
            return Err(WebEidError::fatal(
                "Inserted card does not match the requested signing certificate",
            ));
        }
        if !key_profile.supports_signing(scheme, *hash_function) {
            return Err(WebEidError::invalid_argument(
                "Card key does not support the requested hash function",
            ));
        }
        validate_sign_digest(key_profile, *hash_function, hash)?;
    }

    let holder_name = extract_holder_name(&cert);
    let retries_left = match status {
        PinStatus::Remaining(retries) => Some(retries.get()),
        PinStatus::Locked => Some(0),
        PinStatus::Verified | PinStatus::NoInfo | PinStatus::Other(_) => None,
    };
    let retry_limit = if scheme == PinReferenceScheme::Estonian {
        ESTONIAN_RETRY_LIMIT
    } else {
        FINEID_RETRY_LIMIT
    };

    if read_live_serial(&mut transport)? != serial {
        return Err(WebEidError::fatal("Card changed during inspection"));
    }

    Ok(WebEidCardPreview {
        serial,
        holder_name,
        cert_der,
        scheme,
        key_target,
        discovered_aid,
        pin_slot,
        key_profile,
        retries_left,
        retry_limit,
    })
}

/// Execute Web eID `authenticate` inside a single atomic transactional
/// PIN sequence that resets the card on exit, re-verifying serial and
/// certificate before `VERIFY`.
///
/// # Errors
/// Returns [`WebEidError`] on card swap, retry-floor refusal, PIN lockout,
/// or signing / local-verify failure.
pub fn execute_authenticate<B>(
    backend: &B,
    preview: &WebEidCardPreview,
    origin: &WebEidOrigin,
    challenge_nonce: &str,
    pin: Pin1,
) -> Result<WebEidExecutionOutcome, WebEidError>
where
    B: CardOpsBackend,
{
    let hash_function = preview.key_profile.auth_hash_function();
    let owned = OwnedCert::from_der(&preview.cert_der)
        .map_err(|_| WebEidError::fatal("Card certificate could not be parsed"))?;
    let cert = owned.view();
    let reader = backend
        .pick_single_reader(None)
        .map_err(|_| WebEidError::fatal("No supported identity card found in a reader"))?;

    let signed_payload = authentication_signed_payload(origin, challenge_nonce, hash_function);
    let digest = match hash_function {
        WebEidHashFunction::Sha256 => Sha256::of(&signed_payload).as_bytes().to_vec(),
        WebEidHashFunction::Sha384 => Sha384::of(&signed_payload).as_bytes().to_vec(),
        WebEidHashFunction::Sha512 => Sha512::of(&signed_payload).as_bytes().to_vec(),
    };

    let card = backend
        .open_exclusive(&reader, ReaderAccessCap::PinSequence)
        .map_err(|_| WebEidError::fatal("Could not open smart card session"))?;
    let raw_sig = backend
        .run_pin_sequence(card, |transport| {
            verify_card_unchanged(transport, preview, false)?;
            select_key_context(
                transport,
                false,
                preview.scheme,
                preview.discovered_aid.as_ref(),
            )?;
            let outcome = transport
                .verify_pin1_with_scheme(preview.scheme, pin)
                .map_err(map_auth_error)?;
            if let Some(wrong) = handle_verify_outcome(PinSlot::Pin1, preview.scheme, outcome)? {
                return Ok(Err(wrong));
            }
            let sign_scheme = SignScheme::from(preview.scheme);
            let key = match preview.key_target {
                ResolvedKeyTarget::DiscoveredAuth(key_ref) => {
                    transport.authentication_key_with_reference(sign_scheme, key_ref)
                }
                ResolvedKeyTarget::Fixed(_) | ResolvedKeyTarget::DiscoveredQualified(_) => {
                    transport.authentication_key(sign_scheme)
                }
            };
            sign_and_verify_digest(
                key,
                preview.scheme,
                preview.key_profile,
                hash_function,
                &digest,
                &cert,
            )
            .map(Ok)
        })
        .map_err(|_| WebEidError::fatal("Could not open smart card session"))??;

    let raw_sig = match raw_sig {
        Ok(sig) => sig,
        Err(wrong_pin) => return Ok(wrong_pin),
    };

    Ok(WebEidExecutionOutcome::Succeeded(json!({
        "unverifiedCertificate": refineid_doc_sign::base64::encode(&preview.cert_der),
        "algorithm": preview.key_profile.auth_jws_algorithm(),
        "signature": refineid_doc_sign::base64::encode(&raw_sig),
        "format": AUTH_TOKEN_FORMAT,
        "appVersion": app_version_uri(),
    })))
}

/// Execute Web eID `sign` over a pre-computed `hash` inside an atomic
/// transactional PIN sequence that resets the card on exit.
///
/// # Errors
/// Returns [`WebEidError`] on invalid hash length, card swap, retry-floor
/// refusal, PIN lockout, or signing / local-verify failure.
pub fn execute_sign<B>(
    backend: &B,
    preview: &WebEidCardPreview,
    hash: &[u8],
    hash_function: WebEidHashFunction,
    pin: Pin2,
) -> Result<WebEidExecutionOutcome, WebEidError>
where
    B: CardOpsBackend,
{
    if !preview
        .key_profile
        .supports_signing(preview.scheme, hash_function)
    {
        return Err(WebEidError::invalid_argument(
            "Card key does not support the requested hash function",
        ));
    }
    validate_sign_digest(preview.key_profile, hash_function, hash)?;
    let owned = OwnedCert::from_der(&preview.cert_der)
        .map_err(|_| WebEidError::fatal("Card certificate could not be parsed"))?;
    let cert = owned.view();
    let reader = backend
        .pick_single_reader(None)
        .map_err(|_| WebEidError::fatal("No supported identity card found in a reader"))?;

    let card = backend
        .open_exclusive(&reader, ReaderAccessCap::PinSequence)
        .map_err(|_| WebEidError::fatal("Could not open smart card session"))?;
    let raw_sig = backend
        .run_pin_sequence(card, |transport| {
            verify_card_unchanged(transport, preview, true)?;
            if let Some(aid) = preview.discovered_aid.as_ref()
                && aid.as_bytes() != PKCS15_AID
            {
                transport
                    .select_application(aid)
                    .map_err(|_| WebEidError::fatal("Could not select card application"))?;
            }
            let sign_scheme = SignScheme::from(preview.scheme);
            let unlocked = match preview.key_target {
                ResolvedKeyTarget::DiscoveredQualified(key_ref) => {
                    transport.unlock_qualified_key_with_reference(sign_scheme, key_ref, pin)
                }
                ResolvedKeyTarget::Fixed(_) | ResolvedKeyTarget::DiscoveredAuth(_) => {
                    transport.unlock_qualified_key(sign_scheme, pin)
                }
            };
            let key = match unlocked {
                Ok(key) => key,
                Err(QualifiedUnlockError::Pin2ChangeRequired) => {
                    return Err(WebEidError::fatal(
                        "Change PIN 2 in RefineID before signing.",
                    ));
                }
                Err(QualifiedUnlockError::PinRefused(outcome)) => {
                    return match handle_verify_outcome(PinSlot::Pin2, preview.scheme, outcome)? {
                        Some(wrong) => Ok(Err(wrong)),
                        None => Err(WebEidError::fatal("PIN verification failed")),
                    };
                }
                Err(QualifiedUnlockError::Directory(_)) => {
                    return Err(WebEidError::fatal("Signature directory unavailable"));
                }
                Err(QualifiedUnlockError::Verify(err)) => return Err(map_auth_error(err)),
            };
            sign_and_verify_digest(
                key,
                preview.scheme,
                preview.key_profile,
                hash_function,
                hash,
                &cert,
            )
            .map(Ok)
        })
        .map_err(|_| WebEidError::fatal("Could not open smart card session"))??;

    let raw_sig = match raw_sig {
        Ok(sig) => sig,
        Err(wrong_pin) => return Ok(wrong_pin),
    };

    Ok(WebEidExecutionOutcome::Succeeded(json!({
        "signature": refineid_doc_sign::base64::encode(&raw_sig),
        "signatureAlgorithm": preview.key_profile.signature_algorithm_json(hash_function),
    })))
}

fn verify_card_unchanged<T: CardTransport>(
    transport: &mut T,
    preview: &WebEidCardPreview,
    is_signing: bool,
) -> Result<(), WebEidError> {
    if read_live_serial(transport)? != preview.serial {
        return Err(WebEidError::fatal("Card changed during PIN entry"));
    }
    let live_scheme = transport
        .resolve_pin_reference_scheme()
        .map_err(|_| WebEidError::fatal("Could not determine card PIN scheme"))?;
    if live_scheme != preview.scheme {
        return Err(WebEidError::fatal("Card profile changed during PIN entry"));
    }
    let (live_cert, live_key_target, live_aid) =
        resolve_credential(transport, is_signing, live_scheme)?;
    if live_cert != preview.cert_der
        || live_key_target != preview.key_target
        || live_aid != preview.discovered_aid
    {
        return Err(WebEidError::fatal(
            "Card credential changed during PIN entry",
        ));
    }
    Ok(())
}

fn read_live_serial<T: CardTransport>(transport: &mut T) -> Result<ChipSerial, WebEidError> {
    let token = transport
        .read_token_info()
        .map_err(|_| WebEidError::fatal("Could not read card serial"))?;
    let hex = token
        .serial_number_hex()
        .cloned()
        .ok_or_else(|| WebEidError::fatal("Card serial is unavailable"))?;
    Ok(render_chip_serial(hex))
}

fn resolve_credential<T: CardTransport>(
    transport: &mut T,
    is_signing: bool,
    scheme: PinReferenceScheme,
) -> Result<(Vec<u8>, ResolvedKeyTarget, Option<Aid>), WebEidError> {
    match (is_signing, scheme) {
        (false, PinReferenceScheme::Estonian) => {
            let (cert, profile) = discover_authentication_certificate(transport, false)
                .map_err(|_| WebEidError::fatal("Authentication certificate unavailable"))?;
            Ok((
                cert.as_bytes().to_vec(),
                ResolvedKeyTarget::DiscoveredAuth(profile.auth_key_reference()),
                Some(profile.application_aid().clone()),
            ))
        }
        (true, PinReferenceScheme::Estonian) => {
            let (cert, profile) = discover_qualified_signature_certificate(transport, false)
                .map_err(|_| WebEidError::fatal("Signing certificate unavailable"))?;
            Ok((
                cert.as_bytes().to_vec(),
                ResolvedKeyTarget::DiscoveredQualified(profile.sign_key_reference()),
                Some(profile.application_aid().clone()),
            ))
        }
        (false, _) => {
            let cert = match transport.read_certificate(CertSlot::Authentication) {
                Ok(cert) => cert,
                Err(err) if is_slot_absent_error(&err) => transport
                    .read_certificate(CertSlot::AuthenticationAlt)
                    .map_err(|_| WebEidError::fatal("Authentication certificate unavailable"))?,
                Err(_) => {
                    return Err(WebEidError::fatal("Authentication certificate unavailable"));
                }
            };
            Ok((
                cert.as_bytes().to_vec(),
                ResolvedKeyTarget::Fixed(KeyRef::Auth),
                None,
            ))
        }
        (true, _) => {
            let cert = match transport.read_certificate(CertSlot::Signature) {
                Ok(cert) => cert,
                Err(err) if is_slot_absent_error(&err) => transport
                    .read_certificate(CertSlot::SignatureAlt)
                    .map_err(|_| WebEidError::fatal("Signing certificate unavailable"))?,
                Err(_) => {
                    return Err(WebEidError::fatal("Signing certificate unavailable"));
                }
            };
            Ok((
                cert.as_bytes().to_vec(),
                ResolvedKeyTarget::Fixed(KeyRef::Sign),
                None,
            ))
        }
    }
}

fn select_key_context<T: CardTransport>(
    transport: &mut T,
    is_signing: bool,
    scheme: PinReferenceScheme,
    discovered_aid: Option<&Aid>,
) -> Result<(), WebEidError> {
    if let Some(aid) = discovered_aid
        && aid.as_bytes() != PKCS15_AID
    {
        transport
            .select_application(aid)
            .map_err(|_| WebEidError::fatal("Could not select card application"))?;
    } else if is_signing && scheme == PinReferenceScheme::Organizational {
        transport
            .select_esign_directory()
            .map_err(|_| WebEidError::fatal("Signature directory unavailable"))?;
    }
    Ok(())
}

fn map_auth_error<E: fmt::Display>(err: AuthError<E>) -> WebEidError {
    match err {
        AuthError::ActivationRequired(_) => {
            WebEidError::fatal("Activate the card in RefineID first.")
        }
        AuthError::ActivationUnconfirmed | AuthError::ActivationChannelRefused => {
            WebEidError::fatal("Card activation could not be confirmed.")
        }
        AuthError::RetryFloor(_) => {
            WebEidError::fatal("PIN retry counter is too low; reset the PIN in RefineID first.")
        }
        AuthError::Pin2ChangeRequired => {
            WebEidError::fatal("Change PIN 2 in RefineID before signing.")
        }
        AuthError::PinLength(_) => WebEidError::fatal("PIN length is not accepted by the card"),
        AuthError::Transport(_)
        | AuthError::Outcome(_)
        | AuthError::UnsupportedSlot { .. }
        | AuthError::PinNotAwaitingActivation(_)
        | AuthError::Command(_) => WebEidError::fatal("PIN verification failed"),
    }
}

fn handle_verify_outcome(
    slot: PinSlot,
    scheme: PinReferenceScheme,
    outcome: VerifyOutcome,
) -> Result<Option<WebEidExecutionOutcome>, WebEidError> {
    match outcome {
        VerifyOutcome::Ok => Ok(None),
        VerifyOutcome::WrongPin { retries_left } => {
            if check_retry_floor_with_scheme(
                slot.into(),
                PinStatus::Remaining(retries_left),
                scheme,
            )
            .is_err()
            {
                Err(WebEidError::fatal(
                    "PIN rejected; only one attempt left. Reset the PIN in RefineID.",
                ))
            } else {
                Ok(Some(WebEidExecutionOutcome::WrongPin {
                    retries_left: retries_left.get(),
                }))
            }
        }
        VerifyOutcome::Locked => Err(WebEidError::fatal("PIN is blocked")),
        VerifyOutcome::Other(_) => Err(WebEidError::fatal("PIN verification failed")),
    }
}

fn sign_and_verify_digest<T: CardTransport>(
    key: SigningKey<'_, T>,
    scheme: PinReferenceScheme,
    key_profile: WebEidKeyProfile,
    hash_function: WebEidHashFunction,
    digest: &[u8],
    cert: &Certificate<'_>,
) -> Result<Vec<u8>, WebEidError> {
    match key_profile {
        WebEidKeyProfile::EcdsaP384 => {
            let point = cert
                .spki
                .ec_public_key_point()
                .ok_or_else(|| WebEidError::fatal("EC public key unavailable"))?;
            match hash_function {
                WebEidHashFunction::Sha256 => {
                    let fixed = to_fixed::<SHA256_BYTES>(digest)?;
                    let sha256 = Sha256::from_bytes(fixed);
                    let raw = key
                        .sign_prehashed_sha256_ecdsa(sha256)
                        .map_err(map_sign_error)?
                        .into_bytes();
                    if point
                        .verify_p384_sha256_raw(Signature::<EcdsaP384>::new(raw.clone()), sha256)
                        .is_err()
                    {
                        return Err(WebEidError::fatal("Signature failed local verification"));
                    }
                    Ok(raw)
                }
                WebEidHashFunction::Sha384 => {
                    let fixed = to_fixed::<SHA384_BYTES>(digest)?;
                    let sha384 = Sha384::from_bytes(fixed);
                    let raw = key
                        .sign_prehashed_sha384_ecdsa(sha384)
                        .map_err(map_sign_error)?
                        .into_bytes();
                    if point
                        .verify_p384_sha384_raw(Signature::<EcdsaP384>::new(raw.clone()), sha384)
                        .is_err()
                    {
                        return Err(WebEidError::fatal("Signature failed local verification"));
                    }
                    Ok(raw)
                }
                WebEidHashFunction::Sha512 => {
                    let fixed = to_fixed::<SHA512_BYTES>(digest)?;
                    let sha512 = Sha512::from_bytes(fixed);
                    let raw = key
                        .sign_prehashed_sha512_ecdsa(sha512)
                        .map_err(map_sign_error)?
                        .into_bytes();
                    if point
                        .verify_p384_sha512_raw(Signature::<EcdsaP384>::new(raw.clone()), sha512)
                        .is_err()
                    {
                        return Err(WebEidError::fatal("Signature failed local verification"));
                    }
                    Ok(raw)
                }
            }
        }
        WebEidKeyProfile::EcdsaP256 => {
            let point = cert
                .spki
                .ec_public_key_point()
                .ok_or_else(|| WebEidError::fatal("EC public key unavailable"))?;
            match hash_function {
                WebEidHashFunction::Sha256 => {
                    let fixed = to_fixed::<SHA256_BYTES>(digest)?;
                    let sha256 = Sha256::from_bytes(fixed);
                    let raw = key
                        .sign_prehashed_sha256_ecdsa_p256(sha256)
                        .map_err(map_sign_error)?
                        .into_bytes();
                    if point
                        .verify_p256_sha256_raw(Signature::<EcdsaP256>::new(raw.clone()), sha256)
                        .is_err()
                    {
                        return Err(WebEidError::fatal("Signature failed local verification"));
                    }
                    Ok(raw)
                }
                WebEidHashFunction::Sha384 | WebEidHashFunction::Sha512 => Err(
                    WebEidError::invalid_argument("P-256 supports SHA-256 digests only"),
                ),
            }
        }
        WebEidKeyProfile::RsaPkcs1 => {
            let public = extract_rsa_public_key(&cert.spki.to_der())
                .ok_or_else(|| WebEidError::fatal("RSA public key unavailable"))?;
            if scheme == PinReferenceScheme::Organizational
                && hash_function != WebEidHashFunction::Sha256
            {
                return Err(WebEidError::invalid_argument(
                    "Organizational card supports SHA-256 digests only",
                ));
            }
            let (raw, verified) = match hash_function {
                WebEidHashFunction::Sha256 => {
                    let sha256 = Sha256::from_bytes(to_fixed::<SHA256_BYTES>(digest)?);
                    let raw = key
                        .sign_prehashed_sha256_rsa(sha256)
                        .map_err(map_sign_error)?
                        .into_bytes();
                    let verified = public
                        .verify_pkcs1v15_sha256_digest(
                            sha256,
                            &Signature::<RsaPkcs1Sha256>::new(raw.clone()),
                        )
                        .is_ok();
                    (raw, verified)
                }
                WebEidHashFunction::Sha384 => {
                    let sha384 = Sha384::from_bytes(to_fixed::<SHA384_BYTES>(digest)?);
                    let raw = key
                        .sign_prehashed_sha384_rsa(sha384)
                        .map_err(map_sign_error)?
                        .into_bytes();
                    let verified = public
                        .verify_pkcs1v15_sha384_digest(
                            sha384,
                            &Signature::<RsaPkcs1Sha384>::new(raw.clone()),
                        )
                        .is_ok();
                    (raw, verified)
                }
                WebEidHashFunction::Sha512 => {
                    let sha512 = Sha512::from_bytes(to_fixed::<SHA512_BYTES>(digest)?);
                    let raw = key
                        .sign_prehashed_sha512_rsa(sha512)
                        .map_err(map_sign_error)?
                        .into_bytes();
                    let verified = public
                        .verify_pkcs1v15_sha512_digest(
                            sha512,
                            &Signature::<RsaPkcs1Sha512>::new(raw.clone()),
                        )
                        .is_ok();
                    (raw, verified)
                }
            };
            if !verified {
                return Err(WebEidError::fatal("Signature failed local verification"));
            }
            Ok(raw)
        }
    }
}

fn validate_sign_digest(
    key_profile: WebEidKeyProfile,
    hash_function: WebEidHashFunction,
    hash: &[u8],
) -> Result<(), WebEidError> {
    if hash.len() != hash_function.digest_len() {
        return Err(WebEidError::invalid_argument(
            "Hash length does not match hashFunction",
        ));
    }
    let unvalidated = UnvalidatedDigest::new(hash);
    if unvalidated.is_degenerate() {
        return Err(WebEidError::invalid_argument(
            "Hash must not be a degenerate sentinel digest",
        ));
    }
    if key_profile == WebEidKeyProfile::EcdsaP384 && hash_function == WebEidHashFunction::Sha512 {
        let prehash = EcdsaPrehash::from_unvalidated(unvalidated).map_err(|_| {
            WebEidError::invalid_argument("Hash must not be a degenerate sentinel digest")
        })?;
        P384PrehashInt::from_ecdsa_prehash(prehash).map_err(|_| {
            WebEidError::invalid_argument("SHA-512 digest truncates to a degenerate P-384 prehash")
        })?;
    }
    Ok(())
}

fn to_fixed<const N: usize>(slice: &[u8]) -> Result<[u8; N], WebEidError> {
    slice
        .try_into()
        .map_err(|_| WebEidError::invalid_argument("Digest byte length mismatch"))
}

fn map_sign_error<E: fmt::Display>(_: SignError<E>) -> WebEidError {
    WebEidError::fatal("Card signing operation failed")
}

fn is_identifier_token(token: &str) -> bool {
    let len = token.chars().count();
    (MIN_IDENTIFIER_LEN..=MAX_IDENTIFIER_LEN).contains(&len)
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && token.bytes().any(|b| b.is_ascii_digit())
}

fn clean_common_name(common_name: &str) -> String {
    let trimmed = common_name.trim();
    if trimmed.contains(',') {
        let segments: Vec<&str> = trimmed
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if segments.len() > 1
            && let Some(last) = segments.last()
            && is_identifier_token(last)
        {
            return segments[..segments.len() - 1].join(" ");
        }
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() > 1
        && let Some(last) = parts.last()
        && is_identifier_token(last)
    {
        return parts[..parts.len() - 1].join(" ");
    }
    trimmed.to_owned()
}

fn extract_holder_name(cert: &Certificate<'_>) -> String {
    if let Some(cn) = cert.subject.common_name() {
        let cleaned = clean_common_name(cn.as_str());
        if !cleaned.is_empty() {
            return cleaned;
        }
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(last) = cert.subject.surname() {
        parts.push(last.to_string());
    }
    let given = cert.subject.given_names();
    if let Some(first) = given.first.as_ref() {
        parts.push(first.to_string());
    }
    if let Some(second) = given.second.as_ref() {
        parts.push(second.to_string());
    }
    for extra in &given.additional {
        parts.push(extra.to_string());
    }
    if !parts.is_empty() {
        return parts.join(" ");
    }
    "Identity Card".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{TestResult, check, check_true};

    const VALID_ORIGIN: &str = "https://tara.ria.ee";
    const VALID_NONCE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqr";
    const BELOW_MIN_FRAME_LEN: u32 = 2;
    const ABOVE_MAX_FRAME_LEN: u32 = 9000;

    #[test]
    fn unactivated_card_withholds_web_eid_certificates() -> TestResult {
        use crate::test_card::{SyntheticBackend, SyntheticCard, TRIES_SERVED};
        let mut card = SyntheticCard::with_tries(TRIES_SERVED)?;
        card.pin2_changed = Some(false);
        let backend = SyntheticBackend::one_reader(true, card.clone());
        for command in [
            WebEidCommand::Authenticate {
                origin: WebEidOrigin::parse(VALID_ORIGIN)?,
                challenge_nonce: VALID_NONCE.to_owned(),
                lang: None,
            },
            WebEidCommand::GetSigningCertificate {
                origin: WebEidOrigin::parse(VALID_ORIGIN)?,
                lang: None,
            },
        ] {
            check(
                &inspect_for_command(&backend, &command).err(),
                &Some(WebEidError::fatal("Activate the card in RefineID first.")),
                "factory card",
            )?;
        }
        check(&card.credential_or_sign_apdu_count(), &0, "no credentials")
    }

    #[test]
    fn origin_validation_accepts_canonical_https_and_rejects_invalid() -> TestResult {
        let ok = WebEidOrigin::parse(VALID_ORIGIN)?;
        check(ok.as_str(), VALID_ORIGIN, "valid origin")?;
        let with_port = WebEidOrigin::parse("https://example.com:8443")?;
        check(
            with_port.as_str(),
            "https://example.com:8443",
            "origin with port",
        )?;
        let ipv6 = WebEidOrigin::parse("https://[::1]:8443")?;
        check(ipv6.as_str(), "https://[::1]:8443", "ipv6 origin")?;
        let trailing_dot = WebEidOrigin::parse("https://example.com.")?;
        check(
            trailing_dot.as_str(),
            "https://example.com.",
            "fqdn trailing dot",
        )?;

        for bad in [
            "http://tara.ria.ee",
            "https://tara.ria.ee/path",
            "https://tara.ria.ee?q=1",
            "https://tara.ria.ee#frag",
            "https://user@tara.ria.ee",
            "https://tara.ria.ee:0",
            "https://tara.ria.ee:443",
            "https://tara.ria.ee:0443",
            "https://a:b:8443",
            "https://[not-ipv6]",
            "https://UPPER.example.com",
            " https://tara.ria.ee",
            "https://tara.ria.ee ",
            "https://",
            "",
        ] {
            check_true(WebEidOrigin::parse(bad).is_err(), bad)?;
        }
        Ok(())
    }

    #[test]
    fn frame_round_trip_quit_and_eof() -> TestResult {
        let mut buf = Vec::new();
        let req = json!({
            "command": "authenticate",
            "arguments": {
                "origin": VALID_ORIGIN,
                "challengeNonce": VALID_NONCE,
                "lang": "en"
            }
        });
        write_native_message(&mut buf, &req)?;

        let mut cursor = io::Cursor::new(&buf);
        let decoded = read_native_message(&mut cursor)?;
        check(
            &decoded,
            &Some(WebEidCommand::Authenticate {
                origin: WebEidOrigin::parse(VALID_ORIGIN)?,
                challenge_nonce: VALID_NONCE.to_owned(),
                lang: Some("en".to_owned()),
            }),
            "decoded authenticate command",
        )?;

        let eof = read_native_message(&mut cursor)?;
        check(&eof, &None, "clean EOF")?;

        let quit_bare = json!({ "command": "quit" });
        check(
            &WebEidCommand::parse_value(&quit_bare)?,
            &WebEidCommand::Quit,
            "quit without arguments",
        )?;
        let quit_with_args = json!({ "command": "quit", "arguments": {} });
        check(
            &WebEidCommand::parse_value(&quit_with_args)?,
            &WebEidCommand::Quit,
            "quit with empty arguments",
        )?;
        Ok(())
    }

    #[test]
    fn frame_rejects_out_of_bounds_length() -> TestResult {
        let too_small = BELOW_MIN_FRAME_LEN.to_ne_bytes();
        let mut cursor = io::Cursor::new(&too_small[..]);
        check_true(read_native_message(&mut cursor).is_err(), "too small")?;

        let too_large = ABOVE_MAX_FRAME_LEN.to_ne_bytes();
        let mut cursor = io::Cursor::new(&too_large[..]);
        check_true(read_native_message(&mut cursor).is_err(), "too large")?;
        Ok(())
    }

    #[test]
    fn authentication_payload_concatenates_origin_and_nonce_hashes() -> TestResult {
        let origin = WebEidOrigin::parse(VALID_ORIGIN)?;
        let payload_384 =
            authentication_signed_payload(&origin, VALID_NONCE, WebEidHashFunction::Sha384);
        check(
            &payload_384.len(),
            &(SHA384_BYTES * CONCATENATED_HASH_COUNT),
            "sha384 payload len",
        )?;
        check(
            &payload_384[..SHA384_BYTES],
            Sha384::of(VALID_ORIGIN.as_bytes()).as_bytes().as_slice(),
            "origin sha384 prefix",
        )?;
        check(
            &payload_384[SHA384_BYTES..],
            Sha384::of(VALID_NONCE.as_bytes()).as_bytes().as_slice(),
            "nonce sha384 suffix",
        )?;

        let payload_256 =
            authentication_signed_payload(&origin, VALID_NONCE, WebEidHashFunction::Sha256);
        check(
            &payload_256.len(),
            &(SHA256_BYTES * CONCATENATED_HASH_COUNT),
            "sha256 payload len",
        )?;
        Ok(())
    }

    #[test]
    fn signing_algorithm_capabilities_match_scheme_and_key_profile() -> TestResult {
        let org_rsa = WebEidKeyProfile::RsaPkcs1
            .supported_signing_algorithms_json(PinReferenceScheme::Organizational);
        check(&org_rsa.len(), &1, "org RSA advertises SHA-256 only")?;
        check_true(
            !WebEidKeyProfile::RsaPkcs1.supports_signing(
                PinReferenceScheme::Organizational,
                WebEidHashFunction::Sha384,
            ),
            "org RSA rejects SHA-384",
        )?;
        check_true(
            !WebEidKeyProfile::EcdsaP256
                .supports_signing(PinReferenceScheme::Citizen, WebEidHashFunction::Sha384),
            "P-256 rejects SHA-384",
        )?;
        const ALL_SHA2_HASHES_COUNT: usize = 3;
        let est_p384 = WebEidKeyProfile::EcdsaP384
            .supported_signing_algorithms_json(PinReferenceScheme::Estonian);
        check(
            &est_p384.len(),
            &ALL_SHA2_HASHES_COUNT,
            "EstEID P-384 advertises SHA-256/384/512",
        )?;
        Ok(())
    }

    #[test]
    fn clean_common_name_strips_estonian_and_fineid_identifiers() -> TestResult {
        check(
            clean_common_name("SAMPLE,JANE DOE,38001010001").as_str(),
            "SAMPLE JANE DOE",
            "estonian comma CN",
        )?;
        check(
            clean_common_name("Smith-Jones, Anna 123456789X").as_str(),
            "Smith-Jones, Anna",
            "comma-containing FINEID CN",
        )?;
        Ok(())
    }

    #[test]
    fn nonce_bounds_are_enforced() -> TestResult {
        let short_req = json!({
            "command": "authenticate",
            "arguments": {
                "origin": VALID_ORIGIN,
                "challengeNonce": "too-short"
            }
        });
        check_true(
            WebEidCommand::parse_value(&short_req).is_err(),
            "short nonce rejected",
        )?;
        Ok(())
    }

    #[test]
    fn handshake_and_error_json_match_wire_contract() -> TestResult {
        let hello = handshake_message();
        check(
            &hello["version"].as_str(),
            &Some(NATIVE_APP_VERSION),
            "handshake version",
        )?;
        let cancelled = WebEidError::user_cancelled().to_json_value();
        check(
            &cancelled["error"]["code"].as_str(),
            &Some(ERR_USER_CANCELLED),
            "cancelled error code",
        )?;
        check_true(
            app_version_uri().starts_with(APP_VERSION_PREFIX),
            "RefineID appVersion provenance",
        )?;
        Ok(())
    }

    #[test]
    fn sign_rejects_degenerate_and_p384_truncated_degenerate_digests_before_pin() -> TestResult {
        const NON_ZERO_TAIL: u8 = 0x5A;
        let cert_b64 = refineid_doc_sign::base64::encode(b"synthetic-cert");

        let zero_sha256 = vec![0_u8; SHA256_BYTES];
        let ones_sha256 = vec![u8::MAX; SHA256_BYTES];
        let mut be_one_sha256 = vec![0_u8; SHA256_BYTES];
        be_one_sha256[SHA256_BYTES - 1] = 1;
        let mut le_one_sha256 = vec![0_u8; SHA256_BYTES];
        le_one_sha256[0] = 1;

        for bad in [&zero_sha256, &ones_sha256, &be_one_sha256, &le_one_sha256] {
            let req = json!({
                "command": "sign",
                "arguments": {
                    "origin": VALID_ORIGIN,
                    "certificate": cert_b64,
                    "hash": refineid_doc_sign::base64::encode(bad),
                    "hashFunction": "SHA-256"
                }
            });
            let err = WebEidCommand::parse_value(&req)
                .err()
                .ok_or("expected invalid_argument for degenerate digest")?;
            check(&err.code, &ERR_INVALID_ARGUMENT, "degenerate digest code")?;
        }

        // SHA-512 whose leftmost 48 bytes are all-zero (degenerate after P-384
        // truncation per NIST FIPS 186-5 section 6.4 step 3), while the full
        // 64-byte digest is non-degenerate for RSA.
        let mut truncated_zero_sha512 = vec![0_u8; SHA512_BYTES];
        truncated_zero_sha512[SHA384_BYTES] = NON_ZERO_TAIL;
        let err = validate_sign_digest(
            WebEidKeyProfile::EcdsaP384,
            WebEidHashFunction::Sha512,
            &truncated_zero_sha512,
        )
        .err()
        .ok_or("expected P-384 truncated-zero rejection")?;
        check(
            &err.code,
            &ERR_INVALID_ARGUMENT,
            "P-384 truncated-zero code",
        )?;
        validate_sign_digest(
            WebEidKeyProfile::RsaPkcs1,
            WebEidHashFunction::Sha512,
            &truncated_zero_sha512,
        )?;
        Ok(())
    }
}
