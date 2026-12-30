// Copyright 2026 Petri Koistinen
// SPDX-License-Identifier: Apache-2.0

//! The production SCS signing backend: one card session per
//! operation, the retry floor before any credential, and the
//! operator's own PIN prompt.
//!
//! Every sign prompts: a remembered PIN is never used, on either
//! slot. The prompt names the requesting origin verbatim and the
//! digest the card is about to sign, so the operator sees which site
//! wants a signature and what it is about to sign before typing.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use refineid_apdu::{Aid, CardTransport};
use refineid_auth::{
    AuthError, Pin1, Pin2, PinChangeRecord, PinOps as _, PinReferenceScheme, PinSlot, PinStatus,
    UnvalidatedSecret, VerifyOutcome, check_retry_floor_with_scheme,
    read_pin_change_record_with_scheme,
};
use refineid_card_ops::CardOpsBackend;
use refineid_cms::x509::{
    Certificate, EcCurve, OwnedCert, PublicKeyAlgorithm, UnvalidatedSignature,
};
use refineid_digest::{Sha256, Sha384, Sha512};
use refineid_pcsc::{ReaderAccessCap, ReaderBackend, ReaderBackendOps as _};
use refineid_pkcs15::{CertSlot, ChipSerial, PKCS15_AID, Pkcs15Ops as _, render_chip_serial};
use refineid_scs::{
    BackendFailure, HashAlg, SignPurpose, SignRequest, SigningBackend, VerifiedReply,
};
use refineid_sign::{
    KeyRef, QualifiedUnlockError, SignError, SignOps as _, SignScheme, SigningKey,
};

use crate::card_sign::{
    ResolvedKeyTarget, discover_authentication_certificate,
    discover_qualified_signature_certificate, is_slot_absent_error,
};
use crate::pin_source::PinEntryError;
use crate::scs_identity::grouped_hex;

/// Sliding-window length for per-origin prompt throttling (60s).
pub const PROMPT_WINDOW_SECONDS: u64 = 60;
/// Maximum PIN prompts one origin may trigger inside one window.
pub const PROMPT_MAXIMUM_PER_WINDOW: usize = 5;
/// Cooldown imposed on an origin after a cancelled or refused PIN prompt (10s).
pub const PROMPT_REFUSAL_COOLDOWN_SECONDS: u64 = 10;
/// Maximum distinct origin buckets held in the prompt rate limiter.
pub const PROMPT_MAX_TRACKED_ORIGINS: usize = 128;
/// Maximum characters displayed for an Origin in the consent prompt.
pub const MAX_ORIGIN_DISPLAY_CHARACTERS: usize = 96;
/// Maximum duration permitted for entering a PIN before timing out.
pub const PROMPT_TIMEOUT: Duration = Duration::from_secs(60);

/// Per-origin timestamps and refusal cooldown tracking.
#[derive(Debug)]
struct OriginBucket {
    timestamps: Vec<Instant>,
    cooldown_until: Option<Instant>,
    last_touched: Instant,
}

/// Sliding-window rate limiter and post-refusal cooldown guarding the SCS PIN prompt.
#[derive(Debug)]
pub struct ScsPromptRateLimiter {
    window: Duration,
    max_per_window: usize,
    refusal_cooldown: Duration,
    buckets: Mutex<HashMap<String, OriginBucket>>,
}

impl Default for ScsPromptRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl ScsPromptRateLimiter {
    /// Creates a rate limiter with standard policy: 60s window, 5 prompts max, 10s cooldown.
    #[must_use]
    pub fn new() -> Self {
        Self::with_bounds(
            Duration::from_secs(PROMPT_WINDOW_SECONDS),
            PROMPT_MAXIMUM_PER_WINDOW,
            Duration::from_secs(PROMPT_REFUSAL_COOLDOWN_SECONDS),
        )
    }

    /// Creates a rate limiter with explicit parameters.
    #[must_use]
    pub fn with_bounds(
        window: Duration,
        max_per_window: usize,
        refusal_cooldown: Duration,
    ) -> Self {
        Self {
            window,
            max_per_window,
            refusal_cooldown,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Checks if a prompt is permitted for `origin` at `now`, recording it if allowed.
    ///
    /// # Errors
    /// Returns a human-readable refusal message when throttled or cooling down.
    pub fn check_and_record_prompt(
        &self,
        origin: Option<&str>,
        now: Instant,
    ) -> Result<(), &'static str> {
        let key = origin.unwrap_or("(no-origin)");
        let mut state = self.buckets.lock().map_err(|_| "limiter lock poisoned")?;
        self.prune(&mut state, now);
        let bucket = state.entry(key.to_owned()).or_insert_with(|| OriginBucket {
            timestamps: Vec::new(),
            cooldown_until: None,
            last_touched: now,
        });
        if let Some(cooldown_until) = bucket.cooldown_until
            && now < cooldown_until
        {
            return Err("signature prompt is cooling down after a cancelled or refused PIN");
        }
        let cutoff = now.checked_sub(self.window).unwrap_or(now);
        bucket.timestamps.retain(|&ts| ts > cutoff);
        if bucket.timestamps.len() >= self.max_per_window {
            return Err("too many signature prompts from this origin; wait before retrying");
        }
        bucket.timestamps.push(now);
        bucket.cooldown_until = None;
        bucket.last_touched = now;
        Ok(())
    }

    /// Records a PIN refusal or cancellation, imposing the post-refusal cooldown.
    pub fn record_refusal(&self, origin: Option<&str>, now: Instant) {
        let key = origin.unwrap_or("(no-origin)");
        let until = now + self.refusal_cooldown;
        if let Ok(mut state) = self.buckets.lock() {
            self.prune(&mut state, now);
            let bucket = state.entry(key.to_owned()).or_insert_with(|| OriginBucket {
                timestamps: Vec::new(),
                cooldown_until: None,
                last_touched: now,
            });
            bucket.cooldown_until = Some(until);
            bucket.last_touched = now;
        }
    }

    fn prune(&self, state: &mut HashMap<String, OriginBucket>, now: Instant) {
        let cutoff = now.checked_sub(self.window).unwrap_or(now);
        state.retain(|_, bucket| {
            bucket.timestamps.retain(|&ts| ts > cutoff);
            let cooled_down = bucket.cooldown_until.is_none_or(|until| now >= until);
            !(bucket.timestamps.is_empty() && cooled_down)
        });
        while state.len() >= PROMPT_MAX_TRACKED_ORIGINS {
            if let Some(oldest_key) = state
                .iter()
                .min_by_key(|(_, b)| b.last_touched)
                .map(|(k, _)| k.clone())
            {
                state.remove(&oldest_key);
            } else {
                break;
            }
        }
    }
}

/// A cached card leaf set, bound strictly to the card's EF.TokenInfo serial.
#[derive(Debug, Clone)]
struct CachedCard {
    serial: Option<ChipSerial>,
    auth_leaf: Option<OwnedCert>,
    qualified_leaf: Option<OwnedCert>,
}

/// Ask the operator for the slot's PIN, naming the request.
pub type PromptFn = Box<
    dyn FnMut(PinSlot, Option<&str>, &[u8], &str) -> Result<UnvalidatedSecret, PinEntryError>
        + Send,
>;

/// The SCS signing backend over one reader backend.
pub struct ScsBackend<B> {
    backend: B,
    cached_card: Mutex<Option<CachedCard>>,
    prompt: Mutex<PromptFn>,
    rate_limiter: ScsPromptRateLimiter,
}

impl<B> core::fmt::Debug for ScsBackend<B> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ScsBackend").finish_non_exhaustive()
    }
}

impl<B> ScsBackend<B> {
    /// A backend prompting through `prompt`.
    pub fn with_prompt(backend: B, prompt: PromptFn) -> Self {
        Self {
            backend,
            cached_card: Mutex::new(None),
            prompt: Mutex::new(prompt),
            rate_limiter: ScsPromptRateLimiter::new(),
        }
    }

    /// Run the prompt; a poisoned prompt refuses without touching the card.
    fn ask(
        &self,
        slot: PinSlot,
        origin: Option<&str>,
        digest: &[u8],
        hash_name: &str,
    ) -> Result<UnvalidatedSecret, BackendFailure> {
        self.prompt
            .lock()
            .ok()
            .and_then(|mut prompt| prompt(slot, origin, digest, hash_name).ok())
            .ok_or_else(|| BackendFailure::CredentialRefused("PIN entry was cancelled".to_owned()))
    }

    /// The cached leaf for `purpose`, validated against the live card's
    /// EF.TokenInfo serial on every call.
    fn leaf(&self, purpose: SignPurpose) -> Result<OwnedCert, BackendFailure>
    where
        B: ReaderBackend,
        B::Transport: CardTransport,
    {
        let mut transport = match self.open_card() {
            Ok(t) => t,
            Err(e) => {
                if let Ok(mut held) = self.cached_card.lock() {
                    *held = None;
                }
                return Err(e);
            }
        };
        if transport.select_pkcs15_application().is_err() {
            if let Ok(mut held) = self.cached_card.lock() {
                *held = None;
            }
            return Err(BackendFailure::SigningUnavailable(
                "select application".to_owned(),
            ));
        }
        let live_serial = match live_token_serial(&mut transport) {
            Ok(serial) => serial,
            Err(e) => {
                if let Ok(mut held) = self.cached_card.lock() {
                    *held = None;
                }
                return Err(e);
            }
        };

        // A serial match alone cannot authorize publication on this insertion.
        let scheme = transport
            .resolve_pin_reference_scheme()
            .map_err(map_auth_failure)?;
        refineid_auth::activation::require_activated(&mut transport, scheme, None, None)
            .map_err(map_auth_failure)?;
        if let Ok(mut held) = self.cached_card.lock() {
            if let Some(cached) = held.as_mut()
                && live_serial.is_some()
                && cached.serial == live_serial
            {
                let cached_leaf = match purpose {
                    SignPurpose::Authentication => cached.auth_leaf.clone(),
                    SignPurpose::Qualified => cached.qualified_leaf.clone(),
                };
                if let Some(leaf) = cached_leaf {
                    return Ok(leaf);
                }
                let leaf = read_card_leaf(&mut transport, purpose, scheme)?;
                match purpose {
                    SignPurpose::Authentication => cached.auth_leaf = Some(leaf.clone()),
                    SignPurpose::Qualified => cached.qualified_leaf = Some(leaf.clone()),
                }
                return Ok(leaf);
            }
            let leaf = read_card_leaf(&mut transport, purpose, scheme)?;
            if live_serial.is_some() {
                let mut new_cached = CachedCard {
                    serial: live_serial,
                    auth_leaf: None,
                    qualified_leaf: None,
                };
                match purpose {
                    SignPurpose::Authentication => new_cached.auth_leaf = Some(leaf.clone()),
                    SignPurpose::Qualified => new_cached.qualified_leaf = Some(leaf.clone()),
                }
                *held = Some(new_cached);
            } else {
                *held = None;
            }
            Ok(leaf)
        } else {
            read_card_leaf(&mut transport, purpose, scheme)
        }
    }

    /// Open a card session on the single reader.
    fn open_card(&self) -> Result<B::Transport, BackendFailure>
    where
        B: ReaderBackend,
        B::Transport: CardTransport,
    {
        let reader = self
            .backend
            .pick_single_reader(None)
            .map_err(|_| BackendFailure::SigningUnavailable("no card session".to_owned()))?;
        self.backend
            .open_exclusive(&reader, ReaderAccessCap::Read)
            .map_err(|_| BackendFailure::SigningUnavailable("no card session".to_owned()))
    }
}

/// Credential material resolved for one SCS signing purpose under the card's
/// resolved [`PinReferenceScheme`].
struct ResolvedPurposeCredential {
    leaf: OwnedCert,
    key_target: ResolvedKeyTarget,
    discovered_aid: Option<Aid>,
}

/// Parse DER certificate bytes read from a card into a validated [`OwnedCert`].
fn parse_card_leaf(der: &[u8]) -> Result<OwnedCert, BackendFailure> {
    OwnedCert::from_der(der)
        .map_err(|_| BackendFailure::SigningUnavailable("card certificate unavailable".to_owned()))
}

/// Resolve the certificate leaf, signing key target, and optional
/// application AID for `purpose` under `scheme`.
fn resolve_purpose_credential<T: CardTransport>(
    transport: &mut T,
    purpose: SignPurpose,
    scheme: PinReferenceScheme,
) -> Result<ResolvedPurposeCredential, BackendFailure> {
    match (purpose, scheme) {
        (SignPurpose::Authentication, PinReferenceScheme::Estonian) => {
            let (cert, profile) =
                discover_authentication_certificate(transport, false).map_err(|_| {
                    BackendFailure::SigningUnavailable(
                        "authentication profile unavailable".to_owned(),
                    )
                })?;
            Ok(ResolvedPurposeCredential {
                leaf: parse_card_leaf(cert.as_bytes())?,
                key_target: ResolvedKeyTarget::DiscoveredAuth(profile.auth_key_reference()),
                discovered_aid: Some(profile.application_aid().clone()),
            })
        }
        (SignPurpose::Qualified, PinReferenceScheme::Estonian) => {
            let (cert, profile) = discover_qualified_signature_certificate(transport, false)
                .map_err(|_| {
                    BackendFailure::SigningUnavailable(
                        "qualified signature profile unavailable".to_owned(),
                    )
                })?;
            Ok(ResolvedPurposeCredential {
                leaf: parse_card_leaf(cert.as_bytes())?,
                key_target: ResolvedKeyTarget::DiscoveredQualified(profile.sign_key_reference()),
                discovered_aid: Some(profile.application_aid().clone()),
            })
        }
        (SignPurpose::Authentication, _) => {
            let cert = match transport.read_certificate(CertSlot::Authentication) {
                Ok(cert) => cert,
                Err(err) if is_slot_absent_error(&err) => transport
                    .read_certificate(CertSlot::AuthenticationAlt)
                    .map_err(|_| {
                        BackendFailure::SigningUnavailable(
                            "card certificate unavailable".to_owned(),
                        )
                    })?,
                Err(_) => {
                    return Err(BackendFailure::SigningUnavailable(
                        "card certificate unavailable".to_owned(),
                    ));
                }
            };
            Ok(ResolvedPurposeCredential {
                leaf: parse_card_leaf(cert.as_bytes())?,
                key_target: ResolvedKeyTarget::Fixed(KeyRef::Auth),
                discovered_aid: None,
            })
        }
        (SignPurpose::Qualified, _) => {
            let cert = match transport.read_certificate(CertSlot::Signature) {
                Ok(cert) => cert,
                Err(err) if is_slot_absent_error(&err) => transport
                    .read_certificate(CertSlot::SignatureAlt)
                    .map_err(|_| {
                        BackendFailure::SigningUnavailable(
                            "card certificate unavailable".to_owned(),
                        )
                    })?,
                Err(_) => {
                    return Err(BackendFailure::SigningUnavailable(
                        "card certificate unavailable".to_owned(),
                    ));
                }
            };
            Ok(ResolvedPurposeCredential {
                leaf: parse_card_leaf(cert.as_bytes())?,
                key_target: ResolvedKeyTarget::Fixed(KeyRef::Sign),
                discovered_aid: None,
            })
        }
    }
}

/// Read the slot's leaf from `transport` using the same scheme-aware resolver
/// as [`ScsBackend::sign_inner`].
fn read_card_leaf<T: CardTransport>(
    transport: &mut T,
    purpose: SignPurpose,
    scheme: PinReferenceScheme,
) -> Result<OwnedCert, BackendFailure> {
    resolve_purpose_credential(transport, purpose, scheme).map(|resolved| resolved.leaf)
}

/// Validated card state gathered from one session before prompting or signing.
struct PreparedSignSession {
    bound: ChipSerial,
    scheme: PinReferenceScheme,
    leaf: OwnedCert,
    key_target: ResolvedKeyTarget,
    discovered_aid: Option<Aid>,
}

/// Confirm the selected leaf, activation state, retry floor, and EstEID PIN 2
/// policy on `transport` before prompting or presenting a credential.
fn prepare_sign_session<T: CardTransport>(
    transport: &mut T,
    request: &SignRequest<'_>,
) -> Result<PreparedSignSession, BackendFailure> {
    if transport.select_pkcs15_application().is_err() {
        return Err(BackendFailure::SigningUnavailable(
            "select application".to_owned(),
        ));
    }
    let Some(bound) = live_token_serial(transport)? else {
        return Err(BackendFailure::SigningUnavailable(
            "card serial unavailable".to_owned(),
        ));
    };
    let scheme = transport
        .resolve_pin_reference_scheme()
        .map_err(|_| BackendFailure::SigningUnavailable("sign chain failed".to_owned()))?;
    let ResolvedPurposeCredential {
        leaf,
        key_target,
        discovered_aid,
    } = resolve_purpose_credential(transport, request.purpose(), scheme)?;
    if &leaf != request.expected_leaf() {
        return Err(BackendFailure::SigningUnavailable(
            crate::card_sign::CARD_CHANGED_DURING_PROMPT.to_owned(),
        ));
    }
    if let Some(aid) = discovered_aid.as_ref()
        && aid.as_bytes() != PKCS15_AID
    {
        if transport.select_application(aid).is_err() {
            return Err(BackendFailure::SigningUnavailable(
                "select application".to_owned(),
            ));
        }
    } else if request.purpose() == SignPurpose::Qualified
        && scheme == PinReferenceScheme::Organizational
        && transport.select_esign_directory().is_err()
    {
        return Err(BackendFailure::SigningUnavailable(
            "signature directory unavailable".to_owned(),
        ));
    }
    let slot = match request.purpose() {
        SignPurpose::Authentication => PinSlot::Pin1,
        SignPurpose::Qualified => PinSlot::Pin2,
    };
    let status = transport
        .pin_status_with_scheme(scheme, slot)
        .map_err(|_| BackendFailure::SigningUnavailable("sign chain failed".to_owned()))?;
    if check_retry_floor_with_scheme(slot.into(), status, scheme).is_err() {
        return Err(BackendFailure::CredentialRefused(
            "credential retry state refuses the sign".to_owned(),
        ));
    }
    refineid_auth::activation::require_activated(transport, scheme, None, Some((slot, status)))
        .map_err(map_auth_failure)?;
    let pin_blocked = matches!(status, PinStatus::Locked)
        || matches!(status, PinStatus::Remaining(retries) if retries.is_exhausted());
    if request.purpose() == SignPurpose::Qualified
        && scheme == PinReferenceScheme::Estonian
        && !pin_blocked
    {
        match read_pin_change_record_with_scheme(transport, scheme, PinSlot::Pin2) {
            Ok(PinChangeRecord::Unchanged) => {
                return Err(BackendFailure::CredentialRefused(
                    "Change PIN 2 so you can sign documents.".to_owned(),
                ));
            }
            Ok(PinChangeRecord::Changed | PinChangeRecord::Unreadable) => {}
            Err(_) => {
                refineid_dev_errors::report!(
                    Cli,
                    "SCS PIN 2 state check failed",
                    "status_probe_failed"
                );
                return Err(BackendFailure::SigningUnavailable(
                    "sign chain failed".to_owned(),
                ));
            }
        }
    }
    Ok(PreparedSignSession {
        bound,
        scheme,
        leaf,
        key_target,
        discovered_aid,
    })
}

impl<B> SigningBackend for ScsBackend<B>
where
    B: CardOpsBackend + Send + Sync,
{
    fn certificate_chain(&self, purpose: SignPurpose) -> Vec<OwnedCert> {
        self.leaf(purpose)
            .map(|leaf| vec![leaf])
            .unwrap_or_default()
    }

    fn sign<'a>(&self, request: &'a SignRequest<'a>) -> Result<VerifiedReply<'a>, BackendFailure> {
        let now = Instant::now();
        if let Err(reason) = self
            .rate_limiter
            .check_and_record_prompt(request.origin(), now)
        {
            return Err(BackendFailure::CredentialRefused(reason.to_owned()));
        }
        let outcome = self.sign_inner(request);
        if let Err(BackendFailure::CredentialRefused(_)) = &outcome {
            self.rate_limiter
                .record_refusal(request.origin(), Instant::now());
        }
        outcome.map_err(report_sign_failure)
    }
}

impl<B> ScsBackend<B>
where
    B: CardOpsBackend,
{
    /// Run one sign ceremony: counter-safe pre-prompt checks on a read-only
    /// session, PIN prompt outside any held transaction, then credential
    /// presentation and signing inside [`CardOpsBackend::run_pin_sequence`]
    /// with serial, event-counter, and leaf re-confirmation before VERIFY.
    fn sign_inner<'a>(
        &self,
        request: &'a SignRequest<'a>,
    ) -> Result<VerifiedReply<'a>, BackendFailure> {
        let planned = plan_hash(request.hash(), request.message().as_bytes())?;
        let reader = self
            .backend
            .pick_single_reader(None)
            .map_err(|_| BackendFailure::SigningUnavailable("no card session".to_owned()))?;
        let events_before = self
            .backend
            .card_events(&reader)
            .map_err(|_| BackendFailure::SigningUnavailable("no card session".to_owned()))?;

        let preflight = {
            let mut transport = self
                .backend
                .open_exclusive(&reader, ReaderAccessCap::Read)
                .map_err(|_| BackendFailure::SigningUnavailable("no card session".to_owned()))?;
            prepare_sign_session(&mut transport, request)?
        };
        if self.backend.card_events(&reader).ok() != Some(events_before) {
            return Err(BackendFailure::SigningUnavailable(
                crate::card_sign::CARD_CHANGED_DURING_PROMPT.to_owned(),
            ));
        }
        self.store_cached_leaf(
            Some(preflight.bound.clone()),
            request.purpose(),
            &preflight.leaf,
        );

        let slot = match request.purpose() {
            SignPurpose::Authentication => PinSlot::Pin1,
            SignPurpose::Qualified => PinSlot::Pin2,
        };
        let prompt_digest = request.effective_digest();
        let raw_pin = self.ask(
            slot,
            request.origin(),
            prompt_digest.as_bytes(),
            planned.name,
        )?;

        if self.backend.card_events(&reader).ok() != Some(events_before) {
            return Err(BackendFailure::SigningUnavailable(
                crate::card_sign::CARD_CHANGED_DURING_PROMPT.to_owned(),
            ));
        }
        let card = self
            .backend
            .open_exclusive(&reader, ReaderAccessCap::PinSequence)
            .map_err(|_| BackendFailure::SigningUnavailable("no card session".to_owned()))?;
        let raw = self
            .backend
            .run_pin_sequence(card, |transport| {
                if self.backend.card_events(&reader).ok() != Some(events_before) {
                    return Err(BackendFailure::SigningUnavailable(
                        crate::card_sign::CARD_CHANGED_DURING_PROMPT.to_owned(),
                    ));
                }
                let live = prepare_sign_session(transport, request)?;
                if live.bound != preflight.bound {
                    return Err(BackendFailure::SigningUnavailable(
                        crate::card_sign::CARD_CHANGED_DURING_PROMPT.to_owned(),
                    ));
                }
                if let Some(aid) = live.discovered_aid.as_ref()
                    && aid.as_bytes() != PKCS15_AID
                {
                    if transport.select_application(aid).is_err() {
                        return Err(BackendFailure::SigningUnavailable(
                            "select application".to_owned(),
                        ));
                    }
                } else if request.purpose() == SignPurpose::Authentication
                    && transport.select_pkcs15_application().is_err()
                {
                    return Err(BackendFailure::SigningUnavailable(
                        "select application".to_owned(),
                    ));
                }

                let cert = live.leaf.view();
                let sign_scheme = SignScheme::from(live.scheme);

                match request.purpose() {
                    SignPurpose::Authentication => {
                        let pin1 = Pin1::reconstruct(raw_pin).map_err(|_| {
                            BackendFailure::SigningUnavailable("sign chain failed".to_owned())
                        })?;
                        match transport
                            .verify_pin1_with_scheme(live.scheme, pin1)
                            .map_err(map_auth_failure)?
                        {
                            VerifyOutcome::Ok => {}
                            VerifyOutcome::WrongPin { retries_left } => {
                                eprintln!("scs: PIN rejected; {retries_left} attempts left");
                                return Err(BackendFailure::CredentialRefused(
                                    "PIN rejected".to_owned(),
                                ));
                            }
                            VerifyOutcome::Locked => {
                                return Err(BackendFailure::CredentialRefused(
                                    "credential blocked".to_owned(),
                                ));
                            }
                            VerifyOutcome::Other(_) => {
                                return Err(BackendFailure::SigningUnavailable(
                                    "sign chain failed".to_owned(),
                                ));
                            }
                        }
                        let key = match live.key_target {
                            ResolvedKeyTarget::DiscoveredAuth(key_ref) => {
                                transport.authentication_key_with_reference(sign_scheme, key_ref)
                            }
                            ResolvedKeyTarget::Fixed(_)
                            | ResolvedKeyTarget::DiscoveredQualified(_) => {
                                transport.authentication_key(sign_scheme)
                            }
                        };
                        sign_raw_with_cert(key, &cert, &planned)
                    }
                    SignPurpose::Qualified => {
                        let pin2 = Pin2::reconstruct(raw_pin).map_err(|_| {
                            BackendFailure::SigningUnavailable("sign chain failed".to_owned())
                        })?;
                        let unlocked = match live.key_target {
                            ResolvedKeyTarget::DiscoveredQualified(key_ref) => transport
                                .unlock_qualified_key_with_reference(sign_scheme, key_ref, pin2),
                            ResolvedKeyTarget::Fixed(_) | ResolvedKeyTarget::DiscoveredAuth(_) => {
                                transport.unlock_qualified_key(sign_scheme, pin2)
                            }
                        };
                        let key = match unlocked {
                            Ok(key) => key,
                            Err(QualifiedUnlockError::Pin2ChangeRequired) => {
                                return Err(BackendFailure::CredentialRefused(
                                    "Change PIN 2 so you can sign documents.".to_owned(),
                                ));
                            }
                            Err(QualifiedUnlockError::PinRefused(VerifyOutcome::WrongPin {
                                retries_left,
                            })) => {
                                eprintln!("scs: PIN rejected; {retries_left} attempts left");
                                return Err(BackendFailure::CredentialRefused(
                                    "PIN rejected".to_owned(),
                                ));
                            }
                            Err(QualifiedUnlockError::PinRefused(VerifyOutcome::Locked)) => {
                                return Err(BackendFailure::CredentialRefused(
                                    "credential blocked".to_owned(),
                                ));
                            }
                            Err(QualifiedUnlockError::PinRefused(_)) => {
                                return Err(BackendFailure::SigningUnavailable(
                                    "sign chain failed".to_owned(),
                                ));
                            }
                            Err(QualifiedUnlockError::Directory(_)) => {
                                return Err(BackendFailure::SigningUnavailable(
                                    "signature directory unavailable".to_owned(),
                                ));
                            }
                            Err(QualifiedUnlockError::Verify(err)) => {
                                return Err(map_auth_failure(err));
                            }
                        };
                        sign_raw_with_cert(key, &cert, &planned)
                    }
                }
            })
            .map_err(|_| BackendFailure::SigningUnavailable("no card session".to_owned()))??;
        request.verify(UnvalidatedSignature::new(&raw))
    }
}

fn map_auth_failure<E: core::fmt::Display>(err: AuthError<E>) -> BackendFailure {
    match err {
        AuthError::ActivationRequired(_) => {
            BackendFailure::CredentialRefused("Activate the card in RefineID first.".to_owned())
        }
        AuthError::ActivationUnconfirmed | AuthError::ActivationChannelRefused => {
            BackendFailure::SigningUnavailable("Card activation could not be confirmed.".to_owned())
        }
        AuthError::RetryFloor(_) => {
            BackendFailure::CredentialRefused("credential retry state refuses the sign".to_owned())
        }
        AuthError::Pin2ChangeRequired => {
            BackendFailure::CredentialRefused("Change PIN 2 so you can sign documents.".to_owned())
        }
        AuthError::Transport(_)
        | AuthError::Outcome(_)
        | AuthError::PinLength(_)
        | AuthError::UnsupportedSlot { .. }
        | AuthError::PinNotAwaitingActivation(_)
        | AuthError::Command(_) => {
            BackendFailure::SigningUnavailable("sign chain failed".to_owned())
        }
    }
}

/// A hashed request, ready for the card.
struct PlannedHash {
    name: &'static str,
    value: HashValue,
}

/// The hash as the signing chains take it.
enum HashValue {
    Sha256(Sha256),
    Sha384(Sha384),
    Sha512(Sha512),
}

/// Hash the request data; digests the card does not serve are
/// refused before any session opens.
fn plan_hash(hash: HashAlg, data: &[u8]) -> Result<PlannedHash, BackendFailure> {
    let unsupported = || BackendFailure::SigningUnavailable("unsupported digest".to_owned());
    match hash {
        HashAlg::Sha256 => Ok(PlannedHash {
            name: "SHA256",
            value: HashValue::Sha256(Sha256::of(data)),
        }),
        HashAlg::Sha384 => Ok(PlannedHash {
            name: "SHA384",
            value: HashValue::Sha384(Sha384::of(data)),
        }),
        HashAlg::Sha512 => Ok(PlannedHash {
            name: "SHA512",
            value: HashValue::Sha512(Sha512::of(data)),
        }),
        HashAlg::Sha1 => Err(unsupported()),
    }
}

impl<B> ScsBackend<B>
where
    B: ReaderBackend,
    B::Transport: CardTransport,
{
    fn store_cached_leaf(
        &self,
        live_serial: Option<ChipSerial>,
        purpose: SignPurpose,
        leaf: &OwnedCert,
    ) {
        if let Ok(mut held) = self.cached_card.lock() {
            if let Some(cached) = held.as_mut()
                && live_serial.is_some()
                && cached.serial == live_serial
            {
                match purpose {
                    SignPurpose::Authentication => cached.auth_leaf = Some(leaf.clone()),
                    SignPurpose::Qualified => cached.qualified_leaf = Some(leaf.clone()),
                }
                return;
            }
            if live_serial.is_some() {
                let mut new_cached = CachedCard {
                    serial: live_serial,
                    auth_leaf: None,
                    qualified_leaf: None,
                };
                match purpose {
                    SignPurpose::Authentication => new_cached.auth_leaf = Some(leaf.clone()),
                    SignPurpose::Qualified => new_cached.qualified_leaf = Some(leaf.clone()),
                }
                *held = Some(new_cached);
            } else {
                *held = None;
            }
        }
    }
}

/// The serial of the card in the reader, as EF.TokenInfo names it.
fn live_token_serial<T: CardTransport>(
    transport: &mut T,
) -> Result<Option<ChipSerial>, BackendFailure> {
    let token = transport.read_token_info().map_err(|_| {
        BackendFailure::SigningUnavailable("cannot re-read EF.TokenInfo".to_owned())
    })?;
    Ok(token.serial_number_hex().cloned().map(render_chip_serial))
}

/// Sign the planned digest with the verified [`SigningKey`], returning the raw
/// card signature bytes for verification against the request outside the
/// transaction.
fn sign_raw_with_cert<T: CardTransport>(
    key: SigningKey<'_, T>,
    cert: &Certificate<'_>,
    planned: &PlannedHash,
) -> Result<Vec<u8>, BackendFailure> {
    match cert.spki.algorithm() {
        PublicKeyAlgorithm::Rsa { .. } => sign_rsa(key, planned),
        PublicKeyAlgorithm::Ec(EcCurve::Secp384r1) => sign_p384(key, planned),
        PublicKeyAlgorithm::Ec(_) | PublicKeyAlgorithm::Other => Err(
            BackendFailure::SigningUnavailable("unsupported key".to_owned()),
        ),
    }
}

/// RSA sign over `planned`.
fn sign_rsa<T: CardTransport>(
    key: SigningKey<'_, T>,
    planned: &PlannedHash,
) -> Result<Vec<u8>, BackendFailure> {
    let raw = match &planned.value {
        HashValue::Sha256(digest) => key
            .sign_prehashed_sha256_rsa(*digest)
            .map_err(sign_failure)?
            .into_bytes(),
        HashValue::Sha384(digest) => key
            .sign_prehashed_sha384_rsa(*digest)
            .map_err(sign_failure)?
            .into_bytes(),
        HashValue::Sha512(digest) => key
            .sign_prehashed_sha512_rsa(*digest)
            .map_err(sign_failure)?
            .into_bytes(),
    };
    Ok(raw)
}

/// P-384 ECDSA sign over `planned`.
fn sign_p384<T: CardTransport>(
    key: SigningKey<'_, T>,
    planned: &PlannedHash,
) -> Result<Vec<u8>, BackendFailure> {
    let signature = match &planned.value {
        HashValue::Sha256(digest) => key
            .sign_prehashed_sha256_ecdsa(*digest)
            .map_err(sign_failure)?
            .into_bytes(),
        HashValue::Sha384(digest) => key
            .sign_prehashed_sha384_ecdsa(*digest)
            .map_err(sign_failure)?
            .into_bytes(),
        HashValue::Sha512(digest) => key
            .sign_prehashed_sha512_ecdsa(*digest)
            .map_err(sign_failure)?
            .into_bytes(),
    };
    Ok(signature)
}

/// A card sign chain failure, without the wire detail.
fn sign_failure<TE: core::fmt::Display>(_: SignError<TE>) -> BackendFailure {
    BackendFailure::SigningUnavailable("sign chain failed".to_owned())
}

/// Report a refused sign on stderr and pass it through.
fn report_sign_failure(failure: BackendFailure) -> BackendFailure {
    eprintln!("scs: sign failed: {failure}");
    failure
}

/// Sanitize an origin string before printing to a terminal.
#[must_use]
pub fn sanitize_origin(origin: &str) -> String {
    let mut out = String::with_capacity(origin.len().min(MAX_ORIGIN_DISPLAY_CHARACTERS));
    for c in origin.chars() {
        if out.chars().count() >= MAX_ORIGIN_DISPLAY_CHARACTERS {
            out.push_str("...");
            break;
        }
        if c.is_ascii_graphic() || c == ' ' {
            out.push(c);
        } else {
            out.push('?');
        }
    }
    out
}

/// The production PIN prompt: consent lines on stderr, echo-off
/// entry with a bounded timeout.
///
/// # Errors
/// Returns [`PinEntryError`] on timeout, cancellation, or read failure.
pub fn prompt_pin(
    slot: PinSlot,
    origin: Option<&str>,
    digest: &[u8],
    hash_name: &str,
) -> Result<UnvalidatedSecret, PinEntryError> {
    let label = match slot {
        PinSlot::Pin1 => "Basic PIN 1",
        PinSlot::Pin2 => "Signature PIN 2",
    };
    eprintln!("SCS signature request");
    match origin {
        Some(origin) => eprintln!("Origin: {}", sanitize_origin(origin)),
        None => eprintln!("Origin: (none - the request sent no Origin header)"),
    }
    eprintln!("Digest ({hash_name}): {}", grouped_hex(digest));
    prompt_pin_with_timeout(&format!("{label}: "), PROMPT_TIMEOUT)
}

fn prompt_pin_with_timeout(
    prompt: &str,
    timeout: Duration,
) -> Result<UnvalidatedSecret, PinEntryError> {
    let prompt_text = prompt.to_owned();
    let (tx, rx) = std::sync::mpsc::channel();
    let _ = std::thread::spawn(move || {
        let result = crate::cli::util::read_pin_bytes(&prompt_text);
        let _ = tx.send(result);
    });
    match rx.recv_timeout(timeout) {
        Ok(Ok(bytes)) => Ok(UnvalidatedSecret::from_owned_bytes(bytes.to_vec())),
        Ok(Err(message)) => {
            eprintln!("scs: {message}");
            Err(PinEntryError {
                status: crate::exit_status::ExitStatus::RuntimeFailure,
            })
        }
        Err(_) => {
            eprintln!("\nscs: PIN entry timed out");
            Err(PinEntryError {
                status: crate::exit_status::ExitStatus::RuntimeFailure,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_ORIGIN_DISPLAY_CHARACTERS, PromptFn, ScsBackend, ScsPromptRateLimiter, sanitize_origin,
    };
    use crate::pin_source::PinEntryError;
    use crate::test_card::{
        ALT_CERTIFICATE, CERTIFICATE, SwappableBackend, SyntheticBackend, SyntheticCard,
        TRIES_BELOW_FLOOR, TRIES_SERVED,
    };
    use crate::test_util::{TestResult, check, check_true};
    use refineid_auth::{PinReferenceScheme, UnvalidatedSecret};
    use refineid_cms::x509::{EcCurve, OwnedCert, PublicKeyAlgorithm};
    use refineid_digest::Sha256;
    use refineid_scs::{SignPurpose, SigningBackend, TransactionManager};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime};

    const ORIGIN: &str = "https://example.com";
    /// 64-octet synthetic nonce satisfying DVV SCS v1.3 sec.2.1 challenge rules.
    const CHALLENGE_NONCE: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const SYNTHETIC_PIN: &str = "123456";
    const REASON_UNAUTHORIZED: u64 = 401;
    const REASON_INTERNAL_ERROR: u64 = 500;
    const REASON_NOT_IMPLEMENTED: u64 = 501;

    type Prompted = (String, Option<String>, Vec<u8>, String);

    fn auth_challenge() -> Vec<u8> {
        format!("{ORIGIN};{CHALLENGE_NONCE}").into_bytes()
    }

    fn owned_cert(der: &[u8]) -> Result<OwnedCert, Box<dyn core::error::Error>> {
        OwnedCert::from_der(der).map_err(|e| format!("test cert: {e}").into())
    }

    fn answering_prompt() -> (PromptFn, Arc<Mutex<Vec<Prompted>>>) {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&calls);
        let prompt: PromptFn = Box::new(
            move |slot, origin: Option<&str>, digest: &[u8], hash_name: &str| {
                if let Ok(mut held) = recorded.lock() {
                    held.push((
                        format!("{slot:?}"),
                        origin.map(str::to_owned),
                        digest.to_vec(),
                        hash_name.to_owned(),
                    ));
                }
                Ok(UnvalidatedSecret::from_owned_bytes(
                    SYNTHETIC_PIN.as_bytes().to_vec(),
                ))
            },
        );
        (prompt, calls)
    }

    fn refusing_prompt() -> PromptFn {
        Box::new(|_, _, _, _| {
            Err(PinEntryError {
                status: crate::exit_status::ExitStatus::RuntimeFailure,
            })
        })
    }

    fn prompts(calls: &Arc<Mutex<Vec<Prompted>>>) -> usize {
        calls.lock().map(|held| held.len()).unwrap_or(usize::MAX)
    }

    fn dispatch_sign(
        backend: &dyn SigningBackend,
        purpose: SignPurpose,
        content: &[u8],
        hash: Option<&str>,
    ) -> Result<serde_json::Value, Box<dyn core::error::Error>> {
        let key_usage = match purpose {
            SignPurpose::Authentication => "digitalSignature",
            SignPurpose::Qualified => "nonRepudiation",
        };
        let mut payload = serde_json::json!({
            "content": refineid_doc_sign::base64::encode(content),
            "contentType": "data",
            "selector": { "keyusages": [key_usage] },
        });
        if let Some(hash) = hash {
            payload["hashAlgorithm"] = serde_json::Value::String(hash.to_owned());
        }
        let body = serde_json::to_vec(&payload)?;
        let request = refineid_scs::http::Request {
            method: "POST".to_owned(),
            path: "/sign".to_owned(),
            host: Some("127.0.0.1:53952".to_owned()),
            origin: Some(ORIGIN.to_owned()),
            content_type: Some("application/json".to_owned()),
            body_length: body.len(),
        };
        let transactions = TransactionManager::new();
        let response = refineid_scs::dispatch(
            &request,
            &body,
            SystemTime::UNIX_EPOCH,
            backend,
            &transactions,
        );
        let text = core::str::from_utf8(&response)?;
        let (_, json_body) = text
            .split_once("\r\n\r\n")
            .ok_or("missing HTTP body separator")?;
        Ok(serde_json::from_str(json_body)?)
    }

    #[test]
    fn no_reader_fails_before_the_prompt() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let backend = ScsBackend::with_prompt(
            SyntheticBackend {
                readers: Vec::new(),
                card: SyntheticCard::with_tries(TRIES_SERVED)?.with_p384_cert(),
            },
            prompt,
        );
        let response = dispatch_sign(
            &backend,
            SignPurpose::Authentication,
            &auth_challenge(),
            None,
        )?;
        check(
            &response["status"].as_str(),
            &Some("failed"),
            "failed status",
        )?;
        check(
            &response["reasonCode"].as_u64(),
            &Some(REASON_INTERNAL_ERROR),
            "no session reason code",
        )?;
        check(&prompts(&calls), &0, "prompts")
    }

    #[test]
    fn retry_floor_refuses_before_the_prompt() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let backend = ScsBackend::with_prompt(
            SyntheticBackend::one_reader(
                true,
                SyntheticCard::with_tries(TRIES_BELOW_FLOOR)?.with_p384_cert(),
            ),
            prompt,
        );
        let response = dispatch_sign(
            &backend,
            SignPurpose::Authentication,
            &auth_challenge(),
            None,
        )?;
        check(
            &response["status"].as_str(),
            &Some("failed"),
            "failed status",
        )?;
        check(
            &response["reasonCode"].as_u64(),
            &Some(REASON_UNAUTHORIZED),
            "floor reason code",
        )?;
        check(
            &response["reasonText"].as_str(),
            &Some("Unauthorized: credential retry state refuses the sign"),
            "floor reason text",
        )?;
        check(&prompts(&calls), &0, "prompts")
    }

    #[test]
    fn served_card_prompts_once_then_verifies() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let backend = ScsBackend::with_prompt(
            SyntheticBackend::one_reader(
                true,
                SyntheticCard::with_tries(TRIES_SERVED)?.with_p384_cert(),
            ),
            prompt,
        );
        let challenge = auth_challenge();
        let response = dispatch_sign(&backend, SignPurpose::Authentication, &challenge, None)?;
        check(
            &response["status"].as_str(),
            &Some("failed"),
            "failed status",
        )?;
        check(
            &response["reasonCode"].as_u64(),
            &Some(REASON_INTERNAL_ERROR),
            "local verify reason code",
        )?;
        check(
            &response["reasonText"].as_str(),
            &Some(
                "Internal Server Error: signature does not match the selected certificate and message",
            ),
            "local verify reason text",
        )?;
        check(&prompts(&calls), &1, "prompts")?;
        let held = calls.lock().map_err(|_| "prompt lock")?;
        let [only] = held.as_slice() else {
            return Err("one prompt".into());
        };
        check(&only.1, &Some(ORIGIN.to_owned()), "origin")?;
        check(&only.3, &"SHA256".to_owned(), "hash name")?;
        check(
            &only.2,
            &Sha256::of(&challenge).as_bytes().to_vec(),
            "digest",
        )
    }

    #[test]
    fn cancelled_prompt_refuses() -> TestResult {
        let backend = ScsBackend::with_prompt(
            SyntheticBackend::one_reader(
                true,
                SyntheticCard::with_tries(TRIES_SERVED)?.with_p384_cert(),
            ),
            refusing_prompt(),
        );
        let response = dispatch_sign(
            &backend,
            SignPurpose::Authentication,
            &auth_challenge(),
            None,
        )?;
        check(
            &response["status"].as_str(),
            &Some("failed"),
            "failed status",
        )?;
        check(
            &response["reasonCode"].as_u64(),
            &Some(REASON_UNAUTHORIZED),
            "cancelled reason code",
        )?;
        check(
            &response["reasonText"].as_str(),
            &Some("Unauthorized: PIN entry was cancelled"),
            "cancelled reason text",
        )
    }

    #[test]
    fn unsupported_digest_refuses_before_the_prompt() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let backend = ScsBackend::with_prompt(
            SyntheticBackend::one_reader(
                true,
                SyntheticCard::with_tries(TRIES_SERVED)?.with_p384_cert(),
            ),
            prompt,
        );
        let response = dispatch_sign(
            &backend,
            SignPurpose::Authentication,
            &auth_challenge(),
            Some("SHA-1"),
        )?;
        check(
            &response["status"].as_str(),
            &Some("failed"),
            "failed status",
        )?;
        check(
            &response["reasonCode"].as_u64(),
            &Some(REASON_NOT_IMPLEMENTED),
            "sha1 reason code",
        )?;
        check(&prompts(&calls), &0, "prompts")
    }

    #[test]
    fn chain_serves_the_card_leaf() -> TestResult {
        let backend = ScsBackend::with_prompt(
            SyntheticBackend::one_reader(
                true,
                SyntheticCard::with_tries(TRIES_SERVED)?.with_p384_cert(),
            ),
            refusing_prompt(),
        );
        let chain = SigningBackend::certificate_chain(&backend, SignPurpose::Authentication);
        check(&chain, &vec![owned_cert(ALT_CERTIFICATE)?], "chain")?;
        check(
            &chain[0].view().spki.algorithm(),
            &PublicKeyAlgorithm::Ec(EcCurve::Secp384r1),
            "algorithm",
        )
    }

    /// Wraps `ScsBackend` and swaps the card immediately after
    /// `certificate_chain` returns, modelling a card change between
    /// certificate selection and signing.
    struct SwapAfterSelection {
        inner: ScsBackend<SwappableBackend>,
        reader: SwappableBackend,
        replacement: SyntheticCard,
    }

    impl SigningBackend for SwapAfterSelection {
        fn certificate_chain(&self, purpose: SignPurpose) -> Vec<OwnedCert> {
            let chain = self.inner.certificate_chain(purpose);
            self.reader.swap_card(self.replacement.clone());
            chain
        }

        fn sign<'a>(
            &self,
            request: &'a refineid_scs::SignRequest<'a>,
        ) -> Result<refineid_scs::VerifiedReply<'a>, refineid_scs::BackendFailure> {
            self.inner.sign(request)
        }
    }

    #[test]
    fn unactivated_card_cannot_reuse_a_cached_leaf_or_prompt() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let card = SyntheticCard::with_tries(TRIES_SERVED)?.with_p384_cert();
        let reader = SwappableBackend::new(card.clone());
        let backend = ScsBackend::with_prompt(reader.clone(), prompt);
        let purpose = SignPurpose::Authentication;
        check(
            &backend.certificate_chain(purpose),
            &vec![owned_cert(ALT_CERTIFICATE)?],
            "initial leaf",
        )?;
        let mut factory = card.clone();
        factory.pin2_changed = Some(false);
        reader.swap_card(factory.clone());
        check_true(
            backend.certificate_chain(purpose).is_empty(),
            "cached leaf withheld",
        )?;

        reader.swap_card(card);
        let swapping = SwapAfterSelection {
            inner: backend,
            reader,
            replacement: factory.clone(),
        };
        let response = dispatch_sign(&swapping, purpose, &auth_challenge(), None)?;
        check(
            &response["status"].as_str(),
            &Some("failed"),
            "activation required",
        )?;
        check(
            &response["reasonCode"].as_u64(),
            &Some(REASON_UNAUTHORIZED),
            "activation reason code",
        )?;
        check(
            &response["reasonText"].as_str(),
            &Some("Unauthorized: Activate the card in RefineID first."),
            "activation reason text",
        )?;
        check(&prompts(&calls), &0, "no prompt")?;
        check(
            &factory.credential_or_sign_apdu_count(),
            &0,
            "no credentials",
        )
    }

    #[test]
    fn card_swap_invalidates_leaf_cache() -> TestResult {
        let card_a = SyntheticCard::with_tries(TRIES_SERVED)?;
        let card_b = SyntheticCard::card_b(TRIES_SERVED)?;
        let backend_mock = SwappableBackend::new(card_a);
        let scs_backend = ScsBackend::with_prompt(backend_mock.clone(), refusing_prompt());

        let chain_a = SigningBackend::certificate_chain(&scs_backend, SignPurpose::Authentication);
        check(&chain_a, &vec![owned_cert(CERTIFICATE)?], "card a chain")?;

        backend_mock.swap_card(card_b);

        let chain_b = SigningBackend::certificate_chain(&scs_backend, SignPurpose::Authentication);
        check(
            &chain_b,
            &vec![owned_cert(ALT_CERTIFICATE)?],
            "card b chain",
        )?;

        backend_mock.remove_card();

        let chain_empty =
            SigningBackend::certificate_chain(&scs_backend, SignPurpose::Authentication);
        check(
            &chain_empty,
            &Vec::<OwnedCert>::new(),
            "empty chain on card removal",
        )?;

        let card_a_again = SyntheticCard::with_tries(TRIES_SERVED)?;
        backend_mock.swap_card(card_a_again);
        let chain_a_again =
            SigningBackend::certificate_chain(&scs_backend, SignPurpose::Authentication);
        check(
            &chain_a_again,
            &vec![owned_cert(CERTIFICATE)?],
            "card a reinserted",
        )
    }

    #[test]
    fn card_swap_after_selection_refuses_before_prompt() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let initial = SyntheticCard::with_tries(TRIES_SERVED)?.with_p384_cert();
        let replacement = SyntheticCard::with_tries(TRIES_SERVED)?;
        let reader = SwappableBackend::new(initial);
        let backend = SwapAfterSelection {
            inner: ScsBackend::with_prompt(reader.clone(), prompt),
            reader,
            replacement: replacement.clone(),
        };
        let response = dispatch_sign(
            &backend,
            SignPurpose::Authentication,
            &auth_challenge(),
            None,
        )?;
        check(
            &response["status"].as_str(),
            &Some("failed"),
            "failed status",
        )?;
        check(
            &response["reasonCode"].as_u64(),
            &Some(REASON_INTERNAL_ERROR),
            "swap reason code",
        )?;
        check(&prompts(&calls), &0, "never prompts after swap")?;
        check(
            &replacement.credential_or_sign_apdu_count(),
            &0,
            "zero credential or signing APDUs sent to replacement card",
        )
    }

    #[test]
    fn origin_sanitization_removes_dangerous_characters_and_bounds_length() -> TestResult {
        const CSI_ORIGIN: &str = "https://example.com\u{009B}1A";
        const BIDI_ORIGIN: &str = "https://example.com\u{202E}txt.exe\u{202C}";
        check(
            &sanitize_origin("https://example.com"),
            &"https://example.com".to_owned(),
            "normal origin",
        )?;
        check(
            &sanitize_origin("https://example.com\t\nadmin"),
            &"https://example.com??admin".to_owned(),
            "tabs and newlines",
        )?;
        check(
            &sanitize_origin(CSI_ORIGIN),
            &"https://example.com?1A".to_owned(),
            "C1 CSI",
        )?;
        check(
            &sanitize_origin(BIDI_ORIGIN),
            &"https://example.com?txt.exe?".to_owned(),
            "bidi overrides",
        )?;
        let long_origin = format!(
            "https://{}.example.com",
            "a".repeat(MAX_ORIGIN_DISPLAY_CHARACTERS)
        );
        let sanitized = sanitize_origin(&long_origin);
        check_true(
            sanitized.chars().count() == MAX_ORIGIN_DISPLAY_CHARACTERS + "...".len(),
            "bounded length",
        )?;
        check_true(sanitized.ends_with("..."), "ends with ellipsis")
    }

    #[test]
    fn rate_limiter_enforces_window_cap_and_refusal_cooldown() -> TestResult {
        const WINDOW: Duration = Duration::from_mins(1);
        const MAX_PROMPTS: usize = 3;
        const COOLDOWN: Duration = Duration::from_secs(10);
        let limiter = ScsPromptRateLimiter::with_bounds(WINDOW, MAX_PROMPTS, COOLDOWN);
        let now = Instant::now();

        check_true(
            limiter
                .check_and_record_prompt(Some("https://a.example"), now)
                .is_ok(),
            "prompt 1",
        )?;
        check_true(
            limiter
                .check_and_record_prompt(Some("https://a.example"), now)
                .is_ok(),
            "prompt 2",
        )?;
        check_true(
            limiter
                .check_and_record_prompt(Some("https://a.example"), now)
                .is_ok(),
            "prompt 3",
        )?;

        let fourth = limiter.check_and_record_prompt(Some("https://a.example"), now);
        check(
            &fourth,
            &Err("too many signature prompts from this origin; wait before retrying"),
            "prompt 4 throttled",
        )?;

        check_true(
            limiter
                .check_and_record_prompt(Some("https://b.example"), now)
                .is_ok(),
            "other origin prompt 1",
        )?;

        limiter.record_refusal(Some("https://b.example"), now);
        let in_cooldown = limiter.check_and_record_prompt(
            Some("https://b.example"),
            now + COOLDOWN - Duration::from_secs(1),
        );
        check(
            &in_cooldown,
            &Err("signature prompt is cooling down after a cancelled or refused PIN"),
            "in cooldown",
        )?;

        check_true(
            limiter
                .check_and_record_prompt(
                    Some("https://b.example"),
                    now + COOLDOWN + Duration::from_secs(1),
                )
                .is_ok(),
            "after cooldown",
        )
    }

    #[test]
    fn wrong_pin_returns_constant_refusal_string() -> TestResult {
        const REMAINING_ATTEMPTS: u8 = 3;
        let (prompt, calls) = answering_prompt();
        let card = SyntheticCard::with_wrong_pin(REMAINING_ATTEMPTS)?.with_p384_cert();
        let backend = ScsBackend::with_prompt(SyntheticBackend::one_reader(true, card), prompt);
        let response = dispatch_sign(
            &backend,
            SignPurpose::Authentication,
            &auth_challenge(),
            None,
        )?;
        check(
            &response["status"].as_str(),
            &Some("failed"),
            "failed status",
        )?;
        check(
            &response["reasonCode"].as_u64(),
            &Some(REASON_UNAUTHORIZED),
            "wrong pin reason code",
        )?;
        check(
            &response["reasonText"].as_str(),
            &Some("Unauthorized: PIN rejected"),
            "constant PIN rejected string",
        )?;
        check(&prompts(&calls), &1, "prompts once")
    }

    #[test]
    fn estonian_qualified_sign_fails_closed_before_prompting() -> TestResult {
        let (prompt, calls) = answering_prompt();
        let card = SyntheticCard::estonian(PinReferenceScheme::Estonian.pin_retry_limit())?
            .with_p384_cert();
        let backend =
            ScsBackend::with_prompt(SyntheticBackend::one_reader(true, card.clone()), prompt);
        let response = dispatch_sign(&backend, SignPurpose::Qualified, b"synthetic message", None)?;
        check(
            &response["status"].as_str(),
            &Some("failed"),
            "failed status",
        )?;
        check(
            &response["reasonCode"].as_u64(),
            &Some(REASON_UNAUTHORIZED),
            "Estonian unchanged PIN 2 reason code",
        )?;
        check(
            &response["reasonText"].as_str(),
            &Some("Unauthorized: Change PIN 2 so you can sign documents."),
            "Estonian unchanged PIN 2 refused before prompting",
        )?;
        check(&prompts(&calls), &0, "never prompts for PIN2")?;
        check(
            &card.credential_or_sign_apdu_count(),
            &0,
            "zero credential or signing APDUs sent",
        )
    }

    #[test]
    fn estonian_certificate_chain_matches_discovered_leaves_for_each_purpose() -> TestResult {
        let (prompt, _calls) = answering_prompt();
        let card = SyntheticCard::estonian(PinReferenceScheme::Estonian.pin_retry_limit())?;
        let backend = ScsBackend::with_prompt(SyntheticBackend::one_reader(true, card), prompt);
        let auth_chain = backend.certificate_chain(SignPurpose::Authentication);
        let qual_chain = backend.certificate_chain(SignPurpose::Qualified);
        check(&auth_chain.len(), &1, "one auth leaf returned")?;
        check(&qual_chain.len(), &1, "one qualified leaf returned")?;
        check_true(
            auth_chain[0] != qual_chain[0],
            "Estonian auth and qualified chains resolve distinct discovered certificates",
        )
    }

    /// Mirrors `PcscCard::transmit_credential`: refuses credential APDUs
    /// outside `run_pin_sequence` and refuses `run_pin_sequence` on read-only
    /// handles.
    struct StrictCard {
        inner: SyntheticCard,
        access: refineid_pcsc::ReaderAccessCap,
        in_transaction: bool,
    }

    impl refineid_apdu::CardTransport for StrictCard {
        type Error = refineid_pcsc::PcscError;

        fn transmit(
            &mut self,
            apdu: &refineid_apdu::CommandApdu,
        ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
            self.inner.transmit(apdu)
        }

        fn transmit_credential(
            &mut self,
            command: refineid_apdu::CredentialCommand,
        ) -> Result<refineid_apdu::TransportOutcome, Self::Error> {
            if !self.in_transaction {
                return Err(refineid_pcsc::PcscError::CredentialOutsideTransaction);
            }
            self.inner.transmit_credential(command)
        }
    }

    impl refineid_pcsc::DocumentSession for StrictCard {
        type Channel<'a> = crate::test_card::SyntheticRead<'a>;

        fn read_document<R>(
            self,
            body: impl FnOnce(Self::Channel<'_>) -> R,
        ) -> Result<R, Self::Error> {
            if self.access != refineid_pcsc::ReaderAccessCap::Read || self.in_transaction {
                return Err(refineid_pcsc::PcscError::Transport(
                    "public read requires a read session".into(),
                ));
            }
            refineid_pcsc::DocumentSession::read_document(self.inner, body)
        }
    }

    impl refineid_card_ops::CardSessionTransport for StrictCard {
        fn atr(&self) -> Result<refineid_atr::Atr, refineid_atr::AtrError> {
            self.inner.atr()
        }

        fn reset(&mut self) -> Result<(), Self::Error> {
            self.inner.reset()
        }
    }

    struct StrictBackend {
        inner: SyntheticBackend,
        events: Arc<std::sync::atomic::AtomicU32>,
        pin_sequences: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl refineid_pcsc::ReaderBackend for StrictBackend {
        type Transport = StrictCard;
        type Error = refineid_pcsc::PcscError;

        fn enumerate(&self) -> Result<Vec<refineid_pcsc::ReaderInfo>, Self::Error> {
            self.inner.enumerate()
        }

        fn card_events(&self, _reader: &refineid_pcsc::ReaderId) -> Result<u32, Self::Error> {
            Ok(self.events.load(std::sync::atomic::Ordering::SeqCst))
        }

        fn open_exclusive(
            &self,
            reader: &refineid_pcsc::ReaderId,
            access: refineid_pcsc::ReaderAccessCap,
        ) -> Result<Self::Transport, Self::Error> {
            Ok(StrictCard {
                inner: self.inner.open_exclusive(reader, access)?,
                access,
                in_transaction: false,
            })
        }
    }

    impl refineid_card_ops::CardOpsBackend for StrictBackend {
        fn run_pin_sequence<R>(
            &self,
            mut card: Self::Transport,
            body: impl FnOnce(&mut refineid_card_ops::PinSequenceTransport<'_, Self::Error>) -> R,
        ) -> Result<R, Self::Error> {
            if card.access != refineid_pcsc::ReaderAccessCap::PinSequence {
                return Err(refineid_pcsc::PcscError::NotAPinSession);
            }
            self.pin_sequences
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            card.in_transaction = true;
            let mut wrapped = refineid_card_ops::PinSequenceTransport::new(&mut card);
            let result = body(&mut wrapped);
            card.in_transaction = false;
            refineid_card_ops::CardSessionTransport::reset(&mut card)?;
            Ok(result)
        }
    }

    #[test]
    fn public_reads_refuse_pin_sessions_before_entering_the_callback() -> TestResult {
        let card = StrictCard {
            inner: SyntheticCard::with_tries(TRIES_SERVED)?,
            access: refineid_pcsc::ReaderAccessCap::PinSequence,
            in_transaction: false,
        };
        let mut entered = false;
        let result = refineid_pcsc::DocumentSession::read_document(card, |_| entered = true);
        check_true(result.is_err() && !entered, "read refused on PIN session")
    }

    #[test]
    fn credentials_run_only_inside_pin_sequence_transaction() -> TestResult {
        for (purpose, content) in [
            (SignPurpose::Authentication, auth_challenge()),
            (SignPurpose::Qualified, b"synthetic document".to_vec()),
        ] {
            let (prompt, calls) = answering_prompt();
            let pin_sequences = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let card = SyntheticCard::with_tries(TRIES_SERVED)?.with_p384_cert();
            let backend = ScsBackend::with_prompt(
                StrictBackend {
                    inner: SyntheticBackend::one_reader(true, card),
                    events: Arc::new(std::sync::atomic::AtomicU32::new(0)),
                    pin_sequences: Arc::clone(&pin_sequences),
                },
                prompt,
            );
            let response = dispatch_sign(&backend, purpose, &content, None)?;
            check(
                &response["reasonText"].as_str(),
                &Some(
                    "Internal Server Error: signature does not match the selected certificate and message",
                ),
                "reaches signature verification after transactional VERIFY",
            )?;
            check(&prompts(&calls), &1, "prompts once")?;
            check(
                &pin_sequences.load(std::sync::atomic::Ordering::SeqCst),
                &1,
                "ran inside one PIN sequence transaction",
            )?;
        }
        Ok(())
    }

    #[test]
    fn event_counter_change_during_prompt_refuses_without_credentials() -> TestResult {
        let events = Arc::new(std::sync::atomic::AtomicU32::new(1));
        let events_for_prompt = Arc::clone(&events);
        let pin_sequences = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let card = SyntheticCard::with_tries(TRIES_SERVED)?.with_p384_cert();
        let prompt: PromptFn = Box::new(move |_, _, _, _| {
            events_for_prompt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(UnvalidatedSecret::from_owned_bytes(
                SYNTHETIC_PIN.as_bytes().to_vec(),
            ))
        });
        let backend = ScsBackend::with_prompt(
            StrictBackend {
                inner: SyntheticBackend::one_reader(true, card.clone()),
                events,
                pin_sequences: Arc::clone(&pin_sequences),
            },
            prompt,
        );
        let response = dispatch_sign(
            &backend,
            SignPurpose::Authentication,
            &auth_challenge(),
            None,
        )?;
        check(
            &response["reasonCode"].as_u64(),
            &Some(REASON_INTERNAL_ERROR),
            "event change reason code",
        )?;
        check(
            &pin_sequences.load(std::sync::atomic::Ordering::SeqCst),
            &0,
            "never opens PIN sequence after event change",
        )?;
        check(
            &card.credential_or_sign_apdu_count(),
            &0,
            "zero credentials sent",
        )
    }
}
