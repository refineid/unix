<!-- Copyright 2026 Petri Koistinen -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Unix Signature Creation Service

`refineid scs` serves HTTPS on `127.0.0.1:53952` until interrupted.
The [server](../../crates/client/src/scs_server.rs) owns the loopback
listener and the [localhost identity](../../crates/client/src/scs_identity.rs).
It supplies Core's SCS dispatcher with a transaction manager and
a [local PC/SC backend](../../crates/client/src/scs_backend.rs).
The signing certificate and PIN prompt use the selected role. The CLI
command currently serves local cards only. Pairing a phone or running
`refineid phone auth` does not enable remote SCS.

## Paired reader design

Follow [Core's SCS contract](https://github.com/refineid/core/blob/main/Documentation/architecture/scs-over-rapp.md).
Keep a single listener and a single SCS dispatcher. The source changes
behind Core's signing backend. The phone never listens for browser HTTP.

1. For a valid signing request, resolve eligible sources through
   DocumentRegistry. Prefer a local reader for the same card before
   selection. Report the requesting HTTPS origin and select the
   certificate for this signature. Check signing eligibility separately
   and resolve an on-demand qualified certificate only for PIN 2 work.
2. Keep the existing PC/SC session, retry checks and terminal or
   desktop credential prompt on the local branch. Give the paired
   branch only the bound operation and the [Unix requester](../../crates/rapp/src/remote.rs).
   No local secret prompt, PIN source or access to the local card belongs
   on that branch. PIN 1, PIN 2, PUK, CAN and activation codes never
   cross the connection.
3. Reuse the pairing store, withdrawal handling, normal transport
   selection and [per-pair session lock](../../crates/rapp/src/session_lock.rs).
   A competing CLI, GUI or PKCS#11 session can make the phone busy.
   Respect the request deadline. Never steal the session, keep the phone
   locked for the lifetime of the listener or silently pick another card.
4. Bind direct signing to one exchange. A transaction keeps the
   selection and session with its agreement until execute, cancellation
   or expiry. Release the session on every terminal path, including
   listener shutdown. Schedule cleanup at the agreement deadline
   independently of the next HTTP exchange. Scope the timer to the
   agreement so it cannot close a newer session. Do not retain a PC/SC transaction or registry lock
   while waiting for the browser or phone. Refuse a stale selection
   even when the certificate bytes match after reconnecting.
5. The phone checks the live key and handles consent and card access.
   Core verifies the signature against the outstanding SCS request and
   encodes the response. A lost reply never triggers a second dispatch.

RAPP v26.12.29 has no SCS action. Keep paired selection unavailable
until Core provides the typed operation and both peers implement it.
No Unix-specific RAPP codec, CLI switch, trust change or alternate
listener is needed for this design.

## Verification

Run the [Core acceptance cases](https://github.com/refineid/core/blob/main/Documentation/architecture/scs-over-rapp.md#acceptance-checks)
against the loopback server with scripted readers. Count local prompt,
PC/SC and phone calls independently. An occupied pair, missing grant or
version mismatch must make zero signing calls. Exercise two concurrent
browser requests, interruption between begin and execute, withdrawal
during signing and a late reply. Check that the next process can take
the session lock after an abandoned begin expires with no intervening
HTTP traffic. Check that the local-only path still works without a
paired device. Repeat the browser checks on Linux and FreeBSD.
