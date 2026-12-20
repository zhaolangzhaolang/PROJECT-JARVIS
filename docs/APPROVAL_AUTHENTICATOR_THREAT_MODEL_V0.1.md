# Approval Authenticator Threat Model V0.1

## Status

Threat-model decision record only. No authenticator has been selected or integrated. No schema migration, key operation, UI, IPC, approval mutation, capability, Outbox or execution path is added.

## 1. Security question

The approval flow must establish two distinct facts:

1. **Owner-key authorization:** the enrolled owner key authorized one exact, fresh approval challenge.
2. **Informed user presence:** the owner personally saw the decision-relevant action details and intentionally confirmed the exact intended decision.

The existing Ed25519 owner identity can establish key possession for a signed challenge. It does not establish that the owner saw the same content that Core is asking the key to sign. These claims must not be conflated.

## 2. Assets and trust boundaries

Assets:
- owner private signing key and its OS-protected storage;
- exact immutable Approval Review Envelope and its digest;
- approval ID, snapshot ID/digest and intended decision;
- one-time challenge nonce, expiry and consumption state;
- audit integrity and the atomicity of decision + audit.

Trust boundaries:
- **Core process / repository:** authoritative policy, envelope reconstruction, live owner check, challenge lifecycle and atomic decision transaction.
- **Desktop presentation:** potentially compromised; it may display misleading content, reorder/hide fields or request signatures for a different challenge.
- **Windows user session:** protects against casual cross-user access, but same-user malware and an administrator may control or observe the session.
- **External authenticator:** only a genuinely independent trusted display and confirmation path can reduce the compromised-host display-substitution risk.
- **Model, skill, browser content, plugin and worker:** untrusted; none may invoke or simulate owner confirmation.

## 3. Threat actors and assumptions

In scope:
- malicious or compromised model/skill/plugin content;
- malicious local process running as the same Windows user;
- compromised desktop UI or presentation layer;
- replay, race, stale-review and decision-substitution attempts;
- accidental user confirmation of a misleading or incomplete preview.

Not fully solvable by software in this process:
- Windows administrator/kernel compromise;
- malware with control of the external authenticator itself;
- coercion or a user intentionally approving a harmful action;
- physical observation of the user's screen or authenticator.

A local application cannot claim protection against a fully compromised host merely because it uses Windows Hello, TPM-backed keys, or a security key.

## 4. Candidate mechanisms

### A. Windows Hello / platform WebAuthn authenticator

Strengths:
- can require local user verification (PIN/biometric);
- platform credential may be hardware-backed and scoped to the Windows user/device;
- good usability and phishing-resistant WebAuthn ceremony when correctly origin-bound.

Limitations:
- user verification establishes local presence/verification, not that the user read the action details;
- the normal Windows display is still controlled by the host;
- a compromised UI can show one action while Core requests a signature for another unless the authenticator has a trusted transaction display and verifies the exact transaction itself;
- a Windows Hello prompt is not, by itself, a trusted display of the full review envelope.

Assessment: useful as a key-protection and local-user-verification layer, but insufficient as the sole informed-review proof.

### B. FIDO2 roaming security key with touch / PIN

Strengths:
- private key remains in the authenticator;
- physical touch can provide user-presence evidence; PIN/biometric-capable keys may provide user verification;
- challenge signatures can be origin/domain bound through a properly designed WebAuthn flow.

Limitations:
- ordinary security keys generally show little or no transaction detail;
- touch confirms an authenticator operation, not the semantic contents of the approval;
- PIN/UV does not prove the owner saw the complete action;
- a compromised host can request a signature for a different digest while displaying benign text.

Assessment: stronger key isolation than a software key, but touch alone must never be described as informed approval. Not sufficient without a trusted transaction display that independently verifies the exact review and decision.

### C. Independent second device with trusted transaction display

Potential strengths:
- can display Core-authenticated transaction details on a device independent of the desktop presentation;
- can require an explicit approve/reject action on that device;
- can bind the device's response to the exact review digest, approval, snapshot and intended decision.

Requirements and risks:
- the display must be driven by a canonical, authenticated transaction payload, not arbitrary text supplied by the desktop;
- the device must verify the Core signature and display the decision-critical fields itself;
- the response must be one-time, short-lived and bound to the exact intended decision;
- device enrollment, secure key storage, firmware/app updates, recovery, revocation and device compromise become part of the threat model;
- a QR code or push notification alone is not proof: the second device must authenticate and verify the transaction rather than blindly trust a host-provided summary;
- no such independent device or app is currently established in this project.

Assessment: the only candidate in this comparison that can meaningfully address host-controlled display substitution, provided its display and verification path are genuinely independent and trusted. It adds deployment and maintenance complexity and is not currently available as an implemented component.

### D. App PIN, password, or in-app confirmation

Strengths:
- easy to implement and use;
- can add friction against accidental clicks.

Limitations:
- the same compromised UI/host can capture, replay or misuse the secret;
- it does not provide a trusted display;
- it does not prove that the user saw the exact action or decision.

Assessment: not an acceptable independent authenticator for privileged approval.

## 5. Required properties before selection

Any production approval authenticator must satisfy all of the following:

1. **Independent transaction display:** show the exact decision-relevant review, including operation, target, data/privacy scope, risk, reversibility and intended decision. No hidden or truncated decision-critical field.
2. **Cryptographic binding:** verify a Core-authenticated payload binding schema/domain, owner/key identity, approval ID, snapshot ID/digest, review digest, intended decision, nonce, issue time and expiry.
3. **Explicit user action:** require a deliberate approve/reject action on the trusted authenticator; no background signing, generic touch callback or model-triggered action.
4. **No host-side substitution:** the authenticator itself verifies what it displays and what it signs. The desktop cannot pass a benign display string with a different signed digest.
5. **One-time semantics:** replay-resistant nonce, short expiry, exact audience/domain, one decision only, and Core-side atomic consumption.
6. **Recovery and revocation:** documented lost-device recovery, key rotation, revocation propagation and audit.
7. **Fail closed:** unsupported device, unverifiable display payload, stale review, clock uncertainty, network/transport error or ambiguous result must not approve.
8. **Honest compromise statement:** document what remains possible if Windows, Core, the authenticator firmware or the user's physical environment is compromised.

## 6. Provisional decision

**Do not select Windows Hello, a generic FIDO2 touch key, or an app PIN as the sole informed-approval mechanism.**

For the current Windows-only project, retain the enrolled Ed25519 owner key as an authentication foundation, but do not expose approval decision controls. A future independent second-device authenticator with a trusted transaction display is the preferred security direction to investigate. It is not selected or assumed available; selection requires confirming a real device/platform and validating its display, cryptographic protocol, lifecycle and recovery properties.

If an independent trusted display cannot be provided, the system must explicitly downgrade its claim to “owner-key authenticated confirmation on a potentially compromised host,” and must not claim that it proves informed review. That weaker mode should not be used to authorize high-impact actions.

## 7. Required tests before implementation

- host displays action A while authenticator receives action B: user must see B on the trusted display; no approval if the display cannot verify B;
- challenge signature for a different approval, snapshot, review digest or decision is rejected;
- stale, expired, replayed, malformed or wrong-domain challenge is rejected;
- device/key revoked or re-enrolled between challenge issue and redemption is rejected;
- decision substitution after signing is rejected;
- concurrent redemptions yield exactly one winner;
- challenge consumption, approval mutation and audit are atomic under injected failures;
- authenticator cancellation, disconnect, timeout and ambiguous completion fail closed;
- no capability, Outbox item, dispatch or execution is created by the decision transaction.

## 8. Implementation gates

1. Confirm whether a separate trusted-display device is available and acceptable for the intended deployment.
2. Select and document its exact protocol and compromise assumptions.
3. Design a distinct authenticator enrollment/revocation/recovery lifecycle.
4. Only then implement a separate review-bound challenge migration and atomic repository transaction.
5. Keep approval decision UI, IPC, capability issuance and execution disabled until end-to-end adversarial tests pass.

## 9. Explicit non-goals

No authenticator SDK, WebAuthn/FIDO2 integration, mobile app, QR approval protocol, network transport, UI, schema migration, challenge endpoint, approval mutation, capability, Outbox, Worker, shell or real action execution is introduced by this document.
