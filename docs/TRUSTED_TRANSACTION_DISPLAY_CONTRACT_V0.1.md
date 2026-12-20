# Trusted Transaction Display Contract V0.1

## Status

Device-neutral design contract only. No device, authenticator, protocol, transport, SDK, mobile app, UI, migration, approval decision API, or execution path is selected or implemented.

This contract complements:
- `docs/APPROVAL_AUTHENTICATOR_THREAT_MODEL_V0.1.md`
- `docs/APPROVAL_REVIEW_DECISION_CHALLENGE_DESIGN.md`
- `docs/APPROVAL_DECISION_CHALLENGE_PROTOCOL_REVIEW_V0.1.md`

## 1. Purpose and security claim

The purpose is to prevent a compromised desktop presentation layer from showing benign action A while asking an authenticator to authorize harmful action B.

A conforming authenticator must independently verify the Core-authenticated transaction payload, render the decision-critical content itself, and obtain explicit user action over the exact payload it signs.

A component without an independently trusted display may provide key possession or user-presence evidence, but it must not claim to prove informed review.

## 2. Trust boundary

- Core is authoritative for task, source, policy, review, approval, expiry and challenge state.
- The desktop may transport opaque authenticated payloads and responses, but is untrusted for review content.
- The authenticator is trusted only to the extent its key storage, verifier, renderer, input path and update lifecycle are independently validated.
- Models, plugins, skills, browser pages and worker outputs are untrusted and cannot initiate or simulate owner confirmation.

No trust is inherited from a QR code, push notification, desktop label, device name, or successful signature alone.

## 3. Core-authenticated display payload

A future versioned payload should be bounded and canonical, and bind:

- protocol schema version, fixed domain and audience;
- Core signing-key identity/version and signature;
- owner identity and enrolled authenticator identity/revision;
- challenge ID, random nonce, issue time and expiry;
- approval ID, Action Snapshot ID/digest;
- review schema version and review digest;
- intended decision (approve or reject);
- allowlisted display fields derived from the verified review envelope.

The payload must not contain credentials, capability tokens, prompts, model output, raw secret fields, hidden parameters, or arbitrary HTML/Markdown. The authenticator must reject unknown fields and unsupported schema versions.

The exact canonical bytes verified by the authenticator must be the source of its rendered display and the bytes bound by its response. A separate host-provided display string is prohibited.

## 4. Minimum display requirements

The authenticator must show, without decision-critical truncation:

1. operation in a Core-authored human-readable label;
2. target/destination, including account or resource identity when relevant;
3. data/privacy scope and whether information leaves the device;
4. risk level and why the action is classified at that level;
5. reversibility and meaningful consequences;
6. intended decision (approve or reject);
7. expiry or remaining validity in a comprehensible form.

If a field cannot be rendered completely, is unknown, or is not classified, the authenticator must refuse confirmation. A generic “Approve JARVIS request?” prompt is insufficient.

Secret values must never be displayed. If a secret or unreviewable decision-critical field is involved, the review must be marked not-reviewable and cannot be approved.

## 5. User interaction requirements

- Require a deliberate action on the authenticator itself.
- Make approve and reject visually distinct and require an explicit choice.
- No auto-approve, background signing, model-triggered confirmation, generic touch-only semantic claims, or confirmation through a notification preview.
- Cancellation, timeout, disconnect, device lock, app suspension, or ambiguous result must not be interpreted as approval.
- The authenticator must sign only the exact payload it verified and displayed.
- A decision cannot be changed after confirmation; a different decision requires a new challenge and display.

## 6. Response binding

The authenticator response must bind the exact challenge ID, nonce, owner/authenticator identity and revision, approval ID, snapshot ID/digest, review schema/digest, intended decision, audience/domain, and expiry.

Core must independently verify the response and re-read all authoritative state inside the same `BEGIN IMMEDIATE` transaction that consumes the challenge, mutates approval state, and writes mandatory audit.

The authenticator response is not itself a capability and must never be accepted by a Worker, model, plugin or generic dispatcher.

## 7. Device evaluation checklist

A candidate device/platform is not acceptable until evidence exists for each item:

- [ ] It has a display/input path independent of the desktop host's ordinary UI.
- [ ] It verifies Core authenticity and protocol domain before rendering.
- [ ] It renders the authenticated payload itself; host cannot substitute display text.
- [ ] It shows every required decision-critical field and refuses unsupported/overflow content.
- [ ] Its confirmation action is deliberate and bound to the exact displayed payload.
- [ ] Its signing key is protected and non-exportable under documented assumptions.
- [ ] Enrollment binds a unique device/key identity and revision to the owner.
- [ ] Lost-device recovery, revocation, replacement and key rotation are defined.
- [ ] Firmware/application updates and downgrade protection are documented.
- [ ] Replay, clock/expiry, cancellation, disconnect and ambiguous completion behavior are defined.
- [ ] Independent testing can verify the display-to-signature binding.
- [ ] The residual risk under host, Core, device firmware and physical compromise is honestly documented.

If any item cannot be established, the candidate may be useful for authentication but is not a trusted transaction display.

## 8. Failure behavior

Fail closed on invalid signature, unknown domain/schema, malformed or oversized payload, unsupported field, display truncation, stale review, expired challenge, clock uncertainty, owner/device revocation, replay, cancellation, timeout, disconnect, or uncertain completion.

A failed attempt must not create a capability, invocation, Outbox item, dispatch or execution. The client must query Core for an ambiguous committed outcome rather than re-submit a decision.

## 9. Selection gate

No device is presumed available. Before selection, obtain the user's explicit confirmation of the actual candidate device/platform and its availability. Then validate the candidate against this checklist and document its concrete protocol and compromise assumptions.

Until that gate is satisfied, retain the current fail-closed approval decision boundary and continue only with non-mutating Core work.

## 10. Explicit non-goals

No second-device app, QR/push flow, network transport, WebAuthn/FIDO2 integration, SDK, enrollment, migration, UI, IPC, approval decision mutation, capability, Outbox, worker, shell, provider/model egress, or execution.
