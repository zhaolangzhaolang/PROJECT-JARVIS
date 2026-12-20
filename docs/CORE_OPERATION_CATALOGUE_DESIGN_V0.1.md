# Core Operation Catalogue V0.1 Design

## Status

Design-only contract. No catalogue code, schema migration, production skill activation, approval decision, capability, Outbox, Worker, IPC, shell, network, provider/model egress, or execution is added.

## 1. Purpose

A Skill Manifest describes a package's declared behavior. It is not, by itself, authority to choose an executable Core operation or target. The Core Operation Catalogue is the trusted mapping from a reviewed skill version and a bounded operation identifier to the exact Core-understood input schema, target derivation, permission semantics, privacy/data handling, and review labels.

The catalogue prevents model/task proposals and skill metadata from inventing operations, targets, permission scopes, or display descriptions.

## 2. Trust ownership

- Catalogue entries are built into or explicitly provisioned by trusted Core code.
- Models, tasks, plugins, skill packages, manifests, and publisher descriptions cannot register or modify catalogue entries.
- A manifest may declare that it supports an operation, but Core must require an exact catalogue entry and exact manifest binding.
- Third-party skill code is never imported or executed during catalogue resolution.
- Catalogue version and digest are Core-derived and become part of the action preparation evidence.

## 3. Catalogue entry contract

Each immutable entry should bind:

- catalogue schema version and catalogue revision;
- stable operation ID and Core-authored display label;
- exact skill ID and allowed semantic version or reviewed version range;
- exact manifest schema digest(s) to which the entry applies;
- strict input schema and parser profile;
- target resolver identifier/version, with bounded output type;
- required permission types and resource canonicalization profile;
- permitted privacy/data classifications and external-service declarations;
- risk/reversibility derivation profile;
- side-effect, idempotency, and read-only semantics;
- whether approval is always required or conditionally required;
- preview renderer identifier/version and decision-critical fields;
- dispatch eligibility flag, default false for fixtures and review-only entries.

Unknown catalogue fields, schema versions, resolver IDs or renderer IDs fail closed. No arbitrary import path, Python callable name, shell command, URL, or dynamic module reference is accepted from a manifest.

## 4. Input schema rules

- Validate proposal input against the exact schema bound to the catalogue entry and manifest digest.
- Reject duplicate JSON keys, non-finite numbers, invalid UTF-8/Unicode, unknown fields, unsupported schema versions and excessive depth/size.
- Define explicit maximum bytes, string lengths, array lengths, object member counts, numeric ranges and nesting depth.
- Authority fields (operation, target, permissions, privacy, risk, reversibility, policy decision, manifest digest, publisher identity, approval, capability, dispatch flags) are never populated from proposal input.
- If a business operation legitimately needs a user-provided resource identifier, treat it as ordinary data and pass it through a Core target resolver that validates syntax, canonicalizes the resource identity, and proves containment under active session grants.
- A model-suggested operation name is only a proposal. Core must match it to an enabled, verified skill and exact catalogue entry; unknown or ambiguous operation names are rejected.

## 5. Target resolver contract

A target resolver is trusted Core code selected by a fixed catalogue identifier. It receives only validated ordinary input values and returns an immutable typed target identity.

It must:
- use a permission-type-specific canonicalization profile;
- reject path traversal, ambiguous encodings, alternate separators, URL userinfo/fragment confusion, hostname/IP ambiguity and unsupported schemes as relevant to the resource type;
- return canonical identity plus display-safe target projection;
- never access the network or filesystem during pure resolution;
- prove target containment against active session grants in Policy;
- reject any target that cannot be represented unambiguously.

String prefix checks are prohibited as a substitute for resource containment.

## 6. Policy and risk derivation

The catalogue supplies the trusted behavioral contract, while the verified manifest supplies the exact reviewed package declaration. Core requires them to agree on:
- operation support;
- permissions and data handling;
- network and external transfer behavior;
- read-only/side-effect, reversibility and idempotency declarations.

Policy evaluates the exact current manifest, active grants, session privacy, canonical target, canonical parameters, and Core policy snapshot. It derives risk and approval requirement; no caller-supplied risk/policy value is accepted.

Any disagreement between catalogue and manifest is a hard failure, not a warning or automatic merge.

## 7. Preview contract

Human-readable labels and field descriptions are Core-authored catalogue content. Skill-provided descriptions are untrusted inert text and cannot override labels or decision-critical fields.

A preview must include all decision-relevant operation, target, privacy/data scope, external transfer, risk rationale, reversibility, side effects and intended decision. Secret fields are never displayed. Unknown or unreviewable decision-critical fields make the action not-reviewable.

The preview digest binds the catalogue revision/digest and renderer schema/version in addition to the canonical action and persisted snapshot. A digest is integrity binding, not a signature or proof of trusted display.

## 8. Versioning and revocation

- Catalogue changes create a new immutable revision/digest.
- Manifest or artifact changes require fresh provenance verification and owner skill review.
- Catalogue revision changes invalidate stale preparations and reviews.
- Revocation of a catalogue entry, manifest, artifact, publisher trust root, owner review, or session grant blocks new preparation and is rechecked before any future dispatch claim.
- Existing approvals never silently transfer to a new catalogue or manifest revision.

## 9. Adversarial acceptance matrix

- Unknown or ambiguous operation -> reject.
- Model/task proposal for operation/target/permissions/risk/approval fields -> reject as authority injection.
- Manifest claims operation absent from catalogue -> reject.
- Catalogue entry references wrong skill/version/manifest digest -> reject.
- Input schema has duplicate keys, unknown fields, NaN/Infinity, malformed Unicode, oversize/deep structures -> reject.
- Target resolver returns non-canonical or out-of-scope target -> reject.
- Manifest behavior differs from catalogue -> reject.
- Catalogue revision changes after review -> review stale.
- Skill publisher text attempts to alter display labels -> inert text only; Core labels prevail.
- Renderer cannot show a required field fully -> not-reviewable.
- Any failure -> no snapshot persistence, approval mutation, capability, Outbox, dispatch or execution.

## 10. Implementation sequence

1. Define the catalogue schema and canonical serialization.
2. Add a single inert echo catalogue entry as a fixture and test its digest stability.
3. Define strict manifest input-schema binding and schema validator.
4. Add pure target resolver Protocol and a fixture-only resolver.
5. Add cross-checks between catalogue and verified manifest declarations.
6. Integrate with session lifecycle and active grant resolution.
7. Design Action Snapshot evidence fields to bind catalogue/manifest/provenance/owner review/grants/policy/source revisions.
8. Only then implement the atomic production preparation transaction.
9. Keep dispatcher and execution gates unchanged until separate end-to-end security review.

## 11. Open decisions

- Whether catalogue entries are shipped only in signed Core releases or may be extended through a separately owner-reviewed Core extension mechanism.
- Exact supported JSON Schema draft/profile and validator version pinning.
- Per-resource-type canonicalization profiles and platform-specific filesystem identity semantics.
- How catalogue revision revocation interacts with already-running, already-claimed work; this must align with durable receipt/recovery semantics.

## 12. Explicit non-goals

No dynamic operation plugin registration, arbitrary function execution, shell command mapping, generic HTTP action, automatic skill activation, owner decision UI, capability issuance, Outbox, Worker, IPC, or action execution.
