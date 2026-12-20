# Provider Evidence Viewer Bundle — Read-only Data Contract

Status: V0.1 data-bundle primitive. No graphical UI, document parser or approval flow is implemented.

## Purpose

Prepare a complete, immutable, byte-preserving data bundle for a future trusted local viewer. The bundle keeps the original imported artifact separate from structured evidence metadata and the existing diagnostic review projection.

## Included content

- Exact original artifact bytes, unchanged and untruncated (existing hard 5 MiB limit).
- Exact canonical evidence-record bytes and evidence ID/revision/digest.
- Artifact integrity receipt bound to the exact evidence and byte digest.
- Provider, service, product, account-plan and region scope.
- Effective interval, source URI, publisher ID, signer fingerprint and evidence trust-root revision.
- Publisher signature result and its trust-snapshot revision, when supplied.
- Each claim's exact statement and source locator through the immutable evidence record, plus the existing independent review projection.

The builder recomputes source artifact integrity itself. It never decodes, normalizes, truncates, summarizes or parses source bytes. Unsupported or malformed content remains opaque bytes.

## Rendering security requirements (not implemented)

A future UI must:
- Render all imported text as inert text nodes, never concatenate it into HTML.
- Never execute embedded scripts, event handlers, active HTML, PDF actions, macros or remote resources.
- Avoid automatic navigation to source URIs; show them as inert text unless a separately designed safe navigation flow exists.
- Keep raw original bytes available for exact inspection/download, distinct from any extracted text.
- Label extraction as a derived, separately hashed representation, preserve page/section/paragraph locators, and never substitute model summaries for source.
- Apply strict CPU, memory, page-count, decompression and output-size limits to any future parser. Parsing is a separate security-reviewed component.
- Show integrity, signature authenticity, trust-root revision, claim review and applicability as separate states. A successful byte match is not source authenticity; a valid signature is not claim truth.

## Authority boundary

This bundle is presentation data only. It is not an approval, owner identity, trust-root enrollment, claim decision or egress authorization. The current pure projection can be supplied caller-created DTOs and is not a security sandbox. Production must obtain receipts and snapshots directly from Core-owned verifiers and protected stores. No publisher keys or claim review decisions are currently enrolled; no claim is thereby made trusted.

## Explicit non-goals

No HTML renderer, frontend framework, PDF/HTML parser, source acquisition, URL fetch, DNS, network, browser, owner confirmation UI, database mutation, migration, credential access, model call, provider SDK or egress dispatch.


## Strict text/plain view integration

The bundle now optionally includes `ProviderEvidenceTextView` when (and only when) the evidence media type is exactly `text/plain`. It uses strict UTF-8, exact round-trip preservation, a 5 MiB hard bound, and separate source/extracted digests. Bidi and non-printing control characters are flagged without silently modifying the text. All other media types remain opaque original bytes; no HTML/PDF/JSON parser is invoked.
