# Provider Source-Origin Acquisition Security Design V0.1

## Status

Design only. This document authorizes no network access, DNS lookup, HTTP client, source download, redirect following, provider trust enrollment, claim approval, credential access, model invocation or dispatch.

The current provider endpoint trust snapshot is empty. No provider origin is enrolled, no source artifact has been acquired from a provider, and no claim is VERIFIED.

## Security objective

A future acquisition component may capture one exact provider-published source artifact only when Core can establish that the requested origin is independently trusted for the exact provider/service/product scope, the network destination is safe, the response is bounded, and the captured bytes are bound to the evidence record's expected digest and media type.

TLS validity alone proves control of a hostname for a connection; it does not prove that the hostname belongs to the claimed provider. Provider ownership must come from a separately authenticated, owner-approved origin trust record. A caller-supplied URL or signed evidence statement is not sufficient.

## Trust inputs

A future Core-owned acquisition policy must require all of the following:

- An enrolled, non-revoked provider-origin trust record with independently authenticated provenance and exact provider/service/product scope.
- A canonical ProviderEndpointIdentity whose provider ID, endpoint revision and identity digest exactly match that trust record.
- An explicit evidence artifact source locator authorized by the trusted origin record's allowed host and path rules.
- An expected SHA-256 digest and exact media type from the authenticated evidence statement.
- A bounded acquisition request with Core-selected connect, read and total deadlines, maximum redirect count (default zero), and maximum byte count (never above the existing 5 MiB artifact limit).

No trust record is currently enrolled. Missing, stale, conflicting, expired or revoked trust must fail closed.

## URL and origin rules

- HTTPS only; reject URL userinfo, fragments, query strings, IP-literal hosts, ambiguous encodings, control characters and unsupported ports.
- Canonicalize DNS names using IDNA and compare exact canonical host, effective port and approved path prefix against the enrolled origin. Do not use suffix-only host matching.
- Reject unexpected path normalization, encoded separators, dot-segments, backslashes, alternate separators and ambiguous percent-encoding. Do not silently rewrite a source locator into a different resource.
- Do not treat a valid TLS certificate as provider identity without the independent origin trust record.
- Do not forward cookies, authorization headers, client certificates or other credentials. No credential subsystem is needed for public evidence acquisition.

## DNS and network destination protections

A future transport implementation must:

1. Resolve all A and AAAA answers using a controlled resolver.
2. Reject the entire resolution if any answer is loopback, private, link-local, multicast, unspecified, reserved, documentation, benchmarking, IPv4-mapped prohibited IPv6, or otherwise non-global.
3. Revalidate the chosen address immediately before connection and pin the validated address for that connection. Preserve the original canonical hostname for TLS SNI and certificate hostname validation and for the HTTP Host authority.
4. Never perform a second unconstrained DNS resolution inside the HTTP client after validation.
5. Enforce egress policy outside caller-controlled adapter options. No proxy, alternate resolver or connection override may bypass destination checks.
6. Fail closed on DNS changes, mixed safe/unsafe answers, resolution errors or policy uncertainty.

These are design requirements only; this repository currently performs no DNS or network operation for provider source acquisition.

## Redirect policy

Redirects are disabled by default. If a later product requirement permits them, every hop must be independently re-authorized against the same enrolled origin policy, re-resolved and revalidated for destination IP, remain HTTPS, preserve the exact allowed origin/path scope, and remain within a small Core-enforced hop limit. Cross-origin redirects, downgrade, credentials, cookies and automatic forwarding are prohibited. A redirect must never inherit trust merely because the first URL was trusted.

## Response and byte-capture limits

- Enforce connect, read-idle and total wall-clock deadlines in the transport, not only through caller hints.
- Treat Content-Length as advisory; enforce the hard limit against actual received bytes while streaming, aborting before storing any byte beyond the configured maximum.
- Default maximum remains 5 MiB and callers cannot raise it.
- Accept only explicitly supported content encodings. Initial implementation should request and require identity encoding; reject unexpected compression. Any future decompression needs separate compressed/decompressed limits and CPU/time bounds.
- Require exact allowed media type; reject ambiguous or missing content types rather than guessing from file extension.
- Hash the exact captured response entity bytes with SHA-256. Do not normalize line endings, transcode, trim, parse-and-reserialize or otherwise transform the original bytes.
- Compare the resulting digest to the expected source digest from the authenticated evidence record. Mismatch means acquisition failure, never a warning or automatic trust downgrade.
- Keep original bytes immutable and separate from any derived text/extraction. Existing ProviderEvidenceArtifact integrity receipt remains the final byte-integrity check.
- Record only bounded metadata (origin identity digest, response status, byte count, digest, media type, timestamps, policy revision and sanitized outcome). Never record response bodies, secrets or raw untrusted exception text in audit logs.

## Failure behavior and audit

Any missing trust, URL ambiguity, DNS-policy violation, redirect violation, timeout, oversize body, unexpected encoding, media-type mismatch, digest mismatch or transport error must fail closed. No automatic alternate host, mirror, cloud provider, proxy or fallback is permitted.

Audit reservation must occur before any future network side effect. Completion or failure metadata must be committed atomically with the acquisition receipt where durable storage is introduced. Audit capacity failure must prevent network access. Error output to callers must be generic and sanitized.

## Required separation of concerns

- Origin enrollment authenticates who controls the origin; TLS authenticates the live connection endpoint.
- Source signature verification authenticates who signed the structured evidence statement.
- Artifact digest verification authenticates exact byte equality to the statement's expected digest.
- Claim review determines whether a specific claim is applicable and accepted.
- None of these gates automatically substitutes for another or automatically marks a claim VERIFIED.

## Implementation sequence (not yet authorized)

1. Implement offline immutable origin-policy DTOs and URL/path canonicalization tests. No DNS or network.
2. Implement offline IP classification and a resolver/transport protocol with fake-only tests. No production resolver.
3. Define a Core-owned acquisition coordinator with audit reservation, exact origin trust snapshot pinning and response byte limits.
4. Only after independent provider-origin provenance, trusted local owner confirmation, durable audit and adversarial tests exist, separately review whether a real transport should be implemented and explicitly enabled.
5. Keep all real network acquisition disabled until the owner explicitly approves that separate activation.

## Explicit non-goals

This design does not implement or authorize DNS, sockets, HTTP clients, browser navigation, scraping, redirects, proxy use, provider-specific SDKs, source parsers, OCR, compressed archives, credential retrieval, provider API calls, model inference, owner trust mutation, durable claim review, workers, IPC or dispatch.
