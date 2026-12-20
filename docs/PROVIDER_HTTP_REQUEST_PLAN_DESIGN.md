# Provider TLS/HTTP Request Plan V0.1

## Scope

This module constructs an immutable, Core-defined HTTP source request plan from an endpoint identity, source locator and validated pinned destination. It performs no TLS handshake, socket operation, HTTP request, DNS lookup, redirect, proxy use or network I/O.

## Method policy

- Source retrieval supports GET or HEAD only.
- The method must be explicitly listed in the endpoint identity's allowed_methods.
- Endpoint identities now support explicit GET, HEAD and POST policy declarations. Existing inference endpoints can remain POST-only; source endpoints must explicitly declare GET and/or HEAD.
- No request body is allowed for this source retrieval plan.

## TLS and authority binding

- Connect address comes only from the validated connection pin.
- TLS server name remains the canonical endpoint hostname.
- The TLS policy ID is carried from the endpoint identity; a future transport must enforce certificate-chain and hostname validation and must not disable verification.
- HTTP Host authority remains the canonical hostname plus non-default port.
- Request target is the exact canonical locator path; query and fragment are not accepted.

## Fixed request behavior

- Fixed headers only: Host, Accept: application/octet-stream, Accept-Encoding: identity, Connection: close.
- No caller-supplied headers, cookies, authorization, credentials or client certificates.
- Redirects disabled; proxies disabled; no automatic credential forwarding.
- Identity content encoding requested; response must later be checked for unexpected encoding.
- Maximum response body is fixed at 5 MiB; connect/read/total deadlines are fixed in the plan (5/10/20 seconds). A future transport must enforce actual wall-clock and streaming limits, not trust these fields as self-enforcing.

## Trust boundary

This request plan is metadata, not a connection capability and not evidence that the endpoint is owned by the provider. It cannot force a connector to honor the pin or prevent a connector from resolving DNS again. A future transport must be separately designed, independently tested and explicitly approved.

No production connector, TLS handshake, HTTP client, network fetch, source parsing, credential access, provider API, model invocation or dispatch is implemented.
