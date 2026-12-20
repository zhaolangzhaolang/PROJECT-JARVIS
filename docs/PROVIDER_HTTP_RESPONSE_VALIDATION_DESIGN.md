# Provider TLS/HTTP Response Validation V0.1

## Scope

This pure validator checks an already-captured response object and metadata supplied by an injected transport. It performs no network I/O, TLS handshake, streaming read, decompression or parsing.

## Response policy

- Accept HTTP 200 only; all redirects and other status codes are rejected.
- Require one exact Content-Type matching the authenticated expected media type.
- Accept absent Content-Encoding or identity only; reject compressed or unknown encodings.
- Reject Transfer-Encoding, duplicate headers, Set-Cookie, Location and authentication challenge headers.
- If Content-Length is present, require a canonical decimal value equal to actual body length.
- Require non-empty bytes and enforce the plan's hard 5 MiB bound.
- Hash exact response bytes with SHA-256 and require equality with the expected source digest.
- Return immutable metadata receipt bound to provider, endpoint revision, endpoint digest and locator digest.

## TLS evidence limitation

The transport DTO carries TLS version, peer certificate fingerprint, chain-valid and hostname-matched fields. The validator checks these reported fields and exact server name, but they are caller-supplied claims. They are not cryptographically authenticated by this module and cannot be used to establish provider ownership or mark an artifact/publisher/claim verified.

A future production transport must use a maintained TLS implementation with certificate-chain and hostname validation enabled, verify the expected SNI, prevent custom trust bypass, and bind the live peer certificate/connection to the pinned IP and request plan. It must enforce streaming byte and wall-clock limits before buffering the complete response. No such transport exists.

## Trust separation

This receipt means only that the supplied response object satisfied this offline metadata/byte policy. It does not prove the bytes came from the named provider. Origin trust, publisher signature authenticity, exact artifact integrity and owner claim review remain independent gates.

No DNS, sockets, TLS handshake, HTTP client, redirects, credentials, source download, provider API, model inference or dispatch is implemented.
