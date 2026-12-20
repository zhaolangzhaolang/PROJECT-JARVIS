# Provider Endpoint Identity — Core Trust Design

Status: design and offline identity primitives only. No endpoint registry provisioning, DNS lookup, socket, HTTP client, proxy handling, TLS connection or provider network access is enabled.

## Security objective

A provider identifier is not a network destination. A model adapter, model response, provider SDK, caller, redirect, DNS answer or ambient environment variable must never nominate an arbitrary URL and thereby gain network authority. Future egress must resolve one explicitly provisioned Core-owned endpoint identity and bind its immutable revision into preview and approval.

## Immutable identity

`jarvis_core/provider_endpoint_identity.py` defines an offline `ProviderEndpointIdentity` value object. It binds:
- Core endpoint ID and provider ID;
- positive endpoint revision;
- HTTPS scheme (implicit and mandatory for cloud);
- canonical IDNA ASCII hostname and explicit port;
- normalized path prefix;
- TLS policy ID and protocol profile ID;
- an allowlisted request-method set.

The canonical identity digest covers every field above. A changed destination or policy creates a new revision and digest. Credentials are not part of endpoint identity. The current implementation accepts only POST as a future protocol method and performs no I/O.

Syntactic validity is not provider ownership. `EndpointIdentityTrustSnapshot` is a Core-injected immutable set of exact identity digests; only exact digest membership returns true. The snapshot itself must be created and owned by trusted Core composition. The current trust set is empty: no actual provider endpoint is verified or configured.

## Canonicalization

- Require HTTPS; reject userinfo, query, fragment, whitespace/control characters, malformed ports and overlong URLs.
- Normalize DNS hostnames to lowercase IDNA A-labels. Reject IP literals, percent-encoded hostnames, trailing-dot ambiguity, invalid labels and backslashes.
- Normalize a simple ASCII path prefix; reject dot segments, percent escapes, repeated/ambiguous separators and control characters.
- Default port is 443; explicit ports are range checked, including rejecting port zero.
- Invalid input is rejected rather than silently rewritten into a different destination.

This is a conservative identity parser, not a complete defense against DNS rebinding, SSRF, Unicode confusables or malicious resolver behavior.

## Future connection-time controls (not implemented)

Any future transport must resolve DNS through a Core-controlled resolver, validate every returned address, pin the validated address set to the actual connection, and revalidate on new connections. CLOUD must reject loopback, link-local, private, multicast, reserved and unspecified ranges. Redirects are disabled by default; every allowed hop must be re-authorized, with cross-host redirects denied by default. Ambient proxy discovery is disabled; an approved proxy is itself a Core-owned revisioned endpoint. TLS certificate and hostname validation is mandatory. Enforce connect/read/total deadlines, response and decompression bounds, content-type policy, and connection-pool isolation across endpoint revisions and credential scopes.

## Preview and approval binding

A private egress preview must bind endpoint ID, endpoint revision, identity digest, provider config revision, provider registry revision and transport policy version. At approval and consumption, Core rechecks active status and exact revision. Revocation or any identity change invalidates pending previews and approvals. A preview must display the canonical destination and identity digest.

## Required tests before any transport

- Adversarial parsing: IDNA, userinfo, fragments, IP literals, unusual numeric forms, encoded separators/dot segments, backslashes, controls, malformed/zero ports, trailing dots and confusable names.
- Digest determinism and revision immutability.
- Provider/adapter/model-supplied URL cannot override Core identity.
- Revoked/stale endpoint revision invalidates preview and approval.
- Future transport tests for DNS rebinding, mixed public/private answers, IPv4-mapped IPv6, redirects, proxy injection, TLS mismatch and connection-pool isolation.
- Offline identity tests perform no DNS, socket or network I/O.

## Explicit non-goals

No real provider URL is selected or claimed verified. No endpoint is currently trusted. No DNS, sockets, HTTP, SDK, credentials or model request are used.
