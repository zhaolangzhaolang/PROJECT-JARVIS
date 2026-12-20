# Provider Destination Address Classification V0.1

## Scope

This module performs offline classification of an explicitly supplied IP address. It does not perform DNS resolution, connect to a host, pin a socket, authorize a URL, or create a network capability.

## Policy

- Accept only strict IPv4/IPv6 literals or standard ipaddress objects.
- Reject hostnames, zone identifiers, whitespace variants and non-canonical forms.
- Reject IPv4-mapped IPv6 addresses unconditionally.
- Require the standard library global-routability classification and explicitly reject private, loopback, link-local, multicast, unspecified and reserved addresses.
- Return an immutable canonical address record.

## Security boundary

A globally-routable address is not proof that it is safe for a particular request or owned by a provider. This classification is one offline input to a future Core-owned DNS policy only. Future resolution must inspect every A/AAAA answer, reject mixed safe/unsafe sets, revalidate and pin the selected address at connection time, and preserve TLS hostname verification. None of those operations exists here.

No DNS, sockets, HTTP client, redirect handling, source download, credential use, provider API call or dispatch is implemented.
