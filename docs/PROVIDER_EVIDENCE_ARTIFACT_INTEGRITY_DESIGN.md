# Provider Evidence Artifact Integrity — Offline Import Contract

Status: exact-byte integrity primitive implemented. No source URL is fetched, no document is parsed and no provider claim is verified.

## Implemented primitive

`jarvis_core/provider_evidence_artifact.py` accepts caller-supplied immutable bytes and checks:
- the evidence record is a valid Core evidence value object;
- the artifact is non-empty bytes and at most 5 MiB;
- caller-declared media type exactly matches the evidence media type (case-insensitive);
- SHA-256 of the exact supplied bytes equals the source artifact digest bound into the evidence record.

On success it returns an immutable receipt bound to evidence ID/revision/digest, artifact digest, byte length and media type. It does not retain or persist artifact bytes.

## Meaning and limits

`exact_bytes_match` means only that the bytes supplied to this function match the digest claimed in the evidence record. It does not prove:
- where those bytes came from;
- that the source URI is controlled by the named publisher;
- that a publisher signed the artifact;
- that the artifact is complete or current;
- that text extracted from it is accurate or applicable;
- that any data-handling claim is true.

A digest copied from an untrusted evidence record is not a trust anchor. This receipt cannot elevate claim status or populate a claim-review trust snapshot.

## Future acquisition and parsing gates

A future acquisition pipeline must independently authenticate the source origin, enforce bounded redirects/content types/size/timeouts, retrieve exact bytes, and call this verifier before parsing. Parser outputs must preserve exact page/section/paragraph locations and be treated as untrusted input. PDF/HTML parsers require resource limits and malware-safe handling. Any normalized/extracted representation must be separately hashed and bound to the original artifact digest.

No model-generated summary can replace the exact source bytes or set claim status to VERIFIED.

## Tests and explicit non-goals

Offline tests cover exact digest match, tampering, media-type mismatch, empty/oversized input, caller attempts to raise the hard limit, and immutable evidence-bound receipts.

No network, DNS, HTTP, browser, document parser, model, credential, trust-root mutation, claim review or egress dispatch is enabled.
