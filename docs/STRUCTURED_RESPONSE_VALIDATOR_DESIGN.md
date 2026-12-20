# Structured Response Validator V0.1

## Purpose
Validate structured JSON data returned by a model against a Core-owned schema contract after the existing inference correlation, deadline and output-size checks.

## Contract
- Schema ID must exactly match the ID bound into the Core inference envelope.
- Only complete (`stop`) responses are accepted for structured validation.
- JSON root must be an object; duplicate keys are rejected.
- Required fields, declared field types and additional-field policy are enforced.
- JSON nesting depth is bounded.
- Returned data is exposed through an immutable mapping.
- Authority-shaped fields such as tool calls, capabilities, approvals, permissions and execution directives are rejected at any nesting level.

## Trust boundary
- A validated response is still untrusted model data, not an authorization or approval.
- This validator does not execute tools, parse tool requests into executable commands, issue capabilities, change task state, or bypass the existing Core approval/dispatch pipeline.
- Schema definitions are supplied by trusted Core code; model output cannot define or relax its own schema.
- The validator has no network, credential, persistence or provider invocation behavior.
