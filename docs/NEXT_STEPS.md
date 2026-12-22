# PROJECT JARVIS — Next Steps

## Priority 1: repair main

Main is the first repair target. Latest confirmed main CI run `50775438454` is FAILED.

1. Fetch the failed main test job logs and identify the first reproducible failure(s).
2. Run the smallest relevant tests and distinguish assertion failures, evidence-size failures, Windows-specific failures and runner/runtime faults.
3. Fix the root cause in a focused main-bound repair.
4. Keep changes minimal; do not add governance evidence formats or broaden architecture.
5. Re-run main CI and report exact job conclusions. Cancelled or timed-out jobs are not passes.

Governance PR run `50940981958` also failed. Do not make further feature work on that PR the next priority. Revisit only if a specific fix is required to unblock main or close a concrete security defect.

## Priority 2: close P0 within its timebox

Maximum two focused engineering days; only:
- main CI is diagnosable and its concrete failure is being repaired;
- authoritative docs agree on product direction and actual status;
- no new governance evidence layers are added.

Do not turn documentation into a prolonged project. The binding strategy is `docs/PRODUCT_STRATEGY.md`.

## Priority 3: prepare P1 after main is stable

Before paid inference, compare at least two providers on quality, privacy/retention/training, cost, latency, rate limits and portability. Ask the owner to select one and approve a per-task/monthly cap. Document exactly what context leaves the device; keep credentials out of Git, logs, prompts and ordinary database records.

Then implement only P1: one model adapter, text/session context, configurable personality, transparent provider status and privacy controls. Do not implement durable memory or skills in P1.

## Frozen

- New governance Inventory/Comparison/Decision/Bundle layers.
- Broad test-runner/diagnostic abstractions unless needed to diagnose a concrete main failure.
- General skill marketplace, shell or unrestricted file access.
- Voice wake word, HUD, mobile remote control and always-on sensors.
- Automatic Core source modification.

## Definition of done

Every change states which M1–M6 it advances or which main blocker it removes, its P-phase, focused tests, actual CI result and known limitations.
