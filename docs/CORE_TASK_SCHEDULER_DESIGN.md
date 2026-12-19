# Core Task Scheduler Design V0.1

## Purpose

The scheduler is a Core-owned, in-process admission layer that orders already-persisted, already-authorized task references by priority and FIFO order, then reserves bounded worker and declared-memory capacity. The SQLite repository remains the durable source of task, step, approval, invocation, and audit state.

## Trust and responsibility boundaries

- Only trusted Core orchestration code may submit a task reference.
- A submission is not authorization and does not change the durable task state.
- The scheduler does not accept model-produced callbacks, commands, skill code, or executable paths.
- Before preparing an invocation, Core must re-read durable task/step state and enforce policy, approval, Registry, Session grants, and capability checks through the existing repository path.
- The scheduler never calls a skill, model, plugin, process, shell, filesystem, network, or IPC API.
- Resource memory values are trusted Core estimates for admission accounting, not measurements or OS-enforced limits.

## Scheduling policy

- Priority is an integer from 0 through 100; higher values run first.
- Equal-priority entries use FIFO submission order.
- If a high-priority entry cannot fit the remaining declared memory budget, the scheduler may admit a later smaller task rather than leaving capacity idle.
- If worker slots are exhausted, no further task is claimed.
- Total queued, paused, and active entries are bounded by the configured queue limit.
- No background thread or automatic polling is created; Core calls `claim_next()` explicitly.

## Pause, cancellation, and resource ownership

- A queued task may be paused and later resumed without changing its FIFO sequence.
- Cancelling queued or paused work removes only the transient scheduler entry; Core must separately persist the durable task cancellation and audit.
- Cancelling active work records cancellation intent but does not release its resource lease.
- `acknowledge_stopped(..., stopped=True)` is the only release path. The caller must have independently confirmed the worker is stopped. A false or missing confirmation cannot release capacity.
- Claim objects are identity-bound to the scheduler's active entry; a reconstructed lookalike object is rejected.
- A worker crash or unknown outcome must be reconciled by the durable repository. Scheduler claims are never automatically replayed.

## Shutdown and recovery

Core shutdown is refused while the scheduler contains queued, paused, or active entries. The caller must drain or explicitly reconcile them first. This avoids silently discarding transient scheduling state. A future persistent queue hydration path must reconstruct candidates from SQLite and revalidate task versions/status before admission; this version does not perform that hydration.

## Scope limitations

This is not yet a durable task queue, worker pool, dispatcher, or execution engine. It does not implement task creation, task state transitions, retries, deadline enforcement, fairness aging, or durable pause/resume. Existing SQLite task/outbox/capability gates remain authoritative for execution. No OS changes or real worker activation are involved.
