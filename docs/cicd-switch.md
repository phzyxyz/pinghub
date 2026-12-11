# Enable and pause CI/CD from the console

## Operator workflow

A fresh Pinghub installation starts with CI/CD off. Open **Runtime →
Pipelines** and use **CI/CD execution** to enable it. The setting takes
effect in the running daemon and is saved with that instance's CI/CD data.
An existing `PINGHUB_CICD_ENABLED=true` installation starts enabled until
an administrator saves a different choice in the console. After the first
change, the saved choice takes precedence on later starts.

| When execution is turned off | Result |
| --- | --- |
| Manual run, rerun, verified webhook, or schedule | Pinghub rejects or skips the trigger. Schedules resume from the current minute when enabled. |
| A run is queued | It stays in the queue. An operator can cancel it, or enable CI/CD to let it start. |
| A run has started | It can execute the rest of its workflow, accept an approval, and reach its final outcome. It stays cancellable until it enters deployment promotion. |
| Deployment promotion is already in progress | The promotion finishes and records its outcome. |
| A run has finished | Its status, logs, and artifacts remain available under the existing retention policy. |

Pipeline definitions and contexts can be prepared while execution is off.
The console shows the active and queued counts and disables the controls
that would submit new runs. Existing run history, approvals, cancellation,
and status badges remain available.

## Implementation

1. Keep the execution flag with the workflow state, under the same lock
   that admits triggers and moves queued runs to running. Apply the gate
   at the runner so dashboard, API, webhook, and timer activity follow
   the same decision. A run claimed before disabling is an active run.
2. Record an explicit choice atomically in `cicd/enabled` before publishing
   it to the running daemon. Show write failures in the dashboard. The
   execution setting is separate from proxy Apply and route history.
3. Keep one coordinator watching for changes. Start the pipeline worker on
   demand away from the proxy and admin event loops. While off, drain
   already active workflows, then park the coordinator without a
   scheduling timer or worker. Keep queued entries durable across a
   restart while off. Apply existing interrupted-run recovery to active
   work lost in an actual restart.
4. Serve the switch from the authenticated admin API. Keep the existing
   separate webhook validation. Return a conflict for a valid new-run
   request while off. Keep the server as the source of truth for action
   availability and counts.
5. Keep the pipeline page accessible in both modes. Put its switch beside
   status feedback. Update navigation immediately after saving and retain
   the current run view. Reuse the existing controls for cancellation and
   approvals.

## Validation

- Exercise a new installation with execution off, legacy environment
  opt-in, persisted dashboard choices, a failed preference write, and
  admission races with the scheduler.
- Pause while one workflow runs and another queues. Verify that the active
  workflow can finish its dependent jobs, a pending approval stays
  actionable, cancellation stops the command, and the queued workflow
  stays parked. Try manual runs, reruns, signed webhooks, and a schedule.
- Restart in the off state and verify run history, logs, artifacts, and
  the waiting queue. Reenable and verify the queue resumes exactly once.
  Keep an unrelated proxy route under observation during the switch.
- Run the locked workspace suite and production console build. Check the
  switch with the keyboard in both themes, at narrow desktop widths, and
  while keeping a run open.

## Validation results

The locked workspace suite passed 387 tests. The production console built
and type-checked, with 116.6 KiB of initial compressed JavaScript and CSS.

Native macOS and an Ubuntu 26.04 container both exercised live enable and
pause, signed webhook rejection, an active command cancellation, a held
approval followed by dependent work, and the waiting queue across a
restart. Run history, logs, and artifacts remained readable. Reenabling
started the waiting run once. An unrelated route served before and after
each switch.

Chromium used the dashboard switch and canceled a run while its detail
view was open. Both themes passed at 1440 × 900, 1024 × 600, 900 × 900,
850 × 430, and 390 × 844.
