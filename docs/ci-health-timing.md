# Read-only CI Health timing

This dashboard view is optional and disabled by default. It reports bounded
GitHub Actions run, attempt, job and step timing observations. It does not
change workflows, schedule jobs, control GARM, or grant capacity.
See the [fixture-backed evidence matrix](ci-health-evidence.md) for what
current sources can prove and what remains unavailable.

The existing owner-wide admin read credential can view enrolled CI repositories
when this feature is enabled. It is not a per-user repository-sharing mechanism.

## Deployment requirements

- An existing independently authorized read-only demand observer configuration,
  pointed at the intended GitHub server and repository names. The CI timing
  reader uses its existing GitHub TLS trust and credentials, restricted further
  to the explicit repository mapping below. It never reads the GARM credential
  for this feature. No extra GitHub scopes or credential are created.
- An existing private loopback admin listener and its existing read role.
- The numeric GitHub repository identity for each explicitly selected existing
  GARM repository locator. Record it from an independently authorized source;
  a matching repository name is not sufficient.

A private gateway configuration can specify:

```json
{
  "ci_health": {
    "repositories": [
      { "garm_id": "already-enrolled-example", "github_id": 12345 }
    ]
  }
}
```

The section additionally requires explicit `--allow-ci-health-timing`. It
accepts at most four existing enrollments. Neither omission nor a malformed
mapping enables the feature. No new public listener is created. Use the
existing owner session to open the section once the gateway advertises it.

## Interpretation and limits

The worker reads a bounded recent window and separately searches currently
queued/running statuses, including reruns of older workflows. It runs about
four minutes after the prior successful cycle completes, with a longer backoff
after failure. With one gateway, the per-cycle cap of 160 logical GitHub reads
bounds timing traffic even if the data set is busy. Other consumers of the
same credential must still have enough independent rate budget. Confirm that
budget before enabling on a shared credential.

An old rerun disappears from the active listing when it finishes, and it
may be outside the recent window, which uses the original run's creation
time. After a successful clean publication, the next cycle can recheck one
exact previously observed active attempt per repository if ordinary reads
leave enough of that repository's existing budget. This never displaces
ordinary reads or increases the hard limits. It does not guess rerun
numbers, retry a failed collection, look back after restart, or discover
attempts that were never observed active. The one-use locator lasts less
than six minutes in memory, not as a display or data lease. Only new exact
attempt and job reads can produce a result or update opted-in history.

The dedicated timing reader also honors GitHub's applicable quota deadlines.
It does not resolve credentials or send another timing request while its
local backoff is active. The worker's existing schedule is unchanged: it
may check whether the local gate has opened, but it does not immediately
retry a throttled request. The browser never triggers an upstream refresh.

There is no shared or restart-persistent quota coordination. An explicit
deadline that cannot be interpreted safely closes the affected timing
reader for its lifetime; do not restart it merely to clear this safeguard.
The owner view may remain unavailable. Investigate the reader and its
configured release before re-enabling it. This safeguard does not limit
other consumers of the same credential and does not guarantee that a
proposed observation cadence fits their traffic. See
[GitHub's rate-limit guidance](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#exceeding-the-rate-limit).

A snapshot is only shown while its two-minute display lease is valid. It may
be unavailable between collections, after withdrawals, or after a read failure.
A page ending does not prove complete or atomic history. When local bounds are
reached the display explicitly labels the selected observations partial. The
module never treats unavailable queue fields or skipped-step durations as zero.
A positive queue sighting is a lower bound, not an exact queue arrival.
Run creation is not the start time of a rerun. In-flight values are measured at
the source observation, not at dashboard render time.

The active job summary groups jobs in the validated snapshot by their own
recorded status. It shows up to twelve queued and twelve running jobs in
identity order, not by wait or runtime. Additional observed jobs remain in
the attempt details. A first queued sighting has unknown wait. Consecutive positive reads of
the same source, repository, workflow, attempt and job can establish a lower
bound from the earliest such queued sighting to a later observation or
reported start. The worker discards witnesses after an omitted job, a changed
reader, contradictory execution endpoints or restart.

For running or completed jobs, **Job creation to start** is shown separately
when GitHub reports valid creation and start timestamps for the same exact
job. It is elapsed time between those reported timestamps, not queue entry
or evidence of runner saturation, provisioning delay, or any particular cause.
Missing or invalid creation evidence leaves this field unknown without changing
execution or queue measurements. The value is only in the current owner
snapshot and is not persisted, backfilled, or used in retained trends.

The longest-steps summary ranks up to twelve individual completed step
observations from this snapshot, with exact workflow, run, attempt, job,
and step identifiers. It counts measured versus observed step rows.
Running, skipped, and untimed steps are not ranked. The order is by measured
execution duration, not by typical runtime or recent change for a step.
Use **View step** to open that exact attempt and job's step details and
focus the numbered row in the same snapshot, without another request.

For exact observed jobs on a supported GitHub.com enrollment, **Open exact
job on GitHub** rechecks the original observation and local reader at click
time through the same owner-authenticated CI Health route. **Open exact run
on GitHub** works the same way for the logical workflow-run destination of an
exact observed attempt: the snapshot carries only an opaque handle, the
lookup mints the canonical run URL only while the observation and reader
remain current, and an attempt without a supported, current locator renders
the navigation as unavailable rather than inferring a destination. The snapshot
contains only temporary in-memory handles, not job destinations. No GitHub
request is made by this lookup; opening a destination still requires the
browser user's own GitHub access. Reload the timing snapshot if a handle
has expired, been replaced, or lost its original reader. A destination
already handed to the browser cannot be recalled.

An attempt's **Status observed** time comes from its original attempt
read. Each job's status time comes from the exact page that returned that job.
The attempt's **Latest included read** is the later collection cutoff, not a
new sighting of earlier statuses. These times describe observations, not when
the status changed. If a status observation time is absent, it is unknown.

CI Health presents source-confirmed results separately from timing for each
observed run attempt, job, and step. A completed row without a result is
unknown; a duration alone does not imply success. The view does not expose
raw source result strings or individual test case outcomes.

Ordinary gateway configuration still provides current timing and result
visibility only. Retained summaries also require both the separate
`--allow-ci-health-retained-history` flag and an independently reviewed
`ci_health.history` block in the private gateway configuration. Keep
`--allow-ci-health-timing` and the existing loopback admin configuration.
No new token, route, collector, or GitHub scope is needed. Serve the matching
dashboard assets when opting in.

The review block requires `directory` (the absolute canonical path),
`directory_device` and `directory_inode` (the exact positive Linux stat
identities), `snapshot_sha256` (lowercase SHA-256 of the exact held snapshot
bytes), `source_id` (the exact configured CI reader ID), and `workflows`
(a nonempty list of exact `repository_id`, `workflow_id`, `start_revision`
and `start_checkpoint` values). Repository IDs must already be enrolled for
timing; zero revision and checkpoint must be explicitly reviewed for an
approved workflow with no stored checkpoint. Do not copy review values from
the gateway's current guesses or infer approval from a successful static
configuration check. That check verifies syntax only.

The operator must already control a dedicated directory owned by the service
UID with mode 0700, not shared with any other component or exposed as assets.
Every ancestor must be root- or service-UID-owned, not writable by group or
others, and not a symlink. Hold that UID and storage exclusively; qualify
local locking, rename and file/directory fsync behavior separately. The
gateway checks the held identity and reopens only an existing clean directory
with its one fixed canonical snapshot. It will not create, reinitialize,
repair, transplant, guess a path, or adopt a snapshot from another workflow.
An open writer, unexpected file or unresolved stage/intent is refused.

After a committed change, the previous digest and cursor review will no
longer authorize the opted-in startup. The gateway rejects that invocation
before opening the admission database or starting services. Quiesce the
writer, independently review unchanged custody and the new exact bytes and
cursor for every approved workflow, then reissue the private review. This
does not support unattended history restarts. The timings-only path remains
available without this flag and block; do not erase history to get past a
refusal.

### First installation only

For a genuinely new installation, build the separate Linux operator utility
from this source with `go build ./cmd/capacity-ci-history-init`. Run it as the
existing service UID, against an already provisioned, independently reviewed,
empty directory:

```text
capacity-ci-history-init --initialize-empty-store DIRECTORY DIRECTORY_DEVICE DIRECTORY_INODE
```

The positive device and inode values are decimal Linux stat values for that
exact directory. The tool applies the same trusted-ancestor and private
directory checks as startup. It refuses a nonempty directory or competing
writer while holding the directory lock throughout publication. It does not
create directories, read configuration or credentials, use the network, run
the gateway, or initialize twice. A failed or unacknowledged initialization
requires inspecting the existing slot; the tool does not repair or clean up an
unresolved attempt.

Review the resulting private snapshot separately after the initializer exits.
Initialization records no observed jobs or approved repositories. The operator
must still independently confirm the service custody, exact snapshot SHA-256
and exact source/workflow scope with explicit zero starting cursors before
supplying the gateway review block. Do not copy output into startup authority;
the utility produces no review metadata, and neither action grants new
privileges. The gateway remains reopen-only. A separate, optional matching image is
outlined in the [packaging guide](../deploy/README.md#offline-build-and-artifact-handling).

With that explicit opt-in, the existing owner read can show two rolling
seven-day buckets, based on last observed time. It considers the newest
whole retained attempts per workflow, at most 64 attempts and at most 12,000
attempt, job and step records combined. If the next eligible retained attempt
would exceed either limit, the read stops before it and marks the selection
limited. It never splits an attempt or skips past it to fit smaller rows.
Hitting a selection limit does not change the persisted facts, revisions, or
future writes. The marker is about the bounded local read, not proof that a
particular seven-day bucket lost observations.

Existing gateway settings retain the original v1 snapshot format and its
single newest observation per exact attempt. They do not turn on persistent
measurement witnesses. A sparse later observation in v1 replaces the older
one, so omitted endpoints remain unknown.

The offline store supports a separate, explicit, disabled-by-default
`HistoryInput.EnableVersionedObservations` opt-in, not a gateway setting.
It preserves the latest status row and each still-needed older observation
in its original bytes and time; repeated polls do not accumulate superseded
samples. A bounded read includes whole retained groups. A newer observation
cannot remove or contradict a known terminal result. The latest observation
is the only row-set and last-observed window authority; past witnesses never
refresh a measurement's age, and this is not an arbitrary point-in-time
archive. If genuinely distinct unexpired evidence exceeds the whole-attempt
read limit (12,000 records) or the store limits (50,000 records or 16 MiB),
v2 refuses the entire update without advancing the cursor rather than silently
discarding evidence. The view separately counts
initial attempts and retry attempts and their distinct run IDs. It also
counts initial attempt failures with an observed successful higher-numbered
attempt for the same exact run, at most once per run. The count is shown in
the initial failure's last-observed window; the success can be observed in
either selected window. An unobserved retry or out-of-window observation
does not establish the eventual run outcome. The reader does not backfill
missed attempts for this count. Failure share uses recorded successes and
failures only. Mean, nearest-rank p50 and p95 use actual completed durations with both
endpoints; job and step observations are pooled, not compared by guessed
definition. Workflow wall duration remains unavailable without an exact
attempt end. The retained subset is not complete upstream history. No verified
test reports, job resource measurements or sizing recommendations are
provided by this path.

Each included workflow needs a fresh positive exact attempt observation.
The aggregate expires by the earliest selected observation lease and
withdraws server-side when its local owner or source closes. A browser
already displaying the result hides it on expiry or when the owner session
ends; it does not poll for remote revocation.

GitHub can remove runs before this reader sees them. An attempt that is
missing from a listing or returns HTTP 404 does not establish why the source
is unavailable. Do not count it as passed, failed, skipped, or covered by
historical backfill. A successful, uncapped empty list also supplies no
coverage proof: the current bounded observer can show an empty observed
subset while retaining prior positive observations and their reviewed
checkpoint. An empty read does not authorize a retained-history projection.

GitHub.com documents two different limits for filtered workflow-run queries:
[at most 1,000 returned records](https://docs.github.com/en/rest/actions/workflow-runs#list-workflow-runs-for-a-repository)
and a [reported match count of “2,500+” above 2,500 matches](https://github.blog/changelog/2026-09-25-changes-to-query-results-in-the-github-actions-api-and-ui/).
The reported count is not a pagination allowance; the announcement does not
specify the capped count’s JSON encoding.
A saturated or otherwise inconclusive page chain does not advance the
reviewed checkpoint, even if it ends without another page. It does not erase
the prior retained facts. The current reader does not split saturated
creation-time windows or backfill older runs. A creation-time window also
cannot enumerate retries added later to runs created outside that window.

On GitHub.com, the [Actions retention setting](https://github.blog/changelog/2026-10-01-actions-retention-now-covers-checks-runs-and-statuses/)
has also covered workflow runs, checks and statuses since October 1, 2026.
A repository's current setting cannot prove historical coverage or restore
removed records. This is not an older-run backfill adapter.

Before enabling any future durable history view, qualify the case where an
already observed exact attempt becomes unavailable: previously observed
facts may remain in the store within approved retention, but unobserved
coverage stays unknown. Verify separately that withdrawing repository scope
stops history visibility. A stored observation is not current authorization.

The optional v1 reader still accepts older rows with no result field. A binary
predating result support can refuse result-bearing v1 snapshots; qualify the
exact rollback version. For explicitly opted-in offline callers, the first
write needing multiple witnesses changes the format marker to v2 in the same
atomic slot. Old binaries and new non-opt-in readers refuse v2 without writing;
successful v2 writes never downgrade the marker, even after older witnesses
expire. Before any future activation, preserve and independently verify a v1
backup or choose to run the older application with history disabled and the
v2 data untouched. Disable writer ownership before reviewing or restoring a
known-compatible snapshot. Do not erase, reinitialize, or auto-convert v2 to
make an older reader open it. Production activation remains separate.

### Offline test-report format qualification

Use an operator-trusted isolated checkout with an already independently
reviewed, lockfile-integrity-verified Playwright installation and a trusted Node
executable. Supply the canonical absolute Node path explicitly:

```sh
CI_HEALTH_FIXTURE_NODE=/absolute/canonical/path/to/node \
  go test -tags cihealth_playwright_fixture ./internal/cihealthreport -run TestPinnedPlaywrightJUnitReporter -count=1
```

The test compares installed version labels to lockfile labels for consistency;
those labels do not authenticate package bytes or the selected Node executable.
The fixture runs one pass, one deliberate failure and one skip without a
browser or server. The bounded parser receives the exact reporter XML in a
local fixture ZIP; the test verifies normalized outcomes and discarded
diagnostics. The fixture requests no artifact downloads, but is not a network
sandbox for the local executables and dependencies. This qualifies report
format only, not the identity of a live workflow, job, archive, or test case.

In the hosted read-only admin workflow, the same fixture checks the pinned
reporter without starting a browser or publishing XML from PR code. On a push
to `main`, it uploads only this synthetic report for one day. Its job summary
records the raw XML digest separately from the uploaded archive digest and
artifact ID. This verifies the hosted synthetic export and upload path, not
downloaded bytes, production report ingestion or exact producer identity.

## Finding a job in the operator console

Load the timing snapshot in **CI Health**. Select a repository and workflow
to narrow the active jobs, attempts and weekly results. Date filters use
UTC observation dates. Server and runner-size filters use the recorded
execution placement. A runner label by itself supplies no placement.

The reviewed history publisher includes the latest observation of each of up
to 12 completed attempts and up to 64 of their jobs per workflow from its two
seven-day windows. The console displays the cap when reached. Job detail,
the two weekly aggregates and the resource sidecar have separate coverage.
Where GitHub.com links are supported, an owner-authenticated handle rechecks
the current workflow permission before opening a retained job or numbered
attempt. Failure of that permission withdraws the destination.

On the fleet listener, a guarded-directory writer with an enrolled
`guarded_dir_jobs` reader can display up to 64 recently recorded assignments
per positively observed workflow and 128 across the visible selection, from
the last 30 days. These rows use the original stock runner registration,
retained START, execution plan and exact GitHub job sighting. A recorded
assignment can outlive the runner. It retains its last observed phase.
The size name and revision appear only when the original consumed grant and
immutable broker profile agree. CPU, RAM and disk reservations come from
the executed plan.

The fleet timing reader rotates through pairs of enrolled repositories.
A healthy pass starts every 80 seconds. It has a 30-second deadline for
GitHub and at most 53 logical reads. Three passes fit within the previous
four-minute budget of 160 reads. The worker never overlaps passes or catches
up missed ticks. A failed timing pass withdraws timing and sizing and delays
the next start for four minutes. The shared dashboard rate gate still applies.
Each successful pass also refreshes the bounded sizing review across approved
repositories using local history. Capacity accounting and original-owner
counter sampling continue independently.

Each timing publication replaces the prior pair and expires within two
minutes. At 100 repositories, 50 passes take at least 66 minutes 40 seconds.
This is a rotating subset, with no continuous timing view for every repository.
A busy pair can reach the read limit before all attempts are collected. The
dashboard marks partial coverage and requests partial assignments with
`X-GARM-CI-Partial-Assignments: leased-v1`. Each displayed workflow must have
a complete, positive exact attempt in this pass and its own unexpired lease.
A partial scan cannot authorize other workflows or publish retained trends.
Older clients receive only timing for a partial pass. Replacing or stopping
the approved reader invalidates both timing and sizing.

For [active fleet enrollment](guarded-dir-scaling.md#adding-a-repository-to-an-active-guarded-writer),
the dashboard picks up each newly approved repository in its polling rotation.
Restart restores the committed templates and their approvals before the first
poll. A new reader uses the same frozen GitHub trust and dashboard rate limit.
It must observe each workflow again before displaying its recorded jobs.
Queue sightings, active-run locators and link permissions do not transfer
between readers. Running jobs keep their original lifecycle reader. Sizing
continues to use the original assignment, workflow, consumed grant and profile
revision, including for runners that have already retired.

The fleet listener polls the authenticated original directory owner every
30 seconds. The owner verifies the running instance around a read through
the payload cgroup descriptor it retained at START. After an exact job
completion, the writer reduces readings wholly inside that job's window.
The dashboard labels CPU average/interval peak and memory mean/sampled peak
as **measured runner allocation**. The payload includes runner overhead.
At most 241 recent points per original are retained. Missing readings, windows
with fewer than two interior readings, inconsistent counters, a gap over two
minutes, or a conflicting assignment cannot produce measured usage. When the
owner verifies the original allocation's loop or dm-linear block device and
private ext4 mount, per-runner disk read/write bytes (`io.stat`) and occupied
volume bytes (`statfs` on the runner's own filesystem, never host free space)
are retained alongside CPU and memory; a measured zero is preserved and an
unsupported or unmeasured dimension stays explicitly unavailable. Stopping the
fleet dashboard stops sampling.
The job's sizing review flags CPU or memory with an average of at least 90%
of the original reservation over at least 90% of a one-minute or longer job
with four or more readings. The suggestion applies to the observed original
profile revision. The fleet view labels cross-run summaries as workflow-wide
aggregates for one runner profile and immutable revision. The signed intake
identifies the workflow but cannot distinguish every job definition, matrix
leg or external build. Check those differences before acting on a local
runner estimate. When the same attempt contains distinct jobs under the same
identity, policy v2 excludes both and withholds targets for the whole group.
The individual jobs remain in recorded assignments. A separately verified
matrix identity keeps its own group.

The minimum gate requires 20 clean primary attempts spanning seven days with
at least 90% measured coverage. Moderate confidence requires 30 across ten
days at 95% coverage. High confidence requires 40 across fourteen days with
full CPU and memory coverage. The span runs from first to last qualifying
completion. Retries cannot extend it. The last primary completion must be
within seven days. Missing disk gauges or a recommended disk increase block
the smaller-size review signal. The view never changes pool settings.

The qualified native counter path can separately display measured CPU and
RAM, the enrolled server, numeric runner registration and immutable broker
size revision. Older sidecar records lack this placement. Back up the
quiesced history and sidecar before upgrading. A binary that predates the
placement field can refuse newly written sidecar records. Roll back with
matching reviewed data or disable optional usage collection.

Workload-specific sizing requires an independently reviewed comparable
cohort, including outcome, resource coverage and risk evidence. A
workflow-wide estimate alone cannot establish that match.
