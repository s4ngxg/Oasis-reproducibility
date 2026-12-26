# Durable phase replay

## Native Direct Server

The native executable accepts `--phase-journal PATH`. The directory has a single
exclusive owner and must have private permissions. It stores exact input and
output phase frames, a fixed parent deadline, and an abort tombstone when the
session cannot proceed. Records are immutable, expiry checked, and fsynced
before responses are sent. Nonce scalars remain in worker memory. Restart
replays the original commitment. If the worker has yet to persist the
corresponding opening, the replacement records an abort before replying.
With a persisted opening, the worker reconstructs public verifier inputs
and can process an exact resubmission of the transcript through completion.
Responder aggregate-verifier salts are journaled after `CLIENT_FINAL` is fixed
and before verification. Recovery restores those salts before checking the
equations, so `SERVER_VERIFIER_AUDIT` matches the cached status response.
Use a new journal namespace when rolling out the changed generator and journal
policy. Retain earlier namespaces through their original validity window.
The store does not evict records automatically. The cloud runner writes a
`.completed` marker after a successful stage and retains every valid record
until the complete namespace expiry. The maintenance pruner obtains the same
directory lock as the native worker, validates every record header, writes a
`.retired` tombstone, and only then removes expired records. A retired
namespace cannot be reopened for fresh nonce state. Pending publication files,
unknown files, malformed records, and unsafe permissions fail closed; do not
delete them to bypass recovery checks.

`tests/test_native_phase_journal.py` covers storage conflicts, expiry, ownership,
permissions, corruption, pending publication and symlinks.
`tests/test_native_message_input.py` exercises native BJP direct-server restart,
byte-for-byte response replay, conflicting INIT/NONCE/FINAL, process kills after
COMMIT/OPEN/FINAL_STATUS, expiry, and completion from journals that already
contain the necessary openings. It also verifies direct phase replay outside
the normal order, including an exact `CLIENT_FINAL` that returns cached
`FINAL_STATUS` and `DONE` without restarting validation. Prefixes in this test are
constructed from captured records, not a power-loss filesystem simulation.
The fixed-worker-pool regression validates replacement-worker recovery after
crashes at `SERVER_COMMIT`, `SERVER_OPEN`, `CLIENT_FINAL`, and terminal `DONE`,
including exact journal-byte stability, across the five default modes and the
optional overlapped independent comparator. The
gateway must remain alive for per-phase worker replay. After gateway restart,
the separate terminal completion store rejects queries once the original
worker deadline expires. Receipt records written before the deadline field was
added are rejected. The worker pool uses its ordered replay path for intermediate
phases. The native campaign runner enables a namespaced phase journal for every
worker. Successful stage completion now retains records
through expiry; `scripts/prune_phase_journals.py` is the explicit maintenance
operation that retires an expired namespace.

After a campaign, run the maintenance tool on the owner-controlled Linux journal
root (by default `~/.local/state/oasis/phase-journal`):

```bash
python3 scripts/prune_phase_journals.py ~/.local/state/oasis/phase-journal
```

The root may expose public namespace names (0755), but must be owned by the
operator and not writable by others. Every worker directory remains owner-only
(0700) and every record owner-only (0600). It skips active locks, incomplete
stages, and unexpired namespaces. Never delete
the `.retired` directories to reuse a campaign ID. Journal data is secret-bearing
runtime state and is excluded from source/evidence packages.

The fixed-worker gateway uses stable worker identity, route affinity during a
session, retained route frames, and one exclusive namespaced journal per
worker. A replacement worker reopens that namespace and replays the route;
passing one shared directory to all workers would be incorrect and is rejected
by the journal lock. Replay state is process-local at the gateway, so this is
worker-replacement evidence rather than gateway-crash recovery.

The worker-replacement regression runs all six native configurations
and forces crashes after `SERVER_COMMIT`, `SERVER_OPEN`, `CLIENT_FINAL`, and
`DONE`. It checks durable abort when any required opening is missing,
completion when the needed openings are present, immutable pre-crash journal
bytes, and equality between persisted aggregate-verifier salts and the
replayed status audit.

## Secondary Conformance Transport

The OASIS conformance transport supports a replay journal with
`--replay-journal PATH`. The supplied cloud-server launcher enables it by
default; local callers may pass the option explicitly. The server stores an atomic record for each
`(SID, logical_id, phase)` request and response. A reconnect must present the
same request bytes; an exact request receives the cached response and a
different request is rejected.

The journal covers `INIT/COMMIT`, `CLIENT_NONCE/SERVER_OPEN`, and
`CLIENT_FINAL/FINAL_STATUS` (an empty response is valid for an item-wise final).
Records are written to a temporary file, flushed and `fsync`ed, renamed into
place, and followed by a directory `fsync`. They therefore survive a normal
process restart. The cloud launcher sets an explicit retention capacity and
replay-validity window; operators must keep that journal through the configured
window before archival/deletion. The in-memory hot-session cache may be
pressured, but it cannot evict a replay-valid record without retaining the
durable journal entry.

The regression gate is:

The conformance server now creates a random restart-stable `server.secret`
inside an owner-only (0700) journal directory. The secret is an owner-only
(0600) regular file, persisted before any phase record; it is not derived from
the public directory path. A directory lock excludes concurrent server owners.
Missing secrets with existing records, malformed secrets, permissive secret
permissions, and secret symlinks fail closed. Existing journals from the old
path-derived-secret implementation cannot be migrated by silently creating a
new secret. Keep their original executable and isolate them from new runs.
A `server.secret.pending` left by interrupted initialization also requires
operator inspection; automatic recovery must not overwrite uncertain state.
These checks assume a trusted local filesystem and no hostile same-UID writer.

```bash
python3 scripts/test_durable_phase_replay.py
```

It runs an exact transcript once, stops the server, starts a fresh server with
the same journal, and replays the transcript. The gate also verifies that
exactly three phase records exist, independent journals have different secrets,
and missing/truncated/public/symlink secrets are rejected. This is replay/idempotence evidence for the
OASIS conformance transport; it is not a phase-replay guarantee for the
separate native C11 direct-server path, not a cryptographic composition proof,
and not a proof of host-level ParaSwap atomicity. The native path's durable
completion journal is a separate terminal-DONE recovery mechanism documented in
`docs/NATIVE_PROTOCOL_V4.md`. Native direct-server phase tests are described
above; they do not establish mid-phase gateway restart or storage power-loss
recovery. Terminal-DONE gateway-restart regression is not a per-phase guarantee.
