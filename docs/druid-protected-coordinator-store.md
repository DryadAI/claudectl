# Proposed protected coordinator read store

Status: **source-only**. There is no protected coordinator account, host path,
service, socket, CLI client, scheduler relocation or broker activation. This
extends the request contract in `druid-protected-coordinator-read-contract.md`
with a guarded SQLite read opener and two explicit status projections.

The staged `prepare_staged_response` helper composes the existing authenticated,
operation-authorized request parser, the narrow store projection and the bounded
response encoder for **one already-connected Unix stream and one already-opened
store**. It returns bytes to its caller. The staged `serve_one_staged_read`
helper owns one already-accepted connection, writes one bounded response with
an absolute two-second response deadline and closes it on success or denial. Neither helper
binds or listens, chooses a host path, constructs host policy or changes the
inert dispatcher. Tests use only an in-process Unix socket pair and synthetic
SQLite layout. A second request on the same connection is never executed;
clients must not pipeline requests (unread extra input can reset the socket).

The staged `serve_staged_read_batch` helper takes an inherited listener and
handles at most eight connections serially, with a bounded poll before each
accept. It returns each connection result for a future service to classify.
Source tests cover denial followed by a successful read, an additional queued
peer beyond the batch cap, and invalid bounds. The disposable namespace probe
also uses this helper with synthetic operator/root peers. This is not a
running service or scheduler relocation.

The source-only `ProtectedReadPlane::spawn` now owns a single bounded read
transport thread in the *future sole coordinator process*. It does not schedule
tasks or launch workers. It handles one peer per pass so a slow peer can stall
status reads for at most the absolute request/response deadlines but cannot
stall the existing supervisor tick. The entire request frame shares one
two-second deadline, so a byte-at-a-time peer cannot renew the timeout. Its lifecycle
guard joins on shutdown/drop, and `check_health` reports an unexpected exit or
thread failure to a future coordinator caller. That caller must treat failure
as a coordinator fault, not silently keep running without a read plane. The
disposable namespace probe exercises this thread through inherited fd3 and
explicit shutdown. No real service starts it yet; there is no production
health monitor, scheduler relocation, or write-client cutover.

`validate_inherited_read_listener` now guards the proposed systemd-inherited
read socket before a future service uses it. It requires the dedicated
non-root coordinator UID, no supplementary groups and a distinct non-root
operator GID. It checks that the FD is listening at the pinned
`/run/druid-coordinator/read.sock` pathname, walks root-owned non-writable
ancestors without following symlinks, and requires a root-owned socket in
the operator group with exact mode 0660. The group number must be resolved
from protected host configuration at service start; source code does not
select a Precision GID. Unit tests reject wrong path, group and mode, and
a writable parent. The disposable namespace proof invokes the guard with
synthetic UIDs/GIDs. It does not install a unit, prove Precision NSS/group
state, or resolve the same-UID ledger path-swap threat.

The proposed opener requires the process effective UID to equal a non-root,
dedicated coordinator UID. The DB path must be absolute and end in
`coord/coord.db`. From `/`, it opens every ancestor with `openat(O_NOFOLLOW)`;
ancestors must be root-owned and not group/other writable. The final coord
directory, DB and any WAL/SHM sidecars must be private to the coordinator
UID. The DB and sidecars must be single-link regular files. SQLite uses
read-only plus `SQLITE_OPEN_NOFOLLOW`, and the expected schema version must
match exactly. The layout is checked again after open. A source test uses a
disposable synthetic anchor; it does **not** prove these properties for any
host path.

The `ProtectedReadStore` connection is private. Its only current projections
select task state/graph-run ID or graph state/snapshot digest. They do not
select prompts, policies, worktree paths or evidence payloads. A request ID
is still just a lookup key. The module creates no listener or production caller;
the staged protocol dispatcher remains inert.

The task projection rejects malformed or oversized graph-run IDs. Responses
have an explicit two-byte length prefix and 512-byte JSON limit. The staged
one-request helper writes only after peer and operation authorization, but
only to a socket supplied by its caller; no host listener, UID or service
is configured.

This is not a complete race-free host guarantee: a process sharing the
coordinator UID could swap a file between validation and SQLite open. The
identity must be dedicated to one service with no untrusted same-UID process.
The source checks before and after open do not close this race, and a
successful namespace proof with separate UIDs cannot establish same-UID
noninterference. Host service isolation and adversarial same-UID testing are
independent gates.
Actual parent, account, socket ownership, host-pinned peer policy,
complete caller migration, crash/restart, backup/rollback and independent
disposable-host proof remain required before any cutover. Never point root at
the existing operator-profile ledger as a shortcut.

After owner approval of the host *design*, the disposable namespace harness in
`scripts/verify_druid_protected_namespace.sh` exercised this opener under
separate synthetic process UIDs and a tmpfs-backed `/var/lib` layout. It
passed the listed positive/negative cases on 2026-11-28. This advances the
source boundary beyond unit fixtures; it does not prove actual Precision
installation, host service/socket behavior or the documented same-UID path-swap
race. The production dispatcher remains inert.

The namespace harness now also creates the approved-for-proof root:operator
0660 Unix socket under a root-owned runtime directory. Synthetic operator,
worker, coordinator and root processes exercise DAC, then an inherited
listener is served by the Rust handler as synthetic coordinator UID. The
operator receives a bounded status response; worker/coordinator cannot
connect; root can connect through DAC but is rejected by `SO_PEERCRED` policy.
This is an integrated **disposable** process/socket proof, not a persistent
service, Precision account installation, same-UID race proof or cutover.
