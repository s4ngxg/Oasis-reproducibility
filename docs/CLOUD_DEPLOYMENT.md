# Native authenticated cloud deployment

This procedure runs the primary same-backend ParaSwap Pre-swap campaign. The
US VM is the responder; Frankfurt or Singapore is the initiator. Run one route
at a time. The native transport is ZeroMQ CURVE over TCP, not TLS.

## 1. Package and bootstrap

On the development machine:

```bash
make package
```

Upload the source archive and its SHA-256 file to the US VM and the active
client VM. Verify the checksum, extract, and run on each VM:

```bash
cd ~/oasis-reproducibility-artifact
make bootstrap
make test
mkdir -p results
ulimit -n 65535
```

The bootstrap installs the pinned C/RELIC build dependencies plus SciPy,
`strace`, `tcpdump`, and `tshark`. Record a fresh VM image after bootstrap if
the final campaign must use identical software across placements.

The final-evidence launcher fixes every workload and uses the same service port
`9300` for all profiles. Profiles and routes must run sequentially:

```bash
DRY_RUN=1 scripts/run_final_evidence_role.sh \
  server eu_to_us primary preswap-eu-primary-v4 AUTH_DIR
```

The launcher lists the supported profiles with its usage message.
Run the same profile and campaign identifier at both endpoints. The server form
takes five arguments; the client form takes the US responder address as a sixth
argument. The resulting role JSON is written under `results/cloud/final/`.
The launcher is the preferred way to execute it without parameter drift.
For the six-item review plan, generate an offline handoff for AWS items 1-4:

```bash
python3 scripts/plan_review_wan.py \
  --label review-20270115a --server-ip "$US_SERVER_IP" --workers "$WORKERS" \
  --server-interface "$US_IFACE" --eu-interface "$EU_IFACE" --sg-interface "$SG_IFACE" \
  --server-eu-auth "$US_EU_CURVE_DIR" --server-sg-auth "$US_SG_CURVE_DIR" \
  --eu-auth "$EU_CURVE_DIR" --sg-auth "$SG_CURVE_DIR" --out /tmp/oasis-wan-plan.json
```

The JSON lists 18 matched campaigns per route, the exact evidence paths and
four analysis commands. It does not connect to a VM or start a campaign.
Build once on each host with `make native-build` before executing the plan;
its commands use that same build throughout. Run each server command on the
US VM and its matching client command on the listed client VM. Do not advance
on a failed role or report planned rows as measured. Keep the matching route
credentials and exact source/build snapshot until the post-run analyses pass.
Prefix a generated command with `DRY_RUN=1` to inspect its schedule without
starting traffic or applying netem.
The plan is limited to the review's WAN experiments, not a full rerun of
all publication profiles or the Signet/Sepolia procedure.

## 2. Generate and distribute CURVE credentials

Use a distinct credential pair for each route. The preferred deployment creates
the initiator secret on its client VM and the responder secret on the US VM,
then exchanges only `*_public.key` files. `make auth-keys` can create the
role-separated staging directories on each endpoint:

```bash
cd ~/oasis-reproducibility-artifact
make auth-keys AUTH_DIR="$HOME/oasis-curve-final"
```

Install only the matching peer public key into each route directory. The
responder retains its route-specific secret key and the allowed initiator public
key; the initiator retains its secret key and the pinned responder public key.
Secret files must retain mode `0600`. The source packager excludes `auth/`, the
generated CURVE/TLS credentials, and every `*.pem` and `*.crt`; never add
deployment credentials to Git or result bundles. The only `.key` files retained
are the three hash-pinned ParaSwap benchmark fixtures required by the upstream
artifact, not live route credentials.

## 3. Determine the service port and configure the Security Group

Use the largest planned load before changing firewall rules:

```bash
python3 scripts/run_cloud_campaign.py \
  --role server --route eu_to_us --campaign-id preswap-eu-load-final \
  --participants 8,16 --concurrent-pairs 1,64,128,1024 \
  --trials 20 --warmup 5 --base-port 9300 \
  --output /tmp/unused.json --dry-run
```

With this matrix, the reported `service_port` is `9300` and the minimum soft
file-descriptor limit is 2304. Allow TCP port `9300` inbound on the US VM only
from the active client VM public IPv4 `/32`; do not use `0.0.0.0/0`. No inbound
campaign port is required on the client. CURVE is the authentication mechanism;
the Security Group is an additional network boundary.

The responder exposes one CURVE ROUTER on this port. Every participant-pair
session creates a separate client connection to the same endpoint. The gateway
binds each authenticated connection to its `pair_id` and `execution_id`, then
forwards it to a process-isolated RELIC worker over a local IPC socket. Worker
IPC endpoints are never opened in the Security Group. The gateway owns a
bounded FIFO admission queue and dispatches each admitted session to one of a
fixed number `W` of long-lived workers. A worker remains session-affine until a
terminal `DONE`, `ABORT`, or failed `FINAL_STATUS`, then returns to the pool.

## 4. Primary paired timing campaign

Start the US responder first:

```bash
cd ~/oasis-reproducibility-artifact
nohup python3 scripts/run_cloud_campaign.py \
  --role server --bind 0.0.0.0 \
  --route eu_to_us --campaign-id preswap-eu-primary-final \
  --participants 3,5,8,16 --concurrent-pairs 1 \
  --trials 100 --warmup 10 --base-port 9300 \
  --record-pedersen-generator \
  --auth-dir "$HOME/oasis-curve-final/responder" \
  --output results/preswap-eu-primary-final-server.json \
  > results/preswap-eu-primary-final-server.log 2>&1 &
echo $! > results/preswap-eu-primary-final-server.pid
```

Then start the Frankfurt initiator with identical workload arguments:

```bash
cd ~/oasis-reproducibility-artifact
nohup python3 scripts/run_cloud_campaign.py \
  --role client --host US_SERVER_PUBLIC_IP \
  --route eu_to_us --campaign-id preswap-eu-primary-final \
  --participants 3,5,8,16 --concurrent-pairs 1 \
  --trials 100 --warmup 10 --base-port 9300 \
  --record-pedersen-generator \
  --auth-dir "$HOME/oasis-curve-final/initiator" \
  --output results/preswap-eu-primary-final-client.json \
  > results/preswap-eu-primary-final-client.log 2>&1 &
echo $! > results/preswap-eu-primary-final-client.pid
```

Completion requires both `wrote=...json` in the logs and both launcher PIDs to
have exited. Any failed stage invalidates the paired schedule.

## 5. Load campaign

After primary analysis succeeds, rerun both roles with a new campaign ID and:

```text
--participants 8,16
--concurrent-pairs 1,64,128,1024
--trials 20 --warmup 5
--io-timeout-ms 900000 --process-timeout-seconds 930
```

Keep the default five configurations. Parameter `n` determines the ParaSwap
cycle and `k=2n-1` items per pair; `p` is the independent number of concurrent
pair sessions. A `p=1024` run is a contention stress test of the current
event-driven gateway and fixed worker pool, not a 1,024-participant swap.
Every result records configured workers, peak busy workers, queue depth, queue
wait, assignments, and rejected sessions. A valid timing campaign requires
exactly `p` assignments and zero rejection.

## 6. Separate systems profiles

Do not enable these profilers in primary timing runs.

Allocation profile, on both roles with matching arguments:

```text
--profiling-mode allocation
--participants 8,16 --concurrent-pairs 1,128
--trials 10 --warmup 2
```

This reports allocation calls and requested bytes in the instrumented artifact
sources. It does not claim to intercept every allocation inside dynamically
linked RELIC, PARI, ZeroMQ, or libc.

Syscall profile, on both roles:

```text
--profiling-mode syscall
--profile-output-dir results/syscall-ROLE
--participants 8 --concurrent-pairs 1,128
--trials 5 --warmup 1
```

Analyze each paired allocation or syscall campaign with:

```bash
python3 scripts/analyze_system_profiles.py CLIENT.json SERVER.json \
  --json-out results/system-profile.json \
  --md-out results/system-profile.md
```

For exact TCP evidence, wrap a reduced all-configuration timing campaign on
each endpoint. Both capture bounds must equal that campaign's service port:

```bash
bash scripts/capture_native_campaign.sh ens5 9300 results/ROLE.pcap -- \
  python3 scripts/run_cloud_campaign.py ...

python3 scripts/analyze_native_pcap.py results/ROLE.pcap \
  --role ROLE --local-ip PRIVATE_IPV4 \
  --campaign-id oasis-eu-pcap-v4 --route eu_to_us \
  --service-port 9300 \
  --json-out results/ROLE-pcap.json --md-out results/ROLE-pcap.md
```

The PCAP analyzer reports campaign-scoped TCP segments, payload bytes,
retransmissions, payload direction changes, and a TCP ACK-derived RTT
distribution (min/P50/P95/P99/max). TLS record and TLS session-reuse states are
explicitly not applicable to ZeroMQ CURVE. Host `/proc` counter deltas in timing JSON are
diagnostic and can include unrelated traffic; do not substitute them for PCAP.

For the slow-start threshold study, run a separate per-configuration capture
for each combination of `k=9,11,13,15` and `reference,coalesced,bjp`, on
each route. For example, use `pcap-k11-reference` as the profile on both
roles, with the same route and campaign prefix. The launcher appends the
profile to the campaign ID and includes it in the timing and capture
filenames. The three suffixes select the pipelined independent comparator,
phase-coalesced aggregate, and BJP aggregate. Preserve the `*.capture.json`
sidecar alongside each PCAP and the corresponding role timing JSON; the
sidecar binds the data files and records tcpdump packet counts.
The WAN analyzer requires 20 measured trials and 5 warm-ups per cell.
Within each route, keep both hosts, transport identities, capture interfaces,
and runtime settings fixed. The analyzer rejects mismatches rather than
merging cells from different placements or runner configurations.

```bash
python3 scripts/analyze_pcap_threshold.py \
  --eu-to-us-prefix eu-threshold --sg-to-us-prefix sg-threshold \
  --timing-dir results/cloud/final --pcap-dir results/cloud/pcap \
  --out results/pcap-threshold.json
```

The report joins each measured trial to a single TCP connection using the
SYN timestamp on its own endpoint. It compares latency medians against the
same configuration at `k=9`, in milliseconds and units of the route's
baseline median SYN-to-SYN-ACK RTT. The per-trial trace includes retransmissions
and same-direction payload gaps of 0.5 to 1.5 RTT with an intervening ACK.
Diagnostic bootstrap intervals resample within each cell, without pairing
trial numbers across separate captures.
These gaps are diagnostics: encrypted CURVE traffic does not expose the
application phase, and offload or scheduling can alter the observed pattern.
Neither the absence of retransmissions nor a near-2-RTT step proves TCP
congestion-window causality.
For a local pipeline check, generate the same cell IDs with the timing
runner's route set to `loopback` and pass `--loopback-prefix` instead of
the two AWS prefixes. This mode reports capture and trial coverage but does
not emit the WAN prediction or RTT-normalized contrasts.

For the journal and generator remeasurement, run `primary` and
`load-1024` on both routes with distinct campaign IDs from the historical
measurements. `load-1024` is a targeted rerun at `k=15,31`. The full
publication matrix still uses `load`, including its `p=64` and `p=128` cells.
`DRY_RUN=1` reports `capacity_preflight` on the target host. Real runs
refuse inadequate file-descriptor capacity or insufficient observed
cgroup-v2 PID headroom for the planned processes and their ZeroMQ threads.
Check this on both roles in the same systemd/container scope that will
launch the run. The PID check only sees readable finite limits in the
visible cgroup-v2 hierarchy and is an estimate, not a RAM, disk or runtime
guarantee.
The server also reports `phase_journal_storage_preflight` on the journal
filesystem. It rejects runs without enough observed free inodes for the
largest stage's phase records and warns about the total if every stage were
retained. The estimate includes warm-ups and excludes gateway completion
records, directory entries and byte overhead. It is not a disk quota check.
Only retire records past their immutable expiry with the journal maintenance
tool; do not remove live journal files to make space.
From the exact source snapshot used to run both profiles, analyze H2 with:

```bash
python3 scripts/analyze_h2_rerun.py \
  --primary EU-primary-client.json EU-primary-server.json \
  --primary SG-primary-client.json SG-primary-server.json \
  --load-1024 EU-load-client.json EU-load-server.json \
  --load-1024 SG-load-client.json SG-load-server.json \
  --out results/h2-targeted-rerun.json
```

The `primary` and `load-1024` profiles query the actual client/server
executables for their loaded Pedersen point before timing. The analyzer
requires the RFC 9380 SEC1 point and a probe hash matching each measured
binary. It also rejects historical source/runner hashes, mismatched binary
hashes within a route, and incomplete journal or timing records. The two
profiles of a route must carry the same EC2 identities, CURVE credentials
and runtime settings other than the different stage counts. The report
records these identities; they do not establish cross-deployment replication.
It reports separate
one-pair and p=1024 H2 Holm families for this targeted matrix only, along
with paired median effects, intervals, and a descriptive paired-mean MDE.
The MDE is not an equivalence margin or evidence that H2 is absent.

Run the opt-in `comparator` profile on both routes to evaluate the additional
`overlapped-independent-itemwise` baseline. It keeps independent item states
and the same item-wise wire messages as the reference, but pipelines
ready item phases. Its schedule is `n=5,6,7,8,16` at
`p=1,64,128,1024` with six modes and 20 measured trials per cell.
After collecting both role pairs, use the exact source snapshot from the run:

```bash
python3 scripts/analyze_overlapped_comparator.py \
  --timing EU-comparator-client.json EU-comparator-server.json \
  --timing SG-comparator-client.json SG-comparator-server.json \
  --out results/overlapped-comparator.json
```

The report lists all six modes per route and workload cell and estimates
overlapped versus reference and complete BJP versus overlapped. The two
contrasts across both routes share one secondary Holm family at `p=1` and a
separate family at `p>1`. These results compare artifact implementations,
not a deployed ParaSwap baseline. Keep this campaign separate from the
five-mode primary/load publication matrix.

The fixed-load matrix is available as `load-fixed-p` (`p=64`).
For shaped experiments use `run_native_network_profile_role.sh` with
`NETWORK_PROFILE=loss5|burst5|reorder10` set to one profile on each run,
and the same `PROFILE_ENDPOINT` on both roles. Set it to `server` to shape
responder egress. The launcher writes `*.outcomes.json` for each role.
Run shaping on a dedicated test interface with the implicit kernel-default
qdisc. The launcher refuses an explicitly configured qdisc and serializes
OASIS shaping within each Linux network namespace. Cleanup verifies the
installed profile and deletes only its root handle.
Set the same explicit `PARTICIPANTS=3,5,8,16 PAIRS=64` on both ends to vary
`n` without changing offered concurrency. The optional `loopback` route is
for local regression in a disposable network namespace, not AWS evidence.
It accepts only `127.0.0.1` and interface `lo`.
Keep the outcomes, network manifest, timing JSON (when present) and server
`*-tc.txt` together. Run the following for each fixed-load fault campaign:

```bash
python3 scripts/analyze_native_network_outcomes.py \
  CLIENT-manifest.json SERVER-manifest.json --out outcome-summary.json
```

The role launcher preserves the outcome manifest even after a stage error
when the available raw evidence validates. It still returns nonzero and
stops the campaign rather than risking mismatched stages across endpoints.
Use client records for pair counts: a launched pair without verified output
or an observed nonzero exit is unconfirmed. Missing stages are not counted
as successes or failures. Report latency conditional on verified completion.
Server replay counters are reported only when available; TCP retransmissions
are host counter deltas.
New `tc` snapshots also capture before/after packet, byte and drop counters
on the matched netem leaf. They show whether that leaf carried traffic, not
the loss rate or number of reorders for an individual pair. Counters span
the run, including warm-ups, and older snapshots without counters remain
readable.

After collecting all three server-egress profiles on both routes, revalidate
and assemble the fixed-load matrix from the six manifest pairs:

```bash
python3 scripts/analyze_fixed_load_fault_matrix.py \
  --pair EU-loss-client-manifest.json EU-loss-server-manifest.json \
  --pair EU-burst-client-manifest.json EU-burst-server-manifest.json \
  --pair EU-reorder-client-manifest.json EU-reorder-server-manifest.json \
  --pair SG-loss-client-manifest.json SG-loss-server-manifest.json \
  --pair SG-burst-client-manifest.json SG-burst-server-manifest.json \
  --pair SG-reorder-client-manifest.json SG-reorder-server-manifest.json \
  --out results/fixed-load-fault-matrix.json
```

This checks the planned modes and workload, provenance within each route
and the available endpoint and runtime metadata. It retains partial
campaigns and marks missing timing context explicitly. `--loopback` takes
three local manifest pairs and labels output as regression evidence only.

## 7. Validate and analyze timing evidence

Place both role JSON files in one repository copy:

```bash
python3 scripts/analyze_cloud_results.py CLIENT.json SERVER.json \
  --json-out results/timing-analysis.json \
  --md-out results/timing-analysis.md
```

The analyzer rejects incomplete or duplicate schedules, source/runtime/auth
mismatches, wrong `k` or `p`, execution-ID/frame/byte mismatches, unexpected MSM
calls, verifier fallback, and profiler-contaminated timing evidence. It reports
pair and stage p50/p95/p99, throughput, application goodput, endpoint CPU, RSS,
context switches, kernel scheduler wait, sampled run queue, fairness, and
host-level interface counters.

After every role pair passes its analyzer, generate reader-facing assets
without manually transcribing table cells:

```bash
python3 scripts/build_final_experiment_report.py \
  --require-final-matrix \
  --timing eu_primary=results/eu-primary-analysis.json \
  --timing eu_load=results/eu-load-analysis.json \
  --timing sg_primary=results/sg-primary-analysis.json \
  --timing sg_load=results/sg-load-analysis.json \
  --system eu_allocation=results/eu-allocation-analysis.json \
  --system eu_syscall=results/eu-syscall-analysis.json \
  --pcap eu_client=results/eu-client-pcap.json \
  --pcap eu_server=results/eu-server-pcap.json \
  --pcap sg_client=results/sg-client-pcap.json \
  --pcap sg_server=results/sg-server-pcap.json \
  --cost cloud=results/cloud-cost-report.json \
  --out-dir results/final-paper-assets
```

The output includes CSV tables, figures, a generated `paper_results.tex`,
SHA-256 checksums, and `CLAIM_TO_EVIDENCE.json`. The builder rejects historical
schemas, mixed or missing primary/load campaigns, incomplete per-campaign
factorial effects, and verifier fallbacks. Include the generated LaTeX fragment
instead of manually transcribing numeric table cells.

For Singapore, change `eu_to_us` to `sg_to_us`, use a distinct campaign ID,
replace the US Security Group source with the Singapore public `/32`, and start
only after the EU route has stopped. Keep source hashes, build settings,
workload, and runtime settings identical. Public-key fingerprints must remain
identical across all profiles of one route; different client placements use
distinct route-scoped identities.

## Evidence boundary

This campaign measures native Pre-swap. The local lifecycle harness covers the
five ParaSwap phases with deterministic ledger and timed-release adapters, but
does not submit funded public-chain transactions. The native server is one
measured event-driven public gateway plus a fixed pool of long-lived,
process-isolated cryptographic workers. This campaign can support claims about
that implementation after schema validation. Claims about a second VM family,
multiple days/placements, multi-cloud routing, or public-testnet end-to-end
impact still require separate evidence and must not be inferred from this run.
