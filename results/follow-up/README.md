# Follow-up Evidence

These are the six reports cited in the paper's Supplementary Section S6.
The reports retain their original bytes. The original performance campaign is
separate and remains pinned to [v1.0.4][original] (`4b614cf`).

| Item | Report | Raw evidence in [v1.0.5][release] |
| --- | --- | --- |
| 1. Packet-trace threshold | [pcap-threshold](review-20261204-pcap-threshold.json) | `item-1-2-threshold-h2-wan.tar.gz`: both endpoints' 48 captures, capture metadata, timing JSON, and run logs for both routes |
| 2. Durable phase journal and RFC 9380 H2 | [h2](review-20261204-h2.json) | Same archive: one-pair and `p=1024` role JSON and journal-maintenance log |
| 3. Optimized independent-item comparator | [comparator](review-20261215-comparator.json) | `item-3-comparator-wan.tar.gz`: Frankfurt run, original Singapore checkpoint, and full reruns for the two missing Singapore cells |
| 4. Network faults | [netem](review-20261215-netem.json) | `item-4-netem-wan.tar.gz`: role data, outcome JSON, queue observations, manifests, and the manifest parser compatibility overlay |
| 5. Signet and Sepolia settlement | [settlement](public-testnet-settlement-run-20261214T090155Z.json) | Public transaction IDs, block/finality observations, and native binary hashes in the report; private handoff, wallet state, and chain stores are not distributed |
| 6. SLAS reconstruction on WAN | [slas-wan](review-20261215-slas-wan.json) | `item-6-slas-wan.tar.gz`: both routes' plan, role logs, status files, and per-host provenance |

## Source and Binaries

The frozen build input for the five WAN items is
`oasis-reproducibility-artifact-source-20261204-aws-review.tar.gz` (SHA-256
`f716100d3277b8ef0c4a5091ab7a6d0b42cefadff44f6e2fffa134d32d4dfcd1`).
The native protocol source digest in the WAN reports is
`6f2e125d94da5856689e0e4802f18c2b362888751b2536ef19fc59962bcbdf74`.
The December deployments built different binaries from that source; use the
binary hashes recorded for each measurement, not the release commit as a
binary identifier. PCAP: `study.*.cells[].role_binary_hashes` and
`gateway_binary_sha256`; H2: `inputs[].binary_sha256`; comparator:
`inputs` and the role JSON; netem: `campaigns[].comparison_context.roles`
and the role JSON; SLAS: `hosts.*.binary_sha256`.

The release's Git tree additionally contains the analysis/manifest overlays
and the testnet adapters. Item 5 is a separate local build with its own
`native_binary_sha256` values. Those identify the measured binaries; there is
no attested full build archive for that run. The linked settlement report is
evidence for one fixture, not for general atomicity or a production integration.
The SLAS study is a reconstruction with different phase boundaries; it is not
an end-to-end swap latency comparison.

## Verify and Reanalyze

Download the relevant archives and the release's `SHA256SUMS.txt`. Run
`sha256sum --ignore-missing -c SHA256SUMS.txt` in the download directory.
Verify the six report hashes separately with
`(cd results/follow-up && sha256sum -c SHA256SUMS.txt)` from the repository.
Extract each WAN archive into a **separate** directory: they reuse paths such
as `results/` and `review-run/`. Run the recorded input manifests with
`sha256sum -c` from the corresponding extraction root.

For offline analysis, use Python 3 with SciPy and, for item 1, TShark. Set
`repo` to the absolute path of this checkout (at the release tag), and run the
commands below from the specified extraction directory. All outputs go to new
files. None of these commands provision a VM or send a transaction.

**Items 1 and 2.** From the threshold/H2 extraction:

```bash
python3 "$repo/scripts/analyze_pcap_threshold.py" \
  --eu-to-us-prefix review-20261204-eu_to_us-threshold \
  --sg-to-us-prefix review-20261204-sg_to_us-threshold \
  --timing-dir results/cloud/final --pcap-dir results/cloud/pcap \
  --out regenerated-pcap-threshold.json

d=results/cloud/final/review-20261204
python3 "$repo/scripts/analyze_h2_rerun.py" \
  --primary "$d"-eu_to_us-primary-{client,server}.json \
  --primary "$d"-sg_to_us-primary-{client,server}.json \
  --load-1024 "$d"-eu_to_us-load-1024-{client,server}.json \
  --load-1024 "$d"-sg_to_us-load-1024-{client,server}.json \
  --out regenerated-h2.json
```

The report records the TShark version; a version change may change diagnostic
packet classifications. Original capture hashes in the report are independent
of the TShark version used to reanalyze them.

**Item 3.** Follow `COMPARATOR_RECOVERY.md` in its archive to apply the
recorded analysis overlay to the frozen source and regenerate the report.
Do not pool the incomplete checkpoint with rerun trials. Item 3 reads large
role files using Python's in-memory JSON parser; allow ample RAM.

**Item 4.** From the netem extraction, provide the manifest pairs in the
same order as `wan-plan-recovered.json`:

```bash
args=()
for route in eu_to_us sg_to_us; do
  for profile in loss5 burst5 reorder10; do
    d="results/cloud/native-network/review-20261215-${route}-netem-${profile}"
    args+=(--pair "$d"-{client,server}-manifest.json)
  done
done
python3 "$repo/scripts/analyze_fixed_load_fault_matrix.py" "${args[@]}" \
  --out regenerated-netem.json
```

**Item 5.** Look up the funding and claim transactions from the report on
the indicated public networks. See the repository README's two-ledger
workflow for a fresh run with independently provisioned testnet credentials,
or use the local fixture to exercise the adapters without funding wallets.
The recorded one-shot coordinator is `scripts/run_oasis_public_testnet.py`
with its checkout path adapted for this repository.

**Item 6.** From the SLAS extraction, call only the offline report function
of the archived controller (not its VM orchestration entry point):

```bash
PYTHONPATH="$repo/scripts:$PWD" python3 - <<'PY'
import json
from pathlib import Path
import run_oasis_remaining_wan as wan

wan.OUTPUT = Path.cwd()
wan.RUN = wan.OUTPUT / "review-run"
cases = json.loads(Path("slas-wan-v2-plan.json").read_text())
wan.write_json(Path("regenerated-slas-wan.json"), wan.slas_report(cases))
PY
```

For a fresh deployment use your own hosts and credentials with the
repository's campaign scripts. Do not invoke the historical orchestration
entry points unchanged: they reference the original hosts.

[original]: https://github.com/s4ngxg/Oasis-reproducibility/releases/tag/v1.0.4
[release]: https://github.com/s4ngxg/Oasis-reproducibility/releases/tag/v1.0.5
