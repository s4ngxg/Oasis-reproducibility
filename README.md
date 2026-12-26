# OASIS Reproducibility Artifact

This repository contains the source code and validation harness for the OASIS
Pre-swap coordination artifact. It integrates the OASIS session design with a
pinned ParaSwap adaptor-signature implementation and provides executable
correctness tests, lifecycle checks, local ablations, and scripts for the
two-host measurements reported by the paper.

The artifact is intended to be readable and runnable by an independent user.
It does not require private cloud credentials, wallet keys, or access to the
author's machines.

## Published Evidence

The original native measurements and their build source are pinned to
[release v1.0.4](https://github.com/s4ngxg/Oasis-reproducibility/releases/tag/v1.0.4).
The six follow-up reports cited in the paper's Supplementary Section S6 are in
[`results/follow-up/`](results/follow-up/README.md). That index links to the
separate raw evidence release, identifies the measured source and binaries, and
provides commands for reanalyzing the retained data without rerunning AWS jobs.
The repository tip is not the original campaign's build revision.

## Contents

- Native C11 ParaSwap-compatible Pre-swap adapter.
- RELIC curve arithmetic and multi-scalar multiplication (MSM) for randomized
  aggregate verification.
- ZeroMQ transport, including CURVE authentication for cross-host runs.
- Secondary C++/OpenSSL mutual-TLS conformance backend.
- Five controlled native configurations using one workload and backend.
- Lifecycle and ledger/VTD adapter tests for success, abort, Re-lock, refund,
  retry, replay, and invalid-input handling.
- A local Anvil integration gate that derives Preparation context from local
  chain state, runs the native lifecycle, signs an EIP-155 transaction, submits
  it through JSON-RPC, and checks the mined receipt.
- Durable phase-replay journals for the secondary conformance transport and
  native direct-server path, plus native worker replacement recovery at each
  tested phase. Gateway mid-phase restart and filesystem power-loss recovery
  remain outside scope. See `docs/DURABLE_REPLAY.md` for tested boundaries.
- Pinned upstream snapshots, source locks, campaign scripts, analysis scripts,
  and tests.
- Compact generated paper assets under `results/paper-assets/`.
- Checksummed JSON/PCAP release assets for the original and follow-up campaigns.

The raw cloud records are included as evidence assets rather than build inputs.
They are not required to build or test the implementation. Their campaign
classification and the distinction between primary and supplementary records
are documented in `results/cloud-evidence/README.md`.

## Scope

The primary measured component is the Pre-swap coordination layer. The
artifact exercises this logical lifecycle:

1. Preparation creates a directed participant cycle and public records.
2. Pre-swap creates an ordered adaptor pre-signature vector per directed pair.
3. Witness Sharing supplies witnesses to the lifecycle adapter.
4. Swap withdraws after complete sharing, or follows the timed Re-lock path.
5. Refund returns assets that remain locked after the applicable deadline.

The core ledger and verifiable timed discrete logarithm (VTD) fixtures are
state-machine adapters, not blockchain nodes. The separate Signet/Sepolia
follow-up records successful settlement of a single testnet fixture, not a
production ParaSwap deployment. The local host-boundary fixtures
implement canonical Bitcoin legacy transaction serialization, its per-input
legacy `SIGHASH_ALL` signing digest, and Ethereum EIP-155 signing-payload
serialization, with known-answer tests. In addition,
the optional Anvil gate exercises a local-only Ethereum path from RPC-derived
chain state through the native lifecycle to a mined development transaction;
it is not a wallet integration, public-chain deployment, or production
ParaSwap adapter.

The artifact supports claims about transcript-bound Pre-swap execution,
compatibility with the pinned ParaSwap verifier, randomized aggregate
verification, honest-wrapper export gating, controlled lifecycle conformance,
and two-host component performance. It does not claim a production ParaSwap
deployment, fair exchange, universal composability, adaptive-corruption
security, or a general concurrent-composition theorem. High-load campaigns
measure capacity and performance, not security under concurrent composition.
The durable replay option and its retention policy are documented in
`docs/DURABLE_REPLAY.md`.

## Terminology and versions

- **BJP** means Batch Joint Pre-signing: one ordered parent session covers a
  vector of items.
- **MSM** means multi-scalar multiplication over public verification inputs.
- **SID** means session identifier.
- **CURVE** is ZeroMQ's public-key authentication mechanism.
- **Pre-swap** is the component before Witness Sharing and Swap.

Protocol documentation uses `v4` for the wire revision. Raw campaign names
such as `preswap-eu-primary-v3-final` are immutable identifiers recorded when
the measurements ran; they are not artifact or product version names.

## Compared configurations

All configurations use the same curve, key fixtures, key derivation, joint
Schnorr equations, canonical transcript, workload, compiler path, and native
transport.

| Configuration | Session organization | Verification |
| --- | --- | --- |
| `reference-itemwise` | Independent item sessions on one persistent stream | Item-wise |
| `overlapped-independent-itemwise` | Independent item sessions; advance each item when its reply arrives | Item-wise |
| `phase-coalesced-itemwise` | Independent item sessions grouped by phase | Item-wise |
| `batch-joint-presigning-itemwise` | One BJP session for the ordered vector | Item-wise |
| `phase-coalesced-batch-verification` | Independent item sessions grouped by phase | Randomized aggregate MSM |
| `batch-joint-presigning-batch-verification` | One BJP session for the ordered vector | Randomized aggregate MSM |

`reference-itemwise` is an artifact-defined same-backend comparator. It is not
presented as the original ParaSwap wire implementation.
The opt-in `overlapped-independent-itemwise` mode uses the same per-item SIDs,
cryptographic checks, journal and `5k+1` logical application frames as that
reference, without waiting for the whole vector before processing each reply.
It supports up to 127 items. The `comparator` cloud profile runs all six modes
in paired blocks; the historical five-mode profiles are unchanged.

## Repository layout

```text
Makefile                         Build and test entry points
src/                             Lifecycle coordinator and adapters
scripts/                         Campaign, analysis, and packaging tools
tests/                           Python regression tests
vendor/paraswap/                 Pinned ParaSwap source and native integration
vendor/oasis-linear/             Pinned conformance core and transport
vendor/*.lock.json               Upstream provenance and SHA-256 locks
config/                          Non-secret campaign templates
docs/                            Protocol, deployment, and evidence details
results/                         Generated reports and compact paper assets
LICENSE, NOTICE.md               License and third-party notices
```

Build trees, dependency caches, credentials, private keys, logs, and packet
captures are intentionally excluded from the source artifact.

## Requirements

The supported platform is Linux; Ubuntu is the tested environment. The
bootstrap script installs or checks CMake, GCC/build tools, Git, Python 3, GMP,
PARI/GP, OpenSSL, ZeroMQ, SciPy, Matplotlib, and optional profiling tools. It
fetches RELIC at the pinned commit and builds it into a repository-local
dependency prefix.

The bootstrap step requires Internet access and root or passwordless `sudo`.
Subsequent local tests do not reinstall dependencies.

The optional `make anvil-e2e` gate additionally requires Foundry's `anvil`
binary and the Python `eth-account` package.

## Quick start

On a fresh Ubuntu host:

```bash
make reproduce-smoke
```

On an already bootstrapped host:

```bash
make verify
make test
```

`make test` runs the Python suite, native cryptographic tests, canonical
encoding and mutation checks, reduced differential/fault checks, lifecycle
checks, authenticated transport tests, replay tests, and all five native
configurations. A failed assertion or unavailable required input produces a
nonzero exit status.

Both `make unit` and `make test` build the native binaries before running the
Python tests (after dependency bootstrap). Packaging tests create their own
small evidence fixtures; neither target requires downloading the raw cloud
records. Creating a complete evidence archive still requires the real evidence
manifests and verifies their checksums.

To run the local Ethereum end-to-end gate after the native build is available:

```bash
make anvil-e2e
```

This starts a temporary Anvil chain on localhost, derives an `hprep` value from
the observed chain/account context, runs OASIS with that external digest,
signs and submits one EIP-155 development transaction, and writes
`results/anvil-e2e.json`. The evidence excludes the deterministic development
private key and explicitly records that the chain is local rather than public.

The optional funded escrow gate exercises a different path: the EVM requires
an adapted native OASIS signature before it pays a recipient. It also checks
timeout refund, replay rejection, and witness extraction from the mined claim.
It requires `anvil`, a Solidity compiler supporting `--standard-json`
(tested with official `solcjs` 0.8.30), and Python `coincurve` and `eth-account`.

```bash
SOLC=solcjs make anvil-oasis-escrow
```

The output records the account-chain Preparation context, ordered EIP-155
intent digests, executable hashes, and local transaction receipts. Escrow
funding binds each digest to an admitted key and payout; the proof-bearing
transaction itself is a separate EIP-155 ECDSA envelope. The test is not a
scriptless Ethereum transfer, a Bitcoin settlement test, cross-chain
atomicity evidence, or a Sepolia deployment.

To add Bitcoin Core regtest (tested with Bitcoin Core 28.1):

```bash
SOLC=solcjs BITCOIND=bitcoind make local-two-ledger
```

The gate starts a fresh regtest node with networking disabled and funds two
SegWit v0 P2WSH outputs. Native Pre-swap receives both the Ethereum intent
digests and the Bitcoin claim/refund BIP-143 digests. The adapter extracts the
witness from the mined Anvil claim and uses it in the Bitcoin claim, which
Bitcoin Core confirms. A separate lock exercises the refund branch on each
ledger. Bitcoin Core rejects a wrong witness, an ECDSA signature made for the
wrong input value, and a refund before its height lock. The P2WSH adapter uses
an explicit hashlock and standard Bitcoin ECDSA; it is not a scriptless
Bitcoin spend. Regtest and Anvil are local evidence, not Signet or Sepolia.

Before a separate public-testnet experiment, a read-only preflight can check
funding and RPC state on Sepolia and a local Bitcoin Core 28.1 Signet node.
Use a dedicated test wallet; replace the placeholders and set the minimum
balances to cover the planned test amounts and fees:

```bash
python3 scripts/check_public_testnet.py \
  --sepolia-rpc-url-file /path/outside/repo/sepolia-rpc-url \
  --sepolia-funder "$SEPOLIA_FUNDING_ADDRESS" --min-sepolia-wei "$MIN_WEI" \
  --signet-cookie /path/outside/repo/signet/.cookie \
  --signet-wallet wallet_test --min-signet-sats "$MIN_SATS" \
  --out /path/outside/repo/preflight.json
```

The report checks Sepolia finalized state and confirmed spendable Signet UTXOs.
It does not estimate fees, prove key custody, build or broadcast transactions,
or count as public-testnet swap evidence. Keep the RPC URL and cookie outside
the artifact.

After a separate testnet run, check the inclusion of an already-broadcast
transaction on each chain:

```bash
python3 scripts/public_chain_finality.py \
  --sepolia-rpc-url-file /path/outside/repo/sepolia-rpc-url \
  --sepolia-txid "$SEPOLIA_TXID" \
  --signet-cookie /path/outside/repo/signet/.cookie \
  --signet-txid "$SIGNET_TXID" --signet-block-hash "$SIGNET_BLOCK_HASH" \
  --min-signet-confirmations "$MIN_CONFIRMATIONS" \
  --out /path/outside/repo/inclusions.json
```

This read-only check requires a successful finalized Sepolia receipt and a
Signet inclusion at the requested depth on the active chain. The explicit
Signet block hash avoids a transaction-index dependency on an unpruned node.
It does not establish that the two transactions are linked, verify their
witness or payouts, or execute the swap.

For the Bitcoin leg, `signet_swap_intents.py` first derives the P2WSH funding
script offline, then checks the confirmed UTXO and derives its two BIP-143
branch digests. The draft terms JSON has the fields `funding_sats`,
`witness_sha256` (lowercase hex), `claim_public_key` and `refund_public_key`
(compressed SEC1 hex), `refund_height`, `claim_fee_sats`, and
`refund_fee_sats`. Use dedicated keys; do not include private keys or the
preimage in this file. For the funded check, the JSON contains the same terms
plus `funding_txid` and `funding_vout` from the externally funded output.

```bash
python3 scripts/signet_swap_intents.py --draft --lock-spec "$TERMS_JSON" \
  --out /path/outside/repo/funding-draft.json
python3 scripts/signet_swap_intents.py --lock-spec "$FUNDED_LOCK_JSON" \
  --signet-cookie /path/outside/repo/signet/.cookie \
  --funding-block-hash "$SIGNET_FUNDING_BLOCK" \
  --min-confirmations "$MIN_CONFIRMATIONS" \
  --min-refund-headroom-blocks "$MIN_REFUND_HEADROOM" \
  --out /path/outside/repo/bip143-intents.json
```

The second command checks that the amount and P2WSH script match the draft,
the output remains unspent, and the refund height leaves the chosen headroom.
The claim and CLTV refund bind the same UTXO but have distinct digests and
payout keys. This tool neither funds the lock nor submits either spend. The
headroom input is a local gate, not a calibrated cross-chain deadline proof.
To test the branch serialization with an isolated Bitcoin Core node:

```bash
BITCOIND=/path/to/bitcoind python3 -m unittest discover -s tests -p test_signet_swap_intents.py -v
```

The staged two-ledger adapter connects these inputs to native Pre-swap.
The scripts are read-only on both public chains; broadcast and signing are
explicit, external steps using dedicated, faucet-funded test accounts:

1. Deploy the escrow compiled from `tools/OasisAnvilEscrow.sol` and wait for
   finality. Fund the Signet draft output separately. Keep the 32-byte
   nonzero secp256k1 witness matching the draft's SHA-256 in a private file.
2. Run `python3 scripts/prepare_two_ledger_swap.py --help` for the complete
   preparation command. The account-lock JSON fields are `contract`,
   `funder`, `recipient`, `value_wei`, and `deadline_unix`. Preparation
   checks the finalized escrow runtime and confirmed UTXO and executes one
   native arc over the three chain digests and two explicitly marked control
   digests. Retain the plan and the owner-only native handoff outside the repo.
3. Fund the Sepolia lock using the exact `ethereum_funding_call` in the
   plan. Run `python3 scripts/stage_two_ledger_claim.py release --help`
   after that funding transaction is finalized. It rechecks both funding
   legs and writes claim calldata to an owner-only file. Do not publish the
   claim calldata before submitting it to the ledger.
4. After the externally submitted Sepolia claim is finalized, run
   `python3 scripts/stage_two_ledger_claim.py observe --help`. The tool
   verifies the linked claim and extracts the witness for the pre-bound
   Signet BIP-143 claim. It does not handle the Bitcoin signing key.
5. Use `python3 scripts/assemble_signet_swap_spend.py claim --help` for the
   offline signer. Give it the matching, trusted observation, plan and
   private handoff. It reads the dedicated 32-byte Bitcoin signing key from
   an owner-only file and outputs signed transaction hex, not a broadcast.
   If the swap aborts, `refund --help` describes the independent CLTV
   branch: only the original funded-lock JSON and refund key are needed.
   Verify the outpoint and refund height before any external submission.
6. After external broadcast and confirmation on both chains, run
   `python3 scripts/verify_two_ledger_swap.py --help` for the final evidence
   command. The verifier checks the finalized escrow calls, the actual
   Signet funding output and claim bytes, and the same witness on both
   chains. Use the same Solidity compiler as for deployment; the Signet
   node must serve the specified blocks. Do not publish the private handoff.

These stages do not establish public settlement by themselves. The
EIP-155 intent digest is not the relayer's final transaction hash. The
Bitcoin adapter uses an explicit P2WSH hashlock, not scriptless consensus
validation of an OASIS signature. No global ParaSwap atomicity or
cross-chain deadline calibration is claimed. Use only dedicated test keys
and keep all private files outside the repository. The same staged path can be
verified with actual transactions on isolated Anvil and Bitcoin regtest:

```bash
BITCOIND=/path/to/bitcoind SOLC=solcjs make staged-two-ledger-test
```

This targeted gate fails when a required tool is missing instead of silently
skipping the chain checks. Set `OASIS_STAGED_LOCAL_EVIDENCE` to a new output
path to retain the settlement report and its tool/source hashes.

For a paired local timing study with a fresh Anvil instance per observation:

```bash
make anvil-study TRIALS=20 PARTICIPANTS=3
```

The target validates successful local receipts and complete-vector export before
including a row, pairs observations by trial identifier, and reports bootstrap
intervals for Pre-swap, modeled total time, and receipt latency. This remains
local-chain evidence, not public-chain or full atomic-swap evidence.

For a shorter local validation after dependencies are installed:

```bash
make smoke
```

## Local lifecycle and ablation

Run one native lifecycle:

```bash
python3 src/paraswap_lifecycle.py \
  --participants 5 \
  --backend native \
  --mode batch-joint-presigning-batch-verification \
  --output results/local-lifecycle.json
```

Run the five-cell paired ablation:

```bash
python3 scripts/run_local_ablation.py \
  --participants 3,5,8,16 \
  --trials 10 \
  --warmup 2 \
  --output results/local-ablation.json
```

The output records paired samples, latency, throughput, logical frames,
sessions, MSM calls, verifier fallbacks, source hashes, and effect summaries.
Local measurements are not WAN or public-chain measurements.

The lifecycle runner also supports controlled failures such as
`--fault preswap`, `--fault invalid-final`, `--fault peer-abort`, and
`--fault witness`.

For the review-specific local diagnostics, run:

```bash
python3 scripts/run_normalized_comparator.py \
  --participants 3,5,8,16 --trials 20 --warmup 2 \
  --output results/normalized-comparator.json
python3 scripts/run_discontinuity_profile.py \
  --trials 3 --warmup 1 --output results/discontinuity-profile.json
python3 scripts/run_local_preswap_study.py \
  --participants 3 --trials 30 --warmup 2 \
  --baseline-mode reference-itemwise \
  --mode batch-joint-presigning-batch-verification \
  --trace-input config/local_preswap_trace.json \
  --output results/local-preswap-study.json
```

The normalized comparator is an internal same-backend contrast and refuses to
make an external-paper speedup claim when normalization metadata differs. The
Pre-swap study is a paired reference-versus-candidate diagnostic with
alternating execution order. It reports both component-level and modeled
end-to-end reductions; its confirmation and claim/refund durations come from a
hashed replay trace, and it does not submit a public-chain transaction. The
`make local-preswap-study` target runs the 20-trial default without being
overwritten by the shorter smoke test. The full review-to-artifact mapping is
in `docs/REVIEW_EXPERIMENT_AUDIT.md`.

The local SLAS comparison reconstructs the locked signature from SRITL
(Wang et al., Figures 7 and 9) and measures its full pre-signature verifier
alongside Oasis's item-wise and aggregate full-verification equations:

```bash
make native-build
python3 scripts/run_slas_verifier_study.py \
  --items 5,9,15,31 --trials 102 --warmup 12 \
  --output results/slas-full-verifier-local.json
```

All three verifiers use RELIC and the same transaction digests. The timed
interval starts with decoded inputs and includes challenge recomputation.
The report records raw samples, rotating method order, same-process
paired bootstrap intervals, and binary and source hashes. Network exchange,
partial-verification phases, and VTKR are outside these timings.

The separate wire diagnostic reconstructs the asymmetric request and reply
of SLAS Swap Lock (Figure 9), including partial signing, recovery, and each
role's item-wise verification. It uses fresh role processes and the same
RELIC and CURVE/TCP stack as the native BJP comparison:

```bash
python3 scripts/run_slas_swap_lock_study.py \
  --items 5,9,15,31 --trials 12 --warmup 2 --output results/slas-swap-lock-loopback.json
```

Both sides of each comparison consume the same ordered 32-byte messages.
SLAS input provisioning is timed separately from Swap Lock; the native BJP
mode retains its durable journal and original wire encoding. SLAS checks
one directional group per party; BJP verifies its ordered vector and
requires terminal DONE. These are component timings and wire counts, not a
full-swap speedup, a security-equivalence claim, or a WAN result.

Add `--include-slas-swap` to measure the Figure 10 witness flow separately:
the initiator adapts its locked signatures, the responder verifies them and
extracts the witness, and the initiator verifies the resulting responder
signatures. The runner rejects a corrupted final signature from either role.
The signed vectors are transferred over TCP in place of ledger broadcast.
The extra timings are not added to the Swap Lock/BJP contrast and do not
include Asset Lock, VTKR, Timeout, or on-chain confirmation.

The separate VTKR prototype reconstructs the Setup, Commit, Verify, and
ForceOp algorithms in Section V-A and Figures 3-6. It generates ephemeral
2048-bit RSA parameters and measures one timed puzzle protecting a vector of
keys. Run it with OpenSSL and the Python `coincurve` and `pycryptodome`
packages:

```bash
python3 scripts/run_slas_vtkr_study.py \
  --assets 1,4,8,16 --shares 30 --steps 64 --trials 5 --warmup 1 \
  --output results/slas-vtkr-prototype-local.json
```

The implementation uses EC-DH/HKDF and AES-SIV to encode scalar shares and
explicitly masked integer responses for the cross-group proof. These are
choices of this reconstruction, not the original authors' implementation.
The 64 squarings are a regression workload, not a calibrated timeout. Report
Setup, Commit, Verify, and ForceOpen separately. Do not combine these Python
timings with the native SLAS/BJP wire measurements or interpret them as a
security audit, a full Asset Lock/Timeout execution, or a full-swap comparison.

The linked SLAS lifecycle fixture passes the same VTKR-admitted key shares
into native SRITL and runs both the Swap and Timeout branches:

```bash
make native-build
python3 scripts/run_slas_lifecycle_study.py \
  --items 5,9,15,31 --trials 2 --shares 30 --steps 64 --step-slack 16 \
  --output results/slas-lifecycle-fixture-local.json
```

The controlled ledger consumes verified final Swap signatures, or verifies
refund signatures generated by combining local shares with ForceOpen output.
The runner rejects mismatched provisioned keys, wrong-asset signatures,
premature refunds, and repeat spends. Its logical refund cutoff uses the
later of the two puzzle step counts. Report VTKR, native exchange, and
fixture-ledger timings separately; this is not a chain deployment, a
calibrated timeout, or a like-for-like full-swap latency comparison.

For a declared practical envelope margin, run the paired TOST diagnostic only
after choosing and documenting that margin independently of the observed data:

```bash
python3 scripts/build_equivalence_report.py \
  --input results/cloud-evidence/pilot-20260910T060304Z/eu-analysis.json \
          results/cloud-evidence/pilot-20260910T060304Z/sg-analysis.json \
  --comparison batch_joint_presigning_vs_phase_coalesced_aggregate \
  --margin-ms 1.0 \
  --output results/equivalence-tost.json
```

`build_precision_power_report.py` also accepts `--target-mde-ms` and reports an
approximate paired-trial planning requirement. Neither command converts a
non-significant result into an equivalence claim without a declared margin.

For a sensitivity analysis using the same signed-rank test and scientific Holm
families as the cloud analyzer, supply an explicit hypothetical shift grid:

```bash
python3 scripts/build_precision_power_report.py \
  --input results/cloud-evidence/pilot-20260910T060304Z/eu-analysis.json \
          results/cloud-evidence/pilot-20260910T060304Z/sg-analysis.json \
  --simulation-shifts-ms 0,0.25,0.5,1.0 \
  --simulation-sample-sizes 20,100 --simulation-rounds 5000 \
  --output results/wilcoxon-holm-sensitivity.json
```

These rejection rates are conditional planning diagnostics. They do not
establish achieved power, deployment-level uncertainty, or equivalence; the
shift grid must be justified independently of observed outcomes.

## Native cryptographic validation

```bash
make native-exhaustive
make native-fault
make native-handoff
```

The exhaustive campaign checks valid and mutated server-partial,
client-partial, and full-pre-signature equations, canonical subranges, exact
item localization, and compatibility with ParaSwap's unchanged verifier. Use
`make test` for a reduced regression run.

## Two-host campaign

The native runner uses one CURVE-authenticated responder port and a bounded
worker queue. Concurrent pair sessions connect to the same service port. The
cloud firewall should allow that port only from the active client's address.
Private CURVE keys must be generated outside the repository and must never be
committed.

See `docs/CLOUD_DEPLOYMENT.md` for the complete procedure. Main entry points:

```bash
python3 scripts/run_cloud_campaign.py --help
bash scripts/run_final_evidence_role.sh --help
bash scripts/run_native_loss_role.sh --help
```

Run geographic routes as separate campaigns. Keep primary timing, allocation,
syscall, packet-capture, and loss outputs separate. Instrumented profile timing
must not be merged into primary latency evidence.

No cloud IP address, SSH key, TLS credential, or CURVE secret is stored in this
repository.

## Analysis and paper regeneration

Analyze campaign outputs with:

```bash
python3 scripts/analyze_cloud_results.py --help
python3 scripts/analyze_system_profiles.py --help
python3 scripts/analyze_native_loss_results.py --help
```

After the required analysis files are available, generate reader-facing
tables, figures, checksums, and the claim-to-evidence map with:

```bash
bash scripts/regenerate_compact_report.sh
```

Use `python3 scripts/build_final_experiment_report.py --help` when supplying
different evidence paths or a new campaign.

The report builder is schema-gated. It checks campaign metadata, source and
binary hashes, schedules, failure counts, and systems evidence. Results from
different source snapshots or binaries must not be combined or relabeled.

`results/paper-assets/` contains the compact generated report used by
the manuscript snapshot. Its `SHA256SUMS.txt` and `CLAIM_TO_EVIDENCE.json`
identify its generated files and analysis inputs. The original raw cloud
records are a release asset with a checksum manifest in `results/cloud-evidence/`.
The source archive produced by `make package` intentionally excludes all
generated results; publish the raw cloud directory as a separate checksummed
release asset because individual JSON files exceed ordinary Git hosting
limits. Create that asset with:

```bash
SOURCE_DATE_EPOCH=0 make package-evidence
```

## Provenance

- ParaSwap artifact DOI: `10.5281/zenodo.15594022`
- ParaSwap source commit: `e817a33cf8d1efa54cc06d41927f82b0f3e4f4d2`
- OASIS linear-core commit: `b74cadf867add445b8e02fffdb2cd79a42bd78aa`
- RELIC commit: `e8b13783dbbe120cff5a68ff460f3bb9bec69666`

`vendor/paraswap-artifact.lock.json` and `vendor/oasis-linear.lock.json`
distinguish byte-identical upstream files from integration-specific changes.
The top-level source manifest identifies every source and documentation file.
Generated paper assets and cloud evidence have manifests in their respective
directories.

## Packaging

Create a deterministic source archive outside the repository:

```bash
SOURCE_DATE_EPOCH=0 make source-manifest
SOURCE_DATE_EPOCH=0 make package
```

`make source-manifest` derives `SOURCE_SHA256SUMS.txt` from the exact file set
accepted by the source packager and excludes the manifest from its own hash.
The `package` and `package-complete` targets run this update automatically.
Direct `package_source_release.sh` calls require an up-to-date manifest: exact
archived file coverage and hashes are verified before the archive is published.

Create one complete artifact archive containing source, compact paper assets,
analysis inputs, and all raw cloud JSON/PCAP records:

```bash
SOURCE_DATE_EPOCH=0 make package-complete
```

The source packager excludes Git metadata, dependencies, build outputs,
generated binaries, credentials, packet captures, logs, and cloud results.
The complete packager additionally retains the checked raw JSON/PCAP evidence
and compact paper assets while excluding runtime journals, logs, PIDs, and
credentials. Both paths validate their checksum manifests before writing an
archive. The source package retains the pinned upstream test-vector keys
required by the original tests; these are fixtures, not deployment credentials.
A SHA-256 file is written next to each archive.

## Limitations

- A production ParaSwap Preparation adapter is not implemented; the fixture
  path and local Anvil gate cover deterministic transcript hashing,
  host-boundary serialization, local development signing, and local RPC
  submission, not live wallet/chain integration.
- The separate public-testnet fixture does not evaluate a production
  Preparation adapter, adversarial refunds, or multi-party atomicity.
- The ledger/VTD layer is an adapter, not a public blockchain.
- Security is conditional wrapper-level refinement under the stated security
  properties of the underlying two-party adaptor-signature protocol.
- A corrupted initiator may retain a locally computable candidate before the
  honest wrapper export gate; the artifact does not provide fair exchange.
- High-load experiments do not establish concurrent-composition security.
- Native direct-server `--phase-journal PATH` persists requests, responses, and
  a parent deadline before sending. A replacement worker aborts durably if it
  needs an opening that the previous worker did not save. Local tests cover
  restart, conflicting requests, expiry, and worker replacement after early,
  `SERVER_OPEN`, and terminal `DONE` crashes. Gateway restart and filesystem
  power-loss recovery remain outside this evidence; this is not a production
  recovery guarantee.
- Evidence from a different binary, commit, schedule, or environment requires
  a new manifest and analysis.

## License

Original integration code and documentation are under the MIT License in
`LICENSE`. Vendored components retain upstream terms; see `NOTICE.md` and the
files below `vendor/`.
