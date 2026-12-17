# Post-block PQ aggregation demo

This branch is for disposable, isolated test networks. It starts at
`release_post_quantum` and reuses the XMSS registration, activation, wallet and
lean-pq-bindings integration from `feat/lean-pq-signatures` (9bc7def516).
Do not reuse a database, keys or peers from that experiment. The two demos
use incompatible commitments under the same experimental activation numbers.

## Run

Use the JDK for your CPU (17 on ARM64, 8 on x86_64). The production test creates its own
accounts, key journal, database and archive under a JUnit temporary directory.
It disables P2P. No external SR, wallet, seed or mainnet data is needed.

```bash
# Small end-to-end run, including proof generation and replay
./gradlew :framework:test --tests org.tron.core.db.PostQuantumBlockProductionTest

# Proof exchange using serialized messages and simulated peer connections
./gradlew :framework:test --tests org.tron.core.db.PostQuantumProofExchangeTest

# BlockStore flush and recovery with checkpoint versions 1 and 2
./gradlew :framework:test --tests org.tron.core.db.PostQuantumArchiveStoreTest

# One full block of 512 separately signed transfers
./gradlew :framework:test --tests org.tron.core.db.PostQuantumBlockProductionTest -DrunPqCapacityTest=true

# Read the local measurements after the run
grep -E 'PQ demo:|PQ archive ' framework/logs/tron-test.log | tail -2

# Other PQ, metering, activation and budget tests
./gradlew :crypto:test --tests org.tron.common.crypto.PostQuantumTest
./gradlew :framework:test --tests '*PostQuantum*' --max-workers=1
```

The smaller run signs 32 transfers. Both runs explicitly drive the DPoS
scheduler. The transfer block gets a 750 ms **transaction selection** budget.
`produceMs` measures local production through commit, including XMSS signing.
`elapsedMs` measures the asynchronous archive job, including proof verification.
Client signing happens beforehand. Neither figure measures propagation or
sustained TPS. The two log lines can occur in either order relative to other
node logs. Gradle may reuse a previous successful test result.

## Sample run

Isolated runs on macOS ARM64, Corretto 17.0.21 and RocksDB produced these
measurements. Times vary with machine load and exclude P2P distribution.

| Date | Transfers | Local production | Background archive | RAW block | Proof | Archived block |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2026-12-16 | 512 | 263 ms | 2,033 ms | 4,057,496 B | 202,604 B | 295,688 B |
| 2026-12-17 | 512 | 228 ms | 2,398 ms | 4,057,496 B | 204,364 B | 297,448 B |

The 92.7% reduction compares serialized blocks, not total database size.
The next slot committed a RAW transaction with the archive executor stopped.

## What the test checks

1. Register an SR key, activate the experimental proposal at maintenance,
   migrate a payment account, and submit individually signed leanSPHINCS
   transfers via Wallet. The test supplies the fork votes and pending proposal.
2. Pack RAW transactions without waiting for a proof. Charge the canonical
   body (2,000,000 bytes), the difference in encoded size with all RAW
   witnesses (4,000,000 bytes) and each signer (512 maximum). Recheck size
   after execution and before reserving the XMSS leaf.
3. Commit the ordered PQ claims and the Merkle root over transactions with
   only `pq_signatures` removed. Preserve ordinary signatures and results.
   Sign once. The header leaves `pq_proof_hash` empty. Verify individual RAW
   signatures during transaction processing.
4. After the block commits, the producing SR submits its immutable snapshot to a bounded worker.
   Proof generation does not access the live stores. A busy or failed worker
   leaves the original block available. The test also simulates a compact
   block round trip with one missing witness, using the local cache and the
   producer's copy. A body alone cannot authorize execution.
5. Simulate finality and a competing block at the same height. Select only a
   smaller verified proof for the matching canonical block ID. In a separate
   test directory, sync and re-read a staged file, verify its header, Merkle
   root and proof, then atomically replace the RAW copy.
6. Rewind the test chain to the same parent and replay the archived bytes.
   Check the XMSS signature, block ID, transaction IDs, nonempty account
   root, full account records, receipts and logical bandwidth. The journal
   must show no additional XMSS signing on replay.
7. Stop the prover and produce the next scheduled block with one more RAW
   transfer. Rejected archive submission must leave this block usable.

## Four-tier local load test

```bash
./gradlew :framework:pqStaircase --max-workers=2
cat framework/build/reports/pqStaircase.csv
```

This opt-in task produces one block each of 2,048, 4,096, 8,192 and 11,285
single-signature transfers. Run on an idle host with `ps` available and room
for native proving memory in addition to the 4 GiB JVM heap. Each run writes a
fresh CSV and appends a row after each successful tier. Timings are in µs,
memory in KiB and serialized sizes in bytes.

The task compiles private copies of the packing budget and block proof checker
under `framework/build/pqStaircase`. Only the load-test JVM loads them. It permits
11,285 claims and 88,000,000 witness bytes, and keeps the 2,000,000-byte body
and 512 KiB proof limits. P2P is disabled. These blocks exceed normal limits.
The regular test suite, node binaries and production consensus rules are unchanged.

The fixture activates PQ signing on a temporary RocksDB chain, signs distinct
transfers between the same two funded accounts, and reuses their ordered prefix
after rolling back each measured block to the same parent. Each candidate uses
a fresh XMSS slot. Client signing and one-time proving setup precede measurement.
Each tier checks the count, balance change, committed head, body budget, proof
coverage, Merkle root and Block ID. The test stops the background archive worker
and generates a single proof after commit to isolate the two proof timings.

| CSV column | Measurement |
| --- | --- |
| `verifyUs` | Separate serial pass through PQ validation, including account lookup, permission checks and leanSPHINCS verification. |
| `admitUs` | Admission through Manager.pushTransaction, including its own validation and speculative execution. Bypasses the Wallet pending queue cap. |
| `packUs` | Manager.generateBlock, including transaction selection, execution, state and transaction roots, claims and XMSS signing. A 120 s deadline allows the complete tier to be measured. |
| `commitUs` | Consensus.receiveBlock and Manager.pushBlock, including re-execution and local commit. Does not wait for solidification or a physical disk flush. |
| `proveUs` | Rebuild messages from committed transactions, prove groups of up to 128 signatures and recursively merge up to 16 children at a time into one serialized root. |
| `proofVerifyUs` | PostQuantumBlockProof.attachProof, including stripping RAW signatures, rebuilding claims, checking the header commitment and verifying the root proof. |
| `heapStartKiB`, `heapPeakKiB` | Used Java heap at the start and sampled maximum. |
| `rssStartKiB`, `rssPeakKiB` | Test JVM resident set including heap, native libraries and RocksDB. RSS already includes resident heap pages. |

Sample memory approximately every 200 ms, starting after fixture signing.
The four tiers share one JVM. Allocator retention, JIT warmup and GC affect
the baselines and short peaks may fall between samples. For a pre-filled pool,
compare packing with the normal 750 ms selection window and packing plus commit
with the 3 s slot. The independent verification pass, admission and asynchronous
proof stages must not be added to that sum. This test does not measure sustained
TPS, peer propagation or contention with a concurrent prover.

### Local observations on 2026-12-17

One ascending run on macOS ARM64, Corretto 17 and RocksDB, with 18 logical
CPUs and 48 GiB RAM. Times are milliseconds except for the prove column.

| Transfers | Verify | Admit | Pack | Commit | Pack + commit | Prove (s) | Verify proof |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2,048 | 182.3 | 470.9 | 279.8 | 240.6 | 520.4 | 11.45 | 20.9 |
| 4,096 | 357.0 | 786.4 | 442.0 | 429.6 | 871.6 | 21.39 | 22.4 |
| 8,192 | 677.2 | 1503.8 | 922.3 | 881.7 | 1804.0 | 50.81 | 37.7 |
| 11,285 | 989.1 | 2097.1 | 1256.1 | 1161.4 | 2417.5 | 76.19 | 50.3 |

| Transfers | RAW (B) | Body (B) | Proof (B) | Peak heap (MiB) | Peak RSS (GiB) |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 2,048 | 16,222,616 | 364,952 | 220,132 | 324.2 | 7.97 |
| 4,096 | 32,442,776 | 727,448 | 196,776 | 360.1 | 8.51 |
| 8,192 | 64,883,096 | 1,452,440 | 203,724 | 638.6 | 8.09 |
| 11,285 | 89,379,656 | 1,999,901 | 204,908 | 860.0 | 7.77 |

At 11,285 transfers the body had 99 bytes to spare. Including the proof
field and its framing brought the archived block to 2,204,813 bytes.
Packing and committing took 2.418 s, leaving 0.582 s in a 3 s slot before
network propagation. The 8,192 and 11,285 tiers both exceeded 750 ms for the
whole generateBlock call. The actual cutoff applies inside the selection
loop. This run did not measure how many transactions would make that cutoff.

At one block per SR every 81 s, the largest proof consumed about 94% of
the interval. A 15–30 s backup delay would start redundant work on both
larger tiers. Measure the tail latency under concurrent transaction load
before setting a takeover delay or increasing node limits.

## SR proof distribution

The producer and its peers validate and commit the RAW block as usual. Proof
distribution runs independently of block propagation and finality.

1. The producing SR schedules aggregation on local commit. Other nodes keep
   the committed snapshot and wait. The producer flag is local and never
   travels in the block.
2. Once verified, a proof is announced by block ID using `INVENTORY(PQ_PROOF)`.
   Only synchronized peers advertising `supports_pq_proof` in Hello participate.
   A peer can remember an early announcement until its own block commits.
3. A receiver requests one ID with `FETCH_INV_DATA(PQ_PROOF)`. If the peer
   stays silent for three seconds, the receiver can try another source.
   A response carries only the block ID and up to 512 KiB of proof bytes.
4. The receiver checks the outstanding request and source, rebuilds the ordered
   claims from its own block and chain genesis, then verifies the aggregate on
   a separate worker. The signed header binds the order via `pq_claims_hash`.
   The aggregate proves coverage of the claims. Only verified proofs are
   relayed. A fork rollback drops the entry. Late results cannot restore a
   discarded block.
5. Missing or invalid proofs leave the RAW block available. By default only
   the producing SR generates a proof. For redundancy, start a designated
   backup with the JVM flag `-Dtron.pq.backupProver=true`. While P2P is running,
   it can take over after a randomized 15–30 second wait from local commit.
   The producer can retry failed jobs after 15 seconds. Multiple backups may
   produce different valid proofs for the same claims. Proof bytes never
   change the signed header or block ID.

The exchange test uses real leanSPHINCS signatures and serialized messages
between in-process peers. It covers timeout and retry, verification, relay,
duplicate and malformed messages, cache eviction and rollback. It does not
measure live network latency.

## Finalized block storage

Aggregation starts at local commit. DPoS advances independently. Finality
makes a block eligible for compression. Its first physical write can come
later because the snapshot manager flushes in batches.

1. `Manager.applyBlock` writes the complete RAW block to the revocable
   snapshot. Fork handling continues to see the original signatures.
2. After local or peer proof verification, the worker prepares a smaller
   serialized block and a digest of its exact RAW input. It never writes
   directly to the database.
3. At checkpoint creation, `PostQuantumArchive.selectForFlush` checks the
   solid height and the canonical block ID, then matches the source digest
   against the bytes visible at the end of the batch. Newer layers are
   excluded. A missing, invalid or larger proof leaves RAW in place.
4. The checkpoint and `SnapshotRoot` use the same selection. A ready proof
   lets the first flush write the compact block directly. A late proof can
   replace a persisted RAW block in a subsequent normal flush while the
   entry is still tracked. The writer never waits for the prover.

Both encodings use the existing BlockStore key. The compact value preserves
the signed header, transaction bodies, ordinary signatures and results.
Only the individual PQ signatures are replaced with a block proof.
Indexes remain unchanged. Once compacted, a single-transaction query cannot
recover the original signatures from the proof.

`PostQuantumArchiveStoreTest` drives the real snapshot writer with a controlled
solid height. It checks both arrival orders, a larger proof, a competing
block, changed source bytes and a newer layer outside the flush batch. It
also deletes the persisted block and checks byte-for-byte recovery from
both checkpoint formats. The production and replay test above separately
exercises DPoS and rewinds an isolated test chain.

## Boundaries

The staging cache holds the latest 32 committed RAW blocks with PQ claims
or their verified copies. The prover has two queue slots and the verifier
has four. Checkpoints recover persisted blocks. Eviction or restart can lose
pending compression work and leave a block in RAW form indefinitely. There
is no persistent backfill service. Replacing a value also does not guarantee
immediate disk reclamation by the storage engine.

The network codec still has its original size limit. With P2P enabled the
local producer conservatively limits the combined RAW block to 2 MB. The
larger separate budgets are exercised on the isolated node. The demo does
not implement separate RAW witness requests or multi-node
sync of large blocks. The simulated finality check and rewind are separate
test steps, not a proposal to revert a finalized production block.
