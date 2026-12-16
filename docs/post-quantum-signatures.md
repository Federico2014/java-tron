# Post-block PQ aggregation demo

This branch is for a disposable, single-node test chain. It starts at
`release_post_quantum` and reuses the XMSS registration, activation, wallet and
lean-pq-bindings integration from `feat/lean-pq-signatures` (9bc7def516).
Do not reuse a database, keys or peers from that experiment. The two demos
use incompatible commitments under the same experimental activation numbers.

## Run

Use the JDK for your CPU (17 on ARM64, 8 on x86_64). The test creates its own
accounts, key journal, database and archive under a JUnit temporary directory.
It disables P2P. No external SR, wallet, seed or mainnet data is needed.

```bash
# Small end-to-end run, including proof generation and replay
./gradlew :framework:test --tests org.tron.core.db.PostQuantumBlockProductionTest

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

On macOS ARM64, Corretto 17.0.21 and RocksDB, one isolated run on 2026-12-16
produced the following measurements. These are observations, not test thresholds.

| Transfers | Local production | Background archive | RAW block | Proof | Archived block |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 263 ms | 2,033 ms | 4,057,496 B | 202,604 B | 295,688 B |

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
4. After the block commits, submit its immutable snapshot to a bounded worker.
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

## Boundaries

The experiment keeps the normal BlockStore intact. The archive staging cache
is bounded to 32 entries and the single worker has two queue slots. There is
no persistent backfill service, crash recovery or production pruning. A
short-lived proof cache is insufficient to guarantee archival availability.

The network codec still has its original size limit. With P2P enabled the
local producer conservatively limits the combined RAW block to 2 MB. The
larger separate budgets are exercised on the isolated node. The demo does
not implement peer capability negotiation, witness requests, or multi-node
sync of large blocks. The simulated finality check and rewind are separate
test steps, not a proposal to revert a finalized production block.
