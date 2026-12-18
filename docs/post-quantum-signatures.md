# Post-block PQ aggregation demo

This branch is for disposable, isolated test networks. It starts at
`release_post_quantum` and reuses the XMSS registration, activation, wallet and
lean-pq-bindings integration from `feat/lean-pq-signatures` (9bc7def516).
Use a fresh chain, fresh keys and matching peers. Transactions from the
experimental index-based build are incompatible with this format. Existing
networks would need a separately gated protocol upgrade.

## Registration and transaction public keys

Both roles use `AccountPermissionUpdateContract`.

- An SR registers a leanXMSS key with the owner-authorized
  `pq_witness_key` and `pq_witness_possession` inputs. The account stores
  the current and scheduled keys in `witness_permission.xmss_key` and
  `witness_permission.next_xmss_key`. The block slot selects the effective
  key. Registration still checks possession, version, activation slot and
  key reuse. An ordinary permission edit may omit or echo these managed
  fields. It cannot clear them or substitute another key. The existing
  witness address remains available for legacy operations. The previous
  account-level keys are read as a fallback and moved on a witness edit.
- After activation a user binds leanSPHINCS public keys to the account's
  Owner or Active permission entries. Each transaction selects a permission
  by contract permission ID and lists the signers' full 32-byte public keys
  in `raw_data.pq_signers` (field 19). Sort the keys in strictly increasing
  unsigned lexicographic order **before** computing the transaction ID.
  Supply one RAW signature per key in the same order.

The transaction ID binds the signer list. Changing the order of keys in the
account permission leaves the signed transaction unchanged. At execution,
the node matches each public key to its current permission entry, checks the
operation and sums the matching weights against the threshold.

After commit, the producer can build the proof from the RAW block and genesis
ID. Peers can reconstruct the ordered public keys and signing messages from
the compact block and genesis ID. Neither step needs a snapshot of account
permissions. A compact transaction needs its block proof for authentication.

The SR signs a header containing `txTrieRoot`. Each leaf includes the transaction
body, signer keys, ordinary signatures and results. Only `pq_signatures` are
omitted. The transaction root binds the order while the proof authenticates
the reconstructed claims. A verifier checks the root before accepting either
encoding, including on direct replay. Replacing the signatures with a valid
`Block.pq_proof` leaves the signed header and block ID unchanged.

For example, a transfer under A, a permission update from A to B and a
transfer under B carry A, A and B respectively. The aggregate covers all
three. During replay, B only becomes authorized once the update executes.

## Live block propagation

On the experimental PQ chain a producer can pack up to **4,096 single-signature
transfers per block**, subject to the selection deadline and both byte budgets.
At three seconds per slot that is a capacity of **1,365 transactions/s**.
Multisig transactions consume one position per signer. Wallet admission,
gossip, execution and propagation can all reduce sustained throughput.

Use matching builds on every node. For an isolated load test, add the following
overrides to the node configuration. They leave the repository defaults alone.
The default Wallet pending limit is 2,000 and the default per-peer transaction
inventory limit is 1,000/s. Size the heap and native memory for the workload.

```hocon
node.maxTransactionPendingSize = 8192
node.maxTps = 2000
```

1. A peer advertises `supports_pq_witness` in Hello. The producer commits
   the RAW block and sends a normal `BLOCK` containing the signed header and
   ordered transactions without `pq_signatures`. This applies to inventory
   fetches, direct relay and sync. Ordinary signatures and results stay intact.
   A peer without this capability can receive an inline block that fits the old
   wire limit. Larger blocks require an upgrade.
2. The receiver checks the request, header shape, transaction root and budgets.
   It looks up admitted transactions by ID in a 64 MiB cache, matches the
   complete raw data and copies only the signatures. A complete hit requires
   no extra exchange.
3. For misses, send one `PQ_WITNESS` request with the block ID and a little-endian
   bitmap over signers in transaction order, then key order. The sender serves
   only a block it just offered to that peer, once. Replies identify the same
   block and a subset of requested positions. Each frame holds at most 256
   fixed-width signatures, below 2 MB. A completely cold 4,096-signature
   download takes 16 replies and still transfers 31,703,040 signature bytes.
4. Only after all positions are filled does the receiver complete the original
   request and pass the restored block to normal validation. The node still
   checks XMSS, each leanSPHINCS signature and the permissions at execution.
   An archived block with a proof skips retrieval and goes through proof
   validation. The proof has a separate 512 KiB allowance.
5. Each connection retains up to four offers and four pending downloads for
   30 seconds. Disconnect clears both. Sync normally requests two blocks at
   a time per peer with an eight-block window when PQ is active. A peer's
   `pq_active` hint limits downloads from that peer during initial sync.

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

# Key registration, rotation and same-block permission updates
./gradlew :framework:test --tests org.tron.core.db.ManagerPostQuantumTest

# In-memory peers, cold sync, partial hits, multisig and invalid frames
./gradlew :framework:test --tests org.tron.core.net.peer.PqBlockExchangeTest

# One full block of 4,096 separately signed transfers (4 GiB test JVM)
./gradlew :framework:test --tests org.tron.core.db.PostQuantumBlockProductionTest -DrunPqCapacityTest=true

# Read the local measurements after the run
grep -E 'PQ demo:|PQ archive |PQ transport:' framework/logs/tron-test.log | tail -4

# Other PQ, metering, activation and budget tests
./gradlew :crypto:test --tests org.tron.common.crypto.PostQuantumTest
./gradlew :framework:test --tests '*PostQuantum*' --max-workers=1
```

The smaller run signs 32 transfers. Both runs explicitly drive the DPoS
scheduler. The transfer block gets a 750 ms **transaction selection** budget.
`produceMs` measures local production through commit, including XMSS signing.
`elapsedMs` measures the asynchronous archive job, including proof verification.
Client signing happens beforehand. Neither figure measures propagation or
sustained TPS. The log lines can occur in either order relative to other
node logs. Gradle may reuse a previous successful test result.

## Sample run

Isolated runs on macOS ARM64, Corretto 17.0.21 and RocksDB produced these
measurements. Times vary with machine load and exclude P2P distribution.
The first four rows use the current header. Earlier rows include an extra
32-byte digest. All runs except the last use full public keys.

| Date | Transfers | Local production | Background archive | RAW block | Proof | Archived block |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 2026-12-18 (warm and cold) | 4,096 | 1,203 ms | 23,419 ms | 32,442,742 B | 196,136 B | 923,554 B |
| 2026-12-18 (one signature fetched) | 4,096 | 1,001 ms | 21,985 ms | 32,442,742 B | 196,648 B | 924,066 B |
| 2026-12-18 (initial capacity run) | 4,096 | 1,348 ms | 15,623 ms | 32,442,742 B | 195,144 B | 922,562 B |
| 2026-12-17 | 512 | 185 ms | 2,067 ms | 4,057,462 B | 203,084 B | 296,134 B |
| 2026-12-16 | 512 | 263 ms | 2,033 ms | 4,057,496 B | 202,604 B | 295,688 B |
| 2026-12-17 | 512 | 228 ms | 2,398 ms | 4,057,496 B | 204,364 B | 297,448 B |
| 2026-12-17 (Witness Permission) | 512 | 208 ms | 2,010 ms | 4,057,496 B | 204,300 B | 297,384 B |
| 2026-12-17 (indices) | 512 | 256 ms | 2,652 ms | 4,041,624 B | 203,820 B | 281,032 B |

Removing the header digest saved 34 B per RAW block in this fixture, including
the field tag and length. Proof sizes and timings vary between runs. With the
same header format, a single full key costs 35 B compared with 4 B for index 0,
a difference of 15,872 B for 512 transfers.

The 1,203 ms run included a 485 ms commit. After commit, the test passed
the same 4,096 signed transfers through the message codecs twice. Sizes
below are serialized payload bytes excluding message types and transport framing.

| Missing signatures | Block body | Request | Replies | Total reply bytes |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 727,414 | 37 | 1 | 7,780 |
| 4,096 | 727,414 | 549 | 16 | 31,708,045 |

Both restored blocks matched the RAW block byte for byte. The next slot
committed a RAW transaction with the archive executor stopped. These tests
use simulated finality and do not measure sustained multi-node throughput.

## What the test checks

1. Register an SR key, activate the experimental proposal at maintenance,
   migrate a payment account, and submit individually signed leanSPHINCS
   transfers via Wallet. The test supplies the fork votes and pending proposal.
2. Pack RAW transactions without waiting for a proof. Charge the canonical
   body (2,000,000 bytes), the difference in encoded size with all RAW
   witnesses (32,000,000 bytes) and each signer (4,096 maximum). Recheck size
   after execution and before reserving the XMSS leaf.
3. Compute `txTrieRoot` over the ordered transactions with only
   `pq_signatures` removed. Sign the header once. Verify individual RAW
   signatures during execution. After commit, the node finds blocks that
   need aggregation by checking the signer lists in the transactions.
4. After the block commits, the producing SR submits its immutable snapshot to a bounded worker.
   Proof generation does not access the live stores. A busy or failed worker
   leaves the original block available. The test exercises the block and
   witness codecs with one forced cache miss. The capacity test also fetches
   every signature, compares the restored bytes and decodes the sync queue
   entry. A body alone cannot authorize execution.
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
and 512 KiB proof limits. P2P is disabled. Only the two higher tiers exceed
the demo's normal signer and witness limits.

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
| `packUs` | Manager.generateBlock, including transaction selection, execution, state and transaction roots, and XMSS signing. A 120 s deadline allows the complete tier to be measured. |
| `commitUs` | Consensus.receiveBlock and Manager.pushBlock, including re-execution and local commit. Does not wait for solidification or a physical disk flush. |
| `proveUs` | Rebuild messages from committed transactions, prove groups of up to 128 signatures and recursively merge up to 16 children at a time into one serialized root. |
| `proofVerifyUs` | PostQuantumBlockProof.attachProof, including stripping RAW signatures, checking the transaction root, rebuilding claims and verifying the aggregate proof. |
| `heapStartKiB`, `heapPeakKiB` | Used Java heap at the start and sampled maximum. |
| `rssStartKiB`, `rssPeakKiB` | Test JVM resident set including heap, native libraries and RocksDB. RSS already includes resident heap pages. |

Sample memory approximately every 200 ms, starting after fixture signing.
The four tiers share one JVM. Allocator retention, JIT warmup and GC affect
the baselines and short peaks may fall between samples. For a pre-filled pool,
compare packing with the normal 750 ms selection window and packing plus commit
with the 3 s slot. The independent verification pass, admission and asynchronous
proof stages must not be added to that sum. This test does not measure sustained
TPS, peer propagation or contention with a concurrent prover.

### Earlier measurements with full public keys

Both four-tier runs below predate removal of the extra header digest.
The full-key run took place on 2026-12-17 on macOS ARM64 with
Corretto 17, RocksDB, 18 logical CPUs and 48 GiB RAM. Each tier ran once.
Times are milliseconds except for the prove column.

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

With inline public keys the 11,285-transfer body had 99 bytes to spare. Including the proof
field and its framing brought the archived block to 2,204,813 bytes.
Packing and committing took 2.418 s, leaving 0.582 s in a 3 s slot before
network propagation. The 8,192 and 11,285 tiers both exceeded 750 ms for the
whole generateBlock call. The actual cutoff applies inside the selection
loop. This run did not measure how many transactions would make that cutoff.

At one block per SR every 81 s, the largest proof consumed about 94% of
the interval. A 15–30 s backup delay would start redundant work on both
larger tiers. Measure the tail latency under concurrent transaction load
before setting a takeover delay or increasing node limits.

### Historical comparison with signer indices

A separate run on the same host and date used index 0 for each transfer.
The current demo uses full keys. Both body sizes exclude signatures, proofs
and proof framing. The other columns and timings below describe the index
experiment only.

| Transfers | Full-key body (B) | Indexed body (B) | Saved (B) | RAW (B) | Proof (B) | Peak heap (MiB) | Peak RSS (GiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2,048 | 364,952 | 301,464 | 63,488 | 16,159,128 | 219,012 | 218.1 | 7.42 |
| 4,096 | 727,448 | 600,472 | 126,976 | 32,315,800 | 196,392 | 359.2 | 7.46 |
| 8,192 | 1,452,440 | 1,198,488 | 253,952 | 64,629,144 | 203,980 | 524.0 | 8.20 |
| 11,285 | 1,999,901 | 1,650,066 | 349,835 | 89,029,821 | 204,396 | 890.9 | 8.55 |

| Transfers | Verify (ms) | Admit (ms) | Pack (ms) | Commit (ms) | Pack + commit (ms) | Prove (s) | Verify proof (ms) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 2,048 | 187.5 | 480.1 | 285.6 | 238.8 | 524.4 | 13.82 | 32.5 |
| 4,096 | 347.2 | 804.2 | 501.3 | 435.4 | 936.7 | 24.03 | 25.3 |
| 8,192 | 692.1 | 1667.2 | 967.8 | 854.8 | 1822.6 | 52.88 | 38.6 |
| 11,285 | 971.4 | 2092.6 | 1210.2 | 1199.8 | 2410.0 | 72.37 | 45.7 |

At 11,285 transfers the indexed body leaves 349,934 B in the 2 MB body
budget. With the aggregate and its framing the block occupies 1,854,466 B.
This historical tier exceeds the current 4,096-signer limit.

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
   claims from its own block and genesis ID, then verifies the aggregate
   on a separate worker. The receiver checks the compact block against the
   signed `txTrieRoot` before accepting the proof. Only verified proofs are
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

Pre-propagating the signed transactions is important. A cold receiver needs
about 85 Mbit/s just for the missing signatures to arrive in three seconds,
before body transfer, validation, protocol overhead or other peers. A single
prover receiving every full block at three-second intervals would fall behind.
Measure cache-hit rates, propagation delays, missed slots and proof backlog
on a multi-SR test network before using the capacity estimate for planning.
