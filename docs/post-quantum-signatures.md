# Experimental post-quantum signatures

This implementation is off by default. Do not enable it on a public network
until native compatibility, witness operations and prover latency have been
validated on a multi-node testnet. PBFT still uses its existing signatures.

## Activation

After fork version 41 passes, witnesses can register leanXMSS keys while
blocks still use legacy signatures. Ordinary accounts cannot migrate to
leanSPHINCS until proposal parameter 105 is enabled.

Submit one separate proposal with `105=1`. Multisig must already be enabled.
The maintenance block is validated under its parent's rules. After maintenance
selects the new schedule, activation requires a nonempty schedule that has not
shrunk and a usable XMSS key for every scheduled witness at the first slot
after maintenance. An unsuccessful proposal does not enable the feature.
Subsequent blocks require XMSS signatures; existing ECDSA transaction
permissions remain valid until the account elects to migrate. There is no
governance transition back to `0`.

After activation, elections filter out candidates without usable XMSS keys.
If the filtered schedule would shrink, keep the existing schedule.

A permission contains either legacy keys or leanSPHINCS keys. A leanSPHINCS
owner cannot downgrade to legacy authorization or retain legacy active
permissions. The existing 21-byte address on a PQ permission key is an
identifier, not a legacy signer for that key.

Use `AccountPermissionUpdateContract` with owner permission to register a
witness key. Start at version 1, increase by one per rotation, and set a future
absolute slot. Include a `pq_witness_possession` signature at leaf 0 using
`PostQuantumWitness.possessionMessage`. An on-chain public key cannot be
registered a second time.

## Witness signer

Configure `-Dtron.pq.xmss.signerDirectory=/secure/directory`. For each key use a
32-byte seed file named `<lowercase-public-key-hex>.seed` and a journal named
`<lowercase-public-key-hex>.journal`. Provision the journal once, before using
the key to sign blocks: write the 32-byte public key followed by two big-endian
64-bit integers: zero and its bitwise complement (all ones). Restrict both
files and their directory to the signer.

The absolute DPoS slot is the signing leaf. Each reservation is appended and
flushed before signing. A restarted process refuses to sign a reserved or
earlier slot, even after a chain rollback. Never replace, truncate or restore
the journal from an older snapshot. The local journal cannot detect restoration
of a complete older copy. Production deployments must prevent rollback of the
signer state or use an independent durable high-water mark. If the latest
reservation cannot be established, retire the seed and rotate to a new key.
Do not run independent local signers with the same seed: high-availability
deployments must arrange a single writer and a shared durable state. Cold XMSS
key expansion or crossing a bottom-tree boundary can miss a slot; benchmark
this on the target hardware before activation.

## Transaction envelope and proofs

Commit the unique, unsigned-lexicographically sorted 32-byte public keys in
`Transaction.raw.pq_signers` before signing. The RAW signature list follows the
same order, uses `PostQuantumTransactions.signingMessage`, and must not carry
legacy signatures. The message binds the genesis block ID and transaction ID.

Only block transactions can omit the signature list. The block header commits
to the proof bytes and the claim list in block and signer order. Nodes verify
the proof before transaction execution and then verify permission and weight
against the state at each transaction. Transaction ID, bandwidth and
multisig fees are independent of RAW versus aggregate representation.

The gRPC `BlockExtention` response includes the complete proof in `pq_proof`
when present in the original block, including entries in block lists.

The producer runs at most one proving job at a time, keeps at most two ready
proofs, and includes at most one proof per block covering at most 512 claims.
The prover groups up to 128 claims per child and recursively combines the
children into the single wire proof. RAW signatures are used for admission
and gossip, never in blocks: if a proof is not ready or cannot fit as a whole,
defer the batch and continue packing other transactions. The limits remain
512 KiB for the single proof and 2 MB for the whole block. On reorg, a node
can requeue a transaction if its original signatures are still cached;
otherwise it waits for regossip.

PQ blocks requiring validation after receipt are advertised only after main
chain application. Merely holding a candidate in the fork cache does not
establish that the candidate passed validation against its parent state.

## Native dependency

`com.github.Federico2014:lean-pq-bindings:10f723c` from JitPack bundles
native libraries for Linux (glibc 2.17+) and macOS, both on x86_64 and ARM64.
The binding loads the library for the running JVM automatically. No local
Rust build or `lean.pq.native.path` override is required, including for tests.

## Block production integration test

`./gradlew :framework:test --tests '*PostQuantumBlockProductionTest'` runs a
single-witness node with explicitly driven DPoS slots. It pre-registers an XMSS
key, processes a single activation proposal at maintenance, and migrates a
transaction account. It produces successive XMSS blocks and checks
that the producer defers unproven transactions, then produces two consecutive
blocks with two SPHINCS transfers each, one real aggregate proof per block, and
zero RAW leanSPHINCS signatures. Both proofs are prepared before the first is consumed.
All transfers are submitted through the wallet. It checks advertised block
bytes, signatures, receipts and committed balances. Default CI uses small batches
to test correctness without depending on recursive proving time on shared runners. Run
`./gradlew -DrunPqCapacityTest=true :framework:test --tests '*PostQuantumBlockProductionTest'`
to test 512 transfers per block with a recursive proof and the default 750 ms
packing budget.
The test drives slots manually and does not simulate multi-node propagation
or sustained throughput under continuous load.
