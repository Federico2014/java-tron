package org.tron.core.db;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import com.google.protobuf.ByteString;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Future;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.IntFunction;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.ethereum.leanpq.Aggregate;
import org.ethereum.leanpq.LeanPq;
import org.ethereum.leanpq.SignedMessage;
import org.ethereum.leanpq.SphincsSecretKey;
import org.tron.common.es.ExecutorServiceManager;
import org.tron.common.math.StrictMathWrapper;
import org.tron.consensus.Consensus;
import org.tron.consensus.base.Param.Miner;
import org.tron.consensus.dpos.DposSlot;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.capsule.PostQuantumTransactions;
import org.tron.core.capsule.TransactionCapsule;
import org.tron.core.config.Parameter.ChainConstant;
import org.tron.core.config.args.Args;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.Transaction;

/** Opt-in, local-only measurements. See :framework:pqStaircase. */
@Slf4j
@RequiredArgsConstructor
final class PostQuantumStaircase {
  private static final int[] SIZES = {2048, 4096, 8192, 11285};
  private static final int LEAF_SIZE = 128;
  private static final int FANOUT = 16;
  private final Manager manager;
  private final Consensus consensus;
  private final DposSlot slots;
  private final Miner miner;
  private final byte[] genesis;

  void run(IntFunction<Transaction> unsigned) throws Exception {
    assertTrue(Args.getInstance().isP2pDisable());
    // Read the runtime limit, not the constant javac inlines from the normal test classpath.
    assertEquals(11285, PostQuantumBlockProof.class.getField("MAX_CLAIMS").getInt(null));
    Path report = Paths.get(System.getProperty("pqStaircaseReport"));
    Files.createDirectories(report.getParent());
    Files.write(report, Collections.singletonList("tx,verifyUs,admitUs,packUs,commitUs,proveUs,"
        + "proofVerifyUs,heapStartKiB,heapPeakKiB,rssStartKiB,rssPeakKiB,rawB,bodyB,proofB"),
        StandardCharsets.UTF_8);
    // Time one foreground proof per committed block without a second, competing async job.
    manager.getPqArchive().close();
    LeanPq.setup();
    List<Transaction> signed = new ArrayList<>();
    for (int i = 0; i < SIZES.length; i++) {
      int count = SIZES[i];
      extendFixture(signed, count, unsigned);
      String row = measure(signed, i + 1);
      Files.write(report, Collections.singletonList(row), StandardCharsets.UTF_8,
          StandardOpenOption.APPEND);
      logger.info("PQ staircase result {}", row);
    }
  }

  private void extendFixture(List<Transaction> signed, int count,
      IntFunction<Transaction> unsigned) throws Exception {
    logger.info("PQ staircase preparing {} transfers", count);
    String name = "pq-fixture";
    int workers = StrictMathWrapper.min(12, Runtime.getRuntime().availableProcessors());
    ExecutorService pool = ExecutorServiceManager.newFixedThreadPool(name, workers);
    try {
      List<Future<Transaction>> futures = new ArrayList<>();
      for (int i = signed.size() + 1; i <= count; i++) {
        // Only the test thread reads TAPOS and chain state.
        Transaction tx = unsigned.apply(i);
        futures.add(pool.submit(() -> {
          byte[] message = message(tx);
          try (SphincsSecretKey key = SphincsSecretKey.fromSeed(new byte[32])) {
            return tx.toBuilder().addPqSignatures(ByteString.copyFrom(key.sign(message))).build();
          }
        }));
      }
      for (Future<Transaction> future : futures) {
        signed.add(future.get());
        if (signed.size() % 512 == 0) {
          logger.info("PQ staircase signed {}/{}", signed.size(), count);
        }
      }
    } finally {
      ExecutorServiceManager.shutdownAndAwaitTermination(pool, name);
    }
  }

  private byte[] message(Transaction tx) {
    return PostQuantumTransactions.signingMessage(genesis, new TransactionCapsule(tx));
  }

  private String measure(List<Transaction> signed, int slot) throws Exception {
    int count = signed.size();
    long maxSigners = manager.getDynamicPropertiesStore().getTotalSignNum();
    long balance = manager.getAccountStore().get(miner.getWitnessAddress().toByteArray())
        .getBalance();
    try (Memory memory = new Memory()) {
      long start = System.nanoTime();
      for (Transaction tx : signed) {
        PostQuantumTransactions.validate(new TransactionCapsule(tx), manager.getAccountStore(),
            manager.getDynamicPropertiesStore(), genesis, null);
      }
      long verified = System.nanoTime();
      for (Transaction tx : signed) {
        assertTrue(manager.pushTransaction(new TransactionCapsule(tx)));
      }
      long admitted = System.nanoTime();
      BlockCapsule block;
      long packed;
      long committed;
      synchronized (manager) {
        // Reuse the same parent and transfer prefix, but never reuse an XMSS slot.
        long timestamp = slots.getTime(slot);
        assertEquals(miner.getWitnessAddress(), slots.getScheduledWitness(slot));
        block = manager.generateBlock(miner, timestamp, System.currentTimeMillis() + 120_000);
        packed = System.nanoTime();
        assertNotNull(block);
        assertEquals(count, block.getTransactions().size());
        consensus.receiveBlock(block);
        manager.pushBlock(block);
        committed = System.nanoTime();
      }
      assertEquals(block.getBlockId(), manager.getChainBaseManager().getHeadBlockId());
      assertEquals(balance + (long) count * (count + 1) / 2,
          manager.getAccountStore().get(miner.getWitnessAddress().toByteArray()).getBalance());
      Block raw = block.getInstance();
      assertTrue(raw.getPqProof().isEmpty());
      assertTrue(PostQuantumPackingBudget.fitsBlock(raw));
      logger.info("PQ staircase proving {} transfers", count);
      long proving = System.nanoTime();
      ByteString proof;
      try (Aggregate root = prove(raw.getTransactionsList())) {
        proof = ByteString.copyFrom(root.toBytes());
      }
      long generated = System.nanoTime();
      Block archive = PostQuantumBlockProof.attachProof(raw, proof, maxSigners, genesis);
      long checked = System.nanoTime();
      memory.sample();
      int body = archive.toBuilder().clearPqProof().build().getSerializedSize();
      assertTrue(body <= ChainConstant.BLOCK_SIZE);
      assertEquals(block.getBlockId(), new BlockCapsule(archive).getBlockId());
      assertEquals(block.calcMerkleRoot(), new BlockCapsule(archive).calcMerkleRoot());
      synchronized (manager) {
        manager.eraseBlock();
        manager.getPoppedTransactions().clear();
        assertEquals(block.getParentBlockId(), manager.getChainBaseManager().getHeadBlockId());
      }
      return count + "," + micros(start, verified) + "," + micros(verified, admitted) + ","
          + micros(admitted, packed) + "," + micros(packed, committed) + ","
          + micros(proving, generated) + "," + micros(generated, checked) + ","
          + memory.readings() + "," + raw.getSerializedSize() + "," + body + "," + proof.size();
    }
  }

  private static long micros(long start, long end) {
    return TimeUnit.NANOSECONDS.toMicros(end - start);
  }

  // Keep only one path of child groups live. Each native parent takes at most 16 children.
  private Aggregate prove(List<Transaction> transactions) {
    int count = transactions.size();
    if (count <= LEAF_SIZE) {
      List<SignedMessage> leaf = new ArrayList<>();
      for (Transaction tx : transactions) {
        leaf.add(new SignedMessage(tx.getRawData().getPqSigners(0).toByteArray(),
            message(tx), tx.getPqSignatures(0).toByteArray()));
      }
      return LeanPq.aggregate(Collections.emptyList(), Collections.emptyList(), leaf);
    }
    int stride = LEAF_SIZE;
    while (stride * FANOUT < count) {
      stride *= FANOUT;
    }
    List<Aggregate> children = new ArrayList<>();
    try {
      for (int from = 0; from < count; from += stride) {
        int end = from + stride;
        children.add(prove(transactions.subList(from, end < count ? end : count)));
      }
      return LeanPq.aggregate(children, Collections.emptyList(), Collections.emptyList());
    } finally {
      children.forEach(Aggregate::close);
    }
  }

  private static final class Memory implements AutoCloseable {
    private static final String NAME = "pq-memory";
    private final String pid = ManagementFactory.getRuntimeMXBean().getName().split("@")[0];
    private final ScheduledExecutorService sampler =
        ExecutorServiceManager.newSingleThreadScheduledExecutor(NAME);
    private final long heapStart;
    private final long rssStart;
    private long heapPeak;
    private long rssPeak;

    Memory() throws Exception {
      sample();
      heapStart = heapPeak;
      rssStart = rssPeak;
      sampler.scheduleWithFixedDelay(() -> {
        try {
          sample();
        } catch (Exception e) {
          logger.warn("PQ memory sample failed", e);
        }
      }, 200, 200, TimeUnit.MILLISECONDS);
    }

    synchronized void sample() throws Exception {
      Runtime runtime = Runtime.getRuntime();
      long heap = (runtime.totalMemory() - runtime.freeMemory()) / 1024;
      // ps reports KiB on both macOS and Linux, including native prover allocations.
      Process ps = new ProcessBuilder("ps", "-o", "rss=", "-p", pid).start();
      try (BufferedReader reader = new BufferedReader(new InputStreamReader(
          ps.getInputStream(), StandardCharsets.US_ASCII))) {
        long rss = Long.parseLong(reader.readLine().trim());
        assertEquals(0, ps.waitFor());
        heapPeak = heap > heapPeak ? heap : heapPeak;
        rssPeak = rss > rssPeak ? rss : rssPeak;
      } finally {
        ps.destroy();
      }
    }

    synchronized String readings() {
      return heapStart + "," + heapPeak + "," + rssStart + "," + rssPeak;
    }

    @Override
    public void close() {
      ExecutorServiceManager.shutdownAndAwaitTermination(sampler, NAME);
    }
  }
}
