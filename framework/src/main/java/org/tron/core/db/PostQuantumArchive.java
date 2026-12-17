package org.tron.core.db;

import com.google.common.base.Ticker;
import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Function;
import lombok.extern.slf4j.Slf4j;
import org.tron.common.es.ExecutorServiceManager;
import org.tron.common.utils.Sha256Hash;
import org.tron.core.ChainBaseManager;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.BlockCapsule.BlockId;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.db2.common.WrappedByteArray;
import org.tron.protos.Protocol.Block;

/** Bounded staging area. Workers only see immutable snapshots of locally committed blocks. */
@Slf4j(topic = "DB")
public final class PostQuantumArchive implements AutoCloseable {
  private static final String NAME = "pq-archive";
  private static final String VERIFY_NAME = "pq-proof-verify";
  private static final long RETRY_DELAY = TimeUnit.SECONDS.toNanos(15);
  private final ExecutorService worker = ExecutorServiceManager.newThreadPoolExecutor(
      1, 1, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(2), NAME, true);
  private final ExecutorService verifier = ExecutorServiceManager.newThreadPoolExecutor(
      1, 1, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(4), VERIFY_NAME, true);
  // Periodic relay scans must not refresh old entries and evict more recent blocks.
  private final Map<BlockId, Entry> entries = Collections.synchronizedMap(
      new LinkedHashMap<BlockId, Entry>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<BlockId, PostQuantumArchive.Entry> eldest) {
          return size() > 32;
        }
      });
  private final Ticker clock;
  private final boolean backupProver;

  public PostQuantumArchive() {
    this(Ticker.systemTicker(), Boolean.getBoolean("tron.pq.backupProver"));
  }

  PostQuantumArchive(Ticker clock, boolean backupProver) {
    this.clock = clock;
    this.backupProver = backupProver;
  }

  private static final class Entry {
    private final long maxSigners;
    private final byte[] genesis;
    private final boolean producer;
    private final AtomicBoolean busy = new AtomicBoolean();
    private volatile Block block;
    private volatile PendingWrite pending;
    private volatile long nextAttempt;

    Entry(BlockCapsule committed, long maxSigners, byte[] genesis, long nextAttempt) {
      this.block = committed.getInstance();
      this.producer = committed.generatedByMyself;
      this.maxSigners = maxSigners;
      this.genesis = genesis.clone();
      this.nextAttempt = nextAttempt;
    }
  }

  private static final class PendingWrite {
    final Sha256Hash source;
    final byte[] compact;

    PendingWrite(Block raw, Block archive) {
      source = Sha256Hash.of(raw.toByteArray());
      compact = archive.toByteArray();
    }
  }

  void submit(BlockCapsule committed, long maxSigners, byte[] genesis) {
    BlockId id = committed.getBlockId();
    // Stagger takeovers so the first successful backup can serve the other peers.
    long wait = RETRY_DELAY + ThreadLocalRandom.current().nextLong(RETRY_DELAY);
    Entry entry = new Entry(committed, maxSigners, genesis, clock.read() + wait);
    if (entries.putIfAbsent(id, entry) == null && entry.producer) {
      enqueue(id, entry, null);
    }
  }

  void discard(BlockId id) {
    entries.remove(id);
  }

  public List<BlockId> trackedBlocks() {
    synchronized (entries) {
      List<BlockId> recent = new ArrayList<>(entries.keySet());
      Collections.reverse(recent);
      return recent;
    }
  }

  public ByteString proof(BlockId id) {
    Entry entry = entries.get(id);
    return entry == null ? ByteString.EMPTY : entry.block.getPqProof();
  }

  public boolean waiting(BlockId id) {
    Entry entry = entries.get(id);
    return entry != null && !entry.busy.get() && entry.block.getPqProof().isEmpty();
  }

  public void receive(BlockId id, ByteString proof) {
    Entry entry = entries.get(id);
    if (entry != null && !proof.isEmpty()
        && proof.size() <= PostQuantumBlockProof.MAX_PROOF_BYTES) {
      enqueue(id, entry, proof);
    }
  }

  public void tryFallback(BlockId id) {
    Entry entry = entries.get(id);
    if (entry != null && (entry.producer || backupProver)
        && clock.read() - entry.nextAttempt >= 0) {
      enqueue(id, entry, null);
    }
  }

  private void enqueue(BlockId id, Entry entry, ByteString proof) {
    if (!entry.busy.compareAndSet(false, true)) {
      return;
    }
    Block snapshot = entry.block;
    if (!snapshot.getPqProof().isEmpty()) {
      entry.busy.set(false);
      return;
    }
    boolean local = proof == null;
    if (local) {
      entry.nextAttempt = clock.read() + RETRY_DELAY;
    }
    try {
      ExecutorService executor = local ? worker : verifier;
      executor.execute(() -> {
        try {
          if (entries.get(id) != entry) {
            return;
          }
          long start = System.nanoTime();
          Block archive = local
              ? PostQuantumBlockProof.archive(snapshot, entry.maxSigners, entry.genesis)
              : PostQuantumBlockProof.attachProof(snapshot, proof, entry.maxSigners, entry.genesis);
          // Never reinsert an entry evicted or detached by a concurrent fork switch.
          if (archive.getSerializedSize() < snapshot.getSerializedSize()) {
            entry.pending = new PendingWrite(snapshot, archive);
          }
          entry.block = archive;
          logger.info("PQ archive {}: raw={} archived={} proof={} elapsedMs={} local={}", id,
              snapshot.getSerializedSize(), archive.getSerializedSize(),
              archive.getPqProof().size(),
              TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start), local);
        } catch (Exception e) {
          logger.warn("Keeping RAW block {} after proof failure", id, e);
        } finally {
          entry.busy.set(false);
        }
      });
    } catch (RejectedExecutionException e) {
      entry.busy.set(false);
      logger.warn("Keeping RAW block {} because the archive queue is full or stopped", id);
    }
  }

  // Runs on the snapshot writer, never on the prover. The boundary includes both the
  // layers about to flush and older RAW records already persisted by a previous flush.
  Map<WrappedByteArray, WrappedByteArray> selectForFlush(ChainBaseManager chain,
      Function<byte[], byte[]> read) {
    if (entries.isEmpty()) {
      return Collections.emptyMap();
    }
    Map<WrappedByteArray, WrappedByteArray> selected = new LinkedHashMap<>();
    for (BlockId id : trackedBlocks()) {
      Entry entry = entries.get(id);
      PendingWrite pending = entry == null ? null : entry.pending;
      if (pending == null) {
        continue;
      }
      try {
        if (id.getNum() > chain.getDynamicPropertiesStore().getLatestSolidifiedBlockNum()
            || !id.equals(chain.getBlockIdByNum(id.getNum()))) {
          continue;
        }
        byte[] key = id.getBytes();
        byte[] raw = read.apply(key);
        if (raw != null && raw.length > pending.compact.length
            && pending.source.equals(Sha256Hash.of(raw)) && entries.get(id) == entry) {
          selected.put(WrappedByteArray.copyOf(key), WrappedByteArray.of(pending.compact));
          entry.pending = null;
        }
      } catch (Exception e) {
        logger.warn("Skipping optional PQ compression for block {}", id, e);
      }
    }
    return selected;
  }

  // Caller supplies the canonical block at this height. Never select a proof by height alone.
  Block select(BlockCapsule canonical, long solidHeight) {
    Block raw = canonical.getInstance();
    if (canonical.getNum() > solidHeight) {
      return raw;
    }
    Entry entry = entries.get(canonical.getBlockId());
    Block compact = entry == null ? null : entry.block;
    return compact != null && !compact.getPqProof().isEmpty()
        && compact.getSerializedSize() < raw.getSerializedSize() ? compact : raw;
  }

  @Override
  public void close() {
    ExecutorServiceManager.shutdownAndAwaitTermination(verifier, VERIFY_NAME);
    ExecutorServiceManager.shutdownAndAwaitTermination(worker, NAME);
  }
}
