package org.tron.core.db;

import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;
import org.tron.common.es.ExecutorServiceManager;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.BlockCapsule.BlockId;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.protos.Protocol.Block;

/** Bounded staging area for the demo. The worker never reads or mutates the revoking stores. */
@Slf4j(topic = "DB")
final class PostQuantumArchive implements AutoCloseable {
  private static final String NAME = "pq-archive";
  private final ExecutorService worker = ExecutorServiceManager.newThreadPoolExecutor(
      1, 1, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(2), NAME, true);
  private final Cache<BlockId, Block> ready = CacheBuilder.newBuilder().maximumSize(32).build();

  void submit(BlockCapsule committed, long maxSigners, byte[] genesis) {
    BlockId id = committed.getBlockId();
    Block snapshot = committed.getInstance();
    try {
      worker.execute(() -> {
        try {
          long start = System.nanoTime();
          Block archive = PostQuantumBlockProof.archive(snapshot, maxSigners, genesis);
          ready.put(id, archive);
          logger.info("PQ archive {}: raw={} archived={} proof={} elapsedMs={}", id,
              snapshot.getSerializedSize(), archive.getSerializedSize(),
              archive.getPqProof().size(),
              TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start));
        } catch (Exception e) {
          logger.warn("Keeping RAW block {} after proof failure", id, e);
        }
      });
    } catch (RejectedExecutionException e) {
      logger.warn("Keeping RAW block {} because the archive queue is full or stopped", id);
    }
  }

  // Caller supplies the canonical block at this height. Never select a proof by height alone.
  Block select(BlockCapsule canonical, long solidHeight) {
    Block raw = canonical.getInstance();
    if (canonical.getNum() > solidHeight) {
      return raw;
    }
    Block compact = ready.getIfPresent(canonical.getBlockId());
    return compact != null && compact.getSerializedSize() < raw.getSerializedSize()
        ? compact : raw;
  }

  @Override
  public void close() {
    ExecutorServiceManager.shutdownAndAwaitTermination(worker, NAME);
  }
}
