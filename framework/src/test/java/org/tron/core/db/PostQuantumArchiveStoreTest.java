package org.tron.core.db;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import com.google.protobuf.ByteString;
import java.util.concurrent.TimeUnit;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.tron.common.BaseMethodTest;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.BlockCapsule.BlockId;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.config.args.Args;
import org.tron.core.db2.ISession;
import org.tron.core.db2.core.SnapshotManager;
import org.tron.core.exception.ItemNotFoundException;
import org.tron.protos.Protocol.Block;

@RunWith(Parameterized.class)
public class PostQuantumArchiveStoreTest extends BaseMethodTest {
  @Parameterized.Parameters(name = "checkpoint v{0}")
  public static Object[] versions() {
    return new Object[]{1, 2};
  }

  @Parameterized.Parameter
  public int version;
  private SnapshotManager snapshots;
  private PostQuantumArchive archive;
  private BlockStore store;
  private byte[] genesis;

  @Override
  protected void beforeContext() {
    Args.getInstance().getStorage().setCheckpointVersion(version);
    Args.getInstance().getStorage().setCheckpointSync(true);
  }

  @Override
  protected void afterInit() {
    dbManager.stopRePushThread();
    snapshots = context.getBean(SnapshotManager.class);
    snapshots.enable();
    snapshots.setMaxSize(0);
    snapshots.setMaxFlushCount(1);
    archive = dbManager.getPqArchive();
    store = dbManager.getBlockStore();
    genesis = chainBaseManager.getGenesisBlockId().getBytes();
  }

  private BlockCapsule commit(long height, int count, boolean producer) throws Exception {
    Block.Builder builder = PostQuantumProofExchangeTest.signedBlock(genesis, count)
        .getInstance().toBuilder();
    builder.getBlockHeaderBuilder().getRawDataBuilder().setNumber(height);
    BlockCapsule raw = new BlockCapsule(builder.build());
    raw.generatedByMyself = producer;
    try (ISession session = snapshots.buildSession()) {
      store.put(raw.getBlockId().getBytes(), raw);
      dbManager.getBlockIndexStore().put(raw.getBlockId());
      dbManager.getDynamicPropertiesStore().saveLatestSolidifiedBlockNum(height);
      session.commit();
    }
    archive.submit(raw, 5, genesis);
    return raw;
  }

  private void awaitProof(BlockId id) throws InterruptedException {
    long start = System.nanoTime();
    while (archive.proof(id).isEmpty()
        && System.nanoTime() - start < TimeUnit.SECONDS.toNanos(30)) {
      Thread.sleep(20);
    }
    assertFalse(archive.proof(id).isEmpty());
  }

  private void flush() {
    // Opening the next session flushes the previous one. Drop the new, empty layer.
    try (ISession ignored = snapshots.buildSession()) {
      assertEquals(1, snapshots.size());
    }
  }

  private void checkRecovery(BlockCapsule raw) throws Exception {
    byte[] key = raw.getBlockId().getBytes();
    BlockCapsule saved = store.getFromRoot(key);
    assertEquals(raw.getBlockId(), saved.getBlockId());
    assertEquals(raw.getInstance().getBlockHeader(), saved.getInstance().getBlockHeader());
    assertEquals(archive.proof(raw.getBlockId()), saved.getInstance().getPqProof());
    assertTrue(saved.getData().length < raw.getData().length);
    assertTrue(saved.getInstance().getTransactionsList().stream()
        .allMatch(tx -> tx.getPqSignaturesCount() == 0));
    PostQuantumBlockProof.verify(saved.getInstance(), true, 5, genesis);
    // Simulate a missing root write and recover solely from the checkpoint.
    archive.discard(raw.getBlockId());
    store.delete(key);
    assertThrows(ItemNotFoundException.class, () -> store.getFromRoot(key));
    snapshots.check();
    assertArrayEquals(saved.getData(), store.getFromRoot(key).getData());
  }

  @Test
  public void readyProofOnlyReplacesMatchingFinalizedBytes() throws Exception {
    BlockCapsule raw = commit(1, 32, true);
    BlockId id = raw.getBlockId();
    awaitProof(id);
    dbManager.getDynamicPropertiesStore().saveLatestSolidifiedBlockNum(0);
    assertTrue(archive.selectForFlush(chainBaseManager, key -> raw.getData()).isEmpty());
    dbManager.getDynamicPropertiesStore().saveLatestSolidifiedBlockNum(1);
    Block.Builder fork = raw.getInstance().toBuilder();
    fork.getBlockHeaderBuilder().getRawDataBuilder().setTimestamp(3000);
    dbManager.getBlockIndexStore().put(new BlockCapsule(fork.build()).getBlockId());
    assertTrue(archive.selectForFlush(chainBaseManager, key -> raw.getData()).isEmpty());
    dbManager.getBlockIndexStore().put(id);
    byte[] different = raw.getData();
    different[different.length - 1] ^= 1;
    assertTrue(archive.selectForFlush(chainBaseManager, key -> different).isEmpty());
    assertTrue(archive.selectForFlush(chainBaseManager, key -> null).isEmpty());
    assertArrayEquals(raw.getData(), store.get(id.getBytes()).getData());
    assertThrows(ItemNotFoundException.class, () -> store.getFromRoot(id.getBytes()));
    flush();
    checkRecovery(raw);
  }

  @Test
  public void lateProofUsesNextCheckpointWithoutRewritingLiveSnapshots() throws Exception {
    BlockCapsule raw = commit(1, 32, false);
    BlockId id = raw.getBlockId();
    flush();
    assertArrayEquals(raw.getData(), store.getFromRoot(id.getBytes()).getData());
    ByteString proof = PostQuantumBlockProof.archive(raw.getInstance(), 5, genesis).getPqProof();
    archive.receive(id, proof);
    awaitProof(id);
    try (ISession session = snapshots.buildSession()) {
      assertArrayEquals(raw.getData(), store.getFromRoot(id.getBytes()).getData());
      session.commit();
    }
    flush();
    checkRecovery(raw);
  }

  @Test
  public void flushStopsAtBatchBoundaryEvenWhenHeadReportsLaterSolidHeight() throws Exception {
    snapshots.setMaxSize(1);
    BlockCapsule first = commit(1, 32, true);
    BlockCapsule second = commit(2, 32, true);
    awaitProof(first.getBlockId());
    awaitProof(second.getBlockId());
    byte[] key = second.getBlockId().getBytes();
    try (ISession ignored = snapshots.buildSession()) {
      assertEquals(archive.proof(first.getBlockId()),
          store.getFromRoot(first.getBlockId().getBytes()).getInstance().getPqProof());
      assertThrows(ItemNotFoundException.class, () -> store.getFromRoot(key));
      assertArrayEquals(second.getData(), store.get(key).getData());
    }
    snapshots.setMaxSize(0);
    flush();
    checkRecovery(second);
  }

  @Test
  public void largerProofKeepsRaw() throws Exception {
    BlockCapsule raw = commit(1, 1, true);
    awaitProof(raw.getBlockId());
    assertTrue(archive.proof(raw.getBlockId()).size() > raw.getData().length);
    flush();
    assertArrayEquals(raw.getData(), store.getFromRoot(raw.getBlockId().getBytes()).getData());
  }
}
