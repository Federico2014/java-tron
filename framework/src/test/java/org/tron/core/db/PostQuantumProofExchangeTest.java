package org.tron.core.db;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.google.common.base.Ticker;
import com.google.protobuf.ByteString;
import java.util.Arrays;
import java.util.Collections;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import org.ethereum.leanpq.SphincsSecretKey;
import org.junit.BeforeClass;
import org.junit.Test;
import org.tron.common.overlay.message.Message;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.BlockCapsule.BlockId;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.capsule.PostQuantumTransactions;
import org.tron.core.capsule.TransactionCapsule;
import org.tron.core.exception.P2pException;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.core.net.TronNetDelegate;
import org.tron.core.net.message.MessageTypes;
import org.tron.core.net.message.TronMessage;
import org.tron.core.net.message.TronMessageFactory;
import org.tron.core.net.message.adv.InventoryMessage;
import org.tron.core.net.message.adv.PqProofMessage;
import org.tron.core.net.message.handshake.HelloMessage;
import org.tron.core.net.messagehandler.PqProofMsgHandler;
import org.tron.core.net.peer.PeerConnection;
import org.tron.protos.Protocol;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.Inventory.InventoryType;
import org.tron.protos.Protocol.Transaction;

public class PostQuantumProofExchangeTest {
  private static final byte[] GENESIS = new byte[32];
  private static Block raw;
  private static BlockId id;

  @BeforeClass
  public static void createBlock() throws Exception {
    raw = signedBlock(GENESIS, 32).getInstance();
    id = new BlockCapsule(raw).getBlockId();
  }

  static BlockCapsule signedBlock(byte[] genesis, int count) throws Exception {
    Block.Builder builder = Block.newBuilder();
    try (SphincsSecretKey key = SphincsSecretKey.fromSeed(new byte[32])) {
      for (int i = 0; i < count; i++) {
        Transaction.Builder tx = Transaction.newBuilder();
        tx.getRawDataBuilder().setTimestamp(i).addPqSigners(ByteString.copyFrom(key.publicKey()))
            .addContract(Transaction.Contract.newBuilder()
                .setType(Transaction.Contract.ContractType.TransferContract));
        byte[] message = PostQuantumTransactions.signingMessage(genesis,
            new TransactionCapsule(tx.build()));
        builder.addTransactions(tx.addPqSignatures(ByteString.copyFrom(key.sign(message))));
      }
    }
    BlockCapsule block = new BlockCapsule(PostQuantumBlockProof.commitClaims(builder.build(),
        genesis));
    block.setMerkleRoot();
    return block;
  }

  @Test
  public void producerAnnouncesReceiverFetchesVerifiesAndRelays() throws Exception {
    Peer receiver = new Peer(true);
    Peer producer = new Peer(true);
    Peer silent = new Peer(true);
    Peer next = new Peer(true);
    Peer legacy = new Peer(false);
    Ticker clock = mock(Ticker.class);
    try (PostQuantumArchive source = new PostQuantumArchive();
         PostQuantumArchive target = new PostQuantumArchive(clock, false);
         PqProofMsgHandler sr = handler(source, receiver, legacy);
         PqProofMsgHandler node = handler(target, silent, producer, next)) {
      BlockCapsule local = new BlockCapsule(raw);
      local.generatedByMyself = true;
      source.submit(local, 5, GENESIS);
      sr.init();
      node.init();
      TronMessage inv = receiver.take(MessageTypes.INVENTORY);
      assertEquals(InventoryType.PQ_PROOF, ((InventoryMessage) inv).getInventoryType());
      assertTrue(legacy.sent.isEmpty());
      assertThrows(P2pException.class, () -> node.processMessage(legacy, inv));
      // Announcement before the block: no fetch until the local commit.
      node.processMessage(silent, inv);
      node.processMessage(producer, inv);
      node.processMessage(producer, inv);
      assertTrue(producer.sent.isEmpty());
      BlockCapsule remote = new BlockCapsule(raw);
      target.submit(remote, 5, GENESIS);
      when(clock.read()).thenReturn(TimeUnit.MINUTES.toNanos(1));
      target.tryFallback(id);
      assertTrue(target.waiting(id));
      silent.take(MessageTypes.FETCH_INV_DATA);
      // A silent first source times out. Only the next requested peer can supply this proof.
      TronMessage fetch = producer.take(MessageTypes.FETCH_INV_DATA);
      sr.processMessage(receiver, fetch);
      sr.processMessage(receiver, fetch);
      PqProofMessage proof = (PqProofMessage) receiver.take(MessageTypes.PQ_PROOF);
      assertTrue(receiver.sent.isEmpty());
      assertEquals(id, proof.getBlockId());
      node.processMessage(silent, proof);
      node.processMessage(next, proof);
      assertTrue(target.waiting(id));
      node.processMessage(producer, proof);
      node.processMessage(producer, proof);
      InventoryMessage relay = (InventoryMessage) next.take(MessageTypes.INVENTORY);
      assertEquals(Collections.singletonList(id), relay.getHashList());
      assertEquals(source.proof(id), target.proof(id));
      Block reordered = raw.toBuilder().setTransactions(0, raw.getTransactions(1))
          .setTransactions(1, raw.getTransactions(0)).build();
      // The signed header commits to ordering. The aggregate authenticates claim membership.
      assertThrows(ValidateSignatureException.class, () ->
          PostQuantumBlockProof.attachProof(reordered, proof.getProof(), 5, GENESIS));
      Block otherClaims = PostQuantumBlockProof.commitClaims(
          raw.toBuilder().removeTransactions(0).build(), GENESIS);
      assertThrows(ValidateSignatureException.class, () ->
          PostQuantumBlockProof.attachProof(otherClaims, proof.getProof(), 5, GENESIS));
      assertTrue(producer.sent.isEmpty());
      assertEquals(raw, target.select(remote, -1));
      assertEquals(source.select(local, 0), target.select(remote, 0));
      assertFalse(target.select(remote, 0).getPqProof().isEmpty());
      target.discard(id);
      assertTrue(target.proof(id).isEmpty());
      assertEquals(raw, target.select(remote, 0));
    }
  }

  @Test
  public void badProofDoesNotPreventTimeoutTakeover() throws Exception {
    Ticker clock = mock(Ticker.class);
    Peer bad = new Peer(true);
    Peer next = new Peer(true);
    try (PostQuantumArchive archive = new PostQuantumArchive(clock, true);
         PqProofMsgHandler node = handler(archive, bad, next)) {
      BlockCapsule block = new BlockCapsule(raw);
      archive.submit(block, 5, GENESIS);
      node.processMessage(bad, new InventoryMessage(Collections.singletonList(id),
          InventoryType.PQ_PROOF));
      node.init();
      bad.take(MessageTypes.FETCH_INV_DATA);
      node.processMessage(bad, new PqProofMessage(id, ByteString.copyFromUtf8("invalid")));
      await(() -> archive.waiting(id));
      assertTrue(archive.proof(id).isEmpty());
      assertTrue(next.sent.isEmpty());
      assertEquals(raw, archive.select(block, 0));
      when(clock.read()).thenReturn(TimeUnit.SECONDS.toNanos(31));
      next.take(MessageTypes.INVENTORY);
      assertFalse(archive.proof(id).isEmpty());
      assertNotNull(PostQuantumBlockProof.verify(archive.select(block, 0), true, 5, GENESIS));
    }
  }

  @Test
  public void relayScansKeepTheLatestCommittedBlocks() {
    try (PostQuantumArchive archive = new PostQuantumArchive()) {
      archive.submit(new BlockCapsule(raw), 5, GENESIS);
      BlockId newest = id;
      for (int i = 1; i <= 32; i++) {
        Block.Builder copy = raw.toBuilder();
        copy.getBlockHeaderBuilder().getRawDataBuilder().setNumber(i);
        BlockCapsule block = new BlockCapsule(copy.build());
        newest = block.getBlockId();
        assertTrue(archive.waiting(id));
        archive.submit(block, 5, GENESIS);
      }
      assertEquals(32, archive.trackedBlocks().size());
      assertEquals(newest, archive.trackedBlocks().get(0));
      assertFalse(archive.waiting(id));
      archive.discard(newest);
      archive.receive(newest, ByteString.copyFromUtf8("late"));
      assertFalse(archive.trackedBlocks().contains(newest));
    }
  }

  @Test
  public void rejectsMalformedProofAndInventory() throws Exception {
    assertThrows(P2pException.class, () -> new PqProofMessage(new byte[0]));
    assertThrows(P2pException.class, () -> new PqProofMessage(
        new byte[PostQuantumBlockProof.MAX_PROOF_BYTES + 39]));
    assertThrows(P2pException.class, () -> new PqProofMessage(Protocol.PqProof.newBuilder()
        .setBlockId(ByteString.copyFrom(new byte[31])).setProof(ByteString.copyFromUtf8("p"))
        .build().toByteArray()));
    try (PostQuantumArchive archive = new PostQuantumArchive();
         PqProofMsgHandler node = handler(archive)) {
      Peer peer = new Peer(true);
      assertThrows(P2pException.class, () -> node.processMessage(peer,
          new InventoryMessage(Arrays.asList(id, id), InventoryType.PQ_PROOF)));
      assertThrows(P2pException.class, () -> node.processMessage(peer,
          new InventoryMessage(Protocol.Inventory.newBuilder().setType(InventoryType.PQ_PROOF)
              .addIds(ByteString.EMPTY).build())));
    }
  }

  private static PqProofMsgHandler handler(PostQuantumArchive archive, PeerConnection... peers) {
    TronNetDelegate delegate = mock(TronNetDelegate.class);
    when(delegate.getPqArchive()).thenReturn(archive);
    when(delegate.getActivePeer()).thenReturn(Arrays.asList(peers));
    return new PqProofMsgHandler(delegate);
  }

  private static void await(BooleanSupplier done) throws InterruptedException {
    long start = System.nanoTime();
    while (!done.getAsBoolean()) {
      assertTrue(System.nanoTime() - start < TimeUnit.SECONDS.toNanos(10));
      Thread.sleep(10);
    }
  }

  // Serialize across the peer boundary, including the one-byte message discriminator.
  private static class Peer extends PeerConnection {
    private final ArrayBlockingQueue<byte[]> sent = new ArrayBlockingQueue<>(8);

    Peer(boolean supported) {
      HelloMessage hello = mock(HelloMessage.class);
      when(hello.getHelloMessage()).thenReturn(Protocol.HelloMessage.newBuilder()
          .setSupportsPqProof(supported).build());
      setHelloMessageReceive(hello);
      setNeedSyncFromUs(false);
      setNeedSyncFromPeer(false);
    }

    @Override
    public void sendMessage(Message msg) {
      sent.add(msg.getSendBytes());
    }

    TronMessage take(MessageTypes type) throws Exception {
      byte[] bytes = sent.poll(30, TimeUnit.SECONDS);
      assertNotNull("Timed out waiting for " + type, bytes);
      TronMessage msg = TronMessageFactory.create(bytes);
      assertEquals(type, msg.getType());
      return msg;
    }
  }
}
