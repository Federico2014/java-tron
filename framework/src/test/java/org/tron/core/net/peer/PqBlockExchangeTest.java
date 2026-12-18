package org.tron.core.net.peer;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doCallRealMethod;
import static org.mockito.Mockito.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.google.protobuf.ByteString;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Deque;
import java.util.List;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;
import org.tron.common.crypto.PostQuantum;
import org.tron.common.overlay.message.Message;
import org.tron.common.utils.ReflectUtils;
import org.tron.common.utils.Sha256Hash;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.config.Parameter.ChainConstant;
import org.tron.core.exception.P2pException;
import org.tron.core.net.TronNetDelegate;
import org.tron.core.net.message.TronMessageFactory;
import org.tron.core.net.message.adv.BlockMessage;
import org.tron.core.net.message.adv.PqWitnessMessage;
import org.tron.core.net.message.handshake.HelloMessage;
import org.tron.core.net.messagehandler.BlockMsgHandler;
import org.tron.core.net.service.sync.SyncService;
import org.tron.p2p.connection.Channel;
import org.tron.protos.Protocol;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.Transaction;

public class PqBlockExchangeTest {
  private static final ByteString SIGNATURE = bytes(PostQuantum.SPHINCS_SIGNATURE_BYTES, 1);

  private static ByteString bytes(int size, int value) {
    byte[] data = new byte[size];
    data[0] = (byte) value;
    return ByteString.copyFrom(data);
  }

  // Transport fixtures only. The Wallet production test covers genuine keys and signatures.
  private BlockMessage raw(int count, boolean multisig) {
    Block.Builder block = new BlockCapsule(1, Sha256Hash.ZERO_HASH, 1, bytes(21, 1))
        .getInstance().toBuilder();
    for (int i = 0; i < count; i++) {
      Transaction.Builder tx = block.addTransactionsBuilder();
      tx.getRawDataBuilder().setTimestamp(i + 1).setData(bytes(80, 4)).addPqSigners(bytes(32, 1))
          .addContract(Transaction.Contract.newBuilder()
              .setType(Transaction.Contract.ContractType.TransferContract));
      tx.addPqSignatures(SIGNATURE);
      tx.addRetBuilder().setFee(7);
      if (multisig) {
        tx.getRawDataBuilder().addPqSigners(bytes(32, 2));
        tx.addPqSignatures(bytes(PostQuantum.SPHINCS_SIGNATURE_BYTES, 2));
      }
    }
    BlockCapsule capsule = new BlockCapsule(block.build());
    capsule.setMerkleRoot();
    capsule.setPqWitnessSignature(new byte[PostQuantum.XMSS_SIGNATURE_BYTES]);
    return new BlockMessage(capsule);
  }

  private PeerConnection peer(Deque<byte[]> wire) throws Exception {
    PeerConnection peer = new PeerConnection();
    Channel channel = mock(Channel.class);
    ReflectUtils.setFieldValue(peer, "channel", channel);
    doAnswer(call -> wire.offer(call.getArgument(0))).when(channel).send(any(byte[].class));
    HelloMessage hello = mock(HelloMessage.class);
    when(hello.getHelloMessage()).thenReturn(Protocol.HelloMessage.newBuilder()
        .setSupportsPqWitness(true).setPqActive(true).build());
    peer.setHelloMessageReceive(hello);
    return peer;
  }

  @Test
  public void coldSyncRestoresAll4096BeforeHandingOffToSyncQueue() throws Exception {
    try (MockedStatic<Message> messages = mockStatic(Message.class, CALLS_REAL_METHODS)) {
      messages.when(Message::isFilter).thenReturn(false);
      Deque<byte[]> wire = new ArrayDeque<>();
      PeerConnection producer = peer(wire);
      PeerConnection receiver = peer(wire);
      SyncService sync = mock(SyncService.class);
      BlockMsgHandler handler = new BlockMsgHandler();
      ReflectUtils.setFieldValue(handler, "syncService", sync);
      TronNetDelegate delegate = mock(TronNetDelegate.class);
      doCallRealMethod().when(delegate).validBlock(any());
      ReflectUtils.setFieldValue(handler, "tronNetDelegate", delegate);
      BlockMessage raw = raw(4096, false);
      assertThrows(P2pException.class, () -> new BlockMessage(raw.getData()));
      receiver.getSyncBlockRequested().put(raw.getBlockId(), 1L);
      producer.sendMessage(raw);
      assertTrue(wire.peek().length < ChainConstant.BLOCK_SIZE);
      handler.processMessage(receiver, TronMessageFactory.create(wire.remove()));
      assertTrue(receiver.getSyncBlockRequested().containsKey(raw.getBlockId()));
      PqWitnessMessage request = (PqWitnessMessage) TronMessageFactory.create(wire.remove());
      assertEquals(4096, request.positions().cardinality());
      handler.processMessage(producer, request);
      assertEquals(16, wire.size());
      assertThrows(P2pException.class, () -> handler.processMessage(producer, request));
      while (!wire.isEmpty()) {
        verify(sync, never()).processBlock(any(), any());
        byte[] frame = wire.removeLast();
        assertTrue(frame.length < ChainConstant.BLOCK_SIZE);
        handler.processMessage(receiver, TronMessageFactory.create(frame));
      }
      assertFalse(receiver.getSyncBlockRequested().containsKey(raw.getBlockId()));
      ArgumentCaptor<BlockMessage> captured = ArgumentCaptor.forClass(BlockMessage.class);
      verify(sync).processBlock(eq(receiver), captured.capture());
      BlockCapsule restored = BlockMessage.fromSyncQueue(captured.getValue().getData());
      assertEquals(raw.getBlockCapsule().getInstance(), restored.getInstance());
      restored.validateMerkleRoot();
    }
  }

  @Test
  public void multisigCacheKeepsBlockResultsAndFetchesOnlyMissingSigners() throws Exception {
    BlockMessage raw = raw(2, true);
    PqBlockExchange sender = new PqBlockExchange();
    PqBlockExchange receiver = new PqBlockExchange();
    BlockCapsule body = sender.offer(raw).getBlockCapsule();
    List<PqWitnessMessage> frames = new ArrayList<>();
    Block original = raw.getBlockCapsule().getInstance();
    Transaction first = original.getTransactions(0).toBuilder().clearRet().build();
    assertNull(receiver.begin(body, ignored -> first, frames::add));
    BitSet missing = new BitSet();
    missing.set(2, 4);
    assertEquals(missing, frames.get(0).positions());
    sender.reply(frames.remove(0), frames::add);
    PqWitnessMessage reply = frames.remove(0);
    assertEquals(original, receiver.receive(reply).getBlockCapsule().getInstance());
    assertThrows(P2pException.class, () -> receiver.receive(reply));
    BlockMessage hit = receiver.begin(body, id ->
        id.equals(body.getTransactions().get(0).getTransactionId())
            ? first : original.getTransactions(1), frames::add);
    assertEquals(original, hit.getBlockCapsule().getInstance());
    assertTrue(frames.isEmpty());
    BlockMessage archive = new BlockMessage(new BlockCapsule(body.getInstance().toBuilder()
        .setPqProof(bytes(100, 4)).build()));
    assertSame(archive, sender.offer(archive));
  }

  @Test
  public void checksCapabilityAndRootBeforeFetchingAndKeepsLegacyBlocksIntact() throws Exception {
    Deque<byte[]> wire = new ArrayDeque<>();
    PeerConnection receiver = peer(wire);
    BlockMsgHandler handler = new BlockMsgHandler();
    ReflectUtils.setFieldValue(handler, "tronNetDelegate", new TronNetDelegate());
    BlockMessage raw = raw(1, false);
    BlockMessage body = new PqBlockExchange().offer(raw);
    receiver.getSyncBlockRequested().put(raw.getBlockId(), 1L);
    HelloMessage hello = receiver.getHelloMessageReceive();
    receiver.setHelloMessageReceive(null);
    receiver.sendMessage(raw);
    assertArrayEquals(raw.getSendBytes(), wire.remove());
    assertThrows(P2pException.class, () -> handler.processMessage(receiver, body));
    receiver.setHelloMessageReceive(hello);
    Block.Builder changed = body.getBlockCapsule().getInstance().toBuilder();
    changed.getTransactionsBuilder(0).getRawDataBuilder().setTimestamp(99);
    assertThrows(P2pException.class, () -> handler.processMessage(receiver,
        new BlockMessage(new BlockCapsule(changed.build()))));
    assertTrue(wire.isEmpty());
    BlockMessage legacy = new BlockMessage(new BlockCapsule(Block.getDefaultInstance()));
    assertSame(legacy, receiver.getPqExchange().offer(legacy));
  }

  @Test
  public void onlyBoundedArchiveProofMayExceedBodyWireLimit() throws Exception {
    try (MockedStatic<Message> messages = mockStatic(Message.class, CALLS_REAL_METHODS)) {
      messages.when(Message::isFilter).thenReturn(false);
      Block.Builder archive = new PqBlockExchange().offer(raw(1, false))
          .getBlockCapsule().getInstance().toBuilder();
      archive.getTransactionsBuilder(0).getRawDataBuilder()
          .setData(bytes(ChainConstant.BLOCK_SIZE - 100_000, 1));
      archive.setPqProof(bytes(PostQuantumBlockProof.MAX_PROOF_BYTES, 2));
      byte[] payload = archive.build().toByteArray();
      assertTrue(payload.length > BlockMessage.MAX_BLOCK_SIZE);
      assertTrue(new BlockMessage(payload).isBoundedArchive());
      archive.setPqProof(bytes(PostQuantumBlockProof.MAX_PROOF_BYTES + 1, 2));
      assertThrows(P2pException.class, () -> new BlockMessage(archive.build().toByteArray()));
      archive.setPqProof(bytes(PostQuantumBlockProof.MAX_PROOF_BYTES, 2));
      archive.getTransactionsBuilder(0).addPqSignatures(SIGNATURE);
      assertThrows(P2pException.class, () -> new BlockMessage(archive.build().toByteArray()));
    }
  }

  @Test
  public void rejectsBadFramesDuplicatePositionsAndStaleDownloads() throws Exception {
    BlockMessage raw = raw(2, false);
    PqBlockExchange exchange = new PqBlockExchange();
    BlockCapsule body = exchange.offer(raw).getBlockCapsule();
    List<PqWitnessMessage> frames = new ArrayList<>();
    assertNull(exchange.begin(body, id -> null, frames::add));
    assertThrows(P2pException.class, () -> exchange.begin(body, id -> null, frames::add));
    BitSet bits = new BitSet();
    bits.set(0);
    PqWitnessMessage first = new PqWitnessMessage(raw.getBlockId(), bits, SIGNATURE);
    assertNull(exchange.receive(first));
    assertThrows(P2pException.class, () -> exchange.receive(first));
    bits.set(1);
    assertThrows(P2pException.class, () -> TronMessageFactory.create(
        new PqWitnessMessage(raw.getBlockId(), bits, SIGNATURE).getSendBytes()));
    bits.set(PostQuantumBlockProof.MAX_CLAIMS);
    assertThrows(P2pException.class, () -> TronMessageFactory.create(
        new PqWitnessMessage(raw.getBlockId(), bits, ByteString.EMPTY).getSendBytes()));
    exchange.clear();
    assertThrows(P2pException.class, () -> exchange.reply(frames.get(0), frames::add));
    assertThrows(P2pException.class, () -> exchange.receive(first));
  }
}
