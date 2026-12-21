package org.tron.core.net.peer;

import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;
import org.tron.common.crypto.PostQuantum;
import org.tron.common.utils.Sha256Hash;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.BlockCapsule.BlockId;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.capsule.PostQuantumTransactions;
import org.tron.core.capsule.TransactionCapsule;
import org.tron.core.db.PostQuantumPackingBudget;
import org.tron.core.exception.P2pException;
import org.tron.core.exception.P2pException.TypeEnum;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.core.net.message.adv.BlockMessage;
import org.tron.core.net.message.adv.PqWitnessMessage;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.Transaction;

/** Per connection. Never treat a cache hit or a completed download as signature validation. */
public final class PqBlockExchange {
  private static final int WINDOW = 4;
  private final Cache<BlockId, Block> offered = window();
  private final Cache<BlockId, Pending> pending = window();

  private static <T> Cache<BlockId, T> window() {
    return CacheBuilder.newBuilder().concurrencyLevel(1).maximumSize(WINDOW)
        .expireAfterWrite(30, TimeUnit.SECONDS).build();
  }

  public void clear() {
    offered.invalidateAll();
    pending.invalidateAll();
  }

  public BlockMessage offer(BlockMessage message) {
    BlockMessage body = message.witnessBody();
    if (body != message) {
      offered.put(message.getBlockId(), message.getBlockCapsule().getInstance());
    }
    return body;
  }

  public void reply(PqWitnessMessage request, Consumer<PqWitnessMessage> send) throws P2pException {
    BlockId id = request.getBlockId();
    // Serve only a block we actually sent on this connection, at most once.
    Block block = offered.asMap().remove(id);
    if (block == null) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "Unsolicited PQ witness request");
    }
    BitSet positions = request.positions();
    List<ByteString> signatures = new ArrayList<>();
    for (Transaction tx : block.getTransactionsList()) {
      signatures.addAll(tx.getPqSignaturesList());
    }
    if (positions.length() > signatures.size()) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "Invalid PQ witness position");
    }
    List<ByteString> chunk = new ArrayList<>();
    BitSet bits = new BitSet();
    for (int i = positions.nextSetBit(0); i >= 0; i = positions.nextSetBit(i + 1)) {
      bits.set(i);
      chunk.add(signatures.get(i));
      if (chunk.size() == PqWitnessMessage.CHUNK_SIZE || i == positions.length() - 1) {
        send.accept(new PqWitnessMessage(id, bits, ByteString.copyFrom(chunk)));
        chunk.clear();
        bits.clear();
      }
    }
  }

  /** Caller first checks the outstanding block request and transaction Merkle root. */
  public BlockMessage begin(BlockCapsule body, Function<Sha256Hash, Transaction> lookup,
      Consumer<PqWitnessMessage> send) throws P2pException {
    BlockId id = body.getBlockId();
    Block block = body.getInstance();
    if (block.getBlockHeader().getPqWitnessSignature().isEmpty()
        || !PostQuantumPackingBudget.fitsBlock(block)) {
      throw new P2pException(TypeEnum.BAD_BLOCK, "Invalid PQ block body");
    }
    pending.cleanUp();
    if (pending.size() >= WINDOW || pending.getIfPresent(id) != null) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "Too many or duplicate PQ block bodies");
    }
    Pending download = new Pending(block);
    int index = 0;
    try {
      body.validateDeferredSignatureShape();
      for (TransactionCapsule capsule : body.getTransactions()) {
        Transaction tx = capsule.getInstance();
        if (tx.getPqSignaturesCount() != 0) {
          throw new P2pException(TypeEnum.BAD_BLOCK, "Mixed PQ block encodings");
        }
        if (!PostQuantumTransactions.isAggregated(tx)) {
          continue;
        }
        PostQuantumTransactions.validateShape(tx, true, PostQuantumBlockProof.MAX_CLAIMS, true);
        int count = tx.getRawData().getPqSignersCount();
        Transaction cached = lookup.apply(capsule.getTransactionId());
        if (cached != null && tx.getRawData().equals(cached.getRawData())
            && cached.getPqSignaturesCount() == count) {
          for (int i = 0; i < count; i++) {
            download.signatures[index + i] = cached.getPqSignatures(i);
          }
        } else {
          download.missing.set(index, index + count);
        }
        index += count;
      }
    } catch (ValidateSignatureException e) {
      throw new P2pException(TypeEnum.BAD_BLOCK, e.getMessage());
    }
    if (download.missing.isEmpty()) {
      return download.restore();
    }
    pending.put(id, download);
    send.accept(new PqWitnessMessage(id, download.missing, ByteString.EMPTY));
    return null;
  }

  public BlockMessage receive(PqWitnessMessage reply) throws P2pException {
    BlockId id = reply.getBlockId();
    Pending download = pending.getIfPresent(id);
    if (download == null) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "Unsolicited PQ witness reply");
    }
    BitSet positions = reply.positions();
    BitSet unexpected = (BitSet) positions.clone();
    unexpected.andNot(download.missing);
    if (!unexpected.isEmpty()) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "Unexpected or repeated PQ witness position");
    }
    int offset = 0;
    for (int i = positions.nextSetBit(0); i >= 0; i = positions.nextSetBit(i + 1)) {
      int end = offset + PostQuantum.SPHINCS_SIGNATURE_BYTES;
      download.signatures[i] = reply.signatures().substring(offset, end);
      offset = end;
    }
    download.missing.andNot(positions);
    if (!download.missing.isEmpty()) {
      return null;
    }
    pending.invalidate(id);
    return download.restore();
  }

  private static final class Pending {
    private final Block body;
    private final BitSet missing = new BitSet();
    private final ByteString[] signatures = new ByteString[PostQuantumBlockProof.MAX_CLAIMS];

    Pending(Block body) {
      this.body = body;
    }

    BlockMessage restore() {
      Block.Builder result = body.toBuilder();
      int index = 0;
      for (int i = 0; i < body.getTransactionsCount(); i++) {
        int count = body.getTransactions(i).getRawData().getPqSignersCount();
        for (int j = 0; j < count; j++) {
          result.getTransactionsBuilder(i).addPqSignatures(signatures[index++]);
        }
      }
      return new BlockMessage(new BlockCapsule(result.build()));
    }
  }
}
