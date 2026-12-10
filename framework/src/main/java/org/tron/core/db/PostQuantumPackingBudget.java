package org.tron.core.db;

import com.google.protobuf.ByteString;
import com.google.protobuf.CodedOutputStream;
import java.util.HashSet;
import java.util.Set;
import org.tron.common.crypto.PostQuantum;
import org.tron.core.Constant;
import org.tron.core.capsule.PostQuantumBlockProof.Prepared;
import org.tron.core.config.Parameter.ChainConstant;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.BlockHeader;
import org.tron.protos.Protocol.Transaction;

final class PostQuantumPackingBudget {
  private static final ByteString ROOT_PLACEHOLDER = ByteString.copyFrom(new byte[32]);
  private static final ByteString XMSS_PLACEHOLDER =
      ByteString.copyFrom(new byte[PostQuantum.XMSS_SIGNATURE_BYTES]);
  private static final ByteString LEGACY_PLACEHOLDER =
      ByteString.copyFrom(new byte[Constant.PER_SIGN_LENGTH]);

  private final Prepared proof;
  private final boolean aggregateOnly;
  private final Set<Transaction.raw> includedCovered = new HashSet<>();
  private long rawSize;
  private long aggregateSize;
  private int remainingCovered;

  PostQuantumPackingBudget(Block emptyBlock, Prepared proof, boolean xmss,
      boolean accountStateRoot) {
    this(emptyBlock, proof, xmss, accountStateRoot, false);
  }

  PostQuantumPackingBudget(Block emptyBlock, Prepared proof, boolean xmss,
      boolean accountStateRoot, boolean aggregateOnly) {
    this.proof = proof;
    this.aggregateOnly = aggregateOnly;
    Block.Builder block = emptyBlock.toBuilder();
    BlockHeader.Builder header = block.getBlockHeaderBuilder();
    header.getRawDataBuilder().setTxTrieRoot(ROOT_PLACEHOLDER);
    if (accountStateRoot) {
      header.getRawDataBuilder().setAccountStateRoot(ROOT_PLACEHOLDER);
    }
    reserveSignature(header, xmss);
    rawSize = block.build().getSerializedSize();
    if (proof != null) {
      proof.reserveBlockFields(block);
      aggregateSize = block.build().getSerializedSize();
      remainingCovered = proof.transactionCount();
    }
  }

  static long signedSize(Block block, boolean xmss) {
    BlockHeader.Builder header = block.getBlockHeader().toBuilder();
    reserveSignature(header, xmss);
    return (long) block.getSerializedSize()
        - CodedOutputStream.computeMessageSize(Block.BLOCK_HEADER_FIELD_NUMBER,
            block.getBlockHeader())
        + CodedOutputStream.computeMessageSize(Block.BLOCK_HEADER_FIELD_NUMBER, header.build());
  }

  private static void reserveSignature(BlockHeader.Builder header, boolean xmss) {
    if (xmss) {
      header.setPqWitnessSignature(XMSS_PLACEHOLDER);
    } else {
      header.setWitnessSignature(LEGACY_PLACEHOLDER);
    }
  }

  Candidate candidate(Transaction tx) {
    int raw = CodedOutputStream.computeMessageSize(Block.TRANSACTIONS_FIELD_NUMBER, tx);
    boolean covered = proof != null && proof.coversRaw(tx)
        && !includedCovered.contains(tx.getRawData());
    int packed = covered ? CodedOutputStream.computeMessageSize(Block.TRANSACTIONS_FIELD_NUMBER,
        tx.toBuilder().clearPqSignatures().build()) : raw;
    return new Candidate(raw, packed, covered ? tx.getRawData() : null);
  }

  boolean fits(Candidate candidate) {
    if (aggregateOnly && proof != null) {
      return aggregateSize + candidate.packed <= ChainConstant.BLOCK_SIZE;
    }
    // Never depend on savings from a proof whose exact transaction set is not in the block.
    boolean completesProof = proof != null
        && remainingCovered == (candidate.covered == null ? 0 : 1);
    return rawSize + candidate.raw <= ChainConstant.BLOCK_SIZE
        || (completesProof && aggregateSize + candidate.packed <= ChainConstant.BLOCK_SIZE);
  }

  void add(Candidate candidate) {
    rawSize += candidate.raw;
    aggregateSize += candidate.packed;
    if (candidate.covered != null && includedCovered.add(candidate.covered)) {
      --remainingCovered;
    }
  }

  boolean hasCompleteProof() {
    return proof != null && remainingCovered == 0;
  }

  static final class Candidate {
    private final int raw;
    private final int packed;
    private final Transaction.raw covered;

    private Candidate(int raw, int packed, Transaction.raw covered) {
      this.raw = raw;
      this.packed = packed;
      this.covered = covered;
    }
  }
}
