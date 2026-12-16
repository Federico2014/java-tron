package org.tron.core.db;

import com.google.protobuf.ByteString;
import com.google.protobuf.CodedOutputStream;
import lombok.Value;
import org.tron.common.crypto.PostQuantum;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.capsule.PostQuantumTransactions;
import org.tron.core.config.Parameter.ChainConstant;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.BlockHeader;
import org.tron.protos.Protocol.Transaction;

/** Charge the same logical RAW witness on live blocks and proof-only replay. */
final class PostQuantumPackingBudget {
  static final int MAX_WITNESS_BYTES = 4_000_000;
  private static final ByteString ROOT = ByteString.copyFrom(new byte[32]);
  private static final ByteString XMSS = ByteString.copyFrom(
      new byte[PostQuantum.XMSS_SIGNATURE_BYTES]);
  private final boolean localOnly;
  private long bodyBytes;
  private long witnessBytes;
  private int claims;

  PostQuantumPackingBudget(Block emptyBlock, boolean accountStateRoot, boolean localOnly) {
    this.localOnly = localOnly;
    Block.Builder reserved = emptyBlock.toBuilder();
    BlockHeader.Builder header = reserved.getBlockHeaderBuilder().setPqWitnessSignature(XMSS);
    header.getRawDataBuilder().setTxTrieRoot(ROOT).setPqClaimsHash(ROOT);
    if (accountStateRoot) {
      header.getRawDataBuilder().setAccountStateRoot(ROOT);
    }
    bodyBytes = reserved.build().getSerializedSize();
  }

  @Value
  static class Candidate {
    long body;
    long witness;
    int claims;
  }

  // Include the repeated transaction field's length prefix, which can change at varint boundaries.
  static Candidate candidate(Transaction tx) {
    int count = tx.getRawData().getPqSignersCount();
    int body = tx.getPqSignaturesCount() == 0 ? tx.getSerializedSize()
        : tx.toBuilder().clearPqSignatures().build().getSerializedSize();
    int raw = (int) PostQuantumTransactions.logicalSize(tx);
    long framedBody = framed(body);
    return new Candidate(framedBody, framed(raw) - framedBody, count);
  }

  private static long framed(int bytes) {
    return (long) CodedOutputStream.computeTagSize(Block.TRANSACTIONS_FIELD_NUMBER)
        + CodedOutputStream.computeUInt32SizeNoTag(bytes) + bytes;
  }

  boolean fits(Candidate candidate) {
    // The demo keeps the existing P2P decoder limit. Only the isolated node can produce
    // a larger RAW encoding until peers support separate witness messages.
    long combined = bodyBytes + candidate.body + witnessBytes + candidate.witness;
    return (localOnly || combined <= ChainConstant.BLOCK_SIZE)
        && bodyBytes + candidate.body <= ChainConstant.BLOCK_SIZE
        && witnessBytes + candidate.witness <= MAX_WITNESS_BYTES
        && candidate.claims <= PostQuantumBlockProof.MAX_CLAIMS - claims;
  }

  void add(Candidate candidate) {
    bodyBytes += candidate.body;
    witnessBytes += candidate.witness;
    claims += candidate.claims;
  }

  static boolean fitsBeforeSigning(Block block) {
    Block.Builder signed = block.toBuilder();
    signed.getBlockHeaderBuilder().setPqWitnessSignature(XMSS);
    return fitsBlock(signed.build());
  }

  static boolean fitsBlock(Block block) {
    long body = block.toBuilder().clearPqProof().clearTransactions().build().getSerializedSize();
    long witness = 0;
    int count = 0;
    for (Transaction tx : block.getTransactionsList()) {
      if (tx.getRawData().getPqSignersCount() > PostQuantumBlockProof.MAX_CLAIMS - count) {
        return false;
      }
      Candidate size = candidate(tx);
      body += size.body;
      witness += size.witness;
      count += size.claims;
    }
    return body <= ChainConstant.BLOCK_SIZE && witness <= MAX_WITNESS_BYTES;
  }
}
