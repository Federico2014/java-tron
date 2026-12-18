package org.tron.core.capsule;

import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.tron.common.crypto.PostQuantum;
import org.tron.common.crypto.PostQuantum.Claim;
import org.tron.core.exception.BadBlockException;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.Transaction;

/** The signed transaction root binds the keys and transaction order across both encodings. */
public final class PostQuantumBlockProof {
  public static final int MAX_CLAIMS = 4_096;
  public static final int MAX_PROOF_BYTES = 512 * 1024;
  private final Set<Transaction.raw> covered;

  private PostQuantumBlockProof(Set<Transaction.raw> covered) {
    this.covered = covered;
  }

  boolean covers(Transaction tx) {
    return PostQuantumTransactions.isAggregated(tx) && covered.contains(tx.getRawData());
  }

  public static boolean hasClaims(Block block) {
    return block.getTransactionsList().stream()
        .anyMatch(tx -> tx.getRawData().getPqSignersCount() > 0);
  }

  public static PostQuantumBlockProof verify(Block block, boolean enabled, long maxSigners,
      byte[] genesis) throws ValidateSignatureException {
    return verify(new BlockCapsule(block), enabled, maxSigners, genesis);
  }

  // A null result never authorizes a transaction. Manager verifies RAW signatures individually
  // against the permissions in effect at each position, including for locally produced blocks.
  static PostQuantumBlockProof verify(BlockCapsule capsule, boolean enabled, long maxSigners,
      byte[] genesis) throws ValidateSignatureException {
    Block block = capsule.getInstance();
    Set<Transaction.raw> covered = new HashSet<>();
    int count = 0;
    boolean raw = false;
    boolean stripped = false;
    for (Transaction tx : block.getTransactionsList()) {
      PostQuantumTransactions.validateShape(tx, enabled, maxSigners, true);
      int signers = tx.getRawData().getPqSignersCount();
      if (signers == 0) {
        continue;
      }
      if (!covered.add(tx.getRawData()) || signers > MAX_CLAIMS - count) {
        throw new ValidateSignatureException("Duplicate or too many aggregate claims");
      }
      count += signers;
      raw |= tx.getPqSignaturesCount() != 0;
      stripped |= PostQuantumTransactions.isAggregated(tx);
    }
    ByteString proof = block.getPqProof();
    boolean hasProof = !proof.isEmpty();
    if (stripped != hasProof || (raw && stripped) || proof.size() > MAX_PROOF_BYTES) {
      throw new ValidateSignatureException("Invalid post-quantum block proof");
    }
    if (enabled) {
      try {
        capsule.validateMerkleRoot();
      } catch (BadBlockException e) {
        throw new ValidateSignatureException(e.getMessage());
      }
    }
    if (proof.isEmpty()) {
      return null;
    }
    List<Claim> claims = new ArrayList<>(count);
    for (Transaction tx : block.getTransactionsList()) {
      appendClaims(tx, genesis, claims);
    }
    if (!PostQuantum.verifyAggregate(proof.toByteArray(), claims)) {
      throw new ValidateSignatureException("Invalid post-quantum block proof");
    }
    return new PostQuantumBlockProof(covered);
  }

  /** Only called on an immutable, already executed RAW block. Never re-sign its header. */
  public static Block archive(Block block, long maxSigners, byte[] genesis)
      throws ValidateSignatureException {
    if (!block.getPqProof().isEmpty() || !hasClaims(block)) {
      throw new ValidateSignatureException("Expected a committed RAW block");
    }
    verify(block, true, maxSigners, genesis);
    List<Claim> claims = new ArrayList<>();
    List<byte[]> signatures = new ArrayList<>();
    for (Transaction tx : block.getTransactionsList()) {
      if (tx.getPqSignaturesCount() > 0) {
        appendClaims(tx, genesis, claims);
        tx.getPqSignaturesList().forEach(sig -> signatures.add(sig.toByteArray()));
      }
    }
    ByteString proof = ByteString.copyFrom(PostQuantum.aggregateRecursively(claims, signatures));
    return attachProof(block, proof, maxSigners, genesis);
  }

  /** Bind a local or remote proof to the ordered claims in our own committed snapshot. */
  public static Block attachProof(Block block, ByteString proof, long maxSigners, byte[] genesis)
      throws ValidateSignatureException {
    if (proof.isEmpty() || proof.size() > MAX_PROOF_BYTES || !block.getPqProof().isEmpty()) {
      throw new ValidateSignatureException("Invalid PQ proof or source block");
    }
    Block archived = withoutSignatures(block).toBuilder().setPqProof(proof).build();
    if (verify(archived, true, maxSigners, genesis) == null) {
      throw new ValidateSignatureException("Missing PQ claims");
    }
    return archived;
  }

  /** Preserve transaction results, legacy signatures, header and ordering on both paths. */
  public static Block withoutSignatures(Block block) {
    Block.Builder result = block.toBuilder();
    for (int i = 0; i < block.getTransactionsCount(); i++) {
      Transaction tx = block.getTransactions(i);
      if (tx.getPqSignaturesCount() > 0) {
        result.setTransactions(i, tx.toBuilder().clearPqSignatures());
      }
    }
    return result.build();
  }

  private static void appendClaims(Transaction tx, byte[] genesis, List<Claim> claims) {
    if (tx.getRawData().getPqSignersCount() == 0) {
      return;
    }
    byte[] message = PostQuantumTransactions.signingMessage(genesis, new TransactionCapsule(tx));
    for (ByteString key : tx.getRawData().getPqSignersList()) {
      claims.add(new Claim(key.toByteArray(), message));
    }
  }
}
