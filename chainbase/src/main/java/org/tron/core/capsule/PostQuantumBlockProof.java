package org.tron.core.capsule;

import com.google.protobuf.ByteString;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.tron.common.crypto.PostQuantum;
import org.tron.common.crypto.PostQuantum.Claim;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.BlockHeader;
import org.tron.protos.Protocol.Transaction;

/** The signed header commits to ordered claims, independently of their witness encoding. */
public final class PostQuantumBlockProof {
  public static final int MAX_CLAIMS = 512;
  public static final int MAX_PROOF_BYTES = 512 * 1024;
  private final Set<Transaction.raw> covered;

  private PostQuantumBlockProof(Set<Transaction.raw> covered) {
    this.covered = covered;
  }

  boolean covers(Transaction tx) {
    return PostQuantumTransactions.isAggregated(tx) && covered.contains(tx.getRawData());
  }

  // A null result never authorizes a transaction. Manager verifies RAW signatures individually
  // against the permissions in effect at each position, including for locally produced blocks.
  public static PostQuantumBlockProof verify(Block block, boolean enabled, long maxSigners,
      byte[] genesis) throws ValidateSignatureException {
    Set<Transaction.raw> covered = new HashSet<>();
    List<Claim> claims = new ArrayList<>();
    boolean raw = false;
    boolean stripped = false;
    for (Transaction tx : block.getTransactionsList()) {
      PostQuantumTransactions.validateShape(tx, enabled, maxSigners, true);
      if (PostQuantumTransactions.hasFields(tx)) {
        if (!covered.add(tx.getRawData())
            || tx.getRawData().getPqSignersCount() > MAX_CLAIMS - claims.size()) {
          throw new ValidateSignatureException("Duplicate or too many aggregate claims");
        }
        raw |= tx.getPqSignaturesCount() != 0;
        stripped |= PostQuantumTransactions.isAggregated(tx);
        appendClaims(tx, genesis, claims);
      }
    }
    BlockHeader.raw header = block.getBlockHeader().getRawData();
    ByteString proof = block.getPqProof();
    boolean hasProof = !proof.isEmpty();
    if (!header.getPqProofHash().isEmpty()
        || !header.getPqClaimsHash().equals(claimsHash(genesis, claims))
        || stripped != hasProof || (raw && stripped)
        || proof.size() > MAX_PROOF_BYTES) {
      throw new ValidateSignatureException("Invalid post-quantum block proof");
    }
    if (!stripped) {
      return null;
    }
    if (!PostQuantum.verifyAggregate(proof.toByteArray(), claims)) {
      throw new ValidateSignatureException("Invalid post-quantum block proof");
    }
    return new PostQuantumBlockProof(covered);
  }

  public static Block commitClaims(Block block, byte[] genesis) {
    List<Claim> claims = new ArrayList<>();
    for (Transaction tx : block.getTransactionsList()) {
      appendClaims(tx, genesis, claims);
    }
    Block.Builder result = block.toBuilder();
    result.getBlockHeaderBuilder().getRawDataBuilder().setPqClaimsHash(claimsHash(genesis, claims));
    return result.build();
  }

  /** Only called on an immutable, already executed RAW block. Never re-sign its header. */
  public static Block archive(Block block, long maxSigners, byte[] genesis)
      throws ValidateSignatureException {
    if (!block.getPqProof().isEmpty() || block.getBlockHeader().getRawData()
        .getPqClaimsHash().isEmpty()) {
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
    Block.Builder result = block.toBuilder().setPqProof(proof);
    for (int i = 0; i < block.getTransactionsCount(); i++) {
      Transaction tx = block.getTransactions(i);
      if (tx.getPqSignaturesCount() > 0) {
        result.setTransactions(i, tx.toBuilder().clearPqSignatures());
      }
    }
    Block archived = result.build();
    if (verify(archived, true, maxSigners, genesis) == null) {
      throw new ValidateSignatureException("Missing PQ claims");
    }
    return archived;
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

  private static ByteString claimsHash(byte[] genesis, List<Claim> claims) {
    if (claims.isEmpty()) {
      return ByteString.EMPTY;
    }
    ByteArrayOutputStream data = new ByteArrayOutputStream(
        claims.size() * 2 * PostQuantum.PUBLIC_KEY_BYTES);
    for (Claim claim : claims) {
      data.write(claim.getKey(), 0, claim.getKey().length);
      data.write(claim.getMessage(), 0, claim.getMessage().length);
    }
    return ByteString.copyFrom(PostQuantum.digest("sphincs-claims", genesis, data.toByteArray()));
  }
}
