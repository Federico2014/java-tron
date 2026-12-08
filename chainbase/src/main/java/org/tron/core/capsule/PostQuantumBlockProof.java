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

public final class PostQuantumBlockProof {
  public static final int MAX_CLAIMS = 128;
  public static final int MAX_AGGREGATE_ONLY_CLAIMS = 300;
  public static final int MAX_HIGH_CAPACITY_CLAIMS = 512;
  public static final int MAX_PROOF_BYTES = 512 * 1024;
  private final Set<Transaction.raw> covered;

  private PostQuantumBlockProof(Set<Transaction.raw> covered) {
    this.covered = covered;
  }

  boolean covers(Transaction tx) {
    return PostQuantumTransactions.isAggregated(tx) && covered.contains(tx.getRawData());
  }

  public static int maxClaims(long stage) {
    if (stage >= PostQuantumTransactions.HIGH_CAPACITY_STAGE) {
      return MAX_HIGH_CAPACITY_CLAIMS;
    }
    return stage >= PostQuantumTransactions.AGGREGATE_ONLY_STAGE
        ? MAX_AGGREGATE_ONLY_CLAIMS : MAX_CLAIMS;
  }

  public static PostQuantumBlockProof verify(Block block, long stage, long maxSigners,
      byte[] genesis) throws ValidateSignatureException {
    Set<Transaction.raw> covered = new HashSet<>();
    List<Claim> claims = new ArrayList<>();
    int maxClaims = maxClaims(stage);
    for (Transaction tx : block.getTransactionsList()) {
      PostQuantumTransactions.validateShape(tx, stage, maxSigners, true);
      if (stage >= PostQuantumTransactions.AGGREGATE_ONLY_STAGE
          && tx.getPqSignaturesCount() != 0) {
        throw new ValidateSignatureException("Block must aggregate leanSPHINCS signatures");
      }
      if (PostQuantumTransactions.isAggregated(tx)) {
        if (!covered.add(tx.getRawData())
            || tx.getRawData().getPqSignersCount() > maxClaims - claims.size()) {
          throw new ValidateSignatureException("Duplicate or too many aggregate claims");
        }
        claims.addAll(claims(tx, genesis));
      }
    }
    BlockHeader.raw header = block.getBlockHeader().getRawData();
    ByteString proof = block.getPqProof();
    if (claims.isEmpty()) {
      if (!proof.isEmpty() || !header.getPqProofHash().isEmpty()
          || !header.getPqClaimsHash().isEmpty()) {
        throw new ValidateSignatureException("Unexpected post-quantum proof or commitment");
      }
      return null;
    }
    if (proof.isEmpty() || proof.size() > MAX_PROOF_BYTES
        || !header.getPqProofHash().equals(proofHash(proof))
        || !header.getPqClaimsHash().equals(claimsHash(genesis, claims))
        || !PostQuantum.verifyAggregate(proof.toByteArray(), claims)) {
      throw new ValidateSignatureException("Invalid post-quantum block proof");
    }
    return new PostQuantumBlockProof(covered);
  }

  public static Prepared prepare(List<Transaction> transactions, byte[] genesis) {
    return prepare(transactions, genesis, PostQuantumTransactions.AGGREGATE_STAGE);
  }

  public static Prepared prepare(List<Transaction> transactions, byte[] genesis, long stage) {
    List<Claim> claims = new ArrayList<>();
    List<byte[]> signatures = new ArrayList<>();
    Set<Transaction.raw> selected = new HashSet<>();
    int maxClaims = maxClaims(stage);
    for (Transaction tx : transactions) {
      int count = tx.getPqSignaturesCount();
      if (count == 0 || count > maxClaims - claims.size() || !selected.add(tx.getRawData())) {
        continue;
      }
      claims.addAll(claims(tx, genesis));
      tx.getPqSignaturesList().forEach(sig -> signatures.add(sig.toByteArray()));
    }
    if (claims.isEmpty()) {
      return null;
    }
    boolean required = stage >= PostQuantumTransactions.AGGREGATE_ONLY_STAGE;
    ByteString proof = ByteString.copyFrom(required
        ? PostQuantum.aggregateRecursively(claims, signatures)
        : PostQuantum.aggregate(claims, signatures));
    if (proof.isEmpty() || proof.size() > MAX_PROOF_BYTES
        || (!required && proof.size() + 80
            >= (long) signatures.size() * PostQuantum.SPHINCS_SIGNATURE_BYTES)
        || (required && !PostQuantum.verifyAggregate(proof.toByteArray(), claims))) {
      return null;
    }
    return new Prepared(proof, selected, claims.size(), required);
  }

  public static final class Prepared {
    private static final ByteString COMMITMENT_PLACEHOLDER = ByteString.copyFrom(new byte[32]);

    private final ByteString proof;
    private final Set<Transaction.raw> selected;
    private final int claimCount;
    private final boolean required;

    private Prepared(ByteString proof, Set<Transaction.raw> selected, int claimCount,
        boolean required) {
      this.proof = proof;
      this.selected = selected;
      this.claimCount = claimCount;
      this.required = required;
    }

    public boolean coversRaw(Transaction tx) {
      return tx.getPqSignaturesCount() != 0 && covers(tx);
    }

    public boolean covers(Transaction tx) {
      return selected.contains(tx.getRawData());
    }

    public boolean isForStage(long stage) {
      return required == (stage >= PostQuantumTransactions.AGGREGATE_ONLY_STAGE)
          && claimCount <= maxClaims(stage);
    }

    public boolean expiresBy(long timestamp) {
      return selected.stream().anyMatch(tx -> tx.getExpiration() <= timestamp);
    }

    public int transactionCount() {
      return selected.size();
    }

    public void reserveBlockFields(Block.Builder block) {
      block.setPqProof(proof);
      block.getBlockHeaderBuilder().getRawDataBuilder()
          .setPqProofHash(COMMITMENT_PLACEHOLDER).setPqClaimsHash(COMMITMENT_PLACEHOLDER);
    }

    public Block apply(Block block, byte[] genesis) {
      List<Claim> claims = new ArrayList<>();
      Set<Transaction.raw> remaining = new HashSet<>(selected);
      Block.Builder result = block.toBuilder();
      for (int i = 0; i < block.getTransactionsCount(); i++) {
        Transaction tx = block.getTransactions(i);
        if (coversRaw(tx) && remaining.remove(tx.getRawData())) {
          claims.addAll(claims(tx, genesis));
          result.setTransactions(i, tx.toBuilder().clearPqSignatures());
        }
      }
      if (!remaining.isEmpty()) {
        return block;
      }
      result.setPqProof(proof);
      result.getBlockHeaderBuilder().getRawDataBuilder()
          .setPqProofHash(proofHash(proof)).setPqClaimsHash(claimsHash(genesis, claims));
      Block aggregated = result.build();
      return required || aggregated.getSerializedSize() < block.getSerializedSize()
          ? aggregated : block;
    }
  }

  private static List<Claim> claims(Transaction tx, byte[] genesis) {
    byte[] message = PostQuantumTransactions.signingMessage(genesis, new TransactionCapsule(tx));
    List<Claim> result = new ArrayList<>(tx.getRawData().getPqSignersCount());
    for (ByteString key : tx.getRawData().getPqSignersList()) {
      result.add(new Claim(key.toByteArray(), message));
    }
    return result;
  }

  private static ByteString proofHash(ByteString proof) {
    return ByteString.copyFrom(PostQuantum.digest("sphincs-proof", proof.toByteArray()));
  }

  private static ByteString claimsHash(byte[] genesis, List<Claim> claims) {
    ByteArrayOutputStream data = new ByteArrayOutputStream(
        claims.size() * 2 * PostQuantum.PUBLIC_KEY_BYTES);
    for (Claim claim : claims) {
      data.write(claim.getKey(), 0, claim.getKey().length);
      data.write(claim.getMessage(), 0, claim.getMessage().length);
    }
    return ByteString.copyFrom(PostQuantum.digest("sphincs-claims", genesis, data.toByteArray()));
  }
}
