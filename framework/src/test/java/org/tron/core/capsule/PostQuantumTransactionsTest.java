package org.tron.core.capsule;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;

import com.google.protobuf.ByteString;
import org.junit.Test;
import org.tron.common.crypto.PostQuantum;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.Key;
import org.tron.protos.Protocol.Permission;
import org.tron.protos.Protocol.Transaction;
import org.tron.protos.Protocol.Transaction.Contract;
import org.tron.protos.Protocol.Transaction.Contract.ContractType;

public class PostQuantumTransactionsTest {
  private static final ByteString PUBLIC_KEY = ByteString.copyFrom(new byte[32]);
  private static final ByteString SIGNATURE =
      ByteString.copyFrom(new byte[PostQuantum.SPHINCS_SIGNATURE_BYTES]);

  @Test
  public void rawAndAggregatedShareIdAndMeteringButNotStandaloneValidity() throws Exception {
    Transaction raw = transaction(PUBLIC_KEY);
    Transaction aggregated = raw.toBuilder().clearPqSignatures().build();
    PostQuantumTransactions.validateShape(raw, 1, 5, false);
    PostQuantumTransactions.validateShape(aggregated, 2, 5, true);
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumTransactions.validateShape(raw, 0, 5, false));
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumTransactions.validateShape(aggregated, 1, 5, true));
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumTransactions.validateShape(aggregated, 2, 5, false));
    assertEquals(new TransactionCapsule(raw).getTransactionId(),
        new TransactionCapsule(aggregated).getTransactionId());
    assertEquals(PostQuantumTransactions.logicalSize(raw),
        PostQuantumTransactions.logicalSize(aggregated));
    assertEquals(PostQuantumTransactions.signatureCount(raw),
        PostQuantumTransactions.signatureCount(aggregated));
    assertEquals(PostQuantumTransactions.sizeWithoutSignatures(raw),
        PostQuantumTransactions.sizeWithoutSignatures(aggregated));
  }

  @Test
  public void blockRequiresProofOnlyWhenThereAreAggregatedClaims() throws Exception {
    byte[] genesis = new byte[32];
    Transaction raw = transaction(PUBLIC_KEY);
    Block block = Block.newBuilder().addTransactions(raw).build();
    assertNull(PostQuantumBlockProof.verify(block, 1, 5, genesis));
    assertThrows(ValidateSignatureException.class, () -> PostQuantumBlockProof.verify(
        block.toBuilder().setPqProof(PUBLIC_KEY).build(), 2, 5, genesis));
    assertThrows(ValidateSignatureException.class, () -> PostQuantumBlockProof.verify(
        block.toBuilder().setTransactions(0, raw.toBuilder().clearPqSignatures()).build(),
        2, 5, genesis));
  }

  @Test
  public void blockChecksAggregateClaimLimitsBeforeVerifyingProof() {
    assertAggregateClaimLimit(PostQuantumTransactions.AGGREGATE_STAGE, 128);
    assertAggregateClaimLimit(PostQuantumTransactions.XMSS_STAGE, 128);
    assertAggregateClaimLimit(PostQuantumTransactions.AGGREGATE_ONLY_STAGE, 300);
    assertAggregateClaimLimit(PostQuantumTransactions.HIGH_CAPACITY_STAGE, 512);
  }

  private void assertAggregateClaimLimit(long stage, int limit) {
    byte[] genesis = new byte[32];
    Transaction raw = transaction(PUBLIC_KEY);
    Block.Builder block = Block.newBuilder();
    for (int i = 0; i <= limit; i++) {
      Transaction tx = raw.toBuilder().clearPqSignatures()
          .setRawData(raw.getRawData().toBuilder().setTimestamp(i)).build();
      block.addTransactions(tx);
    }
    Block overLimit = block.build();
    Block atLimit = block.removeTransactions(limit).build();
    assertEquals("Duplicate or too many aggregate claims",
        assertThrows(ValidateSignatureException.class,
            () -> PostQuantumBlockProof.verify(overLimit, stage, 5, genesis)).getMessage());
    // At the limit it must reach the proof check, which rejects the missing proof.
    assertEquals("Invalid post-quantum block proof",
        assertThrows(ValidateSignatureException.class,
            () -> PostQuantumBlockProof.verify(atLimit, stage, 5, genesis)).getMessage());
  }

  @Test
  public void rejectsDuplicateClaimsAndPreventsLegacyWeightForPqKey() {
    Transaction raw = transaction(PUBLIC_KEY);
    Transaction duplicate = raw.toBuilder().setRawData(
        raw.getRawData().toBuilder().addPqSigners(PUBLIC_KEY)).addPqSignatures(SIGNATURE).build();
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumTransactions.validateShape(duplicate, 1, 5, false));
    assertThrows(ValidateSignatureException.class, () -> PostQuantumTransactions.validateShape(
        raw.toBuilder().addSignature(SIGNATURE).build(), 1, 5, false));
    ByteString address = ByteString.copyFrom(new byte[21]);
    Key key = Key.newBuilder().setAddress(address).setWeight(2).build();
    Permission.Builder permissions = Permission.newBuilder().addKeys(key).setThreshold(2);
    assertEquals(2, TransactionCapsule.getWeight(permissions.build(), address.toByteArray()));
    assertEquals(0, TransactionCapsule.getWeight(permissions
        .setKeys(0, key.toBuilder().setLeanSphincsPublicKey(PUBLIC_KEY)).build(),
        address.toByteArray()));
    byte[] otherKey = new byte[32];
    otherKey[0] = 1;
    assertNotEquals(new TransactionCapsule(raw).getTransactionId(),
        new TransactionCapsule(transaction(ByteString.copyFrom(otherKey))).getTransactionId());
  }

  private static Transaction transaction(ByteString key) {
    return Transaction.newBuilder().setRawData(Transaction.raw.newBuilder()
        .addContract(Contract.newBuilder().setType(ContractType.TransferContract))
        .addPqSigners(key)).addPqSignatures(SIGNATURE).build();
  }
}
