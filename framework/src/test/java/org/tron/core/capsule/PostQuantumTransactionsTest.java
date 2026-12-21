package org.tron.core.capsule;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.ethereum.leanpq.SphincsSecretKey;
import org.junit.Test;
import org.tron.common.crypto.PostQuantum;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.core.store.DynamicPropertiesStore;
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
    PostQuantumTransactions.validateShape(raw, true, 5, false);
    PostQuantumTransactions.validateShape(aggregated, true, 5, true);
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumTransactions.validateShape(raw, false, 5, false));
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumTransactions.validateShape(aggregated, false, 5, true));
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumTransactions.validateShape(aggregated, true, 5, false));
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
    BlockCapsule empty = new BlockCapsule(Block.getDefaultInstance());
    empty.setMerkleRoot();
    assertNull(PostQuantumBlockProof.verify(empty.getInstance(), true, 5, genesis));
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumBlockProof.archive(empty.getInstance(), 5, genesis));
    BlockCapsule withRoot = new BlockCapsule(block);
    withRoot.setMerkleRoot();
    assertNull(PostQuantumBlockProof.verify(withRoot.getInstance(), true, 5, genesis));
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumBlockProof.verify(block, true, 5, genesis));
    assertThrows(ValidateSignatureException.class, () -> PostQuantumBlockProof.verify(
        empty.getInstance().toBuilder().setPqProof(PUBLIC_KEY).build(), true, 5, genesis));
    assertThrows(ValidateSignatureException.class, () -> PostQuantumBlockProof.verify(
        withRoot.getInstance().toBuilder()
            .setTransactions(0, raw.toBuilder().clearPqSignatures()).build(),
        true, 5, genesis));
  }

  @Test
  public void pqVerificationReusesOnlyTheValidatedBlock() throws Exception {
    BlockCapsule raw = new BlockCapsule(Block.newBuilder()
        .addTransactions(transaction(PUBLIC_KEY)).build());
    raw.setMerkleRoot();
    BlockCapsule received = spy(raw);
    received.validateMerkleRoot();
    received.verifyPqProof(true, 5, new byte[32]);
    verify(received).calcMerkleRoot();

    received.addTransaction(new TransactionCapsule(Transaction.getDefaultInstance()));
    assertThrows(ValidateSignatureException.class,
        () -> received.verifyPqProof(true, 5, new byte[32]));
  }

  @Test
  public void blockChecksAggregateClaimLimitsBeforeVerifyingProof() {
    int limit = PostQuantumBlockProof.MAX_CLAIMS;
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
            () -> PostQuantumBlockProof.verify(overLimit, true, 5, genesis)).getMessage());
    // At the limit it must reach the proof check, which rejects the missing proof.
    assertEquals("Invalid post-quantum block proof",
        assertThrows(ValidateSignatureException.class,
            () -> PostQuantumBlockProof.verify(atLimit, true, 5, genesis)).getMessage());
  }

  @Test
  public void rejectsDuplicateClaimsAndPreventsLegacyWeightForPqKey() {
    Transaction raw = transaction(PUBLIC_KEY);
    Transaction duplicate = raw.toBuilder().setRawData(
        raw.getRawData().toBuilder().addPqSigners(PUBLIC_KEY)).addPqSignatures(SIGNATURE).build();
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumTransactions.validateShape(duplicate, true, 5, false));
    assertThrows(ValidateSignatureException.class, () -> PostQuantumTransactions.validateShape(
        raw.toBuilder().addSignature(SIGNATURE).build(), true, 5, false));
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

  @Test
  public void publicKeysKeepTheirWeightsAcrossPermissionReordering() throws Exception {
    DynamicPropertiesStore properties = mock(DynamicPropertiesStore.class);
    when(properties.allowPostQuantum()).thenReturn(true);
    when(properties.getTotalSignNum()).thenReturn(5);
    byte[] genesis = new byte[32];
    byte[] seed = new byte[32];
    seed[0] = 1;
    try (SphincsSecretKey first = SphincsSecretKey.fromSeed(new byte[32]);
        SphincsSecretKey third = SphincsSecretKey.fromSeed(seed)) {
      Key a = Key.newBuilder().setWeight(1).setAddress(ByteString.copyFromUtf8("a"))
          .setLeanSphincsPublicKey(ByteString.copyFrom(first.publicKey())).build();
      Key b = Key.newBuilder().setWeight(9).setAddress(ByteString.copyFromUtf8("b"))
          .setLeanSphincsPublicKey(PUBLIC_KEY).build();
      Key c = Key.newBuilder().setWeight(2).setAddress(ByteString.copyFromUtf8("c"))
          .setLeanSphincsPublicKey(ByteString.copyFrom(third.publicKey())).build();
      Permission permission = Permission.newBuilder().setThreshold(3)
          .addKeys(a).addKeys(b).addKeys(c).build();
      boolean aFirst = ByteString.unsignedLexicographicalComparator()
          .compare(a.getLeanSphincsPublicKey(), c.getLeanSphincsPublicKey()) < 0;
      Key low = aFirst ? a : c;
      Key high = aFirst ? c : a;
      Transaction.Builder tx = transaction(low.getLeanSphincsPublicKey()).toBuilder()
          .clearPqSignatures();
      tx.getRawDataBuilder().addPqSigners(high.getLeanSphincsPublicKey());
      byte[] message = PostQuantumTransactions.signingMessage(genesis,
          new TransactionCapsule(tx.build()));
      ByteString sigA = ByteString.copyFrom(first.sign(message));
      ByteString sigC = ByteString.copyFrom(third.sign(message));
      tx.addPqSignatures(aFirst ? sigA : sigC).addPqSignatures(aFirst ? sigC : sigA);
      TransactionCapsule signed = new TransactionCapsule(tx.build());
      List<ByteString> approved = new ArrayList<>();
      assertEquals(3, PostQuantumTransactions.rawWeight(signed, permission, genesis,
          properties, approved));
      assertEquals(Arrays.asList(low.getAddress(), high.getAddress()), approved);
      Permission reordered = permission.toBuilder().clearKeys().addKeys(c).addKeys(b)
          .addKeys(a).build();
      assertEquals(3, PostQuantumTransactions.rawWeight(signed, reordered, genesis,
          properties, null));
      Permission revoked = permission.toBuilder().removeKeys(0).build();
      assertThrows(ValidateSignatureException.class, () -> PostQuantumTransactions.rawWeight(
          signed, revoked, genesis, properties, null));
      tx.setPqSignatures(0, aFirst ? sigC : sigA).setPqSignatures(1, aFirst ? sigA : sigC);
      assertThrows(ValidateSignatureException.class, () -> PostQuantumTransactions.rawWeight(
          new TransactionCapsule(tx.build()), permission, genesis, properties, null));
      tx.getRawDataBuilder().setPqSigners(0, high.getLeanSphincsPublicKey())
          .setPqSigners(1, low.getLeanSphincsPublicKey());
      assertThrows(ValidateSignatureException.class,
          () -> PostQuantumTransactions.validateShape(tx.build(), true, 5, false));
    }
  }

  private static Transaction transaction(ByteString key) {
    return Transaction.newBuilder().setRawData(Transaction.raw.newBuilder()
        .addContract(Contract.newBuilder().setType(ContractType.TransferContract))
        .addPqSigners(key)).addPqSignatures(SIGNATURE).build();
  }
}
