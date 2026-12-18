package org.tron.core.db;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.google.protobuf.ByteString;
import java.math.BigInteger;
import java.util.Collections;
import org.ethereum.leanpq.SphincsSecretKey;
import org.ethereum.leanpq.XmssSecretKey;
import org.junit.Test;
import org.tron.common.BaseMethodTest;
import org.tron.common.crypto.ECKey;
import org.tron.common.utils.ReflectUtils;
import org.tron.consensus.Consensus;
import org.tron.core.Wallet;
import org.tron.core.capsule.AccountCapsule;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.capsule.PostQuantumTransactions;
import org.tron.core.capsule.PostQuantumWitness;
import org.tron.core.capsule.TransactionCapsule;
import org.tron.core.capsule.WitnessCapsule;
import org.tron.core.config.Parameter.ForkBlockVersionEnum;
import org.tron.core.config.args.Args;
import org.tron.core.exception.ContractValidateException;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.protos.Protocol.Account;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.Permission;
import org.tron.protos.Protocol.PqWitnessKey;
import org.tron.protos.Protocol.Transaction;
import org.tron.protos.Protocol.Transaction.Contract.ContractType;
import org.tron.protos.contract.AccountContract.AccountPermissionUpdateContract;
import org.tron.protos.contract.BalanceContract.TransferContract;

public class ManagerPostQuantumTest extends BaseMethodTest {
  private final ECKey witness = ECKey.fromPrivate(BigInteger.ONE);
  private final ECKey owner = ECKey.fromPrivate(BigInteger.valueOf(2));
  private final ByteString witnessAddress = ByteString.copyFrom(witness.getAddress());
  private final ByteString ownerAddress = ByteString.copyFrom(owner.getAddress());
  private DynamicPropertiesStore properties;
  private BlockCapsule parent;

  @Override
  protected void beforeContext() {
    Args.getInstance().getGenesisBlock().setTimestamp("1700000000000");
  }

  @Override
  protected void afterInit() {
    dbManager.stopRePushThread();
    properties = dbManager.getDynamicPropertiesStore();
    properties.saveAllowMultiSign(0);
    properties.saveNextMaintenanceTime(Long.MAX_VALUE);
    Consensus consensus = mock(Consensus.class);
    when(consensus.validBlock(any())).thenReturn(true);
    when(consensus.applyBlock(any())).thenReturn(true);
    ReflectUtils.setFieldValue(dbManager, "consensus", consensus);
    dbManager.getAccountStore().put(witness.getAddress(), new AccountCapsule(
        Account.newBuilder().setAddress(witnessAddress).build()));
    dbManager.getWitnessStore().put(witnessAddress.toByteArray(),
        new WitnessCapsule(witnessAddress));
    dbManager.getWitnessScheduleStore().saveActiveWitnesses(
        Collections.singletonList(witnessAddress));
  }

  @Test
  public void xmssRegistrationUsesParentStateAndTurnsOffLegacyBlockSignatures() throws Exception {
    properties.saveAllowMultiSign(1);
    properties.statsByVersion(ForkBlockVersionEnum.VERSION_POST_QUANTUM.getValue(),
        new byte[]{1});
    long time = properties.getLatestBlockHeaderTimestamp() + 3_000;
    long genesisTime = chainBaseManager.getGenesisBlock().getTimeStamp();
    byte[] genesis = chainBaseManager.getGenesisBlockId().getBytes();
    AccountCapsule account = dbManager.getAccountStore().get(witnessAddress.toByteArray());
    account.setInstance(account.getInstance().toBuilder().setIsWitness(true)
        .setBalance(10_000_000_000L).build());
    dbManager.getAccountStore().put(witnessAddress.toByteArray(), account);
    parent = signedBlock(nextBlock(time));
    dbManager.pushBlock(parent);

    try (XmssSecretKey key = XmssSecretKey.fromSeed(new byte[32])) {
      long activationSlot = PostQuantumWitness.slot(time + 6_000, genesisTime);
      PqWitnessKey registration = PqWitnessKey.newBuilder()
          .setPublicKey(ByteString.copyFrom(key.publicKey()))
          .setVersion(1).setActivationSlot(activationSlot).build();
      byte[] pop = key.sign(PostQuantumWitness.possessionMessage(genesis, witnessAddress,
          registration), 0);
      AccountPermissionUpdateContract update = AccountPermissionUpdateContract.newBuilder()
          .setOwnerAddress(witnessAddress).setOwner(account.getPermissionById(0))
          .setWitness(AccountCapsule.createDefaultWitnessPermission(witnessAddress))
          .addActives(AccountCapsule.createDefaultActivePermission(witnessAddress, properties))
          .setPqWitnessKey(registration).setPqWitnessPossession(ByteString.copyFrom(pop)).build();
      TransactionCapsule tx = new TransactionCapsule(update,
          ContractType.AccountPermissionUpdateContract);
      tx.setReference(parent.getNum(), parent.getBlockId().getBytes());
      tx.setExpiration(time + 60_000);
      tx.sign(witness.getPrivKeyBytes());
      BlockCapsule registrationBlock = nextBlock(time + 3_000);
      registrationBlock.addTransaction(tx);
      dbManager.pushBlock(signedBlock(registrationBlock));
      assertTrue(chainBaseManager.getPqWitnessKeyStore().has(key.publicKey()));
      assertArrayEquals(new byte[]{1},
          chainBaseManager.getPqWitnessKeyStore().get(key.publicKey()).getData());
      assertEquals(registration, dbManager.getAccountStore().get(witnessAddress.toByteArray())
          .getInstance().getWitnessPermission().getNextXmssKey());

      AccountCapsule registered = dbManager.getAccountStore().get(witness.getAddress());
      assertFalse(registered.getInstance().hasNextPqWitnessKey());
      Permission original = registered.getPermissionById(1);
      AccountPermissionUpdateContract.Builder edit = update.toBuilder()
          .clearPqWitnessKey().clearPqWitnessPossession();
      edit.getWitnessBuilder().setNextXmssKey(registration.toBuilder().setVersion(2));
      assertThrows(ContractValidateException.class, () -> PostQuantumWitness.validateRegistration(
          chainBaseManager, registered, edit.build(), tx));
      registered.updatePermissions(update.getOwner(), update.getWitness(), update.getActivesList());
      assertEquals(original, registered.getPermissionById(1));
      assertTrue(PostQuantumWitness.activeKey(registered, activationSlot - 1)
          .getPublicKey().isEmpty());
      assertEquals(registration, PostQuantumWitness.activeKey(registered, activationSlot));

      properties.enablePostQuantum();
      BlockCapsule xmssBlock = nextBlock(time + 6_000);
      xmssBlock.setMerkleRoot();
      xmssBlock.setPqWitnessSignature(key.sign(
          xmssBlock.pqSigningMessage(genesis), activationSlot));
      assertThrows(ValidateSignatureException.class,
          () -> dbManager.pushBlock(signedBlock(nextBlock(time + 6_000))));
      assertTrue(dbManager.validateBlockSignature(xmssBlock));
      dbManager.pushBlock(xmssBlock);
      assertEquals(xmssBlock.getBlockId(), chainBaseManager.getHeadBlockId());
    }
  }

  @Test
  public void witnessEditMigratesBothKeysWithoutChangingTheirActivationSlots() {
    PqWitnessKey current = PqWitnessKey.newBuilder().setVersion(1).setActivationSlot(10)
        .setPublicKey(ByteString.copyFrom(new byte[32])).build();
    PqWitnessKey pending = current.toBuilder().setVersion(2).setActivationSlot(20).build();
    AccountCapsule sr = new AccountCapsule(Account.newBuilder().setAddress(witnessAddress)
        .setIsWitness(true).setPqWitnessKey(current).setNextPqWitnessKey(pending).build());
    assertEquals(current, PostQuantumWitness.activeKey(sr, 19));
    sr.updatePermissions(AccountCapsule.createDefaultOwnerPermission(witnessAddress),
        AccountCapsule.createDefaultWitnessPermission(ownerAddress), Collections.emptyList());
    assertFalse(sr.getInstance().hasPqWitnessKey());
    assertFalse(sr.getInstance().hasNextPqWitnessKey());
    assertEquals(current, sr.getPermissionById(1).getXmssKey());
    assertEquals(pending, sr.getPermissionById(1).getNextXmssKey());
    assertEquals(current, PostQuantumWitness.activeKey(sr, 19));
    assertEquals(pending, PostQuantumWitness.activeKey(sr, 20));
    assertArrayEquals(ownerAddress.toByteArray(), sr.getWitnessPermissionAddress());
  }

  @Test
  public void aggregatedBlockExecutesAndRecoversCachedRawTransactionOnReorg() throws Exception {
    long time = properties.getLatestBlockHeaderTimestamp() + 3_000;
    byte[] genesis = chainBaseManager.getGenesisBlockId().getBytes();
    try (SphincsSecretKey key = SphincsSecretKey.fromSeed(new byte[32]);
        XmssSecretKey xmss = XmssSecretKey.fromSeed(new byte[32])) {
      ByteString publicKey = ByteString.copyFrom(key.publicKey());
      Account.Builder account = Account.newBuilder().setAddress(ownerAddress)
          .setBalance(10_000_000_000L);
      account.setOwnerPermission(AccountCapsule.createDefaultOwnerPermission(ownerAddress));
      account.getOwnerPermissionBuilder().getKeysBuilder(0).setLeanSphincsPublicKey(publicKey);
      dbManager.getAccountStore().put(owner.getAddress(), new AccountCapsule(account.build()));

      parent = signedBlock(nextBlock(time));
      dbManager.pushBlock(parent);
      TransactionCapsule first = signedTransfer(key, 1);
      assertThrows(ValidateSignatureException.class, () -> dbManager.pushTransaction(first));
      properties.enablePostQuantum();
      AccountCapsule witnessAccount = dbManager.getAccountStore().get(witness.getAddress());
      witnessAccount.setInstance(witnessAccount.getInstance().toBuilder()
          .setWitnessPermission(AccountCapsule.createDefaultWitnessPermission(witnessAddress)
              .toBuilder().setXmssKey(PqWitnessKey.newBuilder()
                  .setPublicKey(ByteString.copyFrom(xmss.publicKey())).setActivationSlot(1)))
          .build());
      dbManager.getAccountStore().put(witness.getAddress(), witnessAccount);
      TransactionCapsule invalid = new TransactionCapsule(first.getInstance().toBuilder()
          .setPqSignatures(0, signedTransfer(key, 2).getInstance().getPqSignatures(0))
          .build());
      assertEquals(first.getMerkleHash(), invalid.getMerkleHash());
      assertThrows(ValidateSignatureException.class, () -> dbManager.pushTransaction(invalid));
      assertTrue(dbManager.pushTransaction(first));
      Wallet wallet = context.getBean(Wallet.class);
      assertEquals(1, wallet.getTransactionSignWeight(first.getInstance()).getCurrentWeight());
      assertEquals(Collections.singletonList(ownerAddress),
          wallet.getTransactionApprovedList(first.getInstance()).getApprovedListList());

      TransactionCapsule legacy = transfer(55);
      legacy.sign(owner.getPrivKeyBytes());
      assertThrows(ValidateSignatureException.class, () -> dbManager.pushTransaction(legacy));

      BlockCapsule raw = nextBlock(time + 3_000);
      raw.addTransaction(first);
      for (int i = 2; i <= 24; i++) {
        raw.addTransaction(signedTransfer(key, i));
      }
      raw.setMerkleRoot();
      Block committed = raw.getInstance();
      Block.Builder reordered = committed.toBuilder()
          .setTransactions(0, committed.getTransactions(1))
          .setTransactions(1, committed.getTransactions(0));
      assertThrows(ValidateSignatureException.class,
          () -> PostQuantumBlockProof.verify(reordered.build(), true, 5, genesis));
      Block.Builder changedKey = committed.toBuilder();
      changedKey.getTransactionsBuilder(0).getRawDataBuilder()
          .setPqSigners(0, ByteString.copyFrom(new byte[32]));
      assertThrows(ValidateSignatureException.class,
          () -> PostQuantumBlockProof.verify(changedKey.build(), true, 5, genesis));
      Block packed = PostQuantumBlockProof.archive(committed, 5, genesis);
      assertEquals(committed.getBlockHeader(), packed.getBlockHeader());
      assertEquals(new BlockCapsule(committed).calcMerkleRoot(),
          new BlockCapsule(packed).calcMerkleRoot());
      assertFalse(packed.getPqProof().isEmpty());
      assertNotNull(PostQuantumBlockProof.verify(packed, true, 5, genesis));
      byte[] foreignGenesis = genesis.clone();
      foreignGenesis[0] ^= 1;
      assertThrows(ValidateSignatureException.class,
          () -> PostQuantumBlockProof.verify(packed, true, 5, foreignGenesis));
      Block.Builder altered = packed.toBuilder();
      altered.getTransactionsBuilder(0).getRawDataBuilder().setFeeLimit(1);
      assertThrows(ValidateSignatureException.class,
          () -> PostQuantumBlockProof.verify(altered.build(), true, 5, genesis));

      BlockCapsule aggregated = new BlockCapsule(packed);
      aggregated.validateMerkleRoot();
      aggregated.setPqWitnessSignature(xmss.sign(aggregated.pqSigningMessage(genesis),
          PostQuantumWitness.slot(aggregated.getTimeStamp(),
              chainBaseManager.getGenesisBlock().getTimeStamp())));
      // Direct replay must check the signed root even if the entire PQ body is absent.
      BlockCapsule missingBody = new BlockCapsule(aggregated.getInstance().toBuilder()
          .clearTransactions().clearPqProof().build());
      assertTrue(dbManager.validateBlockSignature(missingBody));
      assertThrows(ValidateSignatureException.class, () -> dbManager.pushBlock(missingBody));
      assertEquals(parent.getBlockId(), chainBaseManager.getHeadBlockId());
      dbManager.pushBlock(aggregated);
      assertFalse(dbManager.getPqArchive().trackedBlocks().contains(aggregated.getBlockId()));
      assertEquals(aggregated.getBlockId(), chainBaseManager.getHeadBlockId());
      assertTrue(dbManager.getTransactionStore().has(first.getTransactionId().getBytes()));
      assertTrue(PostQuantumTransactions.isAggregated(dbManager.getTransactionStore()
          .get(first.getTransactionId().getBytes()).getInstance()));
      dbManager.eraseBlock();
      assertEquals(parent.getBlockId(), chainBaseManager.getHeadBlockId());
      assertEquals(1, dbManager.getPoppedTransactions().size());
      assertEquals(first.getTransactionId(),
          dbManager.getPoppedTransactions().get(0).getTransactionId());
      assertEquals(first.getInstance().getPqSignaturesList(),
          dbManager.getPoppedTransactions().get(0).getInstance().getPqSignaturesList());
    }
  }

  @Test
  public void fullPublicKeysAllowIndependentProofVerificationAcrossRotation() throws Exception {
    properties.saveAllowMultiSign(1);
    long time = properties.getLatestBlockHeaderTimestamp() + 3_000;
    byte[] genesis = chainBaseManager.getGenesisBlockId().getBytes();
    byte[] otherSeed = new byte[32];
    otherSeed[0] = 7;
    try (SphincsSecretKey old = SphincsSecretKey.fromSeed(new byte[32]);
        SphincsSecretKey next = SphincsSecretKey.fromSeed(otherSeed);
        XmssSecretKey xmss = XmssSecretKey.fromSeed(new byte[32])) {
      ByteString a = ByteString.copyFrom(old.publicKey());
      ByteString b = ByteString.copyFrom(next.publicKey());
      Account.Builder initial = Account.newBuilder().setAddress(ownerAddress)
          .setBalance(10_000_000_000L)
          .setOwnerPermission(AccountCapsule.createDefaultOwnerPermission(ownerAddress));
      initial.getOwnerPermissionBuilder().getKeysBuilder(0).setLeanSphincsPublicKey(a);
      dbManager.getAccountStore().put(owner.getAddress(), new AccountCapsule(initial.build()));
      parent = signedBlock(nextBlock(time));
      dbManager.pushBlock(parent);
      properties.enablePostQuantum();
      Permission witnessPermission = AccountCapsule.createDefaultWitnessPermission(witnessAddress)
          .toBuilder().setXmssKey(PqWitnessKey.newBuilder().setActivationSlot(1)
              .setPublicKey(ByteString.copyFrom(xmss.publicKey()))).build();
      AccountCapsule sr = dbManager.getAccountStore().get(witness.getAddress());
      sr.setInstance(sr.getInstance().toBuilder().setWitnessPermission(witnessPermission).build());
      dbManager.getAccountStore().put(witness.getAddress(), sr);

      AccountPermissionUpdateContract.Builder update = AccountPermissionUpdateContract.newBuilder()
          .setOwnerAddress(ownerAddress).setOwner(initial.getOwnerPermission())
          .addActives(AccountCapsule.createDefaultActivePermission(ownerAddress, properties));
      update.getOwnerBuilder().getKeysBuilder(0).setLeanSphincsPublicKey(b);
      update.getActivesBuilder(0).getKeysBuilder(0).setLeanSphincsPublicKey(b);
      TransactionCapsule change = new TransactionCapsule(update.build(),
          ContractType.AccountPermissionUpdateContract);
      change.setReference(parent.getNum(), parent.getBlockId().getBytes());
      change.setExpiration(time + 60_000);
      BlockCapsule committed = nextBlock(time + 3_000);
      committed.addTransaction(signedTransfer(old, 1));
      committed.addTransaction(signWithPublicKey(old, change));
      committed.addTransaction(signedTransfer(next, 2));
      committed.setMerkleRoot();
      committed.setPqWitnessSignature(xmss.sign(committed.pqSigningMessage(genesis),
          PostQuantumWitness.slot(committed.getTimeStamp(),
              chainBaseManager.getGenesisBlock().getTimeStamp())));
      dbManager.pushBlock(committed);
      assertTrue(dbManager.getPqArchive().trackedBlocks().contains(committed.getBlockId()));
      Account after = dbManager.getAccountStore().get(owner.getAddress()).getInstance();
      assertEquals(b, after.getOwnerPermission().getKeys(0).getLeanSphincsPublicKey());
      Block compact = PostQuantumBlockProof.archive(committed.getInstance(), 5, genesis);
      assertEquals(a, compact.getTransactions(0).getRawData().getPqSigners(0));
      assertEquals(a, compact.getTransactions(1).getRawData().getPqSigners(0));
      assertEquals(b, compact.getTransactions(2).getRawData().getPqSigners(0));
      BlockCapsule replay = new BlockCapsule(compact);
      replay.verifyPqProof(true, properties.getTotalSignNum(), genesis);
      assertNotNull(replay.getVerifiedPqProof());

      dbManager.eraseBlock();
      assertFalse(dbManager.getPqArchive().trackedBlocks().contains(committed.getBlockId()));
      dbManager.getPoppedTransactions().clear();
      assertEquals(a, dbManager.getAccountStore().get(owner.getAddress()).getPermissionById(0)
          .getKeys(0).getLeanSphincsPublicKey());
      // The proof covers B, but B is only authorized after the second transaction executes.
      assertThrows(ValidateSignatureException.class, () -> PostQuantumTransactions.validate(
          replay.getTransactions().get(2), dbManager.getAccountStore(), properties, genesis,
          replay.getVerifiedPqProof()));
      dbManager.pushBlock(replay);
      assertEquals(committed.getBlockId(), replay.getBlockId());
      assertEquals(after, dbManager.getAccountStore().get(owner.getAddress()).getInstance());
    }
  }

  private BlockCapsule nextBlock(long timestamp) {
    return new BlockCapsule(properties.getLatestBlockHeaderNumber() + 1,
        properties.getLatestBlockHeaderHash(), timestamp, witnessAddress);
  }

  private BlockCapsule signedBlock(BlockCapsule block) {
    block.setMerkleRoot();
    block.sign(witness.getPrivKeyBytes());
    return block;
  }

  private TransactionCapsule transfer(long amount) {
    TransferContract transfer = TransferContract.newBuilder().setOwnerAddress(ownerAddress)
        .setToAddress(witnessAddress).setAmount(amount).build();
    TransactionCapsule tx = new TransactionCapsule(transfer, ContractType.TransferContract);
    tx.setReference(parent.getNum(), parent.getBlockId().getBytes());
    tx.setTimestamp(parent.getTimeStamp());
    tx.setExpiration(parent.getTimeStamp() + 60_000);
    return tx;
  }

  private TransactionCapsule signedTransfer(SphincsSecretKey key, long amount) {
    return signWithPublicKey(key, transfer(amount));
  }

  private TransactionCapsule signWithPublicKey(SphincsSecretKey key, TransactionCapsule unsigned) {
    Transaction.Builder tx = unsigned.getInstance().toBuilder();
    tx.getRawDataBuilder().addPqSigners(ByteString.copyFrom(key.publicKey()));
    byte[] message = PostQuantumTransactions.signingMessage(
        chainBaseManager.getGenesisBlockId().getBytes(), new TransactionCapsule(tx.build()));
    tx.addPqSignatures(ByteString.copyFrom(key.sign(message)));
    return new TransactionCapsule(tx.build());
  }
}
