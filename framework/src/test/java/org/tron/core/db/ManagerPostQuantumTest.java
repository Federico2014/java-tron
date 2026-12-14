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
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;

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
import org.tron.core.exception.ValidateSignatureException;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.protos.Protocol.Account;
import org.tron.protos.Protocol.Block;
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
          .getInstance().getNextPqWitnessKey());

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
      TransactionCapsule first = signedTransfer(key, publicKey, 1);
      assertThrows(ValidateSignatureException.class, () -> dbManager.pushTransaction(first));
      properties.enablePostQuantum();
      AccountCapsule witnessAccount = dbManager.getAccountStore().get(witness.getAddress());
      witnessAccount.setInstance(witnessAccount.getInstance().toBuilder()
          .setPqWitnessKey(PqWitnessKey.newBuilder()
              .setPublicKey(ByteString.copyFrom(xmss.publicKey())).setActivationSlot(1)).build());
      dbManager.getAccountStore().put(witness.getAddress(), witnessAccount);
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
        raw.addTransaction(signedTransfer(key, publicKey, i));
      }
      PostQuantumBlockProof.Prepared prepared = PostQuantumBlockProof.prepare(
          raw.getInstance().getTransactionsList(), genesis);
      assertNotNull(prepared);
      Block incomplete = raw.getInstance().toBuilder().removeTransactions(0).build();
      assertEquals(incomplete, prepared.apply(incomplete, genesis));
      assertPackingRequiresCompleteProof(raw.getInstance(), prepared);
      Block packed = prepared.apply(raw.getInstance(), genesis);
      assertFalse("fixture must be smaller than the RAW representation", packed.getPqProof()
          .isEmpty());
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
      aggregated.setMerkleRoot();
      aggregated.setPqWitnessSignature(xmss.sign(aggregated.pqSigningMessage(genesis),
          PostQuantumWitness.slot(aggregated.getTimeStamp(),
              chainBaseManager.getGenesisBlock().getTimeStamp())));
      dbManager.pushBlock(aggregated);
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

  private BlockCapsule nextBlock(long timestamp) {
    return new BlockCapsule(properties.getLatestBlockHeaderNumber() + 1,
        properties.getLatestBlockHeaderHash(), timestamp, witnessAddress);
  }

  private void assertPackingRequiresCompleteProof(Block batch,
      PostQuantumBlockProof.Prepared prepared) {
    Block empty = batch.toBuilder().clearTransactions().build();
    PostQuantumPackingBudget budget = new PostQuantumPackingBudget(empty, prepared, false, false);
    int last = batch.getTransactionsCount() - 1;
    for (int i = 0; i < last; i++) {
      PostQuantumPackingBudget.Candidate candidate = budget.candidate(batch.getTransactions(i));
      assertTrue(budget.fits(candidate));
      budget.add(candidate);
    }

    Block.Builder prefix = batch.toBuilder().removeTransactions(last);
    prefix.getBlockHeaderBuilder().getRawDataBuilder().setTxTrieRoot(
        ByteString.copyFrom(new byte[32]));
    int fillerBytes = (int) (BLOCK_SIZE - PostQuantumPackingBudget.signedSize(
        prefix.build(), false));
    // The data alone fills the RAW budget; the transaction's wire framing exceeds it.
    Transaction filler = Transaction.newBuilder().setRawData(
        Transaction.raw.newBuilder().setData(ByteString.copyFrom(new byte[fillerBytes])))
        .build();
    assertFalse(budget.hasCompleteProof());
    assertFalse(budget.fits(budget.candidate(filler)));

    // The last covered transaction releases the reserved savings for subsequent candidates.
    PostQuantumPackingBudget.Candidate finalClaim = budget.candidate(batch.getTransactions(last));
    assertTrue(budget.fits(finalClaim));
    budget.add(finalClaim);
    assertTrue(budget.hasCompleteProof());
    assertTrue(budget.fits(budget.candidate(filler)));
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

  private TransactionCapsule signedTransfer(SphincsSecretKey key, ByteString publicKey,
      long amount) {
    Transaction.Builder tx = transfer(amount).getInstance().toBuilder();
    tx.getRawDataBuilder().addPqSigners(publicKey);
    byte[] message = PostQuantumTransactions.signingMessage(
        chainBaseManager.getGenesisBlockId().getBytes(), new TransactionCapsule(tx.build()));
    tx.addPqSignatures(ByteString.copyFrom(key.sign(message)));
    return new TransactionCapsule(tx.build());
  }
}
