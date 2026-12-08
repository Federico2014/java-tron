package org.tron.core.db;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_PRODUCED_INTERVAL;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;

import com.google.protobuf.ByteString;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import org.bouncycastle.util.encoders.Hex;
import org.ethereum.leanpq.SphincsSecretKey;
import org.ethereum.leanpq.XmssSecretKey;
import org.junit.Test;
import org.tron.api.GrpcAPI.Return;
import org.tron.common.BaseMethodTest;
import org.tron.common.crypto.ECKey;
import org.tron.common.crypto.PostQuantum;
import org.tron.common.utils.ReflectUtils;
import org.tron.common.utils.Sha256Hash;
import org.tron.consensus.base.Param;
import org.tron.consensus.base.Param.Miner;
import org.tron.consensus.dpos.DposSlot;
import org.tron.core.Wallet;
import org.tron.core.capsule.AccountCapsule;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.capsule.PostQuantumTransactions;
import org.tron.core.capsule.PostQuantumWitness;
import org.tron.core.capsule.TransactionCapsule;
import org.tron.core.capsule.WitnessCapsule;
import org.tron.core.config.args.Args;
import org.tron.core.consensus.BlockHandleImpl;
import org.tron.core.consensus.ConsensusService;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.core.net.TronNetDelegate;
import org.tron.core.net.message.adv.BlockMessage;
import org.tron.core.net.peer.Item;
import org.tron.core.net.service.adv.AdvService;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.protos.Protocol.Account;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.Inventory.InventoryType;
import org.tron.protos.Protocol.Permission;
import org.tron.protos.Protocol.PqWitnessKey;
import org.tron.protos.Protocol.Transaction;
import org.tron.protos.Protocol.Transaction.Contract.ContractType;
import org.tron.protos.Protocol.TransactionInfo;
import org.tron.protos.contract.AccountContract.AccountPermissionUpdateContract;
import org.tron.protos.contract.BalanceContract.TransferContract;

public class PostQuantumBlockProductionTest extends BaseMethodTest {
  private static final boolean FULL_CAPACITY = Boolean.getBoolean("runPqCapacityTest");
  // One more than the direct aggregation batch size exercises recursive proving in CI.
  private static final int TRANSFER_COUNT = FULL_CAPACITY
      ? PostQuantumBlockProof.MAX_HIGH_CAPACITY_CLAIMS : PostQuantumBlockProof.MAX_CLAIMS + 1;
  private static final long INITIAL_BALANCE = 10_000_000_000L;
  private static final String SIGNER_DIRECTORY = "tron.pq.xmss.signerDirectory";

  private final ECKey witness = new ECKey();
  private final ECKey owner = new ECKey();
  private final ByteString witnessAddress = ByteString.copyFrom(witness.getAddress());
  private final ByteString ownerAddress = ByteString.copyFrom(owner.getAddress());

  private Wallet wallet;
  private DposSlot dposSlot;
  private DynamicPropertiesStore properties;
  private byte[] genesis;

  @Override
  protected void beforeContext() {
    Args.getInstance().minEffectiveConnection = 0;
    Args.getInstance().pendingTransactionTimeout = TimeUnit.MINUTES.toMillis(10);
  }

  @Override
  protected void afterInit() {
    // Drive slots explicitly, but use the real DPoS scheduler and consensus validation.
    context.getBean(ConsensusService.class).start();
    Args.getInstance().setWitness(true);
    wallet = context.getBean(Wallet.class);
    dposSlot = context.getBean(DposSlot.class);
    properties = dbManager.getDynamicPropertiesStore();
    properties.saveAllowMultiSign(1);
    properties.saveAllowPBFT(0);
    properties.saveNextMaintenanceTime(Long.MAX_VALUE);
    properties.savePostQuantumStage(PostQuantumTransactions.AGGREGATE_STAGE);
    genesis = chainBaseManager.getGenesisBlockId().getBytes();
    fundAccount(witnessAddress, true);
    fundAccount(ownerAddress, false);
    dbManager.getWitnessStore().put(witness.getAddress(), new WitnessCapsule(witnessAddress));
    dbManager.getWitnessScheduleStore().saveActiveWitnesses(
        Collections.singletonList(witnessAddress));
  }

  @Test
  public void producesXmssBlocksAndPacksBackgroundSphincsAggregate() throws Exception {
    byte[] seed = new byte[PostQuantum.PUBLIC_KEY_BYTES];
    seed[0] = 1;
    Path directory = temporaryFolder.newFolder("xmss-signer").toPath();
    String previousDirectory = System.setProperty(SIGNER_DIRECTORY, directory.toString());
    try (XmssSecretKey xmss = XmssSecretKey.fromSeed(seed);
        SphincsSecretKey sphincs = SphincsSecretKey.fromSeed(new byte[32])) {
      long activationSlot = dposSlot.getAbSlot(dposSlot.getTime(1)) + 1;
      Path journal = provisionSigner(directory, seed, xmss.publicKey());
      submitWitnessRegistration(xmss, activationSlot);
      submitSphincsPermission(sphincs.publicKey());
      BlockCapsule registration = produceNextBlock();
      assertEquals(2, registration.getTransactions().size());
      assertTrue(chainBaseManager.getPqWitnessKeyStore().has(xmss.publicKey()));

      properties.savePostQuantumStage(PostQuantumTransactions.XMSS_STAGE);
      BlockCapsule firstXmss = produceNextBlock();
      assertXmss(firstXmss, xmss.publicKey(), activationSlot);
      assertTrue(firstXmss.getTransactions().isEmpty());
      long balanceBeforeTransfers = dbManager.getAccountStore().get(witness.getAddress())
          .getBalance();

      properties.savePostQuantumStage(PostQuantumTransactions.HIGH_CAPACITY_STAGE);
      List<Transaction> rawTransfers = signSphincsTransfers(sphincs);
      Set<Sha256Hash> submitted = new HashSet<>();
      BlockCapsule beforeProof;
      synchronized (dbManager) {
        // Admit a full burst before the worker starts the first proof.
        submitTransfers(rawTransfers.subList(0, TRANSFER_COUNT), submitted);
        beforeProof = produceNextBlock();
      }
      assertTrue("Unproven SPHINCS transactions must be deferred", beforeProof.getTransactions()
          .isEmpty());
      assertXmss(beforeProof, xmss.publicKey(), activationSlot + 1);
      awaitBackgroundProof(false);
      synchronized (dbManager) {
        submitTransfers(rawTransfers.subList(TRANSFER_COUNT, rawTransfers.size()), submitted);
      }
      awaitBackgroundProof(true);
      BlockCapsule produced = produceProofBlock();
      assertEquals(beforeProof.getBlockId(), produced.getParentBlockId());
      assertEquals(BLOCK_PRODUCED_INTERVAL, produced.getTimeStamp() - beforeProof.getTimeStamp());
      assertXmss(produced, xmss.publicKey(), activationSlot + 2);
      assertPackedAndCommitted(produced, submitted);

      BlockCapsule next = produceProofBlock();
      assertEquals(produced.getBlockId(), next.getParentBlockId());
      assertEquals(BLOCK_PRODUCED_INTERVAL, next.getTimeStamp() - produced.getTimeStamp());
      assertXmss(next, xmss.publicKey(), activationSlot + 3);
      assertPackedAndCommitted(next, submitted);
      assertTrue("Every submitted transfer must be in one of the two blocks", submitted.isEmpty());
      assertEquals(5, dbManager.getWitnessStore().get(witness.getAddress()).getTotalProduced());
      byte[] journalBytes = Files.readAllBytes(journal);
      assertEquals(112, journalBytes.length);
      assertEquals(activationSlot, ByteBuffer.wrap(journalBytes).getLong(48));
      assertEquals(activationSlot + 1, ByteBuffer.wrap(journalBytes).getLong(64));
      assertEquals(activationSlot + 2, ByteBuffer.wrap(journalBytes).getLong(80));
      assertEquals(activationSlot + 3, ByteBuffer.wrap(journalBytes).getLong(96));

      long totalTransfers = 2L * TRANSFER_COUNT;
      long transferred = totalTransfers * (totalTransfers + 1) / 2;
      assertEquals(balanceBeforeTransfers + transferred,
          dbManager.getAccountStore().get(witness.getAddress()).getBalance());
    } finally {
      if (previousDirectory == null) {
        System.clearProperty(SIGNER_DIRECTORY);
      } else {
        System.setProperty(SIGNER_DIRECTORY, previousDirectory);
      }
    }
  }

  private void fundAccount(ByteString address, boolean isWitness) {
    Account account = Account.newBuilder().setAddress(address).setIsWitness(isWitness)
        .setBalance(INITIAL_BALANCE).build();
    dbManager.getAccountStore().put(address.toByteArray(), new AccountCapsule(account));
  }

  private Path provisionSigner(Path directory, byte[] seed, byte[] publicKey) throws Exception {
    String name = Hex.toHexString(publicKey);
    Files.write(directory.resolve(name + ".seed"), seed);
    return Files.write(directory.resolve(name + ".journal"),
        ByteBuffer.allocate(48).put(publicKey).putLong(0).putLong(-1).array());
  }

  private void submitWitnessRegistration(XmssSecretKey key, long activationSlot) {
    PqWitnessKey registration = PqWitnessKey.newBuilder().setVersion(1)
        .setActivationSlot(activationSlot).setPublicKey(ByteString.copyFrom(key.publicKey()))
        .build();
    byte[] pop = key.sign(PostQuantumWitness.possessionMessage(genesis, witnessAddress,
        registration), 0);
    AccountPermissionUpdateContract contract = AccountPermissionUpdateContract.newBuilder()
        .setOwnerAddress(witnessAddress)
        .setOwner(AccountCapsule.createDefaultOwnerPermission(witnessAddress))
        .setWitness(AccountCapsule.createDefaultWitnessPermission(witnessAddress))
        .addActives(AccountCapsule.createDefaultActivePermission(witnessAddress, properties))
        .setPqWitnessKey(registration).setPqWitnessPossession(ByteString.copyFrom(pop)).build();
    submitSignedPermissionUpdate(contract, witness);
  }

  private void submitSphincsPermission(byte[] key) {
    Permission ownerPermission = AccountCapsule.createDefaultOwnerPermission(ownerAddress);
    Permission activePermission =
        AccountCapsule.createDefaultActivePermission(ownerAddress, properties);
    AccountPermissionUpdateContract contract = AccountPermissionUpdateContract.newBuilder()
        .setOwnerAddress(ownerAddress).setOwner(withSphincsKey(ownerPermission, key))
        .addActives(withSphincsKey(activePermission, key)).build();
    submitSignedPermissionUpdate(contract, owner);
  }

  private Permission withSphincsKey(Permission permission, byte[] publicKey) {
    return permission.toBuilder().setKeys(0, permission.getKeys(0).toBuilder()
        .setLeanSphincsPublicKey(ByteString.copyFrom(publicKey))).build();
  }

  private void submitSignedPermissionUpdate(AccountPermissionUpdateContract contract, ECKey key) {
    TransactionCapsule tx = new TransactionCapsule(contract,
        ContractType.AccountPermissionUpdateContract);
    setReference(tx);
    tx.sign(key.getPrivKeyBytes());
    submit(tx.getInstance());
  }

  private List<Transaction> signSphincsTransfers(SphincsSecretKey key) {
    List<Transaction> signed = new ArrayList<>();
    ByteString publicKey = ByteString.copyFrom(key.publicKey());
    for (int amount = 1; amount <= 2 * TRANSFER_COUNT; ++amount) {
      TransferContract transfer = TransferContract.newBuilder().setOwnerAddress(ownerAddress)
          .setToAddress(witnessAddress).setAmount(amount).build();
      TransactionCapsule tx = new TransactionCapsule(transfer, ContractType.TransferContract);
      setReference(tx);
      Transaction.Builder builder = tx.getInstance().toBuilder();
      builder.getRawDataBuilder().addPqSigners(publicKey);
      TransactionCapsule unsigned = new TransactionCapsule(builder.build());
      byte[] message = PostQuantumTransactions.signingMessage(genesis, unsigned);
      signed.add(builder.addPqSignatures(ByteString.copyFrom(key.sign(message))).build());
    }
    return signed;
  }

  private void setReference(TransactionCapsule tx) {
    BlockCapsule.BlockId parent = chainBaseManager.getHeadBlockId();
    long headTime = chainBaseManager.getHeadBlockTimeStamp();
    tx.setReference(parent.getNum(), parent.getBytes());
    tx.setTimestamp(headTime);
    tx.setExpiration(headTime + TimeUnit.MINUTES.toMillis(5));
  }

  private void submit(Transaction tx) {
    Return result = wallet.broadcastTransaction(tx);
    assertTrue(result.getCode() + ": " + result.getMessage().toStringUtf8(), result.getResult());
  }

  private void submitTransfers(List<Transaction> transfers, Set<Sha256Hash> submitted) {
    for (Transaction raw : transfers) {
      submit(raw);
      submitted.add(new TransactionCapsule(raw).getTransactionId());
    }
  }

  private void awaitBackgroundProof(boolean next) throws InterruptedException {
    String proofField = next ? "pqPreparedNext" : "pqPrepared";
    long start = System.nanoTime();
    long waitNanos = TimeUnit.MINUTES.toNanos(FULL_CAPACITY ? 5 : 2);
    while (System.nanoTime() - start < waitNanos) {
      synchronized (dbManager) {
        if (ReflectUtils.getFieldObject(dbManager, proofField) != null) {
          return;
        }
      }
      Thread.sleep(25);
    }
    synchronized (dbManager) {
      Map<?, ?> candidates = (Map<?, ?>) ReflectUtils.getFieldObject(dbManager, "pqCandidates");
      Future<?> proving = (Future<?>) ReflectUtils.getFieldObject(dbManager, "pqProving");
      boolean firstReady = ReflectUtils.getFieldObject(dbManager, "pqPrepared") != null;
      String job = proving == null ? "none" : (proving.isDone() ? "done" : "active");
      throw new AssertionError("Expected " + (next ? "second" : "first") + " background proof for "
          + TRANSFER_COUNT + " transfers; first ready: " + firstReady + ", proving job: " + job
          + ", remaining candidates: " + candidates.size());
    }
  }

  private BlockCapsule produceProofBlock() {
    return FULL_CAPACITY ? produceNextBlock(BLOCK_PRODUCED_INTERVAL / 2L * 50 / 100)
        : produceNextBlock();
  }

  private BlockCapsule produceNextBlock() {
    return produceNextBlock(TimeUnit.SECONDS.toMillis(30));
  }

  private BlockCapsule produceNextBlock(long packingBudgetMs) {
    long blockTime = dposSlot.getTime(1);
    assertEquals(witnessAddress, dposSlot.getScheduledWitness(1));
    Miner miner = Param.getInstance().new Miner(witness.getPrivKeyBytes(), witnessAddress,
        witnessAddress);
    BlockCapsule result;
    synchronized (dbManager) {
      result = context.getBean(BlockHandleImpl.class).produce(miner, blockTime,
          System.currentTimeMillis() + packingBudgetMs);
    }
    assertNotNull("Scheduled witness did not produce a block", result);
    assertEquals(blockTime, result.getTimeStamp());
    assertEquals(result.getBlockId(), chainBaseManager.getHeadBlockId());
    return result;
  }

  private void assertXmss(BlockCapsule block, byte[] key, long leaf) {
    assertTrue(block.getInstance().getBlockHeader().getWitnessSignature().isEmpty());
    byte[] signature = block.getInstance().getBlockHeader().getPqWitnessSignature().toByteArray();
    assertTrue(PostQuantum.verifyXmss(key, block.pqSigningMessage(genesis), leaf, signature));
  }

  private void assertPackedAndCommitted(BlockCapsule produced, Set<Sha256Hash> submitted)
      throws Exception {
    Item item = new Item(produced.getBlockId(), InventoryType.BLOCK);
    BlockMessage advertised = (BlockMessage) context.getBean(AdvService.class).getMessage(item);
    assertNotNull("The committed block must be advertised", advertised);
    BlockCapsule received = new BlockMessage(advertised.getData()).getBlockCapsule();
    assertFalse(received.generatedByMyself);
    TronNetDelegate delegate = context.getBean(TronNetDelegate.class);
    delegate.validBlock(received);
    assertTrue(dbManager.validateBlockSignature(received));
    Block block = received.getInstance();
    assertEquals(TRANSFER_COUNT, block.getTransactionsCount());
    assertTrue("The signed block must fit the existing 2 MB limit",
        block.getSerializedSize() <= BLOCK_SIZE);
    if (FULL_CAPACITY) {
      assertTrue("The original signatures alone would exceed the block limit",
          TRANSFER_COUNT * PostQuantum.SPHINCS_SIGNATURE_BYTES > BLOCK_SIZE);
    }
    assertFalse("Expected a proof, not RAW fallback", block.getPqProof().isEmpty());
    long covered = block.getTransactionsList().stream()
        .filter(PostQuantumTransactions::isAggregated).count();
    assertEquals(TRANSFER_COUNT, covered);
    long rawSignatureBytes = covered * PostQuantum.SPHINCS_SIGNATURE_BYTES;
    assertTrue("The aggregate proof must be smaller than the signatures it replaces",
        block.getPqProof().size() < rawSignatureBytes);
    long maxSigners = properties.getTotalSignNum();
    assertTrue(block.getPqProof().size() <= PostQuantumBlockProof.MAX_PROOF_BYTES);
    assertNotNull(PostQuantumBlockProof.verify(block,
        PostQuantumTransactions.HIGH_CAPACITY_STAGE, maxSigners, genesis));
    if (FULL_CAPACITY) {
      assertThrows(ValidateSignatureException.class, () -> PostQuantumBlockProof.verify(block,
          PostQuantumTransactions.AGGREGATE_ONLY_STAGE, maxSigners, genesis));
    }
    assertThrows(ValidateSignatureException.class, () -> PostQuantumBlockProof.verify(block,
        PostQuantumTransactions.XMSS_STAGE, maxSigners, genesis));
    Transaction raw = dbManager.getRawPostQuantumTransaction(
        received.getTransactions().get(0).getTransactionId());
    assertNotNull(raw);
    Block withRaw = block.toBuilder().setTransactions(0, raw).build();
    assertThrows(ValidateSignatureException.class, () -> PostQuantumBlockProof.verify(withRaw,
        PostQuantumTransactions.HIGH_CAPACITY_STAGE, maxSigners, genesis));
    assertEquals(block, chainBaseManager.getBlockStore().get(produced.getBlockId().getBytes())
        .getInstance());
    for (TransactionCapsule tx : received.getTransactions()) {
      assertEquals(1, tx.getInstance().getRawData().getPqSignersCount());
      assertEquals(0, tx.getInstance().getPqSignaturesCount());
      Sha256Hash id = tx.getTransactionId();
      assertTrue("Unexpected or duplicate txID " + id, submitted.remove(id));
      assertEquals(produced.getNum(),
          dbManager.getTransactionStore().getBlockNumber(id.getBytes()));
      TransactionInfo receipt = wallet.getTransactionInfoById(id.getByteString());
      assertNotNull(receipt);
      assertEquals(TransactionInfo.code.SUCESS, receipt.getResult());
      assertEquals(produced.getNum(), receipt.getBlockNumber());
    }
  }
}
