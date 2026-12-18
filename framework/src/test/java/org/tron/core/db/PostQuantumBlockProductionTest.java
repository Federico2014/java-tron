package org.tron.core.db;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_PRODUCED_INTERVAL;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;

import com.google.protobuf.ByteString;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.util.encoders.Hex;
import org.ethereum.leanpq.SphincsSecretKey;
import org.ethereum.leanpq.XmssSecretKey;
import org.junit.Test;
import org.tron.api.GrpcAPI.Return;
import org.tron.common.BaseMethodTest;
import org.tron.common.crypto.ECKey;
import org.tron.common.crypto.PostQuantum;
import org.tron.consensus.Consensus;
import org.tron.consensus.base.Param;
import org.tron.consensus.base.Param.Miner;
import org.tron.consensus.dpos.DposSlot;
import org.tron.core.Wallet;
import org.tron.core.actuator.AccountPermissionUpdateActuator;
import org.tron.core.capsule.AccountCapsule;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.capsule.PostQuantumTransactions;
import org.tron.core.capsule.PostQuantumWitness;
import org.tron.core.capsule.ProposalCapsule;
import org.tron.core.capsule.TransactionCapsule;
import org.tron.core.capsule.WitnessCapsule;
import org.tron.core.config.Parameter.ForkBlockVersionEnum;
import org.tron.core.config.args.Args;
import org.tron.core.consensus.BlockHandleImpl;
import org.tron.core.consensus.ConsensusService;
import org.tron.core.exception.ContractValidateException;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.core.net.TronNetDelegate;
import org.tron.core.net.message.TronMessageFactory;
import org.tron.core.net.message.adv.BlockMessage;
import org.tron.core.net.message.adv.PqWitnessMessage;
import org.tron.core.net.peer.PqBlockExchange;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.core.utils.ProposalUtil.ProposalType;
import org.tron.protos.Protocol.Account;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.Permission;
import org.tron.protos.Protocol.PqWitnessKey;
import org.tron.protos.Protocol.Proposal;
import org.tron.protos.Protocol.Transaction;
import org.tron.protos.Protocol.Transaction.Contract.ContractType;
import org.tron.protos.Protocol.TransactionInfo;
import org.tron.protos.contract.AccountContract.AccountPermissionUpdateContract;
import org.tron.protos.contract.BalanceContract.TransferContract;

@Slf4j
public class PostQuantumBlockProductionTest extends BaseMethodTest {
  private static final boolean FULL_CAPACITY = Boolean.getBoolean("runPqCapacityTest");
  private static final boolean STAIRCASE = System.getProperty("pqStaircaseReport") != null;
  // At 32 signatures an aggregate is smaller than RAW even without recursive proving.
  private static final int TRANSFER_COUNT = FULL_CAPACITY
      ? PostQuantumBlockProof.MAX_CLAIMS : 32;
  private static final long INITIAL_BALANCE = STAIRCASE || FULL_CAPACITY
      ? 1_000_000_000_000L : 10_000_000_000L;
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
    Args.getInstance().getGenesisBlock().setTimestamp("1700000000000");
    Args.getInstance().minEffectiveConnection = 0;
    Args.getInstance().setP2pDisable(true);
    if (FULL_CAPACITY) {
      Args.getInstance().maxTransactionPendingSize = 8192;
    }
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
    properties.saveAllowAccountStateRoot(1);
    properties.saveAllowPBFT(0);
    properties.saveNextMaintenanceTime(Long.MAX_VALUE);
    genesis = chainBaseManager.getGenesisBlockId().getBytes();
    fundAccount(witnessAddress, true);
    fundAccount(ownerAddress, false);
    dbManager.getWitnessStore().put(witness.getAddress(), new WitnessCapsule(witnessAddress));
    dbManager.getWitnessScheduleStore().saveActiveWitnesses(
        Collections.singletonList(witnessAddress));
  }

  @Test
  public void producesRawBlockThenArchivesAndReplaysWithoutResigning() throws Exception {
    byte[] seed = new byte[PostQuantum.PUBLIC_KEY_BYTES];
    seed[0] = 1;
    Path directory = temporaryFolder.newFolder("xmss-signer").toPath();
    String previousDirectory = System.setProperty(SIGNER_DIRECTORY, directory.toString());
    try (XmssSecretKey xmss = XmssSecretKey.fromSeed(seed);
        SphincsSecretKey sphincs = SphincsSecretKey.fromSeed(new byte[32])) {
      long activationSlot = dposSlot.getAbSlot(dposSlot.getTime(1))
          + 2 + properties.getMaintenanceSkipSlots();
      Path journal = provisionSigner(directory, seed, xmss.publicKey());
      Transaction registrationTx = witnessRegistration(xmss, activationSlot);
      TransactionCapsule preFork = new TransactionCapsule(registrationTx);
      AccountPermissionUpdateContract registrationContract = registrationTx.getRawData()
          .getContract(0).getParameter().unpack(AccountPermissionUpdateContract.class);
      assertThrows(ContractValidateException.class, () -> PostQuantumWitness.validateRegistration(
          chainBaseManager, dbManager.getAccountStore().get(witness.getAddress()),
          registrationContract, preFork));
      properties.statsByVersion(ForkBlockVersionEnum.VERSION_POST_QUANTUM.getValue(),
          new byte[]{1});
      submit(registrationTx);
      BlockCapsule registration = produceNextBlock();
      assertEquals(1, registration.getTransactions().size());
      assertTrue(chainBaseManager.getPqWitnessKeyStore().has(xmss.publicKey()));
      assertFalse(properties.allowPostQuantum());
      Transaction prematureMigration = sphincsPermission(sphincs.publicKey());
      AccountPermissionUpdateActuator actuator = new AccountPermissionUpdateActuator();
      actuator.setChainBaseManager(chainBaseManager)
          .setTx(new TransactionCapsule(prematureMigration))
          .setAny(prematureMigration.getRawData().getContract(0).getParameter());
      assertThrows(ContractValidateException.class, actuator::validate);

      long maintenanceTime = dposSlot.getTime(1);
      ProposalCapsule proposal = new ProposalCapsule(Proposal.newBuilder().setProposalId(1)
          .setExpirationTime(maintenanceTime).addApprovals(witnessAddress)
          .putParameters(ProposalType.ALLOW_POST_QUANTUM.getCode(), 1).build());
      dbManager.getProposalStore().put(proposal.createDbKey(), proposal);
      properties.saveLatestProposalNum(1);
      properties.saveNextMaintenanceTime(maintenanceTime);
      BlockCapsule maintenance = produceNextBlock();
      assertFalse(maintenance.getInstance().getBlockHeader().getWitnessSignature().isEmpty());
      assertTrue(maintenance.getInstance().getBlockHeader().getPqWitnessSignature().isEmpty());
      assertTrue(properties.allowPostQuantum());
      assertEquals(Proposal.State.APPROVED,
          dbManager.getProposalStore().get(proposal.createDbKey()).getState());
      synchronized (dbManager) {
        dbManager.eraseBlock();
        assertEquals(registration.getBlockId(), chainBaseManager.getHeadBlockId());
        assertFalse(properties.allowPostQuantum());
        assertEquals(Proposal.State.PENDING,
            dbManager.getProposalStore().get(proposal.createDbKey()).getState());
        dbManager.pushBlock(new BlockCapsule(maintenance.getData()));
        assertTrue(properties.allowPostQuantum());
      }
      submit(sphincsPermission(sphincs.publicKey()));
      BlockCapsule firstXmss = produceNextBlock();
      assertXmss(firstXmss, xmss.publicKey(), activationSlot);
      assertEquals(1, firstXmss.getTransactions().size());
      if (STAIRCASE) {
        Miner miner = Param.getInstance().new Miner(witness.getPrivKeyBytes(), witnessAddress,
            witnessAddress);
        ByteString key = ByteString.copyFrom(sphincs.publicKey());
        new PostQuantumStaircase(dbManager, context.getBean(Consensus.class), dposSlot, miner,
            genesis).run(amount -> unsignedTransfer(key, amount));
        return;
      }
      long balanceBeforeTransfers = dbManager.getAccountStore().get(witness.getAddress())
          .getBalance();

      List<Transaction> rawTransfers = signSphincsTransfers(sphincs, TRANSFER_COUNT);
      rawTransfers.forEach(this::submit);
      long start = System.nanoTime();
      BlockCapsule raw = produceNextBlock(BLOCK_PRODUCED_INTERVAL / 2L * 50 / 100);
      long produceMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
      assertEquals(firstXmss.getBlockId(), raw.getParentBlockId());
      assertEquals(BLOCK_PRODUCED_INTERVAL, raw.getTimeStamp() - firstXmss.getTimeStamp());
      assertXmss(raw, xmss.publicKey(), activationSlot + 1);
      assertTrue(raw.getInstance().getPqProof().isEmpty());
      assertEquals(TRANSFER_COUNT, raw.getTransactions().size());
      ByteString signer = ByteString.copyFrom(sphincs.publicKey());
      for (Transaction tx : raw.getInstance().getTransactionsList()) {
        assertEquals(1, tx.getRawData().getPqSignersCount());
        assertEquals(signer, tx.getRawData().getPqSigners(0));
      }
      assertTrue(PostQuantumPackingBudget.fitsBlock(raw.getInstance()));
      assertEquals(raw.getInstance(), chainBaseManager.getBlockStore()
          .get(raw.getBlockId().getBytes()).getInstance());
      assertEquals(balanceBeforeTransfers + (long) TRANSFER_COUNT * (TRANSFER_COUNT + 1) / 2,
          dbManager.getAccountStore().get(witness.getAddress()).getBalance());
      if (FULL_CAPACITY) {
        assertTrue(raw.getInstance().getSerializedSize() > BLOCK_SIZE);
      }
      BlockMessage offered = new BlockMessage(raw);
      exchangeWitnesses(offered, false);
      if (FULL_CAPACITY) {
        exchangeWitnesses(offered, true);
      }
      BlockCapsule archived = archiveAfterSimulatedFinality(raw);
      logger.info("PQ demo: transfers={} RAW={} archived={} proof={} produceMs={}",
          TRANSFER_COUNT, raw.getData().length, archived.getData().length,
          archived.getInstance().getPqProof().size(), produceMs);
      assertXmss(archived, xmss.publicKey(), activationSlot + 1);
      assertEquivalentReplay(raw, archived);
      byte[] journalBytes = Files.readAllBytes(journal);
      assertEquals(80, journalBytes.length);
      assertEquals(activationSlot, ByteBuffer.wrap(journalBytes).getLong(48));
      assertEquals(activationSlot + 1, ByteBuffer.wrap(journalBytes).getLong(64));

      // Simulate a prover outage. Submission must not fail a committed block or stall the slot.
      dbManager.getPqArchive().close();
      signSphincsTransfers(sphincs, 1).forEach(this::submit);
      BlockCapsule next = produceNextBlock(BLOCK_PRODUCED_INTERVAL / 2L * 50 / 100);
      assertEquals(archived.getBlockId(), next.getParentBlockId());
      assertEquals(BLOCK_PRODUCED_INTERVAL, next.getTimeStamp() - raw.getTimeStamp());
      assertXmss(next, xmss.publicKey(), activationSlot + 2);
      assertEquals(1, next.getInstance().getTransactionsCount());
      assertEquals(1, next.getInstance().getTransactions(0).getPqSignaturesCount());
      assertEquals(next.getInstance(), dbManager.getPqArchive().select(next, next.getNum()));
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

  private Transaction witnessRegistration(XmssSecretKey key, long activationSlot) {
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
    return signPermissionUpdate(contract, witness);
  }

  private Transaction sphincsPermission(byte[] key) {
    Permission ownerPermission = AccountCapsule.createDefaultOwnerPermission(ownerAddress);
    Permission activePermission =
        AccountCapsule.createDefaultActivePermission(ownerAddress, properties);
    AccountPermissionUpdateContract contract = AccountPermissionUpdateContract.newBuilder()
        .setOwnerAddress(ownerAddress).setOwner(withSphincsKey(ownerPermission, key))
        .addActives(withSphincsKey(activePermission, key)).build();
    return signPermissionUpdate(contract, owner);
  }

  private Permission withSphincsKey(Permission permission, byte[] publicKey) {
    return permission.toBuilder().setKeys(0, permission.getKeys(0).toBuilder()
        .setLeanSphincsPublicKey(ByteString.copyFrom(publicKey))).build();
  }

  private Transaction signPermissionUpdate(AccountPermissionUpdateContract contract, ECKey key) {
    TransactionCapsule tx = new TransactionCapsule(contract,
        ContractType.AccountPermissionUpdateContract);
    setReference(tx);
    tx.sign(key.getPrivKeyBytes());
    return tx.getInstance();
  }

  private List<Transaction> signSphincsTransfers(SphincsSecretKey key, int count) throws Exception {
    List<Transaction> signed = new ArrayList<>();
    ByteString publicKey = ByteString.copyFrom(key.publicKey());
    if (FULL_CAPACITY && count > 1) {
      PostQuantumStaircase.extendFixture(signed, count,
          amount -> unsignedTransfer(publicKey, amount), genesis);
      return signed;
    }
    for (int amount = 1; amount <= count; ++amount) {
      Transaction tx = unsignedTransfer(publicKey, amount);
      byte[] message = PostQuantumTransactions.signingMessage(genesis, new TransactionCapsule(tx));
      signed.add(tx.toBuilder().addPqSignatures(ByteString.copyFrom(key.sign(message))).build());
    }
    return signed;
  }

  private Transaction unsignedTransfer(ByteString publicKey, int amount) {
    TransferContract transfer = TransferContract.newBuilder().setOwnerAddress(ownerAddress)
        .setToAddress(witnessAddress).setAmount(amount).build();
    TransactionCapsule tx = new TransactionCapsule(transfer, ContractType.TransferContract);
    setReference(tx);
    Transaction.Builder builder = tx.getInstance().toBuilder();
    builder.getRawDataBuilder().addPqSigners(publicKey);
    return builder.build();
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

  private void exchangeWitnesses(BlockMessage offered, boolean cold) throws Exception {
    BlockCapsule raw = offered.getBlockCapsule();
    PqBlockExchange producer = new PqBlockExchange();
    PqBlockExchange receiver = new PqBlockExchange();
    BlockMessage body = producer.offer(offered);
    assertTrue(body.getData().length <= BLOCK_SIZE);
    BlockCapsule received = ((BlockMessage) TronMessageFactory.create(body.getSendBytes()))
        .getBlockCapsule();
    received.validateMerkleRoot();
    assertEquals(raw.getBlockId(), received.getBlockId());
    assertThrows(ValidateSignatureException.class,
        () -> received.verifyPqProof(true, properties.getTotalSignNum(), genesis));
    // Force a single miss on a warm node, then fetch all signatures on cold sync.
    List<PqWitnessMessage> messages = new ArrayList<>();
    assertNull(receiver.begin(received,
        id -> cold || id.equals(raw.getTransactions().get(0).getTransactionId())
            ? null : dbManager.getRawPostQuantumTransaction(id), messages::add));
    assertEquals(1, messages.size());
    PqWitnessMessage request = (PqWitnessMessage) TronMessageFactory.create(
        messages.remove(0).getSendBytes());
    int misses = cold ? TRANSFER_COUNT : 1;
    assertEquals(misses, request.positions().cardinality());
    assertTrue(request.positions().get(0));
    producer.reply(request, messages::add);
    assertEquals(1 + (misses - 1) / PqWitnessMessage.CHUNK_SIZE, messages.size());
    int replyBytes = 0;
    BlockMessage restored = null;
    for (PqWitnessMessage frame : messages) {
      assertNull(restored);
      replyBytes += frame.getData().length;
      PqWitnessMessage reply = (PqWitnessMessage) TronMessageFactory.create(frame.getSendBytes());
      restored = receiver.receive(reply);
    }
    assertNotNull(restored);
    assertArrayEquals(offered.getData(), restored.getData());
    if (cold) {
      assertEquals(raw.getInstance(), BlockMessage.fromSyncQueue(restored.getData()).getInstance());
    }
    logger.info("PQ transport: misses={} body={} request={} replies={} replyBytes={}",
        misses, body.getData().length, request.getData().length, messages.size(), replyBytes);
  }

  private BlockCapsule archiveAfterSimulatedFinality(BlockCapsule raw) throws Exception {
    // Model the archive in a separate directory. Do not rewrite the node's revocable BlockStore.
    Path dir = temporaryFolder.newFolder("archive").toPath();
    Path stored = Files.write(dir.resolve("block"), raw.getData());
    PostQuantumArchive archive = dbManager.getPqArchive();
    long start = System.nanoTime();
    Block selected;
    do {
      selected = archive.select(raw, raw.getNum());
      if (!selected.getPqProof().isEmpty()) {
        break;
      }
      assertTrue("Timed out waiting for the committed block's proof",
          System.nanoTime() - start < TimeUnit.MINUTES.toNanos(2));
      Thread.sleep(25);
    } while (true);
    assertEquals(raw.getInstance(), archive.select(raw, raw.getNum() - 1));
    assertEquals(raw.getInstance(), Block.parseFrom(Files.readAllBytes(stored)));
    BlockCapsule other = new BlockCapsule(raw.getInstance().toBuilder()
        .setBlockHeader(raw.getInstance().getBlockHeader().toBuilder()
            .setRawData(raw.getInstance().getBlockHeader().getRawData().toBuilder()
                .setTimestamp(raw.getTimeStamp() + BLOCK_PRODUCED_INTERVAL))).build());
    assertEquals(other.getInstance(), archive.select(other, raw.getNum()));
    Path staged = Files.write(dir.resolve("proof"), selected.toByteArray(),
        StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, StandardOpenOption.SYNC);
    BlockCapsule check = new BlockCapsule(Files.readAllBytes(staged));
    check.validateMerkleRoot();
    assertEquals(raw.getInstance().getBlockHeader(), check.getInstance().getBlockHeader());
    assertNotNull(PostQuantumBlockProof.verify(check.getInstance(), true,
        properties.getTotalSignNum(), genesis));
    Files.move(staged, stored, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
    return new BlockMessage(Files.readAllBytes(stored)).getBlockCapsule();
  }

  private void assertEquivalentReplay(BlockCapsule raw, BlockCapsule archived) throws Exception {
    assertEquals(raw.getBlockId(), archived.getBlockId());
    assertEquals(raw.calcMerkleRoot(), archived.calcMerkleRoot());
    assertFalse(raw.getInstance().getBlockHeader().getRawData().getAccountStateRoot().isEmpty());
    assertTrue(archived.getData().length < raw.getData().length);
    assertTrue(PostQuantumPackingBudget.fitsBlock(archived.getInstance()));
    Block proof = archived.getInstance();
    for (int i = 0; i < TRANSFER_COUNT; i++) {
      TransactionCapsule before = raw.getTransactions().get(i);
      TransactionCapsule after = archived.getTransactions().get(i);
      assertEquals(1, before.getInstance().getPqSignaturesCount());
      assertTrue(PostQuantumTransactions.isAggregated(after.getInstance()));
      assertEquals(before.getTransactionId(), after.getTransactionId());
      assertEquals(PostQuantumTransactions.logicalSize(before.getInstance()),
          PostQuantumTransactions.logicalSize(after.getInstance()));
      assertEquals(PostQuantumPackingBudget.candidate(before.getInstance()),
          PostQuantumPackingBudget.candidate(after.getInstance()));
    }
    long max = properties.getTotalSignNum();
    Block mixed = proof.toBuilder()
        .setTransactions(0, raw.getInstance().getTransactions(0)).build();
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumBlockProof.verify(mixed, true, max, genesis));
    Block missing = proof.toBuilder().clearPqProof().build();
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumBlockProof.verify(missing, true, max, genesis));
    byte[] corrupt = proof.getPqProof().toByteArray();
    corrupt[corrupt.length / 2] ^= 1;
    Block damaged = proof.toBuilder().setPqProof(ByteString.copyFrom(corrupt)).build();
    assertThrows(ValidateSignatureException.class,
        () -> PostQuantumBlockProof.verify(damaged, true, max, genesis));
    Account sender = dbManager.getAccountStore().get(owner.getAddress()).getInstance();
    Account recipient = dbManager.getAccountStore().get(witness.getAddress()).getInstance();
    TronNetDelegate delegate = context.getBean(TronNetDelegate.class);
    synchronized (dbManager) {
      dbManager.eraseBlock();
      assertEquals(raw.getParentBlockId(), chainBaseManager.getHeadBlockId());
      dbManager.getPoppedTransactions().clear();
      delegate.validBlock(archived);
      delegate.validSignature(archived);
      dbManager.pushBlock(archived);
      assertEquals(archived.getBlockId(), chainBaseManager.getHeadBlockId());
      assertEquals(sender, dbManager.getAccountStore().get(owner.getAddress()).getInstance());
      assertEquals(recipient, dbManager.getAccountStore().get(witness.getAddress()).getInstance());
      assertEquals(raw.getResult().getInstance(), archived.getResult().getInstance());
      assertEquals(TRANSFER_COUNT, archived.getResult().getInstance().getTransactioninfoCount());
      for (TransactionInfo receipt : archived.getResult().getInstance().getTransactioninfoList()) {
        assertEquals(TransactionInfo.code.SUCESS, receipt.getResult());
      }
    }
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

}
