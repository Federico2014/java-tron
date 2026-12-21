package org.tron.core.services;

import static org.tron.core.Constant.MAX_PROPOSAL_EXPIRE_TIME;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_PRODUCED_INTERVAL;
import static org.tron.core.utils.ProposalUtil.ProposalType.ALLOW_POST_QUANTUM;
import static org.tron.core.utils.ProposalUtil.ProposalType.CONSENSUS_LOGIC_OPTIMIZATION;
import static org.tron.core.utils.ProposalUtil.ProposalType.ENERGY_FEE;
import static org.tron.core.utils.ProposalUtil.ProposalType.PROPOSAL_EXPIRE_TIME;
import static org.tron.core.utils.ProposalUtil.ProposalType.TRANSACTION_FEE;
import static org.tron.core.utils.ProposalUtil.ProposalType.WITNESS_127_PAY_PER_BLOCK;

import com.google.protobuf.ByteString;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import lombok.extern.slf4j.Slf4j;
import org.junit.Assert;
import org.junit.Before;
import org.junit.BeforeClass;
import org.junit.Test;
import org.tron.common.BaseTest;
import org.tron.common.TestConstants;
import org.tron.common.parameter.CommonParameter;
import org.tron.core.capsule.AccountCapsule;
import org.tron.core.capsule.ProposalCapsule;
import org.tron.core.config.Parameter.ForkBlockVersionEnum;
import org.tron.core.config.args.Args;
import org.tron.core.consensus.ProposalController;
import org.tron.core.consensus.ProposalService;
import org.tron.core.db2.ISession;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.core.utils.ProposalUtil.ProposalType;
import org.tron.protos.Protocol.Account;
import org.tron.protos.Protocol.PqWitnessKey;
import org.tron.protos.Protocol.Proposal;

@Slf4j
public class ProposalServiceTest extends BaseTest {

  private static boolean init;

  @BeforeClass
  public static void init() {
    Args.setParam(new String[]{"-d", dbPath()}, TestConstants.TEST_CONF);
    
  }

  @Before
  public void before() {
    if (init) {
      return;
    }
    dbManager.getDynamicPropertiesStore().saveLatestBlockHeaderNumber(5);
    init = true;
  }

  @Test
  public void test() {
    Set<Long> set = new HashSet<>();
    for (ProposalType proposalType : ProposalType.values()) {
      Assert.assertTrue(set.add(proposalType.getCode()));
    }

    Proposal proposal = Proposal.newBuilder().putParameters(1, 1).build();
    ProposalCapsule proposalCapsule = new ProposalCapsule(proposal);
    boolean result = ProposalService.process(dbManager, proposalCapsule);
    Assert.assertTrue(result);
    //
    proposal = Proposal.newBuilder().putParameters(1000, 1).build();
    proposalCapsule = new ProposalCapsule(proposal);
    result = ProposalService.process(dbManager, proposalCapsule);
    Assert.assertFalse(result);
    //
    for (ProposalType proposalType : ProposalType.values()) {
      if (proposalType == ALLOW_POST_QUANTUM) {
        continue;
      }
      if (proposalType == WITNESS_127_PAY_PER_BLOCK) {
        proposal = Proposal.newBuilder().putParameters(proposalType.getCode(), 16160).build();
      } else {
        proposal = Proposal.newBuilder().putParameters(proposalType.getCode(), 1).build();
      }
      proposalCapsule = new ProposalCapsule(proposal);
      result = ProposalService.process(dbManager, proposalCapsule);
      Assert.assertTrue(result);
    }
  }

  @Test
  public void testPostQuantumActivationRequiresFork() {
    DynamicPropertiesStore properties = dbManager.getDynamicPropertiesStore();
    long previousMultiSign = properties.getAllowMultiSign();
    long previousTime = properties.getLatestBlockHeaderTimestamp();
    try {
      properties.saveAllowMultiSign(1);
      properties.saveLatestBlockHeaderTimestamp(0);
      Proposal proposal = Proposal.newBuilder().putParameters(ALLOW_POST_QUANTUM.getCode(), 1)
          .build();
      ProposalCapsule activation = new ProposalCapsule(proposal);
      ProposalController.createInstance(dbManager).completePostQuantumActivation(
          Collections.singletonList(activation), 0, 1);
      Assert.assertFalse(properties.allowPostQuantum());
    } finally {
      properties.saveAllowMultiSign(previousMultiSign);
      properties.saveLatestBlockHeaderTimestamp(previousTime);
    }
  }

  @Test
  public void testXmssProposalUsesNextSlotAndFinalSchedule() throws Exception {
    DynamicPropertiesStore properties = dbManager.getDynamicPropertiesStore();
    long genesisTime = chainBaseManager.getGenesisBlock().getTimeStamp();
    long activationSlot = (1_700_000_000_000L - genesisTime) / BLOCK_PRODUCED_INTERVAL + 2;
    long activationTime = genesisTime + activationSlot * BLOCK_PRODUCED_INTERVAL;
    ByteString witness = ByteString.copyFrom(new byte[21]);
    try (ISession ignored = dbManager.getRevokingStore().buildSession()) {
      properties.saveAllowMultiSign(1);
      properties.saveLatestBlockHeaderTimestamp(activationTime - BLOCK_PRODUCED_INTERVAL);
      properties.statsByVersion(ForkBlockVersionEnum.VERSION_POST_QUANTUM.getValue(),
          new byte[]{1});
      dbManager.getWitnessScheduleStore().saveActiveWitnesses(Collections.singletonList(witness));
      dbManager.getAccountStore().put(witness.toByteArray(), new AccountCapsule(Account.newBuilder()
          .setAddress(witness)
          .setWitnessPermission(AccountCapsule.createDefaultWitnessPermission(witness).toBuilder()
              .setNextXmssKey(PqWitnessKey.newBuilder().setActivationSlot(activationSlot)
                  .setPublicKey(ByteString.copyFrom(new byte[32]))))
          .build()));
      ProposalCapsule proposal = new ProposalCapsule(Proposal.newBuilder().setProposalId(1)
          .setExpirationTime(activationTime).addApprovals(witness)
          .putParameters(ALLOW_POST_QUANTUM.getCode(), 1)
          .build());
      properties.saveLatestProposalNum(1);
      properties.saveNextMaintenanceTime(activationTime);
      dbManager.getProposalStore().put(proposal.createDbKey(), proposal);

      ProposalController controller = ProposalController.createInstance(dbManager);
      List<ProposalCapsule> pending = controller.processProposals();
      Assert.assertEquals(1, pending.size());
      Assert.assertFalse(properties.allowPostQuantum());
      controller.completePostQuantumActivation(pending,
          activationTime - BLOCK_PRODUCED_INTERVAL, 1);
      Assert.assertFalse(properties.allowPostQuantum());
      byte[] unpreparedAddress = new byte[21];
      unpreparedAddress[20] = 1;
      ByteString unprepared = ByteString.copyFrom(unpreparedAddress);
      dbManager.getWitnessScheduleStore().saveActiveWitnesses(
          Collections.singletonList(unprepared));
      controller.completePostQuantumActivation(pending, activationTime, 1);
      Assert.assertFalse(properties.allowPostQuantum());
      dbManager.getWitnessScheduleStore().saveActiveWitnesses(Collections.singletonList(witness));
      controller.completePostQuantumActivation(pending, activationTime, 2);
      Assert.assertFalse(properties.allowPostQuantum());
      controller.completePostQuantumActivation(pending, activationTime, 1);

      Assert.assertTrue(properties.allowPostQuantum());
      Assert.assertEquals(Proposal.State.APPROVED,
          dbManager.getProposalStore().get(proposal.createDbKey()).getState());
    }
  }

  @Test
  public void testUpdateEnergyFee() {
    String preHistory = dbManager.getDynamicPropertiesStore().getEnergyPriceHistory();

    long newPrice = 500;
    Proposal proposal = Proposal.newBuilder().putParameters(ENERGY_FEE.getCode(), newPrice).build();
    ProposalCapsule proposalCapsule = new ProposalCapsule(proposal);
    boolean result = ProposalService.process(dbManager, proposalCapsule);
    Assert.assertTrue(result);

    long currentPrice = dbManager.getDynamicPropertiesStore().getEnergyFee();
    Assert.assertEquals(currentPrice, newPrice);

    String currentHistory = dbManager.getDynamicPropertiesStore().getEnergyPriceHistory();
    Assert.assertEquals(preHistory + "," + proposalCapsule.getExpirationTime() + ":" + newPrice,
        currentHistory);
  }

  @Test
  public void testUpdateTransactionFee() {
    String preHistory = dbManager.getDynamicPropertiesStore().getBandwidthPriceHistory();

    long newPrice = 1500;
    Proposal proposal =
        Proposal.newBuilder().putParameters(TRANSACTION_FEE.getCode(), newPrice).build();
    ProposalCapsule proposalCapsule = new ProposalCapsule(proposal);
    proposalCapsule.setExpirationTime(1627279200000L);
    boolean result = ProposalService.process(dbManager, proposalCapsule);
    Assert.assertTrue(result);

    long currentPrice = dbManager.getDynamicPropertiesStore().getTransactionFee();
    Assert.assertEquals(currentPrice, newPrice);

    String expResult = preHistory + "," + proposalCapsule.getExpirationTime() + ":" + newPrice;
    String currentHistory = dbManager.getDynamicPropertiesStore().getBandwidthPriceHistory();
    Assert.assertEquals(expResult, currentHistory);
  }

  @Test
  public void testUpdateConsensusLogicOptimization() {
    long v = dbManager.getDynamicPropertiesStore().getConsensusLogicOptimization();
    Assert.assertEquals(v, 0);
    Assert.assertTrue(!dbManager.getDynamicPropertiesStore().allowConsensusLogicOptimization());
    Assert.assertFalse(dbManager.getDynamicPropertiesStore().allowWitnessSortOptimization());
    Assert.assertFalse(dbManager.getDynamicPropertiesStore().disableJavaLangMath());

    long value = 1;
    Proposal proposal =
        Proposal.newBuilder().putParameters(CONSENSUS_LOGIC_OPTIMIZATION.getCode(), value).build();
    ProposalCapsule proposalCapsule = new ProposalCapsule(proposal);
    proposalCapsule.setExpirationTime(1627279200000L);
    boolean result = ProposalService.process(dbManager, proposalCapsule);
    Assert.assertTrue(result);

    v = dbManager.getDynamicPropertiesStore().getConsensusLogicOptimization();
    Assert.assertEquals(v, value);

    Assert.assertTrue(dbManager.getDynamicPropertiesStore().allowConsensusLogicOptimization());
    Assert.assertTrue(dbManager.getDynamicPropertiesStore().allowWitnessSortOptimization());
    Assert.assertTrue(dbManager.getDynamicPropertiesStore().disableJavaLangMath());
  }

  @Test
  public void testIndependentGovernanceActivation() {
    long savedStorage = dbManager.getDynamicPropertiesStore().getAllowOptimizeTvmStorage();
    long savedEcdsa = dbManager.getDynamicPropertiesStore().getAllowStrictEcdsaValidation();
    int savedCloseExchange = dbManager.getDynamicPropertiesStore().getCloseExchange();
    try {
      dbManager.getDynamicPropertiesStore().saveAllowOptimizeTvmStorage(0);
      dbManager.getDynamicPropertiesStore().saveAllowStrictEcdsaValidation(0);
      dbManager.getDynamicPropertiesStore().saveCloseExchange(0);
      Proposal storageProposal = Proposal.newBuilder().putParameters(99, 1).build();

      Assert.assertTrue(ProposalService.process(dbManager, new ProposalCapsule(storageProposal)));
      Assert.assertTrue(dbManager.getDynamicPropertiesStore().allowOptimizeTvmStorage());
      Assert.assertFalse(dbManager.getDynamicPropertiesStore().allowStrictEcdsaValidation());
      Assert.assertEquals(0, dbManager.getDynamicPropertiesStore().getCloseExchange());

      dbManager.getDynamicPropertiesStore().saveAllowOptimizeTvmStorage(0);
      Proposal ecdsaProposal = Proposal.newBuilder().putParameters(100, 1).build();

      Assert.assertTrue(ProposalService.process(dbManager, new ProposalCapsule(ecdsaProposal)));
      Assert.assertTrue(dbManager.getDynamicPropertiesStore().allowStrictEcdsaValidation());
      Assert.assertFalse(dbManager.getDynamicPropertiesStore().allowOptimizeTvmStorage());
      Assert.assertEquals(0, dbManager.getDynamicPropertiesStore().getCloseExchange());

      dbManager.getDynamicPropertiesStore().saveAllowStrictEcdsaValidation(0);
      Proposal closeExchangeProposal = Proposal.newBuilder().putParameters(101, 1).build();

      Assert.assertTrue(ProposalService.process(dbManager,
          new ProposalCapsule(closeExchangeProposal)));
      Assert.assertEquals(1, dbManager.getDynamicPropertiesStore().getCloseExchange());
      Assert.assertFalse(dbManager.getDynamicPropertiesStore().allowStrictEcdsaValidation());
      Assert.assertFalse(dbManager.getDynamicPropertiesStore().allowOptimizeTvmStorage());
    } finally {
      dbManager.getDynamicPropertiesStore().saveAllowOptimizeTvmStorage(savedStorage);
      dbManager.getDynamicPropertiesStore().saveAllowStrictEcdsaValidation(savedEcdsa);
      dbManager.getDynamicPropertiesStore().saveCloseExchange(savedCloseExchange);
    }
  }

  @Test
  public void testProposalExpireTime() {
    long defaultWindow = dbManager.getDynamicPropertiesStore().getProposalExpireTime();
    long proposalExpireTime = CommonParameter.getInstance().getProposalExpireTime();
    Assert.assertEquals(proposalExpireTime, defaultWindow);

    Proposal proposal = Proposal.newBuilder().putParameters(PROPOSAL_EXPIRE_TIME.getCode(),
        31536000000L).build();
    ProposalCapsule proposalCapsule = new ProposalCapsule(proposal);
    proposalCapsule.setExpirationTime(1627279200000L);
    boolean result = ProposalService.process(dbManager, proposalCapsule);
    Assert.assertTrue(result);

    long window = dbManager.getDynamicPropertiesStore().getProposalExpireTime();
    Assert.assertEquals(MAX_PROPOSAL_EXPIRE_TIME - 3000, window);
  }

  // -------------------------------------------------------------------------------------------
  // CLOSE_EXCHANGE application-side regression tests
  // -------------------------------------------------------------------------------------------

  private static final long CLOSE_EXCHANGE_CODE =
      ProposalType.CLOSE_EXCHANGE.getCode();
  private static final long EXCHANGE_CREATE_FEE_CODE =
      ProposalType.EXCHANGE_CREATE_FEE.getCode();
  private static final long HARDEN_EXCHANGE_CODE =
      ProposalType.ALLOW_HARDEN_EXCHANGE_CALCULATION.getCode();
  private static final long CREATE_ACCOUNT_FEE_CODE =
      ProposalType.CREATE_ACCOUNT_FEE.getCode();
  private static final long WITNESS_PAY_PER_BLOCK_CODE =
      ProposalType.WITNESS_PAY_PER_BLOCK.getCode();

  private DynamicPropertiesStore dps() {
    return dbManager.getDynamicPropertiesStore();
  }

  private void apply(long code, long value) {
    Proposal proposal = Proposal.newBuilder().putParameters(code, value).build();
    Assert.assertTrue(ProposalService.process(dbManager, new ProposalCapsule(proposal)));
  }

  /**
   * The apply side stores every CLOSE_EXCHANGE value unconditionally: duplicate, stale,
   * jump and reset proposals all write through. Creation-side validation (ProposalUtil) is
   * the only gate.
   */
  @Test
  public void testApplyCloseExchangeSavesUnconditionally() {
    dps().saveCloseExchange(0);

    apply(CLOSE_EXCHANGE_CODE, 1);
    Assert.assertEquals(1, dps().getCloseExchange());

    // duplicate re-application of the same value: still stored
    apply(CLOSE_EXCHANGE_CODE, 1);
    Assert.assertEquals(1, dps().getCloseExchange());

    apply(CLOSE_EXCHANGE_CODE, 2);
    Assert.assertEquals(2, dps().getCloseExchange());

    // stale lower value: applied unconditionally
    apply(CLOSE_EXCHANGE_CODE, 1);
    Assert.assertEquals(1, dps().getCloseExchange());

    // jump beyond the highest level: applied unconditionally
    apply(CLOSE_EXCHANGE_CODE, 3);
    Assert.assertEquals(3, dps().getCloseExchange());

    // reset: applied unconditionally
    apply(CLOSE_EXCHANGE_CODE, 0);
    Assert.assertEquals(0, dps().getCloseExchange());
  }

  /**
   * A CLOSE_EXCHANGE entry is applied unconditionally, and the sibling parameters carried by
   * the same proposal are applied as well.
   */
  @Test
  public void testApplyCloseExchangeDoesNotBlockOtherParameters() {
    dps().saveCloseExchange(1);
    dps().saveCreateAccountFee(1000L);
    dps().saveWitnessPayPerBlock(100L);

    Proposal proposal = Proposal.newBuilder()
        .putParameters(CLOSE_EXCHANGE_CODE, 3L)      // applied unconditionally
        .putParameters(CREATE_ACCOUNT_FEE_CODE, 2000L)
        .putParameters(WITNESS_PAY_PER_BLOCK_CODE, 300L)
        .build();
    Assert.assertTrue(ProposalService.process(dbManager, new ProposalCapsule(proposal)));

    Assert.assertEquals("CLOSE_EXCHANGE entry must be applied unconditionally",
        3, dps().getCloseExchange());
    Assert.assertEquals(2000L, dps().getCreateAccountFee());
    Assert.assertEquals(300L, dps().getWitnessPayPerBlock());
  }

  /**
   * EXCHANGE_CREATE_FEE(12) and ALLOW_HARDEN_EXCHANGE_CALCULATION(98) apply unconditionally
   * at any close level, together with the sibling parameters of the same proposal. The
   * close-level lockout lives on the creation side only.
   */
  @Test
  public void testApplyLegacyExchangeParametersAroundCloseLevel() {
    // ensure level 0: prior tests in this class may have left the level raised
    dps().saveCloseExchange(0);
    // close level 0: both legacy parameters apply
    dps().saveExchangeCreateFee(1024_000_000L);
    dps().saveAllowHardenExchangeCalculation(0);
    apply(EXCHANGE_CREATE_FEE_CODE, 2_048_000_000L);
    Assert.assertEquals(2_048_000_000L, dps().getExchangeCreateFee());
    apply(HARDEN_EXCHANGE_CODE, 1);
    Assert.assertEquals(1, dps().getAllowHardenExchangeCalculation());

    dps().saveCloseExchange(1);
    try {
      // close level >= 1: legacy exchange parameters now apply unconditionally too
      apply(EXCHANGE_CREATE_FEE_CODE, 3_072_000_000L);
      Assert.assertEquals("EXCHANGE_CREATE_FEE must apply at close level >= 1",
          3_072_000_000L, dps().getExchangeCreateFee());
      apply(HARDEN_EXCHANGE_CODE, 0);
      Assert.assertEquals("ALLOW_HARDEN_EXCHANGE_CALCULATION must apply at close level >= 1",
          0, dps().getAllowHardenExchangeCalculation());

      // sibling parameters of the same proposal apply as well
      dps().saveCreateAccountFee(1000L);
      Proposal proposal = Proposal.newBuilder()
          .putParameters(EXCHANGE_CREATE_FEE_CODE, 4_096_000_000L)
          .putParameters(HARDEN_EXCHANGE_CODE, 1L)
          .putParameters(CREATE_ACCOUNT_FEE_CODE, 5000L)
          .build();
      Assert.assertTrue(ProposalService.process(dbManager, new ProposalCapsule(proposal)));
      Assert.assertEquals(4_096_000_000L, dps().getExchangeCreateFee());
      Assert.assertEquals(1, dps().getAllowHardenExchangeCalculation());
      Assert.assertEquals(5000L, dps().getCreateAccountFee());
    } finally {
      dps().saveCloseExchange(0);
      dps().saveAllowHardenExchangeCalculation(0);
    }
  }

}
