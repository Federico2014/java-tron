package org.tron.core.capsule;

import com.google.protobuf.ByteString;
import java.util.List;
import org.tron.common.crypto.PostQuantum;
import org.tron.core.ChainBaseManager;
import org.tron.core.config.Parameter.ChainConstant;
import org.tron.core.config.Parameter.ForkBlockVersionEnum;
import org.tron.core.exception.ContractValidateException;
import org.tron.protos.Protocol.Account;
import org.tron.protos.Protocol.PqWitnessKey;
import org.tron.protos.contract.AccountContract.AccountPermissionUpdateContract;

public final class PostQuantumWitness {
  private PostQuantumWitness() {
  }

  public static long slot(long timestamp, long genesisTime) {
    if (timestamp < genesisTime || genesisTime < 0) {
      return -1;
    }
    return (timestamp - genesisTime) / ChainConstant.BLOCK_PRODUCED_INTERVAL;
  }

  public static long firstSlotAfterMaintenance(long timestamp, long genesisTime, long skipSlots) {
    return genesisTime + (slot(timestamp, genesisTime) + 1 + skipSlots)
        * ChainConstant.BLOCK_PRODUCED_INTERVAL;
  }

  public static PqWitnessKey activeKey(AccountCapsule capsule, long slot) {
    if (capsule == null || slot <= 0 || slot > PostQuantum.MAX_XMSS_LEAF) {
      return PqWitnessKey.getDefaultInstance();
    }
    Account account = capsule.getInstance();
    PqWitnessKey pending = account.getNextPqWitnessKey();
    if (account.hasNextPqWitnessKey() && pending.getActivationSlot() <= slot) {
      return pending;
    }
    PqWitnessKey active = account.getPqWitnessKey();
    return active.getActivationSlot() <= slot ? active : PqWitnessKey.getDefaultInstance();
  }

  public static byte[] possessionMessage(byte[] genesis, ByteString owner, PqWitnessKey key) {
    return PostQuantum.digest("xmss-registration", genesis, owner.toByteArray(), key.toByteArray());
  }

  public static void validateRegistration(ChainBaseManager manager, AccountCapsule capsule,
      AccountPermissionUpdateContract contract, TransactionCapsule tx)
      throws ContractValidateException {
    if (!contract.hasPqWitnessKey() && contract.getPqWitnessPossession().isEmpty()) {
      return;
    }
    long slot = headSlot(manager);
    PqWitnessKey key = contract.getPqWitnessKey();
    Account account = capsule.getInstance();
    PqWitnessKey pending = account.getNextPqWitnessKey();
    PqWitnessKey active = activeKey(capsule, slot);
    if (!manager.getForkController().pass(ForkBlockVersionEnum.VERSION_POST_QUANTUM)
        || !capsule.getIsWitness() || tx == null
        || tx.getInstance().getRawData().getContract(0).getPermissionId() != 0
        || !contract.hasPqWitnessKey() || !key.getUnknownFields().asMap().isEmpty()
        || key.getVersion() <= 0 || key.getVersion() - 1 != active.getVersion()
        || key.getActivationSlot() <= slot || key.getActivationSlot() > PostQuantum.MAX_XMSS_LEAF
        || (account.hasNextPqWitnessKey() && pending.getActivationSlot() > slot)
        || key.getPublicKey().size() != PostQuantum.PUBLIC_KEY_BYTES
        || manager.getPqWitnessKeyStore().has(key.getPublicKey().toByteArray())) {
      throw new ContractValidateException("Invalid leanXMSS key registration");
    }
    if (!PostQuantum.verifyXmss(key.getPublicKey().toByteArray(),
        possessionMessage(manager.getGenesisBlockId().getBytes(), contract.getOwnerAddress(), key),
        0, contract.getPqWitnessPossession().toByteArray())) {
      throw new ContractValidateException("Invalid leanXMSS proof of possession");
    }
  }

  public static void applyRegistration(ChainBaseManager manager, AccountCapsule capsule,
      AccountPermissionUpdateContract contract) {
    if (!contract.hasPqWitnessKey()) {
      return;
    }
    PqWitnessKey key = contract.getPqWitnessKey();
    capsule.setInstance(capsule.getInstance().toBuilder()
        .setPqWitnessKey(activeKey(capsule, headSlot(manager))).setNextPqWitnessKey(key).build());
    manager.getPqWitnessKeyStore().put(key.getPublicKey().toByteArray(),
        new BytesCapsule(new byte[]{1}));
  }

  public static long headSlot(ChainBaseManager manager) {
    return slot(manager.getDynamicPropertiesStore().getLatestBlockHeaderTimestamp(),
        manager.getGenesisBlock().getTimeStamp());
  }

  public static boolean allActiveWitnessesReady(ChainBaseManager manager, long blockTimestamp) {
    long slot = slot(blockTimestamp, manager.getGenesisBlock().getTimeStamp());
    List<ByteString> witnesses = manager.getWitnessScheduleStore().getActiveWitnesses();
    return !witnesses.isEmpty() && witnesses.stream().allMatch(address ->
        !activeKey(manager.getAccountStore().get(address.toByteArray()), slot)
            .getPublicKey().isEmpty());
  }
}
