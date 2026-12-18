package org.tron.core.capsule;

import com.google.protobuf.ByteString;
import java.util.List;
import org.tron.common.crypto.PostQuantum;
import org.tron.core.ChainBaseManager;
import org.tron.core.config.Parameter.ChainConstant;
import org.tron.core.config.Parameter.ForkBlockVersionEnum;
import org.tron.core.exception.ContractValidateException;
import org.tron.protos.Protocol.Account;
import org.tron.protos.Protocol.Permission;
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
    Permission witness = signingPermission(capsule.getInstance());
    PqWitnessKey pending = witness.getNextXmssKey();
    if (witness.hasNextXmssKey() && pending.getActivationSlot() <= slot) {
      return pending;
    }
    PqWitnessKey active = witness.getXmssKey();
    return active.getActivationSlot() <= slot ? active : PqWitnessKey.getDefaultInstance();
  }

  // The previous demo stored both keys directly on Account. Never combine two layouts.
  private static Permission signingPermission(Account account) {
    Permission witness = account.getWitnessPermission();
    if (witness.hasXmssKey() || witness.hasNextXmssKey()
        || (!account.hasPqWitnessKey() && !account.hasNextPqWitnessKey())) {
      return witness;
    }
    Permission.Builder migrated = witness.toBuilder();
    if (account.hasPqWitnessKey()) {
      migrated.setXmssKey(account.getPqWitnessKey());
    }
    if (account.hasNextPqWitnessKey()) {
      migrated.setNextXmssKey(account.getNextPqWitnessKey());
    }
    return migrated.build();
  }

  // AccountPermissionUpdate replaces the entire permission. Its caller may omit or
  // echo managed fields, but changing either key requires the registration checks below.
  static Permission preserveKeys(AccountCapsule account, Permission replacement) {
    Permission previous = signingPermission(account.getInstance());
    Permission.Builder result = replacement.toBuilder().clearXmssKey().clearNextXmssKey();
    if (previous.hasXmssKey()) {
      result.setXmssKey(previous.getXmssKey());
    }
    if (previous.hasNextXmssKey()) {
      result.setNextXmssKey(previous.getNextXmssKey());
    }
    return result.build();
  }

  public static byte[] possessionMessage(byte[] genesis, ByteString owner, PqWitnessKey key) {
    return PostQuantum.digest("xmss-registration", genesis, owner.toByteArray(), key.toByteArray());
  }

  public static void validateRegistration(ChainBaseManager manager, AccountCapsule capsule,
      AccountPermissionUpdateContract contract, TransactionCapsule tx)
      throws ContractValidateException {
    Permission witness = signingPermission(capsule.getInstance());
    Permission input = contract.getWitness();
    if ((input.hasXmssKey() && (!witness.hasXmssKey()
        || !input.getXmssKey().equals(witness.getXmssKey())))
        || (input.hasNextXmssKey() && (!witness.hasNextXmssKey()
        || !input.getNextXmssKey().equals(witness.getNextXmssKey())))) {
      throw new ContractValidateException("XMSS keys require owner registration");
    }
    if (!contract.hasPqWitnessKey() && contract.getPqWitnessPossession().isEmpty()) {
      return;
    }
    long slot = headSlot(manager);
    PqWitnessKey key = contract.getPqWitnessKey();
    PqWitnessKey pending = witness.getNextXmssKey();
    PqWitnessKey active = activeKey(capsule, slot);
    if (!manager.getForkController().pass(ForkBlockVersionEnum.VERSION_POST_QUANTUM)
        || !capsule.getIsWitness() || tx == null
        || tx.getInstance().getRawData().getContract(0).getPermissionId() != 0
        || !contract.hasPqWitnessKey() || !key.getUnknownFields().asMap().isEmpty()
        || key.getVersion() <= 0 || key.getVersion() - 1 != active.getVersion()
        || key.getActivationSlot() <= slot || key.getActivationSlot() > PostQuantum.MAX_XMSS_LEAF
        || (witness.hasNextXmssKey() && pending.getActivationSlot() > slot)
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
    PqWitnessKey active = activeKey(capsule, headSlot(manager));
    Account.Builder updated = capsule.getInstance().toBuilder();
    Permission.Builder witness = updated.getWitnessPermissionBuilder().setNextXmssKey(key);
    if (!active.getPublicKey().isEmpty()) {
      witness.setXmssKey(active);
    }
    capsule.setInstance(updated.clearPqWitnessKey().clearNextPqWitnessKey().build());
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
