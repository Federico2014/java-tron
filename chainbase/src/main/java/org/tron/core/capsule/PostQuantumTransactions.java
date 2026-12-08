package org.tron.core.capsule;

import static org.tron.core.Constant.PER_SIGN_LENGTH;

import com.google.protobuf.ByteString;
import com.google.protobuf.CodedOutputStream;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.tron.common.crypto.PostQuantum;
import org.tron.core.exception.PermissionException;
import org.tron.core.exception.ValidateSignatureException;
import org.tron.core.store.AccountStore;
import org.tron.core.store.DynamicPropertiesStore;
import org.tron.protos.Protocol.Key;
import org.tron.protos.Protocol.Permission;
import org.tron.protos.Protocol.Transaction;
import org.tron.protos.Protocol.Transaction.Contract;
import org.tron.protos.Protocol.Transaction.Contract.ContractType;

public final class PostQuantumTransactions {
  public static final long RAW_STAGE = 1;
  public static final long AGGREGATE_STAGE = 2;
  public static final long XMSS_STAGE = 3;
  public static final long AGGREGATE_ONLY_STAGE = 4;
  public static final long HIGH_CAPACITY_STAGE = 5;
  private static final int SIGNATURE_WIRE_SIZE =
      CodedOutputStream.computeTagSize(Transaction.PQ_SIGNATURES_FIELD_NUMBER)
          + CodedOutputStream.computeUInt32SizeNoTag(PostQuantum.SPHINCS_SIGNATURE_BYTES)
          + PostQuantum.SPHINCS_SIGNATURE_BYTES;

  private PostQuantumTransactions() {
  }

  public static boolean hasFields(Transaction tx) {
    return tx.getRawData().getPqSignersCount() != 0 || tx.getPqSignaturesCount() != 0;
  }

  public static boolean isAggregated(Transaction tx) {
    return tx.getRawData().getPqSignersCount() != 0 && tx.getPqSignaturesCount() == 0;
  }

  public static int signatureCount(Transaction tx) {
    return tx.getSignatureCount() + tx.getRawData().getPqSignersCount();
  }

  public static long logicalSize(Transaction tx) {
    if (!isAggregated(tx)) {
      return tx.getSerializedSize();
    }
    return tx.getSerializedSize() + (long) tx.getRawData().getPqSignersCount()
        * SIGNATURE_WIRE_SIZE;
  }

  public static long sizeWithoutSignatures(Transaction tx) {
    if (hasFields(tx)) {
      return tx.toBuilder().clearPqSignatures().build().getSerializedSize();
    }
    return tx.getSerializedSize() - (long) tx.getSignatureCount() * PER_SIGN_LENGTH;
  }

  public static boolean hasPqKeys(Permission permission) {
    return permission.getKeysList().stream().anyMatch(key -> !key.getLeanSphincsPublicKey()
        .isEmpty());
  }

  public static byte[] signingMessage(byte[] genesis, TransactionCapsule tx) {
    return PostQuantum.digest("sphincs-transaction", genesis, tx.getTransactionId().getBytes());
  }

  public static void validateShape(Transaction tx, long stage, long maxSigners,
      boolean allowAggregated) throws ValidateSignatureException {
    if (!hasFields(tx)) {
      return;
    }
    int count = tx.getRawData().getPqSignersCount();
    if (stage < RAW_STAGE || tx.getRawData().getContractCount() != 1
        || tx.getRawData().getContract(0).getType() == ContractType.ShieldedTransferContract
        || count == 0 || count > maxSigners || tx.getSignatureCount() != 0
        || (tx.getPqSignaturesCount() != count
            && !(allowAggregated && stage >= AGGREGATE_STAGE && isAggregated(tx)))) {
      throw new ValidateSignatureException("Invalid post-quantum transaction envelope");
    }
    ByteString previous = null;
    for (ByteString key : tx.getRawData().getPqSignersList()) {
      if (key.size() != PostQuantum.PUBLIC_KEY_BYTES || (previous != null
          && ByteString.unsignedLexicographicalComparator().compare(previous, key) >= 0)) {
        throw new ValidateSignatureException("Post-quantum signers must be unique and sorted");
      }
      previous = key;
    }
    for (ByteString sig : tx.getPqSignaturesList()) {
      if (sig.size() != PostQuantum.SPHINCS_SIGNATURE_BYTES) {
        throw new ValidateSignatureException("Invalid leanSPHINCS signature size");
      }
    }
  }

  public static void validate(TransactionCapsule capsule, AccountStore accounts,
      DynamicPropertiesStore properties, byte[] genesis, PostQuantumBlockProof proof)
      throws ValidateSignatureException {
    validate(capsule, accounts, properties, genesis,
        proof != null && proof.covers(capsule.getInstance()));
  }

  public static void validateForPacking(TransactionCapsule capsule, AccountStore accounts,
      DynamicPropertiesStore properties, byte[] genesis, PostQuantumBlockProof.Prepared prepared)
      throws ValidateSignatureException {
    long stage = properties.getPostQuantumStage();
    boolean covered = stage >= AGGREGATE_ONLY_STAGE && prepared.isForStage(stage)
        && prepared.coversRaw(capsule.getInstance());
    validate(capsule, accounts, properties, genesis, covered);
  }

  private static void validate(TransactionCapsule capsule, AccountStore accounts,
      DynamicPropertiesStore properties, byte[] genesis, boolean covered)
      throws ValidateSignatureException {
    Transaction tx = capsule.getInstance();
    long stage = properties.getPostQuantumStage();
    if (!hasFields(tx)) {
      if (stage >= RAW_STAGE) {
        // A permission can change in the same block, after legacy parallel verification.
        capsule.setVerified(false);
      }
      capsule.validateSignature(accounts, properties);
      return;
    }
    validateShape(tx, stage, properties.getTotalSignNum(), covered);
    Contract contract = tx.getRawData().getContract(0);
    AccountCapsule owner = accounts.get(capsule.getOwnerAddress());
    Permission permission = owner == null ? null : owner.getPermissionById(
        contract.getPermissionId());
    if (permission == null || !hasPqKeys(permission)) {
      throw new ValidateSignatureException("Permission does not authorize leanSPHINCS");
    }
    try {
      TransactionCapsule.checkPermission(contract.getPermissionId(), permission, contract);
    } catch (PermissionException e) {
      throw new ValidateSignatureException(e.getMessage());
    }
    if (verifiedWeight(capsule, permission, genesis, covered, null) < permission.getThreshold()) {
      throw new ValidateSignatureException("Insufficient leanSPHINCS signature weight");
    }
  }

  public static long rawWeight(TransactionCapsule tx, Permission permission, byte[] genesis,
      DynamicPropertiesStore properties, List<ByteString> approved)
      throws ValidateSignatureException {
    validateShape(tx.getInstance(), properties.getPostQuantumStage(),
        properties.getTotalSignNum(), false);
    return verifiedWeight(tx, permission, genesis, false, approved);
  }

  private static long verifiedWeight(TransactionCapsule capsule, Permission permission,
      byte[] genesis, boolean covered, List<ByteString> approved)
      throws ValidateSignatureException {
    Transaction tx = capsule.getInstance();
    Map<ByteString, Key> weights = new HashMap<>();
    for (Key key : permission.getKeysList()) {
      if (key.getLeanSphincsPublicKey().size() != PostQuantum.PUBLIC_KEY_BYTES
          || key.getWeight() <= 0
          || weights.put(key.getLeanSphincsPublicKey(), key) != null) {
        throw new ValidateSignatureException("Invalid leanSPHINCS permission");
      }
    }
    long weight = 0;
    byte[] message = covered ? null : signingMessage(genesis, capsule);
    for (int i = 0; i < tx.getRawData().getPqSignersCount(); i++) {
      ByteString key = tx.getRawData().getPqSigners(i);
      Key signer = weights.get(key);
      if (signer == null || Long.MAX_VALUE - weight < signer.getWeight()) {
        throw new ValidateSignatureException("Invalid leanSPHINCS signer or weight");
      }
      if (!covered && !PostQuantum.verifySphincs(key.toByteArray(), message,
          tx.getPqSignatures(i).toByteArray())) {
        throw new ValidateSignatureException("Invalid leanSPHINCS signature");
      }
      if (approved != null) {
        approved.add(signer.getAddress());
      }
      weight += signer.getWeight();
    }
    return weight;
  }
}
