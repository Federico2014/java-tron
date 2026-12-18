package org.tron.core.net.message.adv;

import static org.tron.core.Constant.MIN_TRANSACTION_SIZE;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;

import com.google.protobuf.CodedInputStream;
import com.google.protobuf.WireFormat;
import java.io.IOException;
import org.tron.common.overlay.message.Message;
import org.tron.common.utils.Sha256Hash;
import org.tron.core.Constant;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.capsule.BlockCapsule.BlockId;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.capsule.TransactionCapsule;
import org.tron.core.db.PostQuantumPackingBudget;
import org.tron.core.exception.P2pException;
import org.tron.core.exception.P2pException.TypeEnum;
import org.tron.core.net.message.MessageTypes;
import org.tron.core.net.message.TronMessage;
import org.tron.protos.Protocol.Block;

public class BlockMessage extends TronMessage {

  public static final int MAX_BLOCK_SIZE = BLOCK_SIZE + Constant.ONE_THOUSAND;

  // Every accepted transaction is at least MIN_TRANSACTION_SIZE bytes; header and
  // repeated-field overhead only make this upper bound more conservative.
  private static final int MAX_TRANSACTION_COUNT = MAX_BLOCK_SIZE / MIN_TRANSACTION_SIZE;
  private static final int TRANSACTIONS_TAG = (Block.TRANSACTIONS_FIELD_NUMBER << 3)
      | WireFormat.WIRETYPE_LENGTH_DELIMITED;

  private BlockCapsule block;
  private volatile BlockMessage witnessBody;

  public BlockMessage(byte[] data) throws Exception {
    this(data, false);
  }

  /** Only for bytes already accepted and reconstructed by the block handler. */
  public static BlockCapsule fromSyncQueue(byte[] data) throws Exception {
    return new BlockMessage(data, true).getBlockCapsule();
  }

  private BlockMessage(byte[] data, boolean queued) throws Exception {
    super(data);
    precheck(data, queued);
    this.type = MessageTypes.BLOCK.asByte();
    this.block = new BlockCapsule(getCodedInputStream(data));
    if (data.length > MAX_BLOCK_SIZE && !(queued
        ? PostQuantumPackingBudget.fitsBlock(block.getInstance()) : isBoundedArchive())) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "block size over limit");
    }
    if (Message.isFilter()) {
      Message.compareBytes(data, block.getInstance().toByteArray());
      TransactionCapsule.validContractProto(block.getInstance().getTransactionsList());
    }
  }

  public boolean isBoundedArchive() {
    Block archive = block.getInstance();
    return !archive.getPqProof().isEmpty()
        && archive.getPqProof().size() <= PostQuantumBlockProof.MAX_PROOF_BYTES
        && PostQuantumBlockProof.hasClaims(archive)
        && archive.getTransactionsList().stream().noneMatch(tx -> tx.getPqSignaturesCount() > 0)
        && PostQuantumPackingBudget.fitsBlock(archive);
  }

  // Only one proof field may extend a wire block beyond its ordinary frame budget.
  private boolean hasBoundedProof(byte[] bytes) {
    if (bytes.length > MAX_BLOCK_SIZE + PostQuantumBlockProof.MAX_PROOF_BYTES) {
      return false;
    }
    CodedInputStream input = CodedInputStream.newInstance(bytes);
    int proofBytes = 0;
    try {
      int tag;
      while ((tag = input.readTag()) != 0) {
        if (tag == ((Block.PQ_PROOF_FIELD_NUMBER << 3) | WireFormat.WIRETYPE_LENGTH_DELIMITED)) {
          if (proofBytes != 0) {
            return false;
          }
          proofBytes = input.readRawVarint32();
          if (proofBytes <= 0 || proofBytes > PostQuantumBlockProof.MAX_PROOF_BYTES) {
            return false;
          }
          input.skipRawBytes(proofBytes);
        } else if (!input.skipField(tag)) {
          return false;
        }
      }
      return bytes.length - proofBytes <= MAX_BLOCK_SIZE;
    } catch (IOException e) {
      return false;
    }
  }

  private void precheck(byte[] data, boolean queued) throws IOException, P2pException {
    if (data.length > MAX_BLOCK_SIZE && !(queued
        ? data.length <= BLOCK_SIZE + PostQuantumPackingBudget.MAX_WITNESS_BYTES
        : hasBoundedProof(data))) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "block size over limit");
    }
    CodedInputStream input = CodedInputStream.newInstance(data);
    int transactionCount = 0;
    int tag;
    while ((tag = input.readTag()) != 0) {
      if (tag == TRANSACTIONS_TAG && ++transactionCount > MAX_TRANSACTION_COUNT) {
        throw new P2pException(TypeEnum.BAD_MESSAGE, "block transaction count over limit");
      }
      // Skip each field without constructing transactions, bytes or unknown-field objects.
      if (!input.skipField(tag)) {
        break;
      }
    }
    // A top-level block must end at EOF, not at an unmatched END_GROUP tag.
    input.checkLastTagWas(0);
  }

  public BlockMessage(BlockCapsule block) {
    data = block.getData();
    this.type = MessageTypes.BLOCK.asByte();
    this.block = block;
  }

  /** The inventory cache may serve this same immutable snapshot to many peers. */
  public BlockMessage witnessBody() {
    BlockMessage body = witnessBody;
    if (body == null) {
      Block snapshot = block.getInstance();
      if (snapshot.getBlockHeader().getPqWitnessSignature().isEmpty()
          || !snapshot.getPqProof().isEmpty() || !PostQuantumBlockProof.hasClaims(snapshot)) {
        return this;
      }
      body = new BlockMessage(new BlockCapsule(PostQuantumBlockProof.withoutSignatures(snapshot)));
      witnessBody = body;
    }
    return body;
  }

  public void sanitize() {
    if (this.block.sanitize()) {
      this.witnessBody = null;
      this.data = this.block.getData();
    }
  }

  public BlockId getBlockId() {
    return getBlockCapsule().getBlockId();
  }

  public BlockCapsule getBlockCapsule() {
    return block;
  }

  @Override
  public Class<?> getAnswerMessage() {
    return null;
  }

  @Override
  public Sha256Hash getMessageId() {
    return getBlockCapsule().getBlockId();
  }

  @Override
  public boolean equals(Object obj) {
    return super.equals(obj);
  }

  @Override
  public int hashCode() {
    return super.hashCode();
  }

  @Override
  public String toString() {
    return new StringBuilder().append(super.toString()).append(block.getBlockId().getString())
        .append(", trx size: ").append(block.getTransactions().size()).append("\n").toString();
  }
}
