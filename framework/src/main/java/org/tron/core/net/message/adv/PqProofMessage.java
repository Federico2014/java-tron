package org.tron.core.net.message.adv;

import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import org.tron.common.utils.Sha256Hash;
import org.tron.core.capsule.BlockCapsule.BlockId;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.exception.P2pException;
import org.tron.core.exception.P2pException.TypeEnum;
import org.tron.core.net.message.MessageTypes;
import org.tron.core.net.message.TronMessage;
import org.tron.protos.Protocol.PqProof;

/** Only the replaceable witness travels here. Never accept a header or claims from the prover. */
public final class PqProofMessage extends TronMessage {
  private final PqProof payload;

  public PqProofMessage(BlockId id, ByteString proof) {
    payload = PqProof.newBuilder().setBlockId(id.getByteString()).setProof(proof).build();
    type = MessageTypes.PQ_PROOF.asByte();
    data = payload.toByteArray();
  }

  public PqProofMessage(byte[] packed) throws InvalidProtocolBufferException, P2pException {
    super(MessageTypes.PQ_PROOF.asByte(), packed);
    // Two field tags, one ID length, and at most three proof length bytes.
    if (packed.length > PostQuantumBlockProof.MAX_PROOF_BYTES + Sha256Hash.LENGTH + 6) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "Oversized PQ proof response");
    }
    payload = PqProof.parseFrom(packed);
    if (payload.getBlockId().size() != Sha256Hash.LENGTH || payload.getProof().isEmpty()
        || payload.getProof().size() > PostQuantumBlockProof.MAX_PROOF_BYTES
        || !payload.getUnknownFields().asMap().isEmpty()
        || payload.getSerializedSize() != packed.length) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "Invalid PQ proof response");
    }
  }

  public BlockId getBlockId() {
    return new BlockId(Sha256Hash.wrap(payload.getBlockId()));
  }

  public ByteString getProof() {
    return payload.getProof();
  }

  @Override
  public Class<?> getAnswerMessage() {
    return null;
  }
}
