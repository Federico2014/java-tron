package org.tron.core.net.message.adv;

import com.google.protobuf.ByteString;
import com.google.protobuf.InvalidProtocolBufferException;
import java.util.BitSet;
import org.tron.common.crypto.PostQuantum;
import org.tron.common.utils.Sha256Hash;
import org.tron.core.capsule.BlockCapsule.BlockId;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.exception.P2pException;
import org.tron.core.exception.P2pException.TypeEnum;
import org.tron.core.net.message.MessageTypes;
import org.tron.core.net.message.TronMessage;
import org.tron.protos.Protocol.PqWitness;

/** One request per block. Each reply carries at most 256 signatures (under 2 MB). */
public final class PqWitnessMessage extends TronMessage {
  public static final int CHUNK_SIZE = 256;
  private static final int BITMAP_BYTES = (PostQuantumBlockProof.MAX_CLAIMS + 7) / 8;
  private static final int MAX_BYTES = CHUNK_SIZE * PostQuantum.SPHINCS_SIGNATURE_BYTES
      + BITMAP_BYTES + Sha256Hash.LENGTH + 16;
  private final PqWitness payload;

  public PqWitnessMessage(BlockId id, BitSet positions, ByteString signatures) {
    type = MessageTypes.PQ_WITNESS.asByte();
    payload = PqWitness.newBuilder().setBlockId(id.getByteString())
        .setPositions(ByteString.copyFrom(positions.toByteArray()))
        .setSignatures(signatures).build();
    data = payload.toByteArray();
  }

  public PqWitnessMessage(byte[] packed) throws InvalidProtocolBufferException, P2pException {
    super(MessageTypes.PQ_WITNESS.asByte(), packed);
    if (packed.length > MAX_BYTES) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "Oversized PQ witness frame");
    }
    payload = PqWitness.parseFrom(packed);
    ByteString bits = payload.getPositions();
    if (payload.getBlockId().size() != Sha256Hash.LENGTH || bits.isEmpty()
        || bits.size() > BITMAP_BYTES || bits.byteAt(bits.size() - 1) == 0
        || !payload.getUnknownFields().asMap().isEmpty()
        || payload.getSerializedSize() != packed.length) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "Invalid PQ witness frame");
    }
    int count = positions().cardinality();
    if (!isRequest() && (count > CHUNK_SIZE
        || signatures().size() != count * PostQuantum.SPHINCS_SIGNATURE_BYTES)) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "Invalid PQ witness lengths");
    }
  }

  public BlockId getBlockId() {
    return new BlockId(Sha256Hash.wrap(payload.getBlockId()));
  }

  public BitSet positions() {
    return BitSet.valueOf(payload.getPositions().asReadOnlyByteBuffer());
  }

  public ByteString signatures() {
    return payload.getSignatures();
  }

  public boolean isRequest() {
    return signatures().isEmpty();
  }

  @Override
  public Class<?> getAnswerMessage() {
    return null;
  }
}
