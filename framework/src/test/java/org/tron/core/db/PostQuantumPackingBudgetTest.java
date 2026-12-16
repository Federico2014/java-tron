package org.tron.core.db;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;
import static org.tron.core.db.PostQuantumPackingBudget.MAX_WITNESS_BYTES;

import com.google.protobuf.ByteString;
import org.junit.Test;
import org.tron.common.crypto.PostQuantum;
import org.tron.core.capsule.PostQuantumBlockProof;
import org.tron.core.db.PostQuantumPackingBudget.Candidate;
import org.tron.protos.Protocol.Block;
import org.tron.protos.Protocol.Transaction;

public class PostQuantumPackingBudgetTest {

  @Test
  public void independentLimitsIncludeFramingAndCountEachSigner() {
    PostQuantumPackingBudget budget = new PostQuantumPackingBudget(
        Block.getDefaultInstance(), true, true);
    PostQuantumPackingBudget network = new PostQuantumPackingBudget(
        Block.getDefaultInstance(), true, false);
    assertFalse(network.fits(new Candidate(0, MAX_WITNESS_BYTES, 512)));
    assertTrue(budget.fits(new Candidate(0, MAX_WITNESS_BYTES, 512)));
    assertFalse(budget.fits(new Candidate(0, MAX_WITNESS_BYTES + 1, 1)));
    assertFalse(budget.fits(new Candidate(BLOCK_SIZE, 0, 0)));

    Transaction.Builder tx = Transaction.newBuilder();
    for (int i = 0; i < 2; i++) {
      byte[] key = new byte[32];
      key[31] = (byte) i;
      tx.getRawDataBuilder().addPqSigners(ByteString.copyFrom(key));
      tx.addPqSignatures(ByteString.copyFrom(new byte[PostQuantum.SPHINCS_SIGNATURE_BYTES]));
    }
    Transaction raw = tx.build();
    Transaction stripped = tx.clearPqSignatures().build();
    Candidate candidate = PostQuantumPackingBudget.candidate(raw);
    assertEquals(candidate, PostQuantumPackingBudget.candidate(stripped));
    assertEquals(2, candidate.getClaims());
    assertEquals(blockSize(raw) - blockSize(stripped), candidate.getWitness());
    assertEquals(blockSize(stripped), candidate.getBody());

    Block.Builder block = Block.newBuilder();
    for (int i = 0; i < PostQuantumBlockProof.MAX_CLAIMS / 2; i++) {
      assertTrue(budget.fits(candidate));
      budget.add(candidate);
      block.addTransactions(raw);
    }
    assertFalse(budget.fits(candidate));
    assertTrue(PostQuantumPackingBudget.fitsBlock(block.build()));
    assertFalse(PostQuantumPackingBudget.fitsBlock(block.addTransactions(raw).build()));
  }

  @Test
  public void bodyLimitIsIndependentOfProofAndLegacySignaturesStillCount() {
    Block.Builder block = Block.newBuilder();
    // One tag and a three-byte length at each of the block and transaction levels.
    block.addTransactions(Transaction.newBuilder()
        .addSignature(ByteString.copyFrom(new byte[BLOCK_SIZE - 8])));
    assertEquals(BLOCK_SIZE, block.build().getSerializedSize());
    block.setPqProof(ByteString.copyFrom(new byte[64]));
    assertTrue(PostQuantumPackingBudget.fitsBlock(block.build()));
    block.addTransactions(Transaction.getDefaultInstance());
    assertFalse(PostQuantumPackingBudget.fitsBlock(block.build()));
  }

  private int blockSize(Transaction tx) {
    return Block.newBuilder().addTransactions(tx).build().getSerializedSize();
  }
}
