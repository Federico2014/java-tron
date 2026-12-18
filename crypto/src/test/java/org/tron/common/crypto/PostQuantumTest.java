package org.tron.common.crypto;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import org.ethereum.leanpq.SphincsSecretKey;
import org.ethereum.leanpq.XmssSecretKey;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import org.tron.common.crypto.PostQuantum.Claim;

public class PostQuantumTest {
  @Rule
  public TemporaryFolder temporary = new TemporaryFolder();

  @Test
  public void sphincsAndAggregateBindEveryClaim() {
    byte[] message = PostQuantum.digest("transaction", new byte[] {1});
    byte[] otherMessage = PostQuantum.digest("transaction", new byte[] {2});
    byte[] seed = new byte[32];
    try (SphincsSecretKey key = SphincsSecretKey.fromSeed(seed)) {
      byte[] publicKey = key.publicKey();
      byte[] signature = key.sign(message);
      assertTrue(PostQuantum.verifySphincs(publicKey, message, signature));
      assertFalse(PostQuantum.verifySphincs(publicKey, otherMessage, signature));
      assertFalse(PostQuantum.verifySphincs(publicKey, message, new byte[65]));

      List<Claim> claims = Arrays.asList(new Claim(publicKey, message),
          new Claim(publicKey, otherMessage));
      byte[] proof = PostQuantum.aggregate(claims, Arrays.asList(signature, key.sign(otherMessage)));
      assertTrue(PostQuantum.verifyAggregate(proof, claims));
      assertFalse(PostQuantum.verifyAggregate(proof, Collections.singletonList(claims.get(0))));
      assertFalse(PostQuantum.verifyAggregate(Arrays.copyOf(proof, 16), claims));
    }
  }

  @Test
  public void recursiveProofCoversClaimsAcrossLeafBatches() {
    int claimCount = 129;
    List<Claim> claims = new ArrayList<>();
    List<byte[]> signatures = new ArrayList<>();
    try (SphincsSecretKey key = SphincsSecretKey.fromSeed(new byte[32])) {
      byte[] publicKey = key.publicKey();
      for (int i = 0; i < claimCount; i++) {
        byte[] message = PostQuantum.digest("aggregate-capacity",
            ByteBuffer.allocate(Integer.BYTES).putInt(i).array());
        claims.add(new Claim(publicKey, message));
        signatures.add(key.sign(message));
      }
    }
    byte[] proof = PostQuantum.aggregateRecursively(claims, signatures);
    assertTrue("proof bytes: " + proof.length, proof.length <= 512 * 1024);
    assertTrue(PostQuantum.verifyAggregate(proof, claims));
    assertFalse(PostQuantum.verifyAggregate(proof, claims.subList(0, claimCount - 1)));
  }

  @Test
  public void xmssJournalSurvivesSignerRestartsAndRejectsReusingLeaf() throws IOException {
    Path seed = temporary.newFile().toPath();
    Path journal = temporary.newFile().toPath();
    byte[] seedBytes = new byte[32];
    byte[] message = PostQuantum.digest("test-block", new byte[] {1});
    Files.write(seed, seedBytes);
    byte[] publicKey;
    try (XmssSecretKey key = XmssSecretKey.fromSeed(seedBytes)) {
      publicKey = key.publicKey();
      assertTrue(PostQuantum.verifyXmss(publicKey, message, 0, key.sign(message, 0)));
    }
    Files.write(journal, ByteBuffer.allocate(48).put(publicKey).putLong(0).putLong(-1).array());
    try (JournaledXmssSigner signer = new JournaledXmssSigner(seed, journal)) {
      byte[] signature = signer.sign(message, 8);
      assertTrue(PostQuantum.verifyXmss(publicKey, message, 8, signature));
      assertFalse(PostQuantum.verifyXmss(publicKey, message, 9, signature));
      assertFalse(PostQuantum.verifyXmss(publicKey, new byte[32], 8, signature));
    }
    try (JournaledXmssSigner signer = new JournaledXmssSigner(seed, journal)) {
      assertThrows(IOException.class, () -> signer.sign(new byte[32], 8));
      assertThrows(IOException.class, () -> signer.sign(message, 7));
      assertTrue(PostQuantum.verifyXmss(publicKey, message, 9, signer.sign(message, 9)));
    }
    byte[] original = Files.readAllBytes(journal);
    byte[] corrupted = original.clone();
    corrupted[corrupted.length - 1] ^= 1;
    Files.write(journal, corrupted);
    assertThrows(IOException.class, () -> JournaledXmssSigner.reserve(journal, publicKey, 10));
    byte[] truncated = Arrays.copyOf(original, original.length - 1);
    Files.write(journal, truncated);
    assertThrows(IOException.class, () -> JournaledXmssSigner.reserve(journal, publicKey, 10));
    Files.delete(journal);
    assertThrows(IOException.class, () -> JournaledXmssSigner.reserve(journal, publicKey, 10));
  }
}
