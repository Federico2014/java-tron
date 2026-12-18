package org.tron.common.crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import lombok.Value;
import org.ethereum.leanpq.Aggregate;
import org.ethereum.leanpq.LeanPq;
import org.ethereum.leanpq.LeanPqException;
import org.ethereum.leanpq.SignatureClaim;
import org.ethereum.leanpq.SignedMessage;

public final class PostQuantum {
  public static final int PUBLIC_KEY_BYTES = 32;
  public static final int XMSS_SIGNATURE_BYTES = 2404;
  public static final int SPHINCS_SIGNATURE_BYTES = 7740;
  public static final long MAX_XMSS_LEAF = 0xffffffffL;
  private static final int SPHINCS_CLAIMS_PER_LEAF_PROOF = 128;
  private static final int MAX_RECURSIVE_CHILDREN = 16;

  private PostQuantum() {
  }

  public static byte[] digest(String domain, byte[]... parts) {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      digest.update(("TRON-PQ-v1/" + domain).getBytes(StandardCharsets.US_ASCII));
      digest.update((byte) 0);
      ByteBuffer length = ByteBuffer.allocate(Integer.BYTES);
      for (byte[] part : parts) {
        length.putInt(0, part.length);
        digest.update(length.array());
        digest.update(part);
      }
      return digest.digest();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  public static boolean verifySphincs(byte[] key, byte[] message, byte[] signature) {
    try {
      return key.length == PUBLIC_KEY_BYTES && signature.length == SPHINCS_SIGNATURE_BYTES
          && LeanPq.sphincsVerify(key, message, signature);
    } catch (LeanPqException e) {
      return false;
    }
  }

  public static boolean verifyXmss(byte[] key, byte[] message, long leaf, byte[] signature) {
    try {
      return leaf >= 0 && leaf <= MAX_XMSS_LEAF && key.length == PUBLIC_KEY_BYTES
          && signature.length == XMSS_SIGNATURE_BYTES
          && Integer.toUnsignedLong(ByteBuffer.wrap(signature).order(ByteOrder.LITTLE_ENDIAN)
              .getInt()) == leaf
          && LeanPq.xmssVerify(key, message, signature);
    } catch (LeanPqException e) {
      return false;
    }
  }

  public static boolean verifyAggregate(byte[] proof, List<Claim> claims) {
    List<SignatureClaim> entries = new ArrayList<>(claims.size());
    for (Claim claim : claims) {
      entries.add(new SignatureClaim(claim.key, claim.message));
    }
    try (Aggregate ignored = Aggregate.fromBytes(proof, Collections.emptyList(), entries)) {
      return true;
    } catch (LeanPqException e) {
      return false;
    }
  }

  public static byte[] aggregate(List<Claim> claims, List<byte[]> signatures) {
    try (Aggregate proof = proveRange(claims, signatures, 0, claims.size())) {
      return proof.toBytes();
    }
  }

  public static byte[] aggregateRecursively(List<Claim> claims, List<byte[]> signatures) {
    if (claims.size() != signatures.size()) {
      throw new IllegalArgumentException("Mismatched claim and signature counts");
    }
    try (Aggregate proof = proveTree(claims, signatures, 0, claims.size())) {
      return proof.toBytes();
    }
  }

  private static Aggregate proveTree(List<Claim> claims, List<byte[]> signatures, int from,
      int to) {
    int size = to - from;
    if (size <= SPHINCS_CLAIMS_PER_LEAF_PROOF) {
      return proveRange(claims, signatures, from, to);
    }
    int stride = SPHINCS_CLAIMS_PER_LEAF_PROOF;
    while ((long) stride * MAX_RECURSIVE_CHILDREN < size) {
      stride *= MAX_RECURSIVE_CHILDREN;
    }
    List<Aggregate> children = new ArrayList<>();
    try {
      for (int start = from; start < to; ) {
        int end = to - start > stride ? start + stride : to;
        children.add(proveTree(claims, signatures, start, end));
        start = end;
      }
      return LeanPq.aggregate(children, Collections.emptyList(), Collections.emptyList());
    } finally {
      children.forEach(Aggregate::close);
    }
  }

  private static Aggregate proveRange(List<Claim> claims, List<byte[]> signatures, int from,
      int to) {
    List<SignedMessage> entries = new ArrayList<>(to - from);
    for (int i = from; i < to; i++) {
      Claim claim = claims.get(i);
      entries.add(new SignedMessage(claim.key, claim.message, signatures.get(i)));
    }
    return LeanPq.aggregate(Collections.emptyList(), Collections.emptyList(), entries);
  }

  @Value
  public static class Claim {
    byte[] key;
    byte[] message;
  }
}
