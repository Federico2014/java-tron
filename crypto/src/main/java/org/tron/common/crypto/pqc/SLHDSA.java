package org.tron.common.crypto.pqc;

import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.crypto.generators.SLHDSAKeyPairGenerator;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.params.SLHDSAKeyGenerationParameters;
import org.bouncycastle.crypto.params.SLHDSAParameters;
import org.bouncycastle.crypto.params.SLHDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.SLHDSAPublicKeyParameters;
import org.bouncycastle.crypto.prng.FixedSecureRandom;
import org.bouncycastle.crypto.signers.SLHDSASigner;
import org.tron.protos.Protocol.PQScheme;

/** Pure FIPS 205 SLH-DSA-SHA2-128s with an empty signing context. */
public final class SLHDSA implements PQSignature {

  public static final int PRIVATE_KEY_LENGTH = 64;
  public static final int PUBLIC_KEY_LENGTH = 32;
  public static final int SIGNATURE_LENGTH = 7856;
  /** SLH-DSA-SHA2-128s requires 3 × n = 48 bytes of randomness for keygen (n = 16). */
  public static final int SEED_LENGTH = 48;

  private static final SLHDSAParameters PARAMS = SLHDSAParameters.sha2_128s;

  private static final SecureRandom RANDOM = new SecureRandom();

  private final byte[] privateKey;
  private final byte[] publicKey;

  public SLHDSA() {
    this(RANDOM);
  }

  public SLHDSA(byte[] seed) {
    this(seedRandom(seed));
  }

  private SLHDSA(SecureRandom random) {
    SLHDSAKeyPairGenerator generator = new SLHDSAKeyPairGenerator();
    generator.init(new SLHDSAKeyGenerationParameters(random, PARAMS));
    AsymmetricCipherKeyPair pair = generator.generateKeyPair();
    this.privateKey = ((SLHDSAPrivateKeyParameters) pair.getPrivate()).getEncoded();
    this.publicKey = ((SLHDSAPublicKeyParameters) pair.getPublic()).getEncoded();
  }

  private static SecureRandom seedRandom(byte[] seed) {
    if (seed == null || seed.length != SEED_LENGTH) {
      throw new IllegalArgumentException("SLH-DSA seed length must be " + SEED_LENGTH);
    }
    return new FixedSecureRandom(seed);
  }

  public SLHDSA(byte[] privateKey, byte[] publicKey) {
    validatePrivateKeyBytes(privateKey);
    this.privateKey = privateKey.clone();
    this.publicKey = derivePublicKey(this.privateKey);
    if (!MessageDigest.isEqual(this.publicKey, publicKey)) {
      throw new IllegalArgumentException("SLH-DSA private/public key mismatch");
    }
  }

  @Override
  public PQScheme getScheme() {
    return PQScheme.SLH_DSA_SHA2_128S;
  }

  @Override
  public int getPrivateKeyLength() {
    return PRIVATE_KEY_LENGTH;
  }

  @Override
  public int getPublicKeyLength() {
    return PUBLIC_KEY_LENGTH;
  }

  @Override
  public int getSignatureLength() {
    return SIGNATURE_LENGTH;
  }

  @Override
  public byte[] getPrivateKey() {
    return privateKey.clone();
  }

  @Override
  public byte[] getPublicKey() {
    return publicKey.clone();
  }

  @Override
  public byte[] getAddress() {
    return PQSchemeRegistry.computeAddress(getScheme(), publicKey);
  }

  @Override
  public byte[] sign(byte[] message) {
    return sign(privateKey, message);
  }

  @Override
  public boolean verify(byte[] message, byte[] signature) {
    return verify(publicKey, message, signature);
  }

  public static boolean verify(byte[] publicKey, byte[] message, byte[] signature) {
    if (publicKey == null || publicKey.length != PUBLIC_KEY_LENGTH) {
      throw new IllegalArgumentException(
          "SLH-DSA public key length must be " + PUBLIC_KEY_LENGTH);
    }
    if (signature == null || signature.length != SIGNATURE_LENGTH) {
      throw new IllegalArgumentException(
          "SLH-DSA signature length must be " + SIGNATURE_LENGTH);
    }
    if (message == null) {
      throw new IllegalArgumentException("message must not be null");
    }
    SLHDSAPublicKeyParameters pk = new SLHDSAPublicKeyParameters(PARAMS, publicKey);
    SLHDSASigner verifier = new SLHDSASigner();
    verifier.init(false, pk);
    return verifier.verifySignature(message, signature);
  }

  public static byte[] sign(byte[] privateKey, byte[] message) {
    validatePrivateKeyBytes(privateKey);
    if (message == null) {
      throw new IllegalArgumentException("message must not be null");
    }
    SLHDSAPrivateKeyParameters sk = new SLHDSAPrivateKeyParameters(PARAMS, privateKey);
    SLHDSASigner signer = new SLHDSASigner();
    signer.init(true, new ParametersWithRandom(sk, RANDOM));
    return signer.generateSignature(message);
  }

  /** Rebuild the root from the keygen seeds so corrupt witness keys fail at import. */
  public static byte[] derivePublicKey(byte[] privateKey) {
    validatePrivateKeyBytes(privateKey);
    SLHDSA keypair = new SLHDSA(Arrays.copyOf(privateKey, SEED_LENGTH));
    if (!MessageDigest.isEqual(privateKey, keypair.privateKey)) {
      throw new IllegalArgumentException("SLH-DSA private key has an inconsistent root");
    }
    return keypair.getPublicKey();
  }

  private static void validatePrivateKeyBytes(byte[] privateKey) {
    if (privateKey == null || privateKey.length != PRIVATE_KEY_LENGTH) {
      throw new IllegalArgumentException(
          "SLH-DSA private key length must be " + PRIVATE_KEY_LENGTH);
    }
  }
}
