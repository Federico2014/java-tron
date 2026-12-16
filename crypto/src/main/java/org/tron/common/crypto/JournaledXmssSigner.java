package org.tron.common.crypto;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.util.Arrays;
import org.ethereum.leanpq.XmssSecretKey;

public final class JournaledXmssSigner implements AutoCloseable {
  private static final int RECORD_BYTES = 2 * Long.BYTES;
  private final XmssSecretKey key;
  private final byte[] publicKey;
  private final Path journal;

  public JournaledXmssSigner(Path seedFile, Path journal) throws IOException {
    if (Files.size(seedFile) != PostQuantum.PUBLIC_KEY_BYTES) {
      throw new IOException("Invalid leanXMSS seed file size");
    }
    byte[] seed = Files.readAllBytes(seedFile);
    try {
      key = XmssSecretKey.fromSeed(seed);
    } finally {
      Arrays.fill(seed, (byte) 0);
    }
    publicKey = key.publicKey();
    this.journal = journal;
  }

  public byte[] publicKey() {
    return publicKey.clone();
  }

  public synchronized byte[] sign(byte[] message, long slot) throws IOException {
    reserve(journal, publicKey, slot);
    return key.sign(message, slot);
  }

  static void reserve(Path journal, byte[] publicKey, long slot) throws IOException {
    if (slot <= 0 || slot > PostQuantum.MAX_XMSS_LEAF) {
      throw new IOException("Invalid leanXMSS leaf");
    }
    // The file must already exist: a missing, reset, or truncated journal is not a fresh key.
    try (FileChannel channel = FileChannel.open(journal, StandardOpenOption.READ,
            StandardOpenOption.WRITE);
        FileLock ignored = channel.lock()) {
      long size = channel.size();
      if (size < publicKey.length + RECORD_BYTES
          || (size - publicKey.length) % RECORD_BYTES != 0) {
        throw new IOException("Invalid leanXMSS signing journal");
      }
      ByteBuffer header = ByteBuffer.allocate(publicKey.length);
      readFully(channel, header);
      if (!MessageDigest.isEqual(publicKey, header.array())) {
        throw new IOException("leanXMSS signing journal public key mismatch");
      }
      channel.position(size - RECORD_BYTES);
      ByteBuffer record = ByteBuffer.allocate(RECORD_BYTES);
      readFully(channel, record);
      long previous = record.getLong(0);
      if (previous < 0 || previous >= slot || record.getLong(Long.BYTES) != ~previous
          || (previous == 0 && size != publicKey.length + RECORD_BYTES)) {
        throw new IOException("leanXMSS leaf was already reserved or is out of order");
      }
      // Never return a signature unless its one-time leaf was durably reserved first.
      record.clear();
      record.putLong(slot).putLong(~slot);
      record.flip();
      while (record.hasRemaining()) {
        channel.write(record);
      }
      channel.force(true);
    }
  }

  private static void readFully(FileChannel channel, ByteBuffer target) throws IOException {
    while (target.hasRemaining()) {
      if (channel.read(target) < 0) {
        throw new IOException("Truncated leanXMSS signing journal");
      }
    }
  }

  @Override
  public synchronized void close() {
    key.close();
  }
}
