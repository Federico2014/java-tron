package org.tron.core.net.messagehandler;

import static org.tron.protos.Protocol.Inventory.InventoryType.PQ_PROOF;

import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import com.google.protobuf.ByteString;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;
import org.tron.common.es.ExecutorServiceManager;
import org.tron.common.utils.Sha256Hash;
import org.tron.core.capsule.BlockCapsule.BlockId;
import org.tron.core.db.PostQuantumArchive;
import org.tron.core.exception.P2pException;
import org.tron.core.exception.P2pException.TypeEnum;
import org.tron.core.net.TronNetDelegate;
import org.tron.core.net.message.MessageTypes;
import org.tron.core.net.message.TronMessage;
import org.tron.core.net.message.adv.FetchInvDataMessage;
import org.tron.core.net.message.adv.InventoryMessage;
import org.tron.core.net.message.adv.PqProofMessage;
import org.tron.core.net.message.handshake.HelloMessage;
import org.tron.core.net.peer.Item;
import org.tron.core.net.peer.PeerConnection;
import org.tron.protos.Protocol.Inventory;

/** A proof timeout must never time out a block request or stall block propagation. */
@Slf4j(topic = "net")
@Component
public class PqProofMsgHandler implements TronMsgHandler, AutoCloseable {
  private static final String NAME = "pq-proof-relay";
  private static final long CONSUMED = -1L;
  private final TronNetDelegate delegate;
  private final ScheduledExecutorService timer =
      ExecutorServiceManager.newSingleThreadScheduledExecutor(NAME);
  private final Cache<BlockId, PeerConnection> requested = CacheBuilder.newBuilder()
      .maximumSize(32).expireAfterWrite(3, TimeUnit.SECONDS).build();

  public PqProofMsgHandler(TronNetDelegate delegate) {
    this.delegate = delegate;
  }

  public void init() {
    timer.scheduleWithFixedDelay(() -> {
      try {
        tick();
      } catch (Exception e) {
        logger.warn("PQ proof exchange interrupted", e);
      }
    }, 500, 500, TimeUnit.MILLISECONDS);
  }

  private static boolean supported(PeerConnection peer) {
    HelloMessage hello = peer.getHelloMessageReceive();
    return hello != null && hello.getHelloMessage().getSupportsPqProof();
  }

  @Override
  public void processMessage(PeerConnection peer, TronMessage msg) throws P2pException {
    if (!supported(peer)) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "PQ proof exchange was not negotiated");
    }
    if (!peer.isSyncFinish() || !peer.getP2pRateLimiter().tryAcquire(
        MessageTypes.PQ_PROOF.asByte())) {
      return;
    }
    if (msg instanceof PqProofMessage) {
      PqProofMessage response = (PqProofMessage) msg;
      BlockId id = response.getBlockId();
      if (requested.asMap().remove(id, peer)) {
        delegate.getPqArchive().receive(id, response.getProof());
      }
      return;
    }
    Inventory inv = ((InventoryMessage) msg).getInventory();
    if (inv.getType() != PQ_PROOF || inv.getIdsCount() != 1
        || inv.getIds(0).size() != Sha256Hash.LENGTH) {
      throw new P2pException(TypeEnum.BAD_MESSAGE, "Expected one PQ block ID");
    }
    BlockId id = new BlockId(Sha256Hash.wrap(inv.getIds(0)));
    Item item = new Item(id, PQ_PROOF);
    if (msg instanceof FetchInvDataMessage) {
      if (consume(peer.getAdvInvSpread(), item)) {
        ByteString proof = delegate.getPqArchive().proof(id);
        if (!proof.isEmpty()) {
          peer.sendMessage(new PqProofMessage(id, proof));
        }
      }
    } else {
      // A fast producer's announcement can arrive before the corresponding RAW block.
      peer.getAdvInvReceive().asMap().putIfAbsent(item, System.currentTimeMillis());
    }
  }

  // Keep a tombstone in the bounded peer cache to avoid fetching or advertising in a loop.
  private static boolean consume(Cache<Item, Long> cache, Item item) {
    Long offered = cache.getIfPresent(item);
    return offered != null && offered != CONSUMED
        && cache.asMap().replace(item, offered, CONSUMED);
  }

  private void tick() {
    PostQuantumArchive archive = delegate.getPqArchive();
    List<BlockId> ids = archive.trackedBlocks();
    if (ids.isEmpty()) {
      return;
    }
    List<PeerConnection> peers = new ArrayList<>(delegate.getActivePeer());
    peers.removeIf(peer -> !peer.isSyncFinish() || !supported(peer));
    // Pace the initial exchange when a peer connects with a full archive window.
    Set<PeerConnection> sent = new HashSet<>();
    for (BlockId id : ids) {
      // Only locally committed snapshots are tracked. Rollback removes them in eraseBlock.
      if (!archive.proof(id).isEmpty()) {
        requested.invalidate(id);
        advertise(peers, new Item(id, PQ_PROOF), sent);
      } else if (archive.waiting(id)) {
        // Repeated offers and silent peers cannot extend the local fallback deadline.
        archive.tryFallback(id);
        if (archive.waiting(id) && requested.getIfPresent(id) == null) {
          fetch(peers, id, sent);
        }
      }
    }
  }

  private void fetch(List<PeerConnection> peers, BlockId id, Set<PeerConnection> sent) {
    Item item = new Item(id, PQ_PROOF);
    for (PeerConnection peer : peers) {
      if (!sent.contains(peer) && consume(peer.getAdvInvReceive(), item)) {
        sent.add(peer);
        requested.put(id, peer);
        peer.sendMessage(new FetchInvDataMessage(Collections.singletonList(id), PQ_PROOF));
        return;
      }
    }
  }

  private void advertise(List<PeerConnection> peers, Item item, Set<PeerConnection> sent) {
    long now = System.currentTimeMillis();
    for (PeerConnection peer : peers) {
      if (!sent.contains(peer) && peer.getAdvInvReceive().getIfPresent(item) == null
          && peer.getAdvInvSpread().asMap().putIfAbsent(item, now) == null) {
        sent.add(peer);
        peer.sendMessage(new InventoryMessage(Collections.singletonList(item.getHash()), PQ_PROOF));
      }
    }
  }

  @Override
  public void close() {
    ExecutorServiceManager.shutdownAndAwaitTermination(timer, NAME);
    requested.invalidateAll();
  }
}
