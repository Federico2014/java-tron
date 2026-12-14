package org.tron.core.services;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.google.protobuf.ByteString;
import io.grpc.stub.StreamObserver;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.tron.api.GrpcAPI.BlockExtention;
import org.tron.api.GrpcAPI.BlockList;
import org.tron.api.GrpcAPI.BlockListExtention;
import org.tron.api.GrpcAPI.EmptyMessage;
import org.tron.api.GrpcAPI.NumberMessage;
import org.tron.common.utils.ReflectUtils;
import org.tron.core.Wallet;
import org.tron.core.services.RpcApiService.WalletApi;
import org.tron.protos.Protocol.Block;

public class RpcApiServicePostQuantumTest {

  @Test
  @SuppressWarnings("unchecked")
  public void extendedBlockEndpointsRetainProofBytes() {
    RpcApiService service = new RpcApiService();
    Wallet wallet = mock(Wallet.class);
    ReflectUtils.setFieldValue(service, "wallet", wallet);
    WalletApi api = service.new WalletApi();
    ByteString proof = ByteString.copyFromUtf8("proof bytes");
    Block pqBlock = Block.newBuilder().setPqProof(proof).build();
    Block legacyBlock = Block.getDefaultInstance();
    when(wallet.getNowBlock()).thenReturn(pqBlock);
    when(wallet.getBlockByNum(1)).thenReturn(pqBlock);
    when(wallet.getBlockByLatestNum(2)).thenReturn(
        BlockList.newBuilder().addBlock(legacyBlock).addBlock(pqBlock).build());

    StreamObserver<BlockExtention> latest = mock(StreamObserver.class);
    api.getNowBlock2(EmptyMessage.getDefaultInstance(), latest);
    ArgumentCaptor<BlockExtention> single = ArgumentCaptor.forClass(BlockExtention.class);
    verify(latest).onNext(single.capture());
    Assert.assertEquals(proof, single.getValue().getPqProof());

    StreamObserver<BlockExtention> byNumber = mock(StreamObserver.class);
    api.getBlockByNum2(NumberMessage.newBuilder().setNum(1).build(), byNumber);
    verify(byNumber).onNext(single.capture());
    Assert.assertEquals(proof, single.getValue().getPqProof());

    StreamObserver<BlockListExtention> latestList = mock(StreamObserver.class);
    api.getBlockByLatestNum2(NumberMessage.newBuilder().setNum(2).build(), latestList);
    ArgumentCaptor<BlockListExtention> list = ArgumentCaptor.forClass(BlockListExtention.class);
    verify(latestList).onNext(list.capture());
    Assert.assertTrue(list.getValue().getBlock(0).getPqProof().isEmpty());
    Assert.assertEquals(proof, list.getValue().getBlock(1).getPqProof());
  }
}
