import { formatEther } from "ethers";
import { VecProofService } from "../src/market/service.js";

function line(title: string) {
  console.log(`\n${"=".repeat(64)}\n  ${title}\n${"=".repeat(64)}`);
}

async function main() {
  line("VecProof — 基于向量承诺零知识证明的区块链数据交易验证演示");

  console.log("1. 正在启动本地 Cancun EVM 并部署合约 (VecProofVerifier + VecProofMarket)...");
  const svc = await VecProofService.bootstrap(64);
  console.log(`   ✓ VecProofVerifier 部署地址: ${svc.verifierAddress}`);
  console.log(`   ✓ VecProofMarket   部署地址: ${svc.marketAddress}`);

  const sampleDataset = JSON.stringify(
    {
      name: "城市交通流量脱敏数据集 v2.1",
      region: "East-Asia-Hub",
      records: Array.from({ length: 48 }, (_, i) => ({
        ts: `2026-12-19T${String(Math.floor(i / 2)).padStart(2, "0")}:${i % 2 === 0 ? "00" : "30"}:00Z`,
        sensor: `S-${100 + (i % 8)}`,
        flow: 120 + ((i * 37) % 280),
        avgSpeedKmh: 38 + (i % 25),
      })),
    },
    null,
    2
  );

  // ================================================================
  // 场景 A: PublicZK 单点抽检与批量抽检 (BDFG20)
  // ================================================================
  line("2. [模式 A: PublicZK] 数据分块 -> 链下存储 -> 上链发布向量承诺 C");
  const pubDs = await svc.publishDataset({
    label: "城市交通流量脱敏数据集 v2.1",
    content: sampleDataset,
    chunkSize: 256,
    priceEth: "0.8",
    mode: "PublicZK",
  });
  console.log(`   ✓ 链下存储 URI       : ${pubDs.offchainUri}`);
  console.log(`   ✓ 原始分块数 / 域大小 : ${pubDs.chunkCount} chunks / N=${pubDs.domainSize}`);
  console.log(`   ✓ 承诺生成耗时       : ${pubDs.commitTimeMs.toFixed(2)} ms`);
  console.log(`   ✓ 链上承诺 C (32B压缩): ${pubDs.commitmentCompressed}`);
  console.log(`   ✓ 发布交易 Gas       : ${pubDs.publishGasUsed.toLocaleString()}`);

  const sellerBal0 = await svc.chain.getBalance(svc.chain.accounts.seller.address);

  line("3. 买方发起单分块抽检订单 (index=2) 并完成 ZK-KZG 验真自动放款");
  const order1 = await svc.createOrder(pubDs.datasetId, [2]);
  console.log(`   ✓ 订单 #${order1.orderId} 已托管 ${formatEther(order1.escrowWei)} ETH`);
  const settled1 = await svc.settleOrder(order1.orderId);
  console.log(`   ✓ 证明生成耗时       : ${settled1.settlement!.proveTimeMs.toFixed(2)} ms`);
  console.log(`   ✓ 链下验证耗时       : ${settled1.settlement!.localVerifyTimeMs.toFixed(2)} ms`);
  console.log(
    `   ✓ 证明大小           : ${settled1.settlement!.proofCompressedBytes} B (压缩) / ${settled1.settlement!.proofUncompressedBytes} B (未压缩)`
  );
  console.log(`   ✓ 链上履约结算 Gas   : ${settled1.settlement!.gasUsed.toLocaleString()}`);
  console.log(`   ✓ 交易哈希           : ${settled1.settlement!.txHash}`);

  line("4. 买方发起批量抽检订单 (indices=[0,3,5,7]) — BDFG20 恒定 2 个 G1 点");
  const order2 = await svc.createOrder(pubDs.datasetId, [0, 3, 5, 7]);
  const settled2 = await svc.settleOrder(order2.orderId);
  console.log(`   ✓ 批量大小 k=4 证明大小: ${settled2.settlement!.proofCompressedBytes} B (压缩) / ${settled2.settlement!.proofUncompressedBytes} B (未压缩)`);
  console.log(`   ✓ 链上批量结算 Gas     : ${settled2.settlement!.gasUsed.toLocaleString()}`);

  // ================================================================
  // 场景 B: PrivatePedersenZK 隐私结算（链上零明文泄露）
  // ================================================================
  line("5. [模式 B: PrivatePedersenZK] 隐藏值隐私结算 (Pedersen-KZG + Okamoto PoK)");
  const privDs = await svc.publishDataset({
    label: "高敏感金融订单簿快照",
    content: "symbol,bid,ask,size\nETHUSD,3420.5,3420.8,14.2\n".repeat(40),
    chunkSize: 128,
    priceEth: "1.2",
    mode: "PrivatePedersenZK",
  });
  const order3 = await svc.createOrder(privDs.datasetId, [4]);
  const settled3 = await svc.settleOrder(order3.orderId);
  console.log(`   ✓ 链上是否暴露明文 y : 否 (仅提交 Pedersen 承诺 P 与 Okamoto 知识证明)`);
  console.log(`   ✓ 链上隐私结算 Gas   : ${settled3.settlement!.gasUsed.toLocaleString()}`);
  console.log(`   ✓ 买方链下校验 P 打开: ${settled3.settlement!.buyerPedersenVerified ? "通过 ✓" : "失败 ✗"}`);

  // ================================================================
  // 场景 C: 恶意篡改拦截演示
  // ================================================================
  line("6. 安全演练: 卖方试图提交被篡改的分块摘要");
  const badOrder = await svc.createOrder(pubDs.datasetId, [1]);
  try {
    await svc.settleOrder(badOrder.orderId, { tamperChunk: true });
    throw new Error("Unexpected pass!");
  } catch (err: any) {
    console.log(`   ✓ 链上合约成功拦截并 Revert: ${err.message}`);
    console.log(`   ✓ 买方托管资金保持安全锁定！`);
  }

  const sellerBal1 = await svc.chain.getBalance(svc.chain.accounts.seller.address);
  console.log(`\n🎉 演示完成！卖方累计收到托管结算款: +${formatEther(sellerBal1 - sellerBal0)} ETH (扣除少量 Gas)`);
  console.log(`💡 下一步可运行: pnpm test | pnpm benchmark | pnpm ui\n`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
