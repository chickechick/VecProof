# VecProof 项目规划（工程设计与演进路线）

> 目标：构建一个**密码学严谨、链上链下闭环、可真实复现基准对比**的区块链数据交易验证系统，采用基于向量承诺（Vector Commitment, **ZK-KZG / Pedersen-KZG**）的零知识证明方案，在**查询/证明时间、验证时间、链上 Gas 消耗、证明大小**四个核心维度全面优于传统零知识证明方案（如基于 R1CS/Groth16 的 Merkle 成员证明）。

---

## 一、核心问题与技术选型

### 1.1 传统方案痛点
在区块链数据交易（Data Trading）场景中，卖方在链下持有大规模数据集（$N$ 个数据分块），买方在付款结算前需要验证“卖方确实拥有对应承诺的数据且分块未被篡改”，同时不能泄露未购买的数据内容。

| 方案 | 证明大小 | 链上验证配对/哈希 | 隐私性（零知识） | 大数据集扩展性 |
| --- | --- | --- | --- | --- |
| 朴素全量上链哈希 | $O(N)$ | $O(N)$ 次哈希 | 无 | 不可用 |
| 传统 Merkle 树证明 | $O(\log N) \times 32\text{ B}$ | $O(\log N)$ 次 keccak256 | **无**（暴露兄弟节点哈希） | 随深度线性增长 |
| 传统 ZK-SNARK (Groth16 + Merkle) | 256 B (A,B,C 3群元素) | **4 次配对** + 标量乘 | 有（但电路包含 $O(\log N)$ 哈希约束） | 证明生成随深度显著变慢 |
| **VecProof (ZK-KZG 单点/批量)** | **1 个 G1 点 (32B 压缩 / 64B 未压缩)**；批量 **2 个 G1 点** | **固定 2 次配对，0 次 G2 标量乘** | **强**（消失多项式盲化 + 可选 Pedersen 隐藏值） | **验证时间与 Gas 恒定 $O(1)$** |

### 1.2 核心密码学设计（BN254 / `alt_bn128`）
选用以太坊原生预编译支持的 **BN254** 曲线（`0x06` ecAdd、`0x07` ecMul、`0x08` ecPairing）：

1. **数据分块与域映射**
   - 将原始数据切分为 $N$ 个定长分块（Chunk），存入内容寻址的链下存储目录（模拟 IPFS/Filecoin）。
   - 每个分块映射为 BN254 标量域元素：$v_i = \text{keccak256}(\text{chunk}_i) \bmod r$。
   - 构造评估域 $\Omega = \{1, \omega, \omega^2, \dots, \omega^{N-1}\}$（或小型整数域/乘法子群域），通过拉格朗日插值得到唯一多项式 $f(X)$ 满足 $f(\omega_i) = v_i$。

2. **模式 A：ZK-KZG 向量承诺（公开抽检模式，隐藏未查询分块）**
   - 使用消失多项式盲化：$f'(X) = f(X) + Z_\Omega(X) \cdot r(X)$，其中 $Z_\Omega(X) = \prod_{i=0}^{N-1}(X - \omega_i)$，$r(X)$ 为随机盲化多项式（度数为 $t$）。
   - 链上仅存一个 G1 承诺摘要：$C = [f'(s)]_1$（64B 未压缩 / 32B 压缩）。
   - 对任意 $i$，因 $Z_\Omega(\omega_i) = 0$，恒有 $f'(\omega_i) = v_i$；未查询分块在 $t$ 次查询内信息论隐藏。
   - **单点打开（0 G2-mul 恒等式）**：
     $$q(X) = \frac{f'(X) - y}{X - z}, \quad \pi = [q(s)]_1$$
     链上验证（**仅 1 次 `ecMul` + 2 次 `ecAdd` + 2 次配对**）：
     $$e(C - [y]_1 + z \cdot \pi, [1]_2) \cdot e(-\pi, [s]_2) = 1$$
   - **批量打开（BDFG20 / Shplonk 风格）**：
     针对 $k$ 个查询点 $\{(z_j, y_j)\}_{j=1}^k$，构造插值多项式 $I(X)$ 和消失多项式 $Z(X)=\prod(X-z_j)$，计算 $q(X)=(f'(X)-I(X))/Z(X)$ 并提交 $\pi=[q(s)]_1$；通过 Fiat-Shamir 挑战 $\zeta = H(C, z, y, \pi)$ 构造线性化多项式 $g(X) = f'(X) - I(\zeta) - Z(\zeta)q(X)$ 并提交 $W = [g(s)/(s-\zeta)]_1$。
     链上验证：**仍为 2 次配对、0 次 G2 标量乘、固定 2 个 G1 点证明大小**！

3. **模式 B：Pedersen-KZG + Okamoto 知识证明（隐私结算模式，链上不暴露分块摘要明文）**
   - 引入 nothing-up-my-sleeve 独立生成元 $H = \text{HashToG1}(\text{"VecProof-H-Generator"})$。
   - 承诺：$C = [f(s)]_1 + [r(s)]_H$；打开值以 Pedersen 承诺呈现：$P = y G_1 + r(z) H$。
   - 附加 **Okamoto / Schnorr 知识证明** $(R, s_y, s_r)$ 证明卖方确实知晓打开 $P$ 的 $(y, r(z))$（防止恶意伪造 $P$）。
   - 链上验证：验证 $s_y G_1 + s_r H = R + c P$ 以及 $e(C - P + z \pi, [1]_2) \cdot e(-\pi, [s]_2) = 1$。
   - **零明文上链**，仍只需 2 次配对！

### 1.3 技术栈选择
- **智能合约**：Solidity `^0.8.24`（兼容 solc / Hardhat / Foundry / Remix）
- **链下密码学与编排**：TypeScript + `@noble/curves` (BN254) + `@noble/hashes` + `ethers v6`
- **本地 EVM 运行与真实 Gas 计量**：`solc` + `@ethereumjs/vm`（完整 Cancún 主网规则与真实 `alt_bn128` 预编译 Gas 计费，零外部节点依赖，开箱即跑）
- **交互演示台**：原生轻量 HTTP 服务（`scripts/server.ts`）+ 现代静态前端（`web/`），直连真实密码学引擎与真实本地 EVM 合约

---

## 二、分阶段开发里程碑

| 阶段 | 任务 | 交付物 | 状态 |
| --- | --- | --- | --- |
| **M1** | 工程初始化与文档规划 | `package.json`, `tsconfig.json`, `docs/PLAN.md`, `README.md` | 进行中 |
| **M2** | 智能合约层实现 | `BN254.sol`, `VecProofVerifier.sol`, `VecProofMarket.sol`, `Groth16BaselineVerifier.sol`, `MerkleBaselineVerifier.sol` | 待开始 |
| **M3** | 密码学与基准对比层 | `field.ts`, `srs.ts`, `kzg.ts`, `baselines.ts` | 待开始 |
| **M4** | 链下存储与交易服务 | `chunkStore.ts`, `evmRunner.ts`, `market/service.ts` | 待开始 |
| **M5** | 端到端测试与基准测试 | `tests/*.test.ts`, `scripts/demo.ts`, `scripts/benchmark.ts`, `benchmarks/results.json` | 待开始 |
| **M6** | 交互式 Web 演示台 | `scripts/server.ts`, `web/index.html`, `web/styles.css`, `web/app.js` | 待开始 |
| **M7** | 文档定稿与数据回填 | 将真实实测表格与截图说明写入 `README.md` | 待开始 |

---

## 三、验收标准（Definition of Done）

1. **合约可编译且真实上链执行**：全部 5 个 Solidity 合约通过 `solc` 编译无报错，并在 `@ethereumjs/vm` 本地 EVM 上完成部署、调用与真实 Gas 采样。
2. **密码学正确性与安全性测试全通过**：
   - 单点 / 批量 / 隐私模式合法证明 100% 通过链下与链上双重验证；
   - 篡改数据块、伪造索引、篡改证明点、重放/伪造 Okamoto 知识证明等负样本 100% 被拒绝（revert）。
3. **交易闭环完整**：发布数据集 → 链下分块落盘 → 买方下单托管 ETH → 卖方提交 ZK-KZG 证明 → 链上验真自动放款；超时未履约支持买方退款。
4. **实测基准对比可复现**：`pnpm benchmark` 真正运行并输出 `N = 16, 64, 256, 1024` 与批量 `k = 1, 4, 8, 16` 下的查询时间、验证时间、真实 EVM Gas、证明大小，并在 `README.md` 与 Web 演示台同步展示。
5. **一键体验流畅**：`pnpm demo` 与 `pnpm ui` 零配置直接可用。

---

## 四、后续生产化演进路线

- **安全 SRS 仪式**：从本地开发用可信初始化替换为公开多方参与的 Powers of Tau MPC 仪式（或接入 EIP-4844 / Hermez SRS）。
- **高性能加速**：将多项式插值与多标量乘法（MSM）迁移至 Rust + WASM / GPU，支持 $N \ge 2^{16}$ 毫秒级证明。
- **曲线升级**：支持 BLS12-381（兼容 EIP-2537 预编译与 EIP-4844 Blob 体系）。
- **真实去中心化存储与加密交付**：接入 IPFS / Filecoin / Arweave 存放密文分块，配合门限密钥交换或代理重加密完成公平交付。
- **跨数据集聚合**：支持多卖家/多数据集的批量聚合证明与 Layer-2 结算。
