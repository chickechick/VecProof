# VecProof 项目规划（工程设计与范围说明）

> 目标：构建一个可本地编译运行、链上链下闭环的区块链数据交易验证原型系统，采用基于 BN254 向量承诺（ZK-KZG / Pedersen-KZG）的零知识证明方法，并在同一本地 Cancún EVM 与纯 TypeScript 环境下，与无陷门 R1CS/QAP Groth16 及传统 Keccak256 Merkle 树进行真实数据集与磁盘存取对比测试。

---

## 一、核心问题与技术选型

### 1.1 方案结构对比
在区块链数据交易场景中，卖方在链下持有分块数据集（$N$ 个分块），买方在资金结算前需要验证目标分块与链上承诺一致。不同验证路线在隐私性、证明大小、链上验证成本与证明生成复杂度上存在以下取舍：

| 方案 | 证明大小 | 链上验证运算 | 零知识属性 | 复杂度权衡 |
| --- | --- | --- | --- | --- |
| 全量数据哈希上链 | $O(N)$ | $O(N)$ 次哈希 | 无 | 随数据量线性增长 |
| 传统 Keccak256 Merkle 树 | $O(\log N) \times 32\text{ B}$ | $O(\log N)$ 次 keccak256 | 无（暴露兄弟节点哈希） | 链上 Gas 最低，但无隐私且批量证明按 $k \log N$ 增长 |
| 传统 Groth16（Merkle R1CS 电路） | 256 B（未压缩） / 128 B（压缩） | 4 次配对 + 公开输入标量乘 | 有 | 证明生成复杂度 $O(\log N \cdot C_{\text{hash}})$，链上验证为恒定 4 配对 |
| VecProof（ZK-KZG 单点 / BDFG20 批量） | 单点 64 B / 32 B；批量 128 B / 64 B | 固定 2 次配对，0 次 $\mathbb{G}_2$ 标量乘 | 有（消失多项式盲化 / 可选 Pedersen 隐藏值） | 链上验证与证明大小恒定 $O(1)$；按需单点证明复杂度为 $O(N)$，可通过离线索引换取 $O(1)$ 磁盘查询 |

### 1.2 核心密码学设计（BN254 / `alt_bn128`）
选用以太坊主网预编译原生支持的 BN254 曲线（`0x05` modExp、`0x06` ecAdd、`0x07` ecMul、`0x08` ecPairing）：

1. **数据分块与域映射**
   - 将原始数据切分为定长分块（如 32 KB），存入本地内容寻址目录 `data/store/`。
   - 每个分块映射为 BN254 标量域元素：$v_i = \text{keccak256}(\text{chunk}_i) \bmod r$，补齐至 2 的幂次 $N$。
   - 在乘法子群 $\Omega = \{1, \omega, \omega^2, \dots, \omega^{N-1}\}$ 上通过基-2 逆数论变换（INTT）插值得到多项式 $f(X)$ 满足 $f(\omega^i) = v_i$。

2. **模式 A：ZK-KZG 向量承诺（公开抽检模式，隐藏未查询分块）**
   - 使用消失多项式盲化：$f'(X) = f(X) + (X^N - 1) \cdot r(X)$，$r(X)$ 为随机盲化多项式（阶数 $t$），链上发布单个 $\mathbb{G}_1$ 承诺 $C = [f'(s)]_1$（64 B 未压缩 / 32 B 压缩）。
   - 单点打开（0 次 $\mathbb{G}_2$ 标量乘恒等式）：
     $$q(X) = \frac{f'(X) - y}{X - z}, \qquad \pi = [q(s)]_1$$
     链上验证（2 次 `ecMul` + 2 次 `ecAdd` + 2 次配对）：
     $$e(C - y \cdot G_1 + z \cdot \pi,\; [1]_2) \cdot e(-\pi,\; [s]_2) = 1$$
   - 多点批量打开（BDFG20 风格）：针对 $k$ 个查询点构造 $I(X)$ 与 $Z(X)=\prod(X-z_j)$，提交 $\pi=[q(s)]_1$ 与线性化商承诺 $W=[w(s)]_1$，链上验证仍为 2 次配对、0 次 $\mathbb{G}_2$ 标量乘，证明大小固定为 2 个 $\mathbb{G}_1$ 点。

3. **模式 B：Pedersen-KZG + Okamoto 知识证明（隐私结算模式，链上不暴露分块摘要明文）**
   - 引入 nothing-up-my-sleeve 独立生成元 $H = \text{HashToG1}(\text{"VecProof-H-Generator-v1"})$。
   - 承诺 $C = [f(s)]_1 + [r(s)]_H$；查询点打开为 Pedersen 承诺 $P = y G_1 + r(z) H$，并附带 Okamoto 知识证明 $(R, s_y, s_r)$ 证明卖方知晓打开 $P$ 的 $(y, r(z))$。
   - 链上校验 $s_y G_1 + s_r H = R + c P$ 与 $e(C - P + z \pi, [1]_2) \cdot e(-\pi, [s]_2) = 1$，不暴露明文 $y$。

### 1.3 技术栈选择
- **智能合约**：Solidity `>=0.8.24 <0.10.0`（本地使用 `solc 0.9.0` + `viaIR` + `cancun` 编译）
- **链下密码学与编排**：TypeScript + `@noble/curves 2.5.1` (BN254) + `@noble/hashes 2.5.1` + `ethers 6.18.0`
- **本地 EVM 与 Gas 计量**：`@ethereumjs/vm 10.2.0`（Cancún 主网硬分叉规则，包含真实 `alt_bn128` 预编译 Gas 计费）
- **交互演示台**：Node.js 原生 HTTP 服务（`scripts/server.ts`）+ 静态前端（`web/`）

---

## 二、分阶段开发里程碑

| 阶段 | 任务 | 交付物 | 状态 |
| --- | --- | --- | --- |
| **M1** | 工程初始化与文档规划 | `package.json`, `tsconfig.json`, `docs/PLAN.md`, `README.md` | 已完成 |
| **M2** | 智能合约层实现 | `BN254.sol`, `VecProofVerifier.sol`, `VecProofMarket.sol`, `Groth16BaselineVerifier.sol`, `MerkleBaselineVerifier.sol` | 已完成 |
| **M3** | 密码学与无陷门基线实现 | `field.ts`, `srs.ts`, `kzg.ts`, `groth16.ts`, `baselines.ts` | 已完成 |
| **M4** | 链下存储、索引与交易服务 | `chunkStore.ts`, `compiler.ts`, `localChain.ts`, `market/service.ts` | 已完成 |
| **M5** | 测试套件与真实公开数据集基准 | `tests/vecproof.test.ts`, `scripts/demo.ts`, `scripts/benchmark.ts`, `scripts/benchmark-public-data.ts`, `benchmarks/public-data-results.json` | 已完成 |
| **M6** | 交互式 Web 演示台 | `scripts/server.ts`, `web/index.html`, `web/styles.css`, `web/app.js` | 已完成 |
| **M7** | 技术文章与实测数据定稿 | `docs/ARTICLE.md`, `README.md` | 已完成 |

---

## 三、验收标准（Definition of Done）

1. **合约编译与本地 EVM 执行**：全部 5 个 Solidity 合约通过 `solc` 编译无报错，并在 `@ethereumjs/vm` 上完成部署、调用与 Gas 计量。
2. **密码学正反样本验证**：
   - 单点、批量、隐私模式与无陷门 R1CS Groth16 的合法证明在链下与链上均通过验证；
   - 篡改数据块摘要、证明点或 Okamoto 响应等负样本在合约层被拒绝（返回 `false` 或 `revert`）。
3. **交易托管闭环**：发布承诺 → 买方下单托管 → 卖方验真放款；超时未履约支持买方退款。
4. **真实公开数据与磁盘存取复现**：`pnpm benchmark:public` 下载并落盘三份公开数据集（约 18.3 MB），输出完整实测 JSON，并在 `docs/ARTICLE.md` 与 `README.md` 记录软硬件环境与有效性边界。

---

## 四、后续可改进方向与技术前提（当前原型未实现）

以下方向仅作为后续工程化参考，均未在本原型中实现或实测：

- **替换开发用 SRS**：公开模式（`PublicZK`）在 BN254 上可接入公开的 Perpetual Powers of Tau（如 Hermez） ceremonies 产物以消除单方陷门风险；若需同时保留 `PrivatePedersenZK` 模式，则还需额外执行含独立生成元 $H$ 幂次 $[s^i]_H$ 的多方仪式，不能直接复用仅含单生成元 $[s^i]_1$ 的既有 BN254 SRS（注：EIP-4844 KZG 仪式 SRS 位于 BLS12-381 曲线，不能直接用于 BN254 合约）。
- **离线全量预计算与底层计算加速**：当前纯 TypeScript 逐点预计算复杂度为 $O(N^2)$（实测 $N=512$、302 块耗时 33.7 秒）。后续可引入 Feist-Khovratovich（FK20）$O(N \log N)$ 算法降低全量建索引复杂度，并将有限域与 MSM 计算迁移至 Rust / C++ 或 GPU 后端以缩短计算时间；具体耗时需以目标硬件与实现实测为准。
- **曲线迁移至 BLS12-381**：若目标链启用 EIP-2537 预编译且需要更高安全级别（约 128-bit 相对 BN254 约 100-bit），可将曲线迁移至 BLS12-381，但需接受更大的群元素体积（$\mathbb{G}_1$ 压缩 48 字节 / 未压缩 96 字节）及相应的预编译 Gas 差异。
- **密文交付与公平交换**：当前原型仅解决“分块完整性与成员证明”，尚未解决链下密文交付的原子公平性（即买方在未获得解密密钥前确认密文确实解密为承诺明文，或卖方在交出密钥后保证收款）。该问题在密码学上无法仅靠普通加密解决，通常需结合可验证加密电路、乐观争议仲裁机制或受托执行环境（TEE），会引入额外的电路或信任假设开销。
- **多数据集聚合验证**：多个不同承诺 $C_1, \dots, C_m$ 的打开理论上可通过多承诺批量打开方案（如 SHPlonk）合并为单次 2-Pairing 检查，但 calldata 仍随承诺与求值点数量增长，且需要配套的多订单批处理结算合约设计。
