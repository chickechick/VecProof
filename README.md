# VecProof — 基于向量承诺零知识证明的区块链数据交易验证系统

[![Solidity](https://img.shields.io/badge/Solidity-0.8.24--0.9.0-363636?logo=solidity)](./contracts)
[![Curve](https://img.shields.io/badge/Curve-BN254%20(alt__bn128)-2563eb)](./src/crypto)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.x-3178c6?logo=typescript)](./src)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./package.json)

**VecProof** 是一个面向区块链数据交易场景的零知识验证原型系统，采用基于 BN254 曲线的向量承诺（**ZK-KZG / Pedersen-KZG**），结合链下分块存储、链上承诺摘要与资金托管合约，并与无陷门 R1CS/QAP Groth16 及传统 Keccak256 Merkle 树在同一本地 Cancún EVM 环境下进行了实测对比。

- 技术原理与真实公开数据集实测文章：[docs/ARTICLE.md](./docs/ARTICLE.md)
- 工程规划与演进路线：[docs/PLAN.md](./docs/PLAN.md)

---

## 核心设计

- **固定证明大小**：单点 ZK-KZG 打开证明为 1 个 BN254 $\mathbb{G}_1$ 点（32 字节压缩 / 64 字节未压缩）；多点批量打开（BDFG20）为 2 个 $\mathbb{G}_1$ 点（64 字节压缩 / 128 字节未压缩），不随分块数 $N$ 或批量数 $k$ 增长。
- **0 次 $\mathbb{G}_2$ 标量乘、固定 2 次配对**：链上校验改写为 $e(C - y G_1 + z \pi, [1]_2) \cdot e(-\pi, [s]_2) = 1$，适配以太坊 `alt_bn128` 预编译（`0x06`/`0x07`/`0x08`）。
- **双隐私模式**：
  - `PublicZK`：通过消失多项式盲化 $f'(X) = f(X) + (X^N - 1)\cdot r(X)$ 隐藏未查询分块，支持单点与 BDFG20 批量验证。
  - `PrivatePedersenZK`：采用 Pedersen-KZG（$C = [f(s)]_1 + [r(s)]_H$）与 Okamoto 知识证明 $(R, s_y, s_r)$，链上不暴露被查询分块的明文摘要 $y$。
- **链上托管闭环**：`VecProofMarket.sol` 实现承诺发布、买方下单托管、证明验真自动放款、篡改拦截回滚以及超时退款。

---

## 快速开始

环境要求：Node.js >= 20、pnpm（或 npm）。所有合约均在本地 `@ethereumjs/vm`（Cancún 规则与真实 `alt_bn128` 预编译 Gas 计费）中执行，无需外接 RPC 节点。

```bash
pnpm install
pnpm compile           # 编译 contracts/ 下 5 个 Solidity 合约
pnpm test              # 运行 6 组单元与集成测试（含无陷门 R1CS Groth16 验证）
pnpm demo              # 运行端到端数据交易与篡改拦截 CLI 演示
pnpm benchmark:public  # 运行真实公开数据集（18.3 MB）磁盘存取 + EVM 基准测试
pnpm ui                # 启动本地交互演示台 (http://127.0.0.1:4173)
```

---

## 真实公开数据集实测结果

以下结果由 `pnpm benchmark:public` 实测得出（完整 JSON 见 [benchmarks/public-data-results.json](./benchmarks/public-data-results.json)）。

- **测试环境**：Windows 11 Pro for Workstations (`10.0.26340`, `win32-x64`) · Intel(R) Core(TM) i9-14900HX（16 逻辑核心，单线程执行）· 31.62 GB RAM · Node.js `v24.21.0` · `solc 0.9.0`（`optimizer=200`, `viaIR`, `cancun`）· `@ethereumjs/vm 10.2.0` · `@noble/curves 2.5.1`。
- **有效性边界说明**：受硬件配置、单线程纯 TypeScript 执行、本地磁盘缓存及进程内 EVM 仿真条件限制，下文耗时数据（ms）仅严格适用于上述当前测试环境，更换硬件、实现语言或部署至真实公链/分布式存储网络时绝对值将发生变化；Gas 与证明大小在相同 Cancún 规则与编译器配置下具有确定性。全部结论仅在本文给定的分块策略、电路规模与样本范围内有效。

测试使用三份真实公开数据集（均按 32 KB 分块落盘至本地磁盘，查询阶段均包含真实磁盘读取与哈希计算；Groth16 基线为 64 轮 MiMC-5 Merkle 电路的无陷门 R1CS/QAP 实现，与 VecProof 共用同一纯 TypeScript Pippenger MSM）：

### 1. 单点查询验证对比

| 数据集（大小 / 分块 / $N$） | 方案 | 查询耗时 (ms) | 链下验证 (ms) | 链上总交易 Gas | 证明大小 (压缩/未压缩) | 零知识属性 |
| --- | --- | ---: | ---: | ---: | :---: | --- |
| `world-cities.csv`<br/>1.51 MB · 49 块 · $N=64$ | VecProof（磁盘预索引） | 0.662 | 17.55 | 156,088 | 32 B / 64 B | 隐藏未查询分块 |
| | VecProof（按需计算） | 27.71 | 17.55 | 156,088 | 32 B / 64 B | 隐藏未查询分块 |
| | VecProof（Pedersen 隐私） | 32.17 | 17.57 | 175,378 | 160 B / 256 B | 隐藏未查询分块与当前值 |
| | Groth16（1,182 R1CS 约束） | 1,857.84 | 27.50 | 272,327 | 128 B / 256 B | 零知识（R1CS 电路） |
| | Keccak256 Merkle（非 ZK） | 0.191 | 0.130 | 28,322 | 192 B | 无（暴露兄弟哈希） |
| `usgs-earthquakes-30d.geojson`<br/>7.40 MB · 237 块 · $N=256$ | VecProof（磁盘预索引） | 0.519 | 13.91 | 156,100 | 32 B / 64 B | 隐藏未查询分块 |
| | VecProof（按需计算） | 59.81 | 13.91 | 156,100 | 32 B / 64 B | 隐藏未查询分块 |
| | VecProof（Pedersen 隐私） | 70.75 | 18.71 | 175,390 | 160 B / 256 B | 隐藏未查询分块与当前值 |
| | Groth16（1,576 R1CS 约束） | 2,056.60 | 26.11 | 272,291 | 128 B / 256 B | 零知识（R1CS 电路） |
| | Keccak256 Merkle（非 ZK） | 0.207 | 0.157 | 30,151 | 256 B | 无（暴露兄弟哈希） |
| `vega-flights-200k.json`<br/>9.41 MB · 302 块 · $N=512$ | VecProof（磁盘预索引） | 0.623 | 14.50 | 156,112 | 32 B / 64 B | 隐藏未查询分块 |
| | VecProof（按需计算） | 105.16 | 14.50 | 156,112 | 32 B / 64 B | 隐藏未查询分块 |
| | VecProof（Pedersen 隐私） | 119.90 | 17.89 | 175,378 | 160 B / 256 B | 隐藏未查询分块与当前值 |
| | Groth16（1,773 R1CS 约束） | 2,358.38 | 29.46 | 272,291 | 128 B / 256 B | 零知识（R1CS 电路） |
| | Keccak256 Merkle（非 ZK） | 0.155 | 0.148 | 31,047 | 288 B | 无（暴露兄弟哈希） |

### 2. 批量查询对比（`vega-flights-200k.json`，9.41 MB，$N=512$）

| 批量大小 $k$ | VecProof BDFG20 Gas | VecProof 证明大小 | VecProof 证明耗时 (ms) | Merkle 批量 Gas / 大小 | Groth16 × $k$ 估算 Gas / 大小 |
| ---: | ---: | :---: | ---: | :---: | :---: |
| 4 | 192,092 | 64 B / 128 B | 216.04 | 61,210 / 1,152 B | 1,089,164 / 1,024 B |
| 8 | 233,006 | 64 B / 128 B | 218.84 | 99,142 / 2,304 B | 2,178,328 / 2,048 B |
| 16 | 369,793 | 64 B / 128 B | 218.68 | 175,222 / 4,608 B | 4,356,656 / 4,096 B |

预处理开销与方案局限性详见 [docs/ARTICLE.md](./docs/ARTICLE.md)。

---

## 项目目录结构

```text
VecProof/
├── contracts/
│   ├── BN254.sol                    # BN254 预编译封装 (0x05/0x06/0x07/0x08)
│   ├── VecProofVerifier.sol         # ZK-KZG 单点 / BDFG20 批量 / Pedersen 隐私验证
│   ├── VecProofMarket.sol           # 数据交易托管与自动结算合约
│   ├── Groth16BaselineVerifier.sol  # 标准 4 配对 Groth16 基准验证合约
│   └── MerkleBaselineVerifier.sol   # Keccak256 Merkle 证明基准合约
├── src/
│   ├── crypto/
│   │   ├── field.ts                 # BN254 标量域、多项式与基-2 FFT/INTT
│   │   ├── srs.ts                   # 开发用 SRS 与 Pippenger G1/G2 MSM
│   │   ├── kzg.ts                   # ZK-KZG / BDFG20 / Pedersen-KZG + Okamoto PoK
│   │   ├── groth16.ts               # 无陷门 R1CS/QAP Groth16 (64 轮 MiMC-5 Merkle)
│   │   └── baselines.ts             # Keccak256 Merkle 树基线
│   ├── storage/chunkStore.ts        # 链下内容寻址分块存储与磁盘证明索引
│   ├── evm/                         # solc 编译与 @ethereumjs/vm 本地 Cancún EVM
│   └── market/service.ts            # 数据交易端到端业务编排
├── scripts/
│   ├── compile-contracts.ts         # 编译 Solidity 合约
│   ├── demo.ts                      # 命令行端到端演示
│   ├── benchmark.ts                 # 合成规模扩展性基准测试
│   ├── benchmark-public-data.ts     # 真实公开数据集 + 磁盘 I/O + 真实 R1CS Groth16 基准
│   └── server.ts                    # Web 交互演示台服务
├── web/                             # 静态演示台前端
├── tests/vecproof.test.ts           # 自动化测试套件
├── benchmarks/                      # 实测 JSON 结果
└── docs/
    ├── PLAN.md                      # 工程规划文档
    └── ARTICLE.md                   # 技术原理与实测分析文章
```

---

## 安全声明

`src/crypto/srs.ts` 在本地确定性生成开发测试用 SRS，仅供教学、研究与本地验证使用。任何生产环境部署均须使用公开可验证的多方安全计算仪式（Powers of Tau MPC）生成的 SRS。

## License

MIT
