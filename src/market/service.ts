import { performance } from "node:perf_hooks";
import { Interface, parseEther } from "ethers";
import {
  BatchOpenProof,
  CommittedDataset,
  PrivacyMode,
  PrivateOpenProof,
  SingleOpenProof,
  chunkData,
  commitVector,
  openBatch,
  openPrivate,
  openSingle,
  verifyBuyerPedersenOpening,
  verifyLocalBatch,
  verifyLocalPrivate,
  verifyLocalSingle,
} from "../crypto/kzg.js";
import { SRS, compressG1Hex, createSRS, g1ToTuple, g2ToTuple, uncompressG1Hex } from "../crypto/srs.js";
import { CompiledContract, loadCompiledContract } from "../evm/compiler.js";
import { LocalChain } from "../evm/localChain.js";
import { OffchainChunkStore, StoredDatasetManifest } from "../storage/chunkStore.js";

export interface PublishedDatasetRecord {
  datasetId: number;
  label: string;
  seller: string;
  mode: PrivacyMode;
  priceEth: string;
  priceWei: bigint;
  chunkSize: number;
  chunkCount: number;
  domainSize: number;
  offchainUri: string;
  cid: string;
  manifest: StoredDatasetManifest;
  commitmentCompressed: string;
  commitmentUncompressed: string;
  commitTimeMs: number;
  publishTxHash: string;
  publishGasUsed: bigint;
  committed: CommittedDataset;
  rawChunks: Uint8Array[];
}

export interface OrderRecord {
  orderId: number;
  datasetId: number;
  buyer: string;
  queryIndices: number[];
  escrowWei: bigint;
  createTxHash: string;
  createGasUsed: bigint;
  status: "Escrowed" | "Settled" | "Refunded";
  settlement?: {
    kind: "single" | "batch" | "private";
    txHash: string;
    gasUsed: bigint;
    proveTimeMs: number;
    localVerifyTimeMs: number;
    localVerified: boolean;
    proofCompressedBytes: number;
    proofUncompressedBytes: number;
    proofPreview: Record<string, string>;
    buyerPedersenVerified?: boolean;
  };
}

/**
 * End-to-end VecProof Data Trading orchestrator connecting:
 *  - Off-chain chunk storage
 *  - ZK-KZG / Pedersen-KZG cryptography
 *  - On-chain Solidity verifier & escrow market on local Cancun EVM
 */
export class VecProofService {
  public readonly chain: LocalChain;
  public readonly srs: SRS;
  public readonly store: OffchainChunkStore;
  public readonly verifierArtifact: CompiledContract;
  public readonly marketArtifact: CompiledContract;
  public readonly verifierAddress: `0x${string}`;
  public readonly marketAddress: `0x${string}`;

  public readonly datasets = new Map<number, PublishedDatasetRecord>();
  public readonly orders = new Map<number, OrderRecord>();

  private constructor(
    chain: LocalChain,
    srs: SRS,
    store: OffchainChunkStore,
    verifierArtifact: CompiledContract,
    marketArtifact: CompiledContract,
    verifierAddress: `0x${string}`,
    marketAddress: `0x${string}`
  ) {
    this.chain = chain;
    this.srs = srs;
    this.store = store;
    this.verifierArtifact = verifierArtifact;
    this.marketArtifact = marketArtifact;
    this.verifierAddress = verifierAddress;
    this.marketAddress = marketAddress;
  }

  public static async bootstrap(maxDegree = 128, storeRoot?: string): Promise<VecProofService> {
    const chain = await LocalChain.create();
    const srs = createSRS(maxDegree);
    const store = new OffchainChunkStore(storeRoot);

    const verifierArtifact = loadCompiledContract("VecProofVerifier");
    const marketArtifact = loadCompiledContract("VecProofMarket");

    const vDeploy = await chain.deployContract("deployer", verifierArtifact, [
      g1ToTuple(srs.h),
      g2ToTuple(srs.sG2),
    ]);
    const mDeploy = await chain.deployContract("deployer", marketArtifact, [vDeploy.address]);

    return new VecProofService(
      chain,
      srs,
      store,
      verifierArtifact,
      marketArtifact,
      vDeploy.address,
      mDeploy.address
    );
  }

  public async publishDataset(params: {
    label: string;
    content: string | Uint8Array;
    chunkSize?: number;
    priceEth?: string;
    mode?: PrivacyMode;
  }): Promise<PublishedDatasetRecord> {
    const chunkSize = params.chunkSize ?? 128;
    const mode = params.mode ?? "PublicZK";
    const priceEth = params.priceEth ?? "0.5";
    const priceWei = parseEther(priceEth);

    const rawChunks = chunkData(params.content, chunkSize);
    const { uri, manifest } = this.store.putDataset(rawChunks, params.label, chunkSize);

    const t0 = performance.now();
    const committed = commitVector(rawChunks, this.srs, { mode, chunkSize });
    const commitTimeMs = performance.now() - t0;

    const modeEnum = mode === "PublicZK" ? 0 : 1;
    const tx = await this.chain.sendTx("seller", this.marketAddress, this.marketArtifact.abi, "publishDataset", [
      g1ToTuple(committed.commitment),
      BigInt(committed.originalChunkCount),
      BigInt(chunkSize),
      priceWei,
      committed.omega,
      uri,
      modeEnum,
    ]);

    const datasetId = Number(tx.decodedReturn[0]);
    const record: PublishedDatasetRecord = {
      datasetId,
      label: params.label,
      seller: this.chain.accounts.seller.address,
      mode,
      priceEth,
      priceWei,
      chunkSize,
      chunkCount: committed.originalChunkCount,
      domainSize: committed.domainSize,
      offchainUri: uri,
      cid: manifest.cid,
      manifest,
      commitmentCompressed: compressG1Hex(committed.commitment),
      commitmentUncompressed: uncompressG1Hex(committed.commitment),
      commitTimeMs,
      publishTxHash: tx.txHash,
      publishGasUsed: tx.gasUsed,
      committed,
      rawChunks,
    };

    this.datasets.set(datasetId, record);
    return record;
  }

  public async createOrder(
    datasetId: number,
    queryIndices: number[],
    durationSeconds = 3600
  ): Promise<OrderRecord> {
    const ds = this.datasets.get(datasetId);
    if (!ds) throw new Error(`Dataset ${datasetId} not found`);

    const tx = await this.chain.sendTx(
      "buyer",
      this.marketAddress,
      this.marketArtifact.abi,
      "createOrder",
      [BigInt(datasetId), queryIndices.map(BigInt), BigInt(durationSeconds)],
      ds.priceWei
    );

    const orderId = Number(tx.decodedReturn[0]);
    const order: OrderRecord = {
      orderId,
      datasetId,
      buyer: this.chain.accounts.buyer.address,
      queryIndices: [...queryIndices],
      escrowWei: ds.priceWei,
      createTxHash: tx.txHash,
      createGasUsed: tx.gasUsed,
      status: "Escrowed",
    };

    this.orders.set(orderId, order);
    return order;
  }

  public async settleOrder(
    orderId: number,
    options: { tamperChunk?: boolean } = {}
  ): Promise<OrderRecord> {
    const order = this.orders.get(orderId);
    if (!order) throw new Error(`Order ${orderId} not found`);
    const ds = this.datasets.get(order.datasetId)!;

    if (ds.mode === "PrivatePedersenZK") {
      if (order.queryIndices.length !== 1) {
        throw new Error("PrivatePedersenZK settlement supports single chunk index per order");
      }
      const idx = order.queryIndices[0];
      const t0 = performance.now();
      const proof: PrivateOpenProof = openPrivate(ds.committed, idx, this.srs);
      const proveTimeMs = performance.now() - t0;

      const t1 = performance.now();
      const localVerified = verifyLocalPrivate(
        ds.committed.commitment,
        proof.z,
        proof.pedersenP,
        proof.pi,
        proof.pokR,
        proof.sY,
        proof.sR,
        this.srs
      );
      const localVerifyTimeMs = performance.now() - t1;

      const submitSY = options.tamperChunk ? proof.sY + 1n : proof.sY;
      const tx = await this.chain.sendTx(
        "seller",
        this.marketAddress,
        this.marketArtifact.abi,
        "fulfillOrderPrivate",
        [
          BigInt(orderId),
          g1ToTuple(proof.pedersenP),
          g1ToTuple(proof.pi),
          g1ToTuple(proof.pokR),
          submitSY,
          proof.sR,
        ]
      );

      const buyerPedersenVerified = verifyBuyerPedersenOpening(
        proof.pedersenP,
        proof.offchainOpening.y,
        proof.offchainOpening.rZ,
        this.srs
      );

      order.status = "Settled";
      order.settlement = {
        kind: "private",
        txHash: tx.txHash,
        gasUsed: tx.gasUsed,
        proveTimeMs,
        localVerifyTimeMs,
        localVerified,
        proofCompressedBytes: proof.compressedBytes,
        proofUncompressedBytes: proof.uncompressedBytes,
        proofPreview: {
          pedersenP: compressG1Hex(proof.pedersenP),
          pi: compressG1Hex(proof.pi),
          pokR: compressG1Hex(proof.pokR),
          plaintextOnChain: "HIDDEN (0 bytes revealed)",
        },
        buyerPedersenVerified,
      };
      return order;
    }

    if (order.queryIndices.length === 1) {
      const idx = order.queryIndices[0];
      const t0 = performance.now();
      const proof: SingleOpenProof = openSingle(ds.committed, idx, this.srs);
      const proveTimeMs = performance.now() - t0;

      const t1 = performance.now();
      const localVerified = verifyLocalSingle(ds.committed.commitment, proof.z, proof.y, proof.pi, this.srs);
      const localVerifyTimeMs = performance.now() - t1;

      const submitY = options.tamperChunk ? proof.y + 1n : proof.y;
      const tx = await this.chain.sendTx(
        "seller",
        this.marketAddress,
        this.marketArtifact.abi,
        "fulfillOrderSingle",
        [BigInt(orderId), submitY, g1ToTuple(proof.pi)]
      );

      order.status = "Settled";
      order.settlement = {
        kind: "single",
        txHash: tx.txHash,
        gasUsed: tx.gasUsed,
        proveTimeMs,
        localVerifyTimeMs,
        localVerified,
        proofCompressedBytes: proof.compressedBytes,
        proofUncompressedBytes: proof.uncompressedBytes,
        proofPreview: {
          piCompressed: compressG1Hex(proof.pi),
          piUncompressed: uncompressG1Hex(proof.pi),
          chunkScalarY: "0x" + proof.y.toString(16).padStart(64, "0"),
        },
      };
      return order;
    } else {
      const t0 = performance.now();
      const proof: BatchOpenProof = openBatch(ds.committed, order.queryIndices, this.srs);
      const proveTimeMs = performance.now() - t0;

      const t1 = performance.now();
      const localVerified = verifyLocalBatch(
        ds.committed.commitment,
        proof.zs,
        proof.ys,
        proof.pi,
        proof.w,
        this.srs
      );
      const localVerifyTimeMs = performance.now() - t1;

      const submitYs = options.tamperChunk ? [proof.ys[0] + 1n, ...proof.ys.slice(1)] : proof.ys;
      const tx = await this.chain.sendTx(
        "seller",
        this.marketAddress,
        this.marketArtifact.abi,
        "fulfillOrderBatch",
        [BigInt(orderId), submitYs, g1ToTuple(proof.pi), g1ToTuple(proof.w)]
      );

      order.status = "Settled";
      order.settlement = {
        kind: "batch",
        txHash: tx.txHash,
        gasUsed: tx.gasUsed,
        proveTimeMs,
        localVerifyTimeMs,
        localVerified,
        proofCompressedBytes: proof.compressedBytes,
        proofUncompressedBytes: proof.uncompressedBytes,
        proofPreview: {
          piCompressed: compressG1Hex(proof.pi),
          wCompressed: compressG1Hex(proof.w),
          zeta: "0x" + proof.zeta.toString(16).padStart(64, "0"),
          batchSize: String(order.queryIndices.length),
        },
      };
      return order;
    }
  }

  public getMarketEventsSummary(): Interface {
    return new Interface(this.marketArtifact.abi);
  }
}
