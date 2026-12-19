import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import {
  buildMerkleTree,
  openMerkleProof,
  verifyMerkleProofLocal,
} from "../src/crypto/baselines.js";
import { hashToFr } from "../src/crypto/field.js";
import {
  buildMiMCMerkleTree,
  compileMiMCMerkleR1CS,
  groth16Prove,
  groth16Setup,
  groth16VerifyLocal,
  openMiMCMerkle,
} from "../src/crypto/groth16.js";
import {
  chunkData,
  commitVector,
  openBatch,
  openPrivate,
  openSingle,
  verifyLocalBatch,
  verifyLocalPrivate,
  verifyLocalSingle,
} from "../src/crypto/kzg.js";
import { createSRS, fromSolidityG1, g1ToTuple, g2ToTuple, toSolidityG1 } from "../src/crypto/srs.js";
import { loadCompiledContract } from "../src/evm/compiler.js";
import { LocalChain } from "../src/evm/localChain.js";
import { OffchainChunkStore } from "../src/storage/chunkStore.js";

function median(values: number[]): number {
  const s = [...values].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 === 0 ? (s[m - 1] + s[m]) / 2 : s[m];
}

function round(n: number, digits = 3): number {
  const f = 10 ** digits;
  return Math.round(n * f) / f;
}

interface DatasetSpec {
  id: string;
  fileName: string;
  sourceName: string;
  sourceUrl: string;
  license: string;
  chunkSize: number;
}

const PUBLIC_DATASETS: DatasetSpec[] = [
  {
    id: "world-cities",
    fileName: "world-cities.csv",
    sourceName: "Open Knowledge / datasets/world-cities",
    sourceUrl: "https://raw.githubusercontent.com/datasets/world-cities/master/data/world-cities.csv",
    license: "ODbL-1.0",
    chunkSize: 32768, // 32 KB -> 49 chunks, N=64
  },
  {
    id: "usgs-earthquakes",
    fileName: "usgs-earthquakes-30d.geojson",
    sourceName: "USGS Earthquake Hazards Program (30-Day All Feed)",
    sourceUrl: "https://earthquake.usgs.gov/earthquakes/feed/v1.0/summary/all_month.geojson",
    license: "Public Domain (US Government)",
    chunkSize: 32768, // 32 KB -> 237 chunks, N=256
  },
  {
    id: "vega-flights",
    fileName: "vega-flights-200k.json",
    sourceName: "Vega Datasets / flights-200k.json",
    sourceUrl: "https://raw.githubusercontent.com/vega/vega-datasets/main/data/flights-200k.json",
    license: "BSD-3-Clause",
    chunkSize: 32768, // 32 KB -> 302 chunks, N=512
  },
];

async function main() {
  const publicDir = path.resolve(process.cwd(), "data", "public");
  const benchStoreDir = path.resolve(process.cwd(), "data", "bench-store");
  fs.rmSync(benchStoreDir, { recursive: true, force: true });
  const store = new OffchainChunkStore(benchStoreDir);

  console.log("=== VecProof Real Public-Dataset + Real Disk I/O + Genuine R1CS Groth16 Benchmark ===\n");

  const srsStart = performance.now();
  const srs = createSRS(520);
  const srsTimeMs = round(performance.now() - srsStart, 2);
  console.log(`SRS initialized (maxDegree=520) in ${srsTimeMs} ms\n`);

  const chain = await LocalChain.create();
  const vpArtifact = loadCompiledContract("VecProofVerifier");
  const g16Artifact = loadCompiledContract("Groth16BaselineVerifier");
  const mArtifact = loadCompiledContract("MerkleBaselineVerifier");

  const vpDeploy = await chain.deployContract("deployer", vpArtifact, [
    g1ToTuple(srs.h),
    g2ToTuple(srs.sG2),
  ]);
  const mDeploy = await chain.deployContract("deployer", mArtifact, []);

  const datasetResults: any[] = [];

  for (const spec of PUBLIC_DATASETS) {
    fs.mkdirSync(publicDir, { recursive: true });
    const filePath = path.join(publicDir, spec.fileName);
    if (!fs.existsSync(filePath)) {
      console.log(`Downloading ${spec.fileName} from ${spec.sourceUrl}...`);
      const resp = await fetch(spec.sourceUrl);
      if (!resp.ok) {
        throw new Error(`Failed to download ${spec.sourceUrl}: HTTP ${resp.status}`);
      }
      const arrBuf = await resp.arrayBuffer();
      fs.writeFileSync(filePath, Buffer.from(arrBuf));
    }

    console.log(`--- Dataset: ${spec.fileName} ---`);
    const rawReadStart = performance.now();
    const rawBuffer = fs.readFileSync(filePath);
    const rawReadMs = performance.now() - rawReadStart;
    const sha256 = createHash("sha256").update(rawBuffer).digest("hex");

    // 1. Real chunking + writing every chunk file + manifest to disk
    const chunkWriteStart = performance.now();
    const chunks = chunkData(rawBuffer, spec.chunkSize);
    const { uri, manifest } = store.putDataset(chunks, spec.fileName, spec.chunkSize);
    const chunkWriteMs = performance.now() - chunkWriteStart;

    // 2. Real ZK-KZG PublicZK & PrivatePedersenZK commitments
    const tPubCommit = performance.now();
    const pubCommitted = commitVector(chunks, srs, { mode: "PublicZK", chunkSize: spec.chunkSize });
    const pubCommitMs = performance.now() - tPubCommit;

    const tPrivCommit = performance.now();
    const privCommitted = commitVector(chunks, srs, { mode: "PrivatePedersenZK", chunkSize: spec.chunkSize });
    const privCommitMs = performance.now() - tPrivCommit;

    // 3. Precompute ALL chunk opening proofs and write real proofs.idx.bin to disk
    console.log(
      `  Chunks=${chunks.length} (N=${pubCommitted.domainSize}, depth=${Math.log2(pubCommitted.domainSize)}), raw=${rawBuffer.length} B. Computing all ${chunks.length} proofs...`
    );
    const tIndex = performance.now();
    const allProofs: Array<{ x: bigint; y: bigint }> = new Array(chunks.length);
    for (let i = 0; i < chunks.length; i++) {
      const p = openSingle(pubCommitted, i, srs);
      allProofs[i] = toSolidityG1(p.pi);
    }
    const { totalBytes: proofIndexBytes } = store.putProofIndex(manifest.cid, allProofs);
    const indexBuildAndWriteMs = performance.now() - tIndex;
    console.log(`  Precomputed & persisted ${chunks.length} proofs (${proofIndexBytes} B) in ${round(indexBuildAndWriteMs, 1)} ms`);

    // Pick 10 spread-out real chunk indices for query measurements
    const sampleIndices = Array.from({ length: 10 }, (_, k) =>
      Math.min(chunks.length - 1, Math.floor((k * chunks.length) / 10))
    );
    const testIdx = sampleIndices[3];

    // 4a. Real Disk-Indexed Query: read chunk from disk + hash + positional read proof from disk
    const indexedQueryTimes: number[] = [];
    const localVerifyTimes: number[] = [];
    let verifiedPiObj = fromSolidityG1(allProofs[testIdx]);
    let verifiedY = pubCommitted.chunkScalars[testIdx];

    for (const idx of sampleIndices) {
      const t0 = performance.now();
      const diskChunk = store.getChunk(manifest.cid, idx);
      const y = hashToFr(diskChunk);
      const rawPi = store.getProofFromDisk(manifest.cid, idx);
      const piPoint = fromSolidityG1(rawPi);
      indexedQueryTimes.push(performance.now() - t0);

      const t1 = performance.now();
      const ok = verifyLocalSingle(
        pubCommitted.commitment,
        pubCommitted.domainPoints[idx],
        y,
        piPoint,
        srs
      );
      localVerifyTimes.push(performance.now() - t1);
      if (!ok) throw new Error(`Disk-indexed proof verification failed at idx=${idx}`);
      if (idx === testIdx) {
        verifiedPiObj = piPoint;
        verifiedY = y;
      }
    }

    // 4b. Real On-Demand Query (disk read chunk + Pippenger MSM openSingle)
    const onDemandQueryTimes: number[] = [];
    for (const idx of sampleIndices.slice(0, 3)) {
      const t0 = performance.now();
      const diskChunk = store.getChunk(manifest.cid, idx);
      const y = hashToFr(diskChunk);
      const p = openSingle(pubCommitted, idx, srs);
      if (p.y !== y) throw new Error("Chunk hash mismatch");
      onDemandQueryTimes.push(performance.now() - t0);
    }

    // 4c. Real Private Pedersen-KZG + Okamoto Query (disk read + openPrivate)
    const privateQueryTimes: number[] = [];
    const privateVerifyTimes: number[] = [];
    let lastPriv = openPrivate(privCommitted, testIdx, srs);
    for (const idx of sampleIndices.slice(0, 3)) {
      const t0 = performance.now();
      const diskChunk = store.getChunk(manifest.cid, idx);
      const y = hashToFr(diskChunk);
      const p = openPrivate(privCommitted, idx, srs);
      if (p.offchainOpening.y !== y) throw new Error("Private chunk hash mismatch");
      privateQueryTimes.push(performance.now() - t0);

      const t1 = performance.now();
      const ok = verifyLocalPrivate(
        privCommitted.commitment,
        p.z,
        p.pedersenP,
        p.pi,
        p.pokR,
        p.sY,
        p.sR,
        srs
      );
      privateVerifyTimes.push(performance.now() - t1);
      if (!ok) throw new Error("Private verify failed");
      if (idx === testIdx) lastPriv = p;
    }

    // 4d. On-chain Cancun EVM Gas for VecProof Single & Private
    const vpSingleGas = await chain.estimateCallTxGas(
      "buyer",
      vpDeploy.address,
      vpArtifact.abi,
      "verifySingleOpening",
      [g1ToTuple(pubCommitted.commitment), pubCommitted.domainPoints[testIdx], verifiedY, g1ToTuple(verifiedPiObj)]
    );
    if (!vpSingleGas.decodedReturn[0]) throw new Error("On-chain VecProof single verify failed");

    const vpPrivGas = await chain.estimateCallTxGas(
      "buyer",
      vpDeploy.address,
      vpArtifact.abi,
      "verifyPrivateOpening",
      [
        g1ToTuple(privCommitted.commitment),
        lastPriv.z,
        g1ToTuple(lastPriv.pedersenP),
        g1ToTuple(lastPriv.pi),
        g1ToTuple(lastPriv.pokR),
        lastPriv.sY,
        lastPriv.sR,
      ]
    );
    if (!vpPrivGas.decodedReturn[0]) throw new Error("On-chain VecProof private verify failed");

    // 4e. Real Batch Query (k = 4, 8, 16) with disk reads
    const batchMetrics: any[] = [];
    for (const k of [4, 8, 16]) {
      const bIndices = Array.from({ length: k }, (_, i) => (i * 3) % chunks.length);
      const t0 = performance.now();
      for (const idx of bIndices) {
        const diskChunk = store.getChunk(manifest.cid, idx);
        void hashToFr(diskChunk);
      }
      const bp = openBatch(pubCommitted, bIndices, srs);
      const proveMs = performance.now() - t0;

      const t1 = performance.now();
      const okLocal = verifyLocalBatch(pubCommitted.commitment, bp.zs, bp.ys, bp.pi, bp.w, srs);
      const verifyMs = performance.now() - t1;
      if (!okLocal) throw new Error(`Batch local verify failed k=${k}`);

      const bGas = await chain.estimateCallTxGas(
        "buyer",
        vpDeploy.address,
        vpArtifact.abi,
        "verifyBatchOpening",
        [g1ToTuple(pubCommitted.commitment), bp.zs, bp.ys, g1ToTuple(bp.pi), g1ToTuple(bp.w)]
      );
      if (!bGas.decodedReturn[0]) throw new Error(`Batch on-chain verify failed k=${k}`);

      batchMetrics.push({
        k,
        queryProveMs: round(proveMs, 2),
        localVerifyMs: round(verifyMs, 2),
        evmExecGas: Number(bGas.executionGasUsed),
        evmTotalTxGas: Number(bGas.txGasUsed),
        proofCompressedBytes: bp.compressedBytes,
        proofUncompressedBytes: bp.uncompressedBytes,
      });
    }

    // 5. Genuine Trapdoor-Free R1CS/QAP Groth16 (MiMC-5 Merkle Membership Circuit)
    const depth = Math.log2(pubCommitted.domainSize);
    console.log(`  Compiling & running genuine R1CS/QAP Groth16 (MiMC-5 Merkle depth=${depth})...`);
    const tTree = performance.now();
    const mimcTree = buildMiMCMerkleTree(pubCommitted.chunkScalars);
    const mimcTreeMs = performance.now() - tTree;

    const { r1cs, synthesizeWitness } = compileMiMCMerkleR1CS(depth);
    const tSetup = performance.now();
    const { pk, vk } = groth16Setup(r1cs);
    const g16SetupMs = performance.now() - tSetup;

    const g16Deploy = await chain.deployContract("deployer", g16Artifact, [
      g1ToTuple(vk.alpha1),
      g2ToTuple(vk.beta2),
      g2ToTuple(vk.gamma2),
      g2ToTuple(vk.delta2),
      vk.ic.map(g1ToTuple),
    ]);

    const g16ProveTimes: number[] = [];
    const g16VerifyTimes: number[] = [];
    let lastG16Proof: any = null;
    for (const idx of sampleIndices.slice(0, 2)) {
      const t0 = performance.now();
      const diskChunk = store.getChunk(manifest.cid, idx);
      const leaf = hashToFr(diskChunk);
      const opening = openMiMCMerkle(mimcTree, idx);
      if (opening.leaf !== leaf) throw new Error("MiMC leaf mismatch");
      const witness = synthesizeWitness(mimcTree.root, leaf, opening.siblings, opening.pathBits);
      const proof = groth16Prove(pk, r1cs, witness);
      g16ProveTimes.push(performance.now() - t0);

      const t1 = performance.now();
      const ok = groth16VerifyLocal(vk, proof);
      g16VerifyTimes.push(performance.now() - t1);
      if (!ok) throw new Error("Genuine Groth16 local verify failed");
      lastG16Proof = proof;
    }

    const g16Gas = await chain.estimateCallTxGas(
      "buyer",
      g16Deploy.address,
      g16Artifact.abi,
      "verifyProof",
      [
        g1ToTuple(lastG16Proof.a),
        g2ToTuple(lastG16Proof.b),
        g1ToTuple(lastG16Proof.c),
        lastG16Proof.publicInputs,
      ]
    );
    if (!g16Gas.decodedReturn[0]) throw new Error("Genuine Groth16 on-chain verify failed");
    console.log(
      `  Genuine Groth16 (${r1cs.constraints.length} constraints, QAP m=${pk.domainSize}): prove=${round(median(g16ProveTimes), 1)} ms, verify=${round(median(g16VerifyTimes), 1)} ms, gas=${g16Gas.txGasUsed}`
    );

    // 6. Traditional Keccak256 Merkle Tree (Non-ZK) with real disk read
    const tMBuild = performance.now();
    const kTree = buildMerkleTree(chunks);
    const kTreeMs = performance.now() - tMBuild;

    const mQueryTimes: number[] = [];
    const mVerifyTimes: number[] = [];
    let lastMerkle = openMerkleProof(kTree, testIdx);
    for (const idx of sampleIndices) {
      const t0 = performance.now();
      const diskChunk = store.getChunk(manifest.cid, idx);
      void diskChunk;
      const mp = openMerkleProof(kTree, idx);
      mQueryTimes.push(performance.now() - t0);

      const t1 = performance.now();
      const ok = verifyMerkleProofLocal(kTree.root, mp.leaf, mp.index, mp.siblings);
      mVerifyTimes.push(performance.now() - t1);
      if (!ok) throw new Error("Merkle verify failed");
      if (idx === testIdx) lastMerkle = mp;
    }

    const mGas = await chain.estimateCallTxGas(
      "buyer",
      mDeploy.address,
      mArtifact.abi,
      "verifyMerkleProof",
      [kTree.root, lastMerkle.leaf, BigInt(lastMerkle.index), lastMerkle.siblings]
    );
    if (!mGas.decodedReturn[0]) throw new Error("On-chain Merkle verify failed");

    // Batch Merkle gas for k=4,8,16
    for (const bm of batchMetrics) {
      const bIndices = Array.from({ length: bm.k }, (_, i) => (i * 3) % chunks.length);
      const mps = bIndices.map((idx) => openMerkleProof(kTree, idx));
      const mbGas = await chain.estimateCallTxGas(
        "buyer",
        mDeploy.address,
        mArtifact.abi,
        "verifyMerkleBatch",
        [kTree.root, mps.map((p) => p.leaf), bIndices.map(BigInt), mps.map((p) => p.siblings)]
      );
      bm.merkleBatchGas = Number(mbGas.txGasUsed);
      bm.merkleBatchBytes = mps.reduce((s, p) => s + p.bytes, 0);
      bm.groth16xKGas = bm.k * Number(g16Gas.txGasUsed);
      bm.groth16xKBytes = bm.k * 256;
    }

    datasetResults.push({
      id: spec.id,
      fileName: spec.fileName,
      sourceName: spec.sourceName,
      sourceUrl: spec.sourceUrl,
      license: spec.license,
      sha256,
      rawBytes: rawBuffer.length,
      chunkSize: spec.chunkSize,
      chunkCount: chunks.length,
      domainSize: pubCommitted.domainSize,
      merkleDepth: depth,
      offchainUri: uri,
      storage: {
        rawReadMs: round(rawReadMs, 2),
        chunkAndDiskWriteMs: round(chunkWriteMs, 2),
        proofIndexBytes,
        proofIndexOverheadPct: round((proofIndexBytes / rawBuffer.length) * 100, 3),
        onChainCommitmentCompressedBytes: 32,
        onChainCommitmentUncompressedBytes: 64,
      },
      oneTimePreprocess: {
        vecProofPublicCommitMs: round(pubCommitMs, 2),
        vecProofPrivateCommitMs: round(privCommitMs, 2),
        vecProofFullIndexBuildAndWriteMs: round(indexBuildAndWriteMs, 2),
        groth16MiMCTreeMs: round(mimcTreeMs, 2),
        groth16R1CSConstraints: r1cs.constraints.length,
        groth16QAPDomain: pk.domainSize,
        groth16SetupMs: round(g16SetupMs, 2),
        merkleKeccakTreeMs: round(kTreeMs, 2),
      },
      singleQuery: {
        vecProofDiskIndexed: {
          queryDiskAndParseMs: round(median(indexedQueryTimes), 3),
          localVerifyMs: round(median(localVerifyTimes), 2),
          evmExecGas: Number(vpSingleGas.executionGasUsed),
          evmTotalTxGas: Number(vpSingleGas.txGasUsed),
          proofCompressedBytes: 32,
          proofUncompressedBytes: 64,
        },
        vecProofOnDemand: {
          queryDiskAndProveMs: round(median(onDemandQueryTimes), 2),
          localVerifyMs: round(median(localVerifyTimes), 2),
          evmExecGas: Number(vpSingleGas.executionGasUsed),
          evmTotalTxGas: Number(vpSingleGas.txGasUsed),
          proofCompressedBytes: 32,
          proofUncompressedBytes: 64,
        },
        vecProofPrivatePedersen: {
          queryDiskAndProveMs: round(median(privateQueryTimes), 2),
          localVerifyMs: round(median(privateVerifyTimes), 2),
          evmExecGas: Number(vpPrivGas.executionGasUsed),
          evmTotalTxGas: Number(vpPrivGas.txGasUsed),
          proofCompressedBytes: 160,
          proofUncompressedBytes: 256,
        },
        groth16MiMCMerkle: {
          queryDiskAndProveMs: round(median(g16ProveTimes), 2),
          localVerifyMs: round(median(g16VerifyTimes), 2),
          evmExecGas: Number(g16Gas.executionGasUsed),
          evmTotalTxGas: Number(g16Gas.txGasUsed),
          proofCompressedBytes: 128,
          proofUncompressedBytes: 256,
        },
        merkleKeccakNonZK: {
          queryDiskAndOpenMs: round(median(mQueryTimes), 3),
          localVerifyMs: round(median(mVerifyTimes), 3),
          evmExecGas: Number(mGas.executionGasUsed),
          evmTotalTxGas: Number(mGas.txGasUsed),
          proofBytes: lastMerkle.bytes,
        },
      },
      batchQueries: batchMetrics,
    });
    console.log("");
  }

  const cpus = os.cpus();
  const output = {
    generatedAt: new Date().toISOString(),
    environment: {
      os: `${os.version()} (${os.release()}, ${process.platform}-${process.arch})`,
      cpu: cpus[0]?.model ?? "unknown",
      logicalCores: cpus.length,
      ramGB: round(os.totalmem() / 1024 ** 3, 2),
      nodeVersion: process.version,
      platform: `${process.platform}-${process.arch}`,
      evm: "@ethereumjs/vm 10.2.0 (Cancun Mainnet rules, authentic alt_bn128 precompile gas)",
      curve: "BN254 (alt_bn128)",
      msmImplementation: "Pure TypeScript Pippenger bucket MSM (shared by both VecProof and Groth16)",
      groth16Circuit: "Trapdoor-free R1CS/QAP Groth16 over 64-round MiMC-5 Merkle inclusion circuit",
      srsInitMs: srsTimeMs,
      validityScopeNote:
        "Timing metrics (ms) are strictly bound to the recorded single-threaded Node.js hardware/OS environment and local filesystem I/O; EVM Gas and proof byte sizes are deterministic under identical Cancun rules, compiler flags, and curve parameters.",
    },
    datasets: datasetResults,
  };

  const outPath = path.resolve(process.cwd(), "benchmarks", "public-data-results.json");
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(output, null, 2), "utf8");

  console.log("=== Summary Table (Real Public Datasets, Real Disk I/O, Genuine R1CS Groth16) ===");
  for (const d of datasetResults) {
    console.log(`\n[${d.fileName}] ${(d.rawBytes / 1024 / 1024).toFixed(2)} MB | ${d.chunkCount} chunks (32 KB) | N=${d.domainSize}`);
    console.table([
      {
        Scheme: "VecProof (Disk-Indexed)",
        "Query(ms)": d.singleQuery.vecProofDiskIndexed.queryDiskAndParseMs,
        "Verify(ms)": d.singleQuery.vecProofDiskIndexed.localVerifyMs,
        "EVM Gas": d.singleQuery.vecProofDiskIndexed.evmTotalTxGas,
        "Proof(B)": "32/64",
      },
      {
        Scheme: "VecProof (On-Demand)",
        "Query(ms)": d.singleQuery.vecProofOnDemand.queryDiskAndProveMs,
        "Verify(ms)": d.singleQuery.vecProofOnDemand.localVerifyMs,
        "EVM Gas": d.singleQuery.vecProofOnDemand.evmTotalTxGas,
        "Proof(B)": "32/64",
      },
      {
        Scheme: "VecProof (Private Pedersen)",
        "Query(ms)": d.singleQuery.vecProofPrivatePedersen.queryDiskAndProveMs,
        "Verify(ms)": d.singleQuery.vecProofPrivatePedersen.localVerifyMs,
        "EVM Gas": d.singleQuery.vecProofPrivatePedersen.evmTotalTxGas,
        "Proof(B)": "160/256",
      },
      {
        Scheme: `Groth16 (MiMC R1CS ${d.oneTimePreprocess.groth16R1CSConstraints}c)`,
        "Query(ms)": d.singleQuery.groth16MiMCMerkle.queryDiskAndProveMs,
        "Verify(ms)": d.singleQuery.groth16MiMCMerkle.localVerifyMs,
        "EVM Gas": d.singleQuery.groth16MiMCMerkle.evmTotalTxGas,
        "Proof(B)": "128/256",
      },
      {
        Scheme: "Merkle Keccak (Non-ZK)",
        "Query(ms)": d.singleQuery.merkleKeccakNonZK.queryDiskAndOpenMs,
        "Verify(ms)": d.singleQuery.merkleKeccakNonZK.localVerifyMs,
        "EVM Gas": d.singleQuery.merkleKeccakNonZK.evmTotalTxGas,
        "Proof(B)": `${d.singleQuery.merkleKeccakNonZK.proofBytes}`,
      },
    ]);
  }
  console.log(`\nSaved real public-dataset benchmark to ${outPath}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
