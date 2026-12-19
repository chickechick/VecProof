import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { bn254 } from "@noble/curves/bn254.js";
import {
  buildMerkleTree,
  createGroth16Setup,
  openMerkleProof,
  proveGroth16MerkleBaseline,
  verifyGroth16Local,
  verifyMerkleProofLocal,
} from "../src/crypto/baselines.js";
import {
  buildMiMCMerkleTree,
  checkR1CS,
  compileMiMCMerkleR1CS,
  groth16Prove,
  groth16Setup,
  groth16VerifyLocal,
  openMiMCMerkle,
} from "../src/crypto/groth16.js";
import {
  fft,
  frAdd,
  frInv,
  frMul,
  getDomain,
  polyEval,
  polyInterpolate,
} from "../src/crypto/field.js";
import {
  chunkData,
  commitVector,
  openBatch,
  openPrivate,
  openSingle,
  verifyBuyerPedersenOpening,
  verifyLocalBatch,
  verifyLocalPrivate,
  verifyLocalSingle,
} from "../src/crypto/kzg.js";
import { createSRS, g1ToTuple, g2ToTuple } from "../src/crypto/srs.js";
import { loadCompiledContract } from "../src/evm/compiler.js";
import { LocalChain } from "../src/evm/localChain.js";
import { VecProofService } from "../src/market/service.js";

describe("BN254 Field & Polynomial Arithmetic", () => {
  it("supports FFT / INTT roundtrip and Lagrange interpolation", () => {
    const n = 16;
    const { omega, points } = getDomain(n);
    const values = Array.from({ length: n }, (_, i) => BigInt((i + 1) * 97 + 13));
    const coeffs = fft(values, omega, true);
    const recovered = fft(coeffs, omega, false);
    assert.deepEqual(recovered, values);

    for (let i = 0; i < n; i++) {
      assert.equal(polyEval(coeffs, points[i]), values[i]);
    }

    const xs = [points[0], points[3], points[7]];
    const ys = [values[0], values[3], values[7]];
    const interp = polyInterpolate(xs, ys);
    for (let i = 0; i < xs.length; i++) {
      assert.equal(polyEval(interp, xs[i]), ys[i]);
    }

    const a = 123456789n;
    assert.equal(frMul(a, frInv(a)), 1n);
    assert.equal(frAdd(0n, a), a);
  });
});

describe("ZK-KZG & Pedersen-KZG Cryptography", () => {
  const srs = createSRS(40);
  const sampleText = "VecProof zero-knowledge vector commitment dataset! ".repeat(24);
  const chunks = chunkData(sampleText, 64);

  it("produces randomized hiding commitments for identical datasets", () => {
    const c1 = commitVector(chunks, srs, { mode: "PublicZK" });
    const c2 = commitVector(chunks, srs, { mode: "PublicZK" });
    assert.equal(c1.commitment.equals(c2.commitment), false);
  });

  it("verifies single, batch (BDFG20), and private (Pedersen-KZG + Okamoto) proofs locally", () => {
    const pub = commitVector(chunks, srs, { mode: "PublicZK" });
    const single = openSingle(pub, 4, srs);
    assert.equal(single.compressedBytes, 32);
    assert.equal(single.uncompressedBytes, 64);
    assert.equal(verifyLocalSingle(pub.commitment, single.z, single.y, single.pi, srs), true);
    assert.equal(verifyLocalSingle(pub.commitment, single.z, single.y + 1n, single.pi, srs), false);

    const batch = openBatch(pub, [0, 3, 7, 11], srs);
    assert.equal(batch.compressedBytes, 64);
    assert.equal(batch.uncompressedBytes, 128);
    assert.equal(
      verifyLocalBatch(pub.commitment, batch.zs, batch.ys, batch.pi, batch.w, srs),
      true
    );
    assert.equal(
      verifyLocalBatch(pub.commitment, batch.zs, [batch.ys[0] + 1n, ...batch.ys.slice(1)], batch.pi, batch.w, srs),
      false
    );

    const priv = commitVector(chunks, srs, { mode: "PrivatePedersenZK" });
    const pOpen = openPrivate(priv, 5, srs);
    assert.equal(
      verifyLocalPrivate(
        priv.commitment,
        pOpen.z,
        pOpen.pedersenP,
        pOpen.pi,
        pOpen.pokR,
        pOpen.sY,
        pOpen.sR,
        srs
      ),
      true
    );
    assert.equal(
      verifyBuyerPedersenOpening(
        pOpen.pedersenP,
        pOpen.offchainOpening.y,
        pOpen.offchainOpening.rZ,
        srs
      ),
      true
    );
    // Reject tampered Okamoto response
    assert.equal(
      verifyLocalPrivate(
        priv.commitment,
        pOpen.z,
        pOpen.pedersenP,
        pOpen.pi,
        pOpen.pokR,
        pOpen.sY + 1n,
        pOpen.sR,
        srs
      ),
      false
    );
  });
});

describe("On-Chain Solidity Verifiers & Baselines (Cancun EVM)", () => {
  it("matches off-chain verification across VecProof, Groth16, and Merkle verifiers", async () => {
    const chain = await LocalChain.create();
    const srs = createSRS(40);
    const chunks = chunkData("EVM pairing verification test block payload. ".repeat(30), 64);

    // 1. Deploy VecProofVerifier
    const vArtifact = loadCompiledContract("VecProofVerifier");
    const vDeploy = await chain.deployContract("deployer", vArtifact, [
      g1ToTuple(srs.h),
      g2ToTuple(srs.sG2),
    ]);

    const pub = commitVector(chunks, srs, { mode: "PublicZK" });
    const single = openSingle(pub, 2, srs);

    const okSingle = await chain.callView("buyer", vDeploy.address, vArtifact.abi, "verifySingleOpening", [
      g1ToTuple(pub.commitment),
      single.z,
      single.y,
      g1ToTuple(single.pi),
    ]);
    assert.equal(okSingle.decodedReturn[0], true);

    const badSingle = await chain.callView("buyer", vDeploy.address, vArtifact.abi, "verifySingleOpening", [
      g1ToTuple(pub.commitment),
      single.z,
      single.y + 1n,
      g1ToTuple(single.pi),
    ]);
    assert.equal(badSingle.decodedReturn[0], false);

    // Batch BDFG20
    const batch = openBatch(pub, [1, 4, 8, 12], srs);
    const okBatch = await chain.callView("buyer", vDeploy.address, vArtifact.abi, "verifyBatchOpening", [
      g1ToTuple(pub.commitment),
      batch.zs,
      batch.ys,
      g1ToTuple(batch.pi),
      g1ToTuple(batch.w),
    ]);
    assert.equal(okBatch.decodedReturn[0], true);

    const badBatch = await chain.callView("buyer", vDeploy.address, vArtifact.abi, "verifyBatchOpening", [
      g1ToTuple(pub.commitment),
      batch.zs,
      [batch.ys[0] + 1n, ...batch.ys.slice(1)],
      g1ToTuple(batch.pi),
      g1ToTuple(batch.w),
    ]);
    assert.equal(badBatch.decodedReturn[0], false);

    // Private Pedersen-KZG + Okamoto PoK
    const priv = commitVector(chunks, srs, { mode: "PrivatePedersenZK" });
    const pOpen = openPrivate(priv, 6, srs);
    const okPriv = await chain.callView("buyer", vDeploy.address, vArtifact.abi, "verifyPrivateOpening", [
      g1ToTuple(priv.commitment),
      pOpen.z,
      g1ToTuple(pOpen.pedersenP),
      g1ToTuple(pOpen.pi),
      g1ToTuple(pOpen.pokR),
      pOpen.sY,
      pOpen.sR,
    ]);
    assert.equal(okPriv.decodedReturn[0], true);

    // 2. Groth16 Baseline Verifier
    const g16Artifact = loadCompiledContract("Groth16BaselineVerifier");
    const vk = createGroth16Setup(2);
    const g16Deploy = await chain.deployContract("deployer", g16Artifact, [
      g1ToTuple(vk.alpha1),
      g2ToTuple(vk.beta2),
      g2ToTuple(vk.gamma2),
      g2ToTuple(vk.delta2),
      vk.ic.map(g1ToTuple),
    ]);
    const g16Proof = proveGroth16MerkleBaseline(vk, [42n, 999n], 8);
    assert.equal(verifyGroth16Local(vk, g16Proof), true);

    const okG16 = await chain.callView("buyer", g16Deploy.address, g16Artifact.abi, "verifyProof", [
      g1ToTuple(g16Proof.a),
      g2ToTuple(g16Proof.b),
      g1ToTuple(g16Proof.c),
      g16Proof.publicInputs,
    ]);
    assert.equal(okG16.decodedReturn[0], true);

    const badG16 = await chain.callView("buyer", g16Deploy.address, g16Artifact.abi, "verifyProof", [
      g1ToTuple(g16Proof.a.add(bn254.G1.Point.BASE)),
      g2ToTuple(g16Proof.b),
      g1ToTuple(g16Proof.c),
      g16Proof.publicInputs,
    ]);
    assert.equal(badG16.decodedReturn[0], false);

    // 3. Merkle Baseline Verifier
    const mArtifact = loadCompiledContract("MerkleBaselineVerifier");
    const mDeploy = await chain.deployContract("deployer", mArtifact, []);
    const tree = buildMerkleTree(chunks);
    const mProof = openMerkleProof(tree, 3);
    assert.equal(verifyMerkleProofLocal(tree.root, mProof.leaf, mProof.index, mProof.siblings), true);

    const okMerkle = await chain.callView("buyer", mDeploy.address, mArtifact.abi, "verifyMerkleProof", [
      tree.root,
      mProof.leaf,
      BigInt(mProof.index),
      mProof.siblings,
    ]);
    assert.equal(okMerkle.decodedReturn[0], true);
  });
});

describe("VecProofMarket Escrow Lifecycle", () => {
  it("settles single, batch, and private trades, blocks tampering, and refunds expired orders", async () => {
    const tmpStore = fs.mkdtempSync(path.join(os.tmpdir(), "vecproof-test-"));
    try {
      const svc = await VecProofService.bootstrap(64, tmpStore);
      const sellerBefore = await svc.chain.getBalance(svc.chain.accounts.seller.address);

      // PublicZK dataset
      const pubDs = await svc.publishDataset({
        label: "Medical Imaging Index",
        content: JSON.stringify({ records: Array.from({ length: 40 }, (_, i) => ({ id: i, val: i * 17 })) }),
        chunkSize: 96,
        priceEth: "1.0",
        mode: "PublicZK",
      });

      // Single query settle
      const o1 = await svc.createOrder(pubDs.datasetId, [2]);
      const s1 = await svc.settleOrder(o1.orderId);
      assert.equal(s1.status, "Settled");
      assert.equal(s1.settlement?.localVerified, true);

      // Batch query settle (BDFG20)
      const o2 = await svc.createOrder(pubDs.datasetId, [0, 3, 5]);
      const s2 = await svc.settleOrder(o2.orderId);
      assert.equal(s2.status, "Settled");
      assert.equal(s2.settlement?.kind, "batch");
      assert.equal(s2.settlement?.proofCompressedBytes, 64);

      // Tampered proof MUST revert
      const o3 = await svc.createOrder(pubDs.datasetId, [1], 120);
      await assert.rejects(() => svc.settleOrder(o3.orderId, { tamperChunk: true }), /invalid ZK-KZG proof/);

      // Refund expired order after advancing block timestamp
      const buyerBeforeRefund = await svc.chain.getBalance(svc.chain.accounts.buyer.address);
      svc.chain.advanceTime(121);
      await svc.chain.sendTx(
        "buyer",
        svc.marketAddress,
        svc.marketArtifact.abi,
        "refundExpiredOrder",
        [BigInt(o3.orderId)]
      );
      const buyerAfterRefund = await svc.chain.getBalance(svc.chain.accounts.buyer.address);
      assert.equal(buyerAfterRefund > buyerBeforeRefund, true);

      // PrivatePedersenZK dataset
      const privDs = await svc.publishDataset({
        label: "Confidential Financial Time-Series",
        content: "tick,price,vol\n".repeat(80),
        chunkSize: 64,
        priceEth: "0.5",
        mode: "PrivatePedersenZK",
      });
      const o4 = await svc.createOrder(privDs.datasetId, [4]);
      const s4 = await svc.settleOrder(o4.orderId);
      assert.equal(s4.status, "Settled");
      assert.equal(s4.settlement?.kind, "private");
      assert.equal(s4.settlement?.buyerPedersenVerified, true);

      const sellerAfter = await svc.chain.getBalance(svc.chain.accounts.seller.address);
      assert.equal(sellerAfter > sellerBefore, true);
    } finally {
      fs.rmSync(tmpStore, { recursive: true, force: true });
    }
  });
});

describe("Genuine Trapdoor-Free R1CS/QAP Groth16 (MiMC-5 Merkle Circuit)", () => {
  it("proves and verifies a real MiMC-5 Merkle R1CS circuit locally and on Cancun EVM", async () => {
    const leaves = Array.from({ length: 16 }, (_, i) => BigInt(i * 10007 + 12345));
    const tree = buildMiMCMerkleTree(leaves);
    assert.equal(tree.depth, 4);

    const { r1cs, synthesizeWitness } = compileMiMCMerkleR1CS(tree.depth);
    const opening = openMiMCMerkle(tree, 5);
    const witness = synthesizeWitness(tree.root, opening.leaf, opening.siblings, opening.pathBits);
    assert.equal(checkR1CS(r1cs, witness), true);

    const { pk, vk } = groth16Setup(r1cs);
    const proof = groth16Prove(pk, r1cs, witness);
    assert.equal(groth16VerifyLocal(vk, proof), true);

    // Tampering public input must fail local verification
    assert.equal(
      groth16VerifyLocal(vk, { ...proof, publicInputs: [proof.publicInputs[0], proof.publicInputs[1] + 1n] }),
      false
    );

    // Verify on real Cancun EVM Groth16BaselineVerifier.sol
    const chain = await LocalChain.create();
    const g16Artifact = loadCompiledContract("Groth16BaselineVerifier");
    const g16Deploy = await chain.deployContract("deployer", g16Artifact, [
      g1ToTuple(vk.alpha1),
      g2ToTuple(vk.beta2),
      g2ToTuple(vk.gamma2),
      g2ToTuple(vk.delta2),
      vk.ic.map(g1ToTuple),
    ]);

    const okOnChain = await chain.callView("buyer", g16Deploy.address, g16Artifact.abi, "verifyProof", [
      g1ToTuple(proof.a),
      g2ToTuple(proof.b),
      g1ToTuple(proof.c),
      proof.publicInputs,
    ]);
    assert.equal(okOnChain.decodedReturn[0], true);
  });
});
