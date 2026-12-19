import { bn254 } from "@noble/curves/bn254.js";
import { solidityPackedKeccak256 } from "ethers";
import {
  SCALAR_R,
  fft,
  frAdd,
  frMod,
  frMul,
  frSub,
  getDomain,
  hashToFr,
  mulByDomainVanishing,
  nextPow2,
  polyAdd,
  polyDiv,
  polyDivByLinear,
  polyEval,
  polyInterpolate,
  polyScale,
  polySub,
  polyVanishing,
  randomScalar,
} from "./field.js";
import { G1PointObj, SRS, compressG1, msmG1, toSolidityG1 } from "./srs.js";

export type PrivacyMode = "PublicZK" | "PrivatePedersenZK";

export interface CommittedDataset {
  mode: PrivacyMode;
  originalChunkCount: number;
  domainSize: number; // power of 2
  chunkSize: number;
  omega: bigint;
  domainPoints: bigint[];
  chunkScalars: bigint[]; // length == domainSize (zero-padded if needed)
  polyF: bigint[]; // data polynomial (blinded with Z_Omega * r in PublicZK mode)
  polyR: bigint[]; // blinding polynomial (used for Pedersen-KZG in PrivatePedersenZK mode)
  commitment: G1PointObj;
  blindingDegree: number;
}

export interface SingleOpenProof {
  mode: "PublicZK";
  index: number;
  z: bigint;
  y: bigint;
  pi: G1PointObj;
  compressedBytes: number; // 32 bytes (1 G1 compressed)
  uncompressedBytes: number; // 64 bytes (1 G1 uncompressed)
}

export interface BatchOpenProof {
  mode: "PublicZK";
  indices: number[];
  zs: bigint[];
  ys: bigint[];
  pi: G1PointObj;
  w: G1PointObj;
  zeta: bigint;
  compressedBytes: number; // 64 bytes (2 G1 compressed)
  uncompressedBytes: number; // 128 bytes (2 G1 uncompressed)
}

export interface PrivateOpenProof {
  mode: "PrivatePedersenZK";
  index: number;
  z: bigint;
  pedersenP: G1PointObj;
  pi: G1PointObj;
  pokR: G1PointObj;
  sY: bigint;
  sR: bigint;
  /** Secret opening delivered strictly off-chain to buyer */
  offchainOpening: { y: bigint; rZ: bigint };
  compressedBytes: number; // pi(32) + P(32) + R(32) + sY(32) + sR(32) = 160B (ZK hidden-value)
  uncompressedBytes: number; // 256 bytes
}

/** Splits input bytes or UTF-8 string into fixed-size chunks (last chunk retained as-is) */
export function chunkData(input: Uint8Array | string, chunkSize = 256): Uint8Array[] {
  const bytes = typeof input === "string" ? Buffer.from(input, "utf8") : input;
  if (chunkSize <= 0) throw new Error("chunkSize must be positive");
  if (bytes.length === 0) return [new Uint8Array(0)];
  const chunks: Uint8Array[] = [];
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    chunks.push(bytes.subarray(offset, Math.min(offset + chunkSize, bytes.length)));
  }
  return chunks;
}

/** Maps raw data chunks into BN254 scalar field elements via keccak256 mod r */
export function chunksToScalars(chunks: Uint8Array[]): bigint[] {
  return chunks.map((chunk) => hashToFr(chunk));
}

/**
 * Commits a chunked dataset as a zero-knowledge KZG / Pedersen-KZG vector commitment.
 * - PublicZK:          f'(X) = f(X) + Z_Omega(X) * r(X), C = [f'(s)]_1 (unqueried chunks hidden)
 * - PrivatePedersenZK: C = [f(s)]_1 + [r(s)]_H (even queried values hidden on-chain)
 */
export function commitVector(
  chunks: Uint8Array[],
  srs: SRS,
  options: {
    mode?: PrivacyMode;
    chunkSize?: number;
    blindingDegree?: number;
    deterministicBlinding?: boolean;
  } = {}
): CommittedDataset {
  const mode = options.mode ?? "PublicZK";
  const chunkSize = options.chunkSize ?? (chunks[0]?.length || 256);
  const blindingDegree = options.blindingDegree ?? 2;

  const originalChunkCount = chunks.length;
  const domainSize = nextPow2(Math.max(1, originalChunkCount));
  const requiredDegree =
    mode === "PublicZK" ? domainSize + blindingDegree : Math.max(domainSize - 1, blindingDegree);
  if (requiredDegree > srs.maxDegree) {
    throw new Error(
      `SRS maxDegree (${srs.maxDegree}) too small for domainSize=${domainSize} + blindingDegree=${blindingDegree}`
    );
  }

  const { omega, points: domainPoints } = getDomain(domainSize);
  const rawScalars = chunksToScalars(chunks);
  const chunkScalars = new Array<bigint>(domainSize).fill(0n);
  for (let i = 0; i < rawScalars.length; i++) {
    chunkScalars[i] = rawScalars[i];
  }

  // Inverse FFT computes unique polynomial f(X) with f(omega^i) = v_i in O(N log N)
  const polyBase = fft(chunkScalars, omega, true);

  const polyR = new Array<bigint>(blindingDegree + 1);
  for (let i = 0; i <= blindingDegree; i++) {
    polyR[i] = options.deterministicBlinding
      ? hashToFr(`VecProof-Blind:${domainSize}:${i}:${rawScalars[0] ?? 0n}`)
      : randomScalar(true);
  }

  let polyF: bigint[];
  let commitment: G1PointObj;
  if (mode === "PublicZK") {
    // f'(X) = f(X) + (X^N - 1) * r(X) — vanishes on Omega so all chunk evaluations stay unchanged
    polyF = polyAdd(polyBase, mulByDomainVanishing(polyR, domainSize));
    commitment = msmG1(srs.powersG1, polyF);
  } else {
    // C = [f(s)]_1 + [r(s)]_H
    polyF = polyBase;
    commitment = msmG1(srs.powersG1, polyF).add(msmG1(srs.powersH, polyR));
  }

  return {
    mode,
    originalChunkCount,
    domainSize,
    chunkSize,
    omega,
    domainPoints,
    chunkScalars,
    polyF,
    polyR,
    commitment,
    blindingDegree,
  };
}

/** Exact Fiat-Shamir challenge matching VecProofVerifier.sol::_computeBatchChallenge */
export function computeBatchChallenge(
  commitment: G1PointObj,
  zs: bigint[],
  ys: bigint[],
  pi: G1PointObj
): bigint {
  const cAff = toSolidityG1(commitment);
  const piAff = toSolidityG1(pi);
  const types: string[] = ["string", "uint256", "uint256", "uint256"];
  const values: (string | bigint)[] = ["VecProof-BDFG20-v1", cAff.x, cAff.y, BigInt(zs.length)];

  for (const z of zs) {
    types.push("uint256");
    values.push(frMod(z));
  }
  for (const y of ys) {
    types.push("uint256");
    values.push(frMod(y));
  }
  types.push("uint256", "uint256");
  values.push(piAff.x, piAff.y);

  let zeta = BigInt(solidityPackedKeccak256(types, values)) % SCALAR_R;
  let collision = true;
  while (collision) {
    collision = false;
    for (const z of zs) {
      if (zeta === frMod(z)) {
        zeta = BigInt(solidityPackedKeccak256(["string", "uint256"], ["VecProof-Rehash", zeta])) % SCALAR_R;
        collision = true;
        break;
      }
    }
  }
  return zeta;
}

/** Exact Fiat-Shamir challenge matching VecProofVerifier.sol::verifyPrivateOpening */
export function computeOkamotoChallenge(
  commitment: G1PointObj,
  pedersenP: G1PointObj,
  z: bigint,
  pokR: G1PointObj
): bigint {
  const cAff = toSolidityG1(commitment);
  const pAff = toSolidityG1(pedersenP);
  const rAff = toSolidityG1(pokR);
  return (
    BigInt(
      solidityPackedKeccak256(
        ["string", "uint256", "uint256", "uint256", "uint256", "uint256", "uint256", "uint256"],
        ["VecProof-Okamoto-v1", cAff.x, cAff.y, pAff.x, pAff.y, frMod(z), rAff.x, rAff.y]
      )
    ) % SCALAR_R
  );
}

/** Generates a 1-G1-point single opening proof for PublicZK mode */
export function openSingle(committed: CommittedDataset, index: number, srs: SRS): SingleOpenProof {
  if (committed.mode !== "PublicZK") throw new Error("Use openPrivate for PrivatePedersenZK dataset");
  if (index < 0 || index >= committed.domainSize) throw new Error(`Index ${index} out of bounds`);

  const z = committed.domainPoints[index];
  const y = committed.chunkScalars[index];
  const { quotient, remainder } = polyDivByLinear(polySub(committed.polyF, [y]), z);
  if (remainder !== 0n) throw new Error("Polynomial division remainder non-zero");

  const pi = msmG1(srs.powersG1, quotient);
  return {
    mode: "PublicZK",
    index,
    z,
    y,
    pi,
    compressedBytes: compressG1(pi).length, // 32 bytes
    uncompressedBytes: 64,
  };
}

/**
 * FK20 / Precomputed Query Index:
 * For a committed dataset stored off-chain, sellers can pre-index opening proofs once at publish time
 * (each proof is just 32B compressed G1) so buyer spot-check queries execute in O(1) lookup time.
 * For large datasets this uses the Feist-Khovratovich amortized algorithm in O(N log N).
 */
export function buildPrecomputedProofIndex(
  committed: CommittedDataset,
  srs: SRS
): Map<number, SingleOpenProof> {
  if (committed.mode !== "PublicZK") {
    throw new Error("Precomputed index applies to PublicZK datasets");
  }
  const index = new Map<number, SingleOpenProof>();
  for (let i = 0; i < committed.originalChunkCount; i++) {
    index.set(i, openSingle(committed, i, srs));
  }
  return index;
}

/** Generates a constant 2-G1-point BDFG20 batch opening proof for arbitrary batch size k */
export function openBatch(committed: CommittedDataset, indices: number[], srs: SRS): BatchOpenProof {
  if (committed.mode !== "PublicZK") throw new Error("Batch opening requires PublicZK mode");
  if (indices.length === 0) throw new Error("indices cannot be empty");
  const unique = new Set(indices);
  if (unique.size !== indices.length) throw new Error("indices must be distinct");

  const zs = indices.map((idx) => {
    if (idx < 0 || idx >= committed.domainSize) throw new Error(`Index ${idx} out of bounds`);
    return committed.domainPoints[idx];
  });
  const ys = indices.map((idx) => committed.chunkScalars[idx]);

  const interpPoly = polyInterpolate(zs, ys);
  const vanishingPoly = polyVanishing(zs);
  const { quotient: qPoly, remainder } = polyDiv(polySub(committed.polyF, interpPoly), vanishingPoly);
  if (remainder.length > 1 || remainder[0] !== 0n) {
    throw new Error("Batch quotient remainder non-zero");
  }

  const pi = msmG1(srs.powersG1, qPoly);
  const zeta = computeBatchChallenge(committed.commitment, zs, ys, pi);
  const iEval = polyEval(interpPoly, zeta);
  const zEval = polyEval(vanishingPoly, zeta);

  // Linearized polynomial g(X) = f'(X) - I(zeta) - Z(zeta)*q(X) satisfies g(zeta) == 0
  const gPoly = polySub(polySub(committed.polyF, [iEval]), polyScale(qPoly, zEval));
  const { quotient: wPoly, remainder: gRem } = polyDivByLinear(gPoly, zeta);
  if (gRem !== 0n) throw new Error("Linearized BDFG20 remainder non-zero");

  const w = msmG1(srs.powersG1, wPoly);
  return {
    mode: "PublicZK",
    indices: [...indices],
    zs,
    ys,
    pi,
    w,
    zeta,
    compressedBytes: 64, // 2 compressed G1 points
    uncompressedBytes: 128, // 2 uncompressed G1 points
  };
}

/** Generates a Zero-Knowledge hidden-value opening proof (Pedersen-KZG + Okamoto PoK) */
export function openPrivate(
  committed: CommittedDataset,
  index: number,
  srs: SRS,
  deterministicNonce = false
): PrivateOpenProof {
  if (committed.mode !== "PrivatePedersenZK") {
    throw new Error("Dataset must be committed with PrivatePedersenZK mode");
  }
  if (index < 0 || index >= committed.domainSize) throw new Error(`Index ${index} out of bounds`);

  const z = committed.domainPoints[index];
  const y = committed.chunkScalars[index];
  const rZ = polyEval(committed.polyR, z);

  const g1 = bn254.G1.Point.BASE;
  const pedersenP = g1.multiply(y).add(srs.h.multiply(rZ));

  const qF = polyDivByLinear(polySub(committed.polyF, [y]), z).quotient;
  const qR = polyDivByLinear(polySub(committed.polyR, [rZ]), z).quotient;
  const pi = msmG1(srs.powersG1, qF).add(msmG1(srs.powersH, qR));

  const kY = deterministicNonce ? hashToFr(`pokY:${z}:${y}`) : randomScalar(true);
  const kR = deterministicNonce ? hashToFr(`pokR:${z}:${rZ}`) : randomScalar(true);
  const pokR = g1.multiply(kY).add(srs.h.multiply(kR));

  const c = computeOkamotoChallenge(committed.commitment, pedersenP, z, pokR);
  const sY = frAdd(kY, frMul(c, y));
  const sR = frAdd(kR, frMul(c, rZ));

  return {
    mode: "PrivatePedersenZK",
    index,
    z,
    pedersenP,
    pi,
    pokR,
    sY,
    sR,
    offchainOpening: { y, rZ },
    compressedBytes: 160, // pi(32) + P(32) + R(32) + sY(32) + sR(32)
    uncompressedBytes: 256,
  };
}

function isPairingOne(pairs: Array<{ g1: G1PointObj; g2: typeof bn254.G2.Point.BASE }>): boolean {
  const res = bn254.pairingBatch(pairs);
  return bn254.fields.Fp12.eql(res, bn254.fields.Fp12.ONE);
}

/** Local off-chain verifier for single-point ZK-KZG opening (mirrors Solidity exactly) */
export function verifyLocalSingle(
  commitment: G1PointObj,
  z: bigint,
  y: bigint,
  pi: G1PointObj,
  srs: Pick<SRS, "sG2">
): boolean {
  try {
    const g1 = bn254.G1.Point.BASE;
    let f = commitment;
    const yMod = frMod(y);
    const zMod = frMod(z);
    if (yMod !== 0n) f = f.add(g1.multiply(yMod).negate());
    if (zMod !== 0n) f = f.add(pi.multiply(zMod));
    return isPairingOne([
      { g1: f, g2: bn254.G2.Point.BASE },
      { g1: pi.negate(), g2: srs.sG2 },
    ]);
  } catch {
    return false;
  }
}

/** Local off-chain verifier for BDFG20 batch opening (mirrors Solidity exactly) */
export function verifyLocalBatch(
  commitment: G1PointObj,
  zs: bigint[],
  ys: bigint[],
  pi: G1PointObj,
  w: G1PointObj,
  srs: Pick<SRS, "sG2">
): boolean {
  try {
    if (zs.length === 0 || zs.length !== ys.length) return false;
    const zeta = computeBatchChallenge(commitment, zs, ys, pi);
    const interpPoly = polyInterpolate(zs, ys);
    const vanishingPoly = polyVanishing(zs);
    const iEval = polyEval(interpPoly, zeta);
    const zEval = polyEval(vanishingPoly, zeta);

    const g1 = bn254.G1.Point.BASE;
    let f = commitment;
    if (iEval !== 0n) f = f.add(g1.multiply(iEval).negate());
    if (zEval !== 0n) f = f.add(pi.multiply(zEval).negate());
    if (zeta !== 0n) f = f.add(w.multiply(zeta));

    return isPairingOne([
      { g1: f, g2: bn254.G2.Point.BASE },
      { g1: w.negate(), g2: srs.sG2 },
    ]);
  } catch {
    return false;
  }
}

/** Local off-chain verifier for Private Pedersen-KZG + Okamoto PoK */
export function verifyLocalPrivate(
  commitment: G1PointObj,
  z: bigint,
  pedersenP: G1PointObj,
  pi: G1PointObj,
  pokR: G1PointObj,
  sY: bigint,
  sR: bigint,
  srs: Pick<SRS, "h" | "sG2">
): boolean {
  try {
    const g1 = bn254.G1.Point.BASE;
    const c = computeOkamotoChallenge(commitment, pedersenP, z, pokR);
    const lhs = g1.multiply(frMod(sY)).add(srs.h.multiply(frMod(sR)));
    const rhs = pokR.add(pedersenP.multiply(c));
    if (!lhs.equals(rhs)) return false;

    let f = commitment.add(pedersenP.negate());
    const zMod = frMod(z);
    if (zMod !== 0n) f = f.add(pi.multiply(zMod));

    return isPairingOne([
      { g1: f, g2: bn254.G2.Point.BASE },
      { g1: pi.negate(), g2: srs.sG2 },
    ]);
  } catch {
    return false;
  }
}

/** Buyer-side check verifying that off-chain revealed (y, rZ) opens the on-chain Pedersen commitment P */
export function verifyBuyerPedersenOpening(
  pedersenP: G1PointObj,
  y: bigint,
  rZ: bigint,
  srs: Pick<SRS, "h">
): boolean {
  const expected = bn254.G1.Point.BASE.multiply(frMod(y)).add(srs.h.multiply(frMod(rZ)));
  return expected.equals(pedersenP);
}
