import { bn254 } from "@noble/curves/bn254.js";
import {
  fft,
  frAdd,
  frBatchInv,
  frInv,
  frMod,
  frMul,
  frNeg,
  frPow,
  frSub,
  getDomain,
  hashToFr,
  nextPow2,
  randomScalar,
} from "./field.js";
import { G1PointObj, G2PointObj, msmG1, msmG2 } from "./srs.js";

/** Sparse linear combination: list of [variableIndex, coefficient] */
export type LinearCombination = Array<[number, bigint]>;

export interface R1CSConstraint {
  a: LinearCombination;
  b: LinearCombination;
  c: LinearCombination;
}

export interface R1CS {
  numVars: number; // includes constant wire 0 (= 1)
  numPublic: number; // wires 1..numPublic are public inputs
  constraints: R1CSConstraint[];
}

export interface RealGroth16VK {
  alpha1: G1PointObj;
  beta2: G2PointObj;
  gamma2: G2PointObj;
  delta2: G2PointObj;
  ic: G1PointObj[];
}

export interface RealGroth16PK {
  domainSize: number;
  omega: bigint;
  numVars: number;
  numPublic: number;
  alpha1: G1PointObj;
  beta1: G1PointObj;
  beta2: G2PointObj;
  delta1: G1PointObj;
  delta2: G2PointObj;
  aQuery: G1PointObj[];
  bG1Query: G1PointObj[];
  bG2Query: G2PointObj[];
  lQuery: G1PointObj[];
  hQuery: G1PointObj[];
}

export interface RealGroth16Proof {
  a: G1PointObj;
  b: G2PointObj;
  c: G1PointObj;
  publicInputs: bigint[];
  compressedBytes: number;
  uncompressedBytes: number;
}

const MIMC_ROUNDS = 64;
const MIMC_CONSTANTS: bigint[] = Array.from({ length: MIMC_ROUNDS }, (_, i) =>
  hashToFr(`VecProof-MiMC5-Round-${i}`)
);

/** Plain MiMC-5 compression H(left, right) over BN254 F_r (matching the R1CS gadget exactly) */
export function mimc5Hash2(left: bigint, right: bigint): bigint {
  let state = frMod(left);
  const key = frMod(right);
  for (let i = 0; i < MIMC_ROUNDS; i++) {
    const t = frAdd(frAdd(state, key), MIMC_CONSTANTS[i]);
    const t2 = frMul(t, t);
    const t4 = frMul(t2, t2);
    state = frMul(t4, t);
  }
  return frAdd(state, key);
}

/** Builds a MiMC-5 binary Merkle tree over scalar leaves (power-of-two padded) */
export function buildMiMCMerkleTree(leaves: bigint[]): {
  root: bigint;
  depth: number;
  layers: bigint[][];
} {
  const n = nextPow2(Math.max(2, leaves.length));
  const padded = new Array<bigint>(n).fill(0n);
  for (let i = 0; i < leaves.length; i++) padded[i] = frMod(leaves[i]);

  const layers: bigint[][] = [padded];
  let cur = padded;
  while (cur.length > 1) {
    const next = new Array<bigint>(cur.length >> 1);
    for (let i = 0; i < cur.length; i += 2) {
      next[i >> 1] = mimc5Hash2(cur[i], cur[i + 1]);
    }
    layers.push(next);
    cur = next;
  }
  return { root: cur[0], depth: layers.length - 1, layers };
}

export function openMiMCMerkle(
  tree: { layers: bigint[][]; depth: number },
  index: number
): { leaf: bigint; siblings: bigint[]; pathBits: number[] } {
  const siblings: bigint[] = [];
  const pathBits: number[] = [];
  let idx = index;
  for (let lvl = 0; lvl < tree.depth; lvl++) {
    pathBits.push(idx & 1);
    siblings.push(tree.layers[lvl][idx ^ 1]);
    idx >>= 1;
  }
  return { leaf: tree.layers[0][index], siblings, pathBits };
}

/**
 * Compiles a genuine R1CS circuit for MiMC-5 Merkle membership proof of `depth` levels.
 * Public inputs: wire 1 = root, wire 2 = leaf.
 * Private witness: pathBits[0..depth-1], siblings[0..depth-1], and all MiMC round intermediates.
 */
export function compileMiMCMerkleR1CS(depth: number): {
  r1cs: R1CS;
  synthesizeWitness: (root: bigint, leaf: bigint, siblings: bigint[], pathBits: number[]) => bigint[];
} {
  // Wire layout:
  // 0: constant 1
  // 1: public root
  // 2: public leaf
  // 3..: private wires allocated deterministically during circuit construction
  let nextWire = 3;
  const constraints: R1CSConstraint[] = [];
  const alloc = () => nextWire++;

  const pathBitWires: number[] = [];
  const siblingWires: number[] = [];
  const levelSwapWires: Array<{ diff: number; left: number; right: number }> = [];
  const roundWires: Array<Array<{ t2: number; t4: number; t5: number }>> = [];

  let curWire = 2; // starts at public leaf wire

  for (let lvl = 0; lvl < depth; lvl++) {
    const bitWire = alloc();
    const sibWire = alloc();
    pathBitWires.push(bitWire);
    siblingWires.push(sibWire);

    // Booleanity: bit * (1 - bit) = 0  ==>  bit * bit = bit
    constraints.push({
      a: [[bitWire, 1n]],
      b: [[bitWire, 1n]],
      c: [[bitWire, 1n]],
    });

    // Conditional swap:
    // diff = bit * (sib - cur)
    // left = cur + diff, right = sib - diff
    const diffWire = alloc();
    const leftWire = alloc();
    const rightWire = alloc();
    levelSwapWires.push({ diff: diffWire, left: leftWire, right: rightWire });

    constraints.push({
      a: [[bitWire, 1n]],
      b: [
        [sibWire, 1n],
        [curWire, frNeg(1n)],
      ],
      c: [[diffWire, 1n]],
    });
    // Enforce left = cur + diff (via 1 * (cur + diff) = left)
    constraints.push({
      a: [[0, 1n]],
      b: [
        [curWire, 1n],
        [diffWire, 1n],
      ],
      c: [[leftWire, 1n]],
    });
    // Enforce right = sib - diff
    constraints.push({
      a: [[0, 1n]],
      b: [
        [sibWire, 1n],
        [diffWire, frNeg(1n)],
      ],
      c: [[rightWire, 1n]],
    });

    // 64 rounds of MiMC-5: state_{r+1} = (state_r + key + c_r)^5
    const lvlRounds: Array<{ t2: number; t4: number; t5: number }> = [];
    let stateWire = leftWire;
    const keyWire = rightWire;
    for (let r = 0; r < MIMC_ROUNDS; r++) {
      const t2 = alloc();
      const t4 = alloc();
      const t5 = alloc();
      lvlRounds.push({ t2, t4, t5 });

      const tLC: LinearCombination = [
        [stateWire, 1n],
        [keyWire, 1n],
        [0, MIMC_CONSTANTS[r]],
      ];
      // t * t = t2
      constraints.push({ a: tLC, b: tLC, c: [[t2, 1n]] });
      // t2 * t2 = t4
      constraints.push({ a: [[t2, 1n]], b: [[t2, 1n]], c: [[t4, 1n]] });
      // t4 * t = t5
      constraints.push({ a: [[t4, 1n]], b: tLC, c: [[t5, 1n]] });

      stateWire = t5;
    }
    roundWires.push(lvlRounds);

    // Output of level = state + key; on final level constrain directly to public wire 1 (root)
    const outWire = lvl === depth - 1 ? 1 : alloc();
    constraints.push({
      a: [[0, 1n]],
      b: [
        [stateWire, 1n],
        [keyWire, 1n],
      ],
      c: [[outWire, 1n]],
    });
    curWire = outWire;
  }

  const numVars = nextWire;
  const r1cs: R1CS = { numVars, numPublic: 2, constraints };

  const synthesizeWitness = (
    root: bigint,
    leaf: bigint,
    siblings: bigint[],
    pathBits: number[]
  ): bigint[] => {
    const w = new Array<bigint>(numVars).fill(0n);
    w[0] = 1n;
    w[1] = frMod(root);
    w[2] = frMod(leaf);

    let curVal = w[2];
    let outWireCursor = 2;
    for (let lvl = 0; lvl < depth; lvl++) {
      const bit = BigInt(pathBits[lvl] & 1);
      const sib = frMod(siblings[lvl]);
      w[pathBitWires[lvl]] = bit;
      w[siblingWires[lvl]] = sib;

      const diff = frMul(bit, frSub(sib, curVal));
      const left = frAdd(curVal, diff);
      const right = frSub(sib, diff);
      w[levelSwapWires[lvl].diff] = diff;
      w[levelSwapWires[lvl].left] = left;
      w[levelSwapWires[lvl].right] = right;

      let state = left;
      const key = right;
      for (let r = 0; r < MIMC_ROUNDS; r++) {
        const t = frAdd(frAdd(state, key), MIMC_CONSTANTS[r]);
        const t2 = frMul(t, t);
        const t4 = frMul(t2, t2);
        const t5 = frMul(t4, t);
        w[roundWires[lvl][r].t2] = t2;
        w[roundWires[lvl][r].t4] = t4;
        w[roundWires[lvl][r].t5] = t5;
        state = t5;
      }

      const outVal = frAdd(state, key);
      if (lvl === depth - 1) {
        if (outVal !== w[1]) {
          throw new Error("Witness synthesis mismatch: computed root != public root");
        }
      } else {
        // outWire was allocated right after roundWires[lvl][MIMC_ROUNDS-1].t5
        outWireCursor = roundWires[lvl][MIMC_ROUNDS - 1].t5 + 1;
        w[outWireCursor] = outVal;
      }
      curVal = outVal;
    }

    return w;
  };

  return { r1cs, synthesizeWitness };
}

function evalLC(lc: LinearCombination, witness: bigint[]): bigint {
  let acc = 0n;
  for (const [wire, coeff] of lc) {
    acc = frAdd(acc, frMul(coeff, witness[wire]));
  }
  return acc;
}

/** Verifies all R1CS constraints hold for a witness */
export function checkR1CS(r1cs: R1CS, witness: bigint[]): boolean {
  if (witness.length !== r1cs.numVars || witness[0] !== 1n) return false;
  for (const c of r1cs.constraints) {
    const a = evalLC(c.a, witness);
    const b = evalLC(c.b, witness);
    const out = evalLC(c.c, witness);
    if (frMul(a, b) !== out) return false;
  }
  return true;
}

/**
 * Genuine Groth16 trusted setup for an R1CS circuit.
 * Trapdoor scalars (tau, alpha, beta, gamma, delta) are discarded after generating (pk, vk).
 */
export function groth16Setup(r1cs: R1CS): { pk: RealGroth16PK; vk: RealGroth16VK } {
  const m = nextPow2(Math.max(2, r1cs.constraints.length));
  const { omega, points: domain } = getDomain(m);

  let tau = randomScalar(true);
  while (frPow(tau, BigInt(m)) === 1n) {
    tau = randomScalar(true);
  }
  const alpha = randomScalar(true);
  const beta = randomScalar(true);
  const gamma = randomScalar(true);
  const delta = randomScalar(true);
  const gammaInv = frInv(gamma);
  const deltaInv = frInv(delta);

  // Evaluate Lagrange basis L_k(tau) = omega^k * (tau^m - 1) / (m * (tau - omega^k)) in O(m)
  const zTau = frSub(frPow(tau, BigInt(m)), 1n);
  const mInv = frInv(BigInt(m));
  const denoms = new Array<bigint>(m);
  for (let k = 0; k < m; k++) {
    denoms[k] = frSub(tau, domain[k]);
  }
  const invDenoms = frBatchInv(denoms);
  const lagrangeAtTau = new Array<bigint>(m);
  const factor = frMul(zTau, mInv);
  for (let k = 0; k < m; k++) {
    lagrangeAtTau[k] = frMul(frMul(domain[k], factor), invDenoms[k]);
  }

  // Evaluate u_i(tau), v_i(tau), w_i(tau) in O(nnz) sparse pass
  const uTau = new Array<bigint>(r1cs.numVars).fill(0n);
  const vTau = new Array<bigint>(r1cs.numVars).fill(0n);
  const wTau = new Array<bigint>(r1cs.numVars).fill(0n);

  for (let k = 0; k < r1cs.constraints.length; k++) {
    const lk = lagrangeAtTau[k];
    const con = r1cs.constraints[k];
    for (const [wire, coeff] of con.a) {
      uTau[wire] = frAdd(uTau[wire], frMul(coeff, lk));
    }
    for (const [wire, coeff] of con.b) {
      vTau[wire] = frAdd(vTau[wire], frMul(coeff, lk));
    }
    for (const [wire, coeff] of con.c) {
      wTau[wire] = frAdd(wTau[wire], frMul(coeff, lk));
    }
  }

  const g1 = bn254.G1.Point.BASE;
  const g2 = bn254.G2.Point.BASE;
  const g1Zero = bn254.G1.Point.ZERO;
  const g2Zero = bn254.G2.Point.ZERO;

  const mulG1 = (s: bigint) => (s === 0n ? g1Zero : g1.multiply(s));
  const mulG2 = (s: bigint) => (s === 0n ? g2Zero : g2.multiply(s));

  const alpha1 = mulG1(alpha);
  const beta1 = mulG1(beta);
  const beta2 = mulG2(beta);
  const gamma2 = mulG2(gamma);
  const delta1 = mulG1(delta);
  const delta2 = mulG2(delta);

  const ic: G1PointObj[] = [];
  for (let i = 0; i <= r1cs.numPublic; i++) {
    const num = frAdd(frAdd(frMul(beta, uTau[i]), frMul(alpha, vTau[i])), wTau[i]);
    ic.push(mulG1(frMul(num, gammaInv)));
  }

  const aQuery = new Array<G1PointObj>(r1cs.numVars);
  const bG1Query = new Array<G1PointObj>(r1cs.numVars);
  const bG2Query = new Array<G2PointObj>(r1cs.numVars);
  for (let i = 0; i < r1cs.numVars; i++) {
    aQuery[i] = mulG1(uTau[i]);
    bG1Query[i] = mulG1(vTau[i]);
    bG2Query[i] = mulG2(vTau[i]);
  }

  const lQuery: G1PointObj[] = [];
  for (let i = r1cs.numPublic + 1; i < r1cs.numVars; i++) {
    const num = frAdd(frAdd(frMul(beta, uTau[i]), frMul(alpha, vTau[i])), wTau[i]);
    lQuery.push(mulG1(frMul(num, deltaInv)));
  }

  // hQuery[j] = [tau^j * Z(tau) / delta]_1 for j = 0 .. m - 2
  const hQuery = new Array<G1PointObj>(m - 1);
  let cur = frMul(zTau, deltaInv);
  for (let j = 0; j < m - 1; j++) {
    hQuery[j] = mulG1(cur);
    cur = frMul(cur, tau);
  }

  return {
    pk: {
      domainSize: m,
      omega,
      numVars: r1cs.numVars,
      numPublic: r1cs.numPublic,
      alpha1,
      beta1,
      beta2,
      delta1,
      delta2,
      aQuery,
      bG1Query,
      bG2Query,
      lQuery,
      hQuery,
    },
    vk: {
      alpha1,
      beta2,
      gamma2,
      delta2,
      ic,
    },
  };
}

/**
 * Genuine, trapdoor-free Groth16 prover.
 * Uses only the proving key group elements, coset FFT for H(X), and Pippenger MSMs over G1/G2.
 */
export function groth16Prove(
  pk: RealGroth16PK,
  r1cs: R1CS,
  witness: bigint[]
): RealGroth16Proof {
  const m = pk.domainSize;
  const omega = pk.omega;

  const aEval = new Array<bigint>(m).fill(0n);
  const bEval = new Array<bigint>(m).fill(0n);
  const cEval = new Array<bigint>(m).fill(0n);

  for (let k = 0; k < r1cs.constraints.length; k++) {
    const con = r1cs.constraints[k];
    const aVal = evalLC(con.a, witness);
    const bVal = evalLC(con.b, witness);
    const cVal = evalLC(con.c, witness);
    if (frMul(aVal, bVal) !== cVal) {
      throw new Error(`R1CS constraint #${k} unsatisfied`);
    }
    aEval[k] = aVal;
    bEval[k] = bVal;
    cEval[k] = cVal;
  }

  // Interpolate A(X), B(X), C(X) via INTT
  const aPoly = fft(aEval, omega, true);
  const bPoly = fft(bEval, omega, true);
  const cPoly = fft(cEval, omega, true);

  // Coset FFT with generator shift g = 5 to compute H(X) = (A(X)*B(X) - C(X)) / (X^m - 1)
  const g = 5n;
  const gInv = frInv(g);
  const aShift = new Array<bigint>(m);
  const bShift = new Array<bigint>(m);
  const cShift = new Array<bigint>(m);
  let gPow = 1n;
  for (let j = 0; j < m; j++) {
    aShift[j] = frMul(aPoly[j], gPow);
    bShift[j] = frMul(bPoly[j], gPow);
    cShift[j] = frMul(cPoly[j], gPow);
    gPow = frMul(gPow, g);
  }

  const aCoset = fft(aShift, omega, false);
  const bCoset = fft(bShift, omega, false);
  const cCoset = fft(cShift, omega, false);

  const zCosetInv = frInv(frSub(frPow(g, BigInt(m)), 1n));
  const hCoset = new Array<bigint>(m);
  for (let k = 0; k < m; k++) {
    hCoset[k] = frMul(frSub(frMul(aCoset[k], bCoset[k]), cCoset[k]), zCosetInv);
  }

  const hShift = fft(hCoset, omega, true);
  const hPoly = new Array<bigint>(m - 1);
  let gInvPow = 1n;
  for (let j = 0; j < m - 1; j++) {
    hPoly[j] = frMul(hShift[j], gInvPow);
    gInvPow = frMul(gInvPow, gInv);
  }

  // Random ZK blinding scalars r, s
  const r = randomScalar(true);
  const s = randomScalar(true);

  const aG1 = pk.alpha1.add(msmG1(pk.aQuery, witness)).add(pk.delta1.multiply(r));
  const bG1 = pk.beta1.add(msmG1(pk.bG1Query, witness)).add(pk.delta1.multiply(s));
  const bG2 = pk.beta2.add(msmG2(pk.bG2Query, witness)).add(pk.delta2.multiply(s));

  const privWitness = witness.slice(pk.numPublic + 1);
  const cG1 = msmG1(pk.lQuery, privWitness)
    .add(msmG1(pk.hQuery, hPoly))
    .add(aG1.multiply(s))
    .add(bG1.multiply(r))
    .add(pk.delta1.multiply(frMul(r, s)).negate());

  return {
    a: aG1,
    b: bG2,
    c: cG1,
    publicInputs: witness.slice(1, pk.numPublic + 1),
    compressedBytes: 128, // 2 G1 compressed (64) + 1 G2 compressed (64)
    uncompressedBytes: 256, // 2 G1 (128) + 1 G2 (128)
  };
}

export function groth16VerifyLocal(vk: RealGroth16VK, proof: RealGroth16Proof): boolean {
  try {
    if (proof.publicInputs.length + 1 !== vk.ic.length) return false;
    let vkX = vk.ic[0];
    for (let i = 0; i < proof.publicInputs.length; i++) {
      const inp = frMod(proof.publicInputs[i]);
      if (inp !== 0n) vkX = vkX.add(vk.ic[i + 1].multiply(inp));
    }
    const res = bn254.pairingBatch([
      { g1: proof.a.negate(), g2: proof.b },
      { g1: vk.alpha1, g2: vk.beta2 },
      { g1: vkX, g2: vk.gamma2 },
      { g1: proof.c, g2: vk.delta2 },
    ]);
    return bn254.fields.Fp12.eql(res, bn254.fields.Fp12.ONE);
  } catch {
    return false;
  }
}
