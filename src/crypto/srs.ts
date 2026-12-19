import { bn254 } from "@noble/curves/bn254.js";
import { PRIME_Q, frMod, hashToFr, mod, modPow } from "./field.js";

export type G1PointObj = typeof bn254.G1.Point.BASE;
export type G2PointObj = typeof bn254.G2.Point.BASE;

export interface SolidityG1 {
  x: bigint;
  y: bigint;
}

export interface SolidityG2 {
  x1: bigint; // imaginary (c1) — EIP-197 precompile ordering
  x0: bigint; // real (c0)
  y1: bigint; // imaginary (c1)
  y0: bigint; // real (c0)
}

export interface SRS {
  maxDegree: number;
  powersG1: G1PointObj[]; // [s^0]_1 .. [s^maxDegree]_1
  powersH: G1PointObj[]; // [s^0]_H .. [s^maxDegree]_H (Pedersen-KZG blinding basis)
  h: G1PointObj; // independent generator H (nothing-up-my-sleeve hash-to-curve)
  sG2: G2PointObj; // [s]_2
}

/** Nothing-up-my-sleeve hash-to-G1 on BN254 (y^2 = x^3 + 3 mod q) */
export function hashToG1(label: string): G1PointObj {
  // BN254 q ≡ 3 (mod 4), so sqrt(a) = a^((q+1)/4) mod q
  const exp = (PRIME_Q + 1n) >> 2n;
  for (let counter = 0; counter < 1000; counter++) {
    const x = mod(hashToFr(`${label}:${counter}`), PRIME_Q);
    if (x === 0n) continue;
    const rhs = mod(x * x * x + 3n, PRIME_Q);
    const y = modPow(rhs, exp, PRIME_Q);
    if (mod(y * y, PRIME_Q) === rhs) {
      return bn254.G1.Point.fromAffine({ x, y });
    }
  }
  throw new Error(`hashToG1 failed for label ${label}`);
}

/**
 * Generates a deterministic local-development Structured Reference String (SRS).
 * NOTE: The trapdoor `tau` is discarded immediately after returning.
 * For production deployments, replace with a public Powers-of-Tau MPC ceremony SRS.
 */
export function createSRS(maxDegree: number, seed = "VecProof-Dev-SRS-v1"): SRS {
  const tau = hashToFr(`tau:${seed}`) || 1337n;
  const h = hashToG1("VecProof-H-Generator-v1");

  const g1 = bn254.G1.Point.BASE;
  const powersG1 = new Array<G1PointObj>(maxDegree + 1);
  const powersH = new Array<G1PointObj>(maxDegree + 1);

  let curPower = 1n;
  for (let i = 0; i <= maxDegree; i++) {
    powersG1[i] = g1.multiply(curPower);
    powersH[i] = h.multiply(curPower);
    curPower = frMod(curPower * tau);
  }

  const sG2 = bn254.G2.Point.BASE.multiply(tau);

  return {
    maxDegree,
    powersG1,
    powersH,
    h,
    sG2,
  };
}

/**
 * Multi-scalar multiplication: sum(coeffs[i] * basis[i]).
 * Uses Pippenger's bucket method for n >= 16 (significantly faster than naive loop in pure JS).
 */
export function msmG1(basis: G1PointObj[], coeffs: bigint[]): G1PointObj {
  if (coeffs.length > basis.length) {
    throw new Error(`Polynomial degree ${coeffs.length - 1} exceeds SRS maxDegree ${basis.length - 1}`);
  }
  const zero = bn254.G1.Point.ZERO;
  const nonzero: Array<{ p: G1PointObj; s: bigint }> = [];
  for (let i = 0; i < coeffs.length; i++) {
    const c = frMod(coeffs[i]);
    if (c !== 0n) nonzero.push({ p: basis[i], s: c });
  }
  if (nonzero.length === 0) return zero;
  if (nonzero.length < 16) {
    let acc = zero;
    for (const item of nonzero) {
      acc = acc.add(item.p.multiply(item.s));
    }
    return acc;
  }

  // Pippenger window size based on vector length
  const n = nonzero.length;
  const c = n >= 1024 ? 7 : n >= 256 ? 6 : n >= 64 ? 5 : 4;
  const bucketCount = 1 << c;
  const mask = BigInt(bucketCount - 1);
  const numWindows = Math.ceil(254 / c);

  let result = zero;
  const buckets = new Array<G1PointObj>(bucketCount);

  for (let w = numWindows - 1; w >= 0; w--) {
    if (!result.equals(zero)) {
      for (let d = 0; d < c; d++) {
        result = result.double();
      }
    }

    buckets.fill(zero);
    const shift = BigInt(w * c);
    for (let i = 0; i < n; i++) {
      const idx = Number((nonzero[i].s >> shift) & mask);
      if (idx !== 0) {
        buckets[idx] = buckets[idx].equals(zero) ? nonzero[i].p : buckets[idx].add(nonzero[i].p);
      }
    }

    // Running-sum aggregation across buckets
    let running = zero;
    let windowSum = zero;
    for (let b = bucketCount - 1; b >= 1; b--) {
      if (!buckets[b].equals(zero)) {
        running = running.equals(zero) ? buckets[b] : running.add(buckets[b]);
      }
      if (!running.equals(zero)) {
        windowSum = windowSum.equals(zero) ? running : windowSum.add(running);
      }
    }

    if (!windowSum.equals(zero)) {
      result = result.equals(zero) ? windowSum : result.add(windowSum);
    }
  }

  return result;
}

/**
 * Multi-scalar multiplication in G2 using Pippenger's bucket method.
 * Ensures Groth16 baseline proving uses the same bucket MSM optimization as VecProof.
 */
export function msmG2(basis: G2PointObj[], coeffs: bigint[]): G2PointObj {
  if (coeffs.length > basis.length) {
    throw new Error(`Vector length ${coeffs.length} exceeds G2 basis length ${basis.length}`);
  }
  const zero = bn254.G2.Point.ZERO;
  const nonzero: Array<{ p: G2PointObj; s: bigint }> = [];
  for (let i = 0; i < coeffs.length; i++) {
    const c = frMod(coeffs[i]);
    if (c !== 0n) nonzero.push({ p: basis[i], s: c });
  }
  if (nonzero.length === 0) return zero;
  if (nonzero.length < 16) {
    let acc = zero;
    for (const item of nonzero) {
      acc = acc.add(item.p.multiply(item.s));
    }
    return acc;
  }

  const n = nonzero.length;
  const c = n >= 1024 ? 7 : n >= 256 ? 6 : n >= 64 ? 5 : 4;
  const bucketCount = 1 << c;
  const mask = BigInt(bucketCount - 1);
  const numWindows = Math.ceil(254 / c);

  let result = zero;
  const buckets = new Array<G2PointObj>(bucketCount);

  for (let w = numWindows - 1; w >= 0; w--) {
    if (!result.equals(zero)) {
      for (let d = 0; d < c; d++) {
        result = result.double();
      }
    }

    buckets.fill(zero);
    const shift = BigInt(w * c);
    for (let i = 0; i < n; i++) {
      const idx = Number((nonzero[i].s >> shift) & mask);
      if (idx !== 0) {
        buckets[idx] = buckets[idx].equals(zero) ? nonzero[i].p : buckets[idx].add(nonzero[i].p);
      }
    }

    let running = zero;
    let windowSum = zero;
    for (let b = bucketCount - 1; b >= 1; b--) {
      if (!buckets[b].equals(zero)) {
        running = running.equals(zero) ? buckets[b] : running.add(buckets[b]);
      }
      if (!running.equals(zero)) {
        windowSum = windowSum.equals(zero) ? running : windowSum.add(running);
      }
    }

    if (!windowSum.equals(zero)) {
      result = result.equals(zero) ? windowSum : result.add(windowSum);
    }
  }

  return result;
}

export function toSolidityG1(p: G1PointObj): SolidityG1 {
  if (p.equals(bn254.G1.Point.ZERO)) {
    return { x: 0n, y: 0n };
  }
  const aff = p.toAffine();
  return { x: aff.x, y: aff.y };
}

export function fromSolidityG1(p: SolidityG1): G1PointObj {
  if (p.x === 0n && p.y === 0n) return bn254.G1.Point.ZERO;
  return bn254.G1.Point.fromAffine({ x: p.x, y: p.y });
}

export function toSolidityG2(p: G2PointObj): SolidityG2 {
  const aff = p.toAffine();
  // EIP-197 expects (x_im, x_re, y_im, y_re)
  return {
    x1: aff.x.c1,
    x0: aff.x.c0,
    y1: aff.y.c1,
    y0: aff.y.c0,
  };
}

/**
 * Compact 32-byte BN254 G1 compression:
 * Since PRIME_Q < 2^254, bits 255..254 are free. We store the y parity bit in bit 255
 * and the infinity flag in bit 254.
 */
export function compressG1(p: G1PointObj): Uint8Array {
  const out = new Uint8Array(32);
  if (p.equals(bn254.G1.Point.ZERO)) {
    out[0] = 0x40; // infinity flag
    return out;
  }
  const { x, y } = p.toAffine();
  let tmp = x;
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  if ((y & 1n) === 1n) {
    out[0] |= 0x80;
  }
  return out;
}

export function uncompressG1Hex(p: G1PointObj): string {
  const { x, y } = toSolidityG1(p);
  return "0x" + x.toString(16).padStart(64, "0") + y.toString(16).padStart(64, "0");
}

export function compressG1Hex(p: G1PointObj): string {
  return "0x" + Buffer.from(compressG1(p)).toString("hex");
}

export function g1ToTuple(p: G1PointObj): [bigint, bigint] {
  const { x, y } = toSolidityG1(p);
  return [x, y];
}

export function g2ToTuple(p: G2PointObj): [bigint, bigint, bigint, bigint] {
  const { x1, x0, y1, y0 } = toSolidityG2(p);
  return [x1, x0, y1, y0];
}
