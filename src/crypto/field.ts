import { randomBytes } from "node:crypto";
import { keccak_256 } from "@noble/hashes/sha3.js";

/** BN254 base field modulus q */
export const PRIME_Q =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;

/** BN254 scalar field modulus r (group order of G1 and G2) */
export const SCALAR_R =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

/** Multiplicative generator of F_r^* */
const FR_GENERATOR = 5n;

export function mod(a: bigint, m: bigint): bigint {
  const res = a % m;
  return res >= 0n ? res : res + m;
}

export function frMod(a: bigint): bigint {
  return mod(a, SCALAR_R);
}

export function frAdd(a: bigint, b: bigint): bigint {
  const res = a + b;
  return res >= SCALAR_R ? res - SCALAR_R : res;
}

export function frSub(a: bigint, b: bigint): bigint {
  const res = a - b;
  return res < 0n ? res + SCALAR_R : res;
}

export function frMul(a: bigint, b: bigint): bigint {
  return mod(a * b, SCALAR_R);
}

export function frNeg(a: bigint): bigint {
  return a === 0n ? 0n : SCALAR_R - frMod(a);
}

export function modPow(base: bigint, exp: bigint, modulus: bigint): bigint {
  if (modulus === 1n) return 0n;
  let result = 1n;
  let b = mod(base, modulus);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % modulus;
    e >>= 1n;
    b = (b * b) % modulus;
  }
  return result;
}

export function frPow(base: bigint, exp: bigint): bigint {
  return modPow(base, exp, SCALAR_R);
}

export function frInv(a: bigint): bigint {
  const v = frMod(a);
  if (v === 0n) throw new Error("Cannot invert zero in F_r");
  return frPow(v, SCALAR_R - 2n);
}

export function frBatchInv(values: bigint[]): bigint[] {
  const n = values.length;
  if (n === 0) return [];
  const prefix = new Array<bigint>(n);
  let acc = 1n;
  for (let i = 0; i < n; i++) {
    const v = frMod(values[i]);
    if (v === 0n) throw new Error("frBatchInv: zero element");
    acc = frMul(acc, v);
    prefix[i] = acc;
  }
  let invAcc = frInv(acc);
  const out = new Array<bigint>(n);
  for (let i = n - 1; i >= 0; i--) {
    const prev = i === 0 ? 1n : prefix[i - 1];
    out[i] = frMul(invAcc, prev);
    invAcc = frMul(invAcc, frMod(values[i]));
  }
  return out;
}

export function randomScalar(nonZero = true): bigint {
  while (true) {
    const bytes = randomBytes(32);
    let val = 0n;
    for (const b of bytes) val = (val << 8n) | BigInt(b);
    val = frMod(val);
    if (!nonZero || val !== 0n) return val;
  }
}

export function bytesToBigInt(bytes: Uint8Array): bigint {
  let val = 0n;
  for (const b of bytes) val = (val << 8n) | BigInt(b);
  return val;
}

export function hashToFr(data: Uint8Array | string): bigint {
  const bytes = typeof data === "string" ? Buffer.from(data, "utf8") : data;
  return frMod(bytesToBigInt(keccak_256(bytes)));
}

export function nextPow2(n: number): number {
  let p = 1;
  while (p < n) p <<= 1;
  return p;
}

/**
 * Returns a primitive n-th root of unity omega in BN254 scalar field F_r.
 * BN254 F_r has 2-adicity 28, so exact roots exist for all powers of 2 up to 2^28.
 */
export function getPrimitiveRootOfUnity(n: number): bigint {
  if (n <= 0 || (n & (n - 1)) !== 0) {
    throw new Error(`Domain size must be a power of 2, got ${n}`);
  }
  if ((SCALAR_R - 1n) % BigInt(n) !== 0n) {
    throw new Error(`No ${n}-th root of unity in BN254 F_r`);
  }
  const omega = frPow(FR_GENERATOR, (SCALAR_R - 1n) / BigInt(n));
  if (n > 1 && frPow(omega, BigInt(n >> 1)) === 1n) {
    throw new Error("Root of unity verification failed");
  }
  return omega;
}

/** Computes multiplicative evaluation domain [1, omega, omega^2, ..., omega^(n-1)] */
export function getDomain(n: number): { omega: bigint; points: bigint[] } {
  const omega = getPrimitiveRootOfUnity(n);
  const points = new Array<bigint>(n);
  let cur = 1n;
  for (let i = 0; i < n; i++) {
    points[i] = cur;
    cur = frMul(cur, omega);
  }
  return { omega, points };
}

/** In-place iterative radix-2 NTT / FFT over F_r */
export function fft(input: bigint[], omega: bigint, inverse = false): bigint[] {
  const n = input.length;
  if (n === 1) return [frMod(input[0])];
  if ((n & (n - 1)) !== 0) throw new Error("FFT size must be a power of 2");

  const a = input.map(frMod);
  // Bit-reversal permutation
  for (let i = 1, j = 0; i < n; i++) {
    let bit = n >> 1;
    for (; j & bit; bit >>= 1) j ^= bit;
    j ^= bit;
    if (i < j) {
      const tmp = a[i];
      a[i] = a[j];
      a[j] = tmp;
    }
  }

  const rootBase = inverse ? frInv(omega) : omega;
  for (let len = 2; len <= n; len <<= 1) {
    const wLen = frPow(rootBase, BigInt(n / len));
    for (let i = 0; i < n; i += len) {
      let w = 1n;
      const half = len >> 1;
      for (let j = 0; j < half; j++) {
        const u = a[i + j];
        const v = frMul(a[i + j + half], w);
        a[i + j] = frAdd(u, v);
        a[i + j + half] = frSub(u, v);
        w = frMul(w, wLen);
      }
    }
  }

  if (inverse) {
    const nInv = frInv(BigInt(n));
    for (let i = 0; i < n; i++) a[i] = frMul(a[i], nInv);
  }
  return a;
}

export function polyTrim(p: bigint[]): bigint[] {
  let end = p.length;
  while (end > 1 && frMod(p[end - 1]) === 0n) end--;
  return p.slice(0, end).map(frMod);
}

/** Evaluates polynomial p(x) = p[0] + p[1]*x + ... via Horner's method */
export function polyEval(poly: bigint[], x: bigint): bigint {
  let acc = 0n;
  const xMod = frMod(x);
  for (let i = poly.length - 1; i >= 0; i--) {
    acc = frAdd(frMul(acc, xMod), frMod(poly[i]));
  }
  return acc;
}

export function polyAdd(a: bigint[], b: bigint[]): bigint[] {
  const n = Math.max(a.length, b.length);
  const out = new Array<bigint>(n).fill(0n);
  for (let i = 0; i < a.length; i++) out[i] = frAdd(out[i], frMod(a[i]));
  for (let i = 0; i < b.length; i++) out[i] = frAdd(out[i], frMod(b[i]));
  return polyTrim(out);
}

export function polySub(a: bigint[], b: bigint[]): bigint[] {
  const n = Math.max(a.length, b.length);
  const out = new Array<bigint>(n).fill(0n);
  for (let i = 0; i < a.length; i++) out[i] = frAdd(out[i], frMod(a[i]));
  for (let i = 0; i < b.length; i++) out[i] = frSub(out[i], frMod(b[i]));
  return polyTrim(out);
}

export function polyScale(a: bigint[], s: bigint): bigint[] {
  const sm = frMod(s);
  if (sm === 0n) return [0n];
  return polyTrim(a.map((c) => frMul(c, sm)));
}

export function polyMul(a: bigint[], b: bigint[]): bigint[] {
  const out = new Array<bigint>(a.length + b.length - 1).fill(0n);
  for (let i = 0; i < a.length; i++) {
    const ai = frMod(a[i]);
    if (ai === 0n) continue;
    for (let j = 0; j < b.length; j++) {
      out[i + j] = frAdd(out[i + j], frMul(ai, frMod(b[j])));
    }
  }
  return polyTrim(out);
}

/** Divides polynomial p(X) by (X - z) using synthetic division (Ruffini's rule) */
export function polyDivByLinear(poly: bigint[], z: bigint): { quotient: bigint[]; remainder: bigint } {
  const p = polyTrim(poly);
  const n = p.length;
  if (n === 1) {
    return { quotient: [0n], remainder: p[0] };
  }
  const zMod = frMod(z);
  const q = new Array<bigint>(n - 1).fill(0n);
  let rem = p[n - 1];
  for (let i = n - 2; i >= 0; i--) {
    q[i] = rem;
    rem = frAdd(p[i], frMul(rem, zMod));
  }
  return { quotient: polyTrim(q), remainder: rem };
}

/** Builds vanishing polynomial Z(X) = prod (X - x_i) */
export function polyVanishing(xs: bigint[]): bigint[] {
  let z: bigint[] = [1n];
  for (const x of xs) {
    z = polyMul(z, [frNeg(x), 1n]);
  }
  return z;
}

/** General polynomial long division returning { quotient, remainder } */
export function polyDiv(dividend: bigint[], divisor: bigint[]): { quotient: bigint[]; remainder: bigint[] } {
  const rem = polyTrim(dividend);
  const d = polyTrim(divisor);
  const dDeg = d.length - 1;
  if (dDeg === 0 && d[0] === 0n) throw new Error("Polynomial division by zero");
  if (rem.length < d.length) return { quotient: [0n], remainder: rem };

  const qLen = rem.length - d.length + 1;
  const q = new Array<bigint>(qLen).fill(0n);
  const leadInv = frInv(d[dDeg]);

  for (let i = qLen - 1; i >= 0; i--) {
    const coeff = frMul(rem[i + dDeg], leadInv);
    q[i] = coeff;
    if (coeff !== 0n) {
      for (let j = 0; j <= dDeg; j++) {
        rem[i + j] = frSub(rem[i + j], frMul(coeff, d[j]));
      }
    }
  }
  return { quotient: polyTrim(q), remainder: polyTrim(rem) };
}

/** Lagrange interpolation through arbitrary distinct points (xs, ys) */
export function polyInterpolate(xs: bigint[], ys: bigint[]): bigint[] {
  const k = xs.length;
  if (k === 0 || k !== ys.length) throw new Error("Invalid interpolation input");
  if (k === 1) return [frMod(ys[0])];

  const vanishing = polyVanishing(xs);
  let result: bigint[] = [0n];
  for (let i = 0; i < k; i++) {
    const { quotient: basisNum } = polyDivByLinear(vanishing, xs[i]);
    let denom = 1n;
    for (let j = 0; j < k; j++) {
      if (i !== j) denom = frMul(denom, frSub(xs[i], xs[j]));
    }
    const weight = frMul(frMod(ys[i]), frInv(denom));
    result = polyAdd(result, polyScale(basisNum, weight));
  }
  return polyTrim(result);
}

/** Multiplies r(X) by domain vanishing polynomial Z_Omega(X) = X^domainSize - 1 */
export function mulByDomainVanishing(r: bigint[], domainSize: number): bigint[] {
  const rt = polyTrim(r);
  const out = new Array<bigint>(rt.length + domainSize).fill(0n);
  for (let i = 0; i < rt.length; i++) {
    out[i] = frSub(out[i], rt[i]);
    out[i + domainSize] = frAdd(out[i + domainSize], rt[i]);
  }
  return polyTrim(out);
}
