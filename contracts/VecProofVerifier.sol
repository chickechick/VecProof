// SPDX-License-Identifier: MIT
pragma solidity >=0.8.24 <0.10.0;

import {BN254} from "./BN254.sol";

/// @title VecProofVerifier — Zero-Knowledge KZG / Pedersen-KZG Vector Commitment Verifier
/// @notice Uses a 0-G2-scalar-multiplication linearized pairing check (fixed 2 pairings):
///   - Single opening (public ZK-KZG):  1 G1 point proof (64B uncompressed / 32B compressed)
///   - Batch opening (BDFG20):          2 G1 points proof (constant size for any batch k)
///   - Private opening (Pedersen-KZG + Okamoto PoK): hides even the queried chunk value y on-chain
contract VecProofVerifier {
    using BN254 for BN254.G1Point;

    /// @dev Independent nothing-up-my-sleeve generator H in G1 for Pedersen blinding
    uint256 public immutable H_X;
    uint256 public immutable H_Y;

    /// @dev Trusted-setup G2 element [s]_2 in EIP-197 ordering (x_im, x_re, y_im, y_re)
    uint256 public immutable S_G2_X1;
    uint256 public immutable S_G2_X0;
    uint256 public immutable S_G2_Y1;
    uint256 public immutable S_G2_Y0;

    constructor(BN254.G1Point memory _h, BN254.G2Point memory _sG2) {
        require(BN254.isOnCurveG1(_h) && !BN254.isInfinity(_h), "VecProof: invalid H");
        H_X = _h.x;
        H_Y = _h.y;
        S_G2_X1 = _sG2.x1;
        S_G2_X0 = _sG2.x0;
        S_G2_Y1 = _sG2.y1;
        S_G2_Y0 = _sG2.y0;
    }

    function hPoint() public view returns (BN254.G1Point memory) {
        return BN254.G1Point(H_X, H_Y);
    }

    function sG2Point() public view returns (BN254.G2Point memory) {
        return BN254.G2Point(S_G2_X1, S_G2_X0, S_G2_Y1, S_G2_Y0);
    }

    /// @notice Verifies single-point KZG / ZK-KZG opening:
    ///         e(C - y*G1 + z*pi, G2) * e(-pi, [s]_2) == 1
    ///         Requires NO G2 scalar multiplication and ONLY 2 pairings.
    function verifySingleOpening(
        BN254.G1Point memory commitment,
        uint256 z,
        uint256 y,
        BN254.G1Point memory pi
    ) public view returns (bool) {
        if (!BN254.isOnCurveG1(commitment) || !BN254.isOnCurveG1(pi)) {
            return false;
        }
        if (z >= BN254.SCALAR_R || y >= BN254.SCALAR_R) {
            return false;
        }

        BN254.G1Point memory f = commitment;
        if (y != 0) {
            BN254.G1Point memory yG1 = BN254.ecMul(BN254.g1Generator(), y);
            f = BN254.ecAdd(f, BN254.negate(yG1));
        }
        if (z != 0) {
            BN254.G1Point memory zPi = BN254.ecMul(pi, z);
            f = BN254.ecAdd(f, zPi);
        }

        return BN254.ecPairing2(
            f,
            BN254.g2Generator(),
            BN254.negate(pi),
            sG2Point()
        );
    }

    /// @notice Verifies BDFG20 / Shplonk-style multi-point batch opening on a single commitment.
    ///         Proof size is ALWAYS 2 G1 points (pi, w) regardless of batch size k.
    ///         Verification is ALWAYS 2 pairings with ZERO G2 scalar multiplications.
    function verifyBatchOpening(
        BN254.G1Point memory commitment,
        uint256[] memory zs,
        uint256[] memory ys,
        BN254.G1Point memory pi,
        BN254.G1Point memory w
    ) public view returns (bool) {
        uint256 k = zs.length;
        if (k == 0 || k != ys.length) {
            return false;
        }
        if (!BN254.isOnCurveG1(commitment) || !BN254.isOnCurveG1(pi) || !BN254.isOnCurveG1(w)) {
            return false;
        }

        for (uint256 i = 0; i < k; i++) {
            if (zs[i] >= BN254.SCALAR_R || ys[i] >= BN254.SCALAR_R) {
                return false;
            }
            for (uint256 j = i + 1; j < k; j++) {
                if (zs[i] == zs[j]) {
                    return false;
                }
            }
        }

        uint256 zeta = _computeBatchChallenge(commitment, zs, ys, pi);
        // Ensure zeta does not coincide with any evaluation point z_i
        bool collision = true;
        while (collision) {
            collision = false;
            for (uint256 i = 0; i < k; i++) {
                if (zeta == zs[i]) {
                    zeta = uint256(keccak256(abi.encodePacked("VecProof-Rehash", zeta))) % BN254.SCALAR_R;
                    collision = true;
                    break;
                }
            }
        }

        (uint256 zEval, uint256 iEval) = _evalVanishingAndInterpolant(zs, ys, zeta);

        // F = C - I(zeta)*G1 - Z(zeta)*pi + zeta*w
        BN254.G1Point memory f = commitment;
        if (iEval != 0) {
            BN254.G1Point memory iG1 = BN254.ecMul(BN254.g1Generator(), iEval);
            f = BN254.ecAdd(f, BN254.negate(iG1));
        }
        if (zEval != 0) {
            BN254.G1Point memory zPi = BN254.ecMul(pi, zEval);
            f = BN254.ecAdd(f, BN254.negate(zPi));
        }
        if (zeta != 0) {
            BN254.G1Point memory zetaW = BN254.ecMul(w, zeta);
            f = BN254.ecAdd(f, zetaW);
        }

        return BN254.ecPairing2(
            f,
            BN254.g2Generator(),
            BN254.negate(w),
            sG2Point()
        );
    }

    /// @notice Verifies a Zero-Knowledge Hidden-Value opening (Pedersen-KZG + Okamoto PoK).
    ///         The plaintext chunk digest y is NEVER revealed on-chain; only Pedersen commitment
    ///         P = y*G1 + r(z)*H and Okamoto proof (R, sY, sR) are passed.
    ///         Still uses ONLY 2 pairings.
    function verifyPrivateOpening(
        BN254.G1Point memory commitment,
        uint256 z,
        BN254.G1Point memory pedersenP,
        BN254.G1Point memory pi,
        BN254.G1Point memory pokR,
        uint256 sY,
        uint256 sR
    ) public view returns (bool) {
        if (
            !BN254.isOnCurveG1(commitment) ||
            !BN254.isOnCurveG1(pedersenP) ||
            !BN254.isOnCurveG1(pi) ||
            !BN254.isOnCurveG1(pokR)
        ) {
            return false;
        }
        if (z >= BN254.SCALAR_R || sY >= BN254.SCALAR_R || sR >= BN254.SCALAR_R) {
            return false;
        }

        // 1. Okamoto Proof of Knowledge of (y, r_z) such that P = y*G1 + r_z*H
        uint256 c = uint256(
            keccak256(
                abi.encodePacked(
                    "VecProof-Okamoto-v1",
                    commitment.x,
                    commitment.y,
                    pedersenP.x,
                    pedersenP.y,
                    z,
                    pokR.x,
                    pokR.y
                )
            )
        ) % BN254.SCALAR_R;

        BN254.G1Point memory lhs = BN254.ecAdd(
            BN254.ecMul(BN254.g1Generator(), sY),
            BN254.ecMul(hPoint(), sR)
        );
        BN254.G1Point memory rhs = BN254.ecAdd(
            pokR,
            BN254.ecMul(pedersenP, c)
        );
        if (lhs.x != rhs.x || lhs.y != rhs.y) {
            return false;
        }

        // 2. Pedersen-KZG pairing check: e(C - P + z*pi, G2) * e(-pi, [s]_2) == 1
        BN254.G1Point memory f = BN254.ecAdd(commitment, BN254.negate(pedersenP));
        if (z != 0) {
            f = BN254.ecAdd(f, BN254.ecMul(pi, z));
        }

        return BN254.ecPairing2(
            f,
            BN254.g2Generator(),
            BN254.negate(pi),
            sG2Point()
        );
    }

    function _computeBatchChallenge(
        BN254.G1Point memory commitment,
        uint256[] memory zs,
        uint256[] memory ys,
        BN254.G1Point memory pi
    ) internal pure returns (uint256) {
        return
            uint256(
                keccak256(
                    abi.encodePacked(
                        "VecProof-BDFG20-v1",
                        commitment.x,
                        commitment.y,
                        zs.length,
                        zs,
                        ys,
                        pi.x,
                        pi.y
                    )
                )
            ) % BN254.SCALAR_R;
    }

    /// @notice Computes Z(zeta) = prod(zeta - z_i) and Lagrange interpolation I(zeta) using barycentric form
    ///         with a single batch inversion (1 modExp total regardless of k).
    function _evalVanishingAndInterpolant(
        uint256[] memory zs,
        uint256[] memory ys,
        uint256 zeta
    ) internal view returns (uint256 zEval, uint256 iEval) {
        uint256 k = zs.length;
        uint256 r = BN254.SCALAR_R;

        zEval = 1;
        uint256[] memory diffs = new uint256[](k);
        uint256[] memory denoms = new uint256[](k);

        for (uint256 i = 0; i < k; i++) {
            uint256 d = addmod(zeta, r - zs[i], r);
            diffs[i] = d;
            zEval = mulmod(zEval, d, r);

            uint256 wDen = 1;
            for (uint256 j = 0; j < k; j++) {
                if (i != j) {
                    wDen = mulmod(wDen, addmod(zs[i], r - zs[j], r), r);
                }
            }
            denoms[i] = mulmod(d, wDen, r);
        }

        uint256[] memory invDenoms = BN254.frBatchInv(denoms);
        uint256 sum = 0;
        for (uint256 i = 0; i < k; i++) {
            sum = addmod(sum, mulmod(ys[i], invDenoms[i], r), r);
        }
        iEval = mulmod(zEval, sum, r);
    }
}
