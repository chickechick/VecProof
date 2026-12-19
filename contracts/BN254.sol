// SPDX-License-Identifier: MIT
pragma solidity >=0.8.24 <0.10.0;

/// @title BN254 (alt_bn128) precompile helper library
/// @notice Wraps Ethereum native precompiles 0x05 (modexp), 0x06 (ecAdd), 0x07 (ecMul), 0x08 (ecPairing).
library BN254 {
    /// @dev Base field modulus q
    uint256 internal constant PRIME_Q =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;

    /// @dev Scalar field modulus r (group order of G1 and G2)
    uint256 internal constant SCALAR_R =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @dev G1 generator (1, 2)
    uint256 internal constant G1_X = 1;
    uint256 internal constant G1_Y = 2;

    /// @dev G2 generator in EIP-197 ordering: (x_im, x_re, y_im, y_re)
    uint256 internal constant G2_X1 =
        11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 internal constant G2_X0 =
        10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 internal constant G2_Y1 =
        4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 internal constant G2_Y0 =
        8495653923123431417604973247489272438418190587263600148770280649306958101930;

    struct G1Point {
        uint256 x;
        uint256 y;
    }

    /// @notice G2 point stored in EIP-197 precompile ordering (x_im, x_re, y_im, y_re)
    struct G2Point {
        uint256 x1;
        uint256 x0;
        uint256 y1;
        uint256 y0;
    }

    function g1Generator() internal pure returns (G1Point memory) {
        return G1Point(G1_X, G1_Y);
    }

    function g2Generator() internal pure returns (G2Point memory) {
        return G2Point(G2_X1, G2_X0, G2_Y1, G2_Y0);
    }

    function isInfinity(G1Point memory p) internal pure returns (bool) {
        return p.x == 0 && p.y == 0;
    }

    /// @notice Checks whether a G1 point is either infinity or satisfies y^2 = x^3 + 3 (mod q)
    function isOnCurveG1(G1Point memory p) internal pure returns (bool) {
        if (p.x == 0 && p.y == 0) {
            return true;
        }
        if (p.x >= PRIME_Q || p.y >= PRIME_Q) {
            return false;
        }
        uint256 lhs = mulmod(p.y, p.y, PRIME_Q);
        uint256 x2 = mulmod(p.x, p.x, PRIME_Q);
        uint256 rhs = addmod(mulmod(x2, p.x, PRIME_Q), 3, PRIME_Q);
        return lhs == rhs;
    }

    function negate(G1Point memory p) internal pure returns (G1Point memory) {
        if (p.x == 0 && p.y == 0) {
            return G1Point(0, 0);
        }
        return G1Point(p.x, PRIME_Q - (p.y % PRIME_Q));
    }

    function ecAdd(G1Point memory p1, G1Point memory p2) internal view returns (G1Point memory r) {
        uint256[4] memory input;
        input[0] = p1.x;
        input[1] = p1.y;
        input[2] = p2.x;
        input[3] = p2.y;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x06, input, 0x80, r, 0x40)
        }
        require(ok, "BN254: ecAdd failed");
    }

    function ecMul(G1Point memory p, uint256 s) internal view returns (G1Point memory r) {
        if (s == 0 || (p.x == 0 && p.y == 0)) {
            return G1Point(0, 0);
        }
        uint256[3] memory input;
        input[0] = p.x;
        input[1] = p.y;
        input[2] = s % SCALAR_R;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x07, input, 0x60, r, 0x40)
        }
        require(ok, "BN254: ecMul failed");
    }

    /// @notice Verifies e(a1, a2) * e(b1, b2) == 1
    function ecPairing2(
        G1Point memory a1,
        G2Point memory a2,
        G1Point memory b1,
        G2Point memory b2
    ) internal view returns (bool) {
        uint256[12] memory input;
        input[0] = a1.x;
        input[1] = a1.y;
        input[2] = a2.x1;
        input[3] = a2.x0;
        input[4] = a2.y1;
        input[5] = a2.y0;
        input[6] = b1.x;
        input[7] = b1.y;
        input[8] = b2.x1;
        input[9] = b2.x0;
        input[10] = b2.y1;
        input[11] = b2.y0;
        uint256[1] memory out;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x08, input, 0x180, out, 0x20)
        }
        return ok && out[0] == 1;
    }

    /// @notice Verifies e(a1,a2) * e(b1,b2) * e(c1,c2) * e(d1,d2) == 1
    function ecPairing4(
        G1Point memory a1,
        G2Point memory a2,
        G1Point memory b1,
        G2Point memory b2,
        G1Point memory c1,
        G2Point memory c2,
        G1Point memory d1,
        G2Point memory d2
    ) internal view returns (bool) {
        uint256[24] memory input;
        input[0] = a1.x;
        input[1] = a1.y;
        input[2] = a2.x1;
        input[3] = a2.x0;
        input[4] = a2.y1;
        input[5] = a2.y0;
        input[6] = b1.x;
        input[7] = b1.y;
        input[8] = b2.x1;
        input[9] = b2.x0;
        input[10] = b2.y1;
        input[11] = b2.y0;
        input[12] = c1.x;
        input[13] = c1.y;
        input[14] = c2.x1;
        input[15] = c2.x0;
        input[16] = c2.y1;
        input[17] = c2.y0;
        input[18] = d1.x;
        input[19] = d1.y;
        input[20] = d2.x1;
        input[21] = d2.x0;
        input[22] = d2.y1;
        input[23] = d2.y0;
        uint256[1] memory out;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x08, input, 0x300, out, 0x20)
        }
        return ok && out[0] == 1;
    }

    /// @notice Modular exponentiation via precompile 0x05
    function modExp(uint256 base, uint256 exponent, uint256 modulus) internal view returns (uint256 result) {
        if (modulus == 1) return 0;
        uint256[6] memory input;
        input[0] = 32;
        input[1] = 32;
        input[2] = 32;
        input[3] = base;
        input[4] = exponent;
        input[5] = modulus;
        uint256[1] memory out;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x05, input, 0xc0, out, 0x20)
        }
        require(ok, "BN254: modExp failed");
        return out[0];
    }

    /// @notice Scalar modular inverse in F_r via Fermat's little theorem
    function frInv(uint256 a) internal view returns (uint256) {
        require(a != 0 && a < SCALAR_R, "BN254: inverse of zero");
        return modExp(a, SCALAR_R - 2, SCALAR_R);
    }

    /// @notice Batch scalar inversion using Montgomery's trick (only 1 modExp call)
    function frBatchInv(uint256[] memory values) internal view returns (uint256[] memory invs) {
        uint256 n = values.length;
        invs = new uint256[](n);
        if (n == 0) return invs;

        uint256[] memory prefix = new uint256[](n);
        uint256 acc = 1;
        for (uint256 i = 0; i < n; i++) {
            require(values[i] != 0, "BN254: batchInv zero");
            acc = mulmod(acc, values[i], SCALAR_R);
            prefix[i] = acc;
        }

        uint256 invAcc = frInv(acc);
        for (uint256 i = n; i > 0; i--) {
            uint256 idx = i - 1;
            uint256 prev = idx == 0 ? 1 : prefix[idx - 1];
            invs[idx] = mulmod(invAcc, prev, SCALAR_R);
            invAcc = mulmod(invAcc, values[idx], SCALAR_R);
        }
    }
}
