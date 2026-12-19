// SPDX-License-Identifier: MIT
pragma solidity >=0.8.24 <0.10.0;

import {BN254} from "./BN254.sol";

/// @title Groth16BaselineVerifier — Standard 4-Pairing BN254 Groth16 Verifier (Baseline)
/// @notice Implements the standard snarkjs/circom Groth16 verification equation:
///         e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1
///         Proof size: 2 G1 + 1 G2 = 8 uint256 (256 bytes uncompressed / 128 bytes compressed).
contract Groth16BaselineVerifier {
    BN254.G1Point internal alpha1;
    BN254.G2Point internal beta2;
    BN254.G2Point internal gamma2;
    BN254.G2Point internal delta2;
    BN254.G1Point[] internal ic;

    constructor(
        BN254.G1Point memory _alpha1,
        BN254.G2Point memory _beta2,
        BN254.G2Point memory _gamma2,
        BN254.G2Point memory _delta2,
        BN254.G1Point[] memory _ic
    ) {
        require(_ic.length >= 2, "Groth16: insufficient IC");
        alpha1 = _alpha1;
        beta2 = _beta2;
        gamma2 = _gamma2;
        delta2 = _delta2;
        for (uint256 i = 0; i < _ic.length; i++) {
            ic.push(_ic[i]);
        }
    }

    function verifyProof(
        BN254.G1Point memory a,
        BN254.G2Point memory b,
        BN254.G1Point memory c,
        uint256[] memory publicInputs
    ) public view returns (bool) {
        require(publicInputs.length + 1 == ic.length, "Groth16: bad input length");
        if (!BN254.isOnCurveG1(a) || !BN254.isOnCurveG1(c)) {
            return false;
        }

        BN254.G1Point memory vkX = ic[0];
        for (uint256 i = 0; i < publicInputs.length; i++) {
            if (publicInputs[i] >= BN254.SCALAR_R) {
                return false;
            }
            if (publicInputs[i] != 0) {
                vkX = BN254.ecAdd(vkX, BN254.ecMul(ic[i + 1], publicInputs[i]));
            }
        }

        return BN254.ecPairing4(
            BN254.negate(a),
            b,
            alpha1,
            beta2,
            vkX,
            gamma2,
            c,
            delta2
        );
    }
}
