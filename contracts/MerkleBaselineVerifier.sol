// SPDX-License-Identifier: MIT
pragma solidity >=0.8.24 <0.10.0;

/// @title MerkleBaselineVerifier — Traditional Keccak256 Merkle Inclusion Verifier (Non-ZK Baseline)
/// @notice Proof size grows O(log N) * 32 bytes and leaks sibling hashes (not zero-knowledge).
contract MerkleBaselineVerifier {
    function verifyMerkleProof(
        bytes32 root,
        bytes32 leaf,
        uint256 index,
        bytes32[] calldata proof
    ) public pure returns (bool) {
        bytes32 computed = leaf;
        uint256 idx = index;
        for (uint256 i = 0; i < proof.length; i++) {
            if (idx & 1 == 0) {
                computed = keccak256(abi.encodePacked(computed, proof[i]));
            } else {
                computed = keccak256(abi.encodePacked(proof[i], computed));
            }
            idx >>= 1;
        }
        return computed == root;
    }

    function verifyMerkleBatch(
        bytes32 root,
        bytes32[] calldata leaves,
        uint256[] calldata indices,
        bytes32[][] calldata proofs
    ) external pure returns (bool) {
        uint256 k = leaves.length;
        if (k == 0 || k != indices.length || k != proofs.length) {
            return false;
        }
        for (uint256 i = 0; i < k; i++) {
            if (!verifyMerkleProof(root, leaves[i], indices[i], proofs[i])) {
                return false;
            }
        }
        return true;
    }
}
