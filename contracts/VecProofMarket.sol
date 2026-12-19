// SPDX-License-Identifier: MIT
pragma solidity >=0.8.24 <0.10.0;

import {BN254} from "./BN254.sol";
import {VecProofVerifier} from "./VecProofVerifier.sol";

/// @title VecProofMarket — Decentralized Data Trading Escrow & ZK Verification Contract
/// @notice Sellers publish off-chain datasets anchored by a constant-size vector commitment C in G1.
///         Buyers escrow ETH with challenge chunk indices. Sellers settle by presenting a succinct
///         ZK-KZG single, BDFG20 batch, or Pedersen-KZG hidden-value proof.
contract VecProofMarket {
    enum PrivacyMode {
        PublicZK,
        PrivatePedersenZK
    }

    enum OrderStatus {
        None,
        Escrowed,
        Settled,
        Refunded
    }

    struct Dataset {
        address seller;
        BN254.G1Point commitment;
        uint256 chunkCount;
        uint256 chunkSize;
        uint256 price;
        uint256 domainRoot; // primitive N-th root of unity in F_r (0 means index domain z = i + 1)
        string offchainUri;
        PrivacyMode mode;
        bool active;
    }

    struct Order {
        uint256 datasetId;
        address buyer;
        uint256 escrowAmount;
        uint256[] queryIndices;
        uint256 deadline;
        OrderStatus status;
    }

    VecProofVerifier public immutable verifier;

    uint256 public nextDatasetId = 1;
    uint256 public nextOrderId = 1;

    mapping(uint256 => Dataset) private datasets;
    mapping(uint256 => Order) private orders;

    event DatasetPublished(
        uint256 indexed datasetId,
        address indexed seller,
        uint256 chunkCount,
        uint256 price,
        PrivacyMode mode,
        uint256 commitX,
        uint256 commitY,
        string offchainUri
    );

    event OrderCreated(
        uint256 indexed orderId,
        uint256 indexed datasetId,
        address indexed buyer,
        uint256 escrowAmount,
        uint256[] queryIndices,
        uint256 deadline
    );

    event OrderSettled(
        uint256 indexed orderId,
        uint256 indexed datasetId,
        address indexed seller,
        uint256 payout,
        bool isBatch,
        bool isPrivate
    );

    event OrderRefunded(
        uint256 indexed orderId,
        address indexed buyer,
        uint256 refundAmount
    );

    constructor(address _verifier) {
        require(_verifier != address(0), "Market: zero verifier");
        verifier = VecProofVerifier(_verifier);
    }

    function publishDataset(
        BN254.G1Point calldata commitment,
        uint256 chunkCount,
        uint256 chunkSize,
        uint256 price,
        uint256 domainRoot,
        string calldata offchainUri,
        PrivacyMode mode
    ) external returns (uint256 datasetId) {
        require(BN254.isOnCurveG1(commitment) && !BN254.isInfinity(commitment), "Market: invalid commitment");
        require(chunkCount > 0, "Market: empty dataset");
        require(chunkSize > 0, "Market: invalid chunkSize");
        require(domainRoot < BN254.SCALAR_R, "Market: invalid domainRoot");

        datasetId = nextDatasetId++;
        Dataset storage ds = datasets[datasetId];
        ds.seller = msg.sender;
        ds.commitment = commitment;
        ds.chunkCount = chunkCount;
        ds.chunkSize = chunkSize;
        ds.price = price;
        ds.domainRoot = domainRoot;
        ds.offchainUri = offchainUri;
        ds.mode = mode;
        ds.active = true;

        emit DatasetPublished(
            datasetId,
            msg.sender,
            chunkCount,
            price,
            mode,
            commitment.x,
            commitment.y,
            offchainUri
        );
    }

    function createOrder(
        uint256 datasetId,
        uint256[] calldata queryIndices,
        uint256 durationSeconds
    ) external payable returns (uint256 orderId) {
        Dataset storage ds = datasets[datasetId];
        require(ds.active, "Market: dataset inactive");
        require(msg.value >= ds.price, "Market: insufficient escrow");
        require(queryIndices.length > 0, "Market: empty query");
        require(durationSeconds >= 60, "Market: duration too short");

        for (uint256 i = 0; i < queryIndices.length; i++) {
            require(queryIndices[i] < ds.chunkCount, "Market: index out of range");
        }

        orderId = nextOrderId++;
        Order storage o = orders[orderId];
        o.datasetId = datasetId;
        o.buyer = msg.sender;
        o.escrowAmount = msg.value;
        o.deadline = block.timestamp + durationSeconds;
        o.status = OrderStatus.Escrowed;
        for (uint256 i = 0; i < queryIndices.length; i++) {
            o.queryIndices.push(queryIndices[i]);
        }

        emit OrderCreated(orderId, datasetId, msg.sender, msg.value, queryIndices, o.deadline);
    }

    /// @notice Settle a single-chunk PublicZK order with a 1-G1-point ZK-KZG opening proof.
    function fulfillOrderSingle(
        uint256 orderId,
        uint256 y,
        BN254.G1Point calldata pi
    ) external {
        Order storage o = orders[orderId];
        require(o.status == OrderStatus.Escrowed, "Market: order not escrowed");
        require(o.queryIndices.length == 1, "Market: expected single query");
        Dataset storage ds = datasets[o.datasetId];
        require(msg.sender == ds.seller, "Market: only seller");
        require(ds.mode == PrivacyMode.PublicZK, "Market: requires private mode");

        uint256 z = _indexToPoint(ds.domainRoot, o.queryIndices[0]);
        bool ok = verifier.verifySingleOpening(ds.commitment, z, y, pi);
        require(ok, "Market: invalid ZK-KZG proof");

        _settle(orderId, o, ds.seller, false, false);
    }

    /// @notice Settle a multi-chunk PublicZK order with a 2-G1-point BDFG20 batch opening proof.
    function fulfillOrderBatch(
        uint256 orderId,
        uint256[] calldata ys,
        BN254.G1Point calldata pi,
        BN254.G1Point calldata w
    ) external {
        Order storage o = orders[orderId];
        require(o.status == OrderStatus.Escrowed, "Market: order not escrowed");
        uint256 k = o.queryIndices.length;
        require(k >= 1 && ys.length == k, "Market: length mismatch");
        Dataset storage ds = datasets[o.datasetId];
        require(msg.sender == ds.seller, "Market: only seller");
        require(ds.mode == PrivacyMode.PublicZK, "Market: requires private mode");

        uint256[] memory zs = new uint256[](k);
        for (uint256 i = 0; i < k; i++) {
            zs[i] = _indexToPoint(ds.domainRoot, o.queryIndices[i]);
        }

        bool ok = verifier.verifyBatchOpening(ds.commitment, zs, ys, pi, w);
        require(ok, "Market: invalid batch ZK-KZG proof");

        _settle(orderId, o, ds.seller, true, false);
    }

    /// @notice Settle a single-chunk PrivatePedersenZK order without disclosing chunk digest y on-chain.
    function fulfillOrderPrivate(
        uint256 orderId,
        BN254.G1Point calldata pedersenP,
        BN254.G1Point calldata pi,
        BN254.G1Point calldata pokR,
        uint256 sY,
        uint256 sR
    ) external {
        Order storage o = orders[orderId];
        require(o.status == OrderStatus.Escrowed, "Market: order not escrowed");
        require(o.queryIndices.length == 1, "Market: expected single query");
        Dataset storage ds = datasets[o.datasetId];
        require(msg.sender == ds.seller, "Market: only seller");
        require(ds.mode == PrivacyMode.PrivatePedersenZK, "Market: dataset not private mode");

        uint256 z = _indexToPoint(ds.domainRoot, o.queryIndices[0]);
        bool ok = verifier.verifyPrivateOpening(ds.commitment, z, pedersenP, pi, pokR, sY, sR);
        require(ok, "Market: invalid private ZK-KZG proof");

        _settle(orderId, o, ds.seller, false, true);
    }

    function refundExpiredOrder(uint256 orderId) external {
        Order storage o = orders[orderId];
        require(o.status == OrderStatus.Escrowed, "Market: order not escrowed");
        require(msg.sender == o.buyer, "Market: only buyer");
        require(block.timestamp > o.deadline, "Market: deadline not passed");

        o.status = OrderStatus.Refunded;
        uint256 amount = o.escrowAmount;
        o.escrowAmount = 0;

        (bool sent, ) = payable(o.buyer).call{value: amount}("");
        require(sent, "Market: refund failed");

        emit OrderRefunded(orderId, o.buyer, amount);
    }

    function getDataset(uint256 datasetId) external view returns (Dataset memory) {
        return datasets[datasetId];
    }

    function getOrder(uint256 orderId) external view returns (Order memory) {
        return orders[orderId];
    }

    function _indexToPoint(uint256 domainRoot, uint256 index) internal view returns (uint256) {
        if (domainRoot == 0) {
            return index + 1;
        }
        return BN254.modExp(domainRoot, index, BN254.SCALAR_R);
    }

    function _settle(
        uint256 orderId,
        Order storage o,
        address seller,
        bool isBatch,
        bool isPrivate
    ) internal {
        o.status = OrderStatus.Settled;
        uint256 payout = o.escrowAmount;
        o.escrowAmount = 0;

        (bool sent, ) = payable(seller).call{value: payout}("");
        require(sent, "Market: payout failed");

        emit OrderSettled(orderId, o.datasetId, seller, payout, isBatch, isPrivate);
    }
}
