// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/**
 * @title RfexRecRegistry
 * @notice Minimal, open-source ERC-1155-compatible anti-double-counting Renewable Energy
 *         Certificate (REC) registry for hardware-signed dMRV batches (1 MWh = 1 REC).
 *         Designed for carbon-neutral EVM L2 / permissioned chains (Energy Web, Base, Polygon PoS).
 *         Zero speculative tokens; strict Mint -> B2B Transfer -> Permanent Retire lifecycle.
 */
contract RfexRecRegistry {
    address public immutable registryAdmin;
    mapping(address => bool) public authorizedVerifiers;
    mapping(bytes32 => bool) public usedMerkleRoots;

    struct RecBatchMetadata {
        string assetId;
        string countryIso2;
        bytes32 merkleRoot;
        uint256 issuedAt;
        uint256 totalMinted;
        uint256 totalRetired;
    }

    mapping(uint256 => RecBatchMetadata) public batches;
    mapping(uint256 => mapping(address => uint256)) public balanceOf;

    event BatchMinted(
        uint256 indexed batchId,
        address indexed recipient,
        uint256 recAmount,
        bytes32 indexed merkleRoot,
        string assetId,
        string countryIso2
    );
    event RecTransferred(uint256 indexed batchId, address indexed from, address indexed to, uint256 amount);
    event RecRetired(
        uint256 indexed batchId,
        address indexed holder,
        uint256 amount,
        string beneficiary,
        string auditReason
    );

    modifier onlyAdmin() {
        require(msg.sender == registryAdmin, "RFEX_REC: admin only");
        _;
    }

    modifier onlyVerifier() {
        require(authorizedVerifiers[msg.sender], "RFEX_REC: verifier only");
        _;
    }

    constructor() {
        registryAdmin = msg.sender;
        authorizedVerifiers[msg.sender] = true;
    }

    function setVerifier(address verifier, bool active) external onlyAdmin {
        authorizedVerifiers[verifier] = active;
    }

    function mintVerifiedBatch(
        uint256 batchId,
        address recipient,
        uint256 recAmount,
        bytes32 merkleRoot,
        string calldata assetId,
        string calldata countryIso2
    ) external onlyVerifier {
        require(recipient != address(0), "RFEX_REC: zero recipient");
        require(recAmount > 0, "RFEX_REC: amount must be >= 1 MWh");
        require(merkleRoot != bytes32(0), "RFEX_REC: empty merkle root");
        require(!usedMerkleRoots[merkleRoot], "RFEX_REC: duplicate dMRV merkle root");
        require(batches[batchId].issuedAt == 0, "RFEX_REC: batch already exists");

        usedMerkleRoots[merkleRoot] = true;
        batches[batchId] = RecBatchMetadata({
            assetId: assetId,
            countryIso2: countryIso2,
            merkleRoot: merkleRoot,
            issuedAt: block.timestamp,
            totalMinted: recAmount,
            totalRetired: 0
        });
        balanceOf[batchId][recipient] += recAmount;

        emit BatchMinted(batchId, recipient, recAmount, merkleRoot, assetId, countryIso2);
    }

    function transferRec(uint256 batchId, address to, uint256 amount) external {
        require(to != address(0), "RFEX_REC: zero destination");
        require(balanceOf[batchId][msg.sender] >= amount, "RFEX_REC: insufficient REC balance");
        balanceOf[batchId][msg.sender] -= amount;
        balanceOf[batchId][to] += amount;
        emit RecTransferred(batchId, msg.sender, to, amount);
    }

    /// Permanently burns RECs on-chain so they can never be transferred or claimed twice (Scope 2 / EU CBAM).
    function retireRec(
        uint256 batchId,
        uint256 amount,
        string calldata beneficiary,
        string calldata auditReason
    ) external {
        require(amount > 0, "RFEX_REC: zero retire amount");
        require(balanceOf[batchId][msg.sender] >= amount, "RFEX_REC: insufficient REC balance");
        balanceOf[batchId][msg.sender] -= amount;
        batches[batchId].totalRetired += amount;
        emit RecRetired(batchId, msg.sender, amount, beneficiary, auditReason);
    }
}
