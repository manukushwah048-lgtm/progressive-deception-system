// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title DeceptionRegistry
 * @notice Central registry of the Progressive Deception System.
 * Tracks every registered deception node (honeypot stage) and logs
 * all attacker interactions for gas-burn analytics.
 */
contract DeceptionRegistry {
    address public owner;

    struct DeceptionNode {
        uint8 stage;
        address contractAddress;
        bool active;
        uint256 registeredAt;
    }

    mapping(uint8 => DeceptionNode) public stages;
    mapping(address => bool) public isDeceptionNode;
    mapping(address => uint8) public nodeStage;
    uint8 public stageCount;

    event StageRegistered(uint8 indexed stage, address indexed contractAddr, uint256 timestamp);
    event StageDeactivated(uint8 indexed stage);
    event AttackerInteraction(
        address indexed attacker,
        uint8 indexed stage,
        bytes4 indexed functionSelector,
        bytes data,
        uint256 gasCost,
        uint256 timestamp
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "Registry: caller is not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function registerStage(uint8 stage, address contractAddress) external onlyOwner {
        require(contractAddress != address(0), "Registry: invalid contract address");
        require(!isDeceptionNode[contractAddress], "Registry: node already registered");
        require(stages[stage].contractAddress == address(0), "Registry: stage already in use");

        stages[stage] = DeceptionNode({
            stage: stage,
            contractAddress: contractAddress,
            active: true,
            registeredAt: block.timestamp
        });
        isDeceptionNode[contractAddress] = true;
        nodeStage[contractAddress] = stage;
        if (stage >= stageCount) stageCount = stage + 1;

        emit StageRegistered(stage, contractAddress, block.timestamp);
    }

    function deactivateStage(uint8 stage) external onlyOwner {
        address node = stages[stage].contractAddress;
        require(node != address(0), "Registry: stage not registered");
        stages[stage].active = false;
        isDeceptionNode[node] = false;
        emit StageDeactivated(stage);
    }

    /**
     * @notice Called by registered deception nodes to log an attacker interaction.
     * @dev The node's registered stage is resolved from its address.
     * gasCost measures the EVM gas spent resolving + logging the interaction.
     */
    function logInteraction(address attacker, bytes4 functionSelector, bytes calldata data) external {
        require(isDeceptionNode[msg.sender], "Registry: not a registered node");

        uint256 startGas = gasleft();
        uint8 stage = nodeStage[msg.sender];

        emit AttackerInteraction(
            attacker,
            stage,
            functionSelector,
            data,
            startGas - gasleft(),
            block.timestamp
        );
    }

    function isActive(uint8 stage) external view returns (bool) {
        return stages[stage].active;
    }
}

