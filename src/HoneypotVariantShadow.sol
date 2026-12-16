// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./DeceptionRegistry.sol";

/**
 * @title HoneypotVariantShadow
 * @notice Variable Shadowing honeypot.
 *
 * TRAP: Attacker calls claimOwnership() which sets a shadow `owner`
 * variable in storage slot 1. But the REAL owner check reads slot 0
 * (_realOwner). The attacker "becomes owner" of a useless variable.
 */
contract HoneypotVariantShadow {
    DeceptionRegistry public immutable registry;

    // Slot 0: REAL owner (not visible in explorers)
    address private _realOwner;

    // Slot 1: SHADOW owner — this is what the attacker thinks they control
    address public owner;

    uint256 public constant BAIT = 2 ether;
    mapping(address => bool) public hasClaimed;

    // Aggregate counters for the observer dashboard.
    uint256 public totalClaims;
    address public lastClaimant;

    event OwnershipClaimed(address indexed claimant);

    constructor(address registryAddress) payable {
        require(registryAddress != address(0), "Variant: invalid registry");
        registry = DeceptionRegistry(registryAddress);
        _realOwner = msg.sender;
        owner = address(0);
    }

    function claimOwnership() external {
        bytes4 selector = bytes4(keccak256("claimOwnership()"));
        registry.logInteraction(msg.sender, selector, msg.data);
        owner = msg.sender;
        hasClaimed[msg.sender] = true;
        totalClaims++;
        lastClaimant = msg.sender;
        emit OwnershipClaimed(msg.sender);
    }

    function withdraw() external {
        require(msg.sender == _realOwner, "Variant: not real owner");
        uint256 balance = address(this).balance;
        require(balance > 0, "Variant: no balance");
        payable(_realOwner).transfer(balance);
    }

    receive() external payable {
        bytes4 selector = bytes4(keccak256("receive()"));
        registry.logInteraction(msg.sender, selector, "");
        hasClaimed[msg.sender] = true;
    }

    // NOTE: deliberately no getter for _realOwner. Any public getter would let
    // an attacker (or a block explorer's "read contract" tab) compare the two
    // owner values and spot the decoy before touching it. The defender reads
    // storage slot 0 directly, which does not require a function on the ABI.
}
