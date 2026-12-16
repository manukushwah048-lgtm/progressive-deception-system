// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/DeceptionRegistry.sol";
import "../src/HoneypotVariantShadow.sol";

contract HoneypotVariantShadowTest is Test {
    DeceptionRegistry public registry;
    HoneypotVariantShadow public variant;

    address public owner = makeAddr("owner");
    address public attacker = makeAddr("attacker");
    uint256 public constant BAIT = 2 ether;

    event AttackerInteraction(
        address indexed attacker,
        uint8 indexed stage,
        bytes4 indexed functionSelector,
        bytes data,
        uint256 gasCost,
        uint256 timestamp
    );

    function setUp() public {
        vm.deal(owner, 100 ether);
        vm.deal(attacker, 50 ether);
        vm.startPrank(owner);
        registry = new DeceptionRegistry();
        variant = new HoneypotVariantShadow{value: BAIT}(address(registry));
        registry.registerStage(2, address(variant));
        vm.stopPrank();
    }

    function test_AttackerClaimsShadowOwnership() public {
        vm.prank(attacker);
        variant.claimOwnership();
        assertEq(variant.owner(), attacker);
        // The real owner is no longer exposed through a getter: it can only be
        // read from storage slot 0, exactly as the defender dashboard does.
        address slot0 = address(uint160(uint256(vm.load(address(variant), bytes32(uint256(0))))));
        assertEq(slot0, owner);
    }

    function test_ClaimCounterTracksAttempts() public {
        vm.prank(attacker);
        variant.claimOwnership();
        assertEq(variant.totalClaims(), 1);
        assertEq(variant.lastClaimant(), attacker);
    }

    function test_AttackerCannotWithdraw() public {
        vm.prank(attacker);
        variant.claimOwnership();
        vm.prank(attacker);
        vm.expectRevert("Variant: not real owner");
        variant.withdraw();
    }

    function test_RealOwnerWithdraws() public {
        vm.prank(attacker);
        variant.claimOwnership();
        uint256 before = owner.balance;
        vm.prank(owner);
        variant.withdraw();
        assertEq(owner.balance, before + BAIT);
    }

    function test_RegistryLogsClaim() public {
        bytes4 sel = bytes4(keccak256("claimOwnership()"));
        // Topics (attacker, stage, selector) are exact-matched; data is relaxed because
        // the registry now measures the real gas cost of the interaction (> 0).
        vm.expectEmit(true, true, true, false, address(registry));
        emit AttackerInteraction(attacker, 2, sel, abi.encodeWithSelector(variant.claimOwnership.selector), 0, block.timestamp);
        vm.prank(attacker);
        variant.claimOwnership();
    }
}
