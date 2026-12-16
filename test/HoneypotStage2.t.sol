// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/DeceptionRegistry.sol";
import "../src/HoneypotStage2.sol";

contract HoneypotStage2Test is Test {
    DeceptionRegistry public registry;
    HoneypotStage2 public honeypot;

    address public owner = makeAddr("owner");
    address public attacker = makeAddr("attacker");
    uint256 public constant BAIT = 5 ether;

    event AttackerInteraction(
        address indexed attacker,
        uint8 indexed stage,
        bytes4 indexed functionSelector,
        bytes data,
        uint256 gasCost,
        uint256 timestamp
    );
    event AttackAttempted(address indexed attacker, uint256 valueSent, bytes4 selector);
    event BaitWithdrawn(address indexed owner, uint256 amount);

    function setUp() public {
        vm.deal(owner, 100 ether);
        vm.deal(attacker, 50 ether);
        vm.startPrank(owner);
        registry = new DeceptionRegistry();
        honeypot = new HoneypotStage2{value: BAIT}(address(registry));
        registry.registerStage(2, address(honeypot));
        vm.stopPrank();
    }

    // ------------------------------------------------------------------
    // The core trap: sweep() can never succeed, no matter the value sent
    // ------------------------------------------------------------------

    function test_SweepRevertsWithSmallValue() public {
        vm.prank(attacker);
        vm.expectRevert("Honeypot: send more ETH");
        honeypot.sweep{value: 1 ether}();
    }

    // Aggregate counters must move even when the outer call reverts, because
    // the increments and the registry log are rolled back together. The
    // dashboard therefore counts attempts server-side (see server TX_LOG).
    function test_GlobalCountersTrackSuccessfulDeposits() public {
        vm.startPrank(attacker);
        (bool ok, ) = address(honeypot).call{value: 1 ether}("");
        assertTrue(ok);
        vm.stopPrank();

        assertEq(honeypot.totalAttempts(), 1);
        assertEq(honeypot.totalTrapped(), 1 ether);
        assertEq(honeypot.lastCaller(), attacker);
    }

    function test_SweepRevertsWithValueEqualToBalance() public {
        // balance is 5 ETH bait; sending 5 ETH makes this.balance = 10 > msg.value
        vm.prank(attacker);
        vm.expectRevert("Honeypot: send more ETH");
        honeypot.sweep{value: 5 ether}();
    }

    function test_SweepRevertsEvenWithHugeValue() public {
        // Sending 100x the balance still fails: msg.value is added BEFORE the check
        vm.deal(attacker, 1000 ether);
        vm.prank(attacker);
        vm.expectRevert("Honeypot: send more ETH");
        honeypot.sweep{value: 500 ether}();
    }

    function test_SweepNeverDrains() public {
        vm.prank(attacker);
        try honeypot.sweep{value: 50 ether}() {
            fail("sweep() should never succeed");
        } catch {}
        assertFalse(honeypot.isDrained());
        assertEq(address(honeypot).balance, BAIT, "balance must be untouched");
    }

    // ------------------------------------------------------------------
    // Plain ETH transfers (receive) are accepted and trapped
    // ------------------------------------------------------------------

    function test_ReceiveTrapsFunds() public {
        uint256 before = address(honeypot).balance;
        vm.prank(attacker);
        (bool ok, ) = address(honeypot).call{value: 0.5 ether}("");
        assertTrue(ok, "plain transfer must be accepted");
        assertEq(address(honeypot).balance, before + 0.5 ether);
        assertEq(honeypot.trappedFunds(attacker), 0.5 ether);
        assertEq(honeypot.getAttemptCount(attacker), 1);
    }

    function test_ReceiveCannotBeRecoveredByAttacker() public {
        vm.prank(attacker);
        (bool ok, ) = address(honeypot).call{value: 1 ether}("");
        assertTrue(ok);

        // every sweep attempt after trapping still reverts
        vm.prank(attacker);
        vm.expectRevert("Honeypot: send more ETH");
        honeypot.sweep{value: 1 ether}();
    }

    // ------------------------------------------------------------------
    // unlock(): fee is accepted, recorded, and locked
    // ------------------------------------------------------------------

    function test_UnlockAcceptsAndTrapsFee() public {
        vm.prank(attacker);
        bool ok = honeypot.unlock{value: 1 ether}(1);
        assertFalse(ok, "unlock returns false (no real unlock)");
        assertEq(honeypot.trappedFunds(attacker), 1 ether);
        assertEq(honeypot.getAttemptCount(attacker), 1);
    }

    function test_UnlockEmitsAttackAttempted() public {
        vm.prank(attacker);
        vm.expectEmit(true, false, false, true, address(honeypot));
        emit AttackAttempted(attacker, 1 ether, bytes4(keccak256("unlock(uint256)")));
        honeypot.unlock{value: 1 ether}(1);
    }

    function test_UnlockRevertsWhenFeeTooLow() public {
        // amount is denominated in wei: asking for 1 ETH while sending 0.5 ETH
        vm.prank(attacker);
        vm.expectRevert("Honeypot: insufficient unlock fee");
        honeypot.unlock{value: 0.5 ether}(1 ether);
    }

    function test_UnlockRevertsWhenBalanceTooLow() public {
        // sending 10 ETH: balance (5 + 10 = 15) < amount (10) * 2 = 20 -> revert
        vm.prank(attacker);
        vm.expectRevert("Honeypot: balance too low");
        honeypot.unlock{value: 10 ether}(10 ether);
    }

    // ------------------------------------------------------------------
    // Only the owner can extract funds
    // ------------------------------------------------------------------

    function test_OnlyOwnerCanWithdrawBait() public {
        vm.prank(attacker);
        vm.expectRevert("Honeypot: caller is not owner");
        honeypot.withdrawBait();
    }

    function test_OnlyOwnerCanReleaseTrappedFunds() public {
        vm.prank(attacker);
        vm.expectRevert("Honeypot: caller is not owner");
        honeypot.releaseTrappedFunds(attacker);
    }

    function test_OwnerWithdrawsBait() public {
        uint256 ownerBefore = owner.balance;
        vm.prank(owner);
        honeypot.withdrawBait();
        assertTrue(honeypot.isDrained());
        assertEq(address(honeypot).balance, 0);
        assertEq(owner.balance, ownerBefore + BAIT);
    }

    function test_OwnerWithdrawEmitsEvent() public {
        vm.prank(owner);
        vm.expectEmit(true, false, false, true, address(honeypot));
        emit BaitWithdrawn(owner, BAIT);
        honeypot.withdrawBait();
    }

    function test_WithdrawBaitRevertsWhenAlreadyDrained() public {
        vm.prank(owner);
        honeypot.withdrawBait();
        vm.prank(owner);
        // after draining, the balance==0 check fires before isDrained
        vm.expectRevert("Honeypot: no funds to withdraw");
        honeypot.withdrawBait();
    }

    function test_OwnerReleasesTrappedFunds() public {
        vm.prank(attacker);
        honeypot.unlock{value: 1 ether}(1);

        uint256 ownerBefore = owner.balance;
        vm.prank(owner);
        honeypot.releaseTrappedFunds(attacker);
        assertEq(honeypot.trappedFunds(attacker), 0);
        assertEq(owner.balance, ownerBefore + 1 ether);
    }

    function test_ReleaseTrappedFundsRevertsWhenNone() public {
        vm.prank(owner);
        vm.expectRevert("Honeypot: no trapped funds");
        honeypot.releaseTrappedFunds(attacker);
    }

    // ------------------------------------------------------------------
    // Registry telemetry wiring
    // ------------------------------------------------------------------

    function test_RegistryLogsUnlockInteraction() public {
        bytes4 sel = bytes4(keccak256("unlock(uint256)"));
        vm.expectEmit(true, true, true, false, address(registry));
        emit AttackerInteraction(attacker, 2, sel, abi.encodeWithSelector(honeypot.unlock.selector, uint256(1)), 0, block.timestamp);
        vm.prank(attacker);
        honeypot.unlock{value: 1 ether}(1);
    }

    function test_RegistryLogsReceiveInteraction() public {
        bytes4 sel = bytes4(keccak256("receive()"));
        vm.expectEmit(true, true, true, false, address(registry));
        emit AttackerInteraction(attacker, 2, sel, "", 0, block.timestamp);
        vm.prank(attacker);
        (bool ok, ) = address(honeypot).call{value: 1 ether}("");
        assertTrue(ok);
    }

    function test_AttemptCountAccumulates() public {
        vm.prank(attacker);
        honeypot.unlock{value: 1 ether}(1);
        vm.prank(attacker);
        honeypot.unlock{value: 1 ether}(1);
        vm.prank(attacker);
        (bool ok, ) = address(honeypot).call{value: 0.1 ether}("");
        assertTrue(ok);
        assertEq(honeypot.getAttemptCount(attacker), 3);
    }
}


