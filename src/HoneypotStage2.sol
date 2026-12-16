// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "./DeceptionRegistry.sol";

/**
 * @title HoneypotStage2
 * @notice Balance Disorder honeypot — traps attackers who attempt to drain it.
 *
 * TRAP: EVM adds msg.value to this.balance BEFORE the require check.
 * So require(msg.value >= address(this).balance) ALWAYS fails because
 * the balance includes what the attacker just sent.
 */
contract HoneypotStage2 {
    DeceptionRegistry public immutable registry;
    address public owner;
    uint256 public constant BAIT_AMOUNT = 5 ether;
    bool public isDrained;
    mapping(address => uint256) public trappedFunds;
    mapping(address => uint256) public attemptCount;

    // Aggregate counters: the defender's dashboard reads these instead of
    // assuming who the attacker is. They are cheap and do not change the trap.
    uint256 public totalAttempts;
    uint256 public totalTrapped;
    address public lastCaller;

    event AttackAttempted(address indexed attacker, uint256 valueSent, bytes4 selector);
    event BaitWithdrawn(address indexed owner, uint256 amount);

    modifier onlyOwner() {
        require(msg.sender == owner, "Honeypot: caller is not owner");
        _;
    }

    constructor(address registryAddress) payable {
        require(registryAddress != address(0), "Honeypot: invalid registry");
        registry = DeceptionRegistry(registryAddress);
        owner = msg.sender;
    }

    function sweep() external payable returns (bool) {
        attemptCount[msg.sender]++;
        totalAttempts++;
        lastCaller = msg.sender;
        bytes4 selector = bytes4(keccak256("sweep()"));
        registry.logInteraction(msg.sender, selector, msg.data);

        // THE TRAP: msg.value is already in this.balance by the time this runs
        require(msg.value >= address(this).balance, "Honeypot: send more ETH");

        // This line is NEVER reached by attackers
        uint256 payout = address(this).balance;
        isDrained = true;
        payable(msg.sender).transfer(payout);
        return true;
    }

    function unlock(uint256 amount) external payable returns (bool) {
        attemptCount[msg.sender]++;
        totalAttempts++;
        lastCaller = msg.sender;
        bytes4 selector = bytes4(keccak256("unlock(uint256)"));
        registry.logInteraction(msg.sender, selector, msg.data);

        require(msg.value >= amount, "Honeypot: insufficient unlock fee");
        require(address(this).balance >= amount * 2, "Honeypot: balance too low");

        trappedFunds[msg.sender] += msg.value;
        totalTrapped += msg.value;
        emit AttackAttempted(msg.sender, msg.value, selector);
        return false;
    }

    function withdrawBait() external onlyOwner {
        uint256 balance = address(this).balance;
        require(balance > 0, "Honeypot: no funds to withdraw");
        require(!isDrained, "Honeypot: already drained");
        isDrained = true;
        payable(owner).transfer(balance);
        emit BaitWithdrawn(owner, balance);
    }

    function releaseTrappedFunds(address attacker) external onlyOwner {
        uint256 amount = trappedFunds[attacker];
        require(amount > 0, "Honeypot: no trapped funds");
        trappedFunds[attacker] = 0;
        payable(owner).transfer(amount);
    }

    function getBaitBalance() external view returns (uint256) {
        return address(this).balance;
    }

    function getAttemptCount(address attacker) external view returns (uint256) {
        return attemptCount[attacker];
    }

    receive() external payable {
        attemptCount[msg.sender]++;
        totalAttempts++;
        lastCaller = msg.sender;
        bytes4 selector = bytes4(keccak256("receive()"));
        registry.logInteraction(msg.sender, selector, "");
        trappedFunds[msg.sender] += msg.value;
        totalTrapped += msg.value;
    }
}
