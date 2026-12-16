// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Script.sol";
import "../src/DeceptionRegistry.sol";
import "../src/HoneypotStage2.sol";
import "../src/HoneypotVariantShadow.sol";

contract DeployStage2 is Script {
    uint256 public constant BAIT_AMOUNT = 5 ether;
    uint256 public constant VARIANT_BAIT = 2 ether;

    function run() external {
        uint256 deployerPrivateKey = vm.envUint("PRIVATE_KEY");
        address deployer = vm.addr(deployerPrivateKey);

        console.log("Deployer:", deployer);
        console.log("Deployer balance:", deployer.balance);

        vm.startBroadcast(deployerPrivateKey);

        DeceptionRegistry registry = new DeceptionRegistry();
        console.log("Registry deployed at:", address(registry));

        HoneypotStage2 honeypot = new HoneypotStage2{value: BAIT_AMOUNT}(address(registry));
        console.log("HoneypotStage2 deployed at:", address(honeypot));

        registry.registerStage(2, address(honeypot));
        console.log("Stage 2 registered");

        HoneypotVariantShadow variant = new HoneypotVariantShadow{value: VARIANT_BAIT}(address(registry));
        console.log("Variant deployed at:", address(variant));

        registry.registerStage(3, address(variant));
        console.log("Stage 3 (variant) registered");

        vm.stopBroadcast();

        console.log("=== Deployment Complete ===");
        console.log("Registry:", address(registry));
        console.log("Honeypot:", address(honeypot));
        console.log("Variant:", address(variant));
    }
}
