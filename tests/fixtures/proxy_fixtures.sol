// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;
import {ERC1967Proxy} from "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";
import {BeaconProxy} from "@openzeppelin/contracts/proxy/beacon/BeaconProxy.sol";
import {UpgradeableBeacon} from "@openzeppelin/contracts/proxy/beacon/UpgradeableBeacon.sol";
import {TransparentUpgradeableProxy} from "@openzeppelin/contracts/proxy/transparent/TransparentUpgradeableProxy.sol";
import {UUPSUpgradeable} from "@openzeppelin/contracts/proxy/utils/UUPSUpgradeable.sol";

/// Implementazione senza alcuna logica di upgrade (logica fissa).
contract ImplFissa {
    uint256 public x;
    function ping() external returns (uint256) { x += 1; return x; }
}

/// Implementazione UUPS: contiene essa stessa la funzione di upgrade.
contract ImplUUPS is UUPSUpgradeable {
    address public owner;
    function ping() external pure returns (uint256) { return 1; }
    function _authorizeUpgrade(address) internal view override { require(msg.sender == owner); }
}

/// Delegato 7702 diretto: nessun DELEGATECALL.
contract DelegatoDiretto {
    event Marker(address who);
    function mark() external { emit Marker(msg.sender); }
}
