// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// SOLO LABORATORIO (chain locale, fondi finti).
/// Delegato PRECEDENTE malevolo (es. firmato per errore via phishing):
/// chiunque puo' scrivere l'owner nello slot 0 dell'account delegante.
contract LegacyDelegate {
    address public owner;                       // slot 0

    function setOwner(address o) external {
        owner = o;
    }
}

/// Nuovo delegato "pulito": immutabile, nessun DELEGATECALL, nessun proxy.
/// Owner nello slot 0 dell'account delegante.
contract CleanWallet {
    address public owner;                       // slot 0

    function initialize(address o) external {
        require(owner == address(0), "gia' inizializzato");
        owner = o;
    }

    function execute(address to, uint256 value) external {
        require(msg.sender == owner || msg.sender == address(this), "non autorizzato");
        (bool ok, ) = to.call{value: value}("");
        require(ok, "invio fallito");
    }

    receive() external payable {}
}
