// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

/// @title MarkerDelegate - delegato INNOCUO per la demo WalletGuard (EIP-7702)
/// @notice Registra solo un marcatore: un contatore nello storage dell'account
///         delegante e un evento. Nessuna funzione payable, nessun receive/fallback,
///         nessun trasferimento di valore, nessuna chiamata esterna.
contract MarkerDelegate {
    event Marked(address indexed account, uint256 count);

    /// Slot 0. Sotto delega EIP-7702 e' lo storage dell'EOA delegante.
    uint256 public markCount;

    function mark() external {
        unchecked {
            markCount += 1;
        }
        emit Marked(address(this), markCount);
    }
}
