// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IHybridAgileValidator} from "./IHybridAgileValidator.sol";

/// @title IVerifierFamilyRegistry
/// @notice Optional on-chain attestation registry mapping ERC-7913 / custom EIP-8141 verifier contracts
///         to their cryptographic `AlgoFamily`. Accounts may opt into strict registry checks to prevent
///         mislabeling a classical verifier contract as post-quantum during installation or slot swaps.
interface IVerifierFamilyRegistry {
    /// @notice Returns the attested cryptographic family for `verifier`, or `AlgoFamily.NONE` if unattested or revoked.
    function verifierFamily(address verifier) external view returns (IHybridAgileValidator.AlgoFamily);
}
