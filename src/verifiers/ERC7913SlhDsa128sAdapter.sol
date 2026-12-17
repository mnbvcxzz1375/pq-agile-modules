// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {IPQVerifier} from "pq-verifier-interface/IPQVerifier.sol";
import {PQAlgorithms} from "pq-verifier-interface/PQAlgorithms.sol";

/// @title ERC7913SlhDsa128sAdapter
/// @notice Non-reverting ERC-7913 signature verifier adapter for pure NIST FIPS 205 SLH-DSA-SHA2-128s
///         (empty context) backed by Skale's `SLHDSAVerifier` (`IPQVerifier`, algorithm `0x0201`).
/// @dev Enforces security rules S9 (never reverts on malformed inputs, inner verifier reverts, or
///      malformed returndata) and S10 (strictly `STATICCALL`, never `DELEGATECALL`). Deployers must
///      verify that `SLH_VERIFIER` points to an immutable `SLHDSAVerifier` (`IPQVerifier`) instance.
contract ERC7913SlhDsa128sAdapter is IERC7913SignatureVerifier {
    /// @dev Thrown at construction if the underlying verifier address is zero, codeless, or an
    ///      EIP-7702 delegation designator (`0xef0100 || delegate`).
    error InvalidVerifier(address verifier);

    /// @notice Byte length of a FIPS 205 SLH-DSA-SHA2-128s public key (`PK.seed || PK.root`).
    uint256 public constant PK_LEN = 32;

    /// @notice Byte length of a FIPS 205 SLH-DSA-SHA2-128s signature.
    uint256 public constant SIG_LEN = 7856;

    /// @dev ERC-7913 failure sentinel returned whenever verification fails.
    bytes4 internal constant INVALID_SIGNATURE = 0xffffffff;

    /// @notice Immutable address of the underlying `IPQVerifier` (`SLHDSAVerifier`) contract.
    address public immutable SLH_VERIFIER;

    /// @param slhVerifier_ Address of a deployed, non-EIP-7702 `SLHDSAVerifier` (`IPQVerifier`) contract.
    constructor(address slhVerifier_) {
        if (slhVerifier_ == address(0) || slhVerifier_.code.length == 0 || _isEip7702(slhVerifier_)) {
            revert InvalidVerifier(slhVerifier_);
        }
        SLH_VERIFIER = slhVerifier_;
    }

    /// @inheritdoc IERC7913SignatureVerifier
    /// @dev Never reverts on malformed inputs, inner verifier reverts, or non-canonical returns (S9).
    ///      Delegates verification strictly via bounded 32-byte `STATICCALL` (S10).
    ///      Note: Under EIP-150 (63/64 rule), if the caller supplies insufficient gas for the inner SLH-DSA-128s
    ///      verification (~1.85M gas), the inner `STATICCALL` runs out of gas and this function fails closed by
    ///      returning `0xffffffff` rather than reverting; callers should provision sufficient gas (e.g. >= 2M gas).
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (key.length != PK_LEN || signature.length != SIG_LEN) {
            return INVALID_SIGNATURE;
        }

        bytes memory callData = abi.encodeCall(
            IPQVerifier.verify, (PQAlgorithms.SLH_DSA_SHA2_128S, key, abi.encodePacked(hash), signature)
        );
        address verifier = SLH_VERIFIER;
        bool ok;
        uint256 word;
        assembly ("memory-safe") {
            ok := staticcall(gas(), verifier, add(callData, 32), mload(callData), 0x00, 0x20)
            ok := and(ok, eq(returndatasize(), 32))
            word := mload(0x00)
        }

        // Require exact 32-byte canonical ABI `true` (1) (S9).
        if (ok && word == 1) {
            return IERC7913SignatureVerifier.verify.selector;
        }

        return INVALID_SIGNATURE;
    }

    /// @dev Returns true if `target` carries an EIP-7702 delegation designator (`0xef0100 || 20-byte address`).
    function _isEip7702(address target) internal view returns (bool delegated) {
        if (target.code.length != 23) {
            return false;
        }
        assembly ("memory-safe") {
            extcodecopy(target, 0x00, 0, 3)
            delegated := eq(shr(232, mload(0x00)), 0xef0100)
        }
    }
}
