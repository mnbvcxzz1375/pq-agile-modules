// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";

import {FrameConstants} from "../frame/FrameConstants.sol";
import {IHybridAgileValidator} from "../interfaces/IHybridAgileValidator.sol";
import {IVerifierFamilyRegistry} from "../interfaces/IVerifierFamilyRegistry.sol";
import {HybridPolicyLib} from "./HybridPolicyLib.sol";

/// @title HybridSigLib
/// @notice Shared S9/S10-hardened signature slicing, `STATICCALL`-isolated ERC-7913/ERC-1271/EOA signature
///         verification, PQ non-EOA checks, and bounded `IVerifierFamilyRegistry` attestation queries.
library HybridSigLib {
    /// @dev Zero-copy, overflow-safe calldata bounds validator for `abi.encode(bytes[] sigs)` with exact element count
    ///      `expectedCount <= MAX_SLOTS (4)`. Rejects malformed layouts and ABI-aliasing memory bombs in O(1) without
    ///      allocating memory or making external self-calls (S9).
    function trySliceSignatures(bytes calldata encoded, uint256 expectedCount)
        internal
        pure
        returns (bool ok, uint256[4] memory starts, uint256[4] memory ends)
    {
        uint256 len = encoded.length;
        if (expectedCount > HybridPolicyLib.MAX_SLOTS || len < 64 + expectedCount * 32) {
            return (false, starts, ends);
        }

        uint256 outerOffset;
        uint256 arrayLen;
        assembly ("memory-safe") {
            outerOffset := calldataload(encoded.offset)
            arrayLen := calldataload(add(encoded.offset, 32))
        }
        if (outerOffset != 0x20 || arrayLen != expectedCount) {
            return (false, starts, ends);
        }

        uint256 maxRelOffset = len - 64;
        for (uint256 i = 0; i < expectedCount; ++i) {
            uint256 relOffset;
            assembly ("memory-safe") {
                relOffset := calldataload(add(add(encoded.offset, 64), shl(5, i)))
            }
            if (relOffset > maxRelOffset || maxRelOffset - relOffset < 32) {
                return (false, starts, ends);
            }
            uint256 lenPos = 64 + relOffset;
            uint256 elemLen;
            assembly ("memory-safe") {
                elemLen := calldataload(add(encoded.offset, lenPos))
            }
            uint256 sigStart = lenPos + 32;
            if (elemLen > len - sigStart) {
                return (false, starts, ends);
            }
            starts[i] = sigStart;
            ends[i] = sigStart + elemLen;
        }
        return (true, starts, ends);
    }

    /// @dev Verifies a single ERC-7913 / ERC-1271 / EOA signature directly from calldata via `STATICCALL` (S9/S10),
    ///      capping ERC-7913 returndata copy to 32 bytes to prevent returnbomb DoS.
    function isValidSignerSignature(bytes memory signer, bytes32 digest, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        uint256 signerLen = signer.length;
        if (signerLen < 20) {
            return false;
        }
        address verifier;
        assembly ("memory-safe") {
            verifier := shr(96, mload(add(signer, 32)))
        }
        if (signerLen == 20) {
            return SignatureChecker.isValidSignatureNowCalldata(verifier, digest, signature);
        }

        uint256 keyLen;
        unchecked {
            keyLen = signerLen - 20;
        }
        bytes memory key = new bytes(keyLen);
        assembly ("memory-safe") {
            mcopy(add(key, 32), add(signer, 52), keyLen)
        }
        bytes memory callData = abi.encodeCall(IERC7913SignatureVerifier.verify, (key, digest, signature));
        bool ok;
        bytes32 word;
        assembly ("memory-safe") {
            ok := staticcall(gas(), verifier, add(callData, 32), mload(callData), 0x00, 0x20)
            ok := and(ok, eq(returndatasize(), 32))
            word := mload(0x00)
        }
        return ok && word == bytes32(IERC7913SignatureVerifier.verify.selector);
    }

    /// @dev Prevents classical ECDSA EOAs (both codeless EOAs and EIP-7702 delegated EOAs) from being installed as
    ///      the leading 20-byte signer or ERC-7913 verifier address for any post-quantum slot or emergency key (S2).
    function requireNotPqEoa(bytes memory signer, IHybridAgileValidator.AlgoFamily family) internal view {
        if (family != IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC && signer.length >= 20) {
            address signerAddr;
            assembly ("memory-safe") {
                signerAddr := shr(96, mload(add(signer, 32)))
            }
            if (signerAddr.code.length == 0 || isEip7702Delegated(signerAddr)) {
                // Bounded config check (slotCount <= 4).
                // forge-lint: disable-next-line(require-revert-in-loop)
                revert IHybridAgileValidator.PostQuantumEOASignerNotAllowed();
            }
        }
    }

    /// @dev Enforces `requireNotPqEoa` on `slot.signer` and rejects EIP-7702 delegated EOAs as `slot.frameVerifier`
    ///      on any post-quantum slot (enshrined protocol precompiles may be codeless, so only 7702 delegation is banned).
    function requireValidPqSlot(IHybridAgileValidator.SlotConfig memory slot) internal view {
        requireNotPqEoa(slot.signer, slot.family);
        if (
            slot.family != IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC && slot.frameVerifier != address(0)
                && isEip7702Delegated(slot.frameVerifier)
        ) {
            // Bounded config check (slotCount <= 4).
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert IHybridAgileValidator.PostQuantumEOASignerNotAllowed();
        }
    }

    /// @dev Returns `true` iff `target` holds an EIP-7702 delegation designator (`0xef0100 || address`, 23 bytes).
    function isEip7702Delegated(address target) internal view returns (bool) {
        if (target.code.length != 23) {
            return false;
        }
        bytes3 prefix;
        assembly ("memory-safe") {
            extcodecopy(target, 0x00, 0, 3)
            prefix := mload(0x00)
        }
        return prefix == bytes3(0xef0100);
    }

    /// @dev Queries `IVerifierFamilyRegistry.verifierFamily(verifier)` via bounded 32-byte `STATICCALL` (S9/S10).
    ///      Reverts with `VerifierFamilyNotAttested` if the registry reverts, returns malformed/dirty data, or
    ///      does not attest the exact non-`NONE` `declaredFamily`.
    function requireVerifierAttested(
        address registry,
        address verifier,
        IHybridAgileValidator.AlgoFamily declaredFamily
    ) internal view {
        bytes memory callData = abi.encodeCall(IVerifierFamilyRegistry.verifierFamily, (verifier));
        bool ok;
        uint256 rawWord;
        assembly ("memory-safe") {
            ok := staticcall(gas(), registry, add(callData, 32), mload(callData), 0x00, 0x20)
            ok := and(ok, eq(returndatasize(), 32))
            rawWord := mload(0x00)
        }

        IHybridAgileValidator.AlgoFamily attested = IHybridAgileValidator.AlgoFamily.NONE;
        if (ok && rawWord <= uint256(type(IHybridAgileValidator.AlgoFamily).max)) {
            // Safe: bounded directly above by `type(AlgoFamily).max`.
            // forge-lint: disable-next-line(unsafe-typecast)
            attested = IHybridAgileValidator.AlgoFamily(uint8(rawWord));
        }

        if (!ok || attested == IHybridAgileValidator.AlgoFamily.NONE || attested != declaredFamily) {
            // Bounded config check (slotCount <= 4).
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert IHybridAgileValidator.VerifierFamilyNotAttested(verifier, declaredFamily, attested);
        }
    }

    /// @dev Enforces optional registry attestation on a signer (`>20 B` ERC-7913 verifier or non-ECC 20 B contract).
    function requireSignerAttested(address registry, bytes memory signer, IHybridAgileValidator.AlgoFamily family)
        internal
        view
    {
        if (registry == address(0)) {
            return;
        }
        uint256 signerLen = signer.length;
        if (signerLen < 20) {
            // Bounded config check (slotCount <= 4).
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert IHybridAgileValidator.InvalidSignerLength(signerLen);
        }
        address verifier;
        assembly ("memory-safe") {
            verifier := shr(96, mload(add(signer, 32)))
        }
        // Only bare 20-byte CLASSICAL_ECC signers (EOA / classical ERC-1271) are exempt from registry checks.
        if (signerLen > 20 || family != IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC) {
            requireVerifierAttested(registry, verifier, family);
        }
    }

    /// @dev Enforces optional registry attestation on both `slot.signer` and any non-enshrined `slot.frameVerifier`.
    function requireSlotAttested(address registry, IHybridAgileValidator.SlotConfig memory slot) internal view {
        if (registry == address(0)) {
            return;
        }
        requireSignerAttested(registry, slot.signer, slot.family);
        if (
            slot.frameVerifier != address(0) && slot.frameVerifier != FrameConstants.SECP256K1_VERIFIER
                && slot.frameVerifier != FrameConstants.LEANSPHINCS_VERIFIER
        ) {
            requireVerifierAttested(registry, slot.frameVerifier, slot.family);
        }
    }
}
