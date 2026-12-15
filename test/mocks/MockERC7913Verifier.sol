// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/// @title MockERC7913Verifier
/// @notice Fast ECDSA-backed ERC-7913 test verifier supporting both 20-byte EOA keys and 32-byte tagged keys,
///         with toggles to simulate inner verifier reverts (S9) and disallowed state mutations under `STATICCALL` (S10).
/// @dev Intentionally omits `view` on `verify` so `setTrySstore(true)` executes a real `SSTORE` opcode:
///      - Direct `CALL` mutates `sstoreProbe` and returns `VERIFY_MAGIC` for valid signatures.
///      - `STATICCALL` (as enforced by `SignatureChecker` / `HybridAgileValidator`, S10) fails cleanly in the EVM
///        without mutating state, causing the validator to return failure without reverting (S9).
contract MockERC7913Verifier {
    /// @dev Thrown when `shouldRevert` is enabled to exercise S9 non-reverting validator behavior.
    error MockVerifierReverted();

    /// @dev ERC-7913 success magic value (`IERC7913SignatureVerifier.verify.selector == 0x024ad318`).
    bytes4 internal constant VERIFY_MAGIC = IERC7913SignatureVerifier.verify.selector;

    /// @dev ERC-7913 invalid-signature sentinel.
    bytes4 internal constant INVALID_SIGNATURE = 0xffffffff;

    /// @notice When `true`, `verify` always reverts with `MockVerifierReverted()`.
    bool public shouldRevert;

    /// @notice When `true`, `verify` attempts to increment `sstoreProbe` (reverts under `STATICCALL`).
    bool public trySstore;

    /// @notice Storage counter incremented when `trySstore` is enabled and `verify` is invoked via non-static `CALL`.
    uint256 public sstoreProbe;

    /// @notice Optional mapping binding arbitrary 32-byte tags to ECDSA signer addresses.
    mapping(bytes32 tag => address signer) public tagSigners;

    /// @notice Configures whether `verify` unconditionally reverts.
    function setShouldRevert(bool value) external {
        shouldRevert = value;
    }

    /// @notice Configures whether `verify` attempts an `SSTORE` (testing S10 `STATICCALL` enforcement).
    function setTrySstore(bool value) external {
        trySstore = value;
    }

    /// @notice Binds an arbitrary 32-byte key tag to an ECDSA `signer` address.
    function registerTag(bytes32 tag, address signer) external {
        tagSigners[tag] = signer;
    }

    /// @notice Verifies an ECDSA signature against a 20-byte `abi.encodePacked(signer)` key,
    ///         a 32-byte `abi.encodePacked(signer, bytes12(tag))` key, or a registered 32-byte tag.
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external returns (bytes4) {
        if (shouldRevert) {
            revert MockVerifierReverted();
        }
        if (trySstore) {
            ++sstoreProbe;
        }

        address signer;
        if (key.length == 20) {
            // Safe: `key.length == 20` is checked directly above.
            // forge-lint: disable-next-line(unsafe-typecast)
            signer = address(bytes20(key));
        } else if (key.length == 32) {
            // Safe: `key.length == 32` is checked directly above.
            // forge-lint: disable-next-line(unsafe-typecast)
            bytes32 tag = bytes32(key);
            signer = tagSigners[tag];
            if (signer == address(0)) {
                // Safe: `key.length == 32 >= 20`, taking leading 20-byte signer prefix.
                // forge-lint: disable-next-line(unsafe-typecast)
                signer = address(bytes20(key[:20]));
            }
        } else {
            return INVALID_SIGNATURE;
        }

        if (signer == address(0)) {
            return INVALID_SIGNATURE;
        }

        (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(hash, signature);
        if (err == ECDSA.RecoverError.NoError && recovered == signer) {
            return VERIFY_MAGIC;
        }

        return INVALID_SIGNATURE;
    }
}
