// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {Ownable2Step} from "@openzeppelin/contracts/access/Ownable2Step.sol";

import {IHybridAgileValidator} from "../interfaces/IHybridAgileValidator.sol";
import {IVerifierFamilyRegistry} from "../interfaces/IVerifierFamilyRegistry.sol";

/// @title VerifierFamilyRegistry
/// @notice Append-only (with revocation) on-chain attestation registry mapping deployed verifier contracts to
///         their audited cryptographic `AlgoFamily`.
/// @dev Once a verifier is registered, its attested family is immutable (cannot be silently mutated to another family).
///      The governance owner may revoke a compromised/buggy verifier so future installs/swaps reject it while
///      preserving existing accounts' ability to sign recovery transactions and migrate away. Deployers seeking
///      a fully immutable registry may seed initial verifiers in the constructor and call `renounceOwnership()`.
contract VerifierFamilyRegistry is IVerifierFamilyRegistry, Ownable2Step {
    /// @dev Stored family attestation per verifier contract (`NONE` means unregistered).
    mapping(address verifier => IHybridAgileValidator.AlgoFamily) private _families;

    /// @dev Revocation tombstone preventing reuse or silent re-registration of a revoked verifier.
    mapping(address verifier => bool) private _revoked;

    error InvalidVerifierAddress(address verifier);
    error InvalidAlgoFamily(IHybridAgileValidator.AlgoFamily family);
    error VerifierAlreadyRegistered(address verifier, IHybridAgileValidator.AlgoFamily existingFamily);
    error VerifierNotRegistered(address verifier);
    error VerifierAlreadyRevoked(address verifier);
    error ArrayLengthMismatch(uint256 verifiersLength, uint256 familiesLength);

    event VerifierRegistered(address indexed verifier, IHybridAgileValidator.AlgoFamily indexed family);
    event VerifierRevoked(address indexed verifier, IHybridAgileValidator.AlgoFamily indexed previousFamily);

    /// @param initialOwner_ Governance owner (two-step transferable via `Ownable2Step`; may renounce for immutability).
    /// @param initialVerifiers_ Optional batch of deployed verifier contracts to register atomically at construction.
    /// @param initialFamilies_ Matching `AlgoFamily` values for `initialVerifiers_`.
    constructor(
        address initialOwner_,
        address[] memory initialVerifiers_,
        IHybridAgileValidator.AlgoFamily[] memory initialFamilies_
    ) Ownable(initialOwner_) {
        uint256 len = initialVerifiers_.length;
        if (len != initialFamilies_.length) {
            revert ArrayLengthMismatch(len, initialFamilies_.length);
        }
        for (uint256 i = 0; i < len; ++i) {
            _register(initialVerifiers_[i], initialFamilies_[i]);
        }
    }

    /// @inheritdoc IVerifierFamilyRegistry
    function verifierFamily(address verifier) external view override returns (IHybridAgileValidator.AlgoFamily) {
        if (_revoked[verifier]) {
            return IHybridAgileValidator.AlgoFamily.NONE;
        }
        return _families[verifier];
    }

    /// @notice Returns whether `verifier` was permanently revoked.
    function isRevoked(address verifier) external view returns (bool) {
        return _revoked[verifier];
    }

    /// @notice Registers a deployed verifier contract with an immutable `AlgoFamily` attestation.
    function registerVerifier(address verifier, IHybridAgileValidator.AlgoFamily family) external onlyOwner {
        _register(verifier, family);
    }

    /// @notice Permanently revokes a previously registered verifier so `verifierFamily(verifier)` returns `NONE`.
    function revokeVerifier(address verifier) external onlyOwner {
        IHybridAgileValidator.AlgoFamily existing = _families[verifier];
        if (existing == IHybridAgileValidator.AlgoFamily.NONE) {
            revert VerifierNotRegistered(verifier);
        }
        if (_revoked[verifier]) {
            revert VerifierAlreadyRevoked(verifier);
        }
        _revoked[verifier] = true;
        emit VerifierRevoked(verifier, existing);
    }

    function _register(address verifier, IHybridAgileValidator.AlgoFamily family) private {
        if (verifier == address(0) || verifier.code.length == 0 || _isEip7702Delegated(verifier)) {
            // Fail-fast validation in atomic constructor batch seeding or standalone `registerVerifier`.
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert InvalidVerifierAddress(verifier);
        }
        if (family == IHybridAgileValidator.AlgoFamily.NONE) {
            // Fail-fast validation in atomic constructor batch seeding or standalone `registerVerifier`.
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert InvalidAlgoFamily(family);
        }
        IHybridAgileValidator.AlgoFamily existing = _families[verifier];
        if (existing != IHybridAgileValidator.AlgoFamily.NONE) {
            // Fail-fast validation in atomic constructor batch seeding or standalone `registerVerifier`.
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert VerifierAlreadyRegistered(verifier, existing);
        }
        _families[verifier] = family;
        emit VerifierRegistered(verifier, family);
    }

    /// @dev Returns `true` if `target` holds an EIP-7702 delegation designator (`0xef0100 || address`, 23 bytes).
    function _isEip7702Delegated(address target) private view returns (bool) {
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
}
