// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {FrameConstants} from "../frame/FrameConstants.sol";
import {IHybridAgileValidator} from "../interfaces/IHybridAgileValidator.sol";

/// @title HybridPolicyLib
/// @notice Pure policy validation library enforcing slot bounds, malformed-slot rejection, enshrined
///         EIP-8141 `frameVerifier` class consistency, duplicate signer/frame-key prevention (Review Focus #1),
///         cross-assumption-class PQ diversity (S2), irreversible classical retirement (S6), emergency key
///         constraints, and timelock floors.
library HybridPolicyLib {
    /// @notice Minimum number of required signature slots per account.
    uint256 internal constant MIN_SLOTS = 2;

    /// @notice Maximum number of required signature slots per account.
    uint256 internal constant MAX_SLOTS = 4;

    /// @notice Default swap timelock delay applied when `InitConfig.timelockDelay == 0`.
    uint64 internal constant DEFAULT_TIMELOCK_DELAY = 48 hours;

    /// @notice Hard lower bound for any swap timelock delay.
    uint64 internal constant MIN_TIMELOCK_DELAY = 1 hours;

    /// @notice Hard upper bound for any swap timelock delay (prevents permanent griefing/lockout).
    uint64 internal constant MAX_TIMELOCK_DELAY = 30 days;

    /// @dev Minimum byte length for a valid ERC-7913 signer (`address` = 20 bytes, or `verifier (20 B) || key`).
    uint256 internal constant MIN_SIGNER_LEN = 20;

    /// @dev Bitmask positions used when computing present `AssumptionClass` diversity for S2.
    uint8 internal constant CLASS_BIT_ECC = 1 << 0;
    uint8 internal constant CLASS_BIT_LATTICE = 1 << 1;
    uint8 internal constant CLASS_BIT_HASH = 1 << 2;
    uint8 internal constant CLASS_MASK_PQ = CLASS_BIT_LATTICE | CLASS_BIT_HASH;

    /// @notice Maps a concrete algorithm family to its underlying hardness assumption class.
    function assumptionClass(IHybridAgileValidator.AlgoFamily family)
        internal
        pure
        returns (IHybridAgileValidator.AssumptionClass)
    {
        if (family == IHybridAgileValidator.AlgoFamily.CLASSICAL_ECC) {
            return IHybridAgileValidator.AssumptionClass.ECC;
        }
        if (
            family == IHybridAgileValidator.AlgoFamily.LATTICE_MLDSA
                || family == IHybridAgileValidator.AlgoFamily.LATTICE_FALCON
        ) {
            return IHybridAgileValidator.AssumptionClass.LATTICE;
        }
        if (
            family == IHybridAgileValidator.AlgoFamily.HASH_LEANSPHINCS
                || family == IHybridAgileValidator.AlgoFamily.HASH_SLHDSA
        ) {
            return IHybridAgileValidator.AssumptionClass.HASH;
        }
        return IHybridAgileValidator.AssumptionClass.NONE;
    }

    /// @notice Returns `true` iff `cls` represents a post-quantum hardness assumption class (`LATTICE` or `HASH`).
    function isPostQuantum(IHybridAgileValidator.AssumptionClass cls) internal pure returns (bool) {
        return cls == IHybridAgileValidator.AssumptionClass.LATTICE || cls == IHybridAgileValidator.AssumptionClass.HASH;
    }

    /// @notice Validates a single slot's family, ERC-7913 signer encoding, and optional EIP-8141 frame config.
    /// @dev Enforces assumption-class consistency for EIP-8141's enshrined protocol verifiers (`SECP256K1_VERIFIER`
    ///      must pair with `ECC`, and `LEANSPHINCS_VERIFIER` must pair with `HASH`). Non-enshrined custom/future
    ///      frame verifiers remain permitted with owner-declared `AlgoFamily`.
    function validateSlotConfig(IHybridAgileValidator.SlotConfig memory slot) internal pure {
        if (slot.family == IHybridAgileValidator.AlgoFamily.NONE) {
            // Bounded config validation (called standalone or inside `validateSlotSet` with len <= 4).
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert IHybridAgileValidator.InvalidAlgoFamily(slot.family);
        }
        _validateSigner(slot.signer);

        bool hasFrameVerifier = slot.frameVerifier != address(0);
        bool hasFrameKey = slot.frameKey != bytes32(0);
        if (hasFrameVerifier != hasFrameKey) {
            // Bounded config validation (called standalone or inside `validateSlotSet` with len <= 4).
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert IHybridAgileValidator.MalformedFrameConfig(slot.frameVerifier, slot.frameKey);
        }
        if (hasFrameVerifier) {
            IHybridAgileValidator.AssumptionClass cls = assumptionClass(slot.family);
            if (
                (slot.frameVerifier == FrameConstants.SECP256K1_VERIFIER
                        && cls != IHybridAgileValidator.AssumptionClass.ECC)
                    || (slot.frameVerifier == FrameConstants.LEANSPHINCS_VERIFIER
                        && cls != IHybridAgileValidator.AssumptionClass.HASH)
            ) {
                // Bounded config validation (called standalone or inside `validateSlotSet` with len <= 4).
                // forge-lint: disable-next-line(require-revert-in-loop)
                revert IHybridAgileValidator.FrameVerifierFamilyMismatch(slot.frameVerifier, slot.family);
            }
        }
    }

    /// @notice Validates the dedicated emergency key configuration: must be `HASH_SLHDSA` with a valid signer.
    function validateEmergencyConfig(bytes memory emergencySigner, IHybridAgileValidator.AlgoFamily family)
        internal
        pure
    {
        if (family != IHybridAgileValidator.AlgoFamily.HASH_SLHDSA) {
            revert IHybridAgileValidator.InvalidEmergencyFamily(family);
        }
        _validateSigner(emergencySigner);
    }

    /// @notice Enforces that `emergencySigner` does not match any required slot's signer.
    function validateEmergencyDistinctFromSlots(
        IHybridAgileValidator.SlotConfig[] memory slots,
        bytes memory emergencySigner
    ) internal pure {
        bytes32 emergencyHash = keccak256(emergencySigner);
        uint256 len = slots.length;
        for (uint8 i = 0; i < len; ++i) {
            if (keccak256(slots[i].signer) == emergencyHash) {
                // Bounded loop over validated slot set (len <= MAX_SLOTS == 4).
                // forge-lint: disable-next-line(require-revert-in-loop)
                revert IHybridAgileValidator.EmergencySignerMatchesSlot(i);
            }
        }
    }

    /// @notice Validates an entire required slot set against bounds, slot well-formedness, uniqueness, S6, and S2.
    /// @dev Enforces:
    ///      - `MIN_SLOTS (2) <= slots.length <= MAX_SLOTS (4)`
    ///      - Every slot satisfies `validateSlotConfig`
    ///      - No `CLASSICAL_ECC` slot when `classicalRetired == true` (S6)
    ///      - No duplicate `keccak256(signer)` across slots
    ///      - No duplicate non-zero `(frameVerifier, frameKey)` across slots (empty `(0, 0)` pairs are allowed)
    ///      - At least 2 distinct `AssumptionClass` values AND at least 1 post-quantum class (`LATTICE` or `HASH`) (S2)
    function validateSlotSet(IHybridAgileValidator.SlotConfig[] memory slots, bool classicalRetired) internal pure {
        uint256 len = slots.length;
        if (len < MIN_SLOTS || len > MAX_SLOTS) {
            revert IHybridAgileValidator.InvalidSlotCount(len);
        }

        bytes32[MAX_SLOTS] memory signerHashes;
        uint8 classMask = 0;

        // `len <= MAX_SLOTS (4)` is enforced above, so `i` and `j` fit safely in `uint8`.
        for (uint8 i = 0; i < len; ++i) {
            IHybridAgileValidator.SlotConfig memory slot = slots[i];
            validateSlotConfig(slot);

            IHybridAgileValidator.AssumptionClass cls = assumptionClass(slot.family);
            if (cls == IHybridAgileValidator.AssumptionClass.ECC) {
                if (classicalRetired) {
                    // Fail-fast S6 enforcement over strictly bounded loop (len <= 4).
                    // forge-lint: disable-next-line(require-revert-in-loop)
                    revert IHybridAgileValidator.ClassicalRetired();
                }
                classMask |= CLASS_BIT_ECC;
            } else if (cls == IHybridAgileValidator.AssumptionClass.LATTICE) {
                classMask |= CLASS_BIT_LATTICE;
            } else if (cls == IHybridAgileValidator.AssumptionClass.HASH) {
                classMask |= CLASS_BIT_HASH;
            }

            bytes32 signerHash = keccak256(slot.signer);
            signerHashes[i] = signerHash;

            // O(n^2) uniqueness check over n <= 4 (at most 6 pair comparisons).
            for (uint8 j = 0; j < i; ++j) {
                if (signerHashes[j] == signerHash) {
                    // Fail-fast uniqueness check over strictly bounded loop (max 6 comparisons).
                    // forge-lint: disable-next-line(require-revert-in-loop)
                    revert IHybridAgileValidator.DuplicateSigner(j, i);
                }
                if (
                    slot.frameVerifier != address(0) && slots[j].frameVerifier == slot.frameVerifier
                        && slots[j].frameKey == slot.frameKey
                ) {
                    // Fail-fast uniqueness check over strictly bounded loop (max 6 comparisons).
                    // forge-lint: disable-next-line(require-revert-in-loop)
                    revert IHybridAgileValidator.DuplicateFrameKey(slot.frameVerifier, slot.frameKey);
                }
            }
        }

        uint8 distinctClasses = (classMask & 1) + ((classMask >> 1) & 1) + ((classMask >> 2) & 1);
        bool hasPq = (classMask & CLASS_MASK_PQ) != 0;
        if (distinctClasses < 2 || !hasPq) {
            revert IHybridAgileValidator.InsufficientClassDiversity(classMask);
        }
    }

    /// @notice Returns `true` if any slot in `slots` belongs to the classical `ECC` assumption class.
    function hasClassicalSlot(IHybridAgileValidator.SlotConfig[] memory slots) internal pure returns (bool) {
        uint256 len = slots.length;
        for (uint256 i = 0; i < len; ++i) {
            if (assumptionClass(slots[i].family) == IHybridAgileValidator.AssumptionClass.ECC) {
                return true;
            }
        }
        return false;
    }

    /// @notice Enforces the timelock delay bounds `[MIN_TIMELOCK_DELAY (1 hours), MAX_TIMELOCK_DELAY (30 days)]`.
    function validateTimelockDelay(uint64 delay) internal pure {
        if (delay < MIN_TIMELOCK_DELAY) {
            revert IHybridAgileValidator.TimelockDelayTooShort(delay, MIN_TIMELOCK_DELAY);
        }
        if (delay > MAX_TIMELOCK_DELAY) {
            revert IHybridAgileValidator.TimelockDelayTooLong(delay, MAX_TIMELOCK_DELAY);
        }
    }

    /// @notice Resolves an installation timelock delay, mapping `0 -> DEFAULT_TIMELOCK_DELAY (48 hours)` and
    ///         enforcing `[MIN_TIMELOCK_DELAY (1 hours), MAX_TIMELOCK_DELAY (30 days)]` for all non-zero values.
    function resolveTimelockDelay(uint64 delay) internal pure returns (uint64) {
        if (delay == 0) {
            return DEFAULT_TIMELOCK_DELAY;
        }
        validateTimelockDelay(delay);
        return delay;
    }

    /// @dev Ensures `signer` has length >= 20 and a non-zero leading 20-byte EOA/ERC-7913 verifier address.
    function _validateSigner(bytes memory signer) private pure {
        if (signer.length < MIN_SIGNER_LEN) {
            // Bounded signer check (standalone or inside `validateSlotSet` with len <= 4).
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert IHybridAgileValidator.InvalidSignerLength(signer.length);
        }
        // Safe because `signer.length >= 20` is checked above; extracts the leading 20-byte address.
        address signerAddr;
        assembly ("memory-safe") {
            signerAddr := shr(96, mload(add(signer, 32)))
        }
        if (signerAddr == address(0)) {
            // Bounded signer check (standalone or inside `validateSlotSet` with len <= 4).
            // forge-lint: disable-next-line(require-revert-in-loop)
            revert IHybridAgileValidator.ZeroSignerAddress();
        }
    }
}
