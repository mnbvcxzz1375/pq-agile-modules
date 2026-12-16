// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title IHybridAgileValidator
/// @notice Shared policy data model, errors, events, and external interface for `HybridAgileValidator`,
///         a dual-target ERC-7579 (Type 1) / ERC-8286 (Type 11) hybrid post-quantum validator with a
///         timelocked, emergency-key-capped crypto-agility control plane.
interface IHybridAgileValidator {
    // -------------------------------------------------------------------------
    // Policy Enums
    // -------------------------------------------------------------------------

    /// @notice Cryptographic algorithm family assigned to a validation slot or emergency key.
    enum AlgoFamily {
        NONE,
        CLASSICAL_ECC,
        LATTICE_MLDSA,
        LATTICE_FALCON,
        HASH_LEANSPHINCS,
        HASH_SLHDSA
    }

    /// @notice Underlying hardness assumption class used to enforce cross-family diversity (S2).
    enum AssumptionClass {
        NONE,
        ECC,
        LATTICE,
        HASH
    }

    /// @notice Lifecycle state of an installed required validation slot.
    enum SlotStatus {
        EMPTY,
        ACTIVE,
        FROZEN,
        UNCONFIRMED
    }

    /// @notice Authorization mode for control-plane actions that accept either emergency or full-owner authority.
    enum AuthKind {
        EMERGENCY,
        ALL_ORIGINAL
    }

    // -------------------------------------------------------------------------
    // Policy & Control-Plane Structs
    // -------------------------------------------------------------------------

    /// @notice Configuration of a single required signature slot.
    /// @param signer ERC-7913 signer bytes: 20-byte EOA/ERC-1271 address, or `verifier (20 B) || key`.
    /// @param frameVerifier Optional EIP-8141 protocol/frame verifier address (`address(0)` for 4337-only slots).
    /// @param frameKey Optional EIP-8141 `HASCLAIM` key commitment (`bytes32(0)` iff `frameVerifier == address(0)`).
    /// @param family Cryptographic algorithm family used for S2 diversity and S6 retirement checks.
    struct SlotConfig {
        bytes signer;
        address frameVerifier;
        bytes32 frameKey;
        AlgoFamily family;
    }

    /// @notice On-chain state of an installed required slot.
    struct SlotState {
        SlotConfig config;
        SlotStatus status;
    }

    /// @notice ABI-encoded payload passed to `onInstall(bytes)` on initial installation for an account.
    /// @param slots Initial required slot set (2..4 slots, >= 2 assumption classes, >= 1 PQ class).
    /// @param emergencySigner ERC-7913 signer for the dedicated SLH-DSA-SHA2-128s emergency key (must differ from all slots).
    /// @param emergencyFamily Must be `AlgoFamily.HASH_SLHDSA`.
    /// @param timelockDelay Swap timelock delay in seconds (`0` defaults to `48 hours`; non-zero must be in `[1 hours, 30 days]`).
    struct InitConfig {
        SlotConfig[] slots;
        bytes emergencySigner;
        AlgoFamily emergencyFamily;
        uint64 timelockDelay;
    }

    /// @notice Pending timelocked slot replacement proposal (at most one active per account).
    struct SwapProposal {
        uint8 slotIndex;
        SlotConfig newSlot;
        uint64 executableAfter;
        bool byEmergency;
        bool active;
    }

    /// @notice Record of an emergency-initiated swap awaiting confirmation (`confirmSwap`) or rollback (`revertSwap`).
    /// @dev Enforces S3 (blocks further emergency swaps until confirmed/reverted) and defers S6 retirement until confirm.
    struct UnconfirmedSwap {
        uint8 slotIndex;
        SlotConfig previousSlot;
        bool active;
    }

    /// @notice Queued timelock shortening awaiting expiration of the previously active delay.
    struct PendingDelayChange {
        uint64 newDelay;
        uint64 executableAfter;
        bool active;
    }

    /// @notice Read-only snapshot of an account's validator policy and control-plane state.
    struct PolicyView {
        uint64 policyEpoch;
        uint64 ownerNonce;
        uint64 emergencyNonce;
        uint64 timelockDelay;
        bool classicalRetired;
        uint8 installCount;
        uint8 slotCount;
        bytes emergencySigner;
        AlgoFamily emergencyFamily;
        SwapProposal pendingSwap;
        UnconfirmedSwap unconfirmed;
        PendingDelayChange pendingDelay;
    }

    // -------------------------------------------------------------------------
    // Policy Validation Errors
    // -------------------------------------------------------------------------

    /// @dev Thrown when the slot count is outside `[MIN_SLOTS (2), MAX_SLOTS (4)]`.
    error InvalidSlotCount(uint256 count);

    /// @dev Thrown when a slot specifies `AlgoFamily.NONE`.
    error InvalidAlgoFamily(AlgoFamily family);

    /// @dev Thrown when an ERC-7913 signer byte string is shorter than 20 bytes.
    error InvalidSignerLength(uint256 length);

    /// @dev Thrown when the leading 20-byte EOA or ERC-7913 verifier address in a signer is `address(0)`.
    error ZeroSignerAddress();

    /// @dev Thrown when a codeless or EIP-7702 delegated EOA is configured as a post-quantum signer/verifier (20 B or >20 B ERC-7913),
    ///      emergency key, or post-quantum custom `frameVerifier`.
    error PostQuantumEOASignerNotAllowed();

    /// @dev Thrown when only one of `(frameVerifier, frameKey)` is populated (half-configured 8141 slot).
    error MalformedFrameConfig(address frameVerifier, bytes32 frameKey);

    /// @dev Thrown when an enshrined EIP-8141 protocol `frameVerifier` (`SECP256K1_VERIFIER` or
    ///      `LEANSPHINCS_VERIFIER`) conflicts with the slot's declared `AlgoFamily` assumption class.
    error FrameVerifierFamilyMismatch(address frameVerifier, AlgoFamily family);

    /// @dev Thrown when the emergency key family is not `AlgoFamily.HASH_SLHDSA`.
    error InvalidEmergencyFamily(AlgoFamily family);

    /// @dev Thrown when `emergencySigner` matches the signer of required slot `slotIndex`.
    error EmergencySignerMatchesSlot(uint8 slotIndex);

    /// @dev Thrown when two slots share identical ERC-7913 signer bytes.
    error DuplicateSigner(uint8 firstIndex, uint8 secondIndex);

    /// @dev Thrown when two slots share identical non-zero `(frameVerifier, frameKey)` pairs.
    error DuplicateFrameKey(address frameVerifier, bytes32 frameKey);

    /// @dev Thrown when a `CLASSICAL_ECC` slot is configured after classical retirement has permanently latched (S6).
    error ClassicalRetired();

    /// @dev Thrown when a slot set violates S2 (< 2 distinct assumption classes or no post-quantum class).
    /// @param classMask Bitmask of present classes: bit 0 = ECC, bit 1 = LATTICE, bit 2 = HASH.
    error InsufficientClassDiversity(uint8 classMask);

    /// @dev Thrown when a timelock delay is below `MIN_TIMELOCK_DELAY (1 hours)`.
    error TimelockDelayTooShort(uint64 delay, uint64 minDelay);

    /// @dev Thrown when a timelock delay exceeds `MAX_TIMELOCK_DELAY (30 days)`.
    error TimelockDelayTooLong(uint64 delay, uint64 maxDelay);

    // -------------------------------------------------------------------------
    // Lifecycle & Control-Plane Errors
    // -------------------------------------------------------------------------

    /// @dev Thrown at construction if the `IFrameEnv` address is zero, has no deployed code, or is an EIP-7702 EOA.
    error InvalidFrameEnv(address frameEnv);

    /// @dev Thrown when first-time `onInstall` is called with empty initialization data.
    error EmptyInstallData();

    /// @dev Thrown when `onInstall` is called with non-empty data for an already initialized account or exceeds 2 module references.
    error AlreadyInitialized(address account);

    /// @dev Thrown when an operation targets an account that is not currently initialized.
    error NotInitialized(address account);

    /// @dev Thrown when `slotIndex >= slotCount`.
    error InvalidSlotIndex(uint8 slotIndex, uint8 slotCount);

    /// @dev Thrown when control-plane signature verification fails for the required authority.
    error UnauthorizedControlAction();

    /// @dev Thrown when `msg.sender == account` attempts a self-call outside its permitted active-only boundary.
    error SelfCallNotAllowed();

    /// @dev Thrown when attempting to freeze a slot that is already `FROZEN`.
    error SlotAlreadyFrozen(uint8 slotIndex);

    /// @dev Thrown when attempting to freeze a slot that is not `ACTIVE` (e.g. `UNCONFIRMED`).
    error SlotNotActive(uint8 slotIndex, SlotStatus status);

    /// @dev Thrown when attempting to unfreeze a slot that is not `FROZEN`.
    error SlotNotFrozen(uint8 slotIndex);

    /// @dev Thrown when proposing a swap while another swap proposal is already pending.
    error SwapAlreadyPending();

    /// @dev Thrown when cancelling or executing a swap while no swap proposal is pending.
    error NoPendingSwap();

    /// @dev Thrown when proposing a swap or invoking an original-slot action while an emergency swap remains `UNCONFIRMED` (S3).
    error UnconfirmedSwapExists();

    /// @dev Thrown when confirming or reverting a swap while no unconfirmed swap exists.
    error NoUnconfirmedSwap();

    /// @dev Thrown when executing a timelocked swap or delay shortening before `executableAfter`.
    error TimelockNotExpired(uint64 executableAfter, uint64 currentTimestamp);

    /// @dev Thrown when computing `block.timestamp + delay` exceeds `type(uint64).max`.
    error TimelockOverflow(uint256 timestamp, uint64 delay);

    /// @dev Thrown when executing a timelock delay change while none is pending.
    error NoPendingDelayChange();

    /// @dev Thrown when configuring a non-zero verifier-family registry that has no deployed contract code (or is an EIP-7702 EOA).
    error InvalidVerifierRegistry(address registry);

    /// @dev Thrown in strict registry mode when a verifier contract's attested family does not match the declared `AlgoFamily`.
    error VerifierFamilyNotAttested(address verifier, AlgoFamily declared, AlgoFamily attested);

    // -------------------------------------------------------------------------
    // Lifecycle & Control-Plane Events
    // -------------------------------------------------------------------------

    /// @notice Emitted when an account completes initial validator installation.
    event ValidatorInstalled(address indexed account, uint64 policyEpoch, uint8 slotCount, uint64 timelockDelay);

    /// @notice Emitted when an additional module-type reference (e.g. Type 11 alongside Type 1) is registered.
    event ValidatorInstallRefAdded(address indexed account, uint8 installCount);

    /// @notice Emitted when one module-type reference is removed while at least one reference remains active.
    event ValidatorInstallRefRemoved(address indexed account, uint8 installCount);

    /// @notice Emitted when the final module-type reference is uninstalled, clearing slots and advancing `policyEpoch`.
    event ValidatorUninstalled(address indexed account, uint64 newPolicyEpoch);

    /// @notice Emitted when a required slot is frozen, halting daily transactions (S1).
    event SlotFrozen(address indexed account, uint8 indexed slotIndex, AuthKind auth);

    /// @notice Emitted when a frozen slot is restored to `ACTIVE` by all original slots (S5).
    event SlotUnfrozen(address indexed account, uint8 indexed slotIndex);

    /// @notice Emitted when a timelocked slot replacement is proposed.
    event SwapProposed(
        address indexed account, uint8 indexed slotIndex, AlgoFamily newFamily, uint64 executableAfter, bool byEmergency
    );

    /// @notice Emitted when a pending swap proposal is cancelled by all original slots (S5).
    event SwapCancelled(address indexed account, uint8 indexed slotIndex);

    /// @notice Emitted when a matured swap proposal is executed and `policyEpoch` increments (S4).
    event SwapExecuted(
        address indexed account, uint8 indexed slotIndex, AlgoFamily newFamily, uint64 newPolicyEpoch, bool unconfirmed
    );

    /// @notice Emitted when an unconfirmed emergency swap is confirmed by all current slots (S3).
    event SwapConfirmed(address indexed account, uint8 indexed slotIndex, bool classicalRetired);

    /// @notice Emitted when an unconfirmed emergency swap is rolled back to the prior slot by original keys (S3).
    event SwapReverted(address indexed account, uint8 indexed slotIndex, uint64 newPolicyEpoch);

    /// @notice Emitted once when `classicalRetired` permanently latches to `true` for an account (S6).
    event ClassicalPermanentlyRetired(address indexed account, uint64 policyEpoch);

    /// @notice Emitted when the account's SLH-DSA emergency key is rotated.
    event EmergencyKeyRotated(address indexed account, bytes32 newSignerHash, AlgoFamily family);

    /// @notice Emitted when `timelockDelay` changes (immediately on lengthen, or upon `executeTimelockDelay`).
    event TimelockDelayUpdated(address indexed account, uint64 oldDelay, uint64 newDelay);

    /// @notice Emitted when a timelock shortening is queued behind the currently active delay.
    event TimelockDelayProposed(address indexed account, uint64 newDelay, uint64 executableAfter);

    /// @notice Emitted when an account enables, updates, or clears its optional `IVerifierFamilyRegistry`.
    event VerifierRegistryUpdated(
        address indexed account, address indexed previousRegistry, address indexed newRegistry
    );

    // -------------------------------------------------------------------------
    // Control-Plane Functions
    // -------------------------------------------------------------------------

    /// @notice Immediately freezes a slot, halting all daily 4337/1271/8141 validations (S1).
    /// @dev Authorized by `AuthKind.EMERGENCY` (raw emergency signature bytes, consuming `emergencyNonce`),
    ///      `AuthKind.ALL_ORIGINAL` (`abi.encode(bytes[] sigsPerSlot)` across all current slots, consuming
    ///      `ownerNonce`, disallowed if an unconfirmed swap exists), or active-only self-call
    ///      (`msg.sender == account` with empty `signatures` and `AuthKind.ALL_ORIGINAL`).
    function freeze(address account, uint8 slotIndex, AuthKind auth, bytes calldata signatures) external;

    /// @notice Immediately unfreezes a frozen slot.
    /// @dev Authorized strictly by `abi.encode(bytes[] sigsPerSlot)` from all original slots including frozen slots
    ///      (S5, consuming `ownerNonce`); emergency key and self-call rejected. Disallowed while an unconfirmed swap exists.
    function unfreeze(address account, uint8 slotIndex, bytes calldata signatures) external;

    /// @notice Proposes a timelocked replacement of `slotIndex` with `newSlot`, validating S2/S6/uniqueness upfront.
    /// @dev Authorized by `AuthKind.EMERGENCY` (raw emergency signature bytes, consuming `emergencyNonce`),
    ///      `AuthKind.ALL_ORIGINAL` (`abi.encode(bytes[] sigsPerSlot)` across all current slots, consuming
    ///      `ownerNonce`), or active-only self-call (`msg.sender == account` with empty `signatures` and
    ///      `AuthKind.ALL_ORIGINAL`). Blocked while a swap is pending or unconfirmed (S3).
    function proposeSwap(
        address account,
        uint8 slotIndex,
        SlotConfig calldata newSlot,
        AuthKind auth,
        bytes calldata signatures
    ) external;

    /// @notice Cancels the currently pending swap proposal.
    /// @dev Authorized strictly by `abi.encode(bytes[] sigsPerSlot)` from all original slots including frozen slots
    ///      (S5, consuming `ownerNonce`); emergency key and self-call rejected. Disallowed while an unconfirmed swap exists.
    function cancelSwap(address account, bytes calldata signatures) external;

    /// @notice Permissionlessly executes the pending swap proposal once `block.timestamp >= executableAfter` (S4).
    /// @dev Increments `policyEpoch`. Emergency-initiated swaps enter `UNCONFIRMED` and defer `classicalRetired` latch.
    function executeSwap(address account) external;

    /// @notice Confirms an `UNCONFIRMED` emergency swap, activating the new slot and latching S6 if no ECC remains.
    /// @dev Authorized strictly by `abi.encode(bytes[] sigsPerSlot)` from all current slots (including the newly
    ///      installed `UNCONFIRMED` slot and any `FROZEN` remaining slots, consuming `ownerNonce`); self-call rejected.
    function confirmSwap(address account, bytes calldata signatures) external;

    /// @notice Rolls back an `UNCONFIRMED` emergency swap to its `previousSlot` (`SlotStatus.ACTIVE`) and increments `policyEpoch`.
    /// @dev Authorized strictly by `abi.encode(bytes[] sigsPerSlot)` from all remaining original slots (including frozen
    ///      ones) plus the replaced `previousSlot` at `unconfirmed.slotIndex` (consuming `ownerNonce`); self-call rejected.
    ///      Any other slots that were `FROZEN` remain `FROZEN` until explicit `unfreeze`.
    function revertSwap(address account, bytes calldata signatures) external;

    /// @notice Immediately rotates the dedicated SLH-DSA emergency key.
    /// @dev Authorized by `abi.encode(bytes[] sigsPerSlot)` from all original slots (including frozen slots,
    ///      consuming `ownerNonce`) or active-only self-call (`msg.sender == account` with empty `signatures`).
    ///      Reverts with `UnconfirmedSwapExists` while an unconfirmed emergency swap exists,
    ///      `EmergencySignerMatchesSlot` if `newEmergencySigner` matches any installed slot signer, and
    ///      `PostQuantumEOASignerNotAllowed` if the leading 20-byte verifier address is a codeless or EIP-7702 EOA.
    function rotateEmergencyKey(
        address account,
        bytes calldata newEmergencySigner,
        AlgoFamily family,
        bytes calldata signatures
    ) external;

    /// @notice Updates the swap timelock delay (must lie in `[1 hours, 30 days]`).
    /// @dev Authorized by `abi.encode(bytes[] sigsPerSlot)` from all original slots (including frozen slots,
    ///      consuming `ownerNonce`) or active-only self-call (`msg.sender == account` with empty `signatures`).
    ///      Reverts with `UnconfirmedSwapExists` while an unconfirmed emergency swap exists.
    ///      Lengthening applies immediately (clearing any pending shortening); shortening queues a `PendingDelayChange`
    ///      waiting the currently active delay.
    function setTimelockDelay(address account, uint64 newDelay, bytes calldata signatures) external;

    /// @notice Permissionlessly applies a queued timelock shortening once `block.timestamp >= executableAfter`.
    function executeTimelockDelay(address account) external;

    /// @notice Enables, updates, or disables (`address(0)`) an account's optional `IVerifierFamilyRegistry`.
    /// @dev Authorized by `abi.encode(bytes[] sigsPerSlot)` from all original slots (including frozen slots,
    ///      consuming `ownerNonce`) or active-only self-call (`msg.sender == account` with empty `signatures`).
    ///      Reverts with `UnconfirmedSwapExists` while an unconfirmed emergency swap exists. When `registry != address(0)`,
    ///      immediately verifies that all currently installed slots and `emergencySigner` are attested by `registry`.
    function setVerifierRegistry(address account, address registry, bytes calldata signatures) external;

    // -------------------------------------------------------------------------
    // Digest & View Functions
    // -------------------------------------------------------------------------

    /// @notice Returns the EIP-712 digest signed by required slots for ERC-4337 `validateUserOp` (S8).
    function userOpDigest(address account, bytes32 userOpHash) external view returns (bytes32);

    /// @notice Returns the EIP-712 digest signed by required slots for ERC-1271 `isValidSignatureWithSender` (S8).
    function erc1271Digest(address account, address sender, bytes32 hash) external view returns (bytes32);

    /// @notice Returns the EIP-712 digest signed for a control-plane action bound to current `policyEpoch`, `auth`,
    ///         and the independent authority nonce (`emergencyNonce` for `AuthKind.EMERGENCY`, `ownerNonce` for
    ///         `AuthKind.ALL_ORIGINAL`) (S8).
    function controlDigest(address account, AuthKind auth, bytes32 actionHash) external view returns (bytes32);

    /// @notice Returns the EIP-712 domain separator binding `chainId` and this validator's verifying address (S8).
    function domainSeparator() external view returns (bytes32);

    /// @notice Returns a read-only view of an account's policy metadata, emergency key, and pending transitions.
    function getPolicy(address account) external view returns (PolicyView memory);

    /// @notice Returns the stored configuration and status of slot `index` for `account`.
    function getSlot(address account, uint8 index) external view returns (SlotState memory);

    /// @notice Returns `true` if `account` has at least one active installation reference (`installCount > 0`).
    function isInitialized(address account) external view returns (bool);

    /// @notice Returns the optional `IVerifierFamilyRegistry` configured for `account` (`address(0)` if unset).
    function verifierRegistry(address account) external view returns (address);

    // -------------------------------------------------------------------------
    // Deterministic Action-Hash Helpers (for Off-Chain Signing & Fixtures)
    // -------------------------------------------------------------------------

    /// @notice Returns the canonical action hash for `freeze(slotIndex, auth)` bound into `controlDigest`.
    function actionHashFreeze(uint8 slotIndex, AuthKind auth) external pure returns (bytes32);

    /// @notice Returns the canonical action hash for `unfreeze(slotIndex)` bound into `controlDigest`.
    function actionHashUnfreeze(uint8 slotIndex) external pure returns (bytes32);

    /// @notice Returns the canonical action hash for `proposeSwap(slotIndex, newSlot, auth)` bound into `controlDigest`.
    function actionHashProposeSwap(uint8 slotIndex, SlotConfig calldata newSlot, AuthKind auth)
        external
        pure
        returns (bytes32);

    /// @notice Returns the canonical action hash for `cancelSwap()` bound into `controlDigest`.
    function actionHashCancelSwap() external pure returns (bytes32);

    /// @notice Returns the canonical action hash for `confirmSwap()` bound into `controlDigest`.
    function actionHashConfirmSwap() external pure returns (bytes32);

    /// @notice Returns the canonical action hash for `revertSwap()` bound into `controlDigest`.
    function actionHashRevertSwap() external pure returns (bytes32);

    /// @notice Returns the canonical action hash for `rotateEmergencyKey(newEmergencySigner, family)` bound into `controlDigest`.
    function actionHashRotateEmergencyKey(bytes calldata newEmergencySigner, AlgoFamily family)
        external
        pure
        returns (bytes32);

    /// @notice Returns the canonical action hash for `setTimelockDelay(newDelay)` bound into `controlDigest`.
    function actionHashSetTimelockDelay(uint64 newDelay) external pure returns (bytes32);

    /// @notice Returns the canonical action hash for `setVerifierRegistry(registry)` bound into `controlDigest`.
    function actionHashSetVerifierRegistry(address registry) external pure returns (bytes32);
}
