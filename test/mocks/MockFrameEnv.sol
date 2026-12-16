// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {FrameConstants} from "../../src/frame/FrameConstants.sol";
import {IFrameEnv} from "../../src/interfaces/IFrameEnv.sol";

// Pinned to EIP-8141: ethereum/EIPs@2a8d5a46622e01fe04eb602965c33fdd1cc6d57f (2026-12-11)

/// @title MockFrameEnv
/// @notice Clean-room Foundry emulator for EIP-8141 frame introspection (`TXPARAM`, `FRAMEPARAM`, `HASCLAIM`)
///         and `APPROVE` preconditions.
/// @dev In Foundry tests, accounts call `approve(scope)` via standard `CALL` (`useDelegate = false`),
///      using `msg.sender` to emulate EIP-8141's `ADDRESS == resolved_target` check while keeping
///      transaction-scoped state (`senderApproved`, `payer`, `lastApprovedScope`) in `MockFrameEnv`.
contract MockFrameEnv is IFrameEnv {
    // -------------------------------------------------------------------------
    // Types
    // -------------------------------------------------------------------------

    struct FrameDesc {
        uint8 mode;
        uint8 flags;
        address target;
        uint256 value;
        uint256 dataLength;
        uint8 status;
    }

    struct FrameGas {
        uint64 executionGasLimit;
        uint64 stateGasLimit;
        uint64 executionGasUsed;
        uint64 stateGasUsed;
    }

    // -------------------------------------------------------------------------
    // Errors
    // -------------------------------------------------------------------------

    error UnknownTxParam(uint256 param);
    error UnknownFrameParam(uint256 param);
    error FrameIndexOutOfBounds(uint256 frameIndex, uint256 frameCount);
    error FrameNotCompleted(uint256 frameIndex, uint256 currentFrameIndex);
    error ApproveInProofFrame();
    error CallerNotResolvedTarget(address caller, address resolvedTarget);
    error InvalidApprovalScope(uint8 scope, uint8 allowedScope);
    error InvalidExecutionApprover(address resolvedTarget, address txSender);
    error AlreadySenderApproved();
    error AlreadyPayerApproved();
    error SenderNotApproved();

    // -------------------------------------------------------------------------
    // Transaction Context State
    // -------------------------------------------------------------------------

    address public txSender;
    bytes32 public txSigHash;
    uint256 public txCurrentFrameIndex;

    uint64 public txNonce;
    uint256 public txMaxPriorityFeePerGas;
    uint256 public txMaxFee;
    uint256 public txBlobCount;
    uint256 public txStateGasLeft;

    FrameDesc[] private _frames;
    uint256 private _frameEpoch;
    mapping(uint256 epoch => mapping(uint256 frameIndex => FrameGas)) private _frameGas;

    uint256 private _claimEpoch;
    mapping(uint256 epoch => mapping(bytes32 claimId => bool)) private _claims;

    // -------------------------------------------------------------------------
    // Transaction-Scoped Approval State
    // -------------------------------------------------------------------------

    bool public senderApproved;
    address public payer;
    uint8 public lastApprovedScope;

    // -------------------------------------------------------------------------
    // Test Setup API
    // -------------------------------------------------------------------------

    /// @notice Configures transaction-scoped context and resets approval state for a fresh transaction.
    function setTxContext(address sender, bytes32 sigHash, uint256 currentFrameIndex) external {
        txSender = sender;
        txSigHash = sigHash;
        txCurrentFrameIndex = currentFrameIndex;
        senderApproved = false;
        payer = address(0);
        lastApprovedScope = 0;
    }

    /// @notice Advances or switches the active frame index within the current transaction without resetting approvals.
    function setCurrentFrameIndex(uint256 currentFrameIndex) external {
        txCurrentFrameIndex = currentFrameIndex;
    }

    /// @notice Configures optional transaction metadata exposed by `TXPARAM` (`0x01`, `0x03`, `0x04`, `0x07`, `0x0B`).
    function setTxMeta(
        uint64 nonce,
        uint256 maxPriorityFeePerGas,
        uint256 maxFee,
        uint256 blobCount,
        uint256 stateGasLeft
    ) external {
        txNonce = nonce;
        txMaxPriorityFeePerGas = maxPriorityFeePerGas;
        txMaxFee = maxFee;
        txBlobCount = blobCount;
        txStateGasLeft = stateGasLeft;
    }

    /// @notice Replaces the transaction's frame list and resets per-frame gas metadata.
    function setFrames(FrameDesc[] calldata frames) external {
        delete _frames;
        unchecked {
            ++_frameEpoch;
        }
        uint256 len = frames.length;
        for (uint256 i = 0; i < len; ++i) {
            _frames.push(frames[i]);
        }
    }

    /// @notice Configures optional per-frame gas limits and receipts (`FRAMEPARAM 0x01`, `0x09`, `0x0A`, `0x0B`).
    function setFrameGas(
        uint256 frameIndex,
        uint64 executionGasLimit,
        uint64 stateGasLimit,
        uint64 executionGasUsed,
        uint64 stateGasUsed
    ) external {
        if (frameIndex >= _frames.length) {
            revert FrameIndexOutOfBounds(frameIndex, _frames.length);
        }
        _frameGas[_frameEpoch][frameIndex] = FrameGas({
            executionGasLimit: executionGasLimit,
            stateGasLimit: stateGasLimit,
            executionGasUsed: executionGasUsed,
            stateGasUsed: stateGasUsed
        });
    }

    /// @notice Directly sets `senderApproved` for tests isolating a payment-only (`APPROVE_PAYMENT`) frame.
    function setSenderApproved(bool approved) external {
        senderApproved = approved;
    }

    /// @notice Resets `senderApproved`, `payer`, and `lastApprovedScope`.
    function resetApprovals() external {
        senderApproved = false;
        payer = address(0);
        lastApprovedScope = 0;
    }

    /// @notice Registers a verified proof claim `(verifier, key, msgHash)` in the active claim set.
    function addClaim(address verifier, bytes32 key, bytes32 msgHash) external {
        _claims[_claimEpoch][_claimId(verifier, key, msgHash)] = true;
    }

    /// @notice Clears all previously registered proof claims in O(1).
    function clearClaims() external {
        unchecked {
            ++_claimEpoch;
        }
    }

    // -------------------------------------------------------------------------
    // IFrameEnv Implementation
    // -------------------------------------------------------------------------

    /// @inheritdoc IFrameEnv
    function txParam(uint256 param) external view override returns (uint256) {
        if (param == FrameConstants.TXPARAM_TYPE) return FrameConstants.FRAME_TX_TYPE;
        if (param == FrameConstants.TXPARAM_NONCE) return txNonce;
        if (param == FrameConstants.TXPARAM_SENDER) return uint256(uint160(txSender));
        if (param == FrameConstants.TXPARAM_MAX_PRIORITY_FEE_PER_GAS) return txMaxPriorityFeePerGas;
        if (param == FrameConstants.TXPARAM_MAX_FEE) return txMaxFee;
        if (param == FrameConstants.TXPARAM_BLOB_COUNT) return txBlobCount;
        if (param == FrameConstants.TXPARAM_SIG_HASH) return uint256(txSigHash);
        if (param == FrameConstants.TXPARAM_FRAME_COUNT) return _frames.length;
        if (param == FrameConstants.TXPARAM_CURRENT_FRAME_INDEX) return txCurrentFrameIndex;
        if (param == FrameConstants.TXPARAM_STATE_GAS_LEFT) return txStateGasLeft;
        revert UnknownTxParam(param);
    }

    /// @inheritdoc IFrameEnv
    function frameParam(uint256 frameIndex, uint256 param) external view override returns (uint256) {
        if (frameIndex >= _frames.length) revert FrameIndexOutOfBounds(frameIndex, _frames.length);

        FrameDesc storage frame = _frames[frameIndex];

        if (param == FrameConstants.FRAMEPARAM_RESOLVED_TARGET) {
            address resolvedTarget = frame.target == address(0) ? txSender : frame.target;
            return uint256(uint160(resolvedTarget));
        }
        if (param == FrameConstants.FRAMEPARAM_EXECUTION_GAS_LIMIT) {
            return _frameGas[_frameEpoch][frameIndex].executionGasLimit;
        }
        if (param == FrameConstants.FRAMEPARAM_MODE) {
            return uint256(frame.mode);
        }
        if (param == FrameConstants.FRAMEPARAM_FLAGS) {
            return uint256(frame.flags);
        }
        if (param == FrameConstants.FRAMEPARAM_DATA_LENGTH) {
            return frame.dataLength;
        }
        if (param == FrameConstants.FRAMEPARAM_STATUS) {
            if (frameIndex >= txCurrentFrameIndex) revert FrameNotCompleted(frameIndex, txCurrentFrameIndex);
            return uint256(frame.status);
        }
        if (param == FrameConstants.FRAMEPARAM_ALLOWED_SCOPE) {
            return uint256(frame.flags & FrameConstants.APPROVE_SCOPE_MASK);
        }
        if (param == FrameConstants.FRAMEPARAM_ATOMIC_BATCH) {
            return uint256((frame.flags >> 2) & 0x01);
        }
        if (param == FrameConstants.FRAMEPARAM_VALUE) {
            return frame.value;
        }
        if (param == FrameConstants.FRAMEPARAM_STATE_GAS_LIMIT) {
            return _frameGas[_frameEpoch][frameIndex].stateGasLimit;
        }
        if (param == FrameConstants.FRAMEPARAM_EXECUTION_GAS_USED) {
            if (frameIndex >= txCurrentFrameIndex) revert FrameNotCompleted(frameIndex, txCurrentFrameIndex);
            return _frameGas[_frameEpoch][frameIndex].executionGasUsed;
        }
        if (param == FrameConstants.FRAMEPARAM_STATE_GAS_USED) {
            if (frameIndex >= txCurrentFrameIndex) revert FrameNotCompleted(frameIndex, txCurrentFrameIndex);
            return _frameGas[_frameEpoch][frameIndex].stateGasUsed;
        }
        revert UnknownFrameParam(param);
    }

    /// @inheritdoc IFrameEnv
    function hasClaim(address verifier, bytes32 key, bytes32 msgHash) external view override returns (bool) {
        return _claims[_claimEpoch][_claimId(verifier, key, msgHash)];
    }

    /// @inheritdoc IFrameEnv
    function approve(uint8 scope) external override {
        uint256 idx = txCurrentFrameIndex;
        if (idx >= _frames.length) revert FrameIndexOutOfBounds(idx, _frames.length);

        FrameDesc storage frame = _frames[idx];
        if (frame.mode == FrameConstants.FRAME_MODE_PROOF) revert ApproveInProofFrame();

        address resolvedTarget = frame.target == address(0) ? txSender : frame.target;
        if (msg.sender != resolvedTarget) revert CallerNotResolvedTarget(msg.sender, resolvedTarget);

        uint8 allowedScope = frame.flags & FrameConstants.APPROVE_SCOPE_MASK;
        if (scope == FrameConstants.APPROVE_NONE || (scope & ~allowedScope) != 0) {
            revert InvalidApprovalScope(scope, allowedScope);
        }

        bool approveExec = (scope & FrameConstants.APPROVE_EXECUTION) != 0;
        bool approvePay = (scope & FrameConstants.APPROVE_PAYMENT) != 0;

        if (approveExec) {
            if (senderApproved) revert AlreadySenderApproved();
            if (resolvedTarget != txSender) revert InvalidExecutionApprover(resolvedTarget, txSender);
        }
        if (approvePay) {
            if (payer != address(0)) revert AlreadyPayerApproved();
            // EIP-8141: APPROVE_PAYMENT (0x1) requires sender_approved == true;
            // APPROVE_EXECUTION_AND_PAYMENT (0x3) approves both atomically.
            if (!approveExec && !senderApproved) revert SenderNotApproved();
        }

        if (approveExec) {
            senderApproved = true;
        }
        if (approvePay) {
            payer = resolvedTarget;
        }
        lastApprovedScope = scope;
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _claimId(address verifier, bytes32 key, bytes32 msgHash) private pure returns (bytes32) {
        return keccak256(abi.encode(verifier, key, msgHash));
    }
}
