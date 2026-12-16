// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// Pinned upstream specification commits:
// - EIP-8141: ethereum/EIPs@2a8d5a46622e01fe04eb602965c33fdd1cc6d57f (2026-12-11)
// - ERC-8286: ethereum/ERCs@30bfdf9cd3c6c31eb180dded09c2e162a2c248e2 (2026-09-13)

/// @title FrameConstants
/// @notice Protocol constants for EIP-8141 (Frame Transactions) and ERC-8286 (Modular Accounts for Frame Transactions).
library FrameConstants {
    // -------------------------------------------------------------------------
    // EIP-8141 Core Transaction & Protocol Verifier Constants
    // -------------------------------------------------------------------------

    /// @dev EIP-2718 transaction type for frame transactions.
    uint8 internal constant FRAME_TX_TYPE = 0x06;

    /// @dev Maximum number of frames permitted in a single frame transaction.
    uint256 internal constant MAX_FRAMES = 64;

    /// @dev Protocol caller address for DEFAULT, VERIFY, and PROOF frames.
    ///      Note: Per ERC-8286, `msg.sender == ENTRY_POINT` alone carries NO authorization.
    address internal constant ENTRY_POINT = address(0xaa);

    /// @dev Provisional devnet address of the enshrined secp256k1 protocol verifier.
    address internal constant SECP256K1_VERIFIER = address(0x81a1);

    /// @dev Provisional devnet address of the enshrined leanSPHINCS protocol verifier.
    address internal constant LEANSPHINCS_VERIFIER = address(0x81a3);

    // -------------------------------------------------------------------------
    // EIP-8141 Frame Modes
    // -------------------------------------------------------------------------

    uint8 internal constant FRAME_MODE_DEFAULT = 0;
    uint8 internal constant FRAME_MODE_VERIFY = 1;
    uint8 internal constant FRAME_MODE_SENDER = 2;
    uint8 internal constant FRAME_MODE_PROOF = 3;

    // -------------------------------------------------------------------------
    // EIP-8141 / ERC-8286 Approval Scopes & Frame Flags
    // -------------------------------------------------------------------------

    uint8 internal constant APPROVE_NONE = 0x0;
    uint8 internal constant APPROVE_PAYMENT = 0x1;
    uint8 internal constant APPROVE_EXECUTION = 0x2;
    uint8 internal constant APPROVE_EXECUTION_AND_PAYMENT = 0x3;
    uint8 internal constant APPROVE_SCOPE_MASK = 0x3;

    /// @dev Bit 2 of `frame.flags`: indicates frame belongs to an atomic batch with the following frame.
    uint8 internal constant ATOMIC_BATCH_FLAG = 0x4;

    // -------------------------------------------------------------------------
    // ERC-8286 Module Type, Execution Routes & SENDER Frame Execution Modes
    // -------------------------------------------------------------------------

    /// @dev ERC-7579 module type ID assigned to ERC-8286 EIP-8141 Frame Validators.
    uint256 internal constant MODULE_TYPE_FRAME_VALIDATOR = 11;

    /// @dev SENDER frames call their targets directly with `caller = tx.sender`.
    uint8 internal constant EXECUTION_ROUTE_PROTOCOL = 0x00;

    /// @dev Every SENDER frame targets the account itself, which dispatches via ERC-7579 `execute`.
    uint8 internal constant EXECUTION_ROUTE_CONTRACT = 0x01;

    /// @dev ERC-8286 SENDER frame execution modes encoded per ERC-7579 layout
    ///      (byte 0 = `callType`, byte 1 = `execType`, remaining bytes zero; left-aligned in `bytes32`).
    bytes32 internal constant FRAME_MODE_SINGLE = bytes32(bytes2(0x0201));
    bytes32 internal constant FRAME_MODE_SINGLE_ATOMIC = bytes32(bytes2(0x0200));
    bytes32 internal constant FRAME_MODE_BATCH = bytes32(bytes2(0x0301));
    bytes32 internal constant FRAME_MODE_BATCH_ATOMIC = bytes32(bytes2(0x0300));

    // -------------------------------------------------------------------------
    // EIP-8141 TXPARAM (0xb0) Parameter IDs
    // Note: 0x05 and 0x06 are unassigned/undefined in EIP-8141@2a8d5a46622e.
    // -------------------------------------------------------------------------

    uint256 internal constant TXPARAM_TYPE = 0x00;
    uint256 internal constant TXPARAM_NONCE = 0x01;
    uint256 internal constant TXPARAM_SENDER = 0x02;
    uint256 internal constant TXPARAM_MAX_PRIORITY_FEE_PER_GAS = 0x03;
    uint256 internal constant TXPARAM_MAX_FEE = 0x04;
    uint256 internal constant TXPARAM_BLOB_COUNT = 0x07;
    uint256 internal constant TXPARAM_SIG_HASH = 0x08;
    uint256 internal constant TXPARAM_FRAME_COUNT = 0x09;
    uint256 internal constant TXPARAM_CURRENT_FRAME_INDEX = 0x0A;
    uint256 internal constant TXPARAM_STATE_GAS_LEFT = 0x0B;

    // -------------------------------------------------------------------------
    // EIP-8141 FRAMEPARAM (0xb3) Parameter IDs
    // -------------------------------------------------------------------------

    uint256 internal constant FRAMEPARAM_RESOLVED_TARGET = 0x00;
    uint256 internal constant FRAMEPARAM_EXECUTION_GAS_LIMIT = 0x01;
    uint256 internal constant FRAMEPARAM_MODE = 0x02;
    uint256 internal constant FRAMEPARAM_FLAGS = 0x03;
    uint256 internal constant FRAMEPARAM_DATA_LENGTH = 0x04;
    uint256 internal constant FRAMEPARAM_STATUS = 0x05;
    uint256 internal constant FRAMEPARAM_ALLOWED_SCOPE = 0x06;
    uint256 internal constant FRAMEPARAM_ATOMIC_BATCH = 0x07;
    uint256 internal constant FRAMEPARAM_VALUE = 0x08;
    uint256 internal constant FRAMEPARAM_STATE_GAS_LIMIT = 0x09;
    uint256 internal constant FRAMEPARAM_EXECUTION_GAS_USED = 0x0A;
    uint256 internal constant FRAMEPARAM_STATE_GAS_USED = 0x0B;
}
