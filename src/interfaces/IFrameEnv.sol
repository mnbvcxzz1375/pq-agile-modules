// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

/// @title IFrameEnv
/// @notice Isolated interface abstracting the four EIP-8141 opcodes used by frame accounts and validators:
///         `TXPARAM (0xb0)`, `FRAMEPARAM (0xb3)`, `HASCLAIM (0xb4)`, and `APPROVE (0xaa)`.
/// @dev Backed by `FrameEnvReal.yul` on EIP-8141 networks (with `DELEGATECALL` for `approve`) and
///      by `MockFrameEnv` in Foundry tests (with standard `CALL` for `approve`).
interface IFrameEnv {
    /// @notice Reads a transaction-scoped parameter (`TXPARAM`, opcode `0xb0`).
    /// @param param One of `FrameConstants.TXPARAM_*`.
    function txParam(uint256 param) external view returns (uint256);

    /// @notice Reads a frame-scoped parameter (`FRAMEPARAM`, opcode `0xb3`).
    /// @param frameIndex Zero-based index into `tx.frames`.
    /// @param param One of `FrameConstants.FRAMEPARAM_*`.
    function frameParam(uint256 frameIndex, uint256 param) external view returns (uint256);

    /// @notice Checks whether a leading PROOF frame established claim `(verifier, key, msgHash)` (`HASCLAIM`, opcode `0xb4`).
    /// @dev Per EIP-8141, `msgHash` is matched as an exact 32-byte word; `bytes32(0)` does NOT alias `sig_hash`.
    function hasClaim(address verifier, bytes32 key, bytes32 msgHash) external view returns (bool);

    /// @notice Invokes EIP-8141 `APPROVE` (opcode `0xaa`) with the given scope bitmask (`0x1..0x3`).
    /// @dev On real EIP-8141 networks, callers MUST invoke this via `DELEGATECALL` so `ADDRESS == resolved_target`.
    function approve(uint8 scope) external;
}
