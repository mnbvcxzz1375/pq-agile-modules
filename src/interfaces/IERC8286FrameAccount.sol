// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {
    IERC7579Module,
    IERC7579AccountConfig,
    IERC7579ModuleConfig
} from "@openzeppelin/contracts/interfaces/draft-IERC7579.sol";

// Pinned to ERC-8286: ethereum/ERCs@30bfdf9cd3c6c31eb180dded09c2e162a2c248e2 (2026-09-13)

/// @title IFrameValidator
/// @notice ERC-8286 Frame Validator interface (ERC-7579 module type ID 11).
interface IFrameValidator is IERC7579Module {
    /// @notice Validates the active VERIFY frame and returns the authorized EIP-8141 approval mode.
    /// @dev Transaction context (`TXPARAM(0x08)`, `TXPARAM(0x0A)`, `FRAMEPARAM(frameIndex, 0x06)`, etc.)
    ///      MUST be obtained through EIP-8141 introspection rather than caller-supplied arguments.
    ///      MUST NOT modify state (invoked via STATICCALL). MUST return `APPROVE_NONE (0x0)` on failure.
    /// @param data Validator-specific calldata supplied by the account.
    /// @return approvalMode Bitmask in `0x0..0x3` representing the authorized EIP-8141 APPROVE scope.
    function validateFrame(bytes calldata data) external view returns (uint8 approvalMode);
}

/// @title IERC8286FrameAccount
/// @notice ERC-8286 Modular Frame Account interface extending ERC-7579 account and module configuration.
interface IERC8286FrameAccount is IERC7579AccountConfig, IERC7579ModuleConfig {
    /// @notice Validates the active VERIFY frame and applies approval via EIP-8141 `APPROVE`.
    /// @param data Validator selection and validator-specific calldata.
    /// @return approvalMode The approval mode granted (also applied via `APPROVE`).
    function verify(bytes calldata data) external returns (uint8 approvalMode);

    /// @notice Returns whether the account supports granting the given approval mode (`0x0..0x3`).
    /// @param approvalMode EIP-8141 approval scope bitmask.
    function supportsApprovalMode(uint8 approvalMode) external view returns (bool);

    /// @notice Returns the account's execution route: `0x00` (protocol-dispatched) or `0x01` (contract-dispatched).
    function executionRoute() external view returns (uint8);
}
