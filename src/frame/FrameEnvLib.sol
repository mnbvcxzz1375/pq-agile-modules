// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IFrameEnv} from "../interfaces/IFrameEnv.sol";

/// @title FrameEnvLib
/// @notice Internal call wrappers around `IFrameEnv` isolating all EIP-8141 opcode interactions in one place.
/// @dev Read-only introspection (`txParam`, `frameParam`, `hasClaim`) always uses `STATICCALL`.
///      `approve` supports two dispatch modes:
///      - `useDelegate == false`: standard `CALL` for Foundry's stateful `MockFrameEnv`, preserving `MockFrameEnv`
///        storage while passing the calling account as `msg.sender` (mirroring `ADDRESS == resolved_target`).
///      - `useDelegate == true`: `DELEGATECALL` for Hegotá's stateless `FrameEnvReal.yul`, ensuring
///        `ADDRESS == resolved_target` holds when opcode `0xaa` (`APPROVE`) executes.
library FrameEnvLib {
    /// @dev Thrown when `approve` is invoked with `useDelegate == true` against an address containing no code.
    error FrameEnvNoCode(address env);

    /// @notice Reads a transaction-scoped parameter via `STATICCALL` to `env`.
    function txParam(address env, uint256 param) internal view returns (uint256) {
        return IFrameEnv(env).txParam(param);
    }

    /// @notice Reads a frame-scoped parameter via `STATICCALL` to `env`.
    function frameParam(address env, uint256 frameIndex, uint256 param) internal view returns (uint256) {
        // Read-only EIP-8141 FRAMEPARAM opcode wrapper; callers iterate over protocol-bounded frames (<= MAX_FRAMES).
        // forge-lint: disable-next-line(calls-loop)
        return IFrameEnv(env).frameParam(frameIndex, param);
    }

    /// @notice Queries an EIP-8141 proof claim via `STATICCALL` to `env`.
    function hasClaim(address env, address verifier, bytes32 key, bytes32 msgHash) internal view returns (bool) {
        // Read-only EIP-8141 HASCLAIM opcode wrapper; callers iterate over bounded validator slots (<= MAX_SLOTS).
        // forge-lint: disable-next-line(calls-loop)
        return IFrameEnv(env).hasClaim(verifier, key, msgHash);
    }

    /// @notice Applies an EIP-8141 approval scope via `CALL` (`MockFrameEnv`) or `DELEGATECALL` (`FrameEnvReal.yul`).
    function approve(address env, bool useDelegate, uint8 scope) internal {
        if (!useDelegate) {
            IFrameEnv(env).approve(scope);
            return;
        }

        if (env.code.length == 0) revert FrameEnvNoCode(env);

        // Callers MUST pass an immutable, audited FrameEnvReal.yul address here.
        // EIP-8141 requires ADDRESS == resolved_target for APPROVE (0xaa), so DELEGATECALL is mandatory.
        // forge-lint: disable-next-line(controlled-delegatecall)
        (bool ok, bytes memory ret) = env.delegatecall(abi.encodeCall(IFrameEnv.approve, (scope)));
        if (!ok) {
            assembly ("memory-safe") {
                revert(add(ret, 32), mload(ret))
            }
        }
    }
}
