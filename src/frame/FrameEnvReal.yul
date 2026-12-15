// SPDX-License-Identifier: MIT
//
// FrameEnvReal.yul — Stateless Yul adapter exposing EIP-8141 opcodes via `IFrameEnv` ABI.
//
// Pinned specification:
//   EIP-8141: ethereum/EIPs@2a8d5a46622e01fe04eb602965c33fdd1cc6d57f (2026-12-11)
//
// Standalone compilation (solc 0.8.30):
//   solc --strict-assembly --evm-version osaka --optimize --bin --asm src/frame/FrameEnvReal.yul
//
// Yul `verbatim_Ni_Mo(bytecode, a1, ..., aN)` argument order (verified via `solc 0.8.30 --asm`):
//   Yul evaluates operands right-to-left, so `a1` is at stack `top - 0`, `a2` at `top - 1`,
//   and `a3` at `top - 2` when the verbatim opcode executes.
//
// Opcode stack layouts (EIP-8141@2a8d5a46622e):
//   - TXPARAM    (0xb0): [top-0 = param]                             -> [value]
//   - FRAMEPARAM (0xb3): [top-0 = frameIndex, top-1 = param]         -> [value]
//   - HASCLAIM   (0xb4): [top-0 = verifier, top-1 = key, top-2 = msg] -> [0 or 1]
//   - APPROVE    (0xaa): [top-0 = offset, top-1 = length, top-2 = scope] -> exits call frame like RETURN
//
// Dispatch selectors (`IFrameEnv`):
//   - 0x16525c7f : txParam(uint256)
//   - 0xff846610 : frameParam(uint256,uint256)
//   - 0xc371ae11 : hasClaim(address,bytes32,bytes32)
//   - 0xfca0025d : approve(uint8)  [MUST be invoked via DELEGATECALL; direct calls to FrameEnvReal revert]

object "FrameEnvReal" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        setimmutable(0, "self", address())
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            if lt(calldatasize(), 4) { revert(0, 0) }
            let selector := shr(224, calldataload(0))

            switch selector
            case 0x16525c7f {
                // txParam(uint256 param) -> uint256
                if iszero(eq(calldatasize(), 36)) { revert(0, 0) }
                let param := calldataload(4)
                let val := verbatim_1i_1o(hex"b0", param)
                mstore(0, val)
                return(0, 32)
            }
            case 0xff846610 {
                // frameParam(uint256 frameIndex, uint256 param) -> uint256
                if iszero(eq(calldatasize(), 68)) { revert(0, 0) }
                let frameIndex := calldataload(4)
                let param := calldataload(36)
                let val := verbatim_2i_1o(hex"b3", frameIndex, param)
                mstore(0, val)
                return(0, 32)
            }
            case 0xc371ae11 {
                // hasClaim(address verifier, bytes32 key, bytes32 msgHash) -> bool
                if iszero(eq(calldatasize(), 100)) { revert(0, 0) }
                let verifier := calldataload(4)
                if shr(160, verifier) { revert(0, 0) }
                let key := calldataload(36)
                let msgHash := calldataload(68)
                let ok := verbatim_3i_1o(hex"b4", verifier, key, msgHash)
                mstore(0, ok)
                return(0, 32)
            }
            case 0xfca0025d {
                // approve(uint8 scope)
                // Must be invoked via DELEGATECALL from resolved_target so ADDRESS == resolved_target.
                // Direct calls to FrameEnvReal always revert to prevent unauthorized APPROVE on self.
                if eq(address(), loadimmutable("self")) { revert(0, 0) }
                if iszero(eq(calldatasize(), 36)) { revert(0, 0) }
                let scope := calldataload(4)
                if shr(8, scope) { revert(0, 0) }
                verbatim_3i_0o(hex"aa", 0, 0, scope)
            }
            default {
                revert(0, 0)
            }
        }
    }
}
