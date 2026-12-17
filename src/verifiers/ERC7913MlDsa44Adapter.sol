// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";

/// @title ERC7913MlDsa44Adapter
/// @notice Non-reverting ERC-7913 signature verifier adapter for NIST FIPS 204 ML-DSA-44 backed by
///         ZKNox's stateless `ZKNOX_dilithium` verifier (pure mode, empty context).
/// @dev Uses a commitment-based ERC-7913 key layout so accounts store only a 32-byte key hash:
///      - `key` (32 bytes): `keccak256(expandedPk)` (validated & computed via `computeKeyCommitment`)
///      - `signature` (23,636 bytes): `expandedPk (21,216 B) || rawSig (2,420 B)`
///
///      Enforces canonical expanded-key encoding in both `computeKeyCommitment` and `verify`: exact
///      21,216-byte shape (20 polynomial length headers of `32`, `tr` length header of `64`) AND
///      every packed 32-bit coefficient in `A_hat` and `t1` strictly `< q = 8,380,417` (`0x007fe001`),
///      preventing permissionless `coeff + k*q` ERC-7913 key aliasing across commitments.
///
///      Enforces security rules S9 (never reverts on malformed inputs, non-canonical keys, or inner
///      verifier reverts such as `BadPubKeyBlob()` / `BadHelper()`) and S10 (strictly `STATICCALL`,
///      never `DELEGATECALL`). Deployers must verify that `DILITHIUM_VERIFIER` points to an immutable
///      `ZKNOX_dilithium` ML-DSA-44 instance.
contract ERC7913MlDsa44Adapter is IERC7913SignatureVerifier {
    /// @dev Thrown at construction if the underlying verifier address is zero, codeless, or an
    ///      EIP-7702 delegation designator (`0xef0100 || delegate`).
    error InvalidVerifier(address verifier);

    /// @dev Thrown by `computeKeyCommitment` if an expanded public key has an invalid shape or any
    ///      packed 32-bit coefficient `>= q = 8,380,417`.
    error InvalidExpandedPubKey();

    /// @notice Expected byte length of the ERC-7913 key commitment (`keccak256(expandedPk)`).
    uint256 public constant PK_HASH_LEN = 32;

    /// @notice Number of packed polynomials in ZKNox's flat ML-DSA-44 key (`16` of `A_hat` + `4` of `t1`).
    uint256 internal constant KEY_POLYS = 20;

    /// @notice Byte length of each flat polynomial entry (`32`-byte length header + `32 * 32`-byte words).
    uint256 internal constant POLY_BYTES = 1056;

    /// @notice Byte length of ZKNox's flat expanded ML-DSA-44 public key (`20 * 1056 + 96`).
    uint256 public constant EXPANDED_PK_LEN = KEY_POLYS * POLY_BYTES + 96;

    /// @notice Byte length of a NIST FIPS 204 ML-DSA-44 signature (`c~ || z || h`).
    uint256 public constant RAW_SIG_LEN = 2420;

    /// @notice Total byte length of the ERC-7913 signature envelope (`expandedPk || rawSig`).
    uint256 public constant SIGNATURE_LEN = EXPANDED_PK_LEN + RAW_SIG_LEN;

    /// @dev ERC-7913 failure sentinel returned whenever verification fails.
    bytes4 internal constant INVALID_SIGNATURE = 0xffffffff;

    // SWAR constants checking 8 packed 32-bit lanes < q = 8,380,417 = 0x007fe001 = 0x00800000 - 0x00001fff.
    // A 32-bit unsigned lane `f` satisfies `f < q` iff `(f & 0xff800000) == 0` and `((f + 0x00001fff) & 0x00800000) == 0`.
    uint256 internal constant _LANE_HI_MASK = 0xff800000ff800000ff800000ff800000ff800000ff800000ff800000ff800000;
    uint256 internal constant _LANE_Q_SLACK = 0x00001fff00001fff00001fff00001fff00001fff00001fff00001fff00001fff;
    uint256 internal constant _LANE_OV_BIT = 0x0080000000800000008000000080000000800000008000000080000000800000;

    /// @notice Immutable address of the underlying ZKNox `ZKNOX_dilithium` verifier contract.
    address public immutable DILITHIUM_VERIFIER;

    /// @param dilithiumVerifier_ Address of a deployed, non-EIP-7702 `ZKNOX_dilithium` contract.
    constructor(address dilithiumVerifier_) {
        if (dilithiumVerifier_ == address(0) || dilithiumVerifier_.code.length == 0 || _isEip7702(dilithiumVerifier_)) {
            revert InvalidVerifier(dilithiumVerifier_);
        }
        DILITHIUM_VERIFIER = dilithiumVerifier_;
    }

    /// @notice Validates canonical shape and `< q` coefficient bounds of a 21,216-byte flat expanded
    ///         ML-DSA-44 public key and returns its canonical 32-byte ERC-7913 key commitment.
    /// @dev Reverts with `InvalidExpandedPubKey()` if `expandedPk` has an invalid shape or any lane `>= q`.
    function computeKeyCommitment(bytes calldata expandedPk) external pure returns (bytes32) {
        if (!_isCanonicalPubKeyCalldata(expandedPk)) revert InvalidExpandedPubKey();
        return keccak256(expandedPk);
    }

    /// @inheritdoc IERC7913SignatureVerifier
    /// @dev Never reverts on malformed inputs, non-canonical keys, commitment mismatches, or inner verifier reverts (S9).
    ///      Delegates verification strictly via bounded 32-byte `STATICCALL` (S10).
    ///      Note: Under EIP-150 (63/64 rule), if the caller supplies insufficient gas for the inner ML-DSA-44
    ///      verification (~750k gas), the inner `STATICCALL` runs out of gas and this function fails closed by
    ///      returning `0xffffffff` rather than reverting; callers should provision sufficient gas (e.g. >= 1M gas).
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        if (key.length != PK_HASH_LEN || signature.length != SIGNATURE_LEN) {
            return INVALID_SIGNATURE;
        }

        bytes calldata expandedPk = signature[:EXPANDED_PK_LEN];
        // casting to 'bytes32' is safe because `key.length == PK_HASH_LEN` (32 bytes) is enforced above.
        // forge-lint: disable-next-line(unsafe-typecast)
        if (keccak256(expandedPk) != bytes32(key)) {
            return INVALID_SIGNATURE;
        }

        if (!_isCanonicalPubKeyCalldata(expandedPk)) {
            return INVALID_SIGNATURE;
        }

        bytes calldata rawSig = signature[EXPANDED_PK_LEN:];
        bytes memory callData = abi.encodeCall(IERC7913SignatureVerifier.verify, (expandedPk, hash, rawSig));
        address verifier = DILITHIUM_VERIFIER;
        bool ok;
        bytes32 word;
        assembly ("memory-safe") {
            ok := staticcall(gas(), verifier, add(callData, 32), mload(callData), 0x00, 0x20)
            ok := and(ok, eq(returndatasize(), 32))
            word := mload(0x00)
        }

        // Require exact 32-byte canonical bytes4 encoding with zero trailing padding (S9).
        if (ok && word == bytes32(IERC7913SignatureVerifier.verify.selector)) {
            return IERC7913SignatureVerifier.verify.selector;
        }

        return INVALID_SIGNATURE;
    }

    /// @dev Checks exact flat-key shape (length == EXPANDED_PK_LEN, 20 polynomial length headers of 32,
    ///      `tr` length header of 64) AND canonical `< q` bounds on all 5,120 packed 32-bit coefficients
    ///      (640 words across `A_hat` and `t1`), preventing `coeff + k*q` key aliasing.
    function _isCanonicalPubKeyCalldata(bytes calldata key) internal pure returns (bool ok) {
        if (key.length != EXPANDED_PK_LEN) {
            return false;
        }
        assembly ("memory-safe") {
            let p := key.offset
            let bad := 0
            for { let f := 0 } lt(f, KEY_POLYS) { f := add(f, 1) } {
                // Polynomial length header must equal 32.
                bad := or(bad, xor(calldataload(p), 32))

                // Check all 32 packed words (256 coefficients).
                // Keeping a single occurrence of each 32-byte SWAR mask avoids solc emitting
                // data-section CODECOPY loads inside the loop under `optimizer_runs = 200`.
                let wPtr := add(p, 32)
                let wEnd := add(p, POLY_BYTES)
                for {} lt(wPtr, wEnd) { wPtr := add(wPtr, 32) } {
                    let w := calldataload(wPtr)
                    bad := or(bad, or(and(w, _LANE_HI_MASK), and(add(w, _LANE_Q_SLACK), _LANE_OV_BIT)))
                }
                p := wEnd
            }
            // `tr` length header must equal 64 (the 64-byte SHAKE256 digest itself is opaque).
            bad := or(bad, xor(calldataload(p), 64))
            ok := iszero(bad)
        }
    }

    /// @dev Returns true if `target` carries an EIP-7702 delegation designator (`0xef0100 || 20-byte address`).
    function _isEip7702(address target) internal view returns (bool delegated) {
        if (target.code.length != 23) {
            return false;
        }
        assembly ("memory-safe") {
            extcodecopy(target, 0x00, 0, 3)
            delegated := eq(shr(232, mload(0x00)), 0xef0100)
        }
    }
}
