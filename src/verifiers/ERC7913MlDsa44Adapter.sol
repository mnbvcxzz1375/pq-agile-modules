// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";

/// @title ERC7913MlDsa44Adapter
/// @notice Non-reverting ERC-7913 signature verifier adapter for NIST FIPS 204 ML-DSA-44 backed by
///         ZKNox's stateless `ZKNOX_dilithium` verifier (pure mode, empty context).
/// @dev Uses a commitment-based ERC-7913 key layout so accounts store only a 32-byte key hash:
///      - `key` (32 bytes): `keccak256(expandedPk)`
///      - `signature` (23,636 bytes): `expandedPk (21,216 B) || rawSig (2,420 B)`
///      Enforces security rules S9 (never reverts on malformed inputs or inner verifier reverts such as
///      `BadPubKeyBlob()`) and S10 (strictly `STATICCALL`, never `DELEGATECALL`).
contract ERC7913MlDsa44Adapter is IERC7913SignatureVerifier {
    /// @dev Thrown at construction if the underlying verifier address is zero or has no deployed code.
    error InvalidVerifier(address verifier);

    /// @notice Expected byte length of the ERC-7913 key commitment (`keccak256(expandedPk)`).
    uint256 public constant PK_HASH_LEN = 32;

    /// @notice Byte length of ZKNox's flat expanded ML-DSA-44 public key (`20 * 1056 + 96`).
    uint256 public constant EXPANDED_PK_LEN = 21216;

    /// @notice Byte length of a NIST FIPS 204 ML-DSA-44 signature (`c~ || z || h`).
    uint256 public constant RAW_SIG_LEN = 2420;

    /// @notice Total byte length of the ERC-7913 signature envelope (`expandedPk || rawSig`).
    uint256 public constant SIGNATURE_LEN = EXPANDED_PK_LEN + RAW_SIG_LEN;

    /// @dev ERC-7913 failure sentinel returned whenever verification fails.
    bytes4 internal constant INVALID_SIGNATURE = 0xffffffff;

    /// @notice Immutable address of the underlying ZKNox `ZKNOX_dilithium` verifier contract.
    address public immutable DILITHIUM_VERIFIER;

    /// @param dilithiumVerifier_ Address of a deployed `ZKNOX_dilithium` contract.
    constructor(address dilithiumVerifier_) {
        if (dilithiumVerifier_ == address(0) || dilithiumVerifier_.code.length == 0) {
            revert InvalidVerifier(dilithiumVerifier_);
        }
        DILITHIUM_VERIFIER = dilithiumVerifier_;
    }

    /// @inheritdoc IERC7913SignatureVerifier
    /// @dev Never reverts on malformed inputs, commitment mismatches, or inner verifier reverts (S9).
    ///      Delegates verification strictly via low-level `STATICCALL` (S10).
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
}
