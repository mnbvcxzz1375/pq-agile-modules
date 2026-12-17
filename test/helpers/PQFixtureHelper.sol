// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Vm} from "forge-std/Vm.sol";

/// @title PQFixtureHelper
/// @notice Zero-FFI Foundry helper for deploying ZKNox's Keccak-f[1600] runtime helper and loading
///         committed NIST FIPS 204 (ML-DSA-44) and FIPS 205 (SLH-DSA-SHA2-128s) JSON test vectors.
library PQFixtureHelper {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @notice Expected runtime bytecode hash of ZKNox `lib/ethdilithium/test/f1600_170.hex` (23,299 bytes).
    bytes32 internal constant F1600_CODEHASH = 0xc81c32521076a8d972e911488f29316721043e88b33e02914caae8432b89c20b;

    string internal constant F1600_HEX_PATH = "./lib/ethdilithium/test/f1600_170.hex";
    string internal constant MLDSA44_FIXTURE_PATH = "./test/fixtures/mldsa44_vectors.json";
    string internal constant SLHDSA128S_FIXTURE_PATH = "./test/fixtures/slhdsa128s_vectors.json";

    error F1600DeployFailed();
    error F1600CodehashMismatch(bytes32 actual, bytes32 expected);
    error ZknoxDeployFailed();
    error SlhDsaDeployFailed();

    struct MlDsaKey {
        bytes expandedPk;
        bytes32 pkHash;
    }

    struct MlDsaVector {
        string keyName;
        bytes expandedPk;
        bytes32 pkHash;
        bytes32 digest;
        bytes signature;
    }

    struct SlhDsaVector {
        string keyName;
        bytes pk;
        bytes32 digest;
        bytes signature;
    }

    /// @notice Deploys ZKNox's Keccak-f[1600] helper from disk via `vm.readFile` (no FFI) and
    ///         verifies its runtime `codehash` matches `F1600_CODEHASH`.
    function deployF1600Helper() internal returns (address helper) {
        string memory hexRuntime = VM.readFile(F1600_HEX_PATH);
        bytes memory runtime = VM.parseBytes(hexRuntime);
        // 11-byte initcode: PUSH2 len | DUP1 | PUSH2 0x000b | PUSH0 | CODECOPY | PUSH0 | RETURN
        bytes memory initCode = abi.encodePacked(hex"61", uint16(runtime.length), hex"8061000b5f395ff3", runtime);
        assembly ("memory-safe") {
            helper := create(0, add(initCode, 32), mload(initCode))
        }
        if (helper == address(0)) revert F1600DeployFailed();
        bytes32 actualHash = helper.codehash;
        if (actualHash != F1600_CODEHASH) revert F1600CodehashMismatch(actualHash, F1600_CODEHASH);
    }

    /// @notice Deploys ZKNox's `ZKNOX_dilithium` from its isolated `pq_verifiers` (`optimizer_runs = 1_000_000`)
    ///         artifact so test suites stay on the default `optimizer_runs = 200` profile.
    function deployZknoxDilithium(address f1600Helper) internal returns (address verifier) {
        bytes memory creationCode = VM.getCode("ZKNOX_dilithium.sol:ZKNOX_dilithium");
        bytes memory initCode = abi.encodePacked(creationCode, abi.encode(f1600Helper));
        assembly ("memory-safe") {
            verifier := create(0, add(initCode, 32), mload(initCode))
        }
        if (verifier == address(0) || verifier.code.length == 0) revert ZknoxDeployFailed();
    }

    /// @notice Deploys Skale's `SLHDSAVerifier` from its isolated `pq_verifiers` (`optimizer_runs = 1_000_000`)
    ///         artifact so test suites stay on the default `optimizer_runs = 200` profile.
    function deploySlhDsaVerifier() internal returns (address verifier) {
        bytes memory initCode = VM.getCode("SLHDSAVerifier.sol:SLHDSAVerifier");
        assembly ("memory-safe") {
            verifier := create(0, add(initCode, 32), mload(initCode))
        }
        if (verifier == address(0) || verifier.code.length == 0) revert SlhDsaDeployFailed();
    }

    /// @notice Loads a named ML-DSA-44 expanded public key and its `keccak256` commitment from fixtures.
    function loadMlDsaKey(string memory keyName) internal view returns (MlDsaKey memory key) {
        string memory json = VM.readFile(MLDSA44_FIXTURE_PATH);
        string memory keyPrefix = string.concat(".keys.", keyName);
        key.expandedPk = VM.parseJsonBytes(json, string.concat(keyPrefix, ".expandedPk"));
        key.pkHash = VM.parseJsonBytes32(json, string.concat(keyPrefix, ".pkHash"));
    }

    /// @notice Loads a named SLH-DSA-SHA2-128s 32-byte public key from fixtures.
    function loadSlhDsaKey(string memory keyName) internal view returns (bytes memory pk) {
        string memory json = VM.readFile(SLHDSA128S_FIXTURE_PATH);
        pk = VM.parseJsonBytes(json, string.concat(".keys.", keyName, ".pk"));
    }

    /// @notice Loads a named NIST FIPS 204 ML-DSA-44 signature vector together with its expanded public key.
    function loadMlDsaVector(string memory name) internal view returns (MlDsaVector memory vec) {
        string memory json = VM.readFile(MLDSA44_FIXTURE_PATH);
        string memory vecPrefix = string.concat(".vectors.", name);
        string memory keyName = VM.parseJsonString(json, string.concat(vecPrefix, ".key"));
        string memory keyPrefix = string.concat(".keys.", keyName);

        vec.keyName = keyName;
        vec.expandedPk = VM.parseJsonBytes(json, string.concat(keyPrefix, ".expandedPk"));
        vec.pkHash = VM.parseJsonBytes32(json, string.concat(keyPrefix, ".pkHash"));
        vec.digest = VM.parseJsonBytes32(json, string.concat(vecPrefix, ".digest"));
        vec.signature = VM.parseJsonBytes(json, string.concat(vecPrefix, ".signature"));
    }

    /// @notice Loads a named NIST FIPS 205 SLH-DSA-SHA2-128s signature vector together with its public key.
    function loadSlhDsaVector(string memory name) internal view returns (SlhDsaVector memory vec) {
        string memory json = VM.readFile(SLHDSA128S_FIXTURE_PATH);
        string memory vecPrefix = string.concat(".vectors.", name);
        string memory keyName = VM.parseJsonString(json, string.concat(vecPrefix, ".key"));
        string memory keyPrefix = string.concat(".keys.", keyName);

        vec.keyName = keyName;
        vec.pk = VM.parseJsonBytes(json, string.concat(keyPrefix, ".pk"));
        vec.digest = VM.parseJsonBytes32(json, string.concat(vecPrefix, ".digest"));
        vec.signature = VM.parseJsonBytes(json, string.concat(vecPrefix, ".signature"));
    }
}
