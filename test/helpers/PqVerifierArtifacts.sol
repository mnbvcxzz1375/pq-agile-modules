// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

// Compilation anchor ensuring pure-Solidity post-quantum verifiers (`ZKNOX_dilithium` and
// `SLHDSAVerifier`) are compiled under the isolated `pq_verifiers` compiler profile
// (`optimizer_runs = 1_000_000`) without pulling `src/` modules or test suites out of
// the default `optimizer_runs = 200` profile.
import {ZKNOX_dilithium} from "ethdilithium/ZKNOX_dilithium.sol";
import {SLHDSAVerifier} from "slhdsa-solidity/SLHDSAVerifier.sol";

/// @dev Anchor contract referencing both heavy PQ verifiers so Foundry emits their artifacts.
abstract contract PqVerifierArtifacts {
    function _artifactAnchor() internal pure returns (bytes memory, bytes memory) {
        return (type(ZKNOX_dilithium).creationCode, type(SLHDSAVerifier).creationCode);
    }
}
