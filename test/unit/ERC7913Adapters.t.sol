// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test, console2} from "forge-std/Test.sol";
import {IERC7913SignatureVerifier} from "@openzeppelin/contracts/interfaces/IERC7913.sol";
import {SignatureChecker} from "@openzeppelin/contracts/utils/cryptography/SignatureChecker.sol";
import {ISigVerifier} from "InterfaceVerifier/IVerifier.sol";
import {ERC7913MlDsa44Adapter} from "../../src/verifiers/ERC7913MlDsa44Adapter.sol";
import {ERC7913SlhDsa128sAdapter} from "../../src/verifiers/ERC7913SlhDsa128sAdapter.sol";
import {PQFixtureHelper} from "../helpers/PQFixtureHelper.sol";

/// @dev Configurable mock verifier returning arbitrary raw bytes, reverting/panicking, or attempting SSTORE (S9/S10).
contract MockRawReturnVerifier {
    enum Mode {
        RETURN_RAW,
        REVERT_CUSTOM,
        PANIC_DIV_ZERO,
        ATTEMPT_SSTORE
    }

    error MockBoom();

    Mode public mode;
    bytes public rawReturn;
    uint256 public sstoreProbe;

    function setReturnRaw(bytes calldata data) external {
        mode = Mode.RETURN_RAW;
        rawReturn = data;
    }

    function setRevertCustom() external {
        mode = Mode.REVERT_CUSTOM;
    }

    function setPanicDivZero() external {
        mode = Mode.PANIC_DIV_ZERO;
    }

    function setAttemptSstore(bytes calldata data) external {
        mode = Mode.ATTEMPT_SSTORE;
        rawReturn = data;
    }

    fallback() external {
        if (mode == Mode.REVERT_CUSTOM) {
            revert MockBoom();
        }
        if (mode == Mode.PANIC_DIV_ZERO) {
            uint256 zero = 0;
            uint256 x = 1 / zero;
            assembly ("memory-safe") {
                mstore(0, x)
                return(0, 32)
            }
        }
        if (mode == Mode.ATTEMPT_SSTORE) {
            ++sstoreProbe;
        }
        bytes memory out = rawReturn;
        assembly ("memory-safe") {
            return(add(out, 32), mload(out))
        }
    }
}

interface IZknoxDilithium is ISigVerifier {
    function f1600Helper() external view returns (address);
}

contract ERC7913AdaptersTest is Test {
    bytes4 internal constant MAGIC = IERC7913SignatureVerifier.verify.selector;
    bytes4 internal constant INVALID = bytes4(0xffffffff);
    bytes4 internal constant BAD_PUBKEY_BLOB_SELECTOR = bytes4(keccak256("BadPubKeyBlob()"));

    bytes32 internal constant UNIT_DIGEST_1 = keccak256("pq-agile-unit-digest-1");
    bytes32 internal constant UNIT_DIGEST_2 = keccak256("pq-agile-unit-digest-2");

    address internal f1600Helper;
    IZknoxDilithium internal dilithium;
    ERC7913MlDsa44Adapter internal mlDsaAdapter;

    address internal slhVerifier;
    ERC7913SlhDsa128sAdapter internal slhAdapter;

    // Cached unit vectors so fuzz tests avoid re-parsing JSON on every run.
    PQFixtureHelper.MlDsaVector internal cachedMlVec1;
    PQFixtureHelper.SlhDsaVector internal cachedSlhVec1;

    function setUp() public {
        f1600Helper = PQFixtureHelper.deployF1600Helper();
        dilithium = IZknoxDilithium(PQFixtureHelper.deployZknoxDilithium(f1600Helper));
        mlDsaAdapter = new ERC7913MlDsa44Adapter(address(dilithium));

        slhVerifier = PQFixtureHelper.deploySlhDsaVerifier();
        slhAdapter = new ERC7913SlhDsa128sAdapter(slhVerifier);

        cachedMlVec1 = PQFixtureHelper.loadMlDsaVector("unit_key1_digest1");
        cachedSlhVec1 = PQFixtureHelper.loadSlhDsaVector("unit_emergency1_digest1");
    }

    // -------------------------------------------------------------------------
    // Constructor & Constants Checks
    // -------------------------------------------------------------------------

    function test_constructors_revertOnZeroAddressOrNoCode() public {
        address eoa = address(0xBEEF);

        vm.expectRevert(abi.encodeWithSelector(ERC7913MlDsa44Adapter.InvalidVerifier.selector, address(0)));
        new ERC7913MlDsa44Adapter(address(0));

        vm.expectRevert(abi.encodeWithSelector(ERC7913MlDsa44Adapter.InvalidVerifier.selector, eoa));
        new ERC7913MlDsa44Adapter(eoa);

        vm.expectRevert(abi.encodeWithSelector(ERC7913SlhDsa128sAdapter.InvalidVerifier.selector, address(0)));
        new ERC7913SlhDsa128sAdapter(address(0));

        vm.expectRevert(abi.encodeWithSelector(ERC7913SlhDsa128sAdapter.InvalidVerifier.selector, eoa));
        new ERC7913SlhDsa128sAdapter(eoa);

        assertEq(MAGIC, bytes4(0x024ad318));
        assertEq(mlDsaAdapter.DILITHIUM_VERIFIER(), address(dilithium));
        assertEq(mlDsaAdapter.EXPANDED_PK_LEN(), 21216);
        assertEq(mlDsaAdapter.RAW_SIG_LEN(), 2420);
        assertEq(slhAdapter.SLH_VERIFIER(), address(slhVerifier));
        assertEq(slhAdapter.PK_LEN(), 32);
        assertEq(slhAdapter.SIG_LEN(), 7856);
    }

    // -------------------------------------------------------------------------
    // ML-DSA-44 (NIST FIPS 204) Adapter Tests
    // -------------------------------------------------------------------------

    function test_mlDsa44Adapter_validSignaturePassesThroughSignatureChecker() public view {
        // Assert exact ZKNox F1600 runtime codehash binding (zero FFI)
        assertEq(f1600Helper.codehash, PQFixtureHelper.F1600_CODEHASH);
        assertEq(dilithium.f1600Helper(), f1600Helper);

        PQFixtureHelper.MlDsaVector memory v1 = cachedMlVec1;
        assertEq(v1.digest, UNIT_DIGEST_1);
        assertEq(v1.expandedPk.length, 21216);
        assertEq(v1.signature.length, 2420);
        assertEq(keccak256(v1.expandedPk), v1.pkHash);

        bytes memory signer1 = abi.encodePacked(address(mlDsaAdapter), v1.pkHash);
        bytes memory envelopeSig1 = abi.encodePacked(v1.expandedPk, v1.signature);
        assertEq(signer1.length, 52);
        assertEq(envelopeSig1.length, 23636);

        uint256 gStart = gasleft();
        bytes4 res = mlDsaAdapter.verify(abi.encodePacked(v1.pkHash), v1.digest, envelopeSig1);
        uint256 adapterGas = gStart - gasleft();
        assertEq(res, MAGIC);
        console2.log("ERC7913MlDsa44Adapter.verify gas (valid):", adapterGas);

        uint256 gCheckStart = gasleft();
        bool valid = SignatureChecker.isValidSignatureNow(signer1, v1.digest, envelopeSig1);
        uint256 checkerGas = gCheckStart - gasleft();
        assertTrue(valid);
        console2.log("SignatureChecker ML-DSA-44 gas (valid):", checkerGas);

        // Second distinct keypair and second unit digest also verify; loadMlDsaKey matches vector key
        PQFixtureHelper.MlDsaKey memory key2 = PQFixtureHelper.loadMlDsaKey("mldsaKey2");
        PQFixtureHelper.MlDsaVector memory v2 = PQFixtureHelper.loadMlDsaVector("unit_key2_digest2");
        assertEq(v2.digest, UNIT_DIGEST_2);
        assertTrue(v2.pkHash != v1.pkHash);
        assertEq(key2.pkHash, v2.pkHash);
        assertEq(keccak256(key2.expandedPk), v2.pkHash);
        bytes memory signer2 = abi.encodePacked(address(mlDsaAdapter), v2.pkHash);
        bytes memory envelopeSig2 = abi.encodePacked(v2.expandedPk, v2.signature);
        assertTrue(SignatureChecker.isValidSignatureNow(signer2, v2.digest, envelopeSig2));
    }

    function test_mlDsa44Adapter_rejectsWrongDigestFlippedBitWrongPkHash() public view {
        PQFixtureHelper.MlDsaVector memory v1 = cachedMlVec1;
        PQFixtureHelper.MlDsaVector memory v2 = PQFixtureHelper.loadMlDsaVector("unit_key2_digest1");

        bytes memory key1 = abi.encodePacked(v1.pkHash);
        bytes memory signer1 = abi.encodePacked(address(mlDsaAdapter), v1.pkHash);
        bytes memory envelopeSig = abi.encodePacked(v1.expandedPk, v1.signature);

        // 1. Wrong digest
        assertEq(mlDsaAdapter.verify(key1, UNIT_DIGEST_2, envelopeSig), INVALID);
        assertFalse(SignatureChecker.isValidSignatureNow(signer1, UNIT_DIGEST_2, envelopeSig));

        // 2. 1-bit flipped in raw signature (cTilde, z, h positions)
        uint256[3] memory flipOffsets = [uint256(21216 + 0), uint256(21216 + 1000), uint256(21216 + 2419)];
        for (uint256 i = 0; i < flipOffsets.length; ++i) {
            bytes memory flippedSig = bytes.concat(envelopeSig);
            flippedSig[flipOffsets[i]] ^= 0x01;
            assertEq(mlDsaAdapter.verify(key1, v1.digest, flippedSig), INVALID);
            assertFalse(SignatureChecker.isValidSignatureNow(signer1, v1.digest, flippedSig));
        }

        // 3. Wrong pkHash (distinct key2's pkHash with key1's expandedPk || sig)
        assertEq(mlDsaAdapter.verify(abi.encodePacked(v2.pkHash), v1.digest, envelopeSig), INVALID);
        assertFalse(
            SignatureChecker.isValidSignatureNow(
                abi.encodePacked(address(mlDsaAdapter), v2.pkHash), v1.digest, envelopeSig
            )
        );

        // 4. Flipped bit inside expandedPk fails commitment check
        bytes memory mutatedPkSig = bytes.concat(envelopeSig);
        mutatedPkSig[100] ^= 0x01;
        assertEq(mlDsaAdapter.verify(key1, v1.digest, mutatedPkSig), INVALID);

        // 5. Wrong key / signature lengths
        assertEq(mlDsaAdapter.verify("", v1.digest, envelopeSig), INVALID);
        assertEq(mlDsaAdapter.verify(new bytes(31), v1.digest, envelopeSig), INVALID);
        assertEq(mlDsaAdapter.verify(new bytes(33), v1.digest, envelopeSig), INVALID);
        assertEq(mlDsaAdapter.verify(key1, v1.digest, new bytes(23635)), INVALID);
        assertEq(mlDsaAdapter.verify(key1, v1.digest, new bytes(23637)), INVALID);
    }

    function test_mlDsa44Adapter_catchesInnerBadPubKeyBlobRevert() public {
        PQFixtureHelper.MlDsaVector memory v1 = cachedMlVec1;

        // Case A: 21,216-byte blob with corrupted polynomial length header word (polynomial 7 length != 32).
        // Calling ZKNOX_dilithium directly reverts with BadPubKeyBlob().
        bytes memory badHeaderPk = bytes.concat(v1.expandedPk);
        badHeaderPk[7 * 1056 + 31] = 0x21;
        bytes32 badHeaderHash = keccak256(badHeaderPk);

        vm.expectRevert(BAD_PUBKEY_BLOB_SELECTOR);
        dilithium.verify(badHeaderPk, v1.digest, v1.signature);

        // Adapter catches inner revert via staticcall and returns 0xffffffff without reverting (S9).
        bytes memory badHeaderEnvelope = abi.encodePacked(badHeaderPk, v1.signature);
        assertEq(mlDsaAdapter.verify(abi.encodePacked(badHeaderHash), v1.digest, badHeaderEnvelope), INVALID);
        assertFalse(
            SignatureChecker.isValidSignatureNow(
                abi.encodePacked(address(mlDsaAdapter), badHeaderHash), v1.digest, badHeaderEnvelope
            )
        );

        // Case B: All-zero 21,216-byte blob whose keccak256 matches `key` also triggers BadPubKeyBlob().
        bytes memory zeroPk = new bytes(21216);
        bytes32 zeroHash = keccak256(zeroPk);
        vm.expectRevert(BAD_PUBKEY_BLOB_SELECTOR);
        dilithium.verify(zeroPk, v1.digest, v1.signature);
        assertEq(
            mlDsaAdapter.verify(abi.encodePacked(zeroHash), v1.digest, abi.encodePacked(zeroPk, v1.signature)), INVALID
        );

        // Case C: 21,216-byte blob with valid headers but out-of-range polynomial coefficient (>= q, 0xffffffff)
        // whose keccak256 matches `key` must also return 0xffffffff without reverting.
        bytes memory badCoeffPk = bytes.concat(v1.expandedPk);
        badCoeffPk[32] = 0xff;
        badCoeffPk[33] = 0xff;
        badCoeffPk[34] = 0xff;
        badCoeffPk[35] = 0xff;
        bytes32 badCoeffHash = keccak256(badCoeffPk);
        assertEq(
            mlDsaAdapter.verify(abi.encodePacked(badCoeffHash), v1.digest, abi.encodePacked(badCoeffPk, v1.signature)),
            INVALID
        );
    }

    function test_mlDsa44Adapter_neverRevertsOnMalformedInput(bytes memory key, bytes32 digest, bytes memory sig)
        public
        view
    {
        bytes4 res = mlDsaAdapter.verify(key, digest, sig);
        assertEq(res, INVALID);
    }

    /// @dev Fuzzes exact-length (21,216 B) mutated expanded public keys with matching keccak256 commitment
    ///      so every run reaches `ZKNOX_dilithium.verify` (exercising both `BadPubKeyBlob` and bad-coeff paths).
    function test_mlDsa44Adapter_neverRevertsOnMutatedCommittedBlob(uint256 offset, uint8 xorMask) public view {
        vm.assume(xorMask != 0);
        bytes memory mutatedPk = bytes.concat(cachedMlVec1.expandedPk);
        mutatedPk[offset % 21216] ^= bytes1(xorMask);
        bytes32 mutatedHash = keccak256(mutatedPk);

        bytes4 res = mlDsaAdapter.verify(
            abi.encodePacked(mutatedHash), cachedMlVec1.digest, abi.encodePacked(mutatedPk, cachedMlVec1.signature)
        );
        assertEq(res, INVALID);
    }

    /// @dev Fuzzes exact-length (2,420 B) mutated ML-DSA-44 raw signatures against a valid committed expandedPk.
    function test_mlDsa44Adapter_neverRevertsOnMutatedRawSig(uint256 offset, uint8 xorMask) public view {
        vm.assume(xorMask != 0);
        bytes memory mutatedSig = bytes.concat(cachedMlVec1.signature);
        mutatedSig[offset % 2420] ^= bytes1(xorMask);

        bytes4 res = mlDsaAdapter.verify(
            abi.encodePacked(cachedMlVec1.pkHash),
            cachedMlVec1.digest,
            abi.encodePacked(cachedMlVec1.expandedPk, mutatedSig)
        );
        assertEq(res, INVALID);
    }

    // -------------------------------------------------------------------------
    // SLH-DSA-SHA2-128s (NIST FIPS 205) Adapter Tests
    // -------------------------------------------------------------------------

    function test_slhDsa128sAdapter_validSignaturePassesThroughSignatureChecker() public view {
        PQFixtureHelper.SlhDsaVector memory v1 = cachedSlhVec1;
        assertEq(v1.digest, UNIT_DIGEST_1);
        assertEq(v1.pk.length, 32);
        assertEq(v1.signature.length, 7856);
        assertEq(keccak256(PQFixtureHelper.loadSlhDsaKey("emergency1")), keccak256(v1.pk));

        bytes memory signer1 = abi.encodePacked(address(slhAdapter), v1.pk);
        assertEq(signer1.length, 52);

        uint256 gStart = gasleft();
        bytes4 res = slhAdapter.verify(v1.pk, v1.digest, v1.signature);
        uint256 adapterGas = gStart - gasleft();
        assertEq(res, MAGIC);
        console2.log("ERC7913SlhDsa128sAdapter.verify gas (valid):", adapterGas);

        uint256 gCheckStart = gasleft();
        bool valid = SignatureChecker.isValidSignatureNow(signer1, v1.digest, v1.signature);
        uint256 checkerGas = gCheckStart - gasleft();
        assertTrue(valid);
        console2.log("SignatureChecker SLH-DSA-128s gas (valid):", checkerGas);

        // Verify distinct emergency2 and slotHashPQ keypairs as well
        PQFixtureHelper.SlhDsaVector memory v2 = PQFixtureHelper.loadSlhDsaVector("unit_emergency2_digest2");
        assertEq(v2.digest, UNIT_DIGEST_2);
        assertTrue(keccak256(v2.pk) != keccak256(v1.pk));
        assertTrue(
            SignatureChecker.isValidSignatureNow(abi.encodePacked(address(slhAdapter), v2.pk), v2.digest, v2.signature)
        );

        PQFixtureHelper.SlhDsaVector memory v3 = PQFixtureHelper.loadSlhDsaVector("unit_slotHashPQ_digest1");
        assertEq(v3.digest, UNIT_DIGEST_1);
        assertTrue(keccak256(v3.pk) != keccak256(v1.pk));
        assertTrue(keccak256(v3.pk) != keccak256(v2.pk));
        assertTrue(
            SignatureChecker.isValidSignatureNow(abi.encodePacked(address(slhAdapter), v3.pk), v3.digest, v3.signature)
        );
    }

    function test_slhDsa128sAdapter_rejectsWrongDigestAndFlippedBit() public view {
        PQFixtureHelper.SlhDsaVector memory v1 = cachedSlhVec1;
        PQFixtureHelper.SlhDsaVector memory v2 = PQFixtureHelper.loadSlhDsaVector("unit_emergency2_digest1");
        bytes memory signer1 = abi.encodePacked(address(slhAdapter), v1.pk);

        // 1. Wrong digest
        assertEq(slhAdapter.verify(v1.pk, UNIT_DIGEST_2, v1.signature), INVALID);
        assertFalse(SignatureChecker.isValidSignatureNow(signer1, UNIT_DIGEST_2, v1.signature));

        // 2. 1-bit flipped in signature (start, middle, end)
        uint256[3] memory flipOffsets = [uint256(0), uint256(3928), uint256(7855)];
        for (uint256 i = 0; i < flipOffsets.length; ++i) {
            bytes memory flippedSig = bytes.concat(v1.signature);
            flippedSig[flipOffsets[i]] ^= 0x01;
            assertEq(slhAdapter.verify(v1.pk, v1.digest, flippedSig), INVALID);
            assertFalse(SignatureChecker.isValidSignatureNow(signer1, v1.digest, flippedSig));
        }

        // 3. Wrong public key
        assertEq(slhAdapter.verify(v2.pk, v1.digest, v1.signature), INVALID);
        assertFalse(
            SignatureChecker.isValidSignatureNow(abi.encodePacked(address(slhAdapter), v2.pk), v1.digest, v1.signature)
        );

        // 4. Wrong key / signature lengths
        assertEq(slhAdapter.verify("", v1.digest, v1.signature), INVALID);
        assertEq(slhAdapter.verify(new bytes(31), v1.digest, v1.signature), INVALID);
        assertEq(slhAdapter.verify(new bytes(33), v1.digest, v1.signature), INVALID);
        assertEq(slhAdapter.verify(v1.pk, v1.digest, new bytes(7855)), INVALID);
        assertEq(slhAdapter.verify(v1.pk, v1.digest, new bytes(7857)), INVALID);
    }

    function test_slhDsa128sAdapter_neverRevertsOnMalformedInput(bytes memory key, bytes32 digest, bytes memory sig)
        public
        view
    {
        bytes4 res = slhAdapter.verify(key, digest, sig);
        assertEq(res, INVALID);
    }

    /// @dev Fuzzes exact-length (32 B pk, 7,856 B mutated sig) SLH-DSA-SHA2-128s inputs reaching `SLHDSAVerifier`.
    function test_slhDsa128sAdapter_neverRevertsOnMutatedExactLengthSig(uint256 offset, uint8 xorMask) public view {
        vm.assume(xorMask != 0);
        bytes memory mutatedSig = bytes.concat(cachedSlhVec1.signature);
        mutatedSig[offset % 7856] ^= bytes1(xorMask);

        bytes4 res = slhAdapter.verify(cachedSlhVec1.pk, cachedSlhVec1.digest, mutatedSig);
        assertEq(res, INVALID);
    }

    // -------------------------------------------------------------------------
    // Underlying Verifier Failure / Malformed Returndata / S10 STATICCALL (S9, S10)
    // -------------------------------------------------------------------------

    function test_adapters_catchRevertingAndMalformedReturnVerifiers() public {
        MockRawReturnVerifier mock = new MockRawReturnVerifier();
        ERC7913MlDsa44Adapter mockMl = new ERC7913MlDsa44Adapter(address(mock));
        ERC7913SlhDsa128sAdapter mockSlh = new ERC7913SlhDsa128sAdapter(address(mock));

        bytes memory dummyPk21216 = new bytes(21216);
        bytes memory mlKey = abi.encodePacked(keccak256(dummyPk21216));
        bytes memory mlSig = new bytes(23636);

        bytes memory slhKey = new bytes(32);
        bytes memory slhSig = new bytes(7856);

        // 1. Inner custom error revert -> 0xffffffff
        mock.setRevertCustom();
        assertEq(mockMl.verify(mlKey, UNIT_DIGEST_1, mlSig), INVALID);
        assertEq(mockSlh.verify(slhKey, UNIT_DIGEST_1, slhSig), INVALID);

        // 2. Inner arithmetic panic -> 0xffffffff
        mock.setPanicDivZero();
        assertEq(mockMl.verify(mlKey, UNIT_DIGEST_1, mlSig), INVALID);
        assertEq(mockSlh.verify(slhKey, UNIT_DIGEST_1, slhSig), INVALID);

        // 3. Empty returndata -> 0xffffffff
        mock.setReturnRaw("");
        assertEq(mockMl.verify(mlKey, UNIT_DIGEST_1, mlSig), INVALID);
        assertEq(mockSlh.verify(slhKey, UNIT_DIGEST_1, slhSig), INVALID);

        // 4. 4-byte unpadded magic and 31-byte truncated returndata -> 0xffffffff
        mock.setReturnRaw(abi.encodePacked(MAGIC));
        assertEq(mockMl.verify(mlKey, UNIT_DIGEST_1, mlSig), INVALID);
        assertEq(mockSlh.verify(slhKey, UNIT_DIGEST_1, slhSig), INVALID);

        mock.setReturnRaw(new bytes(31));
        assertEq(mockMl.verify(mlKey, UNIT_DIGEST_1, mlSig), INVALID);
        assertEq(mockSlh.verify(slhKey, UNIT_DIGEST_1, slhSig), INVALID);

        // 5. Returndata length != 32 (64 bytes, even with valid first word) -> 0xffffffff
        mock.setReturnRaw(abi.encode(MAGIC, uint256(0)));
        assertEq(mockMl.verify(mlKey, UNIT_DIGEST_1, mlSig), INVALID);
        mock.setReturnRaw(abi.encode(true, uint256(0)));
        assertEq(mockSlh.verify(slhKey, UNIT_DIGEST_1, slhSig), INVALID);

        // 6. Large 64 KB returnbomb (bounded 32 B staticcall never copies excess returndata or OOGs) -> 0xffffffff
        bytes memory returnBomb = new bytes(65536);
        returnBomb[0] = bytes1(uint8(bytes4(MAGIC)[0]));
        returnBomb[1] = bytes1(uint8(bytes4(MAGIC)[1]));
        returnBomb[2] = bytes1(uint8(bytes4(MAGIC)[2]));
        returnBomb[3] = bytes1(uint8(bytes4(MAGIC)[3]));
        mock.setReturnRaw(returnBomb);
        assertEq(mockMl.verify(mlKey, UNIT_DIGEST_1, mlSig), INVALID);
        assertEq(mockSlh.verify(slhKey, UNIT_DIGEST_1, slhSig), INVALID);

        // 7. Dirty trailing padding on bytes4 (would revert abi.decode(..., (bytes4))) -> 0xffffffff
        bytes32 dirtyMagic = bytes32(MAGIC) | bytes32(uint256(1));
        mock.setReturnRaw(abi.encode(dirtyMagic));
        assertEq(mockMl.verify(mlKey, UNIT_DIGEST_1, mlSig), INVALID);

        // 8. Non-canonical bool uint256(2) (would revert abi.decode(..., (bool))) -> 0xffffffff
        mock.setReturnRaw(abi.encode(uint256(2)));
        assertEq(mockSlh.verify(slhKey, UNIT_DIGEST_1, slhSig), INVALID);

        // 9. S10 STATICCALL enforcement: inner SSTORE fails cleanly on BOTH adapters without mutating state
        mock.setAttemptSstore(abi.encode(MAGIC));
        assertEq(mockMl.verify(mlKey, UNIT_DIGEST_1, mlSig), INVALID);
        assertEq(mock.sstoreProbe(), 0);

        mock.setAttemptSstore(abi.encode(true));
        assertEq(mockSlh.verify(slhKey, UNIT_DIGEST_1, slhSig), INVALID);
        assertEq(mock.sstoreProbe(), 0);

        // 10. Exact canonical 32-byte return succeeds
        mock.setReturnRaw(abi.encode(MAGIC));
        assertEq(mockMl.verify(mlKey, UNIT_DIGEST_1, mlSig), MAGIC);
        mock.setReturnRaw(abi.encode(true));
        assertEq(mockSlh.verify(slhKey, UNIT_DIGEST_1, slhSig), MAGIC);
    }
}
