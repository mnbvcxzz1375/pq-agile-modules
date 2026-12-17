package hegota

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core"
	"github.com/ethereum/go-ethereum/core/state"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/txpool"
	"github.com/ethereum/go-ethereum/core/txpool/framepool"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/crypto/leansphincs"
	"github.com/ethereum/go-ethereum/params"
	"github.com/holiman/uint256"
)

// ABI mirror structs matching IHybridAgileValidator.sol.
type slotConfigABI struct {
	Signer        []byte         `abi:"signer"`
	FrameVerifier common.Address `abi:"frameVerifier"`
	FrameKey      [32]byte       `abi:"frameKey"`
	Family        uint8          `abi:"family"`
}

type initConfigABI struct {
	Slots           []slotConfigABI `abi:"slots"`
	EmergencySigner []byte          `abi:"emergencySigner"`
	EmergencyFamily uint8           `abi:"emergencyFamily"`
	TimelockDelay   uint64          `abi:"timelockDelay"`
}

const (
	algoClassicalECC    uint8 = 1
	algoHashLeanSphincs uint8 = 4
	algoHashSlhDsa      uint8 = 5

	authAllOriginal uint8 = 1
)

type forgeArtifact struct {
	ABI      json.RawMessage `json:"abi"`
	Bytecode struct {
		Object string `json:"object"`
	} `json:"bytecode"`
}

type deployedStack struct {
	cfg           *params.ChainConfig
	sdb           *state.StateDB
	blockCtx      vm.BlockContext
	deployer      common.Address
	frameEnv      common.Address
	validator     common.Address
	account       common.Address
	mockTarget    common.Address
	validatorABI  abi.ABI
	accountABI    abi.ABI
	targetABI     abi.ABI
	secpKey       *ecdsa.PrivateKey
	secpAddr      common.Address
	sphincsKey    *leansphincs.PrivateKey
	sphincsPubKey []byte
	sphincsKeyCom common.Hash
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func loadForgeArtifact(t *testing.T, relPath string) ([]byte, abi.ABI) {
	t.Helper()
	full := filepath.Join(repoRoot(t), "out", relPath)
	raw, err := os.ReadFile(full)
	if err != nil {
		t.Fatalf("read artifact %s (run `forge build` first): %v", full, err)
	}
	var art forgeArtifact
	if err := json.Unmarshal(raw, &art); err != nil {
		t.Fatalf("unmarshal artifact %s: %v", full, err)
	}
	hexStr := strings.TrimPrefix(strings.TrimSpace(art.Bytecode.Object), "0x")
	code, err := hex.DecodeString(hexStr)
	if err != nil {
		t.Fatalf("decode bytecode %s: %v", full, err)
	}
	parsedABI, err := abi.JSON(bytes.NewReader(art.ABI))
	if err != nil {
		t.Fatalf("parse ABI %s: %v", full, err)
	}
	return code, parsedABI
}

func compileFrameEnvRealYul(t *testing.T) []byte {
	t.Helper()
	solcBin := os.Getenv("SOLC_BIN")
	if solcBin == "" {
		home, _ := os.UserHomeDir()
		xdgData := os.Getenv("XDG_DATA_HOME")
		if xdgData == "" && home != "" {
			xdgData = filepath.Join(home, ".local", "share")
		}
		candidates := []string{
			filepath.Join(xdgData, "svm", "0.8.30", "solc-0.8.30"),
			filepath.Join(home, ".svm", "0.8.30", "solc-0.8.30"),
			filepath.Join(home, "Library", "Application Support", "svm", "0.8.30", "solc-0.8.30"),
		}
		for _, c := range candidates {
			if c != "" {
				if info, err := os.Stat(c); err == nil && !info.IsDir() {
					solcBin = c
					break
				}
			}
		}
		if solcBin == "" {
			solcBin = "solc"
		}
	}
	yulPath := filepath.Join(repoRoot(t), "src", "frame", "FrameEnvReal.yul")
	cmd := exec.Command(solcBin, "--strict-assembly", "--evm-version", "osaka", "--optimize", "--bin", yulPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("compile FrameEnvReal.yul with %s failed: %v\n%s", solcBin, err, string(out))
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	var binHex string
	for i, line := range lines {
		if strings.TrimSpace(line) == "Binary representation:" && i+1 < len(lines) {
			binHex = strings.TrimSpace(lines[i+1])
			break
		}
	}
	if binHex == "" {
		t.Fatalf("could not parse Binary representation from solc output:\n%s", string(out))
	}
	code, err := hex.DecodeString(binHex)
	if err != nil {
		t.Fatalf("decode FrameEnvReal.yul binary hex: %v", err)
	}
	return code
}

func bogotaChainConfig() *params.ChainConfig {
	cfg := *params.AllDevChainProtocolChanges
	cfg.ChainID = big.NewInt(1337)
	zero := uint64(0)
	cfg.ShanghaiTime = &zero
	cfg.CancunTime = &zero
	cfg.PragueTime = &zero
	cfg.OsakaTime = &zero
	cfg.AmsterdamTime = &zero
	cfg.BogotaTime = &zero
	return &cfg
}

func newBogotaBlockContext() vm.BlockContext {
	return vm.BlockContext{
		CanTransfer:      core.CanTransfer,
		Transfer:         core.Transfer,
		GetHash:          func(uint64) common.Hash { return common.Hash{} },
		Coinbase:         common.HexToAddress("0x000000000000000000000000000000000000c01b"),
		BlockNumber:      big.NewInt(1),
		Time:             1_700_000_000,
		Difficulty:       big.NewInt(0),
		Random:           &common.Hash{},
		GasLimit:         60_000_000,
		BaseFee:          big.NewInt(10),
		BlobBaseFee:      big.NewInt(1),
		CostPerStateByte: params.CostPerStateByte,
	}
}

func mustDeploy(t *testing.T, evm *vm.EVM, deployer common.Address, initCode []byte) common.Address {
	t.Helper()
	budget := vm.NewGasBudget(30_000_000, 30_000_000)
	ret, addr, _, err := evm.Create(deployer, initCode, budget, uint256.NewInt(0))
	if err != nil {
		t.Fatalf("deploy failed: %v (ret=%x)", err, ret)
	}
	if len(evm.StateDB.GetCode(addr)) == 0 {
		t.Fatalf("deployed address %s has empty code", addr.Hex())
	}
	return addr
}

func mustCall(t *testing.T, evm *vm.EVM, caller, target common.Address, input []byte) []byte {
	t.Helper()
	budget := vm.NewGasBudget(10_000_000, 10_000_000)
	ret, _, err := evm.Call(caller, target, input, budget, uint256.NewInt(0))
	if err != nil {
		t.Fatalf("call to %s failed: %v (ret=%x)", target.Hex(), err, ret)
	}
	return ret
}

func encodeInitConfig(t *testing.T, cfg initConfigABI) []byte {
	t.Helper()
	initTupleTy, err := abi.NewType("tuple", "", []abi.ArgumentMarshaling{
		{Name: "slots", Type: "tuple[]", Components: []abi.ArgumentMarshaling{
			{Name: "signer", Type: "bytes"},
			{Name: "frameVerifier", Type: "address"},
			{Name: "frameKey", Type: "bytes32"},
			{Name: "family", Type: "uint8"},
		}},
		{Name: "emergencySigner", Type: "bytes"},
		{Name: "emergencyFamily", Type: "uint8"},
		{Name: "timelockDelay", Type: "uint64"},
	})
	if err != nil {
		t.Fatalf("initTupleTy: %v", err)
	}
	args := abi.Arguments{{Type: initTupleTy}}
	encoded, err := args.Pack(cfg)
	if err != nil {
		t.Fatalf("pack InitConfig: %v", err)
	}
	return encoded
}

func setupHegotaStack(t *testing.T) *deployedStack {
	t.Helper()

	cfg := bogotaChainConfig()
	sdb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	deployer := common.HexToAddress("0x1000000000000000000000000000000000000001")
	sdb.SetBalance(deployer, new(uint256.Int).Mul(uint256.NewInt(100), uint256.NewInt(1e18)), tracing.BalanceChangeUnspecified)

	blockCtx := newBogotaBlockContext()
	evm := vm.NewEVM(blockCtx, sdb, cfg, vm.Config{})

	// 1. Deploy real compiled FrameEnvReal.yul (runs constructor & embeds immutable `self`).
	frameEnvInit := compileFrameEnvRealYul(t)
	frameEnvAddr := mustDeploy(t, evm, deployer, frameEnvInit)
	t.Logf("Deployed real FrameEnvReal.yul at %s (%d runtime bytes)", frameEnvAddr.Hex(), len(sdb.GetCode(frameEnvAddr)))

	// 2. Deploy HybridAgileValidator(frameEnvAddr) using Foundry's real 200-runs artifact.
	valCode, valABI := loadForgeArtifact(t, "HybridAgileValidator.sol/HybridAgileValidator.json")
	valCtorArgs, err := valABI.Pack("", frameEnvAddr)
	if err != nil {
		t.Fatalf("pack validator ctor: %v", err)
	}
	validatorAddr := mustDeploy(t, evm, deployer, append(bytes.Clone(valCode), valCtorArgs...))
	valSize := len(sdb.GetCode(validatorAddr))
	if valSize > int(params.MaxCodeSize) {
		t.Fatalf("HybridAgileValidator runtime size %d exceeds EIP-170 limit %d", valSize, params.MaxCodeSize)
	}
	t.Logf("Deployed real HybridAgileValidator at %s (%d runtime bytes)", validatorAddr.Hex(), valSize)

	// 3. Deploy ReferenceFrameAccount(frameEnvAddr, useDelegateApprove=true, entryPoint=0).
	acctCode, acctABI := loadForgeArtifact(t, "ReferenceFrameAccount.sol/ReferenceFrameAccount.json")
	acctCtorArgs, err := acctABI.Pack("", frameEnvAddr, true, common.Address{})
	if err != nil {
		t.Fatalf("pack account ctor: %v", err)
	}
	accountAddr := mustDeploy(t, evm, deployer, append(bytes.Clone(acctCode), acctCtorArgs...))
	sdb.SetBalance(accountAddr, new(uint256.Int).Mul(uint256.NewInt(10), uint256.NewInt(1e18)), tracing.BalanceChangeUnspecified)
	t.Logf("Deployed real ReferenceFrameAccount at %s (%d runtime bytes)", accountAddr.Hex(), len(sdb.GetCode(accountAddr)))

	// 4. Deploy MockTarget.
	targetCode, targetABI := loadForgeArtifact(t, "MockTarget.sol/MockTarget.json")
	targetAddr := mustDeploy(t, evm, deployer, targetCode)

	// 5. Generate real secp256k1 + real leanSPHINCS keys using go-ethereum's native implementations.
	secpKey, err := crypto.ToECDSA(crypto.Keccak256([]byte("pq-agile-hegota-secp256k1-key-1")))
	if err != nil {
		t.Fatalf("secp256k1 key: %v", err)
	}
	secpAddr := crypto.PubkeyToAddress(secpKey.PublicKey)

	sphincsKey, err := leansphincs.GenerateKey(crypto.Keccak256([]byte("pq-agile-hegota-leansphincs-key-1")), leansphincs.Standard)
	if err != nil {
		t.Fatalf("leansphincs.GenerateKey: %v", err)
	}
	sphincsPubKey := sphincsKey.PublicKey()
	sphincsKeyCom := crypto.Keccak256Hash(sphincsPubKey)

	// 6. Build InitConfig: Slot 0 = secp256k1 (0x81a1), Slot 1 = leanSPHINCS (0x81a3), Emergency = SLH-DSA.
	var secpFrameKey [32]byte
	copy(secpFrameKey[12:], secpAddr[:])

	// >20B ERC-7913 signer format for PQ slots (verifier address || key commitment).
	pqDummyVerifier := common.HexToAddress("0x0000000000000000000000000000000000009999")
	sdb.SetCode(pqDummyVerifier, []byte{byte(vm.STOP)}, tracing.CodeChangeUnspecified)
	sphincsSigner := append(bytes.Clone(pqDummyVerifier[:]), sphincsKeyCom[:]...)
	emergencySigner := append(bytes.Clone(pqDummyVerifier[:]), crypto.Keccak256([]byte("emergency-slh-pk"))...)

	initCfg := initConfigABI{
		Slots: []slotConfigABI{
			{
				Signer:        secpAddr[:],
				FrameVerifier: params.Secp256k1VerifierAddress,
				FrameKey:      secpFrameKey,
				Family:        algoClassicalECC,
			},
			{
				Signer:        sphincsSigner,
				FrameVerifier: params.LeanSphincsVerifierAddress,
				FrameKey:      sphincsKeyCom,
				Family:        algoHashLeanSphincs,
			},
		},
		EmergencySigner: emergencySigner,
		EmergencyFamily: algoHashSlhDsa,
		TimelockDelay:   48 * 3600,
	}
	initData := encodeInitConfig(t, initCfg)

	initCall, err := acctABI.Pack("initialize", validatorAddr, initData)
	if err != nil {
		t.Fatalf("pack initialize: %v", err)
	}
	mustCall(t, evm, deployer, accountAddr, initCall)
	sdb.Finalise(cfg.Rules(blockCtx.BlockNumber, true, blockCtx.Time))

	return &deployedStack{
		cfg:           cfg,
		sdb:           sdb,
		blockCtx:      blockCtx,
		deployer:      deployer,
		frameEnv:      frameEnvAddr,
		validator:     validatorAddr,
		account:       accountAddr,
		mockTarget:    targetAddr,
		validatorABI:  valABI,
		accountABI:    acctABI,
		targetABI:     targetABI,
		secpKey:       secpKey,
		secpAddr:      secpAddr,
		sphincsKey:    sphincsKey,
		sphincsPubKey: sphincsPubKey,
		sphincsKeyCom: sphincsKeyCom,
	}
}

func makeSecp256k1ProofFrame(signer common.Address) types.Frame {
	verifier := params.Secp256k1VerifierAddress
	data := make([]byte, params.FrameTxClaimLength+65)
	copy(data[common.HashLength-common.AddressLength:common.HashLength], signer[:])
	// Bytes 32..64 stay zero -> protocol substitutes canonical sig_hash for msg.
	return types.Frame{
		Mode:      types.ModeProof,
		Target:    &verifier,
		GasLimits: types.Limits{Execution: params.WarmAccountAccessAmsterdam + params.Secp256k1VerifierGas},
		Value:     new(uint256.Int),
		Data:      data,
	}
}

func fillSecp256k1Proof(t *testing.T, frame *types.Frame, sigHash common.Hash, key *ecdsa.PrivateKey) {
	t.Helper()
	sig, err := crypto.Sign(sigHash[:], key)
	if err != nil {
		t.Fatalf("crypto.Sign: %v", err)
	}
	proof := frame.Data[params.FrameTxClaimLength:]
	proof[0] = sig[64]
	copy(proof[1:], sig[:64])
}

func makeLeanSphincsProofFrame(keyCom common.Hash) types.Frame {
	verifier := params.LeanSphincsVerifierAddress
	data := make([]byte, params.FrameTxClaimLength+params.LeanSphincsPublicKeyLength+params.LeanSphincsSignatureLength)
	copy(data[:common.HashLength], keyCom[:])
	// Bytes 32..64 stay zero -> protocol substitutes canonical sig_hash for msg.
	return types.Frame{
		Mode:      types.ModeProof,
		Target:    &verifier,
		GasLimits: types.Limits{Execution: params.WarmAccountAccessAmsterdam + params.LeanSphincsVerifierGas},
		Value:     new(uint256.Int),
		Data:      data,
	}
}

func fillLeanSphincsProof(t *testing.T, frame *types.Frame, sigHash common.Hash, key *leansphincs.PrivateKey, pubKey []byte) {
	t.Helper()
	var msg36 [leansphincs.MessageSize]byte
	copy(msg36[:], sigHash[:])
	sig, err := key.Sign(msg36[:])
	if err != nil {
		t.Fatalf("leansphincs.Sign: %v", err)
	}
	proof := frame.Data[params.FrameTxClaimLength:]
	copy(proof[:params.LeanSphincsPublicKeyLength], pubKey)
	copy(proof[params.LeanSphincsPublicKeyLength:], sig)
}

func (s *deployedStack) packAccountExecuteSetValue(t *testing.T, val uint64) []byte {
	t.Helper()
	setValData, err := s.targetABI.Pack("setValue", new(big.Int).SetUint64(val))
	if err != nil {
		t.Fatalf("pack setValue: %v", err)
	}
	// ERC-7579 single execution calldata: target (20B) || value (32B) || callData
	var execCalldata []byte
	execCalldata = append(execCalldata, s.mockTarget[:]...)
	execCalldata = append(execCalldata, make([]byte, 32)...)
	execCalldata = append(execCalldata, setValData...)

	// SINGLE_DEFAULT_MODE = 0x00...00 (callType=0x00, execType=0x00)
	var singleDefaultMode [32]byte
	callData, err := s.accountABI.Pack("execute", singleDefaultMode, execCalldata)
	if err != nil {
		t.Fatalf("pack execute: %v", err)
	}
	return callData
}

func (s *deployedStack) packAccountVerify(t *testing.T) []byte {
	t.Helper()
	// ERC-8286 verify(bytes data): leading 20B validator address, empty suffix.
	verifyData, err := s.accountABI.Pack("verify", s.validator[:])
	if err != nil {
		t.Fatalf("pack verify: %v", err)
	}
	return verifyData
}

func (s *deployedStack) buildHybridFrameTx(
	t *testing.T,
	nonce uint64,
	targetVal uint64,
	includeSecp bool,
	includeSphincs bool,
	corruptSecp bool,
	corruptSphincs bool,
	verifyExecGas uint64,
) *types.Transaction {
	t.Helper()

	var frames []types.Frame
	secpIdx := -1
	sphincsIdx := -1

	if includeSecp {
		secpIdx = len(frames)
		frames = append(frames, makeSecp256k1ProofFrame(s.secpAddr))
	}
	if includeSphincs {
		sphincsIdx = len(frames)
		frames = append(frames, makeLeanSphincsProofFrame(s.sphincsKeyCom))
	}

	frames = append(frames,
		types.Frame{
			Mode:      types.ModeVerify,
			Flags:     types.ApproveExecutionAndPayment,
			Target:    nil, // defaults to tx.sender (ReferenceFrameAccount)
			GasLimits: types.Limits{Execution: verifyExecGas},
			Value:     new(uint256.Int),
			Data:      s.packAccountVerify(t),
		},
		types.Frame{
			Mode:      types.ModeSender,
			Flags:     0,
			Target:    nil, // contract-dispatched ERC-8286: SENDER frame targets self
			GasLimits: types.Limits{Execution: 200_000, State: 500_000},
			Value:     new(uint256.Int),
			Data:      s.packAccountExecuteSetValue(t, targetVal),
		},
	)

	ftx := &types.FrameTx{
		ChainID: uint256.MustFromBig(s.cfg.ChainID),
		Nonce:   nonce,
		Sender:  s.account,
		Frames:  frames,
	}
	maxGas, err := types.FrameTxMaxGas(ftx.Frames, ftx.Sender)
	if err != nil {
		t.Fatalf("FrameTxMaxGas: %v", err)
	}
	feeCap := uint64(100)
	tip := uint64(5)
	ftx.Fees = types.Fees{
		MaxFee:               new(uint256.Int).Mul(uint256.NewInt(feeCap), uint256.NewInt(maxGas)),
		MaxPriorityFeePerGas: uint256.NewInt(tip),
	}

	signer := types.NewBogotaSigner(s.cfg.ChainID)
	sigHash := signer.Hash(types.NewTx(ftx))
	if secpIdx >= 0 {
		fillSecp256k1Proof(t, &ftx.Frames[secpIdx], sigHash, s.secpKey)
		if corruptSecp {
			// Flip 1 bit in r of the secp256k1 signature (v || r || s).
			ftx.Frames[secpIdx].Data[params.FrameTxClaimLength+1] ^= 0x01
		}
	}
	if sphincsIdx >= 0 {
		fillLeanSphincsProof(t, &ftx.Frames[sphincsIdx], sigHash, s.sphincsKey, s.sphincsPubKey)
		if corruptSphincs {
			// Flip 1 bit in the leanSPHINCS signature bytes.
			ftx.Frames[sphincsIdx].Data[len(ftx.Frames[sphincsIdx].Data)-1] ^= 0x01
		}
	}
	return types.NewTx(ftx)
}

func (s *deployedStack) applyFrameTxOn(t *testing.T, sdb *state.StateDB, tx *types.Transaction) (*core.ExecutionResult, error) {
	t.Helper()
	evm := vm.NewEVM(s.blockCtx, sdb, s.cfg, vm.Config{})
	signer := types.NewBogotaSigner(s.cfg.ChainID)
	msg, err := core.TransactionToMessage(tx, signer, s.blockCtx.BaseFee)
	if err != nil {
		return nil, fmt.Errorf("TransactionToMessage: %w", err)
	}
	return core.ApplyMessage(evm, msg, nil)
}

func (s *deployedStack) applyFrameTx(t *testing.T, tx *types.Transaction) (*core.ExecutionResult, error) {
	return s.applyFrameTxOn(t, s.sdb, tx)
}

func (s *deployedStack) readMockTargetValue(t *testing.T) uint64 {
	return s.readMockTargetValueOn(t, s.sdb)
}

func (s *deployedStack) readMockTargetValueOn(t *testing.T, sdb *state.StateDB) uint64 {
	t.Helper()
	evm := vm.NewEVM(s.blockCtx, sdb, s.cfg, vm.Config{})
	callData, err := s.targetABI.Pack("value")
	if err != nil {
		t.Fatalf("pack value: %v", err)
	}
	ret, _, err := evm.StaticCall(s.deployer, s.mockTarget, callData, vm.NewGasBudget(100_000, 0))
	if err != nil {
		t.Fatalf("staticcall value: %v", err)
	}
	vals, err := s.targetABI.Unpack("value", ret)
	if err != nil {
		t.Fatalf("unpack value: %v", err)
	}
	return vals[0].(*big.Int).Uint64()
}

func (s *deployedStack) readSlotStatus(t *testing.T, slotIdx uint8) uint8 {
	t.Helper()
	evm := vm.NewEVM(s.blockCtx, s.sdb, s.cfg, vm.Config{})
	callData, err := s.validatorABI.Pack("getSlot", s.account, slotIdx)
	if err != nil {
		t.Fatalf("pack getSlot: %v", err)
	}
	ret, _, err := evm.StaticCall(s.deployer, s.validator, callData, vm.NewGasBudget(100_000, 0))
	if err != nil {
		t.Fatalf("staticcall getSlot: %v", err)
	}
	vals, err := s.validatorABI.Unpack("getSlot", ret)
	if err != nil {
		t.Fatalf("unpack getSlot: %v", err)
	}
	type slotStateView struct {
		Config slotConfigABI
		Status uint8
	}
	out := abi.ConvertType(vals[0], new(slotStateView)).(*slotStateView)
	return out.Status
}

// Test 1: Real end-to-end EIP-8141 Type 0x06 FrameTx with REAL secp256k1 (0x81a1) + REAL leanSPHINCS (0x81a3)
// executing FrameEnvReal.yul (0xb0/0xb3/0xb4/0xaa) + ReferenceFrameAccount + HybridAgileValidator on Hegota.
func TestHegota_E2E_HybridSecp256k1AndLeanSphincsFrameTx(t *testing.T) {
	s := setupHegotaStack(t)

	initialNonce := s.sdb.GetNonce(s.account)
	tx := s.buildHybridFrameTx(t, initialNonce, 42, true, true, false, false, 75_600)
	res, err := s.applyFrameTx(t, tx)
	if err != nil {
		t.Fatalf("real Hegota hybrid FrameTx failed: %v", err)
	}
	if res.Failed() {
		t.Fatalf("FrameTx execution result failed: %v", res.Err)
	}
	if res.FramePayer == nil || *res.FramePayer != s.account {
		t.Fatalf("unexpected FramePayer: got %v, want %s", res.FramePayer, s.account.Hex())
	}
	if len(res.FrameReceipts) != 4 {
		t.Fatalf("expected 4 frame receipts, got %d", len(res.FrameReceipts))
	}
	for i, r := range res.FrameReceipts {
		t.Logf("Frame %d receipt: status=%d execGasUsed=%d stateGasUsed=%d", i, r.Status, r.GasUsed, r.StateGasUsed)
		if r.Status != 1 {
			t.Fatalf("frame %d failed with status=%d", i, r.Status)
		}
	}
	// Confirm total validation prefix gas (PROOFs + VERIFY) stays strictly under framepool.MaxVerifyGas (100,000).
	prefixGas := res.FrameReceipts[0].GasUsed + res.FrameReceipts[1].GasUsed + res.FrameReceipts[2].GasUsed
	if prefixGas > framepool.MaxVerifyGas {
		t.Fatalf("prefix execution gas %d exceeds framepool.MaxVerifyGas (%d)", prefixGas, framepool.MaxVerifyGas)
	}

	gotVal := s.readMockTargetValue(t)
	if gotVal != 42 {
		t.Fatalf("MockTarget.value() = %d, want 42", gotVal)
	}
	if nonce := s.sdb.GetNonce(s.account); nonce != initialNonce+1 {
		t.Fatalf("account nonce = %d, want %d", nonce, initialNonce+1)
	}
	if s.sdb.GetBalance(s.blockCtx.Coinbase).IsZero() {
		t.Fatal("coinbase received zero fee")
	}

	t.Logf("REAL HEGOTA E2E PASS: PROOF(0x81a1)=%d gas, PROOF(0x81a3)=%d gas, VERIFY=%d gas (prefix=%d <= %d), SENDER=%d gas, TotalUsedGas=%d",
		res.FrameReceipts[0].GasUsed,
		res.FrameReceipts[1].GasUsed,
		res.FrameReceipts[2].GasUsed,
		prefixGas,
		framepool.MaxVerifyGas,
		res.FrameReceipts[3].GasUsed,
		res.UsedGas,
	)
}

// Test 2: Negative cases on real Hegota EVM — missing PQ proof, missing classical proof, tampered secp256k1 & leanSPHINCS proofs.
func TestHegota_RejectsMissingOrCorruptedProof(t *testing.T) {
	cases := []struct {
		name           string
		includeSecp    bool
		includeSphincs bool
		corruptSecp    bool
		corruptSphincs bool
		wantErrSubstr  string
	}{
		{"missing leanSPHINCS proof (classical-only)", true, false, false, false, "VERIFY frame failed"},
		{"missing secp256k1 proof (PQ-only)", false, true, false, false, "VERIFY frame failed"},
		{"1-bit flipped secp256k1 signature", true, true, true, false, "proof frame claim does not hold"},
		{"1-bit flipped leanSPHINCS signature", true, true, false, true, "proof frame claim does not hold"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := setupHegotaStack(t)
			nonceBefore := s.sdb.GetNonce(s.account)
			tx := s.buildHybridFrameTx(t, nonceBefore, 99, tc.includeSecp, tc.includeSphincs, tc.corruptSecp, tc.corruptSphincs, 75_600)
			_, err := s.applyFrameTx(t, tx)
			if !errors.Is(err, core.ErrFrameTxInvalidExecution) {
				t.Fatalf("expected ErrFrameTxInvalidExecution, got %v", err)
			}
			if !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("expected error containing %q, got %q", tc.wantErrSubstr, err.Error())
			}
			if got := s.sdb.GetNonce(s.account); got != nonceBefore {
				t.Fatalf("account nonce changed on rejected tx: got %d, want %d", got, nonceBefore)
			}
			if got := s.readMockTargetValue(t); got != 0 {
				t.Fatalf("MockTarget mutated on rejected tx: got %d, want 0", got)
			}
		})
	}
}

// Test 3: S1 on real Hegota EVM — freezing Slot 0 via control plane blocks daily FrameTx even with both real PROOFs.
func TestHegota_FrozenSlotBlocksRealFrameTx(t *testing.T) {
	s := setupHegotaStack(t)

	// Freeze slot 0 via account self-call (all slots active -> allowed by S5).
	freezeCall, err := s.validatorABI.Pack("freeze", s.account, uint8(0), authAllOriginal, []byte{})
	if err != nil {
		t.Fatalf("pack freeze: %v", err)
	}
	evm := vm.NewEVM(s.blockCtx, s.sdb, s.cfg, vm.Config{})
	mustCall(t, evm, s.account, s.validator, freezeCall)
	s.sdb.Finalise(s.cfg.Rules(s.blockCtx.BlockNumber, true, s.blockCtx.Time))

	// Confirm Slot 0 actually transitioned to SlotStatus.FROZEN (2) before sending FrameTx.
	if st := s.readSlotStatus(t, 0); st != 2 {
		t.Fatalf("Slot 0 status = %d, want 2 (FROZEN)", st)
	}

	nonceBefore := s.sdb.GetNonce(s.account)
	tx := s.buildHybridFrameTx(t, nonceBefore, 77, true, true, false, false, 75_600)
	_, err = s.applyFrameTx(t, tx)
	if !errors.Is(err, core.ErrFrameTxInvalidExecution) || !strings.Contains(err.Error(), "VERIFY frame failed") {
		t.Fatalf("expected ErrFrameTxInvalidExecution (VERIFY frame failed) on frozen slot, got %v", err)
	}
	if got := s.sdb.GetNonce(s.account); got != nonceBefore {
		t.Fatalf("account nonce changed on frozen rejection: got %d, want %d", got, nonceBefore)
	}
	if got := s.readMockTargetValue(t); got != 0 {
		t.Fatalf("MockTarget mutated while slot frozen: got %d, want 0", got)
	}
}

// Test 4: S7 on real Hegota EVM — direct call to FrameEnvReal.approve(3) in a VERIFY frame MUST revert
// due to FrameEnvReal.yul's immutable `self` guard.
func TestHegota_FrameEnvRealDirectApproveReverts(t *testing.T) {
	s := setupHegotaStack(t)

	// Selector 0xfca0025d + uint8(3) ABI-encoded.
	approveCalldata := make([]byte, 36)
	copy(approveCalldata[:4], []byte{0xfc, 0xa0, 0x02, 0x5d})
	approveCalldata[35] = 0x03

	// Fund FrameEnvReal so failure isn't due to balance.
	s.sdb.SetBalance(s.frameEnv, uint256.NewInt(1e18), tracing.BalanceChangeUnspecified)
	nonceBefore := s.sdb.GetNonce(s.frameEnv)

	ftx := &types.FrameTx{
		ChainID: uint256.MustFromBig(s.cfg.ChainID),
		Nonce:   nonceBefore,
		Sender:  s.frameEnv,
		Frames: []types.Frame{
			{
				Mode:      types.ModeVerify,
				Flags:     types.ApproveExecutionAndPayment,
				Target:    nil, // resolved target == FrameEnvReal itself
				GasLimits: types.Limits{Execution: 100_000},
				Value:     new(uint256.Int),
				Data:      approveCalldata,
			},
		},
	}
	maxGas, err := types.FrameTxMaxGas(ftx.Frames, ftx.Sender)
	if err != nil {
		t.Fatalf("FrameTxMaxGas: %v", err)
	}
	ftx.Fees = types.Fees{
		MaxFee:               new(uint256.Int).Mul(uint256.NewInt(100), uint256.NewInt(maxGas)),
		MaxPriorityFeePerGas: uint256.NewInt(5),
	}

	_, err = s.applyFrameTx(t, types.NewTx(ftx))
	if !errors.Is(err, core.ErrFrameTxInvalidExecution) || !strings.Contains(err.Error(), "VERIFY frame failed") {
		t.Fatalf("direct FrameEnvReal.approve MUST revert (VERIFY frame failed), got %v", err)
	}
	if got := s.sdb.GetNonce(s.frameEnv); got != nonceBefore {
		t.Fatalf("FrameEnvReal nonce changed on rejected direct approve: got %d, want %d", got, nonceBefore)
	}
}

// Minimal framepool.BlockChain implementation for testing real geth public framepool admission.
type memBlockChain struct {
	cfg   *params.ChainConfig
	head  *types.Header
	block *types.Block
	sdb   *state.StateDB
}

func (c *memBlockChain) Config() *params.ChainConfig                         { return c.cfg }
func (c *memBlockChain) CurrentBlock() *types.Header                         { return c.head }
func (c *memBlockChain) GetBlock(hash common.Hash, number uint64) *types.Block { return c.block }
func (c *memBlockChain) StateAt(root common.Hash, number *big.Int, time uint64) (*state.StateDB, error) {
	return c.sdb.Copy(), nil
}

// Test 5: Real go-ethereum@hegota-devnet-0 public FramePool baseline check.
// Proves the EXACT 75,600-gas VERIFY transaction succeeds under consensus execution, AND is rejected
// by geth's real public framepool with ErrTraceViolation ("foreign storage read") solely because
// external stateful singleton HybridAgileValidator reads its own storage rather than tx.sender's.
func TestHegota_FramePoolPublicMempoolBaseline_ExternalSingletonRejected(t *testing.T) {
	s := setupHegotaStack(t)

	// Stay within MaxVerifyGas (100,000): PROOF(3,100 + 21,300 = 24,400) + VERIFY(75,600) = 100,000.
	tx := s.buildHybridFrameTx(t, s.sdb.GetNonce(s.account), 42, true, true, false, false, 75_600)

	// Step A (M6): Prove this EXACT transaction executes cleanly in consensus on a disposable state copy.
	consensusCopy := s.sdb.Copy()
	res, err := s.applyFrameTxOn(t, consensusCopy, tx)
	if err != nil || res.Failed() || s.readMockTargetValueOn(t, consensusCopy) != 42 {
		t.Fatalf("exact 75,600-gas FrameTx must be consensus-valid: err=%v failed=%v val=%d", err, res != nil && res.Failed(), s.readMockTargetValueOn(t, consensusCopy))
	}

	// Step B: Submit the EXACT same transaction to geth's real public framepool.
	head := &types.Header{
		Root:       common.BigToHash(big.NewInt(1)),
		Number:     big.NewInt(1),
		Time:       s.blockCtx.Time,
		GasLimit:   s.blockCtx.GasLimit,
		GasUsed:    15_000_000,
		BaseFee:    new(big.Int).Set(s.blockCtx.BaseFee),
		Difficulty: new(big.Int),
	}
	chain := &memBlockChain{
		cfg:   s.cfg,
		head:  head,
		block: types.NewBlockWithHeader(head),
		sdb:   s.sdb,
	}
	tracker := txpool.NewReservationTracker()
	pool := framepool.New(framepool.Config{GlobalSlots: 64, PriceBump: 10}, chain, nil)
	if err := pool.Init(1, head, tracker.NewHandle(0)); err != nil {
		t.Fatalf("framepool.Init: %v", err)
	}
	defer pool.Close()

	errs := pool.Add([]*types.Transaction{tx}, false)
	if len(errs) != 1 {
		t.Fatalf("expected 1 pool error result, got %d", len(errs))
	}
	t.Logf("Real geth framepool.Add result for external singleton HybridAgileValidator: %v", errs[0])
	if !errors.Is(errs[0], framepool.ErrTraceViolation) {
		t.Fatalf("expected framepool.ErrTraceViolation (foreign storage read), got: %v", errs[0])
	}
	if !strings.Contains(errs[0].Error(), "foreign storage read") {
		t.Fatalf("expected 'foreign storage read' violation, got: %v", errs[0])
	}
}

// -----------------------------------------------------------------------------
// EmbeddedHybridFrameAccount — Real Public FramePool Admission (Phase 2)
// -----------------------------------------------------------------------------

type embeddedStack struct {
	cfg           *params.ChainConfig
	sdb           *state.StateDB
	blockCtx      vm.BlockContext
	deployer      common.Address
	frameEnv      common.Address
	account       common.Address
	mockTarget    common.Address
	accountABI    abi.ABI
	targetABI     abi.ABI
	secpKey       *ecdsa.PrivateKey
	secpAddr      common.Address
	sphincsKey    *leansphincs.PrivateKey
	sphincsPubKey []byte
	sphincsKeyCom common.Hash
}

func setupEmbeddedHegotaStack(t *testing.T) *embeddedStack {
	t.Helper()

	cfg := bogotaChainConfig()
	sdb, err := state.New(types.EmptyRootHash, state.NewDatabaseForTesting())
	if err != nil {
		t.Fatalf("state.New: %v", err)
	}
	deployer := common.HexToAddress("0x2000000000000000000000000000000000000001")
	sdb.SetBalance(deployer, new(uint256.Int).Mul(uint256.NewInt(100), uint256.NewInt(1e18)), tracing.BalanceChangeUnspecified)

	blockCtx := newBogotaBlockContext()
	evm := vm.NewEVM(blockCtx, sdb, cfg, vm.Config{})

	// 1. Deploy real compiled FrameEnvReal.yul.
	frameEnvInit := compileFrameEnvRealYul(t)
	frameEnvAddr := mustDeploy(t, evm, deployer, frameEnvInit)

	// 2. Deploy EmbeddedHybridFrameAccount(frameEnvAddr, useDelegateApprove=true, entryPoint=0).
	acctCode, acctABI := loadForgeArtifact(t, "EmbeddedHybridFrameAccount.sol/EmbeddedHybridFrameAccount.json")
	acctCtorArgs, err := acctABI.Pack("", frameEnvAddr, true, common.Address{})
	if err != nil {
		t.Fatalf("pack EmbeddedHybridFrameAccount ctor: %v", err)
	}
	accountAddr := mustDeploy(t, evm, deployer, append(bytes.Clone(acctCode), acctCtorArgs...))
	acctSize := len(sdb.GetCode(accountAddr))
	if acctSize > int(params.MaxCodeSize) {
		t.Fatalf("EmbeddedHybridFrameAccount runtime size %d exceeds EIP-170 limit %d", acctSize, params.MaxCodeSize)
	}
	sdb.SetBalance(accountAddr, new(uint256.Int).Mul(uint256.NewInt(10), uint256.NewInt(1e18)), tracing.BalanceChangeUnspecified)
	t.Logf("Deployed real EmbeddedHybridFrameAccount at %s (%d runtime bytes)", accountAddr.Hex(), acctSize)

	// 3. Deploy MockTarget.
	targetCode, targetABI := loadForgeArtifact(t, "MockTarget.sol/MockTarget.json")
	targetAddr := mustDeploy(t, evm, deployer, targetCode)

	// 4. Generate real secp256k1 + real leanSPHINCS keys.
	secpKey, err := crypto.ToECDSA(crypto.Keccak256([]byte("pq-agile-hegota-embedded-secp256k1-key-1")))
	if err != nil {
		t.Fatalf("secp256k1 key: %v", err)
	}
	secpAddr := crypto.PubkeyToAddress(secpKey.PublicKey)

	sphincsKey, err := leansphincs.GenerateKey(crypto.Keccak256([]byte("pq-agile-hegota-embedded-leansphincs-key-1")), leansphincs.Standard)
	if err != nil {
		t.Fatalf("leansphincs.GenerateKey: %v", err)
	}
	sphincsPubKey := sphincsKey.PublicKey()
	sphincsKeyCom := crypto.Keccak256Hash(sphincsPubKey)

	var secpFrameKey [32]byte
	copy(secpFrameKey[12:], secpAddr[:])

	pqDummyVerifier := common.HexToAddress("0x0000000000000000000000000000000000009999")
	sdb.SetCode(pqDummyVerifier, []byte{byte(vm.STOP)}, tracing.CodeChangeUnspecified)
	sphincsSigner := append(bytes.Clone(pqDummyVerifier[:]), sphincsKeyCom[:]...)
	emergencySigner := append(bytes.Clone(pqDummyVerifier[:]), crypto.Keccak256([]byte("embedded-emergency-slh-pk"))...)

	initCfg := initConfigABI{
		Slots: []slotConfigABI{
			{
				Signer:        secpAddr[:],
				FrameVerifier: params.Secp256k1VerifierAddress,
				FrameKey:      secpFrameKey,
				Family:        algoClassicalECC,
			},
			{
				Signer:        sphincsSigner,
				FrameVerifier: params.LeanSphincsVerifierAddress,
				FrameKey:      sphincsKeyCom,
				Family:        algoHashLeanSphincs,
			},
		},
		EmergencySigner: emergencySigner,
		EmergencyFamily: algoHashSlhDsa,
		TimelockDelay:   48 * 3600,
	}

	initCall, err := acctABI.Pack("initialize", initCfg, common.Address{})
	if err != nil {
		t.Fatalf("pack EmbeddedHybridFrameAccount.initialize: %v", err)
	}
	mustCall(t, evm, deployer, accountAddr, initCall)

	// Install canonical EIP-8141 expiry verifier code for EXPIRY-frame public framepool tests.
	sdb.SetCode(params.FrameTxExpiryVerifier, params.FrameTxExpiryVerifierCode, tracing.CodeChangeUnspecified)
	sdb.Finalise(cfg.Rules(blockCtx.BlockNumber, true, blockCtx.Time))

	return &embeddedStack{
		cfg:           cfg,
		sdb:           sdb,
		blockCtx:      blockCtx,
		deployer:      deployer,
		frameEnv:      frameEnvAddr,
		account:       accountAddr,
		mockTarget:    targetAddr,
		accountABI:    acctABI,
		targetABI:     targetABI,
		secpKey:       secpKey,
		secpAddr:      secpAddr,
		sphincsKey:    sphincsKey,
		sphincsPubKey: sphincsPubKey,
		sphincsKeyCom: sphincsKeyCom,
	}
}

func (s *embeddedStack) packExecuteSetValue(t *testing.T, targetVal uint64) []byte {
	t.Helper()
	setValData, err := s.targetABI.Pack("setValue", new(big.Int).SetUint64(targetVal))
	if err != nil {
		t.Fatalf("pack setValue: %v", err)
	}
	var execCalldata []byte
	execCalldata = append(execCalldata, s.mockTarget[:]...)
	execCalldata = append(execCalldata, make([]byte, 32)...)
	execCalldata = append(execCalldata, setValData...)

	var singleDefaultMode [32]byte
	execCall, err := s.accountABI.Pack("execute", singleDefaultMode, execCalldata)
	if err != nil {
		t.Fatalf("pack embedded execute: %v", err)
	}
	return execCall
}

func (s *embeddedStack) buildEmbeddedFrameTx(
	t *testing.T,
	nonce uint64,
	targetVal uint64,
	includeSecp bool,
	includeSphincs bool,
	corruptSecp bool,
	corruptSphincs bool,
	verifyExecGas uint64,
) *types.Transaction {
	t.Helper()

	var frames []types.Frame
	secpIdx := -1
	sphincsIdx := -1

	if includeSecp {
		secpIdx = len(frames)
		frames = append(frames, makeSecp256k1ProofFrame(s.secpAddr))
	}
	if includeSphincs {
		sphincsIdx = len(frames)
		frames = append(frames, makeLeanSphincsProofFrame(s.sphincsKeyCom))
	}

	verifyData, err := s.accountABI.Pack("verify", []byte{})
	if err != nil {
		t.Fatalf("pack embedded verify: %v", err)
	}

	frames = append(frames,
		types.Frame{
			Mode:      types.ModeVerify,
			Flags:     types.ApproveExecutionAndPayment,
			Target:    nil,
			GasLimits: types.Limits{Execution: verifyExecGas},
			Value:     new(uint256.Int),
			Data:      verifyData,
		},
		types.Frame{
			Mode:      types.ModeSender,
			Flags:     0,
			Target:    nil,
			GasLimits: types.Limits{Execution: 200_000, State: 500_000},
			Value:     new(uint256.Int),
			Data:      s.packExecuteSetValue(t, targetVal),
		},
	)

	ftx := &types.FrameTx{
		ChainID: uint256.MustFromBig(s.cfg.ChainID),
		Nonce:   nonce,
		Sender:  s.account,
		Frames:  frames,
	}
	maxGas, err := types.FrameTxMaxGas(ftx.Frames, ftx.Sender)
	if err != nil {
		t.Fatalf("FrameTxMaxGas: %v", err)
	}
	ftx.Fees = types.Fees{
		MaxFee:               new(uint256.Int).Mul(uint256.NewInt(100), uint256.NewInt(maxGas)),
		MaxPriorityFeePerGas: uint256.NewInt(5),
	}

	signer := types.NewBogotaSigner(s.cfg.ChainID)
	sigHash := signer.Hash(types.NewTx(ftx))
	if secpIdx >= 0 {
		fillSecp256k1Proof(t, &ftx.Frames[secpIdx], sigHash, s.secpKey)
		if corruptSecp {
			ftx.Frames[secpIdx].Data[params.FrameTxClaimLength+1] ^= 0x01
		}
	}
	if sphincsIdx >= 0 {
		fillLeanSphincsProof(t, &ftx.Frames[sphincsIdx], sigHash, s.sphincsKey, s.sphincsPubKey)
		if corruptSphincs {
			ftx.Frames[sphincsIdx].Data[len(ftx.Frames[sphincsIdx].Data)-1] ^= 0x01
		}
	}
	return types.NewTx(ftx)
}

func (s *embeddedStack) newPublicFramePool(t *testing.T) *framepool.FramePool {
	t.Helper()
	head := &types.Header{
		Root:       common.BigToHash(big.NewInt(1)),
		Number:     big.NewInt(1),
		Time:       s.blockCtx.Time,
		GasLimit:   s.blockCtx.GasLimit,
		GasUsed:    15_000_000,
		BaseFee:    new(big.Int).Set(s.blockCtx.BaseFee),
		Difficulty: new(big.Int),
	}
	// Snapshot s.sdb so subsequent consensus execution on s.sdb never aliases memBlockChain's head state.
	chain := &memBlockChain{
		cfg:   s.cfg,
		head:  head,
		block: types.NewBlockWithHeader(head),
		sdb:   s.sdb.Copy(),
	}
	tracker := txpool.NewReservationTracker()
	pool := framepool.New(framepool.Config{GlobalSlots: 64, PriceBump: 10}, chain, nil)
	if err := pool.Init(1, head, tracker.NewHandle(0)); err != nil {
		t.Fatalf("framepool.Init: %v", err)
	}
	t.Cleanup(func() { pool.Close() })
	return pool
}

func (s *embeddedStack) applyFrameTx(t *testing.T, tx *types.Transaction) (*core.ExecutionResult, error) {
	t.Helper()
	evm := vm.NewEVM(s.blockCtx, s.sdb, s.cfg, vm.Config{})
	signer := types.NewBogotaSigner(s.cfg.ChainID)
	msg, err := core.TransactionToMessage(tx, signer, s.blockCtx.BaseFee)
	if err != nil {
		return nil, fmt.Errorf("TransactionToMessage: %w", err)
	}
	return core.ApplyMessage(evm, msg, nil)
}

func (s *embeddedStack) readMockTargetValue(t *testing.T) uint64 {
	t.Helper()
	evm := vm.NewEVM(s.blockCtx, s.sdb, s.cfg, vm.Config{})
	callData, err := s.targetABI.Pack("value")
	if err != nil {
		t.Fatalf("pack value: %v", err)
	}
	ret, _, err := evm.StaticCall(s.deployer, s.mockTarget, callData, vm.NewGasBudget(100_000, 0))
	if err != nil {
		t.Fatalf("staticcall value: %v", err)
	}
	vals, err := s.targetABI.Unpack("value", ret)
	if err != nil {
		t.Fatalf("unpack value: %v", err)
	}
	return vals[0].(*big.Int).Uint64()
}

func (s *embeddedStack) readMockTargetLastCaller(t *testing.T) common.Address {
	t.Helper()
	evm := vm.NewEVM(s.blockCtx, s.sdb, s.cfg, vm.Config{})
	callData, err := s.targetABI.Pack("lastCaller")
	if err != nil {
		t.Fatalf("pack lastCaller: %v", err)
	}
	ret, _, err := evm.StaticCall(s.deployer, s.mockTarget, callData, vm.NewGasBudget(100_000, 0))
	if err != nil {
		t.Fatalf("staticcall lastCaller: %v", err)
	}
	vals, err := s.targetABI.Unpack("lastCaller", ret)
	if err != nil {
		t.Fatalf("unpack lastCaller: %v", err)
	}
	return vals[0].(common.Address)
}

func (s *embeddedStack) readSlotStatus(t *testing.T, slotIdx uint8) uint8 {
	t.Helper()
	evm := vm.NewEVM(s.blockCtx, s.sdb, s.cfg, vm.Config{})
	callData, err := s.accountABI.Pack("getSlot", slotIdx)
	if err != nil {
		t.Fatalf("pack embedded getSlot: %v", err)
	}
	ret, _, err := evm.StaticCall(s.deployer, s.account, callData, vm.NewGasBudget(100_000, 0))
	if err != nil {
		t.Fatalf("staticcall embedded getSlot: %v", err)
	}
	vals, err := s.accountABI.Unpack("getSlot", ret)
	if err != nil {
		t.Fatalf("unpack embedded getSlot: %v", err)
	}
	type slotStateView struct {
		Config slotConfigABI
		Status uint8
	}
	out := abi.ConvertType(vals[0], new(slotStateView)).(*slotStateView)
	return out.Status
}

// Test 6: Real go-ethereum@hegota-devnet-0 PUBLIC FramePool admission (err == nil!) AND full E2E execution
// for EmbeddedHybridFrameAccount with real secp256k1 (0x81a1) + real leanSPHINCS (0x81a3) PROOF frames.
func TestHegota_EmbeddedAccount_PublicFramePoolAdmitted_And_E2E(t *testing.T) {
	s := setupEmbeddedHegotaStack(t)

	initialNonce := s.sdb.GetNonce(s.account)
	balBefore := new(uint256.Int).Set(s.sdb.GetBalance(s.account))
	// PROOF(3,100 + 21,300 = 24,400) + VERIFY(75,600) == 100,000 == framepool.MaxVerifyGas.
	tx := s.buildEmbeddedFrameTx(t, initialNonce, 8141, true, true, false, false, 75_600)

	// Step A: Submit to REAL go-ethereum public framepool -> MUST BE ADMITTED WITH err == nil!
	pool := s.newPublicFramePool(t)
	errs := pool.Add([]*types.Transaction{tx}, false)
	if len(errs) != 1 {
		t.Fatalf("expected 1 pool error result, got %d", len(errs))
	}
	if errs[0] != nil {
		t.Fatalf("EmbeddedHybridFrameAccount MUST be admitted to real public framepool, got: %v", errs[0])
	}
	if !pool.Has(tx.Hash()) {
		t.Fatalf("admitted tx %s missing from public framepool", tx.Hash().Hex())
	}
	if status := pool.Status(tx.Hash()); status != txpool.TxStatusPending {
		t.Fatalf("pool.Status = %v, want TxStatusPending", status)
	}
	if poolNonce := pool.Nonce(s.account); poolNonce != initialNonce+1 {
		t.Fatalf("pool.Nonce = %d, want %d", poolNonce, initialNonce+1)
	}
	pending, pendingCount := pool.Pending(txpool.PendingFilter{
		BaseFee: uint256.MustFromBig(s.blockCtx.BaseFee),
		MinTip:  uint256.NewInt(1),
	})
	if pendingCount != 1 || len(pending[s.account]) != 1 || pending[s.account][0].Hash != tx.Hash() {
		t.Fatalf("admitted tx not selectable via pool.Pending: count=%d txs=%v", pendingCount, pending[s.account])
	}

	// Step B: Execute the EXACT same admitted transaction via real Hegota consensus EVM.
	res, err := s.applyFrameTx(t, tx)
	if err != nil {
		t.Fatalf("consensus execution of admitted EmbeddedHybridFrameAccount tx failed: %v", err)
	}
	if res.Failed() {
		t.Fatalf("admitted tx execution result failed: %v", res.Err)
	}
	if res.UsedGas == 0 {
		t.Fatal("expected non-zero UsedGas")
	}
	if res.FramePayer == nil || *res.FramePayer != s.account {
		t.Fatalf("unexpected FramePayer: got %v, want %s", res.FramePayer, s.account.Hex())
	}
	if len(res.FrameReceipts) != 4 {
		t.Fatalf("expected 4 frame receipts, got %d", len(res.FrameReceipts))
	}
	for i, r := range res.FrameReceipts {
		if r.Status != 1 {
			t.Fatalf("frame %d failed with status=%d", i, r.Status)
		}
	}
	prefixGas := res.FrameReceipts[0].GasUsed + res.FrameReceipts[1].GasUsed + res.FrameReceipts[2].GasUsed
	if prefixGas > framepool.MaxVerifyGas {
		t.Fatalf("prefix gas %d exceeds MaxVerifyGas (%d)", prefixGas, framepool.MaxVerifyGas)
	}
	if got := s.readMockTargetValue(t); got != 8141 {
		t.Fatalf("MockTarget.value() = %d, want 8141", got)
	}
	if got := s.readMockTargetLastCaller(t); got != s.account {
		t.Fatalf("MockTarget.lastCaller() = %s, want %s", got.Hex(), s.account.Hex())
	}
	if got := s.sdb.GetNonce(s.account); got != initialNonce+1 {
		t.Fatalf("account nonce = %d, want %d", got, initialNonce+1)
	}
	if s.sdb.GetBalance(s.blockCtx.Coinbase).IsZero() {
		t.Fatal("coinbase received zero fee")
	}
	if !s.sdb.GetBalance(s.account).Lt(balBefore) {
		t.Fatal("account balance did not decrease after paying fee")
	}

	t.Logf("REAL PUBLIC FRAMEPOOL ADMISSION + E2E PASS: PROOF(0x81a1)=%d gas, PROOF(0x81a3)=%d gas, VERIFY=%d gas (prefix=%d <= %d), SENDER=%d exec + %d state gas, TotalUsedGas=%d",
		res.FrameReceipts[0].GasUsed,
		res.FrameReceipts[1].GasUsed,
		res.FrameReceipts[2].GasUsed,
		prefixGas,
		framepool.MaxVerifyGas,
		res.FrameReceipts[3].GasUsed,
		res.FrameReceipts[3].StateGasUsed,
		res.UsedGas,
	)
}

// Test 7: EmbeddedHybridFrameAccount rejects missing/corrupted proofs and frozen slots in BOTH
// real go-ethereum public framepool AND consensus execution, asserting exact root-cause errors
// (and confirming ZERO framepool.ErrTraceViolation false positives).
func TestHegota_EmbeddedAccount_FramePoolAndConsensusRejectInvalidAndFrozen(t *testing.T) {
	cases := []struct {
		name              string
		includeSecp       bool
		includeSphincs    bool
		corruptSecp       bool
		corruptSphincs    bool
		freezeSlot0       bool
		wantPoolErrSubstr string
		wantPoolExecuted  bool
		wantConsensusSub  string
	}{
		{"missing leanSPHINCS proof (classical-only)", true, false, false, false, false, "validation prefix frame failed", true, "VERIFY frame failed"},
		{"missing secp256k1 proof (PQ-only)", false, true, false, false, false, "validation prefix frame failed", true, "VERIFY frame failed"},
		{"1-bit flipped secp256k1 proof", true, true, true, false, false, "proof frame 0 claim does not hold", false, "proof frame claim does not hold"},
		{"1-bit flipped leanSPHINCS proof", true, true, false, true, false, "proof frame 1 claim does not hold", false, "proof frame claim does not hold"},
		{"frozen slot 0 (S1) with valid dual proofs", true, true, false, false, true, "validation prefix frame failed", true, "VERIFY frame failed"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := setupEmbeddedHegotaStack(t)
			if tc.freezeSlot0 {
				freezeCall, err := s.accountABI.Pack("freeze", uint8(0), authAllOriginal, []byte{})
				if err != nil {
					t.Fatalf("pack embedded freeze: %v", err)
				}
				evm := vm.NewEVM(s.blockCtx, s.sdb, s.cfg, vm.Config{})
				mustCall(t, evm, s.account, s.account, freezeCall)
				s.sdb.Finalise(s.cfg.Rules(s.blockCtx.BlockNumber, true, s.blockCtx.Time))
				if st := s.readSlotStatus(t, 0); st != 2 {
					t.Fatalf("Slot 0 status = %d, want 2 (FROZEN)", st)
				}
			}

			nonceBefore := s.sdb.GetNonce(s.account)
			tx := s.buildEmbeddedFrameTx(t, nonceBefore, 9999, tc.includeSecp, tc.includeSphincs, tc.corruptSecp, tc.corruptSphincs, 75_600)

			// 1. Public framepool MUST reject with exact root-cause error (NEVER ErrTraceViolation!).
			pool := s.newPublicFramePool(t)
			errs := pool.Add([]*types.Transaction{tx}, false)
			if len(errs) != 1 || errs[0] == nil {
				t.Fatalf("public framepool MUST reject %s, got errs=%v", tc.name, errs)
			}
			if !errors.Is(errs[0], core.ErrFrameTxInvalidExecution) {
				t.Fatalf("pool error = %v, want core.ErrFrameTxInvalidExecution", errs[0])
			}
			if errors.Is(errs[0], framepool.ErrTraceViolation) {
				t.Fatalf("unexpected framepool.ErrTraceViolation on %s: %v", tc.name, errs[0])
			}
			if gotExec := errors.Is(errs[0], txpool.ErrValidationExecuted); gotExec != tc.wantPoolExecuted {
				t.Fatalf("pool ErrValidationExecuted = %v, want %v (err=%v)", gotExec, tc.wantPoolExecuted, errs[0])
			}
			if !strings.Contains(errs[0].Error(), tc.wantPoolErrSubstr) {
				t.Fatalf("pool error %q does not contain %q", errs[0].Error(), tc.wantPoolErrSubstr)
			}
			if pool.Has(tx.Hash()) {
				t.Fatalf("rejected tx %s unexpectedly present in framepool", tx.Hash().Hex())
			}
			t.Logf("public framepool rejected (%s): %v", tc.name, errs[0])

			// 2. Consensus execution MUST also reject with expected root cause!
			_, err := s.applyFrameTx(t, tx)
			if !errors.Is(err, core.ErrFrameTxInvalidExecution) || !strings.Contains(err.Error(), tc.wantConsensusSub) {
				t.Fatalf("expected ErrFrameTxInvalidExecution (%q), got %v", tc.wantConsensusSub, err)
			}
			if got := s.sdb.GetNonce(s.account); got != nonceBefore {
				t.Fatalf("nonce changed on rejected tx: got %d, want %d", got, nonceBefore)
			}
			if got := s.readMockTargetValue(t); got != 0 {
				t.Fatalf("MockTarget mutated on rejected tx: got %d, want 0", got)
			}
		})
	}
}

// Test 8: Multi-frame topology on real Hegota public framepool — canonical EXPIRY frame + 1-byte
// narrowing verify(0x03) + 2 SENDER frames targeting EmbeddedHybridFrameAccount.
func TestHegota_EmbeddedAccount_PublicFramePool_ExpiryAndMultiSenderFrames(t *testing.T) {
	s := setupEmbeddedHegotaStack(t)
	initialNonce := s.sdb.GetNonce(s.account)

	var deadline [8]byte
	binary.BigEndian.PutUint64(deadline[:], s.blockCtx.Time+3600)
	expiryTarget := params.FrameTxExpiryVerifier

	verifyData, err := s.accountABI.Pack("verify", []byte{0x03})
	if err != nil {
		t.Fatalf("pack verify(0x03): %v", err)
	}

	frames := []types.Frame{
		makeSecp256k1ProofFrame(s.secpAddr),
		makeLeanSphincsProofFrame(s.sphincsKeyCom),
		{
			Mode:      types.ModeVerify,
			Flags:     0,
			Target:    &expiryTarget,
			GasLimits: types.Limits{Execution: 5_000},
			Value:     new(uint256.Int),
			Data:      deadline[:],
		},
		{
			Mode:      types.ModeVerify,
			Flags:     types.ApproveExecutionAndPayment,
			Target:    nil,
			GasLimits: types.Limits{Execution: 70_600}, // 3,100 + 21,300 + 5,000 + 70,600 == 100,000
			Value:     new(uint256.Int),
			Data:      verifyData,
		},
		{
			Mode:      types.ModeSender,
			Flags:     0,
			Target:    nil,
			GasLimits: types.Limits{Execution: 200_000, State: 500_000},
			Value:     new(uint256.Int),
			Data:      s.packExecuteSetValue(t, 111),
		},
		{
			Mode:      types.ModeSender,
			Flags:     0,
			Target:    nil,
			GasLimits: types.Limits{Execution: 200_000, State: 500_000},
			Value:     new(uint256.Int),
			Data:      s.packExecuteSetValue(t, 222),
		},
	}

	ftx := &types.FrameTx{
		ChainID: uint256.MustFromBig(s.cfg.ChainID),
		Nonce:   initialNonce,
		Sender:  s.account,
		Frames:  frames,
	}
	maxGas, err := types.FrameTxMaxGas(ftx.Frames, ftx.Sender)
	if err != nil {
		t.Fatalf("FrameTxMaxGas: %v", err)
	}
	ftx.Fees = types.Fees{
		MaxFee:               new(uint256.Int).Mul(uint256.NewInt(100), uint256.NewInt(maxGas)),
		MaxPriorityFeePerGas: uint256.NewInt(5),
	}
	signer := types.NewBogotaSigner(s.cfg.ChainID)
	sigHash := signer.Hash(types.NewTx(ftx))
	fillSecp256k1Proof(t, &ftx.Frames[0], sigHash, s.secpKey)
	fillLeanSphincsProof(t, &ftx.Frames[1], sigHash, s.sphincsKey, s.sphincsPubKey)
	tx := types.NewTx(ftx)

	pool := s.newPublicFramePool(t)
	errs := pool.Add([]*types.Transaction{tx}, false)
	if len(errs) != 1 || errs[0] != nil {
		t.Fatalf("EXPIRY + 2-SENDER tx MUST be admitted to public framepool, got: %v", errs)
	}
	if status := pool.Status(tx.Hash()); status != txpool.TxStatusPending {
		t.Fatalf("pool.Status = %v, want TxStatusPending", status)
	}

	res, err := s.applyFrameTx(t, tx)
	if err != nil {
		t.Fatalf("multi-frame consensus execution failed: %v", err)
	}
	if res.Failed() {
		t.Fatalf("multi-frame consensus execution result failed: %v", res.Err)
	}
	if len(res.FrameReceipts) != 6 {
		t.Fatalf("expected 6 frame receipts, got %d", len(res.FrameReceipts))
	}
	for i, r := range res.FrameReceipts {
		if r.Status != 1 {
			t.Fatalf("frame %d failed with status=%d", i, r.Status)
		}
	}
	prefixGas := res.FrameReceipts[0].GasUsed + res.FrameReceipts[1].GasUsed + res.FrameReceipts[2].GasUsed + res.FrameReceipts[3].GasUsed
	if prefixGas > framepool.MaxVerifyGas {
		t.Fatalf("prefix gas %d exceeds MaxVerifyGas (%d)", prefixGas, framepool.MaxVerifyGas)
	}
	if got := s.readMockTargetValue(t); got != 222 {
		t.Fatalf("MockTarget.value() = %d, want 222", got)
	}
	t.Logf("EXPIRY + 2-SENDER PUBLIC FRAMEPOOL PASS: PROOFs=%d, EXPIRY=%d, VERIFY=%d (prefix=%d <= %d)",
		res.FrameReceipts[0].GasUsed+res.FrameReceipts[1].GasUsed,
		res.FrameReceipts[2].GasUsed,
		res.FrameReceipts[3].GasUsed,
		prefixGas,
		framepool.MaxVerifyGas,
	)
}


