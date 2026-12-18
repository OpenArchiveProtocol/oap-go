package bitcoin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
)

var (
	ErrGenesisNotFound = errors.New("oap/bitcoin: trusted genesis transaction not found on chain")
	ErrReorgDepth      = errors.New("oap/bitcoin: invalid reorganization target height")
)

// DefaultResetFinalityConfirmations is the mandatory confirmation finality
// threshold (6 blocks) before a Flags Bit 3 baton_reset claim becomes eligible
// on mainnet/testnet (oap.bitcoin-opreturn@0.6 §4.2).
const DefaultResetFinalityConfirmations = 6

// ChainTx models a Bitcoin transaction carrying an OP_RETURN at vout[0] and an
// optional spendable baton UTXO at vout[1] (>= 546 sats).
type ChainTx struct {
	TxID         string `json:"txid"`
	Vin0PrevTxID string `json:"vin0_prev_txid,omitempty"`
	Vin0PrevVout uint32 `json:"vin0_prev_vout"`
	HasVin0      bool   `json:"has_vin0"`
	OpReturnHex  string `json:"op_return_hex"`
	BatonSats    uint64 `json:"baton_sats"` // vout[1] value; >= 546 establishes spendable baton
}

// ChainBlock models one block in a regtest or observed Bitcoin chain.
type ChainBlock struct {
	Height        int       `json:"height"`
	BlockHash     string    `json:"block_hash"`
	PrevBlockHash string    `json:"prev_block_hash"`
	Txs           []ChainTx `json:"txs"`
}

// RegtestChain is a deterministic, file-persistable regtest/simulated Bitcoin
// chain supporting UTXO baton spends, third-party copycat spoofs, and chain
// reorganizations (fork rollback + replacement branch replay).
type RegtestChain struct {
	Network string       `json:"network"`
	Blocks  []ChainBlock `json:"blocks"`
}

// NewRegtestChain initializes an empty chain for network (e.g. "regtest").
func NewRegtestChain(network string) *RegtestChain {
	if network == "" {
		network = "regtest"
	}
	return &RegtestChain{Network: network}
}

// LoadRegtestChain reads a JSON regtest ledger from path (returning a fresh
// chain if path does not exist yet).
func LoadRegtestChain(path string, network string) (*RegtestChain, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewRegtestChain(network), nil
		}
		return nil, err
	}
	var c RegtestChain
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	if c.Network == "" {
		c.Network = network
	}
	return &c, nil
}

// Save writes the regtest chain atomically to path.
func (c *RegtestChain) Save(path string) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// MineAnchorTx appends a new block containing a single transaction with rawOpReturn
// at vout[0] and batonSats at vout[1], spending (vin0PrevTxID, vin0PrevVout) when
// vin0PrevTxID != "". It returns the deterministic 64-hex txid and block height.
func (c *RegtestChain) MineAnchorTx(rawOpReturn []byte, vin0PrevTxID string, vin0PrevVout uint32, batonSats uint64) (txid string, height int) {
	if batonSats == 0 {
		batonSats = 1000
	}
	height = len(c.Blocks) + 1
	prevBlockHash := zeroHash64
	if len(c.Blocks) > 0 {
		prevBlockHash = c.Blocks[len(c.Blocks)-1].BlockHash
	}
	opHex := hex.EncodeToString(rawOpReturn)
	txPre := fmt.Sprintf("tx:%s:%d:%s:%d:%s:%d", c.Network, height, vin0PrevTxID, vin0PrevVout, opHex, batonSats)
	txSum := sha256.Sum256([]byte(txPre))
	txid = hex.EncodeToString(txSum[:])

	tx := ChainTx{
		TxID:         txid,
		Vin0PrevTxID: vin0PrevTxID,
		Vin0PrevVout: vin0PrevVout,
		HasVin0:      vin0PrevTxID != "",
		OpReturnHex:  opHex,
		BatonSats:    batonSats,
	}
	blkPre := fmt.Sprintf("blk:%s:%d:%s:%s", c.Network, height, prevBlockHash, txid)
	blkSum := sha256.Sum256([]byte(blkPre))

	c.Blocks = append(c.Blocks, ChainBlock{
		Height:        height,
		BlockHash:     hex.EncodeToString(blkSum[:]),
		PrevBlockHash: prevBlockHash,
		Txs:           []ChainTx{tx},
	})
	return txid, height
}

const zeroHash64 = "0000000000000000000000000000000000000000000000000000000000000000"

// ReorgToHeight truncates the active chain back to keepHeight (0 <= keepHeight <= len(Blocks)),
// simulating a chain reorganization before replacement blocks are mined.
func (c *RegtestChain) ReorgToHeight(keepHeight int) error {
	if keepHeight < 0 || keepHeight > len(c.Blocks) {
		return fmt.Errorf("%w: keepHeight=%d, current=%d", ErrReorgDepth, keepHeight, len(c.Blocks))
	}
	c.Blocks = append([]ChainBlock(nil), c.Blocks[:keepHeight]...)
	return nil
}

// LineageStep represents one verified anchor step along a trusted genesis lineage.
type LineageStep struct {
	BlockHeight int
	BlockHash   string
	TxIndex     int
	TxID        string
	Status      BatonStatus
	Anchor      Anchor
}

// LineageReport captures both the verified canonical baton lineage rooted at
// (Network, GenesisTxID) and any rejected spoof/reset transactions observed.
type LineageReport struct {
	Network        string
	GenesisTxID    string
	Steps          []LineageStep
	RejectedSpoofs []string
	ResetClaims    []LineageStep
}

// BatonResetCandidate describes one competing Flags Bit 3 (baton_reset) claim
// evaluated under oap.bitcoin-opreturn@0.6 Section 4.2 deterministic tie-breaking.
type BatonResetCandidate struct {
	TxID            string `json:"txid"`
	BlockHeight     int    `json:"block_height"`
	TxIndex         int    `json:"tx_index"`
	Confirmations   int    `json:"confirmations"`
	AuthorityValid  bool   `json:"authority_valid"`
	CommitmentValid bool   `json:"commitment_valid"`
	ColdRecovery    bool   `json:"cold_recovery"`
}

// SelectWinningBatonReset resolves competing Flags Bit 3 (baton_reset) claims at
// the same (lineage, sequence) deterministically per oap.bitcoin-opreturn@0.6 §4.2:
//  1. Require AuthorityValid, CommitmentValid, and Confirmations >= minConfirmations.
//  2. Prefer a reset signed under an authority keyset rotated via the pre-committed
//     cold slh-dsa-sha2-128s recovery key over any superseded hot keyset reset.
//  3. At equal authority precedence, choose the lowest confirmed BlockHeight,
//     then lowest TxIndex within the block (falling back to lexicographic TxID).
func SelectWinningBatonReset(candidates []BatonResetCandidate, minConfirmations int) (winnerTxID string, ok bool) {
	var eligible []BatonResetCandidate
	for _, cand := range candidates {
		if !cand.AuthorityValid || !cand.CommitmentValid {
			continue
		}
		if cand.Confirmations < minConfirmations {
			continue
		}
		eligible = append(eligible, cand)
	}
	if len(eligible) == 0 {
		return "", false
	}
	sort.Slice(eligible, func(i, j int) bool {
		a, b := eligible[i], eligible[j]
		if a.ColdRecovery != b.ColdRecovery {
			return a.ColdRecovery
		}
		if a.BlockHeight != b.BlockHeight {
			return a.BlockHeight < b.BlockHeight
		}
		if a.TxIndex != b.TxIndex {
			return a.TxIndex < b.TxIndex
		}
		return a.TxID < b.TxID
	})
	return eligible[0].TxID, true
}

// TraceLineage scans blocks in order starting from trustedGenesisTxID, tracking
// the lineage strictly by (c.Network, trustedGenesisTxID) rather than the 8-byte
// Namespace Tag alone (oap.bitcoin-opreturn@0.6 §5).
//
// If allowApprovedResets != nil, a BatonResetClaim tx whose txid is mapped to
// true in allowApprovedResets is accepted onto the canonical baton line.
func (c *RegtestChain) TraceLineage(trustedGenesisTxID string, allowApprovedResets map[string]bool) (*LineageReport, error) {
	rep := &LineageReport{
		Network:     c.Network,
		GenesisTxID: trustedGenesisTxID,
	}

	var tip *VerifiedTip
	var expectedNS [8]byte
	prevHadSpendableBaton := false

	for _, blk := range c.Blocks {
		for txIdx, tx := range blk.Txs {
			rawPayload, err := hex.DecodeString(tx.OpReturnHex)
			if err != nil {
				continue
			}
			anchor, err := DecodeOpReturn(rawPayload)
			if err != nil {
				continue
			}

			if tip == nil {
				if tx.TxID != trustedGenesisTxID {
					continue
				}
				if anchor.Sequence != 0 {
					return nil, fmt.Errorf("oap/bitcoin: genesis tx %s has non-zero sequence %d", tx.TxID, anchor.Sequence)
				}
				expectedNS = anchor.NamespaceTag
				tip = &VerifiedTip{TxID: tx.TxID, Sequence: 0}
				prevHadSpendableBaton = tx.BatonSats >= 546
				rep.Steps = append(rep.Steps, LineageStep{
					BlockHeight: blk.Height,
					BlockHash:   blk.BlockHash,
					TxIndex:     txIdx,
					TxID:        tx.TxID,
					Status:      BatonGenesis,
					Anchor:      *anchor,
				})
				continue
			}

			if anchor.NamespaceTag != expectedNS {
				continue
			}

			ctx := TxChainContext{
				TxID:                  tx.TxID,
				OpReturnVout:          0,
				HasSpendableBatonVout: tx.BatonSats >= 546,
				Vin0PrevTxID:          tx.Vin0PrevTxID,
				Vin0PrevVout:          tx.Vin0PrevVout,
				HasVin0:               tx.HasVin0,
			}
			status := VerifyBatonLink(anchor, ctx, tip)
			if status == BatonVerified && !prevHadSpendableBaton {
				status = BatonUnverifiedSpoof
			}

			switch status {
			case BatonVerified:
				tip = &VerifiedTip{TxID: tx.TxID, Sequence: anchor.Sequence}
				prevHadSpendableBaton = tx.BatonSats >= 546
				rep.Steps = append(rep.Steps, LineageStep{
					BlockHeight: blk.Height,
					BlockHash:   blk.BlockHash,
					TxIndex:     txIdx,
					TxID:        tx.TxID,
					Status:      BatonVerified,
					Anchor:      *anchor,
				})
			case BatonResetClaim:
				step := LineageStep{
					BlockHeight: blk.Height,
					BlockHash:   blk.BlockHash,
					TxIndex:     txIdx,
					TxID:        tx.TxID,
					Status:      BatonResetClaim,
					Anchor:      *anchor,
				}
				rep.ResetClaims = append(rep.ResetClaims, step)
				if allowApprovedResets[tx.TxID] && anchor.Sequence == tip.Sequence+1 {
					tip = &VerifiedTip{TxID: tx.TxID, Sequence: anchor.Sequence}
					prevHadSpendableBaton = tx.BatonSats >= 546
					rep.Steps = append(rep.Steps, step)
				}
			default:
				rep.RejectedSpoofs = append(rep.RejectedSpoofs, tx.TxID+":"+strconv.Itoa(int(anchor.Sequence)))
			}
		}
	}

	if tip == nil {
		return nil, fmt.Errorf("%w: %s", ErrGenesisNotFound, trustedGenesisTxID)
	}
	return rep, nil
}
