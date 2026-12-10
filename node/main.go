package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const ChainID = "aduba-testnet-1"
const Version = "v1.3-testnet"
const GenesisTimestamp int64 = 0
const MaxMempoolTransactions = 10000
const MaxTransactionsPerBlock = 1000

func decodeSingleJSON(r io.Reader, dst any) error {
	dec := json.NewDecoder(r)
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("multiple JSON values")
		}
		return err
	}
	return nil
}

type Account struct {
	Balance uint64 `json:"balance"`
	Nonce   uint64 `json:"nonce"`
}
type Transaction struct {
	Type    string `json:"type"`
	ChainID string `json:"chain_id"`
	Nonce   uint64 `json:"nonce"`
	From    string `json:"from"`
	To      string `json:"to"`
	Amount  uint64 `json:"amount"`
	Fee     uint64 `json:"fee"`
	PubKey  string `json:"pub_key"`
	Sig     string `json:"signature"`
}

func canonical(tx Transaction) string {
	return fmt.Sprintf("%s|%s|%d|%s|%s|%d|%d|%s", tx.Type, tx.ChainID, tx.Nonce, tx.From, tx.To, tx.Amount, tx.Fee, tx.PubKey)
}
func address(pub ed25519.PublicKey) string {
	h := sha256.Sum256(pub)
	return "ADU1" + hex.EncodeToString(h[:20])
}
func verify(tx Transaction) bool {
	if tx.Type != "transfer" || tx.ChainID != ChainID ||
		tx.From == tx.To ||
		len(tx.From) != 44 ||
		len(tx.To) == 0 || len(tx.To) > 128 ||
		len(tx.PubKey) != ed25519.PublicKeySize*2 ||
		len(tx.Sig) != ed25519.SignatureSize*2 {
		return false
	}
	pk, e1 := hex.DecodeString(tx.PubKey)
	sig, e2 := hex.DecodeString(tx.Sig)
	if e1 != nil || e2 != nil || len(pk) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return address(ed25519.PublicKey(pk)) == tx.From && ed25519.Verify(ed25519.PublicKey(pk), []byte(canonical(tx)), sig)
}
func txID(tx Transaction) string {
	h := sha256.Sum256([]byte(canonical(tx) + "|" + tx.Sig))
	return hex.EncodeToString(h[:])
}

type Block struct {
	Height       uint64        `json:"height"`
	PrevHash     string        `json:"prev_hash"`
	TxRoot       string        `json:"tx_root"`
	Proposer     string        `json:"proposer"`
	Round        uint64        `json:"round"`
	ProposalSig  string        `json:"proposal_sig,omitempty"`
	Timestamp    int64         `json:"timestamp"`
	Transactions []Transaction `json:"transactions"`
	Hash         string        `json:"hash"`
}
type Validator struct {
	ID      string `json:"id"`
	Address string `json:"address"`
	PubKey  string `json:"pub_key"`
	Stake   uint64 `json:"stake"`
	Jailed  bool   `json:"jailed"`
	Missed  uint64 `json:"missed"`
}

type validatorRegistrationRequest struct {
	Validator             Validator `json:"validator"`
	RegistrationSignature string    `json:"registration_signature"`
}

func validatorRegistrationCanonical(v Validator) string {
	return fmt.Sprintf("ADUBA_VALIDATOR_REGISTRATION_V1|%s|%s|%s|%s|%d",
		ChainID, v.ID, v.Address, v.PubKey, v.Stake)
}

func verifyValidatorRegistration(v Validator, signature string) bool {
	pk, err := hex.DecodeString(v.PubKey)
	if err != nil || len(pk) != ed25519.PublicKeySize {
		return false
	}
	sig, err := hex.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	pub := ed25519.PublicKey(pk)
	derived := address(pub)
	if v.ID != derived || v.Address != derived || v.Stake == 0 {
		return false
	}
	return ed25519.Verify(pub, []byte(validatorRegistrationCanonical(v)), sig)
}

type Vote struct {
	Height    uint64 `json:"height"`
	BlockHash string `json:"block_hash"`
	Validator string `json:"validator"`
	PubKey    string `json:"pub_key"`
	Sig       string `json:"signature"`
}
type Finality struct {
	Height    uint64 `json:"height"`
	BlockHash string `json:"block_hash"`
	Stake     uint64 `json:"stake"`
}
type TimeoutVote struct {
	Height    uint64 `json:"height"`
	Round     uint64 `json:"round"`
	Validator string `json:"validator"`
	PubKey    string `json:"pub_key"`
	Sig       string `json:"signature"`
}
type ConsensusVote struct {
	Height    uint64 `json:"height"`
	Round     uint64 `json:"round"`
	Phase     string `json:"phase"`
	BlockHash string `json:"block_hash"`
	Validator string `json:"validator"`
	PubKey    string `json:"pub_key"`
	Sig       string `json:"signature"`
}
type TimeoutCertificate struct {
	Height uint64 `json:"height"`
	Round  uint64 `json:"round"`
	Stake  uint64 `json:"stake"`
}
type QuorumCertificate struct {
	Height    uint64          `json:"height"`
	Round     uint64          `json:"round"`
	Phase     string          `json:"phase"`
	BlockHash string          `json:"block_hash"`
	Stake     uint64          `json:"stake"`
	Votes     []ConsensusVote `json:"votes"`
}
type diskState struct {
	Accounts     map[string]Account                                        `json:"accounts"`
	Blocks       []Block                                                   `json:"blocks"`
	Validators   map[string]Validator                                      `json:"validators"`
	Votes        map[uint64]map[string]Vote                                `json:"votes"`
	Consensus    map[uint64]map[uint64]map[string]map[string]ConsensusVote `json:"consensus_votes"`
	Finalized    Finality                                                  `json:"finalized"`
	Timeouts     map[uint64]map[uint64]map[string]TimeoutVote              `json:"timeouts"`
	Certificates map[uint64]QuorumCertificate                              `json:"certificates"`
	Candidates   map[uint64]map[uint64]map[string]Block                    `json:"candidates,omitempty"`
	LockedHeight uint64                                                    `json:"locked_height"`
	LockedHash   string                                                    `json:"locked_hash"`
}
type State struct {
	mu                 sync.RWMutex
	accounts           map[string]Account
	blocks             []Block
	mempool            map[string]Transaction
	dataDir            string
	nodeID             string
	peers              []string
	validators         map[string]Validator
	votes              map[uint64]map[string]Vote
	consensus          map[uint64]map[uint64]map[string]map[string]ConsensusVote
	timeouts           map[uint64]map[uint64]map[string]TimeoutVote
	certificates       map[uint64]QuorumCertificate
	candidates         map[uint64]map[uint64]map[string]Block
	finalized          Finality
	lockedHeight       uint64
	lockedHash         string
	currentRound       uint64
	lastTimeout        TimeoutCertificate
	signingKey         ed25519.PrivateKey
	http               *http.Client
	registrationRateMu sync.Mutex
	registrationRate   map[string][]time.Time
}

func hashBlock(b Block) string {
	txroot := b.TxRoot
	s := fmt.Sprintf("%d|%s|%s|%s|%d|%d", b.Height, b.PrevHash, txroot, b.Proposer, b.Timestamp, b.Round)
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}
func txRoot(txs []Transaction) string {
	if len(txs) == 0 {
		h := sha256.Sum256([]byte("empty"))
		return hex.EncodeToString(h[:])
	}
	var ids []string
	for _, tx := range txs {
		ids = append(ids, txID(tx))
	}
	h := sha256.Sum256([]byte(strings.Join(ids, "|")))
	return hex.EncodeToString(h[:])
}
func newState(dir string, nodeID string, peers []string) *State {
	s, err := newStateWithError(dir, nodeID, peers)
	if err != nil {
		panic(err)
	}
	return s
}

func newStateWithError(dir string, nodeID string, peers []string) (*State, error) {
	s := &State{
		accounts:         map[string]Account{},
		mempool:          map[string]Transaction{},
		validators:       map[string]Validator{},
		votes:            map[uint64]map[string]Vote{},
		consensus:        map[uint64]map[uint64]map[string]map[string]ConsensusVote{},
		timeouts:         map[uint64]map[uint64]map[string]TimeoutVote{},
		certificates:     map[uint64]QuorumCertificate{},
		candidates:       map[uint64]map[uint64]map[string]Block{},
		dataDir:          dir,
		nodeID:           nodeID,
		peers:            peers,
		http:             &http.Client{Timeout: 5 * time.Second},
		registrationRate: make(map[string][]time.Time),
	}

	err := s.load()
	if err == nil {
		if err := validateStoredChain(s.blocks); err != nil {
			return nil, fmt.Errorf("invalid stored chain: %w", err)
		}
		if _, ok := s.checkedTotalStakeLocked(); !ok {
			return nil, errors.New("stored state has validator stake overflow")
		}
		return s, nil
	}

	if !os.IsNotExist(err) {
		return nil, fmt.Errorf("cannot load stored state: %w", err)
	}

	gen := Block{
		Height:    0,
		TxRoot:    "genesis",
		Proposer:  "genesis",
		Timestamp: GenesisTimestamp,
	}
	gen.Hash = hashBlock(gen)
	s.blocks = []Block{gen}

	if err := s.persist(); err != nil {
		return nil, fmt.Errorf("cannot persist genesis state: %w", err)
	}
	return s, nil
}
func (s *State) path() string { return s.dataDir + "/state.json" }
func (s *State) persist() error {
	if s.dataDir == "" {
		return nil
	}
	if err := os.MkdirAll(s.dataDir, 0755); err != nil {
		return err
	}
	d := diskState{Accounts: s.accounts, Blocks: s.blocks, Validators: s.validators, Votes: s.votes, Consensus: s.consensus, Timeouts: s.timeouts, Certificates: s.certificates, Candidates: s.candidates, Finalized: s.finalized, LockedHeight: s.lockedHeight, LockedHash: s.lockedHash}
	b, e := json.MarshalIndent(d, "", "  ")
	if e != nil {
		return e
	}
	tmp := s.path() + ".tmp"
	if e = os.WriteFile(tmp, b, 0644); e != nil {
		return e
	}
	return os.Rename(tmp, s.path())
}
func (s *State) load() error {
	b, e := os.ReadFile(s.path())
	if e != nil {
		return e
	}
	var d diskState
	if e = json.Unmarshal(b, &d); e != nil {
		return e
	}
	if d.Accounts == nil {
		d.Accounts = map[string]Account{}
	}
	if d.Validators == nil {
		d.Validators = map[string]Validator{}
	}
	if d.Votes == nil {
		d.Votes = map[uint64]map[string]Vote{}
	}
	if d.Consensus == nil {
		d.Consensus = map[uint64]map[uint64]map[string]map[string]ConsensusVote{}
	}
	if d.Timeouts == nil {
		d.Timeouts = map[uint64]map[uint64]map[string]TimeoutVote{}
	}
	if d.Certificates == nil {
		d.Certificates = map[uint64]QuorumCertificate{}
	}
	if d.Candidates == nil {
		d.Candidates = map[uint64]map[uint64]map[string]Block{}
	}
	s.accounts = d.Accounts
	s.blocks = d.Blocks
	s.validators = d.Validators
	s.votes = d.Votes
	s.consensus = d.Consensus
	s.timeouts = d.Timeouts
	s.certificates = d.Certificates
	s.candidates = d.Candidates
	s.finalized = d.Finalized
	s.lockedHeight = d.LockedHeight
	s.lockedHash = d.LockedHash
	return nil
}
func (s *State) status(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	json.NewEncoder(w).Encode(map[string]any{"chain_id": ChainID, "height": s.blocks[len(s.blocks)-1].Height, "mempool": len(s.mempool), "version": Version, "node_id": s.nodeID, "peers": len(s.peers), "validators": len(s.validators), "finalized_height": s.finalized.Height, "locked_height": s.lockedHeight, "locked_hash": s.lockedHash, "round": s.currentRound, "last_timeout": s.lastTimeout, "quorum_certificates": len(s.certificates)})
}
func (s *State) latest(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	json.NewEncoder(w).Encode(s.blocks[len(s.blocks)-1])
}
func (s *State) balance(w http.ResponseWriter, r *http.Request) {
	a := strings.TrimSpace(r.URL.Query().Get("address"))
	if a == "" {
		http.Error(w, "address required", 400)
		return
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	json.NewEncoder(w).Encode(s.accounts[a])
}
func (s *State) mempoolJSON(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Transaction, 0, len(s.mempool))
	for _, tx := range s.mempool {
		out = append(out, tx)
	}
	json.NewEncoder(w).Encode(out)
}
func (s *State) validateTxLocked(tx Transaction) error {
	if !verify(tx) {
		return errors.New("invalid transaction")
	}
	if _, ok := s.mempool[txID(tx)]; ok {
		return errors.New("duplicate transaction")
	}
	if len(s.mempool) >= MaxMempoolTransactions {
		return errors.New("mempool is full")
	}
	from := s.accounts[tx.From]
	if from.Nonce != tx.Nonce {
		return fmt.Errorf("invalid nonce: expected %d", from.Nonce)
	}
	if tx.Amount > ^uint64(0)-tx.Fee {
		return errors.New("amount plus fee overflow")
	}
	if from.Balance < tx.Amount+tx.Fee {
		return errors.New("insufficient balance")
	}
	return nil
}
func (s *State) tx(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var tx Transaction
	if decodeSingleJSON(r.Body, &tx) != nil {
		http.Error(w, "invalid JSON", 400)
		return
	}
	s.mu.Lock()
	if e := s.validateTxLocked(tx); e != nil {
		s.mu.Unlock()
		http.Error(w, e.Error(), 400)
		return
	}
	id := txID(tx)
	s.mempool[id] = tx
	mempoolSize := len(s.mempool)
	s.mu.Unlock()
	go s.broadcastTx(tx)
	json.NewEncoder(w).Encode(map[string]any{"accepted": true, "tx_id": id, "mempool": mempoolSize})
}
func (s *State) produceBlockLocked() (Block, error) {
	val, ok := s.validators[s.nodeID]
	if !ok {
		return Block{}, errors.New("node is not a registered validator")
	}
	if val.Jailed || val.Stake == 0 {
		return Block{}, errors.New("node is not an active validator")
	}
	if len(s.signingKey) != ed25519.PrivateKeySize {
		return Block{}, errors.New("validator signing key not configured")
	}
	pub := s.signingKey.Public().(ed25519.PublicKey)
	if val.PubKey != hex.EncodeToString(pub) || val.Address != address(pub) {
		return Block{}, errors.New("validator signing key does not match registered identity")
	}
	if len(s.mempool) == 0 {
		return Block{}, errors.New("mempool empty")
	}
	ids := make([]string, 0, len(s.mempool))
	for id := range s.mempool {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) > MaxTransactionsPerBlock {
		ids = ids[:MaxTransactionsPerBlock]
	}
	txs := make([]Transaction, 0, len(ids))
	for _, id := range ids {
		txs = append(txs, s.mempool[id])
	}
	last := s.blocks[len(s.blocks)-1]
	round := s.currentRound
	proposer, ok := s.proposerForHeightRoundLocked(last.Height+1, round)
	if !ok {
		return Block{}, errors.New("no active proposer for block height")
	}
	if proposer != s.nodeID {
		return Block{}, fmt.Errorf("not proposer for height %d: %s", last.Height+1, proposer)
	}
	b := Block{Height: last.Height + 1, PrevHash: last.Hash, TxRoot: txRoot(txs), Proposer: s.nodeID, Round: round, Timestamp: time.Now().Unix(), Transactions: txs}
	b.Hash = hashBlock(b)
	b.ProposalSig = hex.EncodeToString(ed25519.Sign(s.signingKey, []byte(proposalCanonical(b))))
	for _, tx := range txs {
		from := s.accounts[tx.From]
		to := s.accounts[tx.To]
		from.Balance -= tx.Amount + tx.Fee
		from.Nonce++
		to.Balance += tx.Amount
		s.accounts[tx.From] = from
		s.accounts[tx.To] = to
		delete(s.mempool, txID(tx))
	}
	s.blocks = append(s.blocks, b)
	if e := s.persist(); e != nil {
		return Block{}, e
	}
	return b, nil
}
func executeTransactions(accounts map[string]Account, txs []Transaction) (map[string]Account, error) {
	working := make(map[string]Account, len(accounts))
	for k, v := range accounts {
		working[k] = v
	}

	seen := make(map[string]struct{}, len(txs))
	for _, tx := range txs {
		id := txID(tx)
		if _, ok := seen[id]; ok {
			return nil, errors.New("duplicate transaction in block")
		}
		seen[id] = struct{}{}

		if !verify(tx) {
			return nil, errors.New("invalid transaction in block")
		}

		from := working[tx.From]
		if from.Nonce != tx.Nonce {
			return nil, fmt.Errorf("invalid nonce for %s: got %d want %d", tx.From, tx.Nonce, from.Nonce)
		}
		if from.Nonce == ^uint64(0) {
			return nil, errors.New("account nonce overflow")
		}
		if tx.Amount > ^uint64(0)-tx.Fee {
			return nil, errors.New("amount plus fee overflow")
		}

		cost := tx.Amount + tx.Fee
		if from.Balance < cost {
			return nil, errors.New("insufficient balance in block")
		}

		to := working[tx.To]
		if to.Balance > ^uint64(0)-tx.Amount {
			return nil, errors.New("recipient balance overflow")
		}

		from.Balance -= cost
		from.Nonce++
		to.Balance += tx.Amount
		working[tx.From] = from
		working[tx.To] = to
	}
	return working, nil
}

func (s *State) applyBlockLocked(b Block) error {
	if len(s.blocks) == 0 {
		return errors.New("chain is empty")
	}
	if len(b.Transactions) > MaxTransactionsPerBlock {
		return errors.New("too many transactions in block")
	}
	last := s.blocks[len(s.blocks)-1]
	if b.Height != last.Height+1 {
		return fmt.Errorf("unexpected block height: got %d want %d", b.Height, last.Height+1)
	}
	if b.PrevHash != last.Hash {
		return errors.New("previous hash mismatch")
	}
	if proposer, ok := s.proposerForHeightRoundLocked(b.Height, b.Round); ok {
		if b.Proposer != proposer {
			return fmt.Errorf("invalid proposer: got %s want %s", b.Proposer, proposer)
		}
		val := s.validators[b.Proposer]
		if !verifyProposal(b, val) {
			return errors.New("invalid proposer signature")
		}
	}
	if s.finalized.Height > 0 && b.Height <= s.finalized.Height {
		return errors.New("block is at or below finalized height")
	}
	if s.lockedHeight > 0 && b.Height == s.lockedHeight && s.lockedHash != "" && b.Hash != s.lockedHash {
		return errors.New("locked block conflict")
	}
	if b.TxRoot != txRoot(b.Transactions) {
		return errors.New("transaction root mismatch")
	}
	if b.Hash != hashBlock(b) {
		return errors.New("block hash mismatch")
	}
	if len(b.Transactions) == 0 {
		return errors.New("empty block")
	}
	working, err := executeTransactions(s.accounts, b.Transactions)
	if err != nil {
		return err
	}
	oldAccounts := s.accounts
	oldBlocks := s.blocks
	oldMempool := make(map[string]Transaction, len(s.mempool))
	for id, tx := range s.mempool {
		oldMempool[id] = tx
	}

	s.accounts = working
	s.blocks = append(s.blocks, b)
	for _, tx := range b.Transactions {
		delete(s.mempool, txID(tx))
	}

	if err := s.persist(); err != nil {
		s.accounts = oldAccounts
		s.blocks = oldBlocks
		s.mempool = oldMempool
		return err
	}
	return nil
}

func proposalCanonical(b Block) string {
	return fmt.Sprintf("%s|%d|%d|%s|%s|%s|%s|%d", ChainID, b.Height, b.Round, b.PrevHash, b.TxRoot, b.Proposer, b.Hash, b.Timestamp)
}

func verifyProposal(b Block, v Validator) bool {
	if b.Proposer != v.ID || v.Jailed || v.PubKey == "" || b.ProposalSig == "" {
		return false
	}
	pk, e1 := hex.DecodeString(v.PubKey)
	sig, e2 := hex.DecodeString(b.ProposalSig)
	if e1 != nil || e2 != nil || len(pk) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pk), []byte(proposalCanonical(b)), sig)
}

func timeoutCanonical(v TimeoutVote) string {
	return fmt.Sprintf("%s|timeout|%d|%d|%s", ChainID, v.Height, v.Round, v.Validator)
}
func verifyTimeoutVote(v TimeoutVote) bool {
	pk, e1 := hex.DecodeString(v.PubKey)
	sig, e2 := hex.DecodeString(v.Sig)
	if e1 != nil || e2 != nil || len(pk) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return address(ed25519.PublicKey(pk)) == v.Validator && ed25519.Verify(ed25519.PublicKey(pk), []byte(timeoutCanonical(v)), sig)
}

func consensusCanonical(v ConsensusVote) string {
	return fmt.Sprintf("%s|consensus|%d|%d|%s|%s|%s", ChainID, v.Height, v.Round, v.Phase, v.BlockHash, v.Validator)
}
func verifyConsensusVote(v ConsensusVote) bool {
	if v.Phase != "prevote" && v.Phase != "precommit" {
		return false
	}
	pk, e1 := hex.DecodeString(v.PubKey)
	sig, e2 := hex.DecodeString(v.Sig)
	if e1 != nil || e2 != nil || len(pk) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pk), []byte(consensusCanonical(v)), sig)
}
func (s *State) phaseStakeCheckedLocked(height, round uint64, phase, hash string) (uint64, bool) {
	bucket := s.consensus[height][round][phase]
	var stake uint64
	for id, v := range bucket {
		val, ok := s.validators[id]
		if !ok || val.Jailed || v.Validator != id || val.PubKey != v.PubKey || val.Address != v.PubKeyAddress() || v.Height != height || v.Round != round || v.Phase != phase || v.BlockHash != hash || !verifyConsensusVote(v) {
			continue
		}
		stake, ok = checkedAddUint64(stake, val.Stake)
		if !ok {
			return 0, false
		}
	}
	return stake, true
}

func (s *State) phaseStakeLocked(height, round uint64, phase, hash string) uint64 {
	stake, ok := s.phaseStakeCheckedLocked(height, round, phase, hash)
	if !ok {
		return 0
	}
	return stake
}
func (s *State) ensureConsensusBucketLocked(v ConsensusVote) {
	if s.consensus[v.Height] == nil {
		s.consensus[v.Height] = map[uint64]map[string]map[string]ConsensusVote{}
	}
	if s.consensus[v.Height][v.Round] == nil {
		s.consensus[v.Height][v.Round] = map[string]map[string]ConsensusVote{}
	}
	if s.consensus[v.Height][v.Round][v.Phase] == nil {
		s.consensus[v.Height][v.Round][v.Phase] = map[string]ConsensusVote{}
	}
}
func (s *State) buildCertificateLocked(height, round uint64, phase, blockHash string) (QuorumCertificate, bool) {
	bucket := s.consensus[height][round][phase]
	if len(bucket) == 0 {
		return QuorumCertificate{}, false
	}
	qc := QuorumCertificate{Height: height, Round: round, Phase: phase, BlockHash: blockHash}
	ids := make([]string, 0, len(bucket))
	for id := range bucket {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		v := bucket[id]
		if v.BlockHash == blockHash {
			qc.Votes = append(qc.Votes, v)
		}
	}
	stake, stakeOK := s.certificateStakeCheckedLocked(qc)
	quorum, quorumOK := s.checkedQuorumStakeLocked()
	if !stakeOK || !quorumOK {
		return QuorumCertificate{}, false
	}
	qc.Stake = stake
	return qc, stake >= quorum
}
func (s *State) certificateStakeCheckedLocked(qc QuorumCertificate) (uint64, bool) {
	seen := map[string]bool{}
	var stake uint64
	for _, v := range qc.Votes {
		if seen[v.Validator] || v.Height != qc.Height || v.Round != qc.Round || v.Phase != qc.Phase || v.BlockHash != qc.BlockHash {
			continue
		}
		val, ok := s.validators[v.Validator]
		if !ok || val.Jailed || val.PubKey != v.PubKey || val.Address != v.PubKeyAddress() || !verifyConsensusVote(v) {
			continue
		}
		next, ok := checkedAddUint64(stake, val.Stake)
		if !ok {
			return 0, false
		}
		stake = next
		seen[v.Validator] = true
	}
	return stake, true
}

func (s *State) certificateStakeLocked(qc QuorumCertificate) uint64 {
	stake, ok := s.certificateStakeCheckedLocked(qc)
	if !ok {
		return 0
	}
	return stake
}
func (s *State) verifyCertificateLocked(qc QuorumCertificate) bool {
	if qc.Phase != "precommit" || qc.Height == 0 || len(qc.Votes) == 0 {
		return false
	}
	stake, stakeOK := s.certificateStakeCheckedLocked(qc)
	quorum, quorumOK := s.checkedQuorumStakeLocked()
	return stakeOK && quorumOK && stake >= quorum && stake == qc.Stake
}

func (s *State) finalizeFromCommitLocked(v ConsensusVote) {
	if v.Height == 0 || v.Height >= uint64(len(s.blocks)) {
		return
	}

	block := s.blocks[v.Height]
	if block.Hash != v.BlockHash || block.Round != v.Round {
		return
	}

	qc, ok := s.buildCertificateLocked(v.Height, v.Round, "precommit", v.BlockHash)
	if !ok || !s.verifyCertificateLocked(qc) {
		return
	}

	if existing, exists := s.certificates[v.Height]; exists && existing.BlockHash != v.BlockHash {
		return
	}

	if v.Height < s.finalized.Height ||
		(v.Height == s.finalized.Height && s.finalized.BlockHash != v.BlockHash) {
		return
	}

	if v.Height < s.lockedHeight ||
		(v.Height == s.lockedHeight && s.lockedHash != "" && s.lockedHash != v.BlockHash) {
		return
	}

	s.certificates[v.Height] = qc

	if v.Height > s.finalized.Height {
		s.finalized = Finality{Height: v.Height, BlockHash: v.BlockHash, Stake: qc.Stake}
	} else if v.Height == s.finalized.Height &&
		v.BlockHash == s.finalized.BlockHash &&
		qc.Stake > s.finalized.Stake {
		s.finalized.Stake = qc.Stake
	}

	if v.Height > s.lockedHeight {
		s.lockedHeight, s.lockedHash = v.Height, v.BlockHash
	}
}
func (s *State) makeConsensusVoteLocked(phase string, b Block) (ConsensusVote, error) {
	val, ok := s.validators[s.nodeID]
	if !ok || val.Jailed || len(s.signingKey) != ed25519.PrivateKeySize {
		return ConsensusVote{}, errors.New("node is not an active validator")
	}
	pub := hex.EncodeToString(s.signingKey.Public().(ed25519.PublicKey))
	if val.PubKey != pub {
		return ConsensusVote{}, errors.New("validator signing key does not match registered pubkey")
	}
	v := ConsensusVote{Height: b.Height, Round: b.Round, Phase: phase, BlockHash: b.Hash, Validator: s.nodeID, PubKey: pub}
	v.Sig = hex.EncodeToString(ed25519.Sign(s.signingKey, []byte(consensusCanonical(v))))
	return v, nil
}
func (v ConsensusVote) PubKeyAddress() string {
	pk, _ := hex.DecodeString(v.PubKey)
	return address(ed25519.PublicKey(pk))
}

func (s *State) acceptConsensusVoteLocked(v ConsensusVote) (bool, bool, error) {
	val, ok := s.validators[v.Validator]
	if !ok || val.Jailed || val.PubKey != v.PubKey || val.Address != v.PubKeyAddress() || !verifyConsensusVote(v) {
		return false, false, errors.New("invalid consensus vote")
	}
	if v.Height == 0 || v.Height > s.blocks[len(s.blocks)-1].Height {
		return false, false, errors.New("unknown height")
	}
	s.ensureConsensusBucketLocked(v)
	bucket := s.consensus[v.Height][v.Round][v.Phase]
	if old, exists := bucket[v.Validator]; exists {
		if old.BlockHash != v.BlockHash || old.Phase != v.Phase || old.Round != v.Round {
			val.Jailed = true
			s.validators[v.Validator] = val
			return false, false, errors.New("consensus equivocation: validator jailed")
		}
		return false, false, nil
	}
	if v.Height >= uint64(len(s.blocks)) {
		return false, false, errors.New("unknown height")
	}
	b := s.blocks[v.Height]
	if b.Round != v.Round || b.Hash != v.BlockHash {
		return false, false, errors.New("vote does not match block round/hash")
	}
	bucket[v.Validator] = v
	prevoteStake, stakeOK := s.phaseStakeCheckedLocked(v.Height, v.Round, "prevote", v.BlockHash)
	quorumStake, quorumOK := s.checkedQuorumStakeLocked()
	if !stakeOK || !quorumOK {
		delete(bucket, v.Validator)
		return false, false, errors.New("invalid stake calculation")
	}
	prevoteQuorum := prevoteStake >= quorumStake
	if v.Phase == "prevote" && prevoteQuorum {
		// A validator must have prevoted this block before it can precommit it.
		_, localPrevoted := s.consensus[v.Height][v.Round]["prevote"][s.nodeID]
		if localPrevoted {
			if s.consensus[v.Height][v.Round]["precommit"] == nil {
				s.consensus[v.Height][v.Round]["precommit"] = map[string]ConsensusVote{}
			}
			if _, exists := s.consensus[v.Height][v.Round]["precommit"][s.nodeID]; !exists {
				if pv, e := s.makeConsensusVoteLocked("precommit", b); e == nil {
					s.consensus[v.Height][v.Round]["precommit"][s.nodeID] = pv
				}
			}
		}
	}
	if v.Phase == "precommit" {
		s.finalizeFromCommitLocked(v)
	}
	return true, prevoteQuorum, nil
}

func (s *State) consensusVote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var v ConsensusVote
	if decodeSingleJSON(r.Body, &v) != nil {
		http.Error(w, "invalid JSON", 400)
		return
	}
	s.mu.Lock()
	oldValidator, hadOldValidator := s.validators[v.Validator]
	accepted, prevoteQuorum, err := s.acceptConsensusVoteLocked(v)
	var localPrecommit ConsensusVote
	var havePrecommit bool
	if err == nil && v.Phase == "prevote" && prevoteQuorum {
		localPrecommit = s.consensus[v.Height][v.Round]["precommit"][s.nodeID]
		havePrecommit = localPrecommit.Validator != ""
	}
	jailedByEquivocation := hadOldValidator && !oldValidator.Jailed && s.validators[v.Validator].Jailed
	if err == nil || jailedByEquivocation {
		if persistErr := s.persist(); persistErr != nil {
			if jailedByEquivocation {
				s.validators[v.Validator] = oldValidator
			}
			if err == nil {
				err = persistErr
			} else {
				err = fmt.Errorf("equivocation detected but jail persistence failed: %w", persistErr)
			}
		}
	}
	var fin = s.finalized
	var commitStake uint64
	var qc QuorumCertificate
	var haveQC bool
	if err == nil {
		var stakeOK bool
		commitStake, stakeOK = s.phaseStakeCheckedLocked(v.Height, v.Round, "precommit", v.BlockHash)
		if !stakeOK {
			err = errors.New("invalid precommit stake calculation")
		}
		if x, ok := s.certificates[v.Height]; ok && x.BlockHash == v.BlockHash {
			qc, haveQC = x, true
		}
	}
	s.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	if accepted {
		go s.broadcast("/p2p/consensus-vote", v, "")
	}
	if havePrecommit {
		go s.broadcast("/p2p/consensus-vote", localPrecommit, "")
	}
	if haveQC {
		go s.broadcast("/p2p/qc", qc, "")
	}
	json.NewEncoder(w).Encode(map[string]any{"accepted": accepted, "phase": v.Phase, "prevote_quorum": prevoteQuorum, "precommit_created": havePrecommit, "precommit_stake": commitStake, "finalized": fin, "quorum_certificate": qc})
}
func (s *State) receiveConsensusVote(w http.ResponseWriter, r *http.Request) { s.consensusVote(w, r) }

func voteCanonical(v Vote) string {
	return fmt.Sprintf("%s|%d|%s|%s", ChainID, v.Height, v.BlockHash, v.Validator)
}
func verifyVote(v Vote) bool {
	pk, e1 := hex.DecodeString(v.PubKey)
	sig, e2 := hex.DecodeString(v.Sig)
	if e1 != nil || e2 != nil || len(pk) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return address(ed25519.PublicKey(pk)) == v.Validator && ed25519.Verify(ed25519.PublicKey(pk), []byte(voteCanonical(v)), sig)
}
func checkedAddUint64(a, b uint64) (uint64, bool) {
	if ^uint64(0)-a < b {
		return 0, false
	}
	return a + b, true
}

func (s *State) checkedTotalStakeLocked() (uint64, bool) {
	var total uint64
	for _, v := range s.validators {
		if v.Jailed {
			continue
		}
		var ok bool
		total, ok = checkedAddUint64(total, v.Stake)
		if !ok {
			return 0, false
		}
	}
	return total, true
}

func (s *State) totalStakeLocked() uint64 {
	var n uint64
	for _, v := range s.validators {
		if !v.Jailed {
			n += v.Stake
		}
	}
	return n
}
func (s *State) checkedQuorumStakeLocked() (uint64, bool) {
	total, ok := s.checkedTotalStakeLocked()
	if !ok || total == 0 {
		return 0, false
	}
	return total - total/3, true
}

func (s *State) quorumStakeLocked() uint64 {
	quorum, ok := s.checkedQuorumStakeLocked()
	if !ok {
		return ^uint64(0)
	}
	return quorum
}
func (s *State) proposerForHeightRoundLocked(height, round uint64) (string, bool) {
	vals := make([]Validator, 0, len(s.validators))
	for _, v := range s.validators {
		if !v.Jailed && v.Stake > 0 {
			vals = append(vals, v)
		}
	}
	sort.Slice(vals, func(i, j int) bool { return vals[i].ID < vals[j].ID })
	if len(vals) == 0 {
		return "", false
	}
	var total uint64
	for _, v := range vals {
		if total > ^uint64(0)-v.Stake {
			return "", false
		}
		total += v.Stake
	}
	if total == 0 {
		return "", false
	}
	if height > ^uint64(0)-round {
		return "", false
	}
	n := (height + round) % total
	for _, v := range vals {
		if n < v.Stake {
			return v.ID, true
		}
		n -= v.Stake
	}
	return vals[len(vals)-1].ID, true
}
func (s *State) proposerForHeightLocked(height uint64) (string, bool) {
	return s.proposerForHeightRoundLocked(height, 0)
}

func (s *State) allowValidatorRegistration(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil || net.ParseIP(host) == nil {
		return false
	}
	now := time.Now()
	cutoff := now.Add(-time.Minute)

	s.registrationRateMu.Lock()
	defer s.registrationRateMu.Unlock()

	for ip, timestamps := range s.registrationRate {
		kept := timestamps[:0]
		for _, t := range timestamps {
			if t.After(cutoff) {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(s.registrationRate, ip)
		} else {
			s.registrationRate[ip] = kept
		}
	}

	timestamps := s.registrationRate[host]
	if len(timestamps) >= 5 {
		return false
	}
	if timestamps == nil && len(s.registrationRate) >= 10000 {
		return false
	}
	s.registrationRate[host] = append(timestamps, now)
	return true
}

func (s *State) registerValidator(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	if !s.allowValidatorRegistration(r.RemoteAddr) {
		http.Error(w, "too many registration requests", http.StatusTooManyRequests)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var registration validatorRegistrationRequest
	if decodeSingleJSON(r.Body, &registration) != nil {
		http.Error(w, "invalid registration request", 400)
		return
	}
	v := registration.Validator
	if !verifyValidatorRegistration(v, registration.RegistrationSignature) {
		http.Error(w, "invalid validator registration signature", 401)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.validators[v.ID]; ok {
		http.Error(w, "validator exists", 409)
		return
	}
	totalStake, ok := s.checkedTotalStakeLocked()
	if !ok {
		http.Error(w, "invalid total validator stake", 400)
		return
	}
	if _, ok := checkedAddUint64(totalStake, v.Stake); !ok {
		http.Error(w, "total validator stake overflow", 400)
		return
	}
	a := s.accounts[v.Address]
	if a.Balance < v.Stake {
		http.Error(w, "insufficient stake balance", 400)
		return
	}
	oldAccount := a
	a.Balance -= v.Stake
	s.accounts[v.Address] = a
	v.Jailed = false
	s.validators[v.ID] = v
	if err := s.persist(); err != nil {
		s.accounts[v.Address] = oldAccount
		delete(s.validators, v.ID)
		http.Error(w, err.Error(), 500)
		return
	}
	json.NewEncoder(w).Encode(v)
}
func (s *State) validatorsJSON(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Validator, 0, len(s.validators))
	for _, v := range s.validators {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	json.NewEncoder(w).Encode(out)
}
func (s *State) vote(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "legacy vote endpoint disabled; use /consensus/vote", http.StatusGone)
}

func (s *State) receiveVote(w http.ResponseWriter, r *http.Request) {
	http.Error(w, "legacy P2P vote endpoint disabled; use /p2p/consensus-vote", http.StatusGone)
}

func (s *State) consensusStatus(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	total, totalOK := s.checkedTotalStakeLocked()
	quorum, quorumOK := s.checkedQuorumStakeLocked()
	valid := totalOK && quorumOK
	if !valid {
		total = 0
		quorum = 0
	}
	json.NewEncoder(w).Encode(map[string]any{
		"finalized":           s.finalized,
		"quorum_stake":        quorum,
		"total_stake":         total,
		"stake_valid":         valid,
		"round":               s.currentRound,
		"locked_height":       s.lockedHeight,
		"locked_hash":         s.lockedHash,
		"timeout_certificate": s.lastTimeout,
		"consensus_votes":     s.consensus,
		"quorum_certificates": s.certificates,
	})
}

func (s *State) receiveQC(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)

	var qc QuorumCertificate
	if decodeSingleJSON(r.Body, &qc) != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	if qc.Height == 0 || qc.Height >= uint64(len(s.blocks)) {
		s.mu.Unlock()
		http.Error(w, "unknown block height", http.StatusBadRequest)
		return
	}

	block := s.blocks[qc.Height]
	if block.Hash != qc.BlockHash || block.Round != qc.Round ||
		!s.verifyCertificateLocked(qc) {
		s.mu.Unlock()
		http.Error(w, "invalid quorum certificate", http.StatusBadRequest)
		return
	}

	if old, ok := s.certificates[qc.Height]; ok && old.BlockHash != qc.BlockHash {
		s.mu.Unlock()
		http.Error(w, "conflicting quorum certificate", http.StatusConflict)
		return
	}
	if qc.Height == s.finalized.Height && s.finalized.BlockHash != "" &&
		s.finalized.BlockHash != qc.BlockHash {
		s.mu.Unlock()
		http.Error(w, "conflicts with finalized state", http.StatusConflict)
		return
	}
	if qc.Height == s.lockedHeight && s.lockedHash != "" &&
		s.lockedHash != qc.BlockHash {
		s.mu.Unlock()
		http.Error(w, "conflicts with locked state", http.StatusConflict)
		return
	}

	oldCertificate, hadCertificate := s.certificates[qc.Height]
	oldFinalized := s.finalized
	oldLockedHeight := s.lockedHeight
	oldLockedHash := s.lockedHash

	s.certificates[qc.Height] = qc
	if qc.Height > s.finalized.Height {
		s.finalized = Finality{
			Height: qc.Height, BlockHash: qc.BlockHash, Stake: qc.Stake,
		}
	}
	if qc.Height > s.lockedHeight {
		s.lockedHeight = qc.Height
		s.lockedHash = qc.BlockHash
	}

	if err := s.persist(); err != nil {
		if hadCertificate {
			s.certificates[qc.Height] = oldCertificate
		} else {
			delete(s.certificates, qc.Height)
		}
		s.finalized = oldFinalized
		s.lockedHeight = oldLockedHeight
		s.lockedHash = oldLockedHash
		s.mu.Unlock()
		http.Error(w, "failed to persist quorum certificate", http.StatusInternalServerError)
		return
	}

	fin := s.finalized
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"accepted": true, "finalized": fin, "certificate": qc,
	})
}

func (s *State) timeoutRound(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.blocks) == 0 || s.blocks[len(s.blocks)-1].Height == ^uint64(0) {
		http.Error(w, "timeout height overflow or missing block", 400)
		return
	}
	if len(s.signingKey) != ed25519.PrivateKeySize {
		http.Error(w, "validator signing key not configured", 400)
		return
	}
	val, ok := s.validators[s.nodeID]
	if !ok || val.Jailed || val.PubKey != hex.EncodeToString(s.signingKey.Public().(ed25519.PublicKey)) {
		http.Error(w, "node is not an active validator", 400)
		return
	}
	height := s.blocks[len(s.blocks)-1].Height + 1
	round := s.currentRound
	tv := TimeoutVote{Height: height, Round: round, Validator: s.nodeID, PubKey: val.PubKey}
	tv.Sig = hex.EncodeToString(ed25519.Sign(s.signingKey, []byte(timeoutCanonical(tv))))
	if s.timeouts[height] == nil {
		s.timeouts[height] = map[uint64]map[string]TimeoutVote{}
	}
	if s.timeouts[height][round] == nil {
		s.timeouts[height][round] = map[string]TimeoutVote{}
	}
	s.timeouts[height][round][tv.Validator] = tv
	stake, stakeOK := s.timeoutStakeCheckedLocked(height, round)
	quorum, quorumOK := s.checkedQuorumStakeLocked()
	if !stakeOK || !quorumOK {
		delete(s.timeouts[height][round], tv.Validator)
		http.Error(w, "invalid timeout stake calculation", 500)
		return
	}
	advanced := false
	if stake >= quorum {
		if round == ^uint64(0) {
			delete(s.timeouts[height][round], tv.Validator)
			http.Error(w, "timeout round overflow", 400)
			return
		}
		s.currentRound = round + 1
		s.lastTimeout = TimeoutCertificate{Height: height, Round: round, Stake: stake}
		advanced = true
	}
	if err := s.persist(); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	go s.broadcast("/p2p/timeout", tv, "")
	json.NewEncoder(w).Encode(map[string]any{"accepted": true, "height": height, "round": s.currentRound, "timeout_stake": stake, "advanced": advanced, "certificate": s.lastTimeout})
}

func (s *State) timeoutStakeCheckedLocked(height, round uint64) (uint64, bool) {
	var stake uint64
	for id, tv := range s.timeouts[height][round] {
		val, ok := s.validators[id]
		if !ok || val.Jailed || tv.Height != height || tv.Round != round || tv.Validator != id || val.PubKey != tv.PubKey || val.Address != tv.Validator || !verifyTimeoutVote(tv) {
			continue
		}
		next, ok := checkedAddUint64(stake, val.Stake)
		if !ok {
			return 0, false
		}
		stake = next
	}
	return stake, true
}

func (s *State) timeoutStakeLocked(height, round uint64) uint64 {
	stake, ok := s.timeoutStakeCheckedLocked(height, round)
	if !ok {
		return 0
	}
	return stake
}
func (s *State) receiveTimeout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var tv TimeoutVote
	if decodeSingleJSON(r.Body, &tv) != nil {
		http.Error(w, "invalid JSON", 400)
		return
	}
	s.mu.Lock()
	val, ok := s.validators[tv.Validator]
	if !ok || val.Jailed || val.PubKey != tv.PubKey || !verifyTimeoutVote(tv) {
		s.mu.Unlock()
		http.Error(w, "invalid timeout vote", 400)
		return
	}
	if len(s.blocks) == 0 || s.blocks[len(s.blocks)-1].Height == ^uint64(0) || tv.Height != s.blocks[len(s.blocks)-1].Height+1 || tv.Round < s.currentRound {
		s.mu.Unlock()
		http.Error(w, "stale timeout vote", 400)
		return
	}
	if s.timeouts[tv.Height] == nil {
		s.timeouts[tv.Height] = map[uint64]map[string]TimeoutVote{}
	}
	if s.timeouts[tv.Height][tv.Round] == nil {
		s.timeouts[tv.Height][tv.Round] = map[string]TimeoutVote{}
	}
	bucket := s.timeouts[tv.Height][tv.Round]
	if old, exists := bucket[tv.Validator]; exists && old.Sig != tv.Sig {
		val.Jailed = true
		s.validators[tv.Validator] = val
		_ = s.persist()
		s.mu.Unlock()
		http.Error(w, "timeout equivocation", 400)
		return
	}
	bucket[tv.Validator] = tv
	stake, stakeOK := s.timeoutStakeCheckedLocked(tv.Height, tv.Round)
	quorum, quorumOK := s.checkedQuorumStakeLocked()
	if !stakeOK || !quorumOK {
		delete(bucket, tv.Validator)
		s.mu.Unlock()
		http.Error(w, "invalid timeout stake calculation", 500)
		return
	}
	advanced := false
	if stake >= quorum && tv.Round >= s.currentRound {
		if tv.Round == ^uint64(0) {
			delete(bucket, tv.Validator)
			s.mu.Unlock()
			http.Error(w, "timeout round overflow", 400)
			return
		}
		s.currentRound = tv.Round + 1
		s.lastTimeout = TimeoutCertificate{Height: tv.Height, Round: tv.Round, Stake: stake}
		advanced = true
	}
	err := s.persist()
	round := s.currentRound
	cert := s.lastTimeout
	s.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"accepted": true, "round": round, "timeout_stake": stake, "advanced": advanced, "certificate": cert})
}

func (s *State) receiveBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<20)
	var b Block
	if decodeSingleJSON(r.Body, &b) != nil {
		http.Error(w, "invalid JSON", 400)
		return
	}
	s.mu.Lock()
	err := s.applyBlockLocked(b)
	height := uint64(0)
	if len(s.blocks) > 0 {
		height = s.blocks[len(s.blocks)-1].Height
	}
	var pv ConsensusVote
	var havePV bool
	if err == nil {
		if x, e := s.makeConsensusVoteLocked("prevote", b); e == nil {
			s.ensureConsensusBucketLocked(x)
			s.consensus[x.Height][x.Round][x.Phase][x.Validator] = x
			pv, havePV = x, true
			_ = s.persist()
		}
	}
	s.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	go s.broadcastBlock(b)
	if havePV {
		go s.broadcast("/p2p/consensus-vote", pv, "")
	}
	json.NewEncoder(w).Encode(map[string]any{"accepted": true, "height": height, "hash": b.Hash, "prevote": havePV})
}

func (s *State) blocksJSON(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	json.NewEncoder(w).Encode(s.blocks)
}

func (s *State) broadcast(path string, payload any, skip string) {
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	for _, peer := range s.peers {
		if peer == skip {
			continue
		}
		base := strings.TrimRight(peer, "/")
		u, err := url.Parse(base + path)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, u.String(), strings.NewReader(string(body)))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		if secret := os.Getenv("ADUBA_P2P_SECRET"); secret != "" {
			req.Header.Set("X-ADUBA-P2P", secret)
		}
		resp, err := s.http.Do(req)
		if err == nil {
			resp.Body.Close()
		}
	}
}
func (s *State) broadcastTx(tx Transaction) { s.broadcast("/p2p/tx", tx, "") }
func (s *State) broadcastBlock(b Block)     { s.broadcast("/p2p/block", b, "") }

func (s *State) receiveTx(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var tx Transaction
	if decodeSingleJSON(r.Body, &tx) != nil {
		http.Error(w, "invalid JSON", 400)
		return
	}
	s.mu.Lock()
	err := s.validateTxLocked(tx)
	if err == nil {
		s.mempool[txID(tx)] = tx
	}
	s.mu.Unlock()
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	go s.broadcastTx(tx)
	json.NewEncoder(w).Encode(map[string]any{"accepted": true, "tx_id": txID(tx)})
}

type syncRequest struct {
	FromHeight uint64 `json:"from_height"`
	MaxBlocks  int    `json:"max_blocks"`
}
type syncResponse struct {
	ChainID      string                       `json:"chain_id"`
	Blocks       []Block                      `json:"blocks"`
	Certificates map[uint64]QuorumCertificate `json:"certificates"`
	Finalized    Finality                     `json:"finalized"`
	LockedHeight uint64                       `json:"locked_height"`
	LockedHash   string                       `json:"locked_hash"`
}

func (s *State) syncFromPeer(peer string) {
	base := strings.TrimRight(peer, "/")
	u, err := url.Parse(base + "/p2p/sync")
	if err != nil || u.Scheme == "" || u.Host == "" {
		return
	}

	s.mu.RLock()
	from := uint64(0)
	if len(s.blocks) > 0 {
		from = s.blocks[len(s.blocks)-1].Height + 1
	}
	s.mu.RUnlock()

	payload, err := json.Marshal(syncRequest{
		FromHeight: from,
		MaxBlocks:  16,
	})
	if err != nil {
		return
	}

	req, err := http.NewRequest(
		http.MethodPost,
		u.String(),
		strings.NewReader(string(payload)),
	)
	if err != nil {
		return
	}

	req.Header.Set("Content-Type", "application/json")
	if secret := os.Getenv("ADUBA_P2P_SECRET"); secret != "" {
		req.Header.Set("X-ADUBA-P2P", secret)
	}

	resp, err := s.http.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return
	}

	const maxSyncResponseBytes = 64 << 20
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSyncResponseBytes+1))
	if err != nil || len(body) > maxSyncResponseBytes {
		return
	}

	var out syncResponse
	if json.Unmarshal(body, &out) != nil || out.ChainID != ChainID {
		return
	}

	for _, b := range out.Blocks {
		s.mu.Lock()

		need := len(s.blocks) > 0 &&
			b.Height == s.blocks[len(s.blocks)-1].Height+1

		if !need {
			s.mu.Unlock()
			break
		}

		qc, hasQC := out.Certificates[b.Height]

		// Validate an available QC before applying its block.
		if hasQC {
			validQC := qc.Height == b.Height &&
				qc.Round == b.Round &&
				qc.Phase == "precommit" &&
				qc.BlockHash == b.Hash &&
				s.verifyCertificateLocked(qc)

			if !validQC {
				s.mu.Unlock()
				break
			}
		}

		errApply := s.applyBlockLocked(b)

		if errApply == nil && hasQC {
			s.certificates[b.Height] = qc
			if err := s.persist(); err != nil {
				delete(s.certificates, b.Height)
				errApply = err
			}
		}

		s.mu.Unlock()

		if errApply != nil {
			break
		}
	}

	s.mu.Lock()

	height := out.Finalized.Height
	qc, hasQC := out.Certificates[height]

	localBlockExists := height < uint64(len(s.blocks))
	localBlockMatches := false

	if localBlockExists {
		localBlock := s.blocks[int(height)]
		localBlockMatches = localBlock.Height == height &&
			localBlock.Hash == out.Finalized.BlockHash
	}

	validFinality := hasQC &&
		height > s.finalized.Height &&
		localBlockMatches &&
		qc.Height == height &&
		qc.Round == s.blocks[int(height)].Round &&
		qc.Phase == "precommit" &&
		qc.BlockHash == out.Finalized.BlockHash &&
		qc.Stake == out.Finalized.Stake &&
		s.verifyCertificateLocked(qc)

	if validFinality {
		oldFinalized := s.finalized
		oldLockedHeight := s.lockedHeight
		oldLockedHash := s.lockedHash

		oldQC, hadOldQC := s.certificates[height]

		s.certificates[height] = qc
		s.finalized = Finality{
			Height:    qc.Height,
			BlockHash: qc.BlockHash,
			Stake:     qc.Stake,
		}

		if qc.Height > s.lockedHeight {
			s.lockedHeight = qc.Height
			s.lockedHash = qc.BlockHash
		}

		if err := s.persist(); err != nil {
			s.finalized = oldFinalized
			s.lockedHeight = oldLockedHeight
			s.lockedHash = oldLockedHash

			if hadOldQC {
				s.certificates[height] = oldQC
			} else {
				delete(s.certificates, height)
			}
		}
	}

	s.mu.Unlock()
}

func (s *State) p2pSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var in syncRequest
	if decodeSingleJSON(r.Body, &in) != nil {
		http.Error(w, "invalid JSON", 400)
		return
	}
	if in.MaxBlocks <= 0 || in.MaxBlocks > 16 {
		in.MaxBlocks = 16
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if in.FromHeight > s.blocks[len(s.blocks)-1].Height {
		json.NewEncoder(w).Encode(syncResponse{ChainID: ChainID, Blocks: []Block{}, Certificates: map[uint64]QuorumCertificate{}, Finalized: s.finalized, LockedHeight: s.lockedHeight, LockedHash: s.lockedHash})
		return
	}
	start := int(in.FromHeight)
	if start < 0 || start >= len(s.blocks) {
		start = len(s.blocks) - 1
	}
	end := start + in.MaxBlocks
	if end > len(s.blocks) {
		end = len(s.blocks)
	}
	blocks := append([]Block(nil), s.blocks[start:end]...)
	certs := map[uint64]QuorumCertificate{}
	for h, qc := range s.certificates {
		if h >= in.FromHeight && h < uint64(end) {
			certs[h] = qc
		}
	}
	json.NewEncoder(w).Encode(syncResponse{ChainID: ChainID, Blocks: blocks, Certificates: certs, Finalized: s.finalized, LockedHeight: s.lockedHeight, LockedHash: s.lockedHash})
}

func (s *State) syncLoop(interval time.Duration, stop <-chan struct{}) {
	if interval <= 0 {
		interval = 3 * time.Second
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			for _, peer := range s.peers {
				s.syncFromPeer(peer)
			}
		case <-stop:
			return
		}
	}
}

func (s *State) mine(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", 405)
		return
	}
	s.mu.Lock()
	b, e := s.produceBlockLocked()
	var pv ConsensusVote
	var havePV bool
	if e == nil {
		if x, xerr := s.makeConsensusVoteLocked("prevote", b); xerr == nil {
			s.ensureConsensusBucketLocked(x)
			s.consensus[x.Height][x.Round][x.Phase][x.Validator] = x
			pv = x
			havePV = true
			_ = s.persist()
		}
	}
	s.mu.Unlock()
	if e != nil {
		http.Error(w, e.Error(), 400)
		return
	}
	go s.broadcastBlock(b)
	if havePV {
		go s.broadcast("/p2p/consensus-vote", pv, "")
	}
	json.NewEncoder(w).Encode(b)
}
func (s *State) runProducer(interval time.Duration, stop <-chan struct{}) {
	if interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.mu.Lock()
			if len(s.mempool) > 0 {
				if _, e := s.produceBlockLocked(); e != nil {
					log.Printf("block production error: %v", e)
				}
			}
			s.mu.Unlock()
		case <-stop:
			return
		}
	}
}
func p2pAuthHandler(next http.Handler, secret string, allowInsecure bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/p2p/") {
			if secret == "" && !allowInsecure {
				http.Error(w, "P2P authentication is not configured", http.StatusUnauthorized)
				return
			}
			if secret != "" {
				got := []byte(r.Header.Get("X-ADUBA-P2P"))
				want := []byte(secret)
				if subtle.ConstantTimeCompare(got, want) != 1 {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func main() {
	rpc := flag.String("rpc", ":8080", "HTTP RPC listen address")
	data := flag.String("data", "./data", "persistent data directory")
	interval := flag.Duration("block-interval", 0, "automatic block interval; 0 disables")
	nodeID := flag.String("node-id", "local-validator", "stable node/validator identifier")
	peerList := flag.String("peers", "", "comma-separated peer HTTP URLs, e.g. http://127.0.0.1:8081")
	p2pSecret := flag.String("p2p-secret", "", "shared secret required for /p2p/* endpoints")
	allowInsecureP2P := flag.Bool("allow-insecure-p2p", false, "allow unauthenticated P2P endpoints for local development only")
	validatorKey := flag.String("validator-key", "", "path to hex-encoded Ed25519 private key")
	flag.Parse()
	var peers []string
	for _, p := range strings.Split(*peerList, ",") {
		if p = strings.TrimSpace(p); p != "" {
			peers = append(peers, strings.TrimRight(p, "/"))
		}
	}
	_ = os.Setenv("ADUBA_P2P_SECRET", *p2pSecret)
	if len(peers) > 0 && *p2pSecret == "" && !*allowInsecureP2P {
		log.Fatal("P2P secret is required when peers are configured")
	}
	st, err := newStateWithError(*data, *nodeID, peers)
	if err != nil {
		log.Fatalf("state initialization failed: %v", err)
	}
	if *validatorKey != "" {
		b, err := os.ReadFile(*validatorKey)
		if err != nil {
			log.Fatal(err)
		}
		raw, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(raw) != ed25519.PrivateKeySize {
			log.Fatal("validator key must be 64-byte Ed25519 private key in hex")
		}
		st.signingKey = ed25519.PrivateKey(raw)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/status", st.status)
	mux.HandleFunc("/block/latest", st.latest)
	mux.HandleFunc("/balance", st.balance)
	mux.HandleFunc("/tx", st.tx)
	mux.HandleFunc("/mempool", st.mempoolJSON)
	mux.HandleFunc("/block/produce", st.mine)
	mux.HandleFunc("/blocks", st.blocksJSON)
	mux.HandleFunc("/p2p/tx", st.receiveTx)
	mux.HandleFunc("/p2p/block", st.receiveBlock)
	mux.HandleFunc("/p2p/sync", st.p2pSync)
	mux.HandleFunc("/validator/register", st.registerValidator)
	mux.HandleFunc("/validators", st.validatorsJSON)
	mux.HandleFunc("/vote", st.vote)
	mux.HandleFunc("/p2p/vote", st.receiveVote)
	mux.HandleFunc("/consensus/vote", st.consensusVote)
	mux.HandleFunc("/p2p/consensus-vote", st.receiveConsensusVote)
	mux.HandleFunc("/p2p/qc", st.receiveQC)
	mux.HandleFunc("/p2p/timeout", st.receiveTimeout)
	mux.HandleFunc("/consensus", st.consensusStatus)
	mux.HandleFunc("/consensus/timeout", st.timeoutRound)
	handler := p2pAuthHandler(mux, *p2pSecret, *allowInsecureP2P)
	stop := make(chan struct{})
	defer close(stop)
	go st.runProducer(*interval, stop)
	go st.syncLoop(3*time.Second, stop)
	log.Printf("ADUBA %s RPC listening on %s (data=%s node=%s peers=%d)", Version, *rpc, *data, *nodeID, len(peers))
	log.Fatal(http.ListenAndServe(*rpc, handler))
}

func validateStoredChain(blocks []Block) error {
	if len(blocks) == 0 {
		return errors.New("stored chain is empty")
	}

	gen := blocks[0]
	if gen.Height != 0 ||
		gen.PrevHash != "" ||
		gen.TxRoot != "genesis" ||
		gen.Proposer != "genesis" ||
		gen.Timestamp != GenesisTimestamp ||
		gen.Round != 0 ||
		gen.ProposalSig != "" ||
		len(gen.Transactions) != 0 ||
		gen.Hash != hashBlock(gen) {
		return errors.New("invalid genesis block")
	}

	for i := 1; i < len(blocks); i++ {
		prev := blocks[i-1]
		b := blocks[i]

		if prev.Height == ^uint64(0) || b.Height != prev.Height+1 {
			return fmt.Errorf("invalid block height at index %d", i)
		}
		if b.PrevHash != prev.Hash {
			return fmt.Errorf("previous hash mismatch at height %d", b.Height)
		}
		if len(b.Transactions) == 0 {
			return fmt.Errorf("empty block at height %d", b.Height)
		}
		if len(b.Transactions) > MaxTransactionsPerBlock {
			return fmt.Errorf("too many transactions at height %d", b.Height)
		}
		if b.TxRoot != txRoot(b.Transactions) {
			return fmt.Errorf("transaction root mismatch at height %d", b.Height)
		}
		if b.Hash != hashBlock(b) {
			return fmt.Errorf("block hash mismatch at height %d", b.Height)
		}
	}

	return nil
}
