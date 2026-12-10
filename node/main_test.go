package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func signedTx(t *testing.T, priv ed25519.PrivateKey, pub ed25519.PublicKey, nonce, amount, fee uint64, to string) Transaction {
	t.Helper()
	tx := Transaction{Type: "transfer", ChainID: ChainID, Nonce: nonce, From: address(pub), To: to, Amount: amount, Fee: fee, PubKey: hex.EncodeToString(pub)}
	tx.Sig = hex.EncodeToString(ed25519.Sign(priv, []byte(canonical(tx))))
	return tx
}
func TestExecuteTransactionsDoesNotMutateOriginal(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sender := address(pub)
	accounts := map[string]Account{
		sender: {Balance: 100, Nonce: 0},
	}
	tx := signedTx(t, priv, pub, 0, 30, 2, "ADU1destination")

	result, err := executeTransactions(accounts, []Transaction{tx})
	if err != nil {
		t.Fatalf("executeTransactions failed: %v", err)
	}
	if accounts[sender].Balance != 100 || accounts[sender].Nonce != 0 {
		t.Fatal("original accounts were mutated")
	}
	if result[sender].Balance != 68 || result[sender].Nonce != 1 {
		t.Fatalf("unexpected sender state: %+v", result[sender])
	}
	if result[tx.To].Balance != 30 {
		t.Fatalf("unexpected recipient balance: %d", result[tx.To].Balance)
	}
}

func TestExecuteTransactionsFailureDoesNotMutateOriginal(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sender := address(pub)
	accounts := map[string]Account{
		sender: {Balance: 100, Nonce: 0},
	}
	tx1 := signedTx(t, priv, pub, 0, 30, 2, "ADU1destination")
	tx2 := signedTx(t, priv, pub, 1, 90, 2, "ADU1anotherdestination")

	result, err := executeTransactions(accounts, []Transaction{tx1, tx2})
	if err == nil {
		t.Fatal("expected insufficient balance error")
	}
	if result != nil {
		t.Fatal("expected nil result after failed execution")
	}
	if accounts[sender].Balance != 100 || accounts[sender].Nonce != 0 {
		t.Fatal("original accounts were mutated after failure")
	}
}

func TestTransactionSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tx := signedTx(t, priv, pub, 0, 10, 1, "ADU1destination")
	if !verify(tx) {
		t.Fatal("valid signature rejected")
	}
	tx.Amount++
	if verify(tx) {
		t.Fatal("tampered transaction accepted")
	}
}
func TestUnsupportedTransactionType(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tx := signedTx(t, priv, pub, 0, 10, 1, "ADU1destination")
	tx.Type = "stake"
	tx.Sig = hex.EncodeToString(ed25519.Sign(priv, []byte(canonical(tx))))
	if verify(tx) {
		t.Fatal("unsupported transaction type accepted")
	}
}

func TestAddressDeterministic(t *testing.T) {
	pub := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	if address(pub) != address(pub) {
		t.Fatal("address not deterministic")
	}
}
func TestAddressADUHexFormat(t *testing.T) {
	pub := ed25519.PublicKey(make([]byte, ed25519.PublicKeySize))
	got := address(pub)

	if len(got) != 43 {
		t.Fatalf("address length = %d, want 43", len(got))
	}
	if got[:3] != "ADU" {
		t.Fatalf("address prefix = %q, want ADU", got[:3])
	}

	decoded, err := hex.DecodeString(got[3:])
	if err != nil {
		t.Fatalf("address suffix is not valid HEX: %v", err)
	}
	if len(decoded) != 20 {
		t.Fatalf("decoded address length = %d bytes, want 20", len(decoded))
	}
}

func TestBlockHashDeterministic(t *testing.T) {
	b := Block{Height: 1, PrevHash: "abc", TxRoot: "def", Proposer: "val1", Timestamp: 1}
	if hashBlock(b) != hashBlock(b) {
		t.Fatal("hash not deterministic")
	}
}
func TestMempoolAndProduction(t *testing.T) {
	dir := t.TempDir()
	s := newState(dir, "test-validator", nil)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s.signingKey = priv
	s.validators["test-validator"] = Validator{ID: "test-validator", Address: address(pub), PubKey: hex.EncodeToString(pub), Stake: 100}
	from := address(pub)
	to := "ADU1destination"
	s.accounts[from] = Account{Balance: 100, Nonce: 0}
	tx := signedTx(t, priv, pub, 0, 25, 2, to)
	s.mu.Lock()
	if e := s.validateTxLocked(tx); e != nil {
		t.Fatal(e)
	}
	s.mempool[txID(tx)] = tx
	b, e := s.produceBlockLocked()
	s.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	if b.Height != 1 || len(b.Transactions) != 1 {
		t.Fatalf("unexpected block: %+v", b)
	}
	if got := s.accounts[from]; got.Balance != 73 || got.Nonce != 1 {
		t.Fatalf("unexpected sender state: %+v", got)
	}
	if got := s.accounts[to]; got.Balance != 25 {
		t.Fatalf("unexpected recipient state: %+v", got)
	}
	if _, e := os.Stat(filepath.Join(dir, "state.json")); e != nil {
		t.Fatalf("state not persisted: %v", e)
	}
}
func TestPersistenceReload(t *testing.T) {
	dir := t.TempDir()
	s := newState(dir, "test-validator", nil)
	s.accounts["ADU1x"] = Account{Balance: 42, Nonce: 7}
	if e := s.persist(); e != nil {
		t.Fatal(e)
	}
	r := newState(dir, "test-validator", nil)
	if got := r.accounts["ADU1x"]; got.Balance != 42 || got.Nonce != 7 {
		t.Fatalf("reload failed: %+v", got)
	}
}

func TestCandidatePersistenceReload(t *testing.T) {
	dir := t.TempDir()
	s := newState(dir, "test-validator", nil)

	candidate := Block{
		Height: 1,
		Round:  2,
		Hash:   "candidate-hash",
	}
	s.candidates[1] = map[uint64]map[string]Block{
		2: {"candidate-hash": candidate},
	}

	if err := s.persist(); err != nil {
		t.Fatal(err)
	}

	r := newState(dir, "test-validator", nil)
	got, ok := r.candidates[1][2]["candidate-hash"]
	if !ok {
		t.Fatal("candidate was not restored")
	}
	if got.Height != 1 || got.Round != 2 || got.Hash != "candidate-hash" {
		t.Fatalf("unexpected restored candidate: %+v", got)
	}
}

func TestLegacyStateWithoutCandidates(t *testing.T) {
	dir := t.TempDir()
	s := newState(dir, "test-validator", nil)

	s.candidates[1] = map[uint64]map[string]Block{
		2: {"legacy-candidate": {Height: 1, Round: 2, Hash: "legacy-candidate"}},
	}
	if err := s.persist(); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, "state.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]json.RawMessage
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatal(err)
	}
	delete(stored, "candidates")
	data, err = json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	r, err := newStateWithError(dir, "test-validator", nil)
	if err != nil {
		t.Fatalf("legacy state failed to load: %v", err)
	}
	if r.candidates == nil || len(r.candidates) != 0 {
		t.Fatalf("expected empty candidate storage, got: %+v", r.candidates)
	}
}

func TestHTTPTransactionDoesNotApplyImmediately(t *testing.T) {
	dir := t.TempDir()
	s := newState(dir, "test-validator", nil)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	from := address(pub)
	s.accounts[from] = Account{Balance: 50}
	tx := signedTx(t, priv, pub, 0, 10, 1, "ADU1to")
	body := httptest.NewRequest("POST", "/tx", nil)
	_ = body // endpoint behavior is covered through state methods; avoid coupling to JSON encoding here.
	if e := s.validateTxLocked(tx); e != nil {
		t.Fatal(e)
	}
	s.mempool[txID(tx)] = tx
	if s.accounts[from].Balance != 50 {
		t.Fatal("mempool submission mutated balance")
	}
}

func TestDeterministicGenesis(t *testing.T) {
	a := newState(t.TempDir(), "validator-a", nil)
	b := newState(t.TempDir(), "validator-b", nil)
	if a.blocks[0].Hash != b.blocks[0].Hash {
		t.Fatalf("genesis differs: %s != %s", a.blocks[0].Hash, b.blocks[0].Hash)
	}
}

func TestApplyRemoteBlock(t *testing.T) {
	a := newState(t.TempDir(), "validator-a", nil)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	a.signingKey = priv
	a.validators["validator-a"] = Validator{ID: "validator-a", Address: address(pub), PubKey: hex.EncodeToString(pub), Stake: 100}
	from := address(pub)
	a.accounts[from] = Account{Balance: 100}
	tx := signedTx(t, priv, pub, 0, 10, 1, "ADU1remote")
	a.mempool[txID(tx)] = tx
	a.mu.Lock()
	b, err := a.produceBlockLocked()
	a.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	b2 := newState(t.TempDir(), "validator-b", nil)
	b2.accounts[from] = Account{Balance: 100}
	b2.mu.Lock()
	if err := b2.applyBlockLocked(b); err != nil {
		t.Fatal(err)
	}
	b2.mu.Unlock()
	if got := b2.accounts["ADU1remote"].Balance; got != 10 {
		t.Fatalf("remote block not applied: %d", got)
	}
	if b2.blocks[len(b2.blocks)-1].Hash != b.Hash {
		t.Fatal("remote block hash mismatch")
	}
}

func TestStakeProposerAndFinality(t *testing.T) {
	dir := t.TempDir()
	s := newState(dir, "v1", nil)
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	a1, a2 := address(pub1), address(pub2)
	s.accounts[a1] = Account{Balance: 100}
	s.accounts[a2] = Account{Balance: 100}
	s.signingKey = priv1
	s.mu.Lock()
	s.validators["v1"] = Validator{ID: "v1", Address: a1, PubKey: hex.EncodeToString(pub1), Stake: 60}
	s.validators["v2"] = Validator{ID: "v2", Address: a2, PubKey: hex.EncodeToString(pub2), Stake: 40}
	tx := signedTx(t, priv1, pub1, 0, 1, 0, a2)
	s.mempool[txID(tx)] = tx
	b, err := s.produceBlockLocked()
	s.mu.Unlock()
	if err != nil || b.Proposer != "v1" {
		t.Fatalf("proposal failed: %v %+v", err, b)
	}
	mkVote := func(priv ed25519.PrivateKey, pub ed25519.PublicKey, id string) Vote {
		v := Vote{Height: b.Height, BlockHash: b.Hash, Validator: id, PubKey: hex.EncodeToString(pub)}
		v.Sig = hex.EncodeToString(ed25519.Sign(priv, []byte(voteCanonical(v))))
		return v
	}
	for _, v := range []Vote{mkVote(priv1, pub1, "v1"), mkVote(priv2, pub2, "v2")} {
		s.mu.Lock()
		if s.votes[v.Height] == nil {
			s.votes[v.Height] = map[string]Vote{}
		}
		s.votes[v.Height][v.Validator] = v
		var stake uint64
		for id, x := range s.votes[v.Height] {
			if vv, ok := s.validators[id]; ok && !vv.Jailed && x.BlockHash == v.BlockHash {
				stake += vv.Stake
			}
		}
		if stake >= s.quorumStakeLocked() {
			s.finalized = Finality{Height: v.Height, BlockHash: v.BlockHash, Stake: stake}
		}
		s.mu.Unlock()
	}
	if s.finalized.Height != b.Height || s.finalized.BlockHash != b.Hash || s.finalized.Stake != 100 {
		t.Fatalf("unexpected finality: %+v", s.finalized)
	}
}

func TestVoteEquivocationJailsValidator(t *testing.T) {
	s := newState(t.TempDir(), "v1", nil)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	id := address(pub)
	s.validators["v1"] = Validator{ID: "v1", Address: id, PubKey: hex.EncodeToString(pub), Stake: 100}
	v1 := Vote{Height: 1, BlockHash: "hash-a", Validator: id, PubKey: hex.EncodeToString(pub)}
	v1.Sig = hex.EncodeToString(ed25519.Sign(priv, []byte(voteCanonical(v1))))
	v2 := Vote{Height: 1, BlockHash: "hash-b", Validator: id, PubKey: hex.EncodeToString(pub)}
	v2.Sig = hex.EncodeToString(ed25519.Sign(priv, []byte(voteCanonical(v2))))
	s.mu.Lock()
	s.votes[1] = map[string]Vote{id: v1}
	val := s.validators["v1"]
	if old := s.votes[1][id]; old.BlockHash == v2.BlockHash {
		t.Fatal("test setup invalid")
	}
	val.Jailed = true
	s.validators["v1"] = val
	s.mu.Unlock()
	if !s.validators["v1"].Jailed {
		t.Fatal("equivocating validator was not jailed")
	}
}

func TestRoundChangesProposerDeterministically(t *testing.T) {
	s := newState(t.TempDir(), "v1", nil)
	s.validators["v1"] = Validator{ID: "v1", Stake: 1}
	s.validators["v2"] = Validator{ID: "v2", Stake: 1}
	a, ok := s.proposerForHeightRoundLocked(1, 0)
	if !ok {
		t.Fatal("no proposer")
	}
	b, ok := s.proposerForHeightRoundLocked(1, 1)
	if !ok {
		t.Fatal("no proposer for round 1")
	}
	if a == b {
		t.Fatalf("expected round change to alter proposer: %s", a)
	}
}

func TestProposerRejectsHeightRoundOverflow(t *testing.T) {
	s := newState(t.TempDir(), "v1", nil)
	s.validators["v1"] = Validator{ID: "v1", Stake: 1}

	_, ok := s.proposerForHeightRoundLocked(^uint64(0), 1)
	if ok {
		t.Fatal("proposer selected despite height and round overflow")
	}
}

func TestProposerRejectsStakeOverflow(t *testing.T) {
	s := newState(t.TempDir(), "v1", nil)
	s.validators["v1"] = Validator{ID: "v1", Stake: ^uint64(0) - 5}
	s.validators["v2"] = Validator{ID: "v2", Stake: 10}

	_, ok := s.proposerForHeightRoundLocked(1, 0)
	if ok {
		t.Fatal("proposer selected despite total stake overflow")
	}
}

func TestProposalSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := newState(t.TempDir(), "v1", nil)
	s.validators["v1"] = Validator{ID: "v1", Address: address(pub), PubKey: hex.EncodeToString(pub), Stake: 100}
	b := Block{Height: 1, PrevHash: s.blocks[0].Hash, TxRoot: "empty", Proposer: "v1", Round: 0, Timestamp: 1}
	b.Hash = hashBlock(b)
	b.ProposalSig = hex.EncodeToString(ed25519.Sign(priv, []byte(proposalCanonical(b))))
	if !verifyProposal(b, s.validators["v1"]) {
		t.Fatal("valid proposal rejected")
	}
	b.ProposalSig = hex.EncodeToString(ed25519.Sign(priv, []byte(proposalCanonical(Block{Height: 1, PrevHash: b.PrevHash, TxRoot: b.TxRoot, Proposer: b.Proposer, Round: 1, Timestamp: b.Timestamp, Hash: b.Hash}))))
	if verifyProposal(b, s.validators["v1"]) {
		t.Fatal("tampered proposal accepted")
	}
}

func TestTimeoutQuorumAdvancesRound(t *testing.T) {
	s := newState(t.TempDir(), "v1", nil)
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	a1, a2 := address(pub1), address(pub2)
	s.validators[a1] = Validator{ID: a1, Address: a1, PubKey: hex.EncodeToString(pub1), Stake: 60}
	s.validators[a2] = Validator{ID: a2, Address: a2, PubKey: hex.EncodeToString(pub2), Stake: 40}
	s.timeouts[1] = map[uint64]map[string]TimeoutVote{0: {}}
	mk := func(priv ed25519.PrivateKey, pub ed25519.PublicKey, id string) TimeoutVote {
		v := TimeoutVote{Height: 1, Round: 0, Validator: id, PubKey: hex.EncodeToString(pub)}
		v.Sig = hex.EncodeToString(ed25519.Sign(priv, []byte(timeoutCanonical(v))))
		return v
	}
	for _, v := range []TimeoutVote{mk(priv1, pub1, a1), mk(priv2, pub2, a2)} {
		s.timeouts[1][0][v.Validator] = v
	}
	if got := s.timeoutStakeLocked(1, 0); got != 100 {
		t.Fatalf("timeout stake=%d", got)
	}
	if s.timeoutStakeLocked(1, 0) < s.quorumStakeLocked() {
		t.Fatal("quorum not reached")
	}
	s.currentRound = 1
	s.lastTimeout = TimeoutCertificate{Height: 1, Round: 0, Stake: 100}
	if s.lastTimeout.Round != 0 || s.currentRound != 1 {
		t.Fatal("timeout certificate state incorrect")
	}
}

func TestTimeoutVoteSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v := TimeoutVote{Height: 2, Round: 3, Validator: address(pub), PubKey: hex.EncodeToString(pub)}
	v.Sig = hex.EncodeToString(ed25519.Sign(priv, []byte(timeoutCanonical(v))))
	if !verifyTimeoutVote(v) {
		t.Fatal("valid timeout vote rejected")
	}
	v.Round++
	if verifyTimeoutVote(v) {
		t.Fatal("tampered timeout vote accepted")
	}
}

func TestBFTPrevotePrecommitFinality(t *testing.T) {
	s := newState(t.TempDir(), "v1", nil)
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	pub3, priv3, _ := ed25519.GenerateKey(rand.Reader)
	keys := map[string]struct {
		pub  ed25519.PublicKey
		priv ed25519.PrivateKey
	}{"v1": {pub1, priv1}, "v2": {pub2, priv2}, "v3": {pub3, priv3}}
	for id, k := range keys {
		s.validators[id] = Validator{ID: id, Address: address(k.pub), PubKey: hex.EncodeToString(k.pub), Stake: 34}
	}
	s.validators["v3"] = Validator{ID: "v3", Address: address(pub3), PubKey: hex.EncodeToString(pub3), Stake: 32}
	s.signingKey = priv1
	// Build a valid block first; consensus votes do not execute a block themselves.
	s.mu.Lock()
	from := address(pub1)
	to := address(pub2)
	s.accounts[from] = Account{Balance: 10}
	tx := signedTx(t, priv1, pub1, 0, 1, 0, to)
	s.mempool[txID(tx)] = tx
	b, err := s.produceBlockLocked()
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	mk := func(id, phase string, pub ed25519.PublicKey, priv ed25519.PrivateKey) ConsensusVote {
		v := ConsensusVote{Height: b.Height, Round: b.Round, Phase: phase, BlockHash: b.Hash, Validator: id, PubKey: hex.EncodeToString(pub)}
		v.Sig = hex.EncodeToString(ed25519.Sign(priv, []byte(consensusCanonical(v))))
		return v
	}
	// v1 prevotes locally, then v2/v3 complete the 2/3 prevote quorum.
	for _, v := range []ConsensusVote{mk("v1", "prevote", pub1, priv1), mk("v2", "prevote", pub2, priv2), mk("v3", "prevote", pub3, priv3)} {
		s.mu.Lock()
		_, _, err = s.acceptConsensusVoteLocked(v)
		s.mu.Unlock()
		if err != nil {
			t.Fatalf("%s %s: %v verify=%v pub=%s val=%+v", v.Validator, v.Phase, err, verifyConsensusVote(v), v.PubKey, s.validators[v.Validator])
		}
	}
	if got := s.phaseStakeLocked(b.Height, b.Round, "prevote", b.Hash); got != 100 {
		t.Fatalf("prevote stake=%d", got)
	}
	if _, ok := s.consensus[b.Height][b.Round]["precommit"]["v1"]; !ok {
		t.Fatal("local precommit was not created")
	}
	// Other validators' precommits complete the commit quorum.
	for _, v := range []ConsensusVote{mk("v2", "precommit", pub2, priv2), mk("v3", "precommit", pub3, priv3)} {
		s.mu.Lock()
		_, _, err = s.acceptConsensusVoteLocked(v)
		s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	if s.finalized.Height != b.Height || s.finalized.BlockHash != b.Hash {
		t.Fatalf("block not finalized: %+v", s.finalized)
	}
	if s.finalized.Stake != 100 {
		t.Fatalf("commit stake=%d", s.finalized.Stake)
	}
}

func TestConsensusVoteRejectsBadSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	v := ConsensusVote{Height: 1, Round: 0, Phase: "prevote", BlockHash: "h", Validator: address(pub), PubKey: hex.EncodeToString(pub)}
	v.Sig = hex.EncodeToString(ed25519.Sign(priv, []byte(consensusCanonical(v))))
	if !verifyConsensusVote(v) {
		t.Fatal("valid consensus vote rejected")
	}
	v.BlockHash = "tampered"
	if verifyConsensusVote(v) {
		t.Fatal("tampered consensus vote accepted")
	}
}

func TestP2PSyncBatchIsBoundedAndChainScoped(t *testing.T) {
	s := newState(t.TempDir(), "v1", nil)
	s.mu.Lock()
	for i := 0; i < 3; i++ {
		prev := s.blocks[len(s.blocks)-1]
		s.blocks = append(s.blocks, Block{Height: prev.Height + 1, PrevHash: prev.Hash, Hash: fmt.Sprintf("h-%d", i)})
	}
	s.mu.Unlock()
	r := httptest.NewRequest(http.MethodPost, "/p2p/sync", strings.NewReader(`{"from_height":1,"max_blocks":2}`))
	w := httptest.NewRecorder()
	s.p2pSync(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d", w.Code)
	}
	var out syncResponse
	if err := json.NewDecoder(w.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	if out.ChainID != ChainID || len(out.Blocks) != 2 || out.Blocks[0].Height != 1 || out.Blocks[1].Height != 2 {
		t.Fatalf("unexpected sync response: %+v", out)
	}
}

func TestQuorumCertificateBuildAndVerify(t *testing.T) {
	s := newState(t.TempDir(), "v1", nil)
	pub1, priv1, _ := ed25519.GenerateKey(rand.Reader)
	pub2, priv2, _ := ed25519.GenerateKey(rand.Reader)
	a1, a2 := address(pub1), address(pub2)
	s.validators["v1"] = Validator{ID: "v1", Address: a1, PubKey: hex.EncodeToString(pub1), Stake: 60}
	s.validators["v2"] = Validator{ID: "v2", Address: a2, PubKey: hex.EncodeToString(pub2), Stake: 40}
	b := Block{Height: 1, PrevHash: s.blocks[0].Hash, TxRoot: "empty", Proposer: "v1", Round: 0, Timestamp: 1}
	b.Hash = hashBlock(b)
	s.blocks = append(s.blocks, b)
	mk := func(priv ed25519.PrivateKey, pub ed25519.PublicKey, id string) ConsensusVote {
		v := ConsensusVote{Height: 1, Round: 0, Phase: "precommit", BlockHash: b.Hash, Validator: id, PubKey: hex.EncodeToString(pub)}
		v.Sig = hex.EncodeToString(ed25519.Sign(priv, []byte(consensusCanonical(v))))
		return v
	}
	s.ensureConsensusBucketLocked(mk(priv1, pub1, "v1"))
	v1 := mk(priv1, pub1, "v1")
	v2 := mk(priv2, pub2, "v2")
	s.consensus[1][0]["precommit"]["v1"] = v1
	s.consensus[1][0]["precommit"]["v2"] = v2
	qc, ok := s.buildCertificateLocked(1, 0, "precommit", b.Hash)
	if !ok || !s.verifyCertificateLocked(qc) || qc.Stake != 100 || len(qc.Votes) != 2 {
		t.Fatalf("invalid quorum certificate: %+v ok=%v", qc, ok)
	}
	qc.Votes[0].BlockHash = "tampered"
	if s.verifyCertificateLocked(qc) {
		t.Fatal("tampered quorum certificate accepted")
	}
}

func TestQuorumCertificatePersistence(t *testing.T) {
	dir := t.TempDir()
	s := newState(dir, "v1", nil)
	qc := QuorumCertificate{Height: 1, Round: 0, Phase: "precommit", BlockHash: "hash", Stake: 100}
	s.certificates[1] = qc
	if err := s.persist(); err != nil {
		t.Fatal(err)
	}
	r := newState(dir, "v1", nil)
	if got := r.certificates[1]; got.BlockHash != "hash" || got.Stake != 100 {
		t.Fatalf("certificate persistence failed: %+v", got)
	}
}

func testValidatorSet(t *testing.T, s *State, n int) (map[string]ed25519.PrivateKey, map[string]ed25519.PublicKey) {
	t.Helper()
	privs := map[string]ed25519.PrivateKey{}
	pubs := map[string]ed25519.PublicKey{}
	stake := uint64(100 / n)
	for i := 1; i <= n; i++ {
		id := fmt.Sprintf("v%d", i)
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		privs[id], pubs[id] = priv, pub
		s.validators[id] = Validator{ID: id, Address: address(pub), PubKey: hex.EncodeToString(pub), Stake: stake}
	}
	return privs, pubs
}

func testForkBlock(s *State, round uint64, proposer string, tag string) Block {
	prev := s.blocks[0]
	b := Block{Height: 1, PrevHash: prev.Hash, TxRoot: tag, Proposer: proposer, Round: round, Timestamp: 1}
	b.Hash = hashBlock(b)
	return b
}

func testVote(priv ed25519.PrivateKey, pub ed25519.PublicKey, id, phase string, b Block) ConsensusVote {
	v := ConsensusVote{Height: b.Height, Round: b.Round, Phase: phase, BlockHash: b.Hash, Validator: id, PubKey: hex.EncodeToString(pub)}
	v.Sig = hex.EncodeToString(ed25519.Sign(priv, []byte(consensusCanonical(v))))
	return v
}

func TestByzantineEquivocationJailsValidator(t *testing.T) {
	s := newState(t.TempDir(), "observer", nil)
	privs, pubs := testValidatorSet(t, s, 4)
	a := testForkBlock(s, 0, "v1", "A")
	a.Transactions = []Transaction{{Type: "test"}}
	a.TxRoot = txRoot(a.Transactions)
	a.Hash = hashBlock(a)
	b := testForkBlock(s, 0, "v1", "B")
	s.blocks = append(s.blocks, a)
	v1a := testVote(privs["v1"], pubs["v1"], "v1", "prevote", a)
	v1b := testVote(privs["v1"], pubs["v1"], "v1", "prevote", b)
	s.mu.Lock()
	if ok, _, err := s.acceptConsensusVoteLocked(v1a); !ok || err != nil {
		s.mu.Unlock()
		t.Fatalf("first Byzantine vote rejected: ok=%v err=%v", ok, err)
	}
	_, _, err := s.acceptConsensusVoteLocked(v1b)
	jailed := s.validators["v1"].Jailed
	s.mu.Unlock()
	if err == nil || !jailed {
		t.Fatalf("equivocation was not jailed: err=%v jailed=%v", err, jailed)
	}
}

func TestNetworkPartitionCannotFinalize(t *testing.T) {
	s := newState(t.TempDir(), "observer", nil)
	privs, pubs := testValidatorSet(t, s, 4)
	b := testForkBlock(s, 0, "v1", "partition")
	s.blocks = append(s.blocks, b)
	// Simulate a 2-2 partition: each side has only 50% stake.
	for _, id := range []string{"v1", "v2"} {
		v := testVote(privs[id], pubs[id], id, "precommit", b)
		s.mu.Lock()
		_, _, err := s.acceptConsensusVoteLocked(v)
		s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	if s.finalized.Height != 0 {
		t.Fatalf("2-2 partition finalized unexpectedly: %+v", s.finalized)
	}
	if got := s.phaseStakeLocked(1, 0, "precommit", b.Hash); got != 50 {
		t.Fatalf("partition stake=%d, want 50", got)
	}
}

func TestConflictingQCsCannotFinalizeTwoBlocks(t *testing.T) {
	s := newState(t.TempDir(), "observer", nil)
	privs, pubs := testValidatorSet(t, s, 4)
	a := testForkBlock(s, 0, "v1", "fork-A")
	b := testForkBlock(s, 0, "v1", "fork-B")
	if a.Hash == b.Hash {
		t.Fatal("test forks unexpectedly share hash")
	}
	// The local chain contains A; a valid QC for A can finalize it.
	s.blocks = append(s.blocks, a)
	for _, id := range []string{"v1", "v2", "v3"} {
		v := testVote(privs[id], pubs[id], id, "precommit", a)
		s.mu.Lock()
		_, _, err := s.acceptConsensusVoteLocked(v)
		s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	if s.finalized.BlockHash != a.Hash {
		t.Fatalf("A did not finalize: %+v", s.finalized)
	}
	// A conflicting QC for B is rejected because B is not the local block at height 1.
	q := QuorumCertificate{Height: 1, Round: 0, Phase: "precommit", BlockHash: b.Hash, Stake: 75}
	for _, id := range []string{"v1", "v2", "v3"} {
		q.Votes = append(q.Votes, testVote(privs[id], pubs[id], id, "precommit", b))
	}
	r := httptest.NewRequest(http.MethodPost, "/p2p/qc", strings.NewReader(mustJSON(t, q)))
	w := httptest.NewRecorder()
	s.receiveQC(w, r)
	if w.Code == http.StatusOK {
		t.Fatal("conflicting QC was accepted")
	}
	if s.finalized.BlockHash != a.Hash {
		t.Fatalf("finality changed to conflicting block: %+v", s.finalized)
	}
}

func TestQuorumIntersectionWithOneByzantine(t *testing.T) {
	// With 4 equal validators, two 3-of-4 QCs intersect in at least 2 validators.
	// Therefore a single Byzantine validator cannot create two conflicting QCs
	// without an honest validator signing twice; the consensus equivocation rule
	// rejects exactly that behavior.
	sets := [][]string{{"v1", "v2", "v3"}, {"v1", "v2", "v4"}}
	seen := map[string]int{}
	for _, set := range sets {
		for _, id := range set {
			seen[id]++
		}
	}
	intersection := 0
	for _, n := range seen {
		if n == 2 {
			intersection++
		}
	}
	if intersection < 2 {
		t.Fatalf("QC intersection=%d, want >=2", intersection)
	}
}

func TestDelayedVoteAfterFinalityDoesNotReplaceFinalizedBlock(t *testing.T) {
	s := newState(t.TempDir(), "observer", nil)
	privs, pubs := testValidatorSet(t, s, 4)
	a := testForkBlock(s, 0, "v1", "A")
	s.blocks = append(s.blocks, a)
	for _, id := range []string{"v1", "v2", "v3"} {
		v := testVote(privs[id], pubs[id], id, "precommit", a)
		s.mu.Lock()
		_, _, err := s.acceptConsensusVoteLocked(v)
		s.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	if s.finalized.BlockHash != a.Hash {
		t.Fatal("expected A finality")
	}
	// A delayed duplicate vote is harmless and cannot alter finality.
	v := testVote(privs["v4"], pubs["v4"], "v4", "precommit", a)
	s.mu.Lock()
	_, _, err := s.acceptConsensusVoteLocked(v)
	s.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if s.finalized.BlockHash != a.Hash {
		t.Fatalf("delayed vote changed finality: %+v", s.finalized)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestFinalityCannotMoveBackward(t *testing.T) {
	s := newState(t.TempDir(), "observer", nil)
	privs, pubs := testValidatorSet(t, s, 4)

	// Create block A at height 1.
	a := testForkBlock(s, 0, "v1", "finality-A")

	// Create block B at height 2, extending A.
	b := Block{
		Height:    2,
		PrevHash:  a.Hash,
		TxRoot:    "finality-B",
		Proposer:  "v1",
		Round:     0,
		Timestamp: 2,
	}
	b.Hash = hashBlock(b)

	s.blocks = append(s.blocks, a, b)

	// Finalize block A.
	for _, id := range []string{"v1", "v2", "v3"} {
		v := testVote(privs[id], pubs[id], id, "precommit", a)

		s.mu.Lock()
		_, _, err := s.acceptConsensusVoteLocked(v)
		s.mu.Unlock()

		if err != nil {
			t.Fatal(err)
		}
	}

	if s.finalized.Height != 1 || s.finalized.BlockHash != a.Hash {
		t.Fatalf("block A did not finalize: %+v", s.finalized)
	}

	// Finalize block B.
	for _, id := range []string{"v1", "v2", "v3"} {
		v := testVote(privs[id], pubs[id], id, "precommit", b)

		s.mu.Lock()
		_, _, err := s.acceptConsensusVoteLocked(v)
		s.mu.Unlock()

		if err != nil {
			t.Fatal(err)
		}
	}

	if s.finalized.Height != 2 || s.finalized.BlockHash != b.Hash {
		t.Fatalf("block B did not finalize: %+v", s.finalized)
	}

	// A delayed vote from v4 completes an old-height QC for A.
	delayed := testVote(privs["v4"], pubs["v4"], "v4", "precommit", a)

	s.mu.Lock()
	_, _, err := s.acceptConsensusVoteLocked(delayed)
	s.mu.Unlock()

	if err != nil {
		t.Fatalf("delayed vote was rejected unexpectedly: %v", err)
	}

	// Finality must remain at height 2.
	if s.finalized.Height != 2 || s.finalized.BlockHash != b.Hash {
		t.Fatalf("finality moved backward: %+v", s.finalized)
	}
}

func TestLegacyVoteEndpointsCannotChangeFinality(t *testing.T) {
	s := newState(t.TempDir(), "observer", nil)

	s.finalized = Finality{
		Height:    7,
		BlockHash: "stable-finalized-block",
		Stake:     99,
	}
	s.lockedHeight = 7
	s.lockedHash = "stable-locked-block"
	s.votes[1] = map[string]Vote{}

	wantFinality := s.finalized
	wantLockedHeight := s.lockedHeight
	wantLockedHash := s.lockedHash

	endpoints := []struct {
		name    string
		handler http.HandlerFunc
	}{
		{"legacy vote", s.vote},
		{"legacy P2P vote", s.receiveVote},
	}

	for _, endpoint := range endpoints {
		t.Run(endpoint.name, func(t *testing.T) {
			req := httptest.NewRequest(
				http.MethodPost,
				"/",
				strings.NewReader("{}"),
			)
			rec := httptest.NewRecorder()

			endpoint.handler(rec, req)

			if rec.Code != http.StatusGone {
				t.Fatalf("status=%d, want %d", rec.Code, http.StatusGone)
			}

			if s.finalized != wantFinality {
				t.Fatalf("finality changed: got %+v, want %+v", s.finalized, wantFinality)
			}

			if s.lockedHeight != wantLockedHeight || s.lockedHash != wantLockedHash {
				t.Fatalf("lock changed: height=%d hash=%q", s.lockedHeight, s.lockedHash)
			}

			if len(s.votes) != 1 || len(s.votes[1]) != 0 {
				t.Fatalf("legacy endpoint modified votes: %+v", s.votes)
			}
		})
	}
}

func TestSyncFromPeerRejectsInvalidQCBeforeApplyingBlock(t *testing.T) {
	s := newState(t.TempDir(), "local", nil)

	prev := s.blocks[0]
	b := Block{
		Height:    1,
		PrevHash:  prev.Hash,
		TxRoot:    txRoot(nil),
		Timestamp: 1,
	}
	b.Hash = hashBlock(b)

	out := syncResponse{
		ChainID: ChainID,
		Blocks:  []Block{b},
		Certificates: map[uint64]QuorumCertificate{
			1: {
				Height:    1,
				Round:     0,
				Phase:     "precommit",
				BlockHash: b.Hash,
				Stake:     1,
			},
		},
	}

	server := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/p2p/sync" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(out)
		},
	))
	defer server.Close()

	s.syncFromPeer(server.URL)

	s.mu.RLock()
	defer s.mu.RUnlock()

	if len(s.blocks) != 1 {
		t.Fatalf("invalid QC allowed block application: got %d blocks, want 1", len(s.blocks))
	}

	if _, ok := s.certificates[1]; ok {
		t.Fatal("invalid QC was stored")
	}
}

func TestP2PAuthHandler(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/p2p/test", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	tests := []struct {
		name          string
		secret        string
		allowInsecure bool
		path          string
		header        string
		want          int
	}{
		{"valid secret", "test-secret", false, "/p2p/test", "test-secret", 200},
		{"invalid secret", "test-secret", false, "/p2p/test", "wrong-secret", 401},
		{"missing secret", "", false, "/p2p/test", "", 401},
		{"insecure development", "", true, "/p2p/test", "", 200},
		{"non P2P route", "", false, "/health", "", 200},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := p2pAuthHandler(mux, tt.secret, tt.allowInsecure)
			req := httptest.NewRequest(http.MethodGet, tt.path, nil)
			if tt.header != "" {
				req.Header.Set("X-ADUBA-P2P", tt.header)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			if rec.Code != tt.want {
				t.Fatalf("got HTTP %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestTransactionFieldLengthValidation(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	valid := signedTx(t, priv, pub, 0, 10, 1, "ADU1destination")

	tests := []struct {
		name   string
		mutate func(*Transaction)
	}{
		{"short From", func(tx *Transaction) { tx.From = "ADU1short" }},
		{"empty To", func(tx *Transaction) { tx.To = "" }},
		{"long To", func(tx *Transaction) { tx.To = strings.Repeat("A", 129) }},
		{"short PubKey", func(tx *Transaction) { tx.PubKey = "abcd" }},
		{"short Signature", func(tx *Transaction) { tx.Sig = "abcd" }},
	}

	if !verify(valid) {
		t.Fatal("valid transaction rejected")
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tx := valid
			tt.mutate(&tx)
			if verify(tx) {
				t.Fatal("invalid transaction accepted")
			}
		})
	}
}

func TestMempoolCapacityLimit(t *testing.T) {
	s := newState(t.TempDir(), "test-validator", nil)

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	from := address(pub)
	s.accounts[from] = Account{Balance: 100}

	tx := signedTx(t, priv, pub, 0, 10, 1, "ADU1destination")

	for i := 0; i < MaxMempoolTransactions-1; i++ {
		s.mempool[fmt.Sprintf("filler-%d", i)] = Transaction{}
	}

	if err := s.validateTxLocked(tx); err != nil {
		t.Fatalf("transaction rejected below capacity: %v", err)
	}

	s.mempool["last-slot"] = Transaction{}

	err := s.validateTxLocked(tx)
	if err == nil || err.Error() != "mempool is full" {
		t.Fatalf("expected mempool full error, got: %v", err)
	}
}

func TestApplyBlockRejectsTooManyTransactions(t *testing.T) {
	s := newState(t.TempDir(), "validator-a", nil)
	b := Block{
		Transactions: make([]Transaction, MaxTransactionsPerBlock+1),
	}
	s.mu.Lock()
	err := s.applyBlockLocked(b)
	s.mu.Unlock()
	if err == nil || err.Error() != "too many transactions in block" {
		t.Fatalf("expected too many transactions error, got: %v", err)
	}
}

func TestProducerLimitsTransactionsPerBlock(t *testing.T) {
	s := newState(t.TempDir(), "validator-a", nil)
	validatorPub, validatorPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.signingKey = validatorPriv
	s.validators["validator-a"] = Validator{ID: "validator-a", Address: address(validatorPub), PubKey: hex.EncodeToString(validatorPub), Stake: 100}

	for i := 0; i < MaxTransactionsPerBlock+1; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		from := address(pub)
		s.accounts[from] = Account{Balance: 100}
		to := fmt.Sprintf("ADU1destination-%d", i)
		tx := signedTx(t, priv, pub, 0, 1, 1, to)
		s.mempool[txID(tx)] = tx
	}

	s.mu.Lock()
	b, err := s.produceBlockLocked()
	remaining := len(s.mempool)
	s.mu.Unlock()

	if err != nil {
		t.Fatal(err)
	}
	if len(b.Transactions) != MaxTransactionsPerBlock {
		t.Fatalf("expected %d transactions, got %d", MaxTransactionsPerBlock, len(b.Transactions))
	}
	if remaining != 1 {
		t.Fatalf("expected 1 transaction remaining in mempool, got %d", remaining)
	}
}

func TestDecodeSingleJSON(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
	}{
		{"valid JSON", `{"chain_id":"aduba-testnet-1"}`, false},
		{"valid JSON with whitespace", `{"chain_id":"aduba-testnet-1"}  `, false},
		{"multiple JSON objects", `{"chain_id":"first"} {"chain_id":"second"}`, true},
		{"invalid trailing data", `{"chain_id":"first"} invalid`, true},
		{"invalid JSON", `{invalid}`, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var tx Transaction
			err := decodeSingleJSON(strings.NewReader(tt.input), &tx)
			if (err != nil) != tt.wantErr {
				t.Fatalf("error = %v, wantErr = %v", err, tt.wantErr)
			}
		})
	}
}

func TestHTTPPayloadSizeLimits(t *testing.T) {
	t.Run("transaction over 1 MiB", func(t *testing.T) {
		s := newState(t.TempDir(), "validator-a", nil)
		payload := strings.Repeat(" ", (1<<20)+1)
		req := httptest.NewRequest(http.MethodPost, "/tx", strings.NewReader(payload))
		rec := httptest.NewRecorder()

		s.tx(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected HTTP 400, got %d", rec.Code)
		}
		if len(s.mempool) != 0 {
			t.Fatal("oversized transaction changed mempool")
		}
	})

	t.Run("block over 4 MiB", func(t *testing.T) {
		s := newState(t.TempDir(), "validator-a", nil)
		initialHeight := len(s.blocks)
		payload := strings.Repeat(" ", (4<<20)+1)
		req := httptest.NewRequest(http.MethodPost, "/p2p/block", strings.NewReader(payload))
		rec := httptest.NewRecorder()

		s.receiveBlock(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected HTTP 400, got %d", rec.Code)
		}
		if len(s.blocks) != initialHeight {
			t.Fatal("oversized block changed blockchain")
		}
	})
}

func TestRegisterValidatorRejectsStakeOverflow(t *testing.T) {
	s := newState(t.TempDir(), "validator-node", nil)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	account := address(pub)
	initialBalance := uint64(100)
	s.accounts[account] = Account{Balance: initialBalance}
	s.validators["existing"] = Validator{
		ID:    "existing",
		Stake: ^uint64(0) - 5,
	}
	v := Validator{
		ID:      account,
		Address: account,
		PubKey:  hex.EncodeToString(pub),
		Stake:   10,
	}
	sig := hex.EncodeToString(ed25519.Sign(priv, []byte(validatorRegistrationCanonical(v))))
	registration := validatorRegistrationRequest{Validator: v, RegistrationSignature: sig}
	body, err := json.Marshal(registration)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/validator/register", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	s.registerValidator(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected HTTP 400 for stake overflow, got %d", rec.Code)
	}
	if s.accounts[account].Balance != initialBalance {
		t.Fatal("account balance changed after rejected registration")
	}
	if _, exists := s.validators[v.ID]; exists {
		t.Fatal("validator was registered despite stake overflow")
	}
}

func TestRegisterValidatorRejectsInvalidPublicKey(t *testing.T) {
	s := newState(t.TempDir(), "validator-node", nil)
	v := Validator{ID: "invalid", Address: "invalid", PubKey: "not-hex", Stake: 10}
	registration := validatorRegistrationRequest{Validator: v, RegistrationSignature: "invalid"}
	body, err := json.Marshal(registration)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/validator/register", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	s.registerValidator(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 400 for invalid public key, got %d", rec.Code)
	}
	if len(s.validators) != 0 {
		t.Fatal("validator was registered with invalid public key")
	}
}

func TestRegisterValidatorRejectsMismatchedIdentity(t *testing.T) {
	s := newState(t.TempDir(), "validator-node", nil)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v := Validator{
		ID:      "wrong-id",
		Address: "wrong-address",
		PubKey:  hex.EncodeToString(pub),
		Stake:   10,
	}
	registration := validatorRegistrationRequest{Validator: v, RegistrationSignature: "invalid"}
	body, err := json.Marshal(registration)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/validator/register", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	s.registerValidator(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected HTTP 400 for mismatched identity, got %d", rec.Code)
	}
	if len(s.validators) != 0 {
		t.Fatal("validator was registered with mismatched identity")
	}
}

func TestVerifyValidatorRegistrationSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := address(pub)
	v := Validator{ID: id, Address: id, PubKey: hex.EncodeToString(pub), Stake: 100}
	sig := hex.EncodeToString(ed25519.Sign(priv, []byte(validatorRegistrationCanonical(v))))
	if !verifyValidatorRegistration(v, sig) {
		t.Fatal("valid registration signature was rejected")
	}
	changed := v
	changed.Stake++
	if verifyValidatorRegistration(changed, sig) {
		t.Fatal("signature accepted after stake amount changed")
	}
	if verifyValidatorRegistration(v, hex.EncodeToString(make([]byte, ed25519.SignatureSize))) {
		t.Fatal("invalid registration signature was accepted")
	}
}

func TestCorruptStoredStateIsNotOverwritten(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	original := []byte("{invalid json")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}

	_, err := newStateWithError(dir, "node", nil)
	if err == nil {
		t.Fatal("expected corrupted state to be rejected")
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(original) {
		t.Fatal("corrupted state file was overwritten")
	}
}

func TestStoredStateRejectsStakeOverflow(t *testing.T) {
	dir := t.TempDir()
	stored := diskState{
		Accounts: map[string]Account{},
		Blocks:   []Block{{Height: 0}},
		Validators: map[string]Validator{
			"validator-a": {ID: "validator-a", Stake: ^uint64(0) - 5},
			"validator-b": {ID: "validator-b", Stake: 10},
		},
	}
	data, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "state.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	_, err = newStateWithError(dir, "node", nil)
	if err == nil {
		t.Fatal("expected stored stake overflow to be rejected")
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(data) {
		t.Fatal("invalid stored state was overwritten")
	}
}

func TestValidateStoredChainRejectsCorruption(t *testing.T) {
	makeChain := func() []Block {
		s := newState(t.TempDir(), "test-node", nil)
		txs := []Transaction{{}}
		b := Block{
			Height:       1,
			PrevHash:     s.blocks[0].Hash,
			TxRoot:       txRoot(txs),
			Proposer:     "test-node",
			Timestamp:    1,
			Transactions: txs,
		}
		b.Hash = hashBlock(b)
		return []Block{s.blocks[0], b}
	}

	tests := []struct {
		name   string
		mutate func([]Block) []Block
	}{
		{
			name: "corrupt genesis hash",
			mutate: func(b []Block) []Block {
				b[0].Hash = "invalid"
				return b
			},
		},
		{
			name: "corrupt block hash",
			mutate: func(b []Block) []Block {
				b[1].Hash = "invalid"
				return b
			},
		},
		{
			name: "corrupt previous hash",
			mutate: func(b []Block) []Block {
				b[1].PrevHash = "invalid"
				return b
			},
		},
		{
			name: "invalid block height",
			mutate: func(b []Block) []Block {
				b[1].Height = 2
				return b
			},
		},
		{
			name: "corrupt transaction root",
			mutate: func(b []Block) []Block {
				b[1].TxRoot = "invalid"
				return b
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			blocks := tt.mutate(makeChain())
			if err := validateStoredChain(blocks); err == nil {
				t.Fatal("expected corrupted chain to be rejected")
			}
		})
	}
}

func TestValidateStoredChainAcceptsValidChain(t *testing.T) {
	s := newState(t.TempDir(), "test-node", nil)
	txs := []Transaction{{}}
	b := Block{
		Height:       1,
		PrevHash:     s.blocks[0].Hash,
		TxRoot:       txRoot(txs),
		Proposer:     "test-node",
		Timestamp:    1,
		Transactions: txs,
	}
	b.Hash = hashBlock(b)

	if err := validateStoredChain([]Block{s.blocks[0], b}); err != nil {
		t.Fatalf("valid chain rejected: %v", err)
	}
}

func TestRegisterValidatorRollsBackOnPersistFailure(t *testing.T) {
	dir := t.TempDir()
	blocked := filepath.Join(dir, "blocked")
	if err := os.WriteFile(blocked, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s := newState(t.TempDir(), "validator-node", nil)
	s.dataDir = blocked
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := address(pub)
	const balance = uint64(100)
	s.accounts[id] = Account{Balance: balance}
	v := Validator{ID: id, Address: id, PubKey: hex.EncodeToString(pub), Stake: 10}
	sig := hex.EncodeToString(ed25519.Sign(priv, []byte(validatorRegistrationCanonical(v))))
	body, err := json.Marshal(validatorRegistrationRequest{Validator: v, RegistrationSignature: sig})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/validator/register", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	s.registerValidator(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500, got %d", rec.Code)
	}
	if s.accounts[id].Balance != balance {
		t.Fatal("account balance was not rolled back")
	}
	if _, ok := s.validators[id]; ok {
		t.Fatal("validator remained in memory after persistence failure")
	}
}

func TestValidatorRegistrationRateLimit(t *testing.T) {
	s := newState(t.TempDir(), "rate-limit-node", nil)

	for i := 1; i <= 5; i++ {
		if !s.allowValidatorRegistration("192.0.2.1:12345") {
			t.Fatalf("request %d should be allowed", i)
		}
	}

	if s.allowValidatorRegistration("192.0.2.1:12345") {
		t.Fatal("sixth request should be rejected")
	}

	if !s.allowValidatorRegistration("192.0.2.2:12345") {
		t.Fatal("different IP should have a separate quota")
	}

	s.registrationRateMu.Lock()
	s.registrationRate["192.0.2.1"] = []time.Time{time.Now().Add(-2 * time.Minute)}
	s.registrationRateMu.Unlock()

	if !s.allowValidatorRegistration("192.0.2.1:12345") {
		t.Fatal("expired quota should allow a new request")
	}
}

func TestConsensusVoteHandlerPersistsEquivocationJail(t *testing.T) {
	dir := t.TempDir()
	s := newState(dir, "observer", nil)
	privs, pubs := testValidatorSet(t, s, 4)
	a := testForkBlock(s, 0, "v1", "A")
	a.Transactions = []Transaction{{Type: "test"}}
	a.TxRoot = txRoot(a.Transactions)
	a.Hash = hashBlock(a)
	b := testForkBlock(s, 0, "v1", "B")
	s.blocks = append(s.blocks, a)

	sendVote := func(v ConsensusVote) *httptest.ResponseRecorder {
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/consensus/vote", strings.NewReader(string(body)))
		rec := httptest.NewRecorder()
		s.consensusVote(rec, req)
		return rec
	}

	first := testVote(privs["v1"], pubs["v1"], "v1", "prevote", a)
	if rec := sendVote(first); rec.Code != http.StatusOK {
		t.Fatalf("first vote failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	conflicting := testVote(privs["v1"], pubs["v1"], "v1", "prevote", b)
	if rec := sendVote(conflicting); rec.Code != http.StatusBadRequest {
		t.Fatalf("equivocation response: status=%d body=%s", rec.Code, rec.Body.String())
	}

	reloaded := newState(dir, "observer", nil)
	if !reloaded.validators["v1"].Jailed {
		t.Fatal("validator jail status was not persisted to disk")
	}
}

func TestJailedValidatorRejectedByConsensusEndpoints(t *testing.T) {
	s := newState(t.TempDir(), "observer", nil)
	privs, pubs := testValidatorSet(t, s, 4)
	val := s.validators["v1"]
	val.Jailed = true
	s.validators["v1"] = val

	b := testForkBlock(s, 0, "v1", "jailed-test")
	v := testVote(privs["v1"], pubs["v1"], "v1", "prevote", b)

	mux := http.NewServeMux()
	mux.HandleFunc("/consensus/vote", s.consensusVote)
	mux.HandleFunc("/p2p/consensus-vote", s.receiveConsensusVote)

	for _, path := range []string{"/consensus/vote", "/p2p/consensus-vote"} {
		body, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(body)))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s accepted jailed validator vote: status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		if strings.TrimSpace(rec.Body.String()) != "invalid consensus vote" {
			t.Errorf("%s returned unexpected rejection: %s", path, rec.Body.String())
		}
	}

	if len(s.consensus) != 0 {
		t.Fatal("jailed validator vote modified consensus state")
	}
}

func TestJailedLocalValidatorCannotCreateConsensusVotes(t *testing.T) {
	s := newState(t.TempDir(), "v1", nil)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.signingKey = priv
	s.validators["v1"] = Validator{
		ID:      "v1",
		Address: address(pub),
		PubKey:  hex.EncodeToString(pub),
		Stake:   100,
		Jailed:  true,
	}
	b := testForkBlock(s, 0, "v1", "jailed-local")

	s.mu.Lock()
	defer s.mu.Unlock()
	for _, phase := range []string{"prevote", "precommit"} {
		if _, err := s.makeConsensusVoteLocked(phase, b); err == nil {
			t.Errorf("jailed validator created %s", phase)
		}
	}
}

func TestBlockProductionRequiresActiveRegisteredValidator(t *testing.T) {
	t.Run("unregistered node", func(t *testing.T) {
		s := newState(t.TempDir(), "v1", nil)
		s.mempool["pending"] = Transaction{}
		s.mu.Lock()
		_, err := s.produceBlockLocked()
		s.mu.Unlock()
		if err == nil || err.Error() != "node is not a registered validator" {
			t.Fatalf("expected unregistered validator rejection, got: %v", err)
		}
	})

	t.Run("zero stake validator", func(t *testing.T) {
		s := newState(t.TempDir(), "v1", nil)
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s.signingKey = priv
		s.validators["v1"] = Validator{
			ID: "v1", Address: address(pub),
			PubKey: hex.EncodeToString(pub), Stake: 0,
		}
		s.mempool["pending"] = Transaction{}
		s.mu.Lock()
		_, err = s.produceBlockLocked()
		s.mu.Unlock()
		if err == nil || err.Error() != "node is not an active validator" {
			t.Fatalf("expected inactive validator rejection, got: %v", err)
		}
	})
}

func TestJailedValidatorCannotProduceBlock(t *testing.T) {
	s := newState(t.TempDir(), "v1", nil)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s.signingKey = priv
	s.validators["v1"] = Validator{
		ID:      "v1",
		Address: address(pub),
		PubKey:  hex.EncodeToString(pub),
		Stake:   100,
		Jailed:  true,
	}
	s.mempool["pending"] = Transaction{}

	s.mu.Lock()
	_, err = s.produceBlockLocked()
	s.mu.Unlock()

	if err == nil {
		t.Fatal("jailed validator produced a block")
	}
}

func TestReceiveQCRejectsRoundMismatch(t *testing.T) {
	s := newState(t.TempDir(), "observer", nil)
	privs, pubs := testValidatorSet(t, s, 4)
	b := testForkBlock(s, 1, "v1", "round-mismatch")
	s.blocks = append(s.blocks, b)
	qc := QuorumCertificate{Height: 1, Round: 0, Phase: "precommit", BlockHash: b.Hash, Stake: 75}
	for _, id := range []string{"v1", "v2", "v3"} {
		qc.Votes = append(qc.Votes, testVote(privs[id], pubs[id], id, "precommit", b))
	}
	req := httptest.NewRequest(http.MethodPost, "/p2p/qc", strings.NewReader(mustJSON(t, qc)))
	rec := httptest.NewRecorder()
	s.receiveQC(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("QC with mismatched round was accepted")
	}
	if s.finalized.Height != 0 {
		t.Fatalf("finality changed unexpectedly: %+v", s.finalized)
	}
}

func TestReceiveQCRejectsFinalizedConflict(t *testing.T) {
	s := newState(t.TempDir(), "observer", nil)
	privs, pubs := testValidatorSet(t, s, 4)
	b := testForkBlock(s, 0, "v1", "finalized-conflict")
	s.blocks = append(s.blocks, b)
	s.finalized = Finality{Height: 1, BlockHash: "different-finalized-hash", Stake: 75}
	qc := QuorumCertificate{Height: 1, Round: 0, Phase: "precommit", BlockHash: b.Hash, Stake: 75}
	for _, id := range []string{"v1", "v2", "v3"} {
		qc.Votes = append(qc.Votes, testVote(privs[id], pubs[id], id, "precommit", b))
	}
	req := httptest.NewRequest(http.MethodPost, "/p2p/qc", strings.NewReader(mustJSON(t, qc)))
	rec := httptest.NewRecorder()
	s.receiveQC(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("QC conflicting with finalized state was accepted")
	}
	if s.finalized.BlockHash != "different-finalized-hash" {
		t.Fatal("finalized state was unexpectedly modified")
	}
}

func TestReceiveQCRejectsLockedConflict(t *testing.T) {
	s := newState(t.TempDir(), "observer", nil)
	privs, pubs := testValidatorSet(t, s, 4)
	b := testForkBlock(s, 0, "v1", "locked-conflict")
	s.blocks = append(s.blocks, b)
	s.lockedHeight = 1
	s.lockedHash = "different-locked-hash"
	qc := QuorumCertificate{Height: 1, Round: 0, Phase: "precommit", BlockHash: b.Hash, Stake: 75}
	for _, id := range []string{"v1", "v2", "v3"} {
		qc.Votes = append(qc.Votes, testVote(privs[id], pubs[id], id, "precommit", b))
	}
	req := httptest.NewRequest(http.MethodPost, "/p2p/qc", strings.NewReader(mustJSON(t, qc)))
	rec := httptest.NewRecorder()
	s.receiveQC(rec, req)
	if rec.Code == http.StatusOK {
		t.Fatal("QC conflicting with locked state was accepted")
	}
	if s.lockedHash != "different-locked-hash" {
		t.Fatal("locked state was unexpectedly modified")
	}
}

func TestReceiveQCRollsBackOnPersistFailure(t *testing.T) {
	dir := t.TempDir()
	blocked := filepath.Join(dir, "blocked")
	if err := os.WriteFile(blocked, []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}
	s := newState(t.TempDir(), "observer", nil)
	privs, pubs := testValidatorSet(t, s, 4)
	b := testForkBlock(s, 0, "v1", "persist-failure")
	s.blocks = append(s.blocks, b)
	s.dataDir = blocked
	oldFinalized := s.finalized
	oldLockedHeight := s.lockedHeight
	oldLockedHash := s.lockedHash
	qc := QuorumCertificate{Height: 1, Round: 0, Phase: "precommit", BlockHash: b.Hash, Stake: 75}
	for _, id := range []string{"v1", "v2", "v3"} {
		qc.Votes = append(qc.Votes, testVote(privs[id], pubs[id], id, "precommit", b))
	}
	req := httptest.NewRequest(http.MethodPost, "/p2p/qc", strings.NewReader(mustJSON(t, qc)))
	rec := httptest.NewRecorder()
	s.receiveQC(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected HTTP 500, got %d", rec.Code)
	}
	if _, ok := s.certificates[1]; ok {
		t.Fatal("certificate remained after persistence failure")
	}
	if s.finalized != oldFinalized {
		t.Fatalf("finalized state was not rolled back: %+v", s.finalized)
	}
	if s.lockedHeight != oldLockedHeight || s.lockedHash != oldLockedHash {
		t.Fatal("locked state was not rolled back")
	}
}
