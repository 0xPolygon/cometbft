package state_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	dbm "github.com/cometbft/cometbft-db"

	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/libs/log"
	mpmocks "github.com/cometbft/cometbft/mempool/mocks"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
)

func makeStateWithPowers(
	t *testing.T,
	powers []int64,
) (sm.State, dbm.DB, map[string]types.PrivValidator) {
	t.Helper()

	vals := make([]types.GenesisValidator, len(powers))
	privVals := make(map[string]types.PrivValidator, len(powers))
	for i, power := range powers {
		pk := ed25519.GenPrivKeyFromSecret([]byte(fmt.Sprintf("median%d", i)))
		addr := pk.PubKey().Address()
		vals[i] = types.GenesisValidator{Address: addr, PubKey: pk.PubKey(), Power: power}
		privVals[addr.String()] = types.NewMockPVWithParams(pk, false, false)
	}
	s, err := sm.MakeGenesisState(&types.GenesisDoc{ChainID: chainID, Validators: vals})
	require.NoError(t, err)

	stateDB := dbm.NewMemDB()
	stateStore := sm.NewStore(stateDB, sm.StoreOptions{DiscardABCIResponses: false})
	require.NoError(t, stateStore.Save(s))
	return s, stateDB, privVals
}

// commitWithTimes signs the last block with one time per validator, picked by
// timeOf from the validator's index and power. A zero time leaves the validator absent.
func commitWithTimes(
	t *testing.T,
	state sm.State,
	privVals map[string]types.PrivValidator,
	timeOf func(idx int, power int64) time.Time,
) *types.Commit {
	t.Helper()

	vals := state.LastValidators
	sigs := make([]types.ExtendedCommitSig, vals.Size())
	for i := 0; i < vals.Size(); i++ {
		_, val := vals.GetByIndex(int32(i))
		ts := timeOf(i, val.VotingPower)
		if ts.IsZero() {
			sigs[i] = types.NewExtendedCommitSigAbsent()
			continue
		}
		vote, err := types.MakeVote(privVals[val.Address.String()], chainID, int32(i),
			state.LastBlockHeight, 0, cmtproto.PrecommitType, state.LastBlockID, ts)
		require.NoError(t, err)
		sigs[i] = vote.ExtendedCommitSig()
	}
	ec := &types.ExtendedCommit{
		Height:             state.LastBlockHeight,
		BlockID:            state.LastBlockID,
		ExtendedSignatures: sigs,
	}
	return ec.ToCommit()
}

// firstPowerTwo returns a timeOf that gives the first power-2 validator first,
// leaves the second one absent and gives everyone else rest.
func firstPowerTwo(first, rest time.Time) func(int, int64) time.Time {
	seen := 0
	return func(_ int, power int64) time.Time {
		if power != 2 {
			return rest
		}
		seen++
		switch seen {
		case 1:
			return first
		case 2:
			return time.Time{}
		default:
			return rest
		}
	}
}

// Validators of power 2/2/2/1 with one power-2 validator absent leave 5 present
// power. A power-2 validator holds floor(5/2) of it, which must not be enough
// to pick the block time on its own.
func TestMedianTimeWithHalfPresentPower(t *testing.T) {
	proxyApp := newTestApp()
	require.NoError(t, proxyApp.Start())
	t.Cleanup(func() { _ = proxyApp.Stop() })

	state, stateDB, privVals := makeStateWithPowers(t, []int64{2, 2, 2, 1})
	stateStore := sm.NewStore(stateDB, sm.StoreOptions{DiscardABCIResponses: false})
	mp := &mpmocks.Mempool{}
	mp.On("Lock").Return()
	mp.On("Unlock").Return()
	mp.On("FlushAppConn", mock.Anything).Return(nil)
	mp.On("Update", mock.Anything, mock.Anything, mock.Anything,
		mock.Anything, mock.Anything, mock.Anything).Return(nil)
	blockExec := sm.NewBlockExecutor(stateStore, log.TestingLogger(), proxyApp.Consensus(),
		mp, sm.EmptyEvidencePool{}, store.NewBlockStore(dbm.NewMemDB()))

	lastCommit := &types.Commit{}
	for height := int64(1); height <= 2; height++ {
		var (
			ext *types.ExtendedCommit
			err error
		)
		state, _, ext, err = makeAndCommitGoodBlock(
			state, height, lastCommit, state.Validators.GetProposer().Address, blockExec, privVals, nil)
		require.NoError(t, err, "height %d", height)
		lastCommit = ext.ToCommit()
	}

	// Blocks cache their hash and the executor skips a block it already
	// validated, so every check builds a fresh block.
	blockAt := func(commit *types.Commit, ts time.Time) *types.Block {
		block, err := makeBlock(state, 3, commit)
		require.NoError(t, err)
		if !ts.IsZero() {
			block.Time = ts
		}
		return block
	}

	t.Run("an old time from half the present power cannot stall the chain", func(t *testing.T) {
		old := state.LastBlockTime.Add(-time.Hour)
		later := state.LastBlockTime.Add(time.Second)
		commit := commitWithTimes(t, state, privVals, firstPowerTwo(old, later))

		block := blockAt(commit, time.Time{})
		require.True(t, later.Equal(block.Time),
			"proposer picked %v, want %v from the signers holding more than half the present power",
			block.Time, later)
		require.NoError(t, blockExec.ValidateBlock(state, block))

		require.ErrorContains(t, blockExec.ValidateBlock(state, blockAt(commit, old)),
			"not greater than last block time")
	})

	t.Run("a block built with the pre-fix median by an unpatched proposer validates", func(t *testing.T) {
		early := state.LastBlockTime.Add(time.Second)
		late := early.Add(time.Millisecond)
		commit := commitWithTimes(t, state, privVals, firstPowerTwo(early, late))

		require.True(t, late.Equal(blockAt(commit, time.Time{}).Time), "proposers use the strict median")
		require.NoError(t, blockExec.ValidateBlock(state, blockAt(commit, early)),
			"the pre-fix median must still be accepted")
		require.NoError(t, blockExec.ValidateBlock(state, blockAt(commit, late)))
		require.ErrorContains(t, blockExec.ValidateBlock(state, blockAt(commit, late.Add(time.Second))),
			"invalid block time")
	})
}
