package state

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	dbm "github.com/cometbft/cometbft-db"

	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/types"
)

// TestStoreLoadValidatorsMatchesStepwiseIncrement checks that a validator set
// rebuilt by LoadValidators from an earlier stored set has the same proposer
// priorities as the live chain, which calls IncrementProposerPriority(1) once
// per height. Before the fix, LoadValidators replayed the gap with a single
// bulk IncrementProposerPriority(gap) that rescaled priorities only once, so
// with uneven voting powers the reconstructed priorities diverged from the
// chain's (cometbft/cometbft#6226, issue #6225).
func TestStoreLoadValidatorsMatchesStepwiseIncrement(t *testing.T) {
	stateDB := dbm.NewMemDB()
	store := dbStore{db: stateDB}

	// Very uneven voting powers, with priorities inside the rescale window as
	// the live chain would leave them. Replaying 1233 heights from here makes
	// the per-step rescale change the result compared to a single rescale.
	powers := []int64{261113533340, 68232462847, 450, 305}
	priorities := []int64{174035147069, 271846407378, -297645770890, -148235783556}
	vals := make([]*types.Validator, len(powers))
	for i, p := range powers {
		pk := ed25519.GenPrivKeyFromSecret([]byte(fmt.Sprintf("stepwise-%d", i))).PubKey()
		vals[i] = types.NewValidator(pk, p)
	}
	valSet := types.NewValidatorSet(vals)
	for _, v := range valSet.Validators {
		for i, p := range powers {
			if v.VotingPower == p {
				v.ProposerPriority = priorities[i]
			}
		}
	}

	const (
		storedHeight = int64(1)
		gap          = int32(1233)
	)
	targetHeight := storedHeight + int64(gap)

	// Only the reference height stores the full set; the target height stores a
	// pointer back to it, so LoadValidators must reconstruct it.
	batch := stateDB.NewBatch()
	require.NoError(t, store.saveValidatorsInfo(storedHeight, storedHeight, valSet, batch))
	require.NoError(t, store.saveValidatorsInfo(targetHeight, storedHeight, valSet, batch))
	require.NoError(t, batch.WriteSync())
	require.NoError(t, batch.Close())

	expected := valSet.Copy()
	for i := int32(0); i < gap; i++ {
		expected.IncrementProposerPriority(1)
	}

	// Precondition: a single bulk increment (the old reconstruction) gives a
	// different result, so this test would fail with the old code.
	bulk := valSet.CopyIncrementProposerPriority(gap)
	differs := false
	for i := range bulk.Validators {
		if bulk.Validators[i].ProposerPriority != expected.Validators[i].ProposerPriority {
			differs = true
			break
		}
	}
	require.True(t, differs, "test inputs do not exercise mid-gap rescaling")

	loaded, err := store.LoadValidators(targetHeight)
	require.NoError(t, err)
	require.Equal(t, expected.Size(), loaded.Size())
	for i, v := range expected.Validators {
		assert.Equal(t, v.Address, loaded.Validators[i].Address)
		assert.Equal(t, v.ProposerPriority, loaded.Validators[i].ProposerPriority,
			"priority mismatch for validator %d", i)
	}
	assert.Equal(t, expected.GetProposer().Address, loaded.GetProposer().Address)
}
