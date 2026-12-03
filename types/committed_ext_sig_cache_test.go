package types

import (
	"testing"

	"github.com/stretchr/testify/require"

	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmttime "github.com/cometbft/cometbft/types/time"
)

func committedExtendedVoteSet(t *testing.T) (*VoteSet, *Vote, countingPubKey) {
	t.Helper()
	vote, pubKey := signedExtendedPrecommit(t)
	vote.ValidatorIndex = 0
	validators := NewValidatorSet([]*Validator{NewValidator(pubKey, 1)})
	voteSet := NewExtendedVoteSet(extSigChainID, vote.Height, vote.Round, cmtproto.PrecommitType, validators)
	added, err := voteSet.AddVote(vote)
	require.NoError(t, err)
	require.True(t, added)
	return voteSet, vote, pubKey
}

func BenchmarkVerifySignatureCached(b *testing.B) {
	privVal := NewMockPV()
	pubKey, err := privVal.GetPubKey()
	require.NoError(b, err)
	vote := &Vote{
		ValidatorAddress: pubKey.Address(),
		ValidatorIndex:   0,
		Height:           1,
		Timestamp:        cmttime.Now(),
		Type:             cmtproto.PrecommitType,
		BlockID:          makeBlockIDRandom(),
		Extension:        []byte("extension"),
		NonRpExtension:   []byte("non-replay-protected extension"),
	}
	protoVote := vote.ToProto()
	require.NoError(b, privVal.SignVote(extSigChainID, protoVote))
	vote.Signature = protoVote.Signature
	vote.ExtensionSignature = protoVote.ExtensionSignature
	vote.NonRpExtensionSignature = protoVote.NonRpExtensionSignature
	voteSet := NewExtendedVoteSet(extSigChainID, 1, 0, cmtproto.PrecommitType, NewValidatorSet([]*Validator{NewValidator(pubKey, 1)}))
	added, err := voteSet.AddVote(vote)
	require.NoError(b, err)
	require.True(b, added)
	voteSet.MakeExtendedCommit(ABCIParams{VoteExtensionsEnableHeight: 1})
	extSignBytes, _ := VoteExtensionSignBytes(extSigChainID, vote.ToProto())

	b.Run("hit", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if !VerifySignatureCached(pubKey, extSignBytes, vote.ExtensionSignature) {
				b.Fatal("cached signature rejected")
			}
		}
	})
	b.Run("miss", func(b *testing.B) {
		committedExtSigs.replace(nil)
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if !VerifySignatureCached(pubKey, extSignBytes, vote.ExtensionSignature) {
				b.Fatal("valid signature rejected")
			}
		}
	})
}

func resetCommittedExtSigs(t *testing.T) {
	t.Helper()
	committedExtSigs.replace(nil)
	t.Cleanup(func() { committedExtSigs.replace(nil) })
}

func TestVerifySignatureCachedUsesCommittedVoteExtensions(t *testing.T) {
	resetCommittedExtSigs(t)
	voteSet, vote, pubKey := committedExtendedVoteSet(t)
	voteSet.MakeExtendedCommit(ABCIParams{VoteExtensionsEnableHeight: 1})
	extSignBytes, nonRpSignBytes := VoteExtensionSignBytes(extSigChainID, vote.ToProto())

	*pubKey.verifies = 0
	require.True(t, VerifySignatureCached(pubKey, extSignBytes, vote.ExtensionSignature))
	require.True(t, VerifySignatureCached(pubKey, nonRpSignBytes, vote.NonRpExtensionSignature))
	require.Zero(t, *pubKey.verifies)

	require.True(t, VerifySignatureCached(pubKey, extSignBytes, vote.ExtensionSignature))
	require.Zero(t, *pubKey.verifies, "committed hits are not consumed")
}

func TestVerifySignatureCachedMissesAlwaysVerify(t *testing.T) {
	resetCommittedExtSigs(t)
	_, vote, pubKey := committedExtendedVoteSet(t)
	extSignBytes, _ := VoteExtensionSignBytes(extSigChainID, vote.ToProto())

	*pubKey.verifies = 0
	require.True(t, VerifySignatureCached(pubKey, extSignBytes, vote.ExtensionSignature))
	require.True(t, VerifySignatureCached(pubKey, extSignBytes, vote.ExtensionSignature))
	require.Equal(t, 2, *pubKey.verifies, "successful misses are not cached")

	require.False(t, VerifySignatureCached(pubKey, extSignBytes, []byte("bad signature")))
	require.False(t, VerifySignatureCached(pubKey, extSignBytes, []byte("bad signature")))
	require.Equal(t, 4, *pubKey.verifies, "failed misses are not cached")
}

func TestCommittedVoteExtensionsSwapAtEachCommit(t *testing.T) {
	resetCommittedExtSigs(t)
	firstSet, firstVote, firstKey := committedExtendedVoteSet(t)
	firstSet.MakeExtendedCommit(ABCIParams{VoteExtensionsEnableHeight: 1})
	firstSignBytes, _ := VoteExtensionSignBytes(extSigChainID, firstVote.ToProto())

	secondSet, secondVote, secondKey := committedExtendedVoteSet(t)
	secondSet.MakeExtendedCommit(ABCIParams{VoteExtensionsEnableHeight: 1})
	secondSignBytes, _ := VoteExtensionSignBytes(extSigChainID, secondVote.ToProto())

	*firstKey.verifies = 0
	require.True(t, VerifySignatureCached(firstKey, firstSignBytes, firstVote.ExtensionSignature))
	require.Equal(t, 1, *firstKey.verifies, "the previous commit must be evicted")

	*secondKey.verifies = 0
	require.True(t, VerifySignatureCached(secondKey, secondSignBytes, secondVote.ExtensionSignature))
	require.Zero(t, *secondKey.verifies)
}

func TestCommittedVoteExtensionsExcludeOtherBlocks(t *testing.T) {
	resetCommittedExtSigs(t)
	privVals := make([]MockPV, 4)
	validators := make([]*Validator, len(privVals))
	privByAddress := make(map[string]MockPV, len(privVals))
	for i := range privVals {
		privVals[i] = NewMockPV()
		validators[i] = privVals[i].ExtractIntoValidator(1)
		privByAddress[string(validators[i].Address)] = privVals[i]
	}
	validatorSet := NewValidatorSet(validators)
	voteSet := NewExtendedVoteSet(extSigChainID, 1, 0, cmtproto.PrecommitType, validatorSet)
	decidedBlock, otherBlock := makeBlockIDRandom(), makeBlockIDRandom()
	var decidedVote, otherVote *Vote
	var decidedKey, otherKey countingPubKey
	for i, validator := range validatorSet.Validators {
		blockID := decidedBlock
		if i == len(validatorSet.Validators)-1 {
			blockID = otherBlock
		}
		vote := &Vote{
			ValidatorAddress: validator.Address,
			ValidatorIndex:   int32(i),
			Height:           1,
			Round:            0,
			Timestamp:        cmttime.Now(),
			Type:             cmtproto.PrecommitType,
			BlockID:          blockID,
			Extension:        []byte("extension"),
			NonRpExtension:   []byte("non-replay-protected extension"),
		}
		protoVote := vote.ToProto()
		require.NoError(t, privByAddress[string(validator.Address)].SignVote(extSigChainID, protoVote))
		vote.Signature = protoVote.Signature
		vote.ExtensionSignature = protoVote.ExtensionSignature
		vote.NonRpExtensionSignature = protoVote.NonRpExtensionSignature
		added, err := voteSet.AddVote(vote)
		require.NoError(t, err)
		require.True(t, added)
		key := countingPubKey{PubKey: validator.PubKey, verifies: new(int)}
		if blockID.Equals(decidedBlock) {
			decidedVote, decidedKey = vote, key
		} else {
			otherVote, otherKey = vote, key
		}
	}

	voteSet.MakeExtendedCommit(ABCIParams{VoteExtensionsEnableHeight: 1})
	decidedSignBytes, _ := VoteExtensionSignBytes(extSigChainID, decidedVote.ToProto())
	otherSignBytes, _ := VoteExtensionSignBytes(extSigChainID, otherVote.ToProto())
	require.True(t, VerifySignatureCached(decidedKey, decidedSignBytes, decidedVote.ExtensionSignature))
	require.Zero(t, *decidedKey.verifies)
	require.True(t, VerifySignatureCached(otherKey, otherSignBytes, otherVote.ExtensionSignature))
	require.Equal(t, 1, *otherKey.verifies, "a valid vote for another block is not part of the committed tier")
}

func TestSigCacheReplaceIsBounded(t *testing.T) {
	cache := newSigCache(2)
	keys := [][32]byte{{1}, {2}, {3}}
	cache.replace(keys)
	require.Len(t, cache.seen, 2)
	require.True(t, cache.has(keys[0]))
	require.True(t, cache.has(keys[1]))
	require.False(t, cache.has(keys[2]))
}
