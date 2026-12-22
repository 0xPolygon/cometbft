package types

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cometbft/cometbft/crypto"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/crypto/secp256k1"
	cmtproto "github.com/cometbft/cometbft/proto/tendermint/types"
	cmttime "github.com/cometbft/cometbft/types/time"
)

const extSigChainID = "test_chain_id"

type countingPubKey struct {
	crypto.PubKey
	verifies *int
}

func (k countingPubKey) VerifySignature(msg, sig []byte) bool {
	*k.verifies++
	return k.PubKey.VerifySignature(msg, sig)
}

func signedExtendedPrecommit(t *testing.T) (*Vote, countingPubKey) {
	t.Helper()
	privVal := NewMockPV()
	pk, err := privVal.GetPubKey()
	require.NoError(t, err)
	vote := &Vote{
		ValidatorAddress: pk.Address(),
		Height:           1,
		Timestamp:        cmttime.Now(),
		Type:             cmtproto.PrecommitType,
		BlockID:          makeBlockIDRandom(),
		Extension:        []byte("extension"),
		NonRpExtension:   []byte("non_replay_protected_extension"),
	}
	v := vote.ToProto()
	require.NoError(t, privVal.SignVote(extSigChainID, v))
	vote.Signature = v.Signature
	vote.ExtensionSignature = v.ExtensionSignature
	vote.NonRpExtensionSignature = v.NonRpExtensionSignature
	return vote, countingPubKey{PubKey: pk, verifies: new(int)}
}

func TestVerifyVoteAndExtensionReusesVerifiedExtension(t *testing.T) {
	vote, pk := signedExtendedPrecommit(t)

	require.NoError(t, vote.VerifyExtension(extSigChainID, pk))
	require.Equal(t, 2, *pk.verifies)

	*pk.verifies = 0
	require.NoError(t, vote.VerifyVoteAndExtension(extSigChainID, pk))
	require.Equal(t, 1, *pk.verifies, "only the vote signature is verified again")

	*pk.verifies = 0
	require.NoError(t, vote.VerifyVoteAndExtension(extSigChainID, pk))
	require.Equal(t, 3, *pk.verifies, "a cached verification is used once")
}

func TestVerifyVoteAndExtensionDoesNotReuseForOtherInputs(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(vote *Vote)
	}{
		{
			name:   "different extension",
			mutate: func(vote *Vote) { vote.Extension = []byte("other") },
		},
		{
			name:   "different non-replay-protected extension",
			mutate: func(vote *Vote) { vote.NonRpExtension = []byte("other") },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vote, pk := signedExtendedPrecommit(t)
			require.NoError(t, vote.VerifyExtension(extSigChainID, pk))

			tt.mutate(vote)
			require.ErrorIs(t, vote.VerifyVoteAndExtension(extSigChainID, pk), ErrVoteInvalidSignature)
		})
	}
}

func TestVerifyExtensionDoesNotRememberInvalidSignatures(t *testing.T) {
	vote, pk := signedExtendedPrecommit(t)
	good := vote.ExtensionSignature
	vote.ExtensionSignature = []byte("bad signature")
	require.ErrorIs(t, vote.VerifyExtension(extSigChainID, pk), ErrVoteInvalidSignature)
	require.ErrorIs(t, vote.VerifyVoteAndExtension(extSigChainID, pk), ErrVoteInvalidSignature)

	// The non-replay-protected signature was never checked above, so nothing is cached for it either.
	vote.ExtensionSignature = good
	*pk.verifies = 0
	require.NoError(t, vote.VerifyVoteAndExtension(extSigChainID, pk))
	require.Equal(t, 3, *pk.verifies)
}

func TestSigCacheKeySeparatesParts(t *testing.T) {
	pk := ed25519.GenPrivKey().PubKey()
	base := sigCacheKey(pk, []byte("ab"), []byte("c"))
	require.Equal(t, base, sigCacheKey(pk, []byte("ab"), []byte("c")))
	require.NotEqual(t, base, sigCacheKey(pk, []byte("a"), []byte("bc")))
	require.NotEqual(t, base, sigCacheKey(pk, []byte("ab"), []byte("d")))
	require.NotEqual(t, base, sigCacheKey(ed25519.GenPrivKey().PubKey(), []byte("ab"), []byte("c")))
}

func TestSigCacheBounded(t *testing.T) {
	c := newSigCache(2)
	k1, k2, k3 := [32]byte{1}, [32]byte{2}, [32]byte{3}
	c.add(k1)
	c.add(k2)
	require.Len(t, c.seen, 2)
	c.add(k3)
	require.Len(t, c.seen, 1, "a full cache starts over")
	require.False(t, c.take(k1))
	require.True(t, c.take(k3))
	require.False(t, c.take(k3))
}

// BenchmarkVerifyExtendedPrecommit measures what a received precommit costs:
// consensus verifies its extension, then the vote set verifies the vote and
// the extension.
func BenchmarkVerifyExtendedPrecommit(b *testing.B) {
	privVal := NewMockPVWithParams(secp256k1.GenPrivKey(), false, false)
	pk, err := privVal.GetPubKey()
	require.NoError(b, err)
	vote := &Vote{
		ValidatorAddress: pk.Address(),
		Height:           1,
		Timestamp:        cmttime.Now(),
		Type:             cmtproto.PrecommitType,
		BlockID:          makeBlockIDRandom(),
		Extension:        make([]byte, 1024),
		NonRpExtension:   make([]byte, 64),
	}
	v := vote.ToProto()
	require.NoError(b, privVal.SignVote(extSigChainID, v))
	vote.Signature = v.Signature
	vote.ExtensionSignature = v.ExtensionSignature
	vote.NonRpExtensionSignature = v.NonRpExtensionSignature

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := vote.VerifyExtension(extSigChainID, pk); err != nil {
			b.Fatal(err)
		}
		if err := vote.VerifyVoteAndExtension(extSigChainID, pk); err != nil {
			b.Fatal(err)
		}
	}
}
