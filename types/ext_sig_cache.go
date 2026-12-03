package types

import (
	"crypto/sha256"
	"encoding/binary"
	"sync"

	"github.com/cometbft/cometbft/crypto"
)

// maxVerifiedExtSigs bounds the cache well above the extension signatures of
// one height, so entries that are never looked up again can't accumulate.
const maxVerifiedExtSigs = 4096

// A commit contains at most two extension signatures per validator. The old
// committed map remains reachable while a replacement is built, so peak
// entries are bounded at four per validator.
const maxCommittedExtSigs = 2 * MaxVotesCount

// verifiedExtSigs holds vote extension signatures that VerifyExtension
// accepted. Consensus verifies a precommit's extension before the application
// sees it, and the vote set verifies it again when the vote is added; this
// lets the second check reuse the first. An entry matches only the same key,
// sign bytes and signature, so a hit gives the result a fresh verification
// would.
var verifiedExtSigs = newSigCache(maxVerifiedExtSigs)

// committedExtSigs retains successful checks for exactly the latest extended
// commit. The application receives that commit at the next height.
var committedExtSigs = newSigCache(maxCommittedExtSigs)

type sigCache struct {
	mtx  sync.Mutex
	max  int
	seen map[[sha256.Size]byte]struct{}
}

func newSigCache(maxEntries int) *sigCache {
	return &sigCache{max: maxEntries, seen: make(map[[sha256.Size]byte]struct{})}
}

func sigCacheKey(pubKey crypto.PubKey, signBytes, sig []byte) [sha256.Size]byte {
	h := sha256.New()
	for _, part := range [][]byte{[]byte(pubKey.Type()), pubKey.Bytes(), signBytes, sig} {
		var n [binary.MaxVarintLen64]byte
		h.Write(n[:binary.PutUvarint(n[:], uint64(len(part)))])
		h.Write(part)
	}
	var key [sha256.Size]byte
	h.Sum(key[:0])
	return key
}

func (c *sigCache) add(key [sha256.Size]byte) {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	if len(c.seen) >= c.max {
		clear(c.seen)
	}
	c.seen[key] = struct{}{}
}

// take reports whether key was cached and drops it: each verification is
// reused at most once.
func (c *sigCache) take(key [sha256.Size]byte) bool {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	_, ok := c.seen[key]
	delete(c.seen, key)
	return ok
}

func (c *sigCache) has(key [sha256.Size]byte) bool {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	_, ok := c.seen[key]
	return ok
}

func (c *sigCache) replace(keys [][sha256.Size]byte) {
	next := make(map[[sha256.Size]byte]struct{}, min(len(keys), c.max))
	for _, key := range keys {
		if len(next) == c.max {
			break
		}
		next[key] = struct{}{}
	}
	c.mtx.Lock()
	c.seen = next
	c.mtx.Unlock()
}

// verifyAndRememberExtSig verifies an extension signature and caches it if valid.
func verifyAndRememberExtSig(pubKey crypto.PubKey, signBytes, sig []byte) bool {
	if !pubKey.VerifySignature(signBytes, sig) {
		return false
	}
	verifiedExtSigs.add(sigCacheKey(pubKey, signBytes, sig))
	return true
}

// verifyExtSigOnce accepts a signature verifyAndRememberExtSig already accepted
// for the same key and bytes, and verifies it otherwise.
func verifyExtSigOnce(pubKey crypto.PubKey, signBytes, sig []byte) bool {
	return verifiedExtSigs.take(sigCacheKey(pubKey, signBytes, sig)) || pubKey.VerifySignature(signBytes, sig)
}

// VerifySignatureCached verifies sig, reusing a successful check from the
// latest committed extended vote when all inputs are byte-identical.
func VerifySignatureCached(pubKey crypto.PubKey, signBytes, sig []byte) bool {
	return committedExtSigs.has(sigCacheKey(pubKey, signBytes, sig)) || pubKey.VerifySignature(signBytes, sig)
}

func replaceCommittedExtSigs(voteSet *VoteSet) {
	var keys [][sha256.Size]byte
	if voteSet.extensionsEnabled {
		for i, vote := range voteSet.votes {
			if vote == nil || vote.BlockID.IsZero() || !vote.BlockID.Equals(*voteSet.maj23) {
				continue
			}
			_, validator := voteSet.valSet.GetByIndex(int32(i))
			extSignBytes, nonRpSignBytes := VoteExtensionSignBytes(voteSet.chainID, vote.ToProto())
			keys = append(keys,
				sigCacheKey(validator.PubKey, extSignBytes, vote.ExtensionSignature),
				sigCacheKey(validator.PubKey, nonRpSignBytes, vote.NonRpExtensionSignature),
			)
		}
	}
	committedExtSigs.replace(keys)
}
