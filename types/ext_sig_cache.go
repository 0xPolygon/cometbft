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

// verifiedExtSigs holds vote extension signatures that VerifyExtension
// accepted. Consensus verifies a precommit's extension before the application
// sees it, and the vote set verifies it again when the vote is added; this
// lets the second check reuse the first. An entry matches only the same key,
// sign bytes and signature, so a hit gives the result a fresh verification
// would.
var verifiedExtSigs = newSigCache(maxVerifiedExtSigs)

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
