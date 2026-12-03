package p2p

import (
	"time"

	cmtsync "github.com/cometbft/cometbft/libs/sync"
)

const (
	// a persistent peer connection that ends sooner than this is treated as
	// rejected rather than lost. A remote whose inbound slots are full accepts
	// the handshake and drops the peer right after, and redialing it at once
	// only repeats that within seconds.
	shortLivedConnThreshold = 30 * time.Second
	shortLivedRedialBase    = 5 * time.Second
	shortLivedPollInterval  = time.Second
)

// shortLivedConns counts consecutive short-lived connections per persistent
// peer, so the redial delay grows while a remote keeps dropping us and resets
// once a connection lasts.
type shortLivedConns struct {
	threshold time.Duration
	base      time.Duration

	mtx    cmtsync.Mutex
	counts map[ID]int
	until  map[ID]time.Time // end of each peer's current redial delay
}

func newShortLivedConns(threshold, base time.Duration) *shortLivedConns {
	return &shortLivedConns{threshold: threshold, base: base, counts: make(map[ID]int), until: make(map[ID]time.Time)}
}

// redialDelay records a connection to id that lasted uptime and returns how
// long to wait before redialing it, doubling from base up to maxDelay. A zero
// uptime means the duration is unknown and is not counted.
func (s *shortLivedConns) redialDelay(id ID, uptime, maxDelay time.Duration) time.Duration {
	s.mtx.Lock()
	defer s.mtx.Unlock()

	if uptime <= 0 || uptime >= s.threshold {
		delete(s.counts, id)
		delete(s.until, id)
		return 0
	}

	s.counts[id]++
	delay := s.base
	for i := 1; i < s.counts[id] && delay < maxDelay; i++ {
		delay *= 2
	}
	delay = min(delay, maxDelay)
	s.until[id] = time.Now().Add(delay)

	return delay
}

// cooldown is how much of id's current redial delay is left.
func (s *shortLivedConns) cooldown(id ID) time.Duration {
	s.mtx.Lock()
	defer s.mtx.Unlock()

	// A peer without an entry reads the zero time, long past.
	if wait := time.Until(s.until[id]); wait > 0 {
		return wait
	}
	delete(s.until, id)
	return 0
}

// retain drops the counts of peers that are no longer configured as persistent,
// so a peer that is added back starts without a delay.
func (s *shortLivedConns) retain(addrs []*NetAddress) {
	keep := make(map[ID]struct{}, len(addrs))
	for _, addr := range addrs {
		keep[addr.ID] = struct{}{}
	}

	s.mtx.Lock()
	defer s.mtx.Unlock()

	for id := range s.counts {
		if _, ok := keep[id]; !ok {
			delete(s.counts, id)
		}
	}
	for id := range s.until {
		if _, ok := keep[id]; !ok {
			delete(s.until, id)
		}
	}
}

// DialPeerAutomatically is DialPeerWithAddress for dials the node starts on its
// own, such as PEX's. It refuses a persistent peer that is still in the redial
// delay after dropping a short-lived connection: the switch redials it once the
// delay is over, and dialing it sooner would skip the delay. Operator-requested
// dials and inbound connections aren't held back.
func (sw *Switch) DialPeerAutomatically(addr *NetAddress) error {
	if wait := sw.shortLived.cooldown(addr.ID); wait > 0 {
		return ErrRedialCooldown{Addr: addr.String(), Wait: wait}
	}
	return sw.DialPeerWithAddress(addr)
}

// waitToRedial holds off redialing addr for delay plus the usual dial jitter,
// and reports whether to redial at all. It ends early when the peer connects in
// the meantime, inbound for instance; the first dial then finds it connected
// and ends the reconnect. Ending early releases the per-peer reconnect slot, so
// the next disconnect of that connection schedules a reconnect with its own
// delay instead of being absorbed by this one. It returns false when the switch
// stops or addr is dropped from persistent peers meanwhile.
func (sw *Switch) waitToRedial(addr *NetAddress, delay time.Duration) bool {
	jitter := time.Duration(sw.rng.Int63n(dialRandomizerIntervalMilliseconds)) * time.Millisecond
	deadline := time.NewTimer(delay + jitter)
	defer deadline.Stop()
	poll := time.NewTicker(shortLivedPollInterval)
	defer poll.Stop()

	for {
		select {
		case <-deadline.C:
			return true
		case <-poll.C:
			if sw.peers.Has(addr.ID) {
				return true
			}
			// SetPersistentPeers can drop it while we wait.
			if sw.persistentAddr(addr.ID) == nil {
				return false
			}
		case <-sw.Quit():
			return false
		}
	}
}
