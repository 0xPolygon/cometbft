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
}

func newShortLivedConns(threshold, base time.Duration) *shortLivedConns {
	return &shortLivedConns{threshold: threshold, base: base, counts: make(map[ID]int)}
}

// redialDelay records a connection to id that lasted uptime and returns how
// long to wait before redialing it, doubling from base up to maxDelay. A zero
// uptime means the duration is unknown and is not counted.
func (s *shortLivedConns) redialDelay(id ID, uptime, maxDelay time.Duration) time.Duration {
	s.mtx.Lock()
	defer s.mtx.Unlock()

	if uptime <= 0 || uptime >= s.threshold {
		delete(s.counts, id)
		return 0
	}

	s.counts[id]++
	delay := s.base
	for i := 1; i < s.counts[id] && delay < maxDelay; i++ {
		delay *= 2
	}

	return min(delay, maxDelay)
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
}

// waitToRedial holds off redialing addr for delay plus the usual dial jitter.
// It returns early when the switch stops or the peer connects in the meantime,
// inbound for instance; the first dial then finds the switch stopped or the
// peer connected and ends the reconnect. Ending early releases the per-peer
// reconnect slot, so the next disconnect of that connection schedules a
// reconnect with its own delay instead of being absorbed by this one.
func (sw *Switch) waitToRedial(addr *NetAddress, delay time.Duration) {
	jitter := time.Duration(sw.rng.Int63n(dialRandomizerIntervalMilliseconds)) * time.Millisecond
	deadline := time.NewTimer(delay + jitter)
	defer deadline.Stop()
	poll := time.NewTicker(shortLivedPollInterval)
	defer poll.Stop()

	for {
		select {
		case <-deadline.C:
			return
		case <-poll.C:
			if sw.peers.Has(addr.ID) {
				return
			}
		case <-sw.Quit():
			return
		}
	}
}
