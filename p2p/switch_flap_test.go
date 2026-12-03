package p2p

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtrand "github.com/cometbft/cometbft/libs/rand"
)

func TestShortLivedConnsRedialDelay(t *testing.T) {
	const (
		threshold = 30 * time.Second
		base      = 5 * time.Second
		maxDelay  = 60 * time.Second
	)
	short := time.Second

	tests := []struct {
		name    string
		uptimes []time.Duration
		want    []time.Duration
	}{
		{
			name:    "doubles per consecutive short connection up to the cap",
			uptimes: []time.Duration{short, short, short, short, short, short},
			want:    []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, maxDelay, maxDelay},
		},
		{
			name:    "a connection that lasts resets the count",
			uptimes: []time.Duration{short, short, threshold, short},
			want:    []time.Duration{base, 2 * base, 0, base},
		},
		{
			name:    "just under the threshold is short-lived",
			uptimes: []time.Duration{threshold - time.Nanosecond},
			want:    []time.Duration{base},
		},
		{
			name:    "unknown uptime is not counted",
			uptimes: []time.Duration{short, 0, short},
			want:    []time.Duration{base, 0, base},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newShortLivedConns(threshold, base)
			for i, uptime := range tc.uptimes {
				assert.Equal(t, tc.want[i], s.redialDelay("peer", uptime, maxDelay), "connection %d", i)
			}
		})
	}
}

func TestShortLivedConnsPerPeerAndForget(t *testing.T) {
	s := newShortLivedConns(time.Minute, time.Second)

	require.Equal(t, time.Second, s.redialDelay("a", time.Millisecond, time.Hour))
	require.Equal(t, 2*time.Second, s.redialDelay("a", time.Millisecond, time.Hour))
	require.Equal(t, time.Second, s.redialDelay("b", time.Millisecond, time.Hour))

	s.forget("a")
	require.Equal(t, time.Second, s.redialDelay("a", time.Millisecond, time.Hour))
}

func TestShortLivedConnsCapBelowBase(t *testing.T) {
	s := newShortLivedConns(time.Minute, 10*time.Second)
	require.Equal(t, 3*time.Second, s.redialDelay("a", time.Millisecond, 3*time.Second))
}

func TestSwitchDelaysRedialAfterShortLivedPersistentConn(t *testing.T) {
	const base = 2 * time.Second

	sw := MakeSwitch(cfg, 1, initSwitchFunc)
	sw.shortLived = newShortLivedConns(time.Minute, base)
	require.NoError(t, sw.Start())
	t.Cleanup(func() {
		if err := sw.Stop(); err != nil {
			t.Error(err)
		}
	})

	rp := &remotePeer{PrivKey: ed25519.GenPrivKey(), Config: cfg}
	rp.Start()
	defer rp.Stop()

	require.NoError(t, sw.AddPersistentPeers([]string{rp.Addr().String()}))
	require.NoError(t, sw.DialPeerWithAddress(rp.Addr()))

	p := sw.Peers().Get(rp.ID())
	require.NotNil(t, p)
	require.NoError(t, p.(*peer).CloseConn())

	// the connection lasted well under a minute, so the redial waits at least base
	time.Sleep(base * 3 / 4)
	require.Zero(t, sw.Peers().Size(), "redialed before the short-lived delay")

	// base plus up to dialRandomizerIntervalMilliseconds of jitter
	require.Eventually(t, func() bool { return sw.Peers().Has(rp.ID()) }, 10*time.Second, 100*time.Millisecond)
	assert.False(t, p.IsRunning())
}

func TestSwitchShortLivedDefaults(t *testing.T) {
	sw := NewSwitch(cfg, nil)
	assert.Equal(t, 30*time.Second, sw.shortLived.threshold)
	assert.Equal(t, 5*time.Second, sw.shortLived.base)
}

// seedForSlowJitter returns a seed whose first randomSleep jitter is at least
// two seconds, so a redial that sleeps at all is told apart from one that doesn't.
func seedForSlowJitter() int64 {
	probe := cmtrand.NewRand()
	for seed := int64(1); ; seed++ {
		probe.Seed(seed)
		if probe.Int63n(dialRandomizerIntervalMilliseconds) >= 2000 {
			return seed
		}
	}
}

func TestSwitchRedialsLongLivedPersistentConnWithoutSleeping(t *testing.T) {
	sw := MakeSwitch(cfg, 1, initSwitchFunc)
	sw.shortLived = newShortLivedConns(time.Nanosecond, time.Minute)
	require.NoError(t, sw.Start())
	t.Cleanup(func() {
		if err := sw.Stop(); err != nil {
			t.Error(err)
		}
	})

	rp := &remotePeer{PrivKey: ed25519.GenPrivKey(), Config: cfg}
	rp.Start()
	defer rp.Stop()

	require.NoError(t, sw.AddPersistentPeers([]string{rp.Addr().String()}))
	require.NoError(t, sw.DialPeerWithAddress(rp.Addr()))

	p := sw.Peers().Get(rp.ID())
	require.NotNil(t, p)
	sw.rng.Seed(seedForSlowJitter())
	require.NoError(t, p.(*peer).CloseConn())

	require.Eventually(t, func() bool { return sw.Peers().Has(rp.ID()) }, 1500*time.Millisecond, 50*time.Millisecond)
}

func TestSwitchForgetsShortLivedCountOfRemovedPersistentPeer(t *testing.T) {
	sw := MakeSwitch(cfg, 1, initSwitchFunc)
	require.NoError(t, sw.Start())
	t.Cleanup(func() {
		if err := sw.Stop(); err != nil {
			t.Error(err)
		}
	})

	rp := &remotePeer{PrivKey: ed25519.GenPrivKey(), Config: cfg}
	rp.Start()
	defer rp.Stop()

	require.NoError(t, sw.AddPersistentPeers([]string{rp.Addr().String()}))
	require.NoError(t, sw.DialPeerWithAddress(rp.Addr()))
	p := sw.Peers().Get(rp.ID())
	require.NotNil(t, p)

	sw.shortLived.redialDelay(rp.ID(), time.Millisecond, time.Hour)
	require.NoError(t, sw.AddPersistentPeers(nil))
	require.NoError(t, p.(*peer).CloseConn())

	require.Eventually(t, func() bool {
		sw.shortLived.mtx.Lock()
		defer sw.shortLived.mtx.Unlock()
		return len(sw.shortLived.counts) == 0
	}, 5*time.Second, 50*time.Millisecond)
}
