package p2p

import (
	"net"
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

func TestShortLivedConnsPerPeerAndRetain(t *testing.T) {
	s := newShortLivedConns(time.Minute, time.Second)

	require.Equal(t, time.Second, s.redialDelay("a", time.Millisecond, time.Hour))
	require.Equal(t, 2*time.Second, s.redialDelay("a", time.Millisecond, time.Hour))
	require.Equal(t, time.Second, s.redialDelay("b", time.Millisecond, time.Hour))

	s.retain([]*NetAddress{{ID: "b"}})
	require.Equal(t, time.Second, s.redialDelay("a", time.Millisecond, time.Hour), "a was dropped")
	require.Equal(t, 2*time.Second, s.redialDelay("b", time.Millisecond, time.Hour), "b was kept")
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

func TestSwitchCapsShortLivedDelayAtPersistentRedialInterval(t *testing.T) {
	c := *cfg
	c.PersistentPeersMaxDialPeriod = time.Second
	sw := MakeSwitch(&c, 1, initSwitchFunc)
	require.NoError(t, sw.Start())
	t.Cleanup(func() {
		if err := sw.Stop(); err != nil {
			t.Error(err)
		}
	})
	maxDelay := sw.persistentRedialInterval()
	require.Less(t, maxDelay, sw.shortLived.base)

	rp := &remotePeer{PrivKey: ed25519.GenPrivKey(), Config: cfg}
	rp.Start()
	defer rp.Stop()

	require.NoError(t, sw.AddPersistentPeers([]string{rp.Addr().String()}))
	require.NoError(t, sw.DialPeerWithAddress(rp.Addr()))
	p := sw.Peers().Get(rp.ID())
	require.NotNil(t, p)
	require.NoError(t, p.(*peer).CloseConn())

	var wait time.Duration
	require.Eventually(t, func() bool {
		wait = sw.shortLived.cooldown(rp.ID())
		return wait > 0
	}, 5*time.Second, 10*time.Millisecond)
	require.LessOrEqual(t, wait, maxDelay, "the short-lived delay is capped at the persistent redial interval")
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

func TestSwitchResetsShortLivedCountWhenPersistentPeerIsReadded(t *testing.T) {
	sw := MakeSwitch(cfg, 1, initSwitchFunc)
	sw.shortLived = newShortLivedConns(time.Minute, time.Second)
	id := PubKeyToID(ed25519.GenPrivKey().PubKey())
	addr := IDAddressString(id, "127.0.0.1:26656")

	require.NoError(t, sw.AddPersistentPeers([]string{addr}))
	sw.shortLived.redialDelay(id, time.Millisecond, time.Hour)
	sw.shortLived.redialDelay(id, time.Millisecond, time.Hour)

	// removed while disconnected, so no StopPeerForError ever sees it again
	require.NoError(t, sw.AddPersistentPeers(nil))
	require.NoError(t, sw.AddPersistentPeers([]string{addr}))

	require.Equal(t, time.Second, sw.shortLived.redialDelay(id, time.Millisecond, time.Hour))
}

func TestSwitchWaitToRedial(t *testing.T) {
	sw := MakeSwitch(cfg, 1, initSwitchFunc)
	require.NoError(t, sw.Start())
	t.Cleanup(func() {
		if err := sw.Stop(); err != nil {
			t.Error(err)
		}
	})

	persist := func(t *testing.T, id ID) {
		t.Helper()
		require.NoError(t, sw.AddPersistentPeers([]string{IDAddressString(id, "127.0.0.1:26656")}))
	}

	t.Run("waits for the delay plus jitter", func(t *testing.T) {
		id := PubKeyToID(ed25519.GenPrivKey().PubKey())
		persist(t, id)
		sw.rng.Seed(seedForSlowJitter())
		start := time.Now()
		require.True(t, sw.waitToRedial(&NetAddress{ID: id}, 10*time.Millisecond))
		require.GreaterOrEqual(t, time.Since(start), 2*time.Second, "the jitter is at least 2s with this seed")
	})

	t.Run("ends early when the peer connects", func(t *testing.T) {
		mp := newMockPeer(net.IP{127, 0, 0, 9})
		persist(t, mp.ID())
		done := make(chan bool, 1)
		go func() { done <- sw.waitToRedial(&NetAddress{ID: mp.ID()}, time.Minute) }()

		require.NoError(t, sw.peers.Add(mp))
		defer sw.peers.Remove(mp)

		select {
		case ok := <-done:
			require.True(t, ok)
		case <-time.After(3 * shortLivedPollInterval):
			t.Fatal("wait did not end after the peer connected")
		}
	})

	t.Run("gives up when the peer is no longer persistent", func(t *testing.T) {
		id := PubKeyToID(ed25519.GenPrivKey().PubKey())
		persist(t, id)
		done := make(chan bool, 1)
		go func() { done <- sw.waitToRedial(&NetAddress{ID: id}, time.Minute) }()

		require.NoError(t, sw.AddPersistentPeers(nil))

		select {
		case ok := <-done:
			require.False(t, ok)
		case <-time.After(3 * shortLivedPollInterval):
			t.Fatal("wait did not end after the peer was dropped from persistent peers")
		}
	})
}

func TestSwitchWaitToRedialEndsOnStop(t *testing.T) {
	sw := MakeSwitch(cfg, 1, initSwitchFunc)
	require.NoError(t, sw.Start())

	id := PubKeyToID(ed25519.GenPrivKey().PubKey())
	require.NoError(t, sw.AddPersistentPeers([]string{IDAddressString(id, "127.0.0.1:26656")}))
	done := make(chan bool, 1)
	go func() { done <- sw.waitToRedial(&NetAddress{ID: id}, time.Minute) }()
	require.NoError(t, sw.Stop())

	select {
	case ok := <-done:
		require.False(t, ok)
	case <-time.After(5 * time.Second):
		t.Fatal("wait did not end when the switch stopped")
	}
}

func TestReconnectToPeerStopsWhenDroppedFromPersistentPeers(t *testing.T) {
	sw := MakeSwitch(cfg, 1, initSwitchFunc)
	require.NoError(t, sw.Start())
	t.Cleanup(func() {
		if err := sw.Stop(); err != nil {
			t.Error(err)
		}
	})

	bp := newBlackholePeer(t)
	addr := bp.addr()
	require.NoError(t, sw.AddPersistentPeers([]string{addr.String()}))

	policy := testReconnectPolicy()
	policy.delay = time.Minute
	done := make(chan struct{})
	go func() {
		defer close(done)
		sw.reconnectToPeerWithPolicy(addr, policy)
	}()

	require.NoError(t, sw.AddPersistentPeers(nil))

	select {
	case <-done:
	case <-time.After(3 * shortLivedPollInterval):
		t.Fatal("reconnect did not end after the peer was dropped from persistent peers")
	}
	require.Zero(t, bp.attempts.Load(), "a dropped peer must not be redialed")
}

func TestShortLivedConnsCooldown(t *testing.T) {
	s := newShortLivedConns(time.Minute, time.Hour)
	require.Zero(t, s.cooldown("a"), "never dropped")

	s.redialDelay("a", time.Millisecond, 2*time.Hour)
	require.Greater(t, s.cooldown("a"), 59*time.Minute)
	require.LessOrEqual(t, s.cooldown("a"), time.Hour)

	s.redialDelay("a", time.Minute, 2*time.Hour)
	require.Zero(t, s.cooldown("a"), "a connection that lasted ends the delay")

	s.redialDelay("a", time.Millisecond, 2*time.Hour)
	s.redialDelay("b", time.Millisecond, 2*time.Hour)
	s.retain([]*NetAddress{{ID: "b"}})
	require.Zero(t, s.cooldown("a"), "dropped from persistent peers")
	require.Positive(t, s.cooldown("b"), "still persistent")

	s = newShortLivedConns(time.Minute, time.Millisecond)
	s.redialDelay("a", time.Millisecond, time.Hour)
	time.Sleep(5 * time.Millisecond)
	require.Zero(t, s.cooldown("a"), "the delay is over")
	require.NotContains(t, s.until, ID("a"), "an expired delay is forgotten")
}

func TestSwitchDialPeerAutomaticallyHoldsOffDuringRedialDelay(t *testing.T) {
	sw := MakeSwitch(cfg, 1, initSwitchFunc)
	require.NoError(t, sw.Start())
	t.Cleanup(func() {
		if err := sw.Stop(); err != nil {
			t.Error(err)
		}
	})

	bp := newBlackholePeer(t)
	addr := bp.addr()
	require.NoError(t, sw.AddPersistentPeers([]string{addr.String()}))
	sw.shortLived.redialDelay(addr.ID, time.Millisecond, time.Hour)

	err := sw.DialPeerAutomatically(addr)
	var cooldown ErrRedialCooldown
	require.ErrorAs(t, err, &cooldown)
	require.Positive(t, cooldown.Wait)
	require.Contains(t, err.Error(), addr.String()+" dropped a short-lived connection, redialing it in")
	require.Zero(t, bp.attempts.Load(), "an automatic dial must wait for the redial delay")

	require.Error(t, sw.DialPeerWithAddress(addr), "the blackhole drops every handshake")
	bp.waitForDials(t, 1, 5*time.Second)

	sw.shortLived.redialDelay(addr.ID, time.Hour, time.Hour) // a connection that lasted
	require.Error(t, sw.DialPeerAutomatically(addr))
	require.NotErrorAs(t, sw.DialPeerAutomatically(addr), &cooldown)
	bp.waitForDials(t, 2, 5*time.Second)
}
