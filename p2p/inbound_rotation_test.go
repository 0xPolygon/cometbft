package p2p

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/cometbft/cometbft/config"
	p2pproto "github.com/cometbft/cometbft/proto/tendermint/p2p"
)

func TestInboundRotation(t *testing.T) {
	cfg := config.DefaultP2PConfig()
	cfg.MaxNumInboundPeers = 2
	cfg.InboundPeerIdleTimeout = 10 * time.Minute
	nodes := MakeConnectedSwitches(cfg, 3, initSwitchFunc, Connect2Switches)
	t.Cleanup(func() {
		for _, sw := range nodes {
			require.NoError(t, sw.Stop())
			require.NoError(t, sw.transport.(*MultiplexTransport).Close())
		}
	})
	sentry := nodes[0]
	silent := sentry.peers.Get(nodes[1].nodeKey.ID()).(*peer)
	active := sentry.peers.Get(nodes[2].nodeKey.ID()).(*peer)
	require.NotNil(t, silent.activity)
	require.NotNil(t, active.activity)
	require.True(t, nodes[2].peers.Get(sentry.nodeKey.ID()).Send(Envelope{ChannelID: 1, Message: &p2pproto.PexRequest{}}))
	require.Eventually(t, func() bool {
		return active.activity.lastMessage().After(silent.activity.connected) && active.activity.received.Load() > 0
	}, time.Second, time.Millisecond)
	expiry := silent.activity.connected.Add(cfg.InboundPeerIdleTimeout)
	sentry.rotateInbound(expiry.Add(-time.Nanosecond))
	require.False(t, sentry.idle.cooling(silent.ID(), expiry))
	sentry.rotateInbound(expiry)
	require.Eventually(t, func() bool { return !sentry.peers.Has(silent.ID()) }, time.Second, time.Millisecond)
	sentry.rotateInbound(expiry.Add(time.Hour))
	require.True(t, sentry.peers.Has(active.ID()))
	var rejected ErrRejected
	require.ErrorAs(t, sentry.filterPeer(silent), &rejected)
	require.True(t, rejected.IsFiltered())
	require.True(t, sentry.idle.cooling(silent.ID(), expiry.Add(5*time.Minute-time.Nanosecond)))
	require.False(t, sentry.idle.cooling(silent.ID(), expiry.Add(5*time.Minute)))
	require.NoError(t, sentry.AddUnconditionalPeerIDs([]string{string(silent.ID())}))
	require.NoError(t, sentry.filterPeer(silent))
}

func TestInboundRotationCandidates(t *testing.T) {
	now := time.Now()
	cfg := config.DefaultP2PConfig()
	require.Nil(t, NewSwitch(cfg, nil).idle)
	cfg.InboundPeerIdleTimeout = time.Minute
	for _, kind := range []string{"ordinary", "outbound", "persistent", "added persistent", "unconditional", "private"} {
		t.Run(kind, func(t *testing.T) {
			p := CreateRandomPeer(kind == "outbound").(*peer)
			cfg.PrivatePeerIDs = ""
			if kind == "private" {
				cfg.PrivatePeerIDs = string(p.ID())
			}
			sw := NewSwitch(cfg, nil)
			if !p.IsOutbound() {
				p.activity = &inboundActivity{connected: now}
			}
			switch kind {
			case "persistent":
				p.persistent = true
			case "added persistent":
				sw.persistentPeersAddrs = []*NetAddress{p.SocketAddr()}
			case "unconditional":
				require.NoError(t, sw.AddUnconditionalPeerIDs([]string{string(p.ID())}))
			}
			require.NoError(t, sw.peers.Add(p))
			oldest, _ := sw.oldestIdleInbound(now)
			require.Equal(t, kind == "ordinary", oldest == p)
		})
	}
}

func TestInboundRotationActivityRefresh(t *testing.T) {
	cfg := config.DefaultP2PConfig()
	cfg.MaxNumInboundPeers = 1
	cfg.InboundPeerIdleTimeout = 10 * time.Minute
	nodes := MakeConnectedSwitches(cfg, 2, initSwitchFunc, Connect2Switches)
	t.Cleanup(func() {
		for _, sw := range nodes {
			require.NoError(t, sw.Stop())
			require.NoError(t, sw.transport.(*MultiplexTransport).Close())
		}
	})
	sentry := nodes[0]
	p := sentry.peers.Get(nodes[1].nodeKey.ID()).(*peer)
	sender := nodes[1].peers.Get(sentry.nodeKey.ID())
	require.NotNil(t, p.activity)
	last := p.activity.connected
	for range 2 {
		require.True(t, sender.Send(Envelope{ChannelID: 1, Message: &p2pproto.PexRequest{}}))
		require.Eventually(t, func() bool { return p.activity.lastMessage().After(last) }, time.Second, time.Millisecond)
		refreshed := p.activity.lastMessage()
		_, inbound, _ := sentry.NumPeers()
		require.Equal(t, cfg.MaxNumInboundPeers, inbound)
		sentry.rotateInbound(last.Add(cfg.InboundPeerIdleTimeout))
		require.True(t, sentry.peers.Has(p.ID()))
		require.False(t, sentry.idle.cooling(p.ID(), last.Add(cfg.InboundPeerIdleTimeout)))
		last = refreshed
	}
	expiry := last.Add(cfg.InboundPeerIdleTimeout)
	sentry.rotateInbound(expiry.Add(-time.Nanosecond))
	require.True(t, sentry.peers.Has(p.ID()))
	require.False(t, sentry.idle.cooling(p.ID(), expiry))
	sentry.rotateInbound(expiry)
	require.Eventually(t, func() bool { return !sentry.peers.Has(p.ID()) }, time.Second, time.Millisecond)
	require.True(t, sentry.idle.cooling(p.ID(), expiry))
}

func TestInboundRotationPrivatePeers(t *testing.T) {
	for _, timeout := range []time.Duration{0, time.Minute} {
		t.Run(timeout.String(), func(t *testing.T) {
			cfg := config.DefaultP2PConfig()
			cfg.InboundPeerIdleTimeout = timeout
			configured := CreateRandomPeer(false)
			cfg.PrivatePeerIDs = string(configured.ID())
			sw := NewSwitch(cfg, nil)
			book := &AddrBookMock{PrivateAddrs: make(map[string]struct{})}
			sw.SetAddrBook(book)
			p := CreateRandomPeer(false).(*peer)
			id := string(p.ID())
			require.Error(t, sw.AddPrivatePeerIDs([]string{id, "invalid"}))
			require.Empty(t, book.PrivateAddrs)
			if sw.idle != nil {
				require.False(t, sw.protectedInbound(p))
				sw.idle.remember(p.ID(), time.Now())
				require.Error(t, sw.filterPeer(p))
			}
			require.NoError(t, sw.AddPrivatePeerIDs([]string{id}))
			require.Contains(t, book.PrivateAddrs, id)
			require.NoError(t, sw.filterPeer(p))
			if sw.idle == nil {
				return
			}
			require.True(t, sw.protectedInbound(configured))
			p.activity = &inboundActivity{connected: time.Now().Add(-timeout)}
			require.NoError(t, sw.peers.Add(p))
			oldest, _ := sw.oldestIdleInbound(time.Now())
			require.Nil(t, oldest)
		})
	}
}

func TestInboundRotationPrivatePeersConcurrent(t *testing.T) {
	cfg := config.DefaultP2PConfig()
	cfg.InboundPeerIdleTimeout = time.Minute
	sw := NewSwitch(cfg, nil)
	sw.SetAddrBook(&AddrBookMock{PrivateAddrs: make(map[string]struct{})})
	p := CreateRandomPeer(false).(*peer)
	done := make(chan error, 1)
	go func() {
		for range 1000 {
			if err := sw.AddPrivatePeerIDs([]string{string(p.ID())}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for range 1000 {
		sw.protectedInbound(p)
	}
	require.NoError(t, <-done)
	require.True(t, sw.protectedInbound(p))
}
