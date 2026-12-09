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
