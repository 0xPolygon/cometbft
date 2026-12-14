package p2p

import (
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cosmos/gogoproto/proto"
	"github.com/go-kit/kit/metrics"
	"github.com/stretchr/testify/require"

	"github.com/cometbft/cometbft/crypto/ed25519"
	cmtconn "github.com/cometbft/cometbft/p2p/conn"
	p2pproto "github.com/cometbft/cometbft/proto/tendermint/p2p"
)

// recordingCounter sums Add calls per label set; children share the sums.
type recordingCounter struct {
	mtx    *sync.Mutex
	sums   map[string]float64
	calls  *int
	labels []string
}

func newRecordingCounter() *recordingCounter {
	return &recordingCounter{mtx: &sync.Mutex{}, sums: map[string]float64{}, calls: new(int)}
}

func (c *recordingCounter) With(labelValues ...string) metrics.Counter {
	child := *c
	child.labels = append(append([]string{}, c.labels...), labelValues...)
	return &child
}

func (c *recordingCounter) Add(delta float64) {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	c.sums[strings.Join(c.labels, ",")] += delta
	*c.calls++
}

func (c *recordingCounter) snapshot() (map[string]float64, int) {
	c.mtx.Lock()
	defer c.mtx.Unlock()
	sums := make(map[string]float64, len(c.sums))
	for k, v := range c.sums {
		sums[k] = v
	}
	return sums, *c.calls
}

type byteRecorders struct {
	peerSend, peerRecv, msgSend, msgRecv *recordingCounter
}

func recordingMetrics() (*Metrics, byteRecorders) {
	r := byteRecorders{newRecordingCounter(), newRecordingCounter(), newRecordingCounter(), newRecordingCounter()}
	m := NopMetrics()
	m.PeerSendBytesTotal = r.peerSend
	m.PeerReceiveBytesTotal = r.peerRecv
	m.MessageSendBytesTotal = r.msgSend
	m.MessageReceiveBytesTotal = r.msgRecv
	return m, r
}

func TestPeerByteCountersFlush(t *testing.T) {
	m, r := recordingMetrics()
	var c peerByteCounters
	c.sent[0x00].Add(3)
	c.sent[0x20].Add(10)
	c.sent[0x20].Add(5)
	c.recv[0x30].Add(7)

	c.flush(m, "abc")

	sent, sentCalls := r.peerSend.snapshot()
	recv, recvCalls := r.peerRecv.snapshot()
	require.Equal(t, map[string]float64{"peer_id,abc,chID,0x0": 3, "peer_id,abc,chID,0x20": 15}, sent)
	require.Equal(t, map[string]float64{"peer_id,abc,chID,0x30": 7}, recv)
	require.Equal(t, 2, sentCalls)
	require.Equal(t, 1, recvCalls)

	c.flush(m, "abc")
	_, sentCalls = r.peerSend.snapshot()
	_, recvCalls = r.peerRecv.snapshot()
	require.Equal(t, 2, sentCalls, "a flush without new bytes must not touch the counters")
	require.Equal(t, 1, recvCalls)
}

func TestMetricsLabelCacheMessageType(t *testing.T) {
	m, r := recordingMetrics()
	mlc := newMetricsLabelCache()

	b := mlc.messageType(&p2pproto.PexAddrs{})
	require.Equal(t, "p2p_PexAddrs", b.label)
	require.Same(t, b, mlc.messageType(&p2pproto.PexAddrs{}))
	require.NotSame(t, b, mlc.messageType(&p2pproto.PexRequest{}))

	b.sent.Add(4)
	b.recv.Add(9)
	mlc.flush(m)
	mlc.flush(m)

	sent, sentCalls := r.msgSend.snapshot()
	recv, recvCalls := r.msgRecv.snapshot()
	require.Equal(t, map[string]float64{"message_type,p2p_PexAddrs": 4}, sent)
	require.Equal(t, map[string]float64{"message_type,p2p_PexAddrs": 9}, recv)
	require.Equal(t, 1, sentCalls)
	require.Equal(t, 1, recvCalls)
}

func TestMetricsLabelCacheConcurrentFirstUse(t *testing.T) {
	m, r := recordingMetrics()
	mlc := newMetricsLabelCache()

	const workers = 64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			mlc.messageType(&p2pproto.PexAddrs{}).sent.Add(1)
		}()
	}
	close(start)
	wg.Wait()
	mlc.flush(m)

	sent, _ := r.msgSend.snapshot()
	require.Equal(t, map[string]float64{"message_type,p2p_PexAddrs": workers}, sent)
}

func TestMetricsLabelCacheRechecksUnderWriteLock(t *testing.T) {
	mlc := newMetricsLabelCache()
	key := reflect.TypeOf(&p2pproto.PexAddrs{})
	want := &messageTypeBytes{label: "added-by-another-peer"}
	want.sent.Add(7)
	mlc.messageTypes[key] = want

	// A peer that lost the race to another one must keep the winner's
	// counters, not replace them and drop the bytes they hold.
	require.Same(t, want, mlc.addMessageType(key))
	require.Same(t, want, mlc.messageTypes[key])
}

func TestPeerFlushesByteMetricsOnTicker(t *testing.T) {
	rp := &remotePeer{PrivKey: ed25519.GenPrivKey(), Config: cfg}
	rp.Start()
	t.Cleanup(rp.Stop)

	p, err := createOutboundPeerAndPerformHandshake(rp.Addr(), cfg, cmtconn.DefaultMConnConfig())
	require.NoError(t, err)
	m, r := recordingMetrics()
	p.metrics = m
	p.metricsTicker.Stop()
	p.metricsTicker = time.NewTicker(10 * time.Millisecond)
	require.NoError(t, p.Start())
	t.Cleanup(func() { _ = p.Stop() })

	msg := &p2pproto.PexRequest{}
	wire, err := proto.Marshal(msg.Wrap())
	require.NoError(t, err)
	require.True(t, p.Send(Envelope{ChannelID: testCh, Message: msg}))

	key := "peer_id," + string(p.ID()) + ",chID," + fmt.Sprintf("%#x", testCh)
	require.Eventually(t, func() bool {
		sent, _ := r.peerSend.snapshot()
		return sent[key] == float64(len(wire))
	}, 5*time.Second, 10*time.Millisecond)
	require.True(t, p.IsRunning(), "the bytes must come from the ticker, not the flush on stop")
}

func TestPeerFlushesBytesCountedAfterStop(t *testing.T) {
	rp := &remotePeer{PrivKey: ed25519.GenPrivKey(), Config: cfg}
	rp.Start()
	t.Cleanup(rp.Stop)

	p, err := createOutboundPeerAndPerformHandshake(rp.Addr(), cfg, cmtconn.DefaultMConnConfig())
	require.NoError(t, err)
	m, r := recordingMetrics()
	p.metrics = m
	require.NoError(t, p.Start())
	require.NoError(t, p.Stop())
	<-p.metricsDone

	// A send and a receive callback that were still running when the peer stopped.
	pex := p.mlc.messageType(&p2pproto.PexRequest{})
	key := "peer_id," + string(p.ID()) + ",chID," + fmt.Sprintf("%#x", testCh)

	p.countSent(testCh, pex, 3)
	sent, _ := r.peerSend.snapshot()
	msgSent, _ := r.msgSend.snapshot()
	require.Equal(t, float64(3), sent[key])
	require.Equal(t, float64(3), msgSent["message_type,p2p_PexRequest"])

	p.countRecv(testCh, pex, 5)
	recv, _ := r.peerRecv.snapshot()
	msgRecv, _ := r.msgRecv.snapshot()
	require.Equal(t, float64(5), recv[key])
	require.Equal(t, float64(5), msgRecv["message_type,p2p_PexRequest"])
}

func TestPeerDoesNotFlushPerMessageWhileRunning(t *testing.T) {
	rp := &remotePeer{PrivKey: ed25519.GenPrivKey(), Config: cfg}
	rp.Start()
	t.Cleanup(rp.Stop)

	p, err := createOutboundPeerAndPerformHandshake(rp.Addr(), cfg, cmtconn.DefaultMConnConfig())
	require.NoError(t, err)
	m, r := recordingMetrics()
	p.metrics = m
	require.NoError(t, p.Start())
	t.Cleanup(func() { _ = p.Stop() })

	require.True(t, p.Send(Envelope{ChannelID: testCh, Message: &p2pproto.PexRequest{}}))
	_, calls := r.peerSend.snapshot()
	require.Zero(t, calls, "a running peer must leave its bytes to the ticker")
}

func TestSwitchPeerByteMetrics(t *testing.T) {
	m1, r1 := recordingMetrics()
	m2, r2 := recordingMetrics()
	sw1, sw2 := MakeSwitchPair(func(i int, sw *Switch) *Switch {
		WithMetrics([]*Metrics{m1, m2}[i])(sw)
		return initSwitchFunc(i, sw)
	})

	msg := &p2pproto.PexAddrs{Addrs: []p2pproto.NetAddress{{ID: "1"}}}
	wire, err := proto.Marshal(msg.Wrap())
	require.NoError(t, err)
	size := float64(len(wire))

	require.True(t, sw1.Peers().List()[0].Send(Envelope{ChannelID: 0x01, Message: msg}))
	require.Eventually(t, func() bool {
		return len(sw2.Reactor("foo").(*TestReactor).getMsgs(0x01)) == 1
	}, 5*time.Second, 10*time.Millisecond)

	// Stopping the switches stops their peers, and each peer flushes on quit,
	// well before the 10s ticker.
	require.NoError(t, sw1.Stop())
	require.NoError(t, sw2.Stop())

	sendKey := "peer_id," + string(sw2.NodeInfo().ID()) + ",chID,0x1"
	recvKey := "peer_id," + string(sw1.NodeInfo().ID()) + ",chID,0x1"
	// A peer flushes its own counters before the shared message-type ones, so
	// wait for all four.
	const typeKey = "message_type,p2p_PexAddrs"
	snapshot := func() (float64, float64, float64, float64) {
		sent, _ := r1.peerSend.snapshot()
		recv, _ := r2.peerRecv.snapshot()
		msgSent, _ := r1.msgSend.snapshot()
		msgRecv, _ := r2.msgRecv.snapshot()
		return sent[sendKey], recv[recvKey], msgSent[typeKey], msgRecv[typeKey]
	}
	require.Eventually(t, func() bool {
		sent, recv, msgSent, msgRecv := snapshot()
		return sent == size && recv == size && msgSent == size && msgRecv == size
	}, 5*time.Second, 10*time.Millisecond)

	sent, recv, msgSent, msgRecv := snapshot()
	require.Equal(t, []float64{size, size, size, size}, []float64{sent, recv, msgSent, msgRecv})
}

// PrometheusMetrics registers on the default registry, so -count>1 must reuse it.
var benchMetrics = sync.OnceValue(func() *Metrics { return PrometheusMetrics("bench") })

func BenchmarkPeerByteMetrics(b *testing.B) {
	m := benchMetrics()
	mlc := newMetricsLabelCache()
	msg := &p2pproto.PexAddrs{}
	var c peerByteCounters
	const peerID, chID = "0123456789abcdef0123456789abcdef01234567", byte(0x20)

	b.Run("labeled-per-message", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			label := mlc.messageType(msg).label
			m.PeerSendBytesTotal.With("peer_id", peerID, "chID", fmt.Sprintf("%#x", chID)).Add(100)
			m.MessageSendBytesTotal.With("message_type", label).Add(100)
		}
	})
	b.Run("atomic-flushed-on-ticker", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			c.sent[chID].Add(100)
			mlc.messageType(msg).sent.Add(100)
		}
		c.flush(m, peerID)
		mlc.flush(m)
	})
}
