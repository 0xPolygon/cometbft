package p2p

import (
	"fmt"
	"sync/atomic"
)

// peerByteCounters accumulates per-channel byte counts on the send and receive
// paths, and the peer's metrics ticker moves them into the labeled prometheus
// counters. Calling With(...).Add on every message allocated the label slice,
// the formatted chID and the labeled counter on each send and receive.
type peerByteCounters struct {
	sent [256]atomic.Uint64
	recv [256]atomic.Uint64
}

func (c *peerByteCounters) flush(m *Metrics, peerID ID) {
	for i := range c.sent {
		if sent := c.sent[i].Swap(0); sent > 0 {
			m.PeerSendBytesTotal.With("peer_id", string(peerID), "chID", fmt.Sprintf("%#x", byte(i))).Add(float64(sent))
		}
		if recv := c.recv[i].Swap(0); recv > 0 {
			m.PeerReceiveBytesTotal.With("peer_id", string(peerID), "chID", fmt.Sprintf("%#x", byte(i))).Add(float64(recv))
		}
	}
}

// messageTypeBytes is the per-message-type counterpart, shared by every peer
// of a switch through metricsLabelCache.
type messageTypeBytes struct {
	label string
	sent  atomic.Uint64
	recv  atomic.Uint64
}

func (b *messageTypeBytes) flush(m *Metrics) {
	if sent := b.sent.Swap(0); sent > 0 {
		m.MessageSendBytesTotal.With("message_type", b.label).Add(float64(sent))
	}
	if recv := b.recv.Swap(0); recv > 0 {
		m.MessageReceiveBytesTotal.With("message_type", b.label).Add(float64(recv))
	}
}

func (p *peer) countSent(chID byte, msgType *messageTypeBytes, n int) {
	p.bytes.sent[chID].Add(uint64(n))
	msgType.sent.Add(uint64(n))
	p.flushIfStopped()
}

func (p *peer) countRecv(chID byte, msgType *messageTypeBytes, n int) {
	p.bytes.recv[chID].Add(uint64(n))
	msgType.recv.Add(uint64(n))
	p.flushIfStopped()
}

// flushIfStopped exports bytes counted after metricsReporter's final flush, by
// a send or receive that was already running when the peer stopped. Bytes
// counted before quit is closed are left to that final flush.
func (p *peer) flushIfStopped() {
	select {
	case <-p.Quit():
		p.flushByteMetrics()
	default:
	}
}

// flushByteMetrics also flushes the message-type counters shared with the
// other peers, so they keep moving while any peer is connected.
func (p *peer) flushByteMetrics() {
	p.bytes.flush(p.metrics, p.ID())
	p.mlc.flush(p.metrics)
}
