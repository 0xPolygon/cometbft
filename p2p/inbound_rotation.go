package p2p

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	inboundRotationInterval = time.Minute
	inboundReconnectDelay   = 5 * time.Minute
)

type inboundActivity struct {
	connected time.Time
	received  atomic.Int64
}

func (a *inboundActivity) lastMessage() time.Time {
	return a.connected.Add(time.Duration(a.received.Load()))
}

type inboundRotation struct {
	mu      sync.Mutex
	private map[ID]bool
	until   map[ID]time.Time
}

func newInboundRotation(privateIDs string) *inboundRotation {
	r := &inboundRotation{private: make(map[ID]bool), until: make(map[ID]time.Time)}
	r.addPrivateIDs(strings.Split(privateIDs, ","))
	return r
}

func (r *inboundRotation) addPrivateIDs(ids []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range ids {
		r.private[ID(strings.TrimSpace(id))] = true
	}
}

func (r *inboundRotation) isPrivate(id ID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.private[id]
}

func (r *inboundRotation) cooling(id ID, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return now.Before(r.until[id])
}

func (r *inboundRotation) remember(id ID, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for other, until := range r.until {
		if !now.Before(until) {
			delete(r.until, other)
		}
	}
	r.until[id] = now.Add(inboundReconnectDelay)
}

func (sw *Switch) protectedInbound(p Peer) bool {
	return p.IsPersistent() || sw.IsPeerUnconditional(p.ID()) || sw.idle.isPrivate(p.ID()) || sw.isPersistentPeerID(p.ID())
}

func (sw *Switch) rotateInboundRoutine() {
	ticker := time.NewTicker(inboundRotationInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			sw.rotateInbound(time.Now())
		case <-sw.Quit():
			return
		}
	}
}

func (sw *Switch) oldestIdleInbound(cutoff time.Time) (*peer, time.Time) {
	var oldest *peer
	for _, p := range sw.peers.List() {
		native, ok := p.(*peer)
		if !ok || native.activity == nil || sw.protectedInbound(p) {
			continue
		}
		last := native.activity.lastMessage()
		if !last.After(cutoff) {
			oldest, cutoff = native, last
		}
	}
	return oldest, cutoff
}

func (sw *Switch) rotateInbound(now time.Time) {
	_, inbound, _ := sw.NumPeers()
	if !sw.IsRunning() || inbound < sw.config.MaxNumInboundPeers {
		return
	}
	p, last := sw.oldestIdleInbound(now.Add(-sw.config.InboundPeerIdleTimeout))
	if p == nil || sw.peers.Get(p.ID()) != p || sw.protectedInbound(p) {
		return
	}
	_, inbound, _ = sw.NumPeers()
	if inbound < sw.config.MaxNumInboundPeers || !p.activity.received.CompareAndSwap(int64(last.Sub(p.activity.connected)), -1) {
		return
	}
	sw.idle.remember(p.ID(), now)
	if err := p.CloseConn(); err != nil {
		sw.Logger.Debug("Closing inactive inbound peer", "peer", p.ID(), "err", err)
		return
	}
	sw.Logger.Info("Rotating inactive inbound peer", "peer", p.ID(), "idle", now.Sub(last), "inbound", inbound)
}
