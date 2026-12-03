package conn

import (
	"sync/atomic"
	"time"
)

// recvBurst is how far ahead of RecvRate a peer may get: the same allowance
// one 100ms flowrate sample gives.
const recvBurst = 100 * time.Millisecond

// throttleRecv paces reads to RecvRate across packets of every size: it waits
// until the bytes read so far would have arrived at RecvRate. Time spent
// waiting for and reading a packet counts toward it, but a peer can bank at
// most recvBurst of idle time. recvMonitor.Limit isn't used here because it
// drops a sample's excess when the next sample starts, so a long pause lets
// the bytes before it go uncharged. It returns false if the connection stopped
// during the wait, so the packet just read isn't handed to a removed peer.
func (c *MConnection) throttleRecv(n int, readStart time.Time) bool {
	rate := atomic.LoadInt64(&c.config.RecvRate)
	if rate <= 0 {
		c.recvDue = time.Time{}
		return true
	}
	if floor := readStart.Add(-recvBurst); c.recvDue.Before(floor) {
		c.recvDue = floor
	}
	c.recvDue = c.recvDue.Add(time.Duration(int64(n) * int64(time.Second) / rate))
	wait := time.Until(c.recvDue)
	if wait <= 0 {
		return true
	}

	c.recvPauseMtx.Lock()
	c.recvPauseStart = time.Now()
	c.recvPauseMtx.Unlock()
	defer func() {
		c.recvPauseMtx.Lock()
		c.recvPaused += time.Since(c.recvPauseStart)
		c.recvPauseStart = time.Time{}
		c.recvPauseMtx.Unlock()
	}()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		// select picks at random when the stop and the timer are both ready
		select {
		case <-c.quitRecvRoutine:
			return false
		default:
			return true
		}
	case <-c.quitRecvRoutine:
		return false
	}
}

// recvPausedSoFar is the total time throttleRecv has held reception, including
// a hold still in progress.
func (c *MConnection) recvPausedSoFar() time.Duration {
	c.recvPauseMtx.Lock()
	defer c.recvPauseMtx.Unlock()
	paused := c.recvPaused
	if !c.recvPauseStart.IsZero() {
		paused += time.Since(c.recvPauseStart)
	}
	return paused
}

// startPongTimer arms the pong timeout for a ping just sent. A timer still
// pending for an earlier ping is kept: the peer owes a pong since then, and
// restarting the wait on every ping would let holds that push the deadline past
// the next ping keep a silent peer connected.
func (c *MConnection) startPongTimer() {
	c.lastPingAt = time.Now()
	c.lastPingPausedAt = c.recvPausedSoFar()
	if c.pongTimer != nil {
		return
	}
	c.pongArmedAt = c.lastPingAt
	c.pongPausedAt = c.lastPingPausedAt
	c.armPongTimer(c.config.PongTimeout)
}

// pongArrived ends the wait for the oldest unanswered ping. Pongs come back in
// order, so a ping sent after that one is still unanswered and gets its own
// deadline, counted from when it was sent.
func (c *MConnection) pongArrived() {
	c.stopPongTimer()
	if !c.lastPingAt.After(c.pongArmedAt) {
		return
	}
	c.pongArmedAt = c.lastPingAt
	c.pongPausedAt = c.lastPingPausedAt
	c.armPongTimer(c.pongTimeLeft())
}

// pongTimeLeft is what's left of PongTimeout since the pending ping, not
// counting up to PongTimeout of receive holds.
func (c *MConnection) pongTimeLeft() time.Duration {
	// Holds count for at most another PongTimeout: a pong queued behind
	// throttled bytes gets through well within that, and a peer that floods us
	// at RecvRate but never answers is still dropped.
	held := min(c.recvPausedSoFar()-c.pongPausedAt, c.config.PongTimeout)
	return c.config.PongTimeout - (time.Since(c.pongArmedAt) - held)
}

func (c *MConnection) armPongTimer(d time.Duration) {
	c.pongTimer = time.AfterFunc(d, func() {
		select {
		case c.pongTimeoutCh <- true:
		default:
		}
	})
}

// receivedPong tells sendRoutine a pong arrived. Pongs have their own channel,
// so a timer signal already queued can't crowd one out and get a peer that
// answered disconnected. Pongs that arrive together collapse into one.
func (c *MConnection) receivedPong() {
	select {
	case c.pongRecvCh <- struct{}{}:
	default:
	}
}

// extendPongTimer handles a pong timer's signal and reports whether the peer
// isn't late after all. Time throttleRecv held reception since the ping
// doesn't count: a pong queued behind throttled bytes isn't late, so the timer
// is re-armed for what's left of PongTimeout. Checking the deadline rather than
// trusting the signal also covers a timer that fired just before a pong
// stopped it.
func (c *MConnection) extendPongTimer() bool {
	select {
	case <-c.pongRecvCh: // the pong came in after the timer fired
		c.pongArrived()
		return true
	default:
	}
	if c.pongTimer == nil {
		return true
	}
	left := c.pongTimeLeft()
	if left <= 0 {
		return false
	}
	c.stopPongTimer()
	c.armPongTimer(left)
	return true
}
