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

	start := time.Now()
	c.recvPauseStart.Store(start.UnixNano())
	defer func() {
		c.recvPaused.Add(int64(time.Since(start)))
		c.recvPauseStart.Store(0)
	}()
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-c.quitRecvRoutine:
		return false
	}
}

// recvPausedSoFar is the total time throttleRecv has held reception, including
// a hold still in progress. A read that races with the end of a hold can count
// that hold twice, which only extends a pong deadline a little further.
func (c *MConnection) recvPausedSoFar() time.Duration {
	paused := time.Duration(c.recvPaused.Load())
	if start := c.recvPauseStart.Load(); start != 0 {
		paused += time.Since(time.Unix(0, start))
	}
	return paused
}

// startPongTimer arms the pong timeout for a ping just sent, replacing any
// timer still pending for an earlier ping.
func (c *MConnection) startPongTimer() {
	c.stopPongTimer()
	c.pongArmedAt = time.Now()
	c.pongPausedAt = c.recvPausedSoFar()
	c.armPongTimer(c.config.PongTimeout)
}

func (c *MConnection) armPongTimer(d time.Duration) {
	c.pongTimer = time.AfterFunc(d, func() {
		select {
		case c.pongTimeoutCh <- true:
		default:
		}
	})
}

// extendPongTimer handles a pong timer's signal and reports whether the peer
// isn't late after all. Time throttleRecv held reception since the ping
// doesn't count: a pong queued behind throttled bytes isn't late, so the timer
// is re-armed for what's left of PongTimeout. Checking the deadline rather than
// trusting the signal also covers a timer that fired just before a pong
// stopped it or a new ping replaced it.
func (c *MConnection) extendPongTimer() bool {
	if c.pongTimer == nil {
		return true
	}
	held := c.recvPausedSoFar() - c.pongPausedAt
	left := c.config.PongTimeout - (time.Since(c.pongArmedAt) - held)
	if left <= 0 {
		return false
	}
	c.stopPongTimer()
	c.armPongTimer(left)
	return true
}
