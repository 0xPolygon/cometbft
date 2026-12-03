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
	// A timer with a non-positive duration fires at once.
	t := time.NewTimer(time.Until(c.recvDue))
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-c.quitRecvRoutine:
		return false
	}
}
