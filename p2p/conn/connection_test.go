package conn

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/cosmos/gogoproto/proto"
	"github.com/fortytw2/leaktest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/libs/protoio"
	tmp2p "github.com/cometbft/cometbft/proto/tendermint/p2p"
	"github.com/cometbft/cometbft/proto/tendermint/types"
)

const maxPingPongPacketSize = 1024 // bytes

func createTestMConnection(conn net.Conn) *MConnection {
	onReceive := func(chID byte, msgBytes []byte) {
	}
	onError := func(r interface{}) {
	}
	c := createMConnectionWithCallbacks(conn, onReceive, onError)
	c.SetLogger(log.TestingLogger())
	return c
}

func createMConnectionWithCallbacks(
	conn net.Conn,
	onReceive func(chID byte, msgBytes []byte),
	onError func(r interface{}),
) *MConnection {
	cfg := DefaultMConnConfig()
	cfg.PingInterval = 90 * time.Millisecond
	cfg.PongTimeout = 45 * time.Millisecond
	chDescs := []*ChannelDescriptor{{ID: 0x01, Priority: 1, SendQueueCapacity: 1}}
	c := NewMConnectionWithConfig(conn, chDescs, onReceive, onError, cfg)
	c.SetLogger(log.TestingLogger())
	return c
}

func TestMConnectionSendFlushStop(t *testing.T) {
	server, client := NetPipe()
	defer server.Close()
	defer client.Close()

	clientConn := createTestMConnection(client)
	err := clientConn.Start()
	require.Nil(t, err)
	defer clientConn.Stop() //nolint:errcheck // ignore for tests

	msg := []byte("abc")
	assert.True(t, clientConn.Send(0x01, msg))

	msgLength := 14

	// start the reader in a new routine, so we can flush
	errCh := make(chan error)
	go func() {
		msgB := make([]byte, msgLength)
		_, err := server.Read(msgB)
		if err != nil {
			t.Error(err)
			return
		}
		errCh <- err
	}()

	// stop the conn - it should flush all conns
	clientConn.FlushStop()

	timer := time.NewTimer(3 * time.Second)
	select {
	case <-errCh:
	case <-timer.C:
		t.Error("timed out waiting for msgs to be read")
	}
}

func TestMConnectionSend(t *testing.T) {
	server, client := NetPipe()
	defer server.Close()
	defer client.Close()

	mconn := createTestMConnection(client)
	err := mconn.Start()
	require.Nil(t, err)
	defer mconn.Stop() //nolint:errcheck // ignore for tests

	msg := []byte("Ant-Man")
	assert.True(t, mconn.Send(0x01, msg))
	// Note: subsequent Send/TrySend calls could pass because we are reading from
	// the send queue in a separate goroutine.
	_, err = server.Read(make([]byte, len(msg)))
	if err != nil {
		t.Error(err)
	}
	assert.True(t, mconn.CanSend(0x01))

	msg = []byte("Spider-Man")
	assert.True(t, mconn.TrySend(0x01, msg))
	_, err = server.Read(make([]byte, len(msg)))
	if err != nil {
		t.Error(err)
	}

	assert.False(t, mconn.CanSend(0x05), "CanSend should return false because channel is unknown")
	assert.False(t, mconn.Send(0x05, []byte("Absorbing Man")), "Send should return false because channel is unknown")
}

func TestMConnectionReceive(t *testing.T) {
	server, client := NetPipe()
	defer server.Close()
	defer client.Close()

	receivedCh := make(chan []byte)
	errorsCh := make(chan interface{})
	onReceive := func(chID byte, msgBytes []byte) {
		receivedCh <- msgBytes
	}
	onError := func(r interface{}) {
		errorsCh <- r
	}
	mconn1 := createMConnectionWithCallbacks(client, onReceive, onError)
	err := mconn1.Start()
	require.Nil(t, err)
	defer mconn1.Stop() //nolint:errcheck // ignore for tests

	mconn2 := createTestMConnection(server)
	err = mconn2.Start()
	require.Nil(t, err)
	defer mconn2.Stop() //nolint:errcheck // ignore for tests

	msg := []byte("Cyclops")
	assert.True(t, mconn2.Send(0x01, msg))

	select {
	case receivedBytes := <-receivedCh:
		assert.Equal(t, msg, receivedBytes)
	case err := <-errorsCh:
		t.Fatalf("Expected %s, got %+v", msg, err)
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("Did not receive %s message in 500ms", msg)
	}
}

func TestMConnectionStatus(t *testing.T) {
	server, client := NetPipe()
	defer server.Close()
	defer client.Close()

	mconn := createTestMConnection(client)
	err := mconn.Start()
	require.Nil(t, err)
	defer mconn.Stop() //nolint:errcheck // ignore for tests

	status := mconn.Status()
	assert.NotNil(t, status)
	assert.Zero(t, status.Channels[0].SendQueueSize)
}

func TestMConnectionPongTimeoutResultsInError(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	receivedCh := make(chan []byte)
	errorsCh := make(chan interface{})
	onReceive := func(chID byte, msgBytes []byte) {
		receivedCh <- msgBytes
	}
	onError := func(r interface{}) {
		errorsCh <- r
	}
	mconn := createMConnectionWithCallbacks(client, onReceive, onError)
	err := mconn.Start()
	require.Nil(t, err)
	defer mconn.Stop() //nolint:errcheck // ignore for tests

	serverGotPing := make(chan struct{})
	go func() {
		// read ping
		var pkt tmp2p.Packet
		_, err := protoio.NewDelimitedReader(server, maxPingPongPacketSize).ReadMsg(&pkt)
		require.NoError(t, err)
		serverGotPing <- struct{}{}
	}()
	<-serverGotPing

	pongTimerExpired := mconn.config.PongTimeout + 200*time.Millisecond
	select {
	case msgBytes := <-receivedCh:
		t.Fatalf("Expected error, but got %v", msgBytes)
	case err := <-errorsCh:
		assert.NotNil(t, err)
	case <-time.After(pongTimerExpired):
		t.Fatalf("Expected to receive error after %v", pongTimerExpired)
	}
}

func TestMConnectionMultiplePongsInTheBeginning(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	receivedCh := make(chan []byte)
	errorsCh := make(chan interface{})
	onReceive := func(chID byte, msgBytes []byte) {
		receivedCh <- msgBytes
	}
	onError := func(r interface{}) {
		errorsCh <- r
	}
	mconn := createMConnectionWithCallbacks(client, onReceive, onError)
	err := mconn.Start()
	require.Nil(t, err)
	defer mconn.Stop() //nolint:errcheck // ignore for tests

	// sending 3 pongs in a row (abuse)
	protoWriter := protoio.NewDelimitedWriter(server)

	_, err = protoWriter.WriteMsg(mustWrapPacket(&tmp2p.PacketPong{}))
	require.NoError(t, err)

	_, err = protoWriter.WriteMsg(mustWrapPacket(&tmp2p.PacketPong{}))
	require.NoError(t, err)

	_, err = protoWriter.WriteMsg(mustWrapPacket(&tmp2p.PacketPong{}))
	require.NoError(t, err)

	serverGotPing := make(chan struct{})
	go func() {
		// read ping (one byte)
		var packet tmp2p.Packet
		_, err := protoio.NewDelimitedReader(server, maxPingPongPacketSize).ReadMsg(&packet)
		require.NoError(t, err)
		serverGotPing <- struct{}{}

		// respond with pong
		_, err = protoWriter.WriteMsg(mustWrapPacket(&tmp2p.PacketPong{}))
		require.NoError(t, err)
	}()
	<-serverGotPing

	pongTimerExpired := mconn.config.PongTimeout + 20*time.Millisecond
	select {
	case msgBytes := <-receivedCh:
		t.Fatalf("Expected no data, but got %v", msgBytes)
	case err := <-errorsCh:
		t.Fatalf("Expected no error, but got %v", err)
	case <-time.After(pongTimerExpired):
		assert.True(t, mconn.IsRunning())
	}
}

func TestMConnectionMultiplePings(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	receivedCh := make(chan []byte)
	errorsCh := make(chan interface{})
	onReceive := func(chID byte, msgBytes []byte) {
		receivedCh <- msgBytes
	}
	onError := func(r interface{}) {
		errorsCh <- r
	}
	mconn := createMConnectionWithCallbacks(client, onReceive, onError)
	err := mconn.Start()
	require.Nil(t, err)
	defer mconn.Stop() //nolint:errcheck // ignore for tests

	// sending 3 pings in a row (abuse)
	// see https://github.com/tendermint/tendermint/issues/1190
	protoReader := protoio.NewDelimitedReader(server, maxPingPongPacketSize)
	protoWriter := protoio.NewDelimitedWriter(server)
	var pkt tmp2p.Packet

	_, err = protoWriter.WriteMsg(mustWrapPacket(&tmp2p.PacketPing{}))
	require.NoError(t, err)

	_, err = protoReader.ReadMsg(&pkt)
	require.NoError(t, err)

	_, err = protoWriter.WriteMsg(mustWrapPacket(&tmp2p.PacketPing{}))
	require.NoError(t, err)

	_, err = protoReader.ReadMsg(&pkt)
	require.NoError(t, err)

	_, err = protoWriter.WriteMsg(mustWrapPacket(&tmp2p.PacketPing{}))
	require.NoError(t, err)

	_, err = protoReader.ReadMsg(&pkt)
	require.NoError(t, err)

	assert.True(t, mconn.IsRunning())
}

func TestMConnectionPingPongs(t *testing.T) {
	// check that we are not leaking any go-routines
	defer leaktest.CheckTimeout(t, 10*time.Second)()

	server, client := net.Pipe()

	defer server.Close()
	defer client.Close()

	receivedCh := make(chan []byte)
	errorsCh := make(chan interface{})
	onReceive := func(chID byte, msgBytes []byte) {
		receivedCh <- msgBytes
	}
	onError := func(r interface{}) {
		errorsCh <- r
	}
	mconn := createMConnectionWithCallbacks(client, onReceive, onError)
	err := mconn.Start()
	require.Nil(t, err)
	defer mconn.Stop() //nolint:errcheck // ignore for tests

	serverGotPing := make(chan struct{})
	go func() {
		protoReader := protoio.NewDelimitedReader(server, maxPingPongPacketSize)
		protoWriter := protoio.NewDelimitedWriter(server)
		var pkt tmp2p.PacketPing

		// read ping
		_, err = protoReader.ReadMsg(&pkt)
		require.NoError(t, err)
		serverGotPing <- struct{}{}

		// respond with pong
		_, err = protoWriter.WriteMsg(mustWrapPacket(&tmp2p.PacketPong{}))
		require.NoError(t, err)

		time.Sleep(mconn.config.PingInterval)

		// read ping
		_, err = protoReader.ReadMsg(&pkt)
		require.NoError(t, err)
		serverGotPing <- struct{}{}

		// respond with pong
		_, err = protoWriter.WriteMsg(mustWrapPacket(&tmp2p.PacketPong{}))
		require.NoError(t, err)
	}()
	<-serverGotPing
	<-serverGotPing

	pongTimerExpired := (mconn.config.PongTimeout + 20*time.Millisecond) * 2
	select {
	case msgBytes := <-receivedCh:
		t.Fatalf("Expected no data, but got %v", msgBytes)
	case err := <-errorsCh:
		t.Fatalf("Expected no error, but got %v", err)
	case <-time.After(2 * pongTimerExpired):
		assert.True(t, mconn.IsRunning())
	}
}

func TestMConnectionStopsAndReturnsError(t *testing.T) {
	server, client := NetPipe()
	defer server.Close()
	defer client.Close()

	receivedCh := make(chan []byte)
	errorsCh := make(chan interface{})
	onReceive := func(chID byte, msgBytes []byte) {
		receivedCh <- msgBytes
	}
	onError := func(r interface{}) {
		errorsCh <- r
	}
	mconn := createMConnectionWithCallbacks(client, onReceive, onError)
	err := mconn.Start()
	require.Nil(t, err)
	defer mconn.Stop() //nolint:errcheck // ignore for tests

	if err := client.Close(); err != nil {
		t.Error(err)
	}

	select {
	case receivedBytes := <-receivedCh:
		t.Fatalf("Expected error, got %v", receivedBytes)
	case err := <-errorsCh:
		assert.NotNil(t, err)
		assert.False(t, mconn.IsRunning())
	case <-time.After(500 * time.Millisecond):
		t.Fatal("Did not receive error in 500ms")
	}
}

func newClientAndServerConnsForReadErrors(t *testing.T, chOnErr chan struct{}) (*MConnection, *MConnection) {
	server, client := NetPipe()

	onReceive := func(chID byte, msgBytes []byte) {}
	onError := func(r interface{}) {}

	// create client conn with two channels
	chDescs := []*ChannelDescriptor{
		{ID: 0x01, Priority: 1, SendQueueCapacity: 1},
		{ID: 0x02, Priority: 1, SendQueueCapacity: 1},
	}
	mconnClient := NewMConnection(client, chDescs, onReceive, onError)
	mconnClient.SetLogger(log.TestingLogger().With("module", "client"))
	err := mconnClient.Start()
	require.Nil(t, err)

	// create server conn with 1 channel
	// it fires on chOnErr when there's an error
	serverLogger := log.TestingLogger().With("module", "server")
	onError = func(r interface{}) {
		chOnErr <- struct{}{}
	}
	mconnServer := createMConnectionWithCallbacks(server, onReceive, onError)
	mconnServer.SetLogger(serverLogger)
	err = mconnServer.Start()
	require.Nil(t, err)
	return mconnClient, mconnServer
}

func expectSend(ch chan struct{}) bool {
	after := time.After(time.Second * 5)
	select {
	case <-ch:
		return true
	case <-after:
		return false
	}
}

func TestMConnectionReadErrorBadEncoding(t *testing.T) {
	chOnErr := make(chan struct{})
	mconnClient, mconnServer := newClientAndServerConnsForReadErrors(t, chOnErr)

	client := mconnClient.conn

	// Write it.
	_, err := client.Write([]byte{1, 2, 3, 4, 5})
	require.NoError(t, err)
	assert.True(t, expectSend(chOnErr), "badly encoded msgPacket")

	t.Cleanup(func() {
		if err := mconnClient.Stop(); err != nil {
			t.Log(err)
		}
	})

	t.Cleanup(func() {
		if err := mconnServer.Stop(); err != nil {
			t.Log(err)
		}
	})
}

func TestMConnectionReadErrorUnknownChannel(t *testing.T) {
	chOnErr := make(chan struct{})
	mconnClient, mconnServer := newClientAndServerConnsForReadErrors(t, chOnErr)

	msg := []byte("Ant-Man")

	// fail to send msg on channel unknown by client
	assert.False(t, mconnClient.Send(0x03, msg))

	// send msg on channel unknown by the server.
	// should cause an error
	assert.True(t, mconnClient.Send(0x02, msg))
	assert.True(t, expectSend(chOnErr), "unknown channel")

	t.Cleanup(func() {
		if err := mconnClient.Stop(); err != nil {
			t.Log(err)
		}
	})

	t.Cleanup(func() {
		if err := mconnServer.Stop(); err != nil {
			t.Log(err)
		}
	})
}

func TestMConnectionReadErrorLongMessage(t *testing.T) {
	chOnErr := make(chan struct{})
	chOnRcv := make(chan struct{})

	mconnClient, mconnServer := newClientAndServerConnsForReadErrors(t, chOnErr)
	defer mconnClient.Stop() //nolint:errcheck // ignore for tests
	defer mconnServer.Stop() //nolint:errcheck // ignore for tests

	mconnServer.onReceive = func(chID byte, msgBytes []byte) {
		chOnRcv <- struct{}{}
	}

	client := mconnClient.conn
	protoWriter := protoio.NewDelimitedWriter(client)

	// a peer with a larger max_packet_msg_payload_size than ours is accepted up
	// to the receive bound
	for _, size := range []int{mconnServer.config.MaxPacketMsgPayloadSize + 100, maxRecvPacketMsgPayloadSize} {
		packet := tmp2p.PacketMsg{
			ChannelID: 0x01,
			EOF:       true,
			Data:      make([]byte, size),
		}

		_, err := protoWriter.WriteMsg(mustWrapPacket(&packet))
		require.NoError(t, err)
		assert.True(t, expectSend(chOnRcv), "msg of %d bytes", size)
	}

	// send msg thats too long; the reader's limit fits it on channel 0x01, so
	// the write goes through and the payload check drops the peer
	packet := tmp2p.PacketMsg{
		ChannelID: 0x01,
		EOF:       true,
		Data:      make([]byte, maxRecvPacketMsgPayloadSize+1),
	}

	go func() { _, _ = protoWriter.WriteMsg(mustWrapPacket(&packet)) }()
	assert.True(t, expectSend(chOnErr), "msg too long")
}

func TestMConnectionRecvPacketBoundsByChannel(t *testing.T) {
	for _, chID := range []byte{0x01, 0x7f, 0x80, 0xff} {
		t.Run(fmt.Sprintf("%#x", chID), func(t *testing.T) {
			chOnErr := make(chan struct{}, 1)
			chOnRcv := make(chan struct{}, 1)
			server, client := NetPipe()
			defer client.Close()
			mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: chID, Priority: 1}},
				func(byte, []byte) { chOnRcv <- struct{}{} },
				func(any) { chOnErr <- struct{}{} },
				DefaultMConnConfig())
			mconn.SetLogger(log.TestingLogger())
			require.NoError(t, mconn.Start())
			defer mconn.Stop() //nolint:errcheck // ignore for tests

			w := protoio.NewDelimitedWriter(client)
			write := func(size int) {
				go func() {
					_, _ = w.WriteMsg(mustWrapPacket(&tmp2p.PacketMsg{ChannelID: int32(chID), EOF: true, Data: make([]byte, size)}))
				}()
			}

			write(maxRecvPacketMsgPayloadSize)
			require.True(t, expectSend(chOnRcv), "full packet on channel %#x", chID)
			write(maxRecvPacketMsgPayloadSize + 1)
			require.True(t, expectSend(chOnErr), "oversized packet on channel %#x", chID)
		})
	}
}

func TestMConnectionThrottleRecv(t *testing.T) {
	cfg := DefaultMConnConfig()
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}}, func(byte, []byte) {}, func(any) {}, cfg)
	mconn.quitRecvRoutine = make(chan struct{})
	// At this rate a packet of n bytes takes n/1000 seconds: 100 bytes is 100ms.
	const rate = 1000

	tests := []struct {
		name     string
		due      time.Duration // recvDue relative to now; zero means unset
		readAgo  time.Duration // how long before now the read started
		n        int
		min, max time.Duration
	}{
		{name: "a fresh connection gets the burst", n: 100, max: 50 * time.Millisecond},
		{name: "beyond the burst waits for the rate", due: time.Millisecond, n: 100, min: 90 * time.Millisecond, max: 180 * time.Millisecond},
		{name: "a slow read is its own credit", readAgo: 200 * time.Millisecond, n: 200, max: 50 * time.Millisecond},
		{name: "a slow read covers only its own bytes", readAgo: 100 * time.Millisecond, n: 300, min: 90 * time.Millisecond, max: 180 * time.Millisecond},
		{name: "a long idle banks only the burst", due: -10 * time.Second, n: 300, min: 190 * time.Millisecond, max: 280 * time.Millisecond},
		{name: "debt carries over to the next packet", due: 100 * time.Millisecond, n: 100, min: 190 * time.Millisecond, max: 280 * time.Millisecond},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mconn.config.RecvRate = rate
			now := time.Now()
			mconn.recvDue = time.Time{}
			if tt.due != 0 {
				mconn.recvDue = now.Add(tt.due)
			}
			assert.True(t, mconn.throttleRecv(tt.n, now.Add(-tt.readAgo)))
			elapsed := time.Since(now)
			assert.GreaterOrEqual(t, elapsed, tt.min)
			assert.Less(t, elapsed, tt.max)
		})
	}

	t.Run("idle time in a blocked read credits only that packet", func(t *testing.T) {
		mconn.config.RecvRate = rate
		mconn.recvDue = time.Time{}
		now := time.Now()
		assert.True(t, mconn.throttleRecv(100, now.Add(-10*time.Second))) // the read blocked 10s
		assert.Less(t, time.Since(now), 50*time.Millisecond)
		now = time.Now()
		assert.True(t, mconn.throttleRecv(300, now))
		elapsed := time.Since(now)
		assert.GreaterOrEqual(t, elapsed, 190*time.Millisecond, "the idle 10s carried over to the next packet")
		assert.Less(t, elapsed, 280*time.Millisecond)
	})

	t.Run("unlimited rate never waits and clears the debt", func(t *testing.T) {
		mconn.config.RecvRate = 0
		mconn.recvDue = time.Now().Add(time.Hour)
		start := time.Now()
		assert.True(t, mconn.throttleRecv(10_000, start))
		assert.Less(t, time.Since(start), 50*time.Millisecond)
		assert.True(t, mconn.recvDue.IsZero())
	})

	t.Run("stopped connection", func(t *testing.T) {
		mconn.config.RecvRate = 1
		close(mconn.quitRecvRoutine)
		start := time.Now()
		assert.False(t, mconn.throttleRecv(10_000, start))
		assert.Less(t, time.Since(start), 50*time.Millisecond)
	})
}

// A packet still held by the throttle when the connection stops is dropped,
// not handed to a peer its reactors have already removed.
func TestMConnectionStopDuringThrottleDropsPacket(t *testing.T) {
	cfg := DefaultMConnConfig()
	cfg.RecvRate = 1024 // the packet below waits about 16s
	received := make(chan struct{}, 1)
	server, client := NetPipe()
	defer client.Close()
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}},
		func(byte, []byte) { received <- struct{}{} }, func(any) {}, cfg)
	mconn.SetLogger(log.TestingLogger())
	require.NoError(t, mconn.Start())

	_, err := protoio.NewDelimitedWriter(client).WriteMsg(mustWrapPacket(&tmp2p.PacketMsg{ChannelID: 0x01, EOF: true, Data: make([]byte, 16*1024)}))
	require.NoError(t, err)
	time.Sleep(300 * time.Millisecond) // past the read, into the throttle wait
	require.NoError(t, mconn.Stop())

	select {
	case <-received:
		t.Fatal("packet was delivered after the connection stopped")
	case <-time.After(500 * time.Millisecond):
	}
}

// Packets larger than ours are charged in full, also when our own packet size
// is larger than the default.
func TestMConnectionLargerPacketsKeepRecvRateWithLargeOwnPackets(t *testing.T) {
	const (
		packets = 4
		payload = 32 * 1024
		rate    = 64 * 1024
	)
	cfg := DefaultMConnConfig()
	cfg.RecvRate = rate
	cfg.MaxPacketMsgPayloadSize = 8 * 1024
	chOnRcv := make(chan struct{}, packets)
	server, client := NetPipe()
	defer client.Close()
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}},
		func(byte, []byte) { chOnRcv <- struct{}{} }, func(any) {}, cfg)
	mconn.SetLogger(log.TestingLogger())
	require.NoError(t, mconn.Start())
	defer mconn.Stop() //nolint:errcheck // ignore for tests

	go func() {
		w := protoio.NewDelimitedWriter(client)
		for i := 0; i < packets; i++ {
			if _, err := w.WriteMsg(mustWrapPacket(&tmp2p.PacketMsg{ChannelID: 0x01, EOF: true, Data: make([]byte, payload)})); err != nil {
				return
			}
		}
	}()

	start := time.Now()
	for i := 0; i < packets; i++ {
		require.True(t, expectSend(chOnRcv))
	}
	// 128 KiB at 64 KiB/s, less one burst allowance. Charging only the bytes
	// beyond our own packet size gets it through in about 1.5s.
	assert.GreaterOrEqual(t, time.Since(start), 1800*time.Millisecond)
}

// A large packet that arrives no faster than RecvRate isn't held again after
// it has been read.
func TestMConnectionPacedLargePacketNotThrottledTwice(t *testing.T) {
	const (
		rate   = 64 * 1024
		chunks = 8
	)
	cfg := DefaultMConnConfig()
	cfg.RecvRate = rate
	chOnRcv := make(chan struct{}, 1)
	server, client := NetPipe()
	defer client.Close()
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}},
		func(byte, []byte) { chOnRcv <- struct{}{} }, func(any) {}, cfg)
	mconn.SetLogger(log.TestingLogger())
	require.NoError(t, mconn.Start())
	defer mconn.Stop() //nolint:errcheck // ignore for tests

	var buf bytes.Buffer
	_, err := protoio.NewDelimitedWriter(&buf).WriteMsg(mustWrapPacket(&tmp2p.PacketMsg{ChannelID: 0x01, EOF: true, Data: make([]byte, 60*1024)}))
	require.NoError(t, err)
	bz := buf.Bytes()

	start := time.Now()
	go func() {
		// About one second of writing: the packet's own size at RecvRate.
		step := (len(bz) + chunks - 1) / chunks
		for i := 0; i < len(bz); i += step {
			if _, err := client.Write(bz[i:min(i+step, len(bz))]); err != nil {
				return
			}
			time.Sleep(time.Second / chunks)
		}
	}()

	require.True(t, expectSend(chOnRcv))
	assert.Less(t, time.Since(start), 1300*time.Millisecond)
}

func TestMConnectionLargePacketsKeepRecvRate(t *testing.T) {
	const (
		packets = 4
		payload = 16 * 1024
		rate    = 64 * 1024
	)
	cfg := DefaultMConnConfig()
	cfg.RecvRate = rate
	chOnRcv := make(chan struct{}, packets)
	server, client := NetPipe()
	defer client.Close()
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}},
		func(byte, []byte) { chOnRcv <- struct{}{} }, func(any) {}, cfg)
	mconn.SetLogger(log.TestingLogger())
	require.NoError(t, mconn.Start())
	defer mconn.Stop() //nolint:errcheck // ignore for tests

	go func() {
		w := protoio.NewDelimitedWriter(client)
		for i := 0; i < packets; i++ {
			if _, err := w.WriteMsg(mustWrapPacket(&tmp2p.PacketMsg{ChannelID: 0x01, EOF: true, Data: make([]byte, payload)})); err != nil {
				return
			}
		}
	}()

	start := time.Now()
	for i := 0; i < packets; i++ {
		require.True(t, expectSend(chOnRcv))
	}
	// 64 KiB at 64 KiB/s, less one burst allowance: well over half a second.
	// Reading one large packet per 100ms sample, as recvMonitor alone allows,
	// takes about 0.3s.
	assert.GreaterOrEqual(t, time.Since(start), 600*time.Millisecond)
}

// Small and large packets share one byte budget: the pause after a large packet
// must not let the small packets before it go uncharged.
func TestMConnectionMixedPacketSizesKeepRecvRate(t *testing.T) {
	const (
		rounds = 6
		small  = 6
		large  = 16 * 1024
		rate   = 64 * 1024
	)
	cfg := DefaultMConnConfig()
	cfg.RecvRate = rate
	chOnRcv := make(chan struct{}, rounds*(small+1))
	server, client := NetPipe()
	defer client.Close()
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}},
		func(byte, []byte) { chOnRcv <- struct{}{} }, func(any) {}, cfg)
	mconn.SetLogger(log.TestingLogger())
	require.NoError(t, mconn.Start())
	defer mconn.Stop() //nolint:errcheck // ignore for tests

	var buf bytes.Buffer
	w := protoio.NewDelimitedWriter(&buf)
	for r := 0; r < rounds; r++ {
		for i := 0; i < small; i++ {
			_, err := w.WriteMsg(mustWrapPacket(&tmp2p.PacketMsg{ChannelID: 0x01, EOF: true, Data: make([]byte, cfg.MaxPacketMsgPayloadSize)}))
			require.NoError(t, err)
		}
		_, err := w.WriteMsg(mustWrapPacket(&tmp2p.PacketMsg{ChannelID: 0x01, EOF: true, Data: make([]byte, large)}))
		require.NoError(t, err)
	}
	total := buf.Len()
	go func() { _, _ = client.Write(buf.Bytes()) }()

	start := time.Now()
	for i := 0; i < rounds*(small+1); i++ {
		require.True(t, expectSend(chOnRcv))
	}
	// Everything beyond one burst allowance has to wait for RecvRate.
	minElapsed := time.Duration(int64(total-int(recvBurst*rate/time.Second)) * int64(time.Second) / rate)
	assert.GreaterOrEqual(t, time.Since(start), minElapsed*95/100)
}

func TestMConnectionPacketSizeBounds(t *testing.T) {
	tests := []struct {
		name        string
		ownPayload  int
		sendPayload int
		recvPayload int
	}{
		{name: "default payload", ownPayload: defaultMaxPacketMsgPayloadSize, sendPayload: defaultMaxPacketMsgPayloadSize, recvPayload: maxRecvPacketMsgPayloadSize},
		{name: "just under the receive bound", ownPayload: maxRecvPacketMsgPayloadSize - 1, sendPayload: maxRecvPacketMsgPayloadSize - 1, recvPayload: maxRecvPacketMsgPayloadSize},
		{name: "larger own payload is kept", ownPayload: 2 * maxRecvPacketMsgPayloadSize, sendPayload: 2 * maxRecvPacketMsgPayloadSize, recvPayload: 2 * maxRecvPacketMsgPayloadSize},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := DefaultMConnConfig()
			cfg.MaxPacketMsgPayloadSize = tc.ownPayload
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()

			mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}}, func(byte, []byte) {}, func(any) {}, cfg)
			assert.Equal(t, packetMsgSize(tc.sendPayload), mconn._maxPacketMsgSize)
			assert.Equal(t, packetMsgSize(tc.recvPayload), mconn._maxRecvPacketMsgSize)
		})
	}
}

func TestMConnectionReadErrorUnknownMsgType(t *testing.T) {
	chOnErr := make(chan struct{})
	mconnClient, mconnServer := newClientAndServerConnsForReadErrors(t, chOnErr)
	defer mconnClient.Stop() //nolint:errcheck // ignore for tests
	defer mconnServer.Stop() //nolint:errcheck // ignore for tests

	// send msg with unknown msg type
	_, err := protoio.NewDelimitedWriter(mconnClient.conn).WriteMsg(&types.Header{ChainID: "x"})
	require.NoError(t, err)
	assert.True(t, expectSend(chOnErr), "unknown msg type")
}

func TestMConnectionTrySend(t *testing.T) {
	server, client := NetPipe()
	defer server.Close()
	defer client.Close()

	mconn := createTestMConnection(client)
	err := mconn.Start()
	require.Nil(t, err)
	defer mconn.Stop() //nolint:errcheck // ignore for tests

	msg := []byte("Semicolon-Woman")
	resultCh := make(chan string, 2)
	assert.True(t, mconn.TrySend(0x01, msg))
	_, err = server.Read(make([]byte, len(msg)))
	require.NoError(t, err)
	assert.True(t, mconn.CanSend(0x01))
	assert.True(t, mconn.TrySend(0x01, msg))
	assert.False(t, mconn.CanSend(0x01))
	go func() {
		mconn.TrySend(0x01, msg)
		resultCh <- "TrySend"
	}()
	assert.False(t, mconn.CanSend(0x01))
	assert.False(t, mconn.TrySend(0x01, msg))
	assert.Equal(t, "TrySend", <-resultCh)
}

//nolint:lll //ignore line length for tests
func TestConnVectors(t *testing.T) {

	testCases := []struct {
		testName string
		msg      proto.Message
		expBytes string
	}{
		{"PacketPing", &tmp2p.PacketPing{}, "0a00"},
		{"PacketPong", &tmp2p.PacketPong{}, "1200"},
		{"PacketMsg", &tmp2p.PacketMsg{ChannelID: 1, EOF: false, Data: []byte("data transmitted over the wire")}, "1a2208011a1e64617461207472616e736d6974746564206f766572207468652077697265"},
	}

	for _, tc := range testCases {

		pm := mustWrapPacket(tc.msg)
		bz, err := pm.Marshal()
		require.NoError(t, err, tc.testName)

		require.Equal(t, tc.expBytes, hex.EncodeToString(bz), tc.testName)
	}
}

func TestMConnectionChannelOverflow(t *testing.T) {
	chOnErr := make(chan struct{})
	chOnRcv := make(chan struct{})

	mconnClient, mconnServer := newClientAndServerConnsForReadErrors(t, chOnErr)
	t.Cleanup(stopAll(t, mconnClient, mconnServer))

	mconnServer.onReceive = func(chID byte, msgBytes []byte) {
		chOnRcv <- struct{}{}
	}

	client := mconnClient.conn
	protoWriter := protoio.NewDelimitedWriter(client)

	var packet = tmp2p.PacketMsg{
		ChannelID: 0x01,
		EOF:       true,
		Data:      []byte(`42`),
	}
	_, err := protoWriter.WriteMsg(mustWrapPacket(&packet))
	require.NoError(t, err)
	assert.True(t, expectSend(chOnRcv))

	packet.ChannelID = int32(1025)
	_, err = protoWriter.WriteMsg(mustWrapPacket(&packet))
	require.NoError(t, err)
	assert.False(t, expectSend(chOnRcv))

}

type stopper interface {
	Stop() error
}

func stopAll(t *testing.T, stoppers ...stopper) func() {
	return func() {
		for _, s := range stoppers {
			if err := s.Stop(); err != nil {
				t.Log(err)
			}
		}
	}
}

// A pong queued behind a packet that the receive throttle is still holding
// isn't late: the time reception was held doesn't count against PongTimeout.
// A peer that never answers still times out once reception resumes.
func TestMConnectionPongTimeoutExcludesReceiveThrottling(t *testing.T) {
	const pause = 1900 * time.Millisecond // a 2 KiB packet at 1 KiB/s, less the burst
	for _, tc := range []struct {
		name  string
		pongs bool
	}{
		{name: "pongs behind the held packet", pongs: true},
		{name: "no pongs", pongs: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server, client := NetPipe()
			defer client.Close()
			received := make(chan struct{}, 1)
			errored := make(chan any, 1)
			mconn := createMConnectionWithCallbacks(server,
				func(byte, []byte) { received <- struct{}{} },
				func(r any) {
					select {
					case errored <- r:
					default:
					}
				})
			mconn.config.RecvRate = 1024
			// long enough that a pong behind the held packet is in time only if
			// the hold doesn't count, and holds count for at most this long
			mconn.config.PongTimeout = 1200 * time.Millisecond
			require.NoError(t, mconn.Start())
			defer mconn.Stop() //nolint:errcheck // ignore for tests

			go func() { // drain our pings
				buf := make([]byte, 1024)
				for {
					if _, err := client.Read(buf); err != nil {
						return
					}
				}
			}()
			start := time.Now()
			go func() {
				w := protoio.NewDelimitedWriter(client)
				if _, err := w.WriteMsg(mustWrapPacket(&tmp2p.PacketMsg{ChannelID: 0x01, EOF: true, Data: make([]byte, 2*1024)})); err != nil {
					return
				}
				for tc.pongs {
					if _, err := w.WriteMsg(mustWrapPacket(&tmp2p.PacketPong{})); err != nil {
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
			}()

			select {
			case <-received:
			case r := <-errored:
				t.Fatalf("connection failed while reception was held, after %v: %v", time.Since(start), r)
			case <-time.After(pause + 2*time.Second):
				t.Fatal("packet not delivered")
			}

			select {
			case r := <-errored:
				if tc.pongs {
					t.Fatalf("connection failed although pongs arrived: %v", r)
				}
				assert.GreaterOrEqual(t, time.Since(start), pause-200*time.Millisecond)
			case <-time.After(2 * time.Second):
				if !tc.pongs {
					t.Fatal("no pong timeout once reception resumed")
				}
			}
		})
	}
}

func TestMConnectionRecvPausedSoFar(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}}, func(byte, []byte) {}, func(any) {}, DefaultMConnConfig())
	mconn.quitRecvRoutine = make(chan struct{})
	mconn.config.RecvRate = 1000

	require.Zero(t, mconn.recvPausedSoFar())
	require.True(t, mconn.throttleRecv(50, time.Now())) // within the burst
	require.Zero(t, mconn.recvPausedSoFar(), "no wait, no hold")
	mconn.recvDue = time.Time{}
	require.True(t, mconn.throttleRecv(200, time.Now())) // 200ms, less the 100ms burst
	paused := mconn.recvPausedSoFar()
	assert.GreaterOrEqual(t, paused, 90*time.Millisecond)
	assert.Less(t, paused, 180*time.Millisecond)
	assert.True(t, mconn.recvPauseStart.IsZero(), "no hold in progress")
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, paused, mconn.recvPausedSoFar(), "time after the hold isn't counted")
}

func TestMConnectionPongDeadlineSurvivesLaterPings(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	cfg := DefaultMConnConfig()
	cfg.PongTimeout = 50 * time.Millisecond
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}}, func(byte, []byte) {}, func(any) {}, cfg)
	mconn.pongTimeoutCh = make(chan bool, 1)
	mconn.pongRecvCh = make(chan struct{}, 1)
	defer mconn.stopPongTimer()

	// Each cycle holds reception for most of it and sends another ping, but
	// reception resumes in between, so a peer that never pongs runs out of time.
	mconn.startPongTimer()
	timedOut := false
	for i := 0; i < 20 && !timedOut; i++ {
		mconn.recvPauseMtx.Lock()
		mconn.recvPaused += 30 * time.Millisecond
		mconn.recvPauseMtx.Unlock()
		time.Sleep(40 * time.Millisecond)
		mconn.startPongTimer()
		timedOut = !mconn.extendPongTimer()
	}
	require.True(t, timedOut, "intermittent holds kept a silent peer connected")
}

func TestMConnectionRecvPausedSoFarNeverDecreases(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}}, func(byte, []byte) {}, func(any) {}, DefaultMConnConfig())
	mconn.quitRecvRoutine = make(chan struct{})
	mconn.config.RecvRate = 1_000_000

	done := make(chan struct{})
	go func() {
		defer close(done)
		assert.True(t, mconn.throttleRecv(100_000, time.Now())) // spend the burst
		for i := 0; i < 300; i++ {
			mconn.throttleRecv(500, time.Now()) // a 0.5ms hold each
		}
	}()
	var last time.Duration
	for {
		select {
		case <-done:
			require.Positive(t, last)
			return
		default:
		}
		paused := mconn.recvPausedSoFar()
		require.GreaterOrEqual(t, paused, last, "a hold ending was missed by the sample")
		last = paused
	}
}

func TestMConnectionPongDeadlineBoundedUnderSustainedHolds(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	cfg := DefaultMConnConfig()
	cfg.PongTimeout = 50 * time.Millisecond
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}}, func(byte, []byte) {}, func(any) {}, cfg)
	mconn.pongTimeoutCh = make(chan bool, 1)
	mconn.pongRecvCh = make(chan struct{}, 1)
	defer mconn.stopPongTimer()

	// A sender pinned to RecvRate keeps reception held nearly all the time.
	mconn.startPongTimer()
	start := time.Now()
	mconn.recvPauseMtx.Lock()
	mconn.recvPauseStart = mconn.pongArmedAt // held from the ping on
	mconn.recvPauseMtx.Unlock()
	for mconn.extendPongTimer() {
		require.Less(t, time.Since(start), time.Second, "a flooding peer that never pongs stays connected")
		time.Sleep(10 * time.Millisecond)
	}
	assert.GreaterOrEqual(t, time.Since(start), 2*cfg.PongTimeout-20*time.Millisecond)
}

func TestMConnectionPongForOlderPingKeepsLaterPingsDeadline(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	cfg := DefaultMConnConfig()
	cfg.PongTimeout = 50 * time.Millisecond
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}}, func(byte, []byte) {}, func(any) {}, cfg)
	mconn.pongTimeoutCh = make(chan bool, 1)
	mconn.pongRecvCh = make(chan struct{}, 1)
	defer mconn.stopPongTimer()

	mconn.startPongTimer() // ping A
	time.Sleep(20 * time.Millisecond)
	pingB := time.Now()
	mconn.startPongTimer() // ping B, A still unanswered
	mconn.pongArrived()    // A's pong

	require.NotNil(t, mconn.pongTimer, "ping B is left without a deadline")
	select {
	case <-mconn.pongTimeoutCh:
	case <-time.After(time.Second):
		t.Fatal("ping B's deadline never fired")
	}
	assert.GreaterOrEqual(t, time.Since(pingB), 40*time.Millisecond)
	require.False(t, mconn.extendPongTimer(), "B's pong never came")

	mconn.stopPongTimer()
	mconn.startPongTimer()
	mconn.pongArrived()
	require.Nil(t, mconn.pongTimer, "no later ping is waiting")
}

func TestMConnectionPongAfterQueuedTimeoutSignal(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	cfg := DefaultMConnConfig()
	cfg.PongTimeout = 50 * time.Millisecond
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}}, func(byte, []byte) {}, func(any) {}, cfg)
	mconn.pongTimeoutCh = make(chan bool, 1)
	mconn.pongRecvCh = make(chan struct{}, 1)
	defer mconn.stopPongTimer()

	mconn.startPongTimer()
	mconn.recvPauseMtx.Lock()
	mconn.recvPaused += 80 * time.Millisecond
	mconn.recvPauseMtx.Unlock()
	require.Eventually(t, func() bool { return len(mconn.pongTimeoutCh) == 1 }, time.Second, time.Millisecond)

	mconn.receivedPong() // lands while the timer's signal is still queued
	<-mconn.pongTimeoutCh
	require.True(t, mconn.extendPongTimer())
	require.Nil(t, mconn.pongTimer, "the pong ends the wait instead of the timer being re-armed")
}

func TestMConnectionExtendPongTimer(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	cfg := DefaultMConnConfig()
	cfg.PongTimeout = 50 * time.Millisecond
	mconn := NewMConnectionWithConfig(server, []*ChannelDescriptor{{ID: 0x01, Priority: 1}}, func(byte, []byte) {}, func(any) {}, cfg)
	mconn.pongTimeoutCh = make(chan bool, 1)
	mconn.pongRecvCh = make(chan struct{}, 1)
	defer mconn.stopPongTimer()

	fired := func(within time.Duration) bool {
		select {
		case timeout := <-mconn.pongTimeoutCh:
			return timeout
		case <-time.After(within):
			return false
		}
	}

	mconn.startPongTimer()
	require.True(t, fired(time.Second))
	require.False(t, mconn.extendPongTimer(), "nothing was held: a real timeout")
	mconn.stopPongTimer() // the connection would close here

	mconn.startPongTimer()
	mconn.recvPaused += 40 * time.Millisecond
	require.True(t, fired(time.Second))
	start := time.Now()
	require.True(t, mconn.extendPongTimer())
	require.True(t, fired(time.Second), "the extended timer fires again")
	assert.GreaterOrEqual(t, time.Since(start), 30*time.Millisecond)
	require.False(t, mconn.extendPongTimer(), "no new hold since the extension")
	mconn.stopPongTimer() // the connection would close here

	mconn.startPongTimer()
	pending := mconn.pongTimer
	armedAt := mconn.pongArmedAt
	time.Sleep(20 * time.Millisecond)
	mconn.startPongTimer()
	require.Same(t, pending, mconn.pongTimer, "a new ping keeps the earlier ping's timer")
	require.Equal(t, armedAt, mconn.pongArmedAt)
	require.True(t, fired(time.Second))
	require.False(t, mconn.extendPongTimer(), "the earlier ping's deadline passed")
	mconn.stopPongTimer() // the connection would close here

	// A timer can fire just before a pong stops it, leaving its signal queued
	// for the next ping's timer.
	mconn.startPongTimer()
	require.True(t, fired(time.Second))
	mconn.stopPongTimer()
	mconn.startPongTimer()
	pending = mconn.pongTimer
	start = time.Now()
	require.True(t, mconn.extendPongTimer(), "an answered ping's signal doesn't end the next ping's wait")
	require.False(t, pending.Stop(), "the re-armed timer replaces the pending one")
	require.True(t, fired(time.Second))
	assert.GreaterOrEqual(t, time.Since(start), 40*time.Millisecond)
	require.False(t, mconn.extendPongTimer())

	mconn.startPongTimer()
	time.Sleep(60 * time.Millisecond)
	mconn.stopPongTimer() // the pong arrived as the timer fired
	require.True(t, mconn.extendPongTimer(), "no ping is waiting for a pong")
}
