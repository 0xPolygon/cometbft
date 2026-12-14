package p2p

import (
	"fmt"
	"reflect"
	"regexp"
	"sync"

	"github.com/go-kit/kit/metrics"
)

const (
	// MetricsSubsystem is a subsystem shared by all metrics exposed by this
	// package.
	MetricsSubsystem = "p2p"
)

var (
	// valueToLabelRegexp is used to find the golang package name and type name
	// so that the name can be turned into a prometheus label where the characters
	// in the label do not include prometheus special characters such as '*' and '.'.
	valueToLabelRegexp = regexp.MustCompile(`\*?(\w+)\.(.*)`)
)

//go:generate go run ../scripts/metricsgen -struct=Metrics

// Metrics contains metrics exposed by this package.
type Metrics struct {
	// Number of peers.
	Peers metrics.Gauge
	// Number of bytes received from a given peer.
	PeerReceiveBytesTotal metrics.Counter `metrics_labels:"peer_id,chID"`
	// Number of bytes sent to a given peer.
	PeerSendBytesTotal metrics.Counter `metrics_labels:"peer_id,chID"`
	// Pending bytes to be sent to a given peer.
	PeerPendingSendBytes metrics.Gauge `metrics_labels:"peer_id"`
	// Number of transactions submitted by each peer.
	NumTxs metrics.Gauge `metrics_labels:"peer_id"`
	// Number of bytes of each message type received.
	MessageReceiveBytesTotal metrics.Counter `metrics_labels:"message_type"`
	// Number of bytes of each message type sent.
	MessageSendBytesTotal metrics.Counter `metrics_labels:"message_type"`
}

type metricsLabelCache struct {
	mtx          *sync.RWMutex
	messageTypes map[reflect.Type]*messageTypeBytes
}

// messageType returns the byte counters of the golang type that is passed in,
// labeled with a prometheus-safe form of the type name. Each label is built
// once per type to avoid the regexp and string formatting on every message.
func (m *metricsLabelCache) messageType(i interface{}) *messageTypeBytes {
	t := reflect.TypeOf(i)
	m.mtx.RLock()
	b, ok := m.messageTypes[t]
	m.mtx.RUnlock()
	if ok {
		return b
	}
	return m.addMessageType(t)
}

func (m *metricsLabelCache) addMessageType(t reflect.Type) *messageTypeBytes {
	m.mtx.Lock()
	defer m.mtx.Unlock()
	// Another peer may have added it since messageType released the read lock,
	// and its counters can already hold bytes.
	if b, ok := m.messageTypes[t]; ok {
		return b
	}
	ss := valueToLabelRegexp.FindStringSubmatch(t.String())
	b := &messageTypeBytes{label: fmt.Sprintf("%s_%s", ss[1], ss[2])}
	m.messageTypes[t] = b
	return b
}

func (m *metricsLabelCache) flush(metrics *Metrics) {
	m.mtx.RLock()
	defer m.mtx.RUnlock()
	for _, b := range m.messageTypes {
		b.flush(metrics)
	}
}

func newMetricsLabelCache() *metricsLabelCache {
	return &metricsLabelCache{
		mtx:          &sync.RWMutex{},
		messageTypes: map[reflect.Type]*messageTypeBytes{},
	}
}
