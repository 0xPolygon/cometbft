package block

import (
	"bytes"
	"testing"

	dbm "github.com/cometbft/cometbft-db"
	"github.com/stretchr/testify/require"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/types"
)

type compactRecorder struct {
	dbm.DB
	ranges [][2][]byte
}

func (r *compactRecorder) Compact(start, end []byte) error {
	r.ranges = append(r.ranges, [2][]byte{start, end})
	return r.DB.Compact(start, end)
}

func TestKVBlockIndexerCompactsOnlyBlockEvents(t *testing.T) {
	cfg := config.TestConfig()
	cfg.TxIndex.Indexer = "kv"
	cfg.Storage.Compact = true
	cfg.Storage.CompactionInterval = 1
	store := &compactRecorder{DB: dbm.NewMemDB()}
	_, blockIdx, disabled, err := IndexerFromConfigWithDisabledIndexers(cfg, func(*config.DBContext) (dbm.DB, error) { return store, nil }, "test-chain")
	require.NoError(t, err)
	require.False(t, disabled)

	for h := int64(1); h <= 3; h++ {
		require.NoError(t, blockIdx.Index(types.EventDataNewBlockEvents{
			Height: h,
			Events: []abci.Event{{Type: "begin_event", Attributes: []abci.EventAttribute{{Key: "proposer", Value: "FCAA001", Index: true}}}},
		}))
	}
	_, _, err = blockIdx.Prune(3)
	require.NoError(t, err)

	require.NotEmpty(t, store.ranges)
	end := []byte("block_eventt")
	for _, r := range store.ranges {
		require.True(t, bytes.HasPrefix(r[0], blockEventsPrefix), "range starts outside the block index: %q", r[0])
		require.NotNil(t, r[1])
		require.LessOrEqual(t, bytes.Compare(r[1], end), 0, "range ends outside the block index: %q", r[1])
	}
}
