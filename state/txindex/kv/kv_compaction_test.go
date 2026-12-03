package kv

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	db "github.com/cometbft/cometbft-db"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/state/txindex"
	"github.com/cometbft/cometbft/types"
)

type compactCountingDB struct {
	db.DB
	compactions int
	batches     int
}

func (d *compactCountingDB) NewBatch() db.Batch {
	d.batches++
	return d.DB.NewBatch()
}

func (d *compactCountingDB) Compact(start, end []byte) error {
	if start == nil || start[0] == 0 {
		d.compactions++
	}
	return d.DB.Compact(start, end)
}

func indexTxsAtHeight(t *testing.T, txi *TxIndex, height int64, n int) {
	t.Helper()
	batch := txindex.NewBatch(int64(n))
	for i := 0; i < n; i++ {
		require.NoError(t, batch.Add(&abci.TxResult{
			Height: height,
			Index:  uint32(i),
			Tx:     types.Tx(fmt.Sprintf("tx-%d-%d", height, i)),
			Result: abci.ExecTxResult{Events: []abci.Event{
				{Type: "account", Attributes: []abci.EventAttribute{{Key: "number", Value: fmt.Sprint(i), Index: true}}},
			}},
		}))
	}
	require.NoError(t, txi.AddBatch(batch))
}

func TestTxIndexPruneCompactsByPrunedBlocks(t *testing.T) {
	type prune struct {
		retainHeight int64
		compactions  int
		prunedBlocks int64
	}
	tests := []struct {
		name    string
		compact bool
		prunes  []prune
	}{
		{
			name:    "many keys in few blocks stay below the interval",
			compact: true,
			prunes:  []prune{{retainHeight: 4, compactions: 0, prunedBlocks: 3}},
		},
		{
			name:    "compacts once the pruned blocks reach the interval",
			compact: true,
			prunes: []prune{
				{retainHeight: 6, compactions: 0, prunedBlocks: 5},
				{retainHeight: 10, compactions: 0, prunedBlocks: 9},
				{retainHeight: 11, compactions: 1, prunedBlocks: 0},
				{retainHeight: 20, compactions: 1, prunedBlocks: 9},
			},
		},
		{
			name:    "a retain height that does not advance adds nothing",
			compact: true,
			prunes: []prune{
				{retainHeight: 8, compactions: 0, prunedBlocks: 7},
				{retainHeight: 8, compactions: 0, prunedBlocks: 7},
				{retainHeight: 5, compactions: 0, prunedBlocks: 7},
				{retainHeight: 8, compactions: 0, prunedBlocks: 7},
				{retainHeight: 9, compactions: 0, prunedBlocks: 8},
			},
		},
		{
			name:    "no compaction when disabled",
			compact: false,
			prunes:  []prune{{retainHeight: 30, compactions: 0, prunedBlocks: 29}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &compactCountingDB{DB: db.NewMemDB()}
			txi := NewTxIndex(store, WithCompaction(tt.compact, 10))
			txi.SetLogger(log.NewNopLogger())
			for h := int64(1); h <= 3; h++ {
				indexTxsAtHeight(t, txi, h, 20)
			}

			retained := int64(1)
			for _, p := range tt.prunes {
				batches := store.batches
				_, newRetainHeight, err := txi.Prune(p.retainHeight)
				require.NoError(t, err)
				if p.retainHeight <= retained {
					require.Equal(t, batches, store.batches, "pruning to %d must not write", p.retainHeight)
				}
				retained = max(retained, p.retainHeight)
				require.Equal(t, retained, newRetainHeight, "retain height after pruning to %d", p.retainHeight)
				require.Equal(t, p.compactions, store.compactions, "compactions after pruning to %d", p.retainHeight)
				require.Equal(t, p.prunedBlocks, txi.prunedBlocks, "pruned blocks after pruning to %d", p.retainHeight)
			}
		})
	}
}
