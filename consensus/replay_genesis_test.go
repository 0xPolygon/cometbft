package consensus

import (
	"encoding/json"
	"errors"
	"testing"

	dbm "github.com/cometbft/cometbft-db"
	"github.com/stretchr/testify/require"

	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
)

func TestHandshakerGenesisAppState(t *testing.T) {
	loaded := json.RawMessage(`{"from":"loader"}`)
	loadErr := errors.New("load failed")

	tests := []struct {
		name      string
		docState  json.RawMessage
		loader    func() (json.RawMessage, error)
		want      json.RawMessage
		wantErr   error
		wantCalls int
	}{
		{name: "doc has app state", docState: json.RawMessage(`{"from":"doc"}`), loader: func() (json.RawMessage, error) { return loaded, nil }, want: json.RawMessage(`{"from":"doc"}`)},
		{name: "no loader", want: nil},
		{name: "loaded", loader: func() (json.RawMessage, error) { return loaded, nil }, want: loaded, wantCalls: 1},
		{name: "loader error", loader: func() (json.RawMessage, error) { return nil, loadErr }, wantErr: loadErr, wantCalls: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewHandshaker(nil, sm.State{}, nil, &types.GenesisDoc{AppState: tt.docState})
			calls := 0
			if tt.loader != nil {
				h.SetGenesisAppStateLoader(func() (json.RawMessage, error) {
					calls++
					return tt.loader()
				})
			}
			got, err := h.genesisAppState()
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			} else {
				require.NoError(t, err)
				require.Equal(t, tt.want, got)
			}
			require.Equal(t, tt.wantCalls, calls)
		})
	}
}

func TestReplayBlocksFailsWhenGenesisAppStateFails(t *testing.T) {
	loadErr := errors.New("load failed")
	h := NewHandshaker(nil, sm.State{}, store.NewBlockStore(dbm.NewMemDB()),
		&types.GenesisDoc{ConsensusParams: types.DefaultConsensusParams()})
	h.SetGenesisAppStateLoader(func() (json.RawMessage, error) { return nil, loadErr })

	_, err := h.ReplayBlocks(sm.State{}, nil, 0, nil)
	require.ErrorIs(t, err, loadErr)
}
