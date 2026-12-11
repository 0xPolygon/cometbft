package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	dbm "github.com/cometbft/cometbft-db"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	abci "github.com/cometbft/cometbft/abci/types"
	"github.com/cometbft/cometbft/abci/types/mocks"
	cfg "github.com/cometbft/cometbft/config"
	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/internal/test"
	"github.com/cometbft/cometbft/libs/log"
	"github.com/cometbft/cometbft/p2p"
	"github.com/cometbft/cometbft/privval"
	"github.com/cometbft/cometbft/proxy"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/store"
	"github.com/cometbft/cometbft/types"
)

type countingDB struct {
	dbm.DB
	mtx  sync.Mutex
	gets map[string]int
}

func newCountingDB() *countingDB {
	return &countingDB{DB: dbm.NewMemDB(), gets: map[string]int{}}
}

func (db *countingDB) Get(key []byte) ([]byte, error) {
	db.mtx.Lock()
	db.gets[string(key)]++
	db.mtx.Unlock()
	return db.DB.Get(key)
}

func (db *countingDB) getsOf(key []byte) int {
	db.mtx.Lock()
	defer db.mtx.Unlock()
	return db.gets[string(key)]
}

func (db *countingDB) resetGets() {
	db.mtx.Lock()
	defer db.mtx.Unlock()
	db.gets = map[string]int{}
}

func testGenesisDoc(t *testing.T) *types.GenesisDoc {
	t.Helper()
	pubKey := ed25519.GenPrivKey().PubKey()
	genDoc := &types.GenesisDoc{
		ChainID:       "genesis-doc-test",
		GenesisTime:   time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		InitialHeight: 7,
		Validators: []types.GenesisValidator{{
			Address: pubKey.Address(),
			PubKey:  pubKey,
			Power:   10,
			Name:    "val",
		}},
		AppState: json.RawMessage(`{"big":"app state"}`),
	}
	require.NoError(t, genDoc.ValidateAndComplete())
	return genDoc
}

func providerOf(genDoc *types.GenesisDoc) GenesisDocProvider {
	return func() (*types.GenesisDoc, error) { return genDoc, nil }
}

func failingProvider(t *testing.T) GenesisDocProvider {
	return func() (*types.GenesisDoc, error) {
		t.Error("genesis doc provider called")
		return nil, errors.New("provider called")
	}
}

func requireSameGenesisButAppState(t *testing.T, want, got *types.GenesisDoc) {
	t.Helper()
	require.Empty(t, got.AppState)
	require.Equal(t, want.ChainID, got.ChainID)
	require.True(t, want.GenesisTime.Equal(got.GenesisTime))
	require.Equal(t, want.InitialHeight, got.InitialHeight)
	require.Equal(t, want.ConsensusParams, got.ConsensusParams)
	require.Equal(t, want.Validators, got.Validators)
	require.True(t, bytes.Equal(want.AppHash, got.AppHash))
}

func TestLoadGenesisDocFreshDB(t *testing.T) {
	genDoc := testGenesisDoc(t)
	db := newCountingDB()

	state, got, err := LoadStateFromDBOrGenesisDocProvider(db, providerOf(genDoc))
	require.NoError(t, err)
	require.Equal(t, genDoc.AppState, got.AppState)
	require.Equal(t, genDoc.ChainID, state.ChainID)

	full, err := loadGenesisDoc(db)
	require.NoError(t, err)
	require.Equal(t, genDoc.AppState, full.AppState)

	stripped, err := loadGenesisDocAt(db, genesisDocNoAppStateKey)
	require.NoError(t, err)
	requireSameGenesisButAppState(t, genDoc, stripped)
}

func TestLoadGenesisDocRestartSkipsAppState(t *testing.T) {
	genDoc := testGenesisDoc(t)
	db := newCountingDB()
	_, _, err := LoadStateFromDBOrGenesisDocProvider(db, providerOf(genDoc))
	require.NoError(t, err)
	db.resetGets()

	state, got, err := LoadStateFromDBOrGenesisDocProvider(db, failingProvider(t))
	require.NoError(t, err)
	requireSameGenesisButAppState(t, genDoc, got)
	require.Equal(t, genDoc.ChainID, state.ChainID)
	require.Zero(t, db.getsOf(genesisDocKey))
	require.Equal(t, 1, db.getsOf(genesisDocNoAppStateKey))
}

func TestLoadGenesisDocUpgradedDB(t *testing.T) {
	genDoc := testGenesisDoc(t)
	db := newCountingDB()
	// a state DB written before genesisDocNoAppStateKey existed
	require.NoError(t, saveGenesisDoc(db, genDoc))

	_, got, err := LoadStateFromDBOrGenesisDocProvider(db, failingProvider(t))
	require.NoError(t, err)
	requireSameGenesisButAppState(t, genDoc, got)
	require.Equal(t, 1, db.getsOf(genesisDocKey))

	db.resetGets()
	_, got, err = LoadStateFromDBOrGenesisDocProvider(db, failingProvider(t))
	require.NoError(t, err)
	requireSameGenesisButAppState(t, genDoc, got)
	require.Zero(t, db.getsOf(genesisDocKey))

	full, err := loadGenesisDoc(db)
	require.NoError(t, err)
	require.Equal(t, genDoc.AppState, full.AppState)
}

func TestLoadGenesisDocProviderError(t *testing.T) {
	db := newCountingDB()
	wantErr := errors.New("no genesis")
	_, _, err := LoadStateFromDBOrGenesisDocProvider(db, func() (*types.GenesisDoc, error) {
		return nil, wantErr
	})
	require.ErrorIs(t, err, wantErr)

	_, _, err = LoadStateFromDBOrGenesisDocProvider(db, providerOf(&types.GenesisDoc{}))
	require.ErrorContains(t, err, "error in genesis doc")
	_, err = loadGenesisDoc(db)
	require.Error(t, err)
	_, err = loadGenesisDocAt(db, genesisDocNoAppStateKey)
	require.Error(t, err)
}

func TestLoadGenesisAppStateMissing(t *testing.T) {
	_, err := loadGenesisAppState(dbm.NewMemDB())
	require.ErrorContains(t, err, "genesis doc not found")
}

// handshakeAppState runs doHandshake against an app at the given height and
// returns the app state InitChain received, whether it was called, and how many
// times the full genesis doc was read during the handshake.
func handshakeAppState(t *testing.T, appHeight int64) (json.RawMessage, bool, int) {
	t.Helper()
	genDoc := testGenesisDoc(t)
	stateDB := newCountingDB()
	_, _, err := LoadStateFromDBOrGenesisDocProvider(stateDB, providerOf(genDoc))
	require.NoError(t, err)
	state, restarted, err := LoadStateFromDBOrGenesisDocProvider(stateDB, failingProvider(t))
	require.NoError(t, err)
	require.Empty(t, restarted.AppState)

	var (
		got    json.RawMessage
		called bool
	)
	app := &mocks.Application{}
	app.On("Info", mock.Anything, mock.Anything).Return(&abci.ResponseInfo{LastBlockHeight: appHeight}, nil)
	app.On("InitChain", mock.Anything, mock.Anything).Run(func(args mock.Arguments) {
		called = true
		got = args.Get(1).(*abci.RequestInitChain).AppStateBytes
	}).Return(&abci.ResponseInitChain{}, nil)
	proxyApp := proxy.NewAppConns(proxy.NewLocalClientCreator(app), proxy.NopMetrics())
	require.NoError(t, proxyApp.Start())
	t.Cleanup(func() { require.NoError(t, proxyApp.Stop()) })

	stateStore := sm.NewStore(stateDB, sm.StoreOptions{})
	blockStore := store.NewBlockStore(dbm.NewMemDB())
	stateDB.resetGets()
	err = doHandshake(context.Background(), stateStore, stateDB, state, blockStore, restarted,
		types.NopEventBus{}, proxyApp, log.NewNopLogger())
	require.NoError(t, err)
	return got, called, stateDB.getsOf(genesisDocKey)
}

func TestHandshakeLoadsGenesisAppStateForInitChain(t *testing.T) {
	got, called, fullReads := handshakeAppState(t, 0)
	require.True(t, called)
	require.True(t, bytes.Equal(testGenesisDoc(t).AppState, got), "InitChain app state: %s", got)
	require.Equal(t, 1, fullReads)
}

func TestHandshakeSkipsGenesisAppStateWithoutInitChain(t *testing.T) {
	_, called, fullReads := handshakeAppState(t, 5)
	require.False(t, called)
	require.Zero(t, fullReads)
}

func TestHandshakeFailsWithoutStoredGenesisAppState(t *testing.T) {
	genDoc := testGenesisDoc(t)
	stateDB := dbm.NewMemDB()
	require.NoError(t, saveGenesisDocNoAppState(stateDB, genDoc))
	state, restarted, err := LoadStateFromDBOrGenesisDocProvider(stateDB, failingProvider(t))
	require.NoError(t, err)

	app := &mocks.Application{}
	app.On("Info", mock.Anything, mock.Anything).Return(&abci.ResponseInfo{}, nil)
	proxyApp := proxy.NewAppConns(proxy.NewLocalClientCreator(app), proxy.NopMetrics())
	require.NoError(t, proxyApp.Start())
	t.Cleanup(func() { require.NoError(t, proxyApp.Stop()) })

	err = doHandshake(context.Background(), sm.NewStore(stateDB, sm.StoreOptions{}), stateDB, state,
		store.NewBlockStore(dbm.NewMemDB()), restarted, types.NopEventBus{}, proxyApp, log.NewNopLogger())
	require.ErrorContains(t, err, "loading genesis app state")
	app.AssertNotCalled(t, "InitChain", mock.Anything, mock.Anything)
}

type failingWriteDB struct {
	dbm.DB
	failKey []byte
}

func (db *failingWriteDB) SetSync(key, value []byte) error {
	if bytes.Equal(key, db.failKey) {
		return errors.New("write failed")
	}
	return db.DB.SetSync(key, value)
}

func TestLoadGenesisDocWriteErrors(t *testing.T) {
	genDoc := testGenesisDoc(t)
	tests := []struct {
		name    string
		legacy  bool
		failKey []byte
	}{
		{name: "fresh, full doc", failKey: genesisDocKey},
		{name: "fresh, doc without app state", failKey: genesisDocNoAppStateKey},
		{name: "upgraded, doc without app state", legacy: true, failKey: genesisDocNoAppStateKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db := &failingWriteDB{DB: dbm.NewMemDB(), failKey: tt.failKey}
			provider := providerOf(genDoc)
			if tt.legacy {
				require.NoError(t, saveGenesisDoc(db.DB, genDoc))
				provider = failingProvider(t)
			}
			_, got, err := LoadStateFromDBOrGenesisDocProvider(db, provider)
			require.ErrorContains(t, err, "write failed")
			require.Nil(t, got)
		})
	}
}

func TestNewNodeFailsWithoutStoredGenesisAppState(t *testing.T) {
	config := test.ResetTestRoot("node_genesis_app_state_test")
	t.Cleanup(func() { os.RemoveAll(config.RootDir) })

	stateDB := dbm.NewMemDB()
	require.NoError(t, saveGenesisDocNoAppState(stateDB, testGenesisDoc(t)))
	dbProvider := func(ctx *cfg.DBContext) (dbm.DB, error) {
		if ctx.ID == "state" {
			return stateDB, nil
		}
		return dbm.NewMemDB(), nil
	}

	app := &mocks.Application{}
	app.On("Info", mock.Anything, mock.Anything).Return(&abci.ResponseInfo{}, nil)
	nodeKey, err := p2p.LoadOrGenNodeKey(config.NodeKeyFile())
	require.NoError(t, err)

	_, err = NewNode(config,
		privval.LoadOrGenFilePV(config.PrivValidatorKeyFile(), config.PrivValidatorStateFile()),
		nodeKey,
		proxy.NewLocalClientCreator(app),
		failingProvider(t),
		dbProvider,
		DefaultMetricsProvider(config.Instrumentation),
		log.NewNopLogger(),
	)
	require.ErrorContains(t, err, "loading genesis app state")
	app.AssertNotCalled(t, "InitChain", mock.Anything, mock.Anything)
}

type failingReadDB struct{ dbm.DB }

func (failingReadDB) Get([]byte) ([]byte, error) { return nil, errors.New("read failed") }

func TestLoadGenesisDocPanicsOnBadDB(t *testing.T) {
	require.Panics(t, func() { _, _ = loadGenesisDoc(failingReadDB{dbm.NewMemDB()}) })

	db := dbm.NewMemDB()
	require.NoError(t, db.SetSync(genesisDocNoAppStateKey, []byte("not json")))
	require.Panics(t, func() { _, _ = loadGenesisDocAt(db, genesisDocNoAppStateKey) })
}
