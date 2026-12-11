package node

import (
	"encoding/json"
	"errors"
	"fmt"

	dbm "github.com/cometbft/cometbft-db"

	cmtjson "github.com/cometbft/cometbft/libs/json"
	sm "github.com/cometbft/cometbft/state"
	"github.com/cometbft/cometbft/types"
)

var (
	genesisDocKey = []byte("genesisDoc")
	// genesisDocNoAppStateKey holds the genesis doc without its app state, so a
	// restart doesn't read and decode the full app state: only InitChain needs it,
	// and it is then read from genesisDocKey.
	genesisDocNoAppStateKey = []byte("genesisDocNoAppState")
)

// LoadStateFromDBOrGenesisDocProvider attempts to load the state from the
// database, or creates one using the given genesisDocProvider. On success this also
// returns the genesis doc loaded through the given provider. A genesis doc read
// back from the database has no app state: InitChain loads it when needed.
func LoadStateFromDBOrGenesisDocProvider(
	stateDB dbm.DB,
	genesisDocProvider GenesisDocProvider,
) (sm.State, *types.GenesisDoc, error) {
	genDoc, err := loadOrInitGenesisDoc(stateDB, genesisDocProvider)
	if err != nil {
		return sm.State{}, nil, err
	}
	stateStore := sm.NewStore(stateDB, sm.StoreOptions{
		DiscardABCIResponses: false,
	})
	state, err := stateStore.LoadFromDBOrGenesisDoc(genDoc)
	if err != nil {
		return sm.State{}, nil, err
	}
	return state, genDoc, nil
}

func loadOrInitGenesisDoc(stateDB dbm.DB, genesisDocProvider GenesisDocProvider) (*types.GenesisDoc, error) {
	if genDoc, err := loadGenesisDocAt(stateDB, genesisDocNoAppStateKey); err == nil {
		return genDoc, nil
	}

	// Saved by a version that stored only the full doc: read it this once.
	if genDoc, err := loadGenesisDoc(stateDB); err == nil {
		if err := saveGenesisDocNoAppState(stateDB, genDoc); err != nil {
			return nil, err
		}
		return withoutAppState(genDoc), nil
	}

	genDoc, err := genesisDocProvider()
	if err != nil {
		return nil, err
	}
	if err := genDoc.ValidateAndComplete(); err != nil {
		return nil, fmt.Errorf("error in genesis doc: %w", err)
	}
	// save genesis doc to prevent a certain class of user errors (e.g. when it
	// was changed, accidentally or not). Also good for audit trail. The full doc
	// goes first, so the doc without app state never exists without it.
	if err := saveGenesisDoc(stateDB, genDoc); err != nil {
		return nil, err
	}
	if err := saveGenesisDocNoAppState(stateDB, genDoc); err != nil {
		return nil, err
	}
	return genDoc, nil
}

// panics if failed to unmarshal bytes
func loadGenesisDoc(db dbm.DB) (*types.GenesisDoc, error) {
	return loadGenesisDocAt(db, genesisDocKey)
}

// panics if failed to unmarshal bytes
func loadGenesisDocAt(db dbm.DB, key []byte) (*types.GenesisDoc, error) {
	b, err := db.Get(key)
	if err != nil {
		panic(err)
	}
	if len(b) == 0 {
		return nil, errors.New("genesis doc not found")
	}
	var genDoc *types.GenesisDoc
	err = cmtjson.Unmarshal(b, &genDoc)
	if err != nil {
		panic(fmt.Sprintf("Failed to load genesis doc due to unmarshaling error: %v (bytes: %X)", err, b))
	}
	return genDoc, nil
}

// loadGenesisAppState returns the app state of the genesis doc stored in db.
func loadGenesisAppState(db dbm.DB) (json.RawMessage, error) {
	genDoc, err := loadGenesisDoc(db)
	if err != nil {
		return nil, err
	}
	return genDoc.AppState, nil
}

// panics if failed to marshal the given genesis document
func saveGenesisDoc(db dbm.DB, genDoc *types.GenesisDoc) error {
	return saveGenesisDocAt(db, genesisDocKey, genDoc)
}

func saveGenesisDocNoAppState(db dbm.DB, genDoc *types.GenesisDoc) error {
	return saveGenesisDocAt(db, genesisDocNoAppStateKey, withoutAppState(genDoc))
}

func saveGenesisDocAt(db dbm.DB, key []byte, genDoc *types.GenesisDoc) error {
	b, err := cmtjson.Marshal(genDoc)
	if err != nil {
		return fmt.Errorf("failed to save genesis doc due to marshaling error: %w", err)
	}
	return db.SetSync(key, b)
}

func withoutAppState(genDoc *types.GenesisDoc) *types.GenesisDoc {
	stripped := *genDoc
	stripped.AppState = nil
	return &stripped
}
