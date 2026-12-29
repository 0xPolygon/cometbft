- `[state]` `LoadValidators` now rebuilds validator sets that are not stored by
  replaying one proposer-priority increment per height, instead of a single bulk
  increment that rescaled priorities only once. With uneven voting powers the two
  diverge, so reconstructed heights (e.g. on a state-synced node) could return
  wrong proposer priorities. Port of upstream
  ([\#6226](https://github.com/cometbft/cometbft/pull/6226)).
