--- Fee estimation engine
-- Tracks confirmation times for transactions and provides fee rate recommendations
-- Uses a bucketed approach similar to Bitcoin Core

local M = {}

-- Fee rate buckets in sat/vB, exponentially spaced
M.FEE_BUCKETS = {}
M.BUCKET_COUNT = 40
M.MIN_BUCKET_FEE = 1        -- 1 sat/vB
M.MAX_BUCKET_FEE = 10000    -- 10000 sat/vB
M.FEE_SPACING = 1.2         -- Exponential spacing factor

-- Generate buckets
do
  local fee = M.MIN_BUCKET_FEE
  for i = 1, M.BUCKET_COUNT do
    M.FEE_BUCKETS[i] = math.floor(fee)
    fee = fee * M.FEE_SPACING
    if fee > M.MAX_BUCKET_FEE then
      M.BUCKET_COUNT = i
      break
    end
  end
end

--- Get bucket index for a fee rate
-- @param fee_rate Fee rate in sat/vB
-- @return Bucket index (1-based)
function M.get_bucket_index(fee_rate)
  for i = 1, M.BUCKET_COUNT do
    if fee_rate < M.FEE_BUCKETS[i] then
      return math.max(1, i - 1)
    end
  end
  return M.BUCKET_COUNT
end

local FeeEstimator = {}
FeeEstimator.__index = FeeEstimator

--- Create a new FeeEstimator
-- @param max_target Maximum confirmation target in blocks (default 144)
-- @return FeeEstimator instance
function M.new(max_target)
  local self = setmetatable({}, FeeEstimator)
  self.max_target = max_target or 144  -- Max confirmation target in blocks
  -- For each target, track success/total counts per bucket
  -- confirmed[target][bucket] = {count, total}
  self.confirmed = {}
  for t = 1, self.max_target do
    self.confirmed[t] = {}
    for b = 1, M.BUCKET_COUNT do
      self.confirmed[t][b] = {count = 0, total = 0}
    end
  end
  -- Track unconfirmed transactions
  self.unconfirmed = {}  -- txid_hex -> {bucket, entry_height}
  self.best_height = 0
  -- Decay factor: exponentially weight recent data more heavily
  self.decay = 0.998
  -- Failure tracking: txs that left the mempool without confirming
  -- (evicted/replaced/expired).  Mirrors Core's failAvg[period][bucket].
  -- failAvg[target][bucket] = {count, total} — same shape as confirmed[][],
  -- but count is the number of txs that failed to confirm within `target` blocks.
  self.failAvg = {}
  for t = 1, self.max_target do
    self.failAvg[t] = {}
    for b = 1, M.BUCKET_COUNT do
      self.failAvg[t][b] = {count = 0, total = 0}
    end
  end
  return self
end

--- Track a new unconfirmed transaction
-- @param txid_hex Transaction ID in hex
-- @param fee_rate Fee rate in sat/vB
-- @param height Block height when transaction entered mempool
function FeeEstimator:track_tx(txid_hex, fee_rate, height)
  local bucket = M.get_bucket_index(fee_rate)
  self.unconfirmed[txid_hex] = {
    bucket = bucket,
    entry_height = height,
    fee_rate = fee_rate,
  }
end

--- Record that a transaction was confirmed
-- @param txid_hex Transaction ID in hex
-- @param confirmed_height Block height where transaction was confirmed
function FeeEstimator:tx_confirmed(txid_hex, confirmed_height)
  local info = self.unconfirmed[txid_hex]
  if not info then return end

  local blocks_to_confirm = confirmed_height - info.entry_height
  if blocks_to_confirm < 1 then blocks_to_confirm = 1 end
  if blocks_to_confirm > self.max_target then
    blocks_to_confirm = self.max_target
  end

  -- Record confirmation for all targets >= blocks_to_confirm
  for t = blocks_to_confirm, self.max_target do
    local bucket_data = self.confirmed[t][info.bucket]
    bucket_data.count = bucket_data.count + 1
    bucket_data.total = bucket_data.total + 1
  end

  -- Record failure for targets < blocks_to_confirm
  for t = 1, blocks_to_confirm - 1 do
    local bucket_data = self.confirmed[t][info.bucket]
    bucket_data.total = bucket_data.total + 1
  end

  self.unconfirmed[txid_hex] = nil
end

--- Remove a transaction from tracking (e.g., evicted or replaced).
-- Mirrors Core's _removeTx(hash, inBlock):
--   inBlock=true  → confirmed by a block; do NOT record as failure (tx_confirmed handles it).
--   inBlock=false → evicted/replaced/expired; record in failAvg for every target >= blocks_waited.
-- @param txid_hex Transaction ID in hex
-- @param reason   string: removal reason — "confirmed" means inBlock=true; all other values
--                          ("evicted","replaced","expiry","cluster-limit","truc-sibling-eviction",
--                           "conflict") mean inBlock=false and are counted as failures.
--                          "test-accept" is a dry-run removal and is silently ignored.
function FeeEstimator:tx_removed(txid_hex, reason)
  local info = self.unconfirmed[txid_hex]
  if not info then return end

  -- Ignore dry-run / test-accept removals (never tracked as failures in Core either).
  if reason == "test-accept" then
    self.unconfirmed[txid_hex] = nil
    return
  end

  -- "confirmed" means the block-connected path already called tx_confirmed().
  -- tx_confirmed() removed the entry and credited success; nothing more to do here.
  if reason == "confirmed" then
    self.unconfirmed[txid_hex] = nil
    return
  end

  -- inBlock=false: record this tx as a failure in failAvg.
  -- Core: for every horizon period t, if the tx has been waiting longer than t blocks,
  -- it counts as a failure for that target (the tx "tried" to confirm in t blocks but did not).
  -- blocks_waited = best_height - entry_height (0 if still in same block, clamped to max_target).
  local blocks_waited = self.best_height - info.entry_height
  if blocks_waited < 0 then blocks_waited = 0 end
  if blocks_waited > self.max_target then blocks_waited = self.max_target end

  -- Record failure for all targets where the tx had sufficient time to confirm
  -- (i.e., target <= blocks_waited: it was given at least `target` blocks but did not confirm).
  for t = 1, blocks_waited do
    local bucket_data = self.failAvg[t][info.bucket]
    bucket_data.count = bucket_data.count + 1
    bucket_data.total = bucket_data.total + 1
  end

  self.unconfirmed[txid_hex] = nil
end

--- Process a new block, applying decay to historical data
-- @param height New best block height
function FeeEstimator:on_block(height)
  self.best_height = height
  -- Prune stale unconfirmed tracking entries older than max_target * 16
  -- (~16 days at default max_target=144, safely beyond 14-day mempool expiry)
  -- so orphaned entries cannot accumulate unboundedly across long uptimes.
  local max_age = self.max_target * 16
  for txid_hex, info in pairs(self.unconfirmed) do
    if height - (info.entry_height or height) > max_age then
      self.unconfirmed[txid_hex] = nil
    end
  end
  -- Apply decay to all buckets (both success and failure data)
  for t = 1, self.max_target do
    for b = 1, M.BUCKET_COUNT do
      local d = self.confirmed[t][b]
      d.count = d.count * self.decay
      d.total = d.total * self.decay
      local f = self.failAvg[t][b]
      f.count = f.count * self.decay
      f.total = f.total * self.decay
    end
  end
end

--- Estimate fee rate for a confirmation target
-- @param target Desired confirmation in N blocks
-- @param success_threshold Minimum success rate (default 0.85 = 85%)
-- @return fee_rate Fee rate in sat/vB, reliable Whether estimate is reliable
function FeeEstimator:estimate_fee(target, success_threshold)
  success_threshold = success_threshold or 0.85
  target = math.min(target, self.max_target)
  target = math.max(target, 1)

  -- Walk buckets from highest to lowest fee rate
  -- Find the lowest bucket where the success rate >= threshold
  local best_bucket = M.BUCKET_COUNT
  local passed = false

  for b = M.BUCKET_COUNT, 1, -1 do
    local data = self.confirmed[target][b]
    if data.total >= 10 then  -- Need minimum sample size
      local rate = data.count / data.total
      if rate >= success_threshold then
        best_bucket = b
        passed = true
      else
        -- Once we drop below threshold at a higher fee, stop
        if passed then break end
      end
    end
  end

  if not passed then
    -- Not enough data, return a conservative estimate
    -- Use the highest bucket (very high fee rate)
    return M.FEE_BUCKETS[M.BUCKET_COUNT], false
  end

  return M.FEE_BUCKETS[best_bucket], true
end

--- Smart fee estimation with fallbacks
-- @param target Desired confirmation target in blocks
-- @return fee_rate Fee rate in sat/vB, actual_target Actual target used
function FeeEstimator:estimate_smart_fee(target)
  -- Try the requested target first, then relax if needed
  local fee, reliable = self:estimate_fee(target, 0.85)
  if reliable then
    return fee, target
  end

  -- Try double the target
  fee, reliable = self:estimate_fee(target * 2, 0.60)
  if reliable then
    return fee, target * 2
  end

  -- Fallback: use minimum relay fee
  return 1, self.max_target
end

--- Save estimator state to a file
-- @param path string: file path to save to
function FeeEstimator:save(path)
  local cjson = require("cjson")
  -- Build serializable state
  local state = {
    version = 1,
    best_height = self.best_height,
    max_target = self.max_target,
    decay = self.decay,
    confirmed = {},
  }
  for t = 1, self.max_target do
    state.confirmed[t] = {}
    for b = 1, M.BUCKET_COUNT do
      state.confirmed[t][b] = {
        count = self.confirmed[t][b].count,
        total = self.confirmed[t][b].total,
      }
    end
  end
  -- Write atomically via temp file + rename
  local tmp = path .. ".tmp"
  local f = io.open(tmp, "w")
  if not f then return false, "cannot open " .. tmp end
  f:write(cjson.encode(state))
  f:close()
  os.rename(tmp, path)
  return true
end

--- Load estimator state from a file
-- @param path string: file path to load from
-- @return boolean: true if loaded successfully
function FeeEstimator:load(path)
  local cjson = require("cjson")
  local f = io.open(path, "r")
  if not f then return false end
  local data = f:read("*a")
  f:close()
  local ok, state = pcall(cjson.decode, data)
  if not ok or type(state) ~= "table" then return false end
  if state.version ~= 1 then return false end

  self.best_height = state.best_height or 0

  -- Restore bucket data
  if state.confirmed then
    local max_t = math.min(#state.confirmed, self.max_target)
    for t = 1, max_t do
      if state.confirmed[t] then
        local max_b = math.min(#state.confirmed[t], M.BUCKET_COUNT)
        for b = 1, max_b do
          local d = state.confirmed[t][b]
          if d then
            self.confirmed[t][b].count = d.count or 0
            self.confirmed[t][b].total = d.total or 0
          end
        end
      end
    end
  end
  return true
end

return M
