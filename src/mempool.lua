local types = require("lunarblock.types")
local serialize = require("lunarblock.serialize")
local validation = require("lunarblock.validation")
local consensus = require("lunarblock.consensus")
local script_mod = require("lunarblock.script")
local fault = require("lunarblock.fault")
local mining = require("lunarblock.mining")
local M = {}

-- Mempool clock.  `setmocktime` (regtest only) pins it so rolling-fee decay and
-- entry times are reproducible; 0 / nil restores the wall clock.  Core's mock
-- time moves every clock; here it moves the mempool's, which is what the
-- mempool-visible behaviour (mempoolminfee decay, expiry) reads.
local mock_time = nil
function M.set_mock_time(t)
  mock_time = (t and t ~= 0) and t or nil
end
function M.now()
  return mock_time or os.time()
end

--- Compute median-time-past for the current chain tip.
-- Reads the last 11 block headers via chain_state.storage and returns their
-- median timestamp.  Used for BIP-113 IsFinalTx and BIP-68 SequenceLocks at
-- mempool accept time.  Returns os.time() as a fallback when storage is absent.
-- Reference: Bitcoin Core CBlockIndex::GetMedianTimePast (chain.h).
local function get_tip_mtp(chain_state)
  local storage = chain_state and chain_state.storage
  local tip_hash = chain_state and chain_state.tip_hash
  if not storage or not tip_hash then
    return os.time()
  end
  local timestamps = {}
  local current_hash = tip_hash
  local reached_genesis = false
  for _ = 1, 11 do
    local header = storage.get_header(current_hash)
    if not header then break end
    timestamps[#timestamps + 1] = header.timestamp
    current_hash = header.prev_hash
    if current_hash == nil or types.hash256_eq(current_hash, types.hash256_zero()) then
      reached_genesis = true
      break
    end
  end
  if #timestamps == 0 then return os.time() end
  -- FAIL CLOSED on a window cut short by a missing header (snapshot boot
  -- before the pre-base headers are backfilled): the median of the headers
  -- that happen to be present is biased LATE, which would admit time-locked
  -- txs early.  nil -> the caller refuses every time-locked tx.
  if #timestamps < 11 and not reached_genesis then return nil end
  table.sort(timestamps)
  -- Bitcoin Core: pbegin[(pend-pbegin)/2] (0-indexed, integer division picks
  -- upper-middle for even n).  Lua 1-indexed: floor(n/2)+1.
  -- math.ceil(n/2) is wrong for even n (picks lower-middle).
  local n = #timestamps
  return timestamps[math.floor(n / 2) + 1]
end

-- Fail-closed MTP of the 11-header window ending at block_hash (Core
-- CBlockIndex::GetMedianTimePast).  The window may only be short because it
-- reached genesis; a window cut short by a missing header returns nil + reason
-- (a snapshot-booted node before its pre-base headers are backfilled).
local function mtp_at_hash(storage, block_hash)
  local timestamps = {}
  local current_hash = block_hash
  local reached_genesis = false
  for _ = 1, 11 do
    local header = storage.get_header(current_hash)
    if not header then break end
    timestamps[#timestamps + 1] = header.timestamp
    current_hash = header.prev_hash
    if current_hash == nil or types.hash256_eq(current_hash, types.hash256_zero()) then
      reached_genesis = true
      break
    end
  end
  if #timestamps < 11 and not reached_genesis then
    return nil, string.format("%s: MTP window of %s has %d of 11 headers",
      validation.MISSING_ANCESTOR, types.hash256_hex(block_hash), #timestamps)
  end
  table.sort(timestamps)
  return timestamps[math.floor(#timestamps / 2) + 1]
end

--- Build get_block_mtp(h) for mempool BIP-68: the MTP of the ACTIVE-chain
-- block at height h.  Core CalculateSequenceLocks evaluates a time lock as
-- block.GetAncestor(coin_height - 1)->GetMedianTimePast() where block is the
-- next block on top of the active tip (CalculateLockPointsAtTip), so a coin
-- confirmed at height H is measured from MTP(H-1) of the active chain; a
-- mempool coin (height tip+1) is measured from the tip MTP.
--
-- The persisted height index (CF.HEIGHT_INDEX) follows the BEST HEADER chain,
-- which can run ahead of / beside the active chain while a fork's headers are
-- known but its bodies are not connected.  So the active chain is walked back
-- from the real tip until it rejoins the index (normally zero steps); heights
-- at or below that join point are answered from the index, heights above it
-- from the walk.  Fail closed: nil + reason when a header is not held.
local function make_active_get_block_mtp(chain_state, tip_mtp)
  local storage = chain_state and chain_state.storage
  local tip_hash = chain_state and chain_state.tip_hash
  local tip_height = chain_state and chain_state.tip_height
  if not storage or not tip_hash or not storage.get_header then
    -- No header store (unit-test mocks only): the tip MTP is >= every
    -- ancestor's MTP, so this can only refuse, never admit early.
    return function(_h) return tip_mtp end
  end
  local walked = { [tip_height] = tip_hash }  -- active height -> hash (above join)
  local walk_hash, walk_height = tip_hash, tip_height
  local join = nil  -- highest height where index == active chain
  local has_index = storage.get_hash_by_height ~= nil
  local function step_down()
    local hdr = storage.get_header(walk_hash)
    if not hdr or walk_height <= 0 then return false end
    walk_hash, walk_height = hdr.prev_hash, walk_height - 1
    walked[walk_height] = walk_hash
    return true
  end
  local function active_hash_at(h)
    if h > tip_height or h < 0 then return nil end
    if walked[h] then return walked[h] end
    if has_index then
      if join == nil then
        -- Find the join point: walk down until the index names the active block.
        while true do
          local idx = storage.get_hash_by_height(walk_height)
          if idx and types.hash256_eq(idx, walk_hash) then
            join = walk_height
            break
          end
          if not step_down() then join = -1; break end
        end
        if walked[h] then return walked[h] end
      end
      if join >= 0 and h <= join then
        return storage.get_hash_by_height(h)
      end
    end
    while walk_height > h do
      if not step_down() then return nil end
    end
    return walked[h]
  end
  return function(h)
    if h == tip_height then
      if tip_mtp then return tip_mtp end
      return nil, validation.MISSING_ANCESTOR .. ": tip MTP window not held"
    end
    local hash = active_hash_at(h)
    if not hash then
      return nil, string.format("%s: no active-chain header at height %d",
        validation.MISSING_ANCESTOR, h)
    end
    return mtp_at_hash(storage, hash)
  end
end
M._make_active_get_block_mtp = make_active_get_block_mtp

-- Cluster mempool: transaction clusters as disjoint sets.
--
--   uf_parent[txid]  -> root (representative) of txid's set.  Every member
--                       points straight at its root, so uf_find is one lookup.
--   uf_members[root] -> { txid = true, ... }, every member of that set.
--   uf_rank[root]    -> member count of that set (union by size).
--
-- Invariant: a key exists only for a transaction that is in the mempool.
-- uf_find never inserts, and uf_remove deletes the removed txid's key and
-- re-splits the rest of its set along the remaining in-pool spends_from
-- edges.  That is what Core's TxGraph does: RemoveTransaction drops the node
-- completely and the cluster splits into its remaining connected components
-- (txgraph.cpp ApplyRemovals / Split).  The previous pointer-chasing
-- union-find deleted only the removed txid's own key, and uf_find re-rooted
-- any missing parent it walked onto as a new key, so a replaced or confirmed
-- tx that a survivor pointed at came back as a key with no entry and was
-- never deleted again: the table grew with uptime, and its sets never split.
--
-- Work is bounded by the cluster: a union moves the smaller set's members,
-- a removal re-links the members of the removed tx's own set.
local uf_parent = {}
local uf_rank = {}
local uf_members = {}

local function uf_find(x)
  if x == nil then return nil end
  local r = uf_parent[x]
  if r == nil then return x end
  -- Members point at their root; follow without writing in case a caller
  -- registered a node by hand (the specs do) and left an extra hop.
  while uf_parent[r] ~= nil and uf_parent[r] ~= r do r = uf_parent[r] end
  return r
end

-- Members of `root`'s set, creating the set record for a registered or
-- about-to-be-linked root.  Only uf_union calls this, and only with live
-- txids, so it never brings back a removed one.
local function uf_members_of(root)
  local m = uf_members[root]
  if m == nil then
    m = { [root] = true }
    uf_members[root] = m
    uf_parent[root] = root
    uf_rank[root] = 1
  end
  return m
end

-- Read-only view of `root`'s members (never inserts).
local function uf_members_read(root)
  local m = uf_members[root]
  if m then return m end
  if root ~= nil and uf_parent[root] == root then return { [root] = true } end
  return {}
end

local function uf_add(x)
  if uf_parent[x] ~= nil then return end
  uf_parent[x] = x
  uf_members[x] = { [x] = true }
  uf_rank[x] = 1
end

local function uf_union(a, b)
  a, b = uf_find(a), uf_find(b)
  if a == nil or b == nil or a == b then return end
  local ma, mb = uf_members_of(a), uf_members_of(b)
  -- Keep the larger set's root; on a tie the first argument's root wins.
  if (uf_rank[a] or 1) < (uf_rank[b] or 1) then a, b, ma, mb = b, a, mb, ma end
  local n = uf_rank[a] or 1
  for m in pairs(mb) do
    uf_parent[m] = a
    ma[m] = true
    n = n + 1
  end
  uf_members[b] = nil
  uf_rank[b] = nil
  uf_rank[a] = n
end

-- Remove `x` and split what is left of its set into the components that are
-- still linked.  `entries` is the mempool's entries table (x already gone
-- from it); `pending` is the reorg refill's set of parent..child edges whose
-- union is deferred to _finalize_reorg_cluster_links, which are not links
-- yet.  Only edges between members of x's old set are followed, so this
-- splits and never merges.  A member with no entry in `entries` (another
-- mempool instance's tx) is kept as its own singleton.
local function uf_remove(x, entries, pending)
  local r = uf_parent[x]
  uf_parent[x] = nil
  uf_rank[x] = nil
  if r == nil then return end
  local members = uf_members[r]
  uf_members[r] = nil
  uf_rank[r] = nil
  uf_members[x] = nil
  if members == nil then return end
  members[x] = nil
  local list, n = {}, 0
  for m in pairs(members) do
    n = n + 1
    list[n] = m
  end
  for i = 1, n do
    local m = list[i]
    uf_parent[m] = m
    uf_members[m] = { [m] = true }
    uf_rank[m] = 1
  end
  for i = 1, n do
    local m = list[i]
    local e = entries and entries[m]
    if e then
      for _, p in pairs(e.spends_from or {}) do
        if members[p] and not (pending and pending[p .. m]) then
          uf_union(m, p)
        end
      end
    end
  end
end

-- Snapshot the union-find key set (every registered transaction).  Nothing in
-- this module walks the whole key set any more: the cluster helpers below walk
-- uf_members[root].  Kept for callers that want the full set.
local function uf_snapshot_keys()
  local keys, n = {}, 0
  for txid in pairs(uf_parent) do
    n = n + 1
    keys[n] = txid
  end
  return keys, n
end

-- Cluster count limit: max transactions in a single cluster.
-- Bitcoin Core policy/policy.h:72 DEFAULT_CLUSTER_LIMIT = 64.
local MAX_CLUSTER_COUNT = 64
-- Cluster size limit, in WEIGHT UNITS.
--   policy/policy.h:74        DEFAULT_CLUSTER_SIZE_LIMIT_KVB = 101
--   kernel/mempool_limits.h:21 cluster_size_vbytes = 101 * 1000 = 101,000 vB
--   txmempool.cpp:181          max_cluster_size = cluster_size_vbytes
--                                                 * WITNESS_SCALE_FACTOR
--                              = 404,000 weight units
--
-- Core sums the per-transaction SIGOP-ADJUSTED WEIGHT into a cluster's size and
-- compares that sum against 404,000.  There is NO per-transaction division by 4
-- and NO per-transaction rounding anywhere on this path: txmempool.cpp:1017
-- builds FeePerWeight(fee, GetSigOpsAdjustedWeight(GetTransactionWeight(tx),
-- sigops_cost, nBytesPerSigOp)) and hands that weight to TxGraph, and
-- txgraph.cpp:2059 does the comparison
--   total_count > m_max_cluster_count || total_size > m_max_cluster_size
--
-- Summing per-tx ceil(wᵢ/4) and comparing against 101,000 is NOT the same rule.
-- Because Σ⌈wᵢ/4⌉ ≥ (Σwᵢ)/4 it is systematically STRICTER than Core — always in
-- the same direction, by up to 3 vB per transaction.  Keep this in weight units
-- end to end; do NOT "simplify" it back into vbytes.
local MAX_CLUSTER_VSIZE = 101000  -- retained for reporting/back-compat only
local MAX_CLUSTER_WEIGHT = MAX_CLUSTER_VSIZE * consensus.WITNESS_SCALE_FACTOR  -- 404000

-- Per-transaction contribution to a cluster's size, in weight units.
-- Bitcoin Core policy/policy.cpp:390:
--   int64_t GetSigOpsAdjustedWeight(int64_t weight, int64_t sigop_cost,
--                                   unsigned int bytes_per_sigop)
--   { return std::max(weight, sigop_cost * bytes_per_sigop); }
-- with bytes_per_sigop = DEFAULT_BYTES_PER_SIGOP = 20 (policy/policy.h:50).
local function sigops_adjusted_weight(weight, sigop_cost)
  weight = weight or 0
  local adjusted = (sigop_cost or 0) * M.DEFAULT_BYTES_PER_SIGOP
  if adjusted > weight then return adjusted end
  return weight
end

-- Weight an in-mempool entry contributes to its cluster.
-- entry.adjusted_weight is stamped at accept time from the transaction's real
-- sigop cost (see M.mempool_entry).  The fallbacks only fire for hand-built
-- entry tables (unit-test fixtures): entry.vsize is already
-- ceil(adjusted_weight / 4), so vsize * 4 is the tightest bound recoverable
-- from it (within 3 weight units, and never under-counting).
local function entry_cluster_weight(entry)
  if entry == nil then return 0 end
  if entry.adjusted_weight then return entry.adjusted_weight end
  if entry.vsize then return entry.vsize * consensus.WITNESS_SCALE_FACTOR end
  return entry.weight or 0
end

-- Walk the cluster rooted at `root` once and return (count, weight).
-- Mirrors TxGraphImpl tracking m_cluster_count and total_size together and
-- checking them in a single expression (txgraph.cpp:2059).
--
-- `entries` must be the mempool's current entries table.  Both the count and
-- the weight are scoped to transactions that are actually resident there,
-- because Core's TxGraph holds exactly the mempool's transactions and nothing
-- else (the union-find is module-level, so another mempool instance's
-- transactions can share a set in tests).
--
-- With `entries` nil the walk is the union-find member count, which is what
-- the exported get_cluster_size(root) has always reported.  The walk visits
-- only `root`'s members, never the whole key set.
local function get_cluster_stats(root, entries)
  local count, weight = 0, 0
  for txid in pairs(uf_members_read(root)) do
    if uf_parent[txid] == root then
      if entries == nil then
        count = count + 1
      else
        local e = entries[txid]
        if e then
          count = count + 1
          weight = weight + entry_cluster_weight(e)
        end
      end
    end
  end
  return count, weight
end

-- Count and weight of the live cluster holding `txid_hex`: the connected
-- component of the in-pool dependency graph, i.e. Core's TxGraph cluster.  The
-- walk stops once the count passes `max_count` or the weight passes
-- `max_weight`, so its cost is bounded by the cluster limit and not by the size
-- of the pool; the returned figures are then lower bounds already over a limit.
--
-- Normally the walk follows each entry's ancestor and descendant sets (their
-- closure is the component).  During a reorg refill `pending` is the set of
-- parent..child edges that link_mempool_children has written into those sets
-- but deferred for _finalize_reorg_cluster_links.  Core has not added them to
-- TxGraph yet either (UpdateTransactionsFromBlock runs after every re-add), so
-- the walk then follows linked direct edges only: a parent named in the
-- entry's spends_from, a child whose spends_from names the entry, skipping
-- the pending ones.
-- @return count, weight
function M.live_cluster_stats(entries, txid_hex, max_count, max_weight, pending)
  local e = entries[txid_hex]
  if not e then return 0, 0 end
  max_count = max_count or math.huge
  max_weight = max_weight or math.huge
  local seen = { [txid_hex] = true }
  local stack, top = { txid_hex }, 1
  local count, weight = 1, entry_cluster_weight(e)
  local function over() return count > max_count or weight > max_weight end
  local function visit(o)
    if seen[o] then return end
    seen[o] = true
    local oe = entries[o]
    if oe then
      count = count + 1
      weight = weight + entry_cluster_weight(oe)
      top = top + 1
      stack[top] = o
    end
  end
  local function links_to(child, parent_hex)
    for _, p in pairs(child.spends_from or {}) do
      if p == parent_hex then return true end
    end
    return false
  end
  while top > 0 and not over() do
    local cur_hex = stack[top]
    local cur = entries[cur_hex]
    stack[top] = nil
    top = top - 1
    if pending then
      for _, p in pairs(cur.spends_from or {}) do
        if not pending[p .. cur_hex] then visit(p) end
        if over() then break end
      end
      if not over() then
        for d in pairs(cur.descendants or {}) do
          if not seen[d] and not pending[cur_hex .. d] then
            local de = entries[d]
            if de and links_to(de, cur_hex) then visit(d) end
          end
          if over() then break end
        end
      end
    else
      for o in pairs(cur.ancestors or {}) do
        visit(o)
        if over() then break end
      end
      if not over() then
        for o in pairs(cur.descendants or {}) do
          visit(o)
          if over() then break end
        end
      end
    end
  end
  return count, weight
end

-- Legacy union-find node count for `root` (no entries scoping).  Kept for
-- external callers; the acceptance gate uses M.live_cluster_stats.
local function get_cluster_size(root)
  local count = get_cluster_stats(root, nil)
  return count
end

-- Total cluster size in WEIGHT UNITS over the union-find cluster (reporting;
-- the acceptance gate sizes the live cluster with M.live_cluster_stats).
local function get_cluster_weight(root, entries)
  local _, weight = get_cluster_stats(root, entries)
  return weight
end

-- Sum the vsize of all in-mempool transactions in the cluster rooted at `root`.
-- REPORTING ONLY — the acceptance gate sums weight units.  Retained
-- because Σ⌈vsizeᵢ⌉ is what an operator-facing vbyte figure means; it is
-- deliberately NOT the value compared against a limit (see MAX_CLUSTER_WEIGHT).
local function get_cluster_vsize(root, entries)
  local vsize_total = 0
  for txid in pairs(uf_members_read(root)) do
    if uf_parent[txid] == root then
      local e = entries and entries[txid]
      if e then
        vsize_total = vsize_total + (e.vsize or 0)
      end
    end
  end
  return vsize_total
end

local function get_cluster_txids(root)
  local txids = {}
  for txid in pairs(uf_members_read(root)) do
    if uf_parent[txid] == root then txids[#txids + 1] = txid end
  end
  return txids
end

local function linearize_cluster(txids, entries)
  -- Greedy chunk algorithm: repeatedly extract highest-feerate prefix
  local remaining = {}
  for _, txid in ipairs(txids) do remaining[txid] = true end
  local result = {}
  while next(remaining) do
    local best_txid, best_rate = nil, -1
    for txid in pairs(remaining) do
      local e = entries[txid]
      if e then
        local rate = (e.fee or 0) / math.max(e.size or 1, 1)
        if rate > best_rate then best_rate = rate; best_txid = txid end
      end
    end
    if not best_txid then break end
    result[#result + 1] = best_txid
    remaining[best_txid] = nil
  end
  return result
end

local function interpolate_fee(diagram, size)
  for i = 2, #diagram do
    if diagram[i].size >= size then
      local prev = diagram[i-1]
      local curr = diagram[i]
      local frac = (size - prev.size) / math.max(curr.size - prev.size, 1)
      return prev.fee + frac * (curr.fee - prev.fee)
    end
  end
  return diagram[#diagram] and diagram[#diagram].fee or 0
end

local function build_feerate_diagram(linearization, entries)
  local diagram = {{size = 0, fee = 0}}
  local cum_size, cum_fee = 0, 0
  for _, txid in ipairs(linearization) do
    local e = entries[txid]
    if e then
      cum_size = cum_size + (e.size or 0)
      cum_fee = cum_fee + (e.fee or 0)
      diagram[#diagram + 1] = {size = cum_size, fee = cum_fee}
    end
  end
  return diagram
end

local function compare_diagrams(old_diag, new_diag)
  -- Returns true if new is strictly better (fee >= at every size, > at least once)
  local dominated = true
  local strictly_better = false
  local oi, ni = 1, 1
  while oi <= #old_diag or ni <= #new_diag do
    local os_val = old_diag[oi] and old_diag[oi].size or math.huge
    local ns = new_diag[ni] and new_diag[ni].size or math.huge
    local check_size = math.min(os_val, ns)
    if check_size == math.huge then break end
    -- Interpolate fees at check_size for both diagrams
    local old_fee = interpolate_fee(old_diag, check_size)
    local new_fee = interpolate_fee(new_diag, check_size)
    if new_fee < old_fee then dominated = false; break end
    if new_fee > old_fee then strictly_better = true end
    if os_val <= ns then oi = oi + 1 end
    if ns <= os_val then ni = ni + 1 end
  end
  return dominated and strictly_better
end

-- Export cluster mempool utilities for external use
M.uf_parent = uf_parent
M.uf_rank = uf_rank
M.uf_members = uf_members
M.uf_find = uf_find
M.uf_union = uf_union
M.uf_remove = uf_remove
-- Cluster limits (policy/policy.h:72-74, kernel/mempool_limits.h:20-22,
-- txmempool.cpp:181).  MAX_CLUSTER_WEIGHT is the ENFORCED size bound;
-- MAX_CLUSTER_VSIZE is the vbyte figure it is derived from, kept for display
-- and for callers that predate the weight-unit form.
M.MAX_CLUSTER_COUNT = MAX_CLUSTER_COUNT
M.MAX_CLUSTER_VSIZE = MAX_CLUSTER_VSIZE
M.MAX_CLUSTER_WEIGHT = MAX_CLUSTER_WEIGHT
-- Keep legacy alias so external callers that read MAX_CLUSTER_SIZE still get
-- the transaction-COUNT limit (not 101 kvB).
M.MAX_CLUSTER_SIZE = MAX_CLUSTER_COUNT
M.uf_snapshot_keys = uf_snapshot_keys
M.sigops_adjusted_weight = sigops_adjusted_weight
M.entry_cluster_weight = entry_cluster_weight
M.get_cluster_stats = get_cluster_stats
M.get_cluster_size = get_cluster_size
M.get_cluster_weight = get_cluster_weight
M.get_cluster_vsize = get_cluster_vsize
M.get_cluster_txids = get_cluster_txids
M.linearize_cluster = linearize_cluster
M.build_feerate_diagram = build_feerate_diagram
M.compare_diagrams = compare_diagrams
M.interpolate_fee = interpolate_fee

--------------------------------------------------------------------------------
-- Mempool Policy Constants
--------------------------------------------------------------------------------

-- DEFAULT_MAX_MEMPOOL_SIZE_MB = 300, but Core uses metric MB (1,000,000 bytes),
-- not binary MiB (1,048,576 bytes).  Reference: kernel/mempool_options.h:19.
M.DEFAULT_MAX_MEMPOOL_SIZE = 300 * 1000 * 1000  -- 300 MB (metric, not MiB)
-- DEFAULT_MIN_RELAY_TX_FEE = 100 sat/kvB (Bitcoin Core policy/policy.h:70).
-- This is the absolute relay floor enforced at the admission gate (see
-- Mempool:add at "fee rate too low" below).  Core lowered the historical
-- 1000 sat/kvB default to 100 sat/kvB; lunarblock now matches.  Every fee
-- DISPLAY (getmempoolinfo/getnetworkinfo/...) reads this same constant via
-- self.min_relay_fee so the displayed minrelaytxfee can never diverge from
-- the value the node actually enforces.
M.DEFAULT_MIN_RELAY_FEE = 100     -- 100 sat/kvB (policy/policy.h:70)
M.DEFAULT_MAX_TX_FEE = 1000000    -- 0.01 BTC max fee (policy, not consensus)
-- DEFAULT_BYTES_PER_SIGOP: each sigop "costs" this many virtual bytes.
-- When a tx has many sigops, its effective vsize is raised to
--   ceil(max(weight, sigop_cost * DEFAULT_BYTES_PER_SIGOP) / 4)
-- so that sigop-heavy txs cannot pay a too-low fee rate.
-- Reference: bitcoin-core/src/policy/policy.h:50, policy.cpp:390-398.
M.DEFAULT_BYTES_PER_SIGOP = 20

-- CFeeRate::GetFee(vsize) (policy/feerate.cpp): FeeFrac::EvaluateFeeUp, so
-- the fee rounds UP (Core v31.1 allows fee 3001 at 110 vB under a 27281
-- sat/kvB cap: 3000.91 -> 3001).  `per_kvb` in sat/kvB, non-negative.
function M.fee_for_rate(per_kvb, vsize)
  return math.floor((per_kvb * vsize + 999) / 1000)
end

-- Reject token for the caller-supplied fee cap (opts.max_fee_per_kvb).
M.MAX_FEE_EXCEEDED = "max-fee-exceeded"
-- Ancestor/descendant limits (policy/policy.h:76-78, kernel/mempool_limits.h:24-26).
-- In Bitcoin Core 28+ (cluster mempool) these are deprecated for policy
-- enforcement and replaced by cluster limits, but are retained here for
-- belt-and-suspenders relay protection and wallet coin-selection.
M.MAX_ANCESTORS = 25              -- DEFAULT_ANCESTOR_LIMIT (policy/policy.h:76)
M.MAX_DESCENDANTS = 25            -- DEFAULT_DESCENDANT_LIMIT (policy/policy.h:78)
M.MAX_ANCESTOR_SIZE = 101000      -- 101 kvB in vbytes (kernel/mempool_limits.h:22)
M.MAX_DESCENDANT_SIZE = 101000    -- 101 kvB in vbytes (kernel/mempool_limits.h:22)
-- Extra descendant exception: one single-ancestor child tx ≤ this size may
-- exceed the descendant count limit by 1 (policy/policy.h:90).
M.EXTRA_DESCENDANT_TX_SIZE_LIMIT = 10000  -- EXTRA_DESCENDANT_TX_SIZE_LIMIT
M.REPLACEMENT_MIN_FEE_BUMP = 1000 -- Minimum fee increase for RBF (sat/KB)

-- IsStandardTx weight cap (Bitcoin Core policy/policy.h:38).
-- Transactions whose weight exceeds this are non-standard and must not
-- be relayed.  Block consensus still allows them (MAX_BLOCK_WEIGHT =
-- 4_000_000), but a node treats them as non-standard at relay time.
M.MAX_STANDARD_TX_WEIGHT = 400000

-- Maximum sigop cost for a standard transaction (Bitcoin Core policy/policy.h:44).
-- = MAX_BLOCK_SIGOPS_COST / 5 = 80000 / 5 = 16000.
-- Transactions whose total sigop cost (legacy*4 + P2SH*4 + witness*1) exceeds
-- this value are rejected at relay with "bad-txns-too-many-sigops".
-- Reference: bitcoin-core/src/validation.cpp:941-943.
M.MAX_STANDARD_TX_SIGOPS_COST = 16000

-- CVE-2017-12842 minimum non-witness size (Bitcoin Core policy/policy.h:40).
-- Transactions whose non-witness serialization is < 65 bytes can be used
-- to construct inner-merkle-node collisions in SPV proofs.  Core rejects
-- them at relay (validation.cpp:812-814, PreChecks).
M.MIN_STANDARD_TX_NONWITNESS_SIZE = 65

-- IsStandardTx version range (Bitcoin Core policy/policy.h TX_MIN/MAX_STANDARD_VERSION).
-- Versions 1-3 are standard; 0 and >3 are rejected at relay.
M.TX_MIN_STANDARD_VERSION = 1
M.TX_MAX_STANDARD_VERSION = 3

-- Maximum scriptSig size for a standard input (Bitcoin Core policy/policy.h:62).
M.MAX_STANDARD_SCRIPTSIG_SIZE = 1650

-- W96: permit_bare_multisig policy flag (Core policy/policy.cpp:152-154
-- + kernel/mempool_options.h DEFAULT_PERMIT_BAREMULTISIG).
-- Core's default is TRUE (policy/policy.h DEFAULT_PERMIT_BAREMULTISIG{true},
-- still so in v31.1; Core 31.1 accepts a 1-of-1 bare multisig output on a
-- default regtest node).  The earlier "flipped to false in v28" note was
-- wrong and made lunarblock refuse what Core relays and mines.
-- When false, IsStandardTx rejects bare-multisig outputs with reason
-- "bare-multisig" even if 1 <= m <= n <= 3.
M.PERMIT_BARE_MULTISIG = true

-- W96: legacy (non-witness) sigops cap per transaction (BIP-54 +
-- Core policy.h MAX_TX_LEGACY_SIGOPS).  Enforced by ValidateInputsStandardness
-- via CheckSigopsBIP54 at relay time.  Reference:
-- bitcoin-core/src/policy/policy.cpp:170-194 + policy.h MAX_TX_LEGACY_SIGOPS=2500.
M.MAX_TX_LEGACY_SIGOPS = 2500

-- W96: P2SH redeemScript sigops cap (Core policy.h MAX_P2SH_SIGOPS = 15).
-- Enforced by ValidateInputsStandardness on TxoutType::SCRIPTHASH inputs
-- at relay time.  policy.cpp:255-257.
M.MAX_P2SH_SIGOPS = 15

-- Dust relay fee rate used for GetDustThreshold (Core policy/policy.h:68).
-- Units: satoshis per kilobyte.  Default: 3000 sat/kvB.
M.DUST_RELAY_FEE_RATE = 3000

-- DEFAULT_BLOCK_MIN_TX_FEE = 1 sat/kvB (Bitcoin Core policy/policy.h:36).
-- This is the BLOCK-assembly minimum feerate (getmininginfo.blockmintxfee),
-- a SEPARATE policy knob from the relay floor (DEFAULT_MIN_RELAY_FEE). It must
-- NOT be coupled to the relay floor: blockmintxfee renders as 0.00000001 BTC/kvB
-- while the relay floor renders as 0.00000100 BTC/kvB.
M.DEFAULT_BLOCK_MIN_TX_FEE = 1

-- Maximum datacarrier (OP_RETURN) script size in bytes (policy/policy.h:84).
-- Default = MAX_STANDARD_TX_WEIGHT / WITNESS_SCALE_FACTOR = 100000 bytes.
M.MAX_OP_RETURN_RELAY = 100000

-- BIP125 RBF Constants
M.MAX_BIP125_RBF_SEQUENCE = 0xFFFFFFFD  -- Sequence number signaling RBF
M.MAX_REPLACEMENT_CANDIDATES = 100       -- Max transactions that can be evicted by RBF
-- DEFAULT_INCREMENTAL_RELAY_FEE = 100 sat/kvB (policy/policy.h:48).
-- Used in RBF Rule #4 and as the TrimToSize bump increment.
-- Previously wrong: 1000 (10× too high).  Core is 100 sat/kvB.
M.INCREMENTAL_RELAY_FEE = 100            -- 100 sat/kvB (policy/policy.h:48)

-- FIX-68 (W120 BUG-9): full-RBF default.  Bitcoin Core v28+ defaults
-- DEFAULT_MEMPOOL_FULL_RBF = true (src/policy/rbf.h since the cluster-mempool
-- branch removed Rule 1 / SignalsOptInRBF from ReplacementChecks) and
-- src/rpc/mempool.cpp:1058 hardcodes the JSON field to true.  The W120 audit
-- found lunarblock advertised fullrbf=true while still enforcing Rule 1 —
-- this constant exposes the toggle so accept_transaction can skip Rule 1
-- when fullrbf is enabled, and getmempoolinfo reads the actual setting.
-- Operator can flip to false via --mempool-fullrbf=0 / mempool config
-- `fullrbf = false` for legacy strict-opt-in policy.
M.DEFAULT_MEMPOOL_FULL_RBF = true

-- Rolling minimum fee half-life in seconds (txmempool.h:212).
-- The rolling minimum fee decays by half every ROLLING_FEE_HALFLIFE seconds.
-- When the pool is < 1/4 full, halflife is divided by 4 (faster decay).
-- When the pool is < 1/2 full, halflife is divided by 2.
-- Reference: Bitcoin Core txmempool.h:212 ROLLING_FEE_HALFLIFE = 60*60*12.
M.ROLLING_FEE_HALFLIFE = 43200           -- 12 hours in seconds (txmempool.h:212)

-- Mempool expiry: transactions older than this many seconds are removed.
-- Reference: kernel/mempool_options.h:23 DEFAULT_MEMPOOL_EXPIRY_HOURS = 336.
M.DEFAULT_MEMPOOL_EXPIRY = 336 * 3600    -- 336 hours = 14 days in seconds

-- Package Relay Constants (BIP 331)
M.MAX_PACKAGE_COUNT = 25                 -- Max transactions in a package
M.MAX_PACKAGE_WEIGHT = 404000            -- Max total weight (101KB vsize)
M.MAX_PACKAGE_VSIZE = 101000             -- Max total vsize (weight / 4)

-- Pay-to-Anchor (P2A) Constants
M.ANCHOR_AMOUNT = 0                      -- P2A outputs must have zero value

-- BIP-431 TRUC (Topologically Restricted Until Confirmation) v3 Policy
-- Reference: bitcoin-core/src/policy/truc_policy.h
-- A transaction with version=3 is treated as TRUC.
M.TRUC_VERSION = 3
-- TRUC allows at most 1 unconfirmed parent: ancestor set size ≤ 2.
M.TRUC_ANCESTOR_LIMIT = 2      -- Core truc_policy.h:27
-- TRUC allows at most 1 child: descendant set size ≤ 2.
M.TRUC_DESCENDANT_LIMIT = 2    -- Core truc_policy.h:25
-- Maximum sigop-adjusted vsize for any TRUC transaction.
M.TRUC_MAX_VSIZE = 10000       -- Core truc_policy.h:30
-- Maximum sigop-adjusted vsize for a TRUC child (has unconfirmed parent).
M.TRUC_CHILD_MAX_VSIZE = 1000  -- Core truc_policy.h:33

-- IsWitnessStandard limits (Bitcoin Core policy/policy.h).
-- P2WSH redeem script size limit (Core policy/policy.h:56).
M.MAX_STANDARD_P2WSH_SCRIPT_SIZE = 3600
-- P2WSH stack item count limit, excluding the redeem script itself (policy.h:58).
M.MAX_STANDARD_P2WSH_STACK_ITEMS = 100
-- P2WSH stack item size limit per element (policy.h:60).
M.MAX_STANDARD_P2WSH_STACK_ITEM_SIZE = 80
-- Tapscript (leaf version 0xc0) stack item size limit (policy.h:62).
M.MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE = 80
-- Annex tag: witness stack element starting with 0x50 is an annex (BIP 341).
M.ANNEX_TAG = 0x50
-- Taproot leaf version mask (BIP 341).
M.TAPROOT_LEAF_MASK = 0xfe
-- Tapscript leaf version (BIP 342).
M.TAPROOT_LEAF_TAPSCRIPT = 0xc0

--------------------------------------------------------------------------------
-- BIP-431 TRUC (v3) Policy — SingleTRUCChecks
-- Reference: bitcoin-core/src/policy/truc_policy.cpp:171-261
--------------------------------------------------------------------------------

--- Check BIP-431 TRUC policy for a single transaction entering the mempool.
--
-- Must be called for every transaction (TRUC and non-TRUC alike).
-- Enforces the following 6 gates:
--   Gate 1: Non-TRUC tx must not spend a TRUC (v=3) unconfirmed parent.
--            Core truc_policy.cpp:180-184.
--   Gate 2: TRUC tx must not spend a non-TRUC unconfirmed parent.
--            Core truc_policy.cpp:185-190.
--   Gate 3: TRUC tx sigop-adjusted vsize must be ≤ TRUC_MAX_VSIZE (10000).
--            Core truc_policy.cpp:200-204.
--   Gate 4: TRUC tx ancestor count (incl. self) must be ≤ TRUC_ANCESTOR_LIMIT (2).
--            Core truc_policy.cpp:207-211.
--   Gate 5: If TRUC tx has an unconfirmed parent, its vsize must be
--            ≤ TRUC_CHILD_MAX_VSIZE (1000).
--            Core truc_policy.cpp:223-227.
--   Gate 6: TRUC parent's descendant count (incl. new child) must be
--            ≤ TRUC_DESCENDANT_LIMIT (2). Returns sibling txid_hex when
--            sibling eviction is applicable (parent has exactly 1 existing
--            child with ancestor_count=1), otherwise nil.
--            Core truc_policy.cpp:229-258.
--
-- @param entries    table: mempool entries (txid_hex -> entry)
-- @param tx         table: the transaction being accepted
-- @param direct_parents table: txid_hex -> entry of in-mempool direct parents
-- @param vsize      number: sigop-adjusted virtual size of tx
-- @param conflicts  table: txid_hex -> true, set of direct RBF conflicts
--
-- @return ok, err_string, sibling_txid_hex
--   ok=true means all checks passed (sibling_txid_hex is nil).
--   ok=false, err set, sibling_txid_hex set → sibling eviction may be tried.
--   ok=false, err set, sibling_txid_hex nil → hard reject.
function M.single_truc_checks(entries, tx, direct_parents, vsize, conflicts)
  conflicts = conflicts or {}

  -- Gates 1+2: TRUC/non-TRUC inheritance check (applies to all txs).
  -- Core truc_policy.cpp:178-191.
  for parent_hex, parent_entry in pairs(direct_parents) do
    local parent_ver = parent_entry.tx.version
    if tx.version ~= M.TRUC_VERSION and parent_ver == M.TRUC_VERSION then
      -- Gate 1: non-TRUC spending TRUC parent.
      return false,
        string.format("non-version=3 tx cannot spend from version=3 tx %s",
          parent_hex:sub(1, 16)),
        nil
    elseif tx.version == M.TRUC_VERSION and parent_ver ~= M.TRUC_VERSION then
      -- Gate 2: TRUC spending non-TRUC parent.
      return false,
        string.format("version=3 tx cannot spend from non-version=3 tx %s",
          parent_hex:sub(1, 16)),
        nil
    end
  end

  -- Remaining gates only apply to TRUC transactions.
  -- Core truc_policy.cpp:198.
  if tx.version ~= M.TRUC_VERSION then
    return true, nil, nil
  end

  -- Gate 3: TRUC tx vsize limit.
  -- Core truc_policy.cpp:200-204.
  if vsize > M.TRUC_MAX_VSIZE then
    return false,
      string.format("version=3 tx is too big: %d > %d virtual bytes",
        vsize, M.TRUC_MAX_VSIZE),
      nil
  end

  -- Count direct parents (= unconfirmed ancestors at depth 1).
  local parent_count = 0
  local first_parent_hex = nil
  local first_parent_entry = nil
  for parent_hex, parent_entry in pairs(direct_parents) do
    parent_count = parent_count + 1
    first_parent_hex = parent_hex
    first_parent_entry = parent_entry
  end

  -- Gate 4: TRUC ancestor count (self + all in-mempool ancestors) ≤ 2.
  -- With TRUC_ANCESTOR_LIMIT=2, at most 1 unconfirmed parent is allowed.
  -- Core truc_policy.cpp:207-211 (mempool_parents.size() + 1 > TRUC_ANCESTOR_LIMIT).
  if parent_count + 1 > M.TRUC_ANCESTOR_LIMIT then
    return false,
      "tx would have too many ancestors (version=3 allows at most 1 unconfirmed parent)",
      nil
  end

  -- Additionally, if the parent itself has ancestors, the total chain exceeds 2.
  -- Core truc_policy.cpp:214-220: GetAncestorCount(mempool_parents[0]) + 1 > limit.
  if first_parent_entry then
    -- ancestor_count on the entry excludes self (set in accept_transaction step 8).
    -- ancestor_count + 1 (the parent itself) + 1 (ptx) > TRUC_ANCESTOR_LIMIT.
    local parent_anc_depth = first_parent_entry.ancestor_count + 1  -- parent incl. itself
    if parent_anc_depth + 1 > M.TRUC_ANCESTOR_LIMIT then
      return false,
        "tx would have too many ancestors (version=3 parent is not a top-level tx)",
        nil
    end
  end

  -- Remaining gates only apply when the tx has an unconfirmed parent.
  if parent_count == 0 then
    return true, nil, nil
  end

  -- Gate 5: TRUC child vsize limit (tx has unconfirmed TRUC parent).
  -- Core truc_policy.cpp:223-227.
  if vsize > M.TRUC_CHILD_MAX_VSIZE then
    return false,
      string.format("version=3 child tx is too big: %d > %d virtual bytes",
        vsize, M.TRUC_CHILD_MAX_VSIZE),
      nil
  end

  -- Gate 6: TRUC parent's descendant count must not exceed TRUC_DESCENDANT_LIMIT.
  -- The parent currently has `descendant_count` descendants (excluding self).
  -- Adding ptx would make it descendant_count+1 descendants (excl. self), or
  -- descendant_count+2 including self → compare parent.descendant_count+1+1 > limit.
  -- Core truc_policy.cpp:243: pool.GetDescendantCount(parent_entry) + 1 > TRUC_DESCENDANT_LIMIT.
  -- GetDescendantCount includes the entry itself, so it equals descendant_count+1.
  -- Core truc_policy.cpp:243: (descendant_count+1) + 1 > 2  → descendant_count > 0.
  local parent_desc_count_with_self = first_parent_entry.descendant_count + 1
  if parent_desc_count_with_self + 1 > M.TRUC_DESCENDANT_LIMIT then
    -- Sibling eviction: applicable when parent has exactly 1 existing child
    -- (GetDescendantCount == 2, i.e. descendant_count_with_self == 2) AND that
    -- child itself has no children (GetAncestorCount(**begin) == 2, meaning the
    -- child has exactly 1 ancestor = the parent).
    -- Core truc_policy.cpp:249-257.
    local sibling_txid_hex = nil
    if parent_desc_count_with_self == 2 then
      -- Exactly one existing child. Find it.
      for desc_hex in pairs(first_parent_entry.descendants) do
        local desc_entry = entries[desc_hex]
        if desc_entry then
          -- Check the sibling is not itself being replaced (direct conflict).
          local will_be_replaced = conflicts[desc_hex]
          -- Core checks GetAncestorCount == 2 (parent+self, no further ancestors).
          -- Our ancestor_count excludes self, so ancestor_count+1 == 2 → ancestor_count == 1.
          if not will_be_replaced and desc_entry.ancestor_count == 1 then
            sibling_txid_hex = desc_hex
          end
        end
      end
    end

    local err = string.format(
      "version=3 tx %s would exceed descendant count limit",
      first_parent_hex:sub(1, 16))
    return false, err, sibling_txid_hex
  end

  return true, nil, nil
end

--------------------------------------------------------------------------------
-- IsWitnessStandard (Bitcoin Core policy/policy.cpp:265-352)
--------------------------------------------------------------------------------

--- Check whether the witness data for each input of a transaction is standard.
-- This enforces the 6 policy gates from Bitcoin Core IsWitnessStandard():
--   Gate 1: P2A input with non-empty witness → reject (bad-witness-nonstandard).
--   Gate 2: P2SH-wrapped witness — extract redeemScript; fail if parse fails or
--            stack is empty (mirrors EvalScript with SCRIPT_VERIFY_NONE).
--   Gate 3: non-witness prevScript paired with non-empty witness → reject.
--   Gate 4: P2WSH (v0, 32-byte program) limits:
--            redeem script ≤ 3600 B; stack items ≤ 100; each item ≤ 80 B.
--   Gate 5: P2TR (v1, 32-byte program, non-P2SH-wrapped):
--            annex (0x50 prefix) → reject; tapscript leaf (0xc0) → each element ≤ 80 B;
--            empty stack → reject.
--   Gate 6: coinbase is exempt (checked by caller — coinbase is skipped before this).
--
-- @param tx      transaction: the transaction to check.
-- @param utxos   table[i] = {script_pubkey=string, ...}: resolved prevouts keyed 1..#tx.inputs.
--                A nil entry means the input was missing — caller must not call this function
--                when inputs are missing (we skip nil entries for safety).
-- @return boolean, string: true if standard; false + reason string if not.
-- Reference: Bitcoin Core policy/policy.cpp:265-352.

--- W96: ValidateInputsStandardness — relay-time input-standardness gate.
--
-- Mirrors Bitcoin Core's `ValidateInputsStandardness` (policy/policy.cpp:214-263).
-- For each non-witness input, classifies the prev scriptPubKey and rejects:
--   • Unknown / non-standard scriptPubKey ("bad-txns-nonstandard-inputs").
--   • Unknown segwit version (WITNESS_UNKNOWN) — relay-time gate to keep
--     forward-compat segwit versions reserved.
--   • P2SH redeem-script sigop count > MAX_P2SH_SIGOPS (15).
--
-- Also runs CheckSigopsBIP54 (policy.cpp:170-194) to cap total non-witness
-- sigops at MAX_TX_LEGACY_SIGOPS (2500) — this is BIP-54 standardness, not
-- consensus.
--
-- Coinbase is exempt — caller must not call this for coinbase.
--
-- @param tx     transaction: the transaction
-- @param utxos  table[i] = resolved {script_pubkey, ...} for each input 1..N
-- @return ok, reason
function M.validate_inputs_standardness(tx, utxos)
  -- Gate A (BIP-54): cap legacy non-witness sigops per tx.
  -- Core CheckSigopsBIP54 (policy.cpp:170-194).  Counts scriptSig sigops
  -- (fAccurate=true) + prev scriptPubKey sigops (which counts both bare
  -- and P2SH-redeem sigops via GetSigOpCount(scriptSig)).
  do
    local sigops = 0
    for i, inp in ipairs(tx.inputs) do
      local utxo = utxos[i]
      if utxo then
        local ss = inp.script_sig or ""
        local prev = utxo.script_pubkey or ""
        -- scriptSig accurate sigop count (fAccurate=true).
        sigops = sigops + (validation.count_script_sigops(ss, true) or 0)
        -- prev scriptPubKey: bare CHECKSIG sigops + P2SH-redeem sigops.
        sigops = sigops + (validation.count_script_sigops(prev, false) or 0)
        if script_mod.classify_script(prev) == "p2sh" then
          local redeem = validation.extract_p2sh_redeem_script(ss)
          if redeem then
            sigops = sigops + (validation.count_script_sigops(redeem, true) or 0)
          end
        end
        if sigops > M.MAX_TX_LEGACY_SIGOPS then
          return false,
            "bad-txns-nonstandard-inputs: non-witness sigops exceed bip54 limit"
        end
      end
    end
  end

  -- Gate B: per-input prev scriptPubKey type + P2SH redeem-sigops cap.
  for i, inp in ipairs(tx.inputs) do
    local utxo = utxos[i]
    if utxo then
      local prev = utxo.script_pubkey or ""
      local script_type = script_mod.classify_script(prev)
      if script_type == "nonstandard" then
        return false,
          string.format("bad-txns-nonstandard-inputs: input %d script unknown", i - 1)
      elseif script_type == "witness_unknown" then
        return false,
          string.format("bad-txns-nonstandard-inputs: input %d witness program is undefined", i - 1)
      elseif script_type == "p2sh" then
        local ss = inp.script_sig or ""
        local redeem = validation.extract_p2sh_redeem_script(ss)
        if not redeem or #redeem == 0 then
          -- empty scriptSig → either malformed or missing redeem; mirror Core
          -- distinction by checking whether scriptSig is push-only.
          if #ss == 0 or not script_mod.is_push_only(ss) then
            return false, string.format(
              "bad-txns-nonstandard-inputs: p2sh scriptsig malformed (input %d)", i - 1)
          end
          return false, string.format(
            "bad-txns-nonstandard-inputs: input %d P2SH redeemscript missing", i - 1)
        end
        local sigop_count = validation.count_script_sigops(redeem, true) or 0
        if sigop_count > M.MAX_P2SH_SIGOPS then
          return false, string.format(
            "bad-txns-nonstandard-inputs: p2sh redeemscript sigops exceed limit (input %d: %d > %d)",
            i - 1, sigop_count, M.MAX_P2SH_SIGOPS)
        end
      end
    end
  end

  return true, nil
end

function M.is_witness_standard(tx, utxos)
  for i, inp in ipairs(tx.inputs) do
    -- Skip inputs with no witness data (Core: "We don't care if witness for
    -- this input is empty, since it must not be bloated.")
    local witness = inp.witness  -- array of byte-strings, or nil
    if witness and #witness > 0 then
      local utxo = utxos[i]
      if not utxo then
        -- Missing UTXO: cannot evaluate. Treat as non-standard for safety.
        return false, "bad-witness-nonstandard"
      end

      local prev_script = utxo.script_pubkey
      local script_type = script_mod.classify_script(prev_script)

      -- Gate 1: P2A input with any witness → reject (witness stuffing).
      -- Reference: Core policy.cpp:283-285.
      if script_type == "p2a" then
        return false, "bad-witness-nonstandard"
      end

      local is_p2sh = (script_type == "p2sh")
      if is_p2sh then
        -- Gate 2: P2SH-wrapped witness path.
        -- Extract the redeemScript from the scriptSig push stack.
        -- Core does EvalScript(stack, scriptSig, SCRIPT_VERIFY_NONE, ...).
        -- We replicate the push-execution: parse the scriptSig as push-only
        -- and collect the pushed data items onto a stack, then take the top.
        -- Reference: Core policy.cpp:288-298.
        local script_sig = inp.script_sig or ""
        local stack = {}
        local ok_parse, ops = pcall(script_mod.parse_script, script_sig)
        if not ok_parse then
          return false, "bad-witness-nonstandard"
        end
        for _, op in ipairs(ops) do
          if op.data then
            -- push opcode: push data onto stack
            stack[#stack + 1] = op.data
          elseif op.opcode == 0x00 then
            -- OP_0: push empty byte vector
            stack[#stack + 1] = ""
          elseif op.opcode >= 0x51 and op.opcode <= 0x60 then
            -- OP_1..OP_16: push minimal encoding of 1..16
            local n = op.opcode - 0x50
            stack[#stack + 1] = string.char(n)
          elseif op.opcode == 0x4f then
            -- OP_1NEGATE: push minimal encoding of -1
            stack[#stack + 1] = "\x81"
          else
            -- Non-push opcode: EvalScript with SCRIPT_VERIFY_NONE would
            -- execute it, but for our purposes (extracting the redeemScript)
            -- we treat non-pushes as a failure (Core's EvalScript would
            -- not fail on NOPs etc., but Core also checks IsPushOnly later;
            -- the key invariant is: if EvalScript fails → return false).
            return false, "bad-witness-nonstandard"
          end
        end
        if #stack == 0 then
          return false, "bad-witness-nonstandard"
        end
        -- The redeemScript is the top stack element.
        prev_script = stack[#stack]
      end

      -- Gate 3: non-witness prevScript with non-empty witness → reject.
      -- Reference: Core policy.cpp:304-306 ("Non-witness program must not be
      -- associated with any witness").
      local wit_version, wit_program = script_mod.is_witness_program(prev_script)
      if not wit_version then
        return false, "bad-witness-nonstandard"
      end

      -- Gate 4: P2WSH (v0, 32-byte program) limits.
      -- Reference: Core policy.cpp:308-319.
      if wit_version == 0 and #wit_program == 32 then
        -- The last witness stack element is the serialized witness script.
        local ws = witness[#witness]
        if #ws > M.MAX_STANDARD_P2WSH_SCRIPT_SIZE then
          return false, "bad-witness-nonstandard"
        end
        local n_stack = #witness - 1  -- stack items excluding the script
        if n_stack > M.MAX_STANDARD_P2WSH_STACK_ITEMS then
          return false, "bad-witness-nonstandard"
        end
        for j = 1, n_stack do
          if #witness[j] > M.MAX_STANDARD_P2WSH_STACK_ITEM_SIZE then
            return false, "bad-witness-nonstandard"
          end
        end
      end

      -- Gate 5: P2TR (v1, 32-byte program, NOT P2SH-wrapped).
      -- Reference: Core policy.cpp:321-349.
      if wit_version == 1 and #wit_program == 32 and not is_p2sh then
        local stack = witness  -- array 1..N

        -- Annex detection: if ≥2 elements and last element starts with 0x50.
        if #stack >= 2 and #stack[#stack] >= 1
           and stack[#stack]:byte(1) == M.ANNEX_TAG then
          -- Annexes are nonstandard (BIP 341; no semantics defined yet).
          return false, "bad-witness-nonstandard"
        end

        if #stack >= 2 then
          -- Script-path spend.
          -- Peel the control block (last element of stack after removing annex).
          local control_block = stack[#stack]
          -- stack without last element for item-size check:
          local n_items = #stack - 2  -- items before script and control block
          if #control_block == 0 then
            return false, "bad-witness-nonstandard"
          end
          -- Check leaf version: (control_block[0] & TAPROOT_LEAF_MASK).
          if bit.band(control_block:byte(1), M.TAPROOT_LEAF_MASK)
             == M.TAPROOT_LEAF_TAPSCRIPT then
            -- Tapscript: every remaining stack element must be ≤ 80 bytes.
            for j = 1, n_items do
              if #stack[j] > M.MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE then
                return false, "bad-witness-nonstandard"
              end
            end
          end
        elseif #stack == 1 then
          -- Key-path spend: no policy limits beyond annex (already checked).
          -- (no-op)
        else
          -- 0 stack elements: already invalid by consensus; reject as nonstandard.
          -- Reference: Core policy.cpp:345-348.
          return false, "bad-witness-nonstandard"
        end
      end
    end  -- if witness non-empty
  end
  return true
end

--------------------------------------------------------------------------------
-- BIP125 RBF Signaling
--------------------------------------------------------------------------------

--- Check if a transaction signals opt-in RBF (BIP125).
-- A transaction signals RBF if any input has nSequence <= MAX_BIP125_RBF_SEQUENCE.
-- @param tx transaction: The transaction to check
-- @return boolean: True if the transaction signals RBF
function M.signals_rbf(tx)
  for _, inp in ipairs(tx.inputs) do
    if inp.sequence <= M.MAX_BIP125_RBF_SEQUENCE then
      return true
    end
  end
  return false
end

--------------------------------------------------------------------------------
-- Pay-to-Anchor (P2A) Policy
--------------------------------------------------------------------------------

--- Check if an output is a Pay-to-Anchor (P2A) output.
-- P2A outputs are anyone-can-spend outputs designed for anchor outputs in
-- Lightning commitment transactions. They allow CPFP fee bumping.
-- @param output txout: The transaction output to check
-- @return boolean: True if this is a P2A output
function M.is_anchor_output(output)
  return script_mod.is_pay_to_anchor(output.script_pubkey)
end

--- Check if a P2A (anchor) output has valid amount (must be 0).
-- Per policy, anchor outputs must have exactly 0 value to be relayed.
-- This prevents dust accumulation while allowing CPFP.
-- @param output txout: The transaction output to check
-- @return boolean: True if the anchor output has valid (zero) value
function M.is_valid_anchor_amount(output)
  return output.value == M.ANCHOR_AMOUNT
end

--- Check if a transaction's outputs comply with P2A policy.
-- All P2A outputs in a transaction must have zero value.
-- @param tx transaction: The transaction to check
-- @return boolean, string: True if valid, or false and error message
function M.check_anchor_outputs(tx)
  for i, out in ipairs(tx.outputs) do
    if M.is_anchor_output(out) then
      if not M.is_valid_anchor_amount(out) then
        return false, string.format("anchor output %d must have value 0, got %d", i, out.value)
      end
    end
  end
  return true
end

--- Check if a scriptPubKey is exempt from dust threshold.
-- P2A outputs are exempt from dust because they must be 0 value.
-- @param script_pubkey string: The scriptPubKey to check
-- @return boolean: True if exempt from dust threshold
function M.is_dust_exempt(script_pubkey)
  return script_mod.is_pay_to_anchor(script_pubkey)
end

--------------------------------------------------------------------------------
-- Outpoint Key Helper
--------------------------------------------------------------------------------

--- Generate a 36-byte key for outpoint lookups.
-- @param txid_hash256 hash256: The transaction id
-- @param vout_index number: The output index
-- @return string: 36-byte binary key
function M.outpoint_key(txid_hash256, vout_index)
  local w = serialize.buffer_writer()
  w.write_hash256(txid_hash256)
  w.write_u32le(vout_index)
  return w.result()
end

--------------------------------------------------------------------------------
-- Mempool Entry
--------------------------------------------------------------------------------

--- Create a mempool entry for a transaction.
-- @param tx transaction: The transaction
-- @param txid hash256: The transaction id
-- @param fee number: Fee in satoshis
-- @param vsize number: Virtual size
-- @param height number: Block height when added
-- @param time number: Unix timestamp when added (optional)
-- @param adjusted_weight number: max(weight, sigop_cost*20) (optional)
-- @return table: Mempool entry
--------------------------------------------------------------------------------
-- Memory-usage model (Core CTxMemPool::DynamicMemoryUsage)
--------------------------------------------------------------------------------
-- getmempoolinfo.usage and the -maxmempool trim threshold are Core's estimate of
-- the pool's heap footprint, not the serialized byte count.  Core's figure is
-- memusage::MallocUsage() applied to the sizes of the C++ objects it allocates
-- (64-bit glibc: bitcoin-core/src/memusage.h), so it is a deterministic function
-- of the pool contents.  The constants below were measured against Core v31.1
-- (regtest, wallet-built singleton / chain / independent-tx pools) and agree to
-- the byte; they are not derivable from this process's own allocator.

--- memusage::MallocUsage for a 64-bit build (memusage.h:52).
local function malloc_usage(alloc)
  if alloc == 0 then return 0 end
  return math.floor((alloc + 31) / 16) * 16
end
M.malloc_usage = malloc_usage

-- Fixed per-tx cost of one singleton cluster: the mapTx node
-- (MallocUsage(sizeof(CTxMemPoolEntry) + 9 pointers)), the txgraph Entry, its
-- singleton Cluster and its single chunk-index node.
local USAGE_SINGLETON_FIXED = 440
-- sizeof(CTxIn) = 112, sizeof(CTxOut) = 48 (prevector<28> is 40 bytes).
local USAGE_TXIN, USAGE_TXOUT = 112, 48
-- shared_ptr<const CTransaction>: MallocUsage(sizeof(CTransaction) = 128) plus
-- MallocUsage(sizeof(stl_shared_counter) = 24).
local USAGE_TX_OBJECT = malloc_usage(128) + malloc_usage(24)
-- mapNextTx node (std::map<const COutPoint*, txiter>), one per input.
local USAGE_NEXTTX_NODE = malloc_usage(48)
-- txns_randomized element: pair<Wtxid, txiter>.
local USAGE_RANDOMIZED_ELEM = 40
-- A prevector<28> scriptSig spills to the heap only past 28 bytes.
local PREVECTOR_DIRECT = 28

--- RecursiveDynamicUsage(tx) + the tx's mapNextTx nodes: the part of an entry's
-- usage that depends on the transaction alone.
function M.tx_dynamic_usage(tx)
  local usage = USAGE_TX_OBJECT
    + malloc_usage(#tx.inputs * USAGE_TXIN)
    + malloc_usage(#tx.outputs * USAGE_TXOUT)
    + #tx.inputs * USAGE_NEXTTX_NODE
  for _, inp in ipairs(tx.inputs) do
    local ss = inp.script_sig
    if ss and #ss > PREVECTOR_DIRECT then usage = usage + malloc_usage(#ss) end
    local wit = inp.witness
    if wit and #wit > 0 then
      usage = usage + malloc_usage(#wit * 24)
      for _, item in ipairs(wit) do usage = usage + malloc_usage(#item) end
    end
  end
  -- Output scripts add nothing, even past 28 bytes: Core v31.1 reports the same
  -- usage for P2WPKH, P2WSH, P2TR, P2SH and P2PKH outputs (measured).
  return usage
end

--- txgraph memory for one cluster of n transactions linearizing into k chunks.
-- n == 1 is a SingletonClusterImpl; n >= 2 a GenericClusterImpl whose mapping
-- and linearization vectors are rounded by MallocUsage.  Each chunk costs one
-- 64-byte chunk-index node, so merging chunks saves 64 bytes apiece.
local function cluster_graph_usage(n, k)
  if n == 1 then return USAGE_SINGLETON_FIXED end
  return 400 * n + 152 + 2 * malloc_usage(4 * n) - 64 * (n - k)
end

function M.mempool_entry(tx, txid, fee, vsize, height, time, adjusted_weight)
  local tx_weight = validation.get_tx_weight(tx)
  local wtxid = validation.compute_wtxid(tx)
  local tx_size = #serialize.serialize_transaction(tx, true)
  -- Drop duplicate cached raw serialization blobs (e.g. from block/reorg decode)
  -- so long-lived mempool entries do not pin 2x serialized copies in the Lua heap.
  -- Keep _cached_txid / _cached_wtxid (32-byte hashes).
  tx._cached_base_data = nil
  tx._cached_witness_data = nil
  return {
    tx = tx,
    txid = txid,               -- hash256
    wtxid = wtxid,
    fee = fee,                  -- satoshis (base fee, never mutated)
    -- Core CTxMemPoolEntry::m_modified_fee — starts at nFee, bumped by
    -- prioritisetransaction.  GetModifiedFee() returns this.  Kept in sync by
    -- Mempool:prioritise_transaction; also reconciled from map_deltas on
    -- block-connect / re-entry so a prior delta carries over.
    modified_fee = fee,         -- satoshis (base + accumulated priority delta)
    vsize = vsize,              -- virtual size (weight / 4)
    weight = tx_weight,
    -- Sigop-adjusted weight: max(weight, sigop_cost * DEFAULT_BYTES_PER_SIGOP).
    -- Core policy/policy.cpp:390 GetSigOpsAdjustedWeight.  This is the exact
    -- quantity Core sums into a cluster's size (txmempool.cpp:1017 feeds it to
    -- TxGraph::AddTransaction), so it is what the cluster gate reads.  Falls
    -- back to the raw weight when the caller has no sigop cost to hand; the
    -- production caller (Mempool:accept_transaction) always passes the real one.
    adjusted_weight = adjusted_weight or tx_weight,
    size = tx_size,
    usage = M.tx_dynamic_usage(tx),  -- see the memory-usage model above
    fee_rate = fee / vsize,     -- sat/vB
    height = height,            -- block height when added
    time = time or M.now(),   -- unix timestamp when added
    ancestors = {},             -- set of txid_hex -> true
    descendants = {},           -- set of txid_hex -> true
    ancestor_count = 0,
    descendant_count = 0,
    ancestor_size = 0,
    descendant_size = 0,
    ancestor_fees = 0,
    descendant_fees = 0,
    spends_from = {},           -- outpoint_key -> txid_hex of parent in mempool
  }
end

--------------------------------------------------------------------------------
-- Mempool Object
--------------------------------------------------------------------------------

local Mempool = {}
Mempool.__index = Mempool

--- Create a new mempool.
-- @param chain_state table: The chain state (with coin_view and tip_height)
-- @param config table: Optional configuration
-- @return Mempool: New mempool instance
--- Reject reason for a tx whose inputs are absent from the chain UTXO set
-- AND the mempool — Core's TX_MISSING_INPUTS (validation.cpp PreChecks,
-- "bad-txns-inputs-missingorspent").  The P2P tx handler routes exactly this
-- result to the orphan pool (Core txdownloadman_impl.cpp MempoolRejectedTx);
-- test it with M.is_missing_inputs() rather than a hand-typed string, which is
-- how the old "missing inputs" token silently stopped matching.
M.REJECT_MISSING_INPUTS = "bad-txns-inputs-missingorspent"

function M.is_missing_inputs(reason)
  return reason == M.REJECT_MISSING_INPUTS
end

--- Core ScriptErrorString (script/script_error.cpp), keyed by the error token
-- the interpreter returns.  Tokens are Core's SCRIPT_ERR_* names; the few the
-- lunarblock interpreter spells differently (NULLFAIL, SIG_SCHNORR) are
-- aliased.  An unknown token is passed through unchanged.
local SCRIPT_ERROR_STRINGS = {
  EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element",
  VERIFY = "Script failed an OP_VERIFY operation",
  EQUALVERIFY = "Script failed an OP_EQUALVERIFY operation",
  CHECKMULTISIGVERIFY = "Script failed an OP_CHECKMULTISIGVERIFY operation",
  CHECKSIGVERIFY = "Script failed an OP_CHECKSIGVERIFY operation",
  NUMEQUALVERIFY = "Script failed an OP_NUMEQUALVERIFY operation",
  SCRIPT_SIZE = "Script is too big",
  PUSH_SIZE = "Push value size limit exceeded",
  OP_COUNT = "Operation limit exceeded",
  STACK_SIZE = "Stack size limit exceeded",
  SIG_COUNT = "Signature count negative or greater than pubkey count",
  PUBKEY_COUNT = "Pubkey count negative or limit exceeded",
  BAD_OPCODE = "Opcode missing or not understood",
  DISABLED_OPCODE = "Attempted to use a disabled opcode",
  INVALID_STACK_OPERATION = "Operation not valid with the current stack size",
  INVALID_ALTSTACK_OPERATION = "Operation not valid with the current altstack size",
  OP_RETURN = "OP_RETURN was encountered",
  UNBALANCED_CONDITIONAL = "Invalid OP_IF construction",
  NEGATIVE_LOCKTIME = "Negative locktime",
  UNSATISFIED_LOCKTIME = "Locktime requirement not satisfied",
  SIG_HASHTYPE = "Signature hash type missing or not understood",
  SIG_DER = "Non-canonical DER signature",
  MINIMALDATA = "Data push larger than necessary",
  SIG_PUSHONLY = "Only push operators allowed in signatures",
  SIG_HIGH_S = "Non-canonical signature: S value is unnecessarily high",
  SIG_NULLDUMMY = "Dummy CHECKMULTISIG argument must be zero",
  MINIMALIF = "OP_IF/NOTIF argument must be minimal",
  SIG_NULLFAIL = "Signature must be zero for failed CHECK(MULTI)SIG operation",
  NULLFAIL = "Signature must be zero for failed CHECK(MULTI)SIG operation",
  DISCOURAGE_UPGRADABLE_NOPS = "NOPx reserved for soft-fork upgrades",
  DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM = "Witness version reserved for soft-fork upgrades",
  DISCOURAGE_UPGRADABLE_TAPROOT_VERSION = "Taproot version reserved for soft-fork upgrades",
  DISCOURAGE_OP_SUCCESS = "OP_SUCCESSx reserved for soft-fork upgrades",
  DISCOURAGE_UPGRADABLE_PUBKEYTYPE = "Public key version reserved for soft-fork upgrades",
  PUBKEYTYPE = "Public key is neither compressed or uncompressed",
  CLEANSTACK = "Stack size must be exactly one after execution",
  WITNESS_PROGRAM_WRONG_LENGTH = "Witness program has incorrect length",
  WITNESS_PROGRAM_WITNESS_EMPTY = "Witness program was passed an empty witness",
  WITNESS_PROGRAM_MISMATCH = "Witness program hash mismatch",
  WITNESS_MALLEATED = "Witness requires empty scriptSig",
  WITNESS_MALLEATED_P2SH = "Witness requires only-redeemscript scriptSig",
  WITNESS_UNEXPECTED = "Witness provided for non-witness script",
  WITNESS_PUBKEYTYPE = "Using non-compressed keys in segwit",
  SCHNORR_SIG_SIZE = "Invalid Schnorr signature size",
  SCHNORR_SIG_HASHTYPE = "Invalid Schnorr signature hash type",
  SCHNORR_SIG = "Invalid Schnorr signature",
  SIG_SCHNORR = "Invalid Schnorr signature",
  TAPROOT_WRONG_CONTROL_SIZE = "Invalid Taproot control block size",
  TAPSCRIPT_VALIDATION_WEIGHT = "Too much signature validation relative to witness weight",
  TAPSCRIPT_CHECKMULTISIG = "OP_CHECKMULTISIG(VERIFY) is not available in tapscript",
  TAPSCRIPT_MINIMALIF = "OP_IF/NOTIF argument must be minimal in tapscript",
  TAPSCRIPT_EMPTY_PUBKEY = "Empty public key in tapscript",
  OP_CODESEPARATOR = "Using OP_CODESEPARATOR in non-witness script",
  SIG_FINDANDDELETE = "Signature is found in scriptCode",
  SCRIPTNUM = "Script number overflowed or is non-minimally encoded",
}

function M.script_error_string(token)
  local s = tostring(token or "unknown error")
  return SCRIPT_ERROR_STRINGS[s] or s
end

-- STANDARD_SCRIPT_VERIFY_FLAGS (policy/policy.h) as far as the interpreter
-- implements them.
local POLICY_SCRIPT_FLAGS = {
  verify_p2sh = true,
  verify_dersig = true,
  verify_strictenc = true,
  verify_low_s = true,
  verify_nulldummy = true,
  verify_sigpushonly = true,
  verify_minimaldata = true,
  verify_discourage_upgradable_nops = true,
  verify_cleanstack = true,
  verify_checklocktimeverify = true,
  verify_checksequenceverify = true,
  verify_witness = true,
  verify_taproot = true,
  verify_nullfail = true,
  verify_witness_pubkeytype = true,
  verify_const_scriptcode = true,
}

--- PolicyScriptChecks (Core validation.cpp MemPoolAccept::PolicyScriptChecks
-- -> CheckInputScripts with STANDARD_SCRIPT_VERIFY_FLAGS): every input,
-- legacy, P2SH and witness alike, through the verifier connect_block uses.
-- @param coins table: resolved prevouts, indexed like tx.inputs
-- @return true | false, reason, details  (Core's reject reason and debug
--   message: "mempool-script-verify-flag-failed (<ScriptErrorString>)" and
--   "input N of <txid> (wtxid <wtxid>), spending <prev>:<n>")
function M.policy_script_checks(tx, coins)
  local prev_outputs = {}
  for i = 1, #tx.inputs do
    local c = coins[i]
    if not c then
      fault.raise(string.format("mempool script check: input %d has no resolved coin", i - 1))
    end
    prev_outputs[i] = { value = c.value, script_pubkey = c.script_pubkey }
  end
  local cache = validation.precomputed_tx_data(tx, prev_outputs)
  for i, inp in ipairs(tx.inputs) do
    local ok, err, internal = validation.verify_input_script(
      tx, i - 1, coins[i].value, coins[i].script_pubkey, POLICY_SCRIPT_FLAGS,
      { taproot_active = true, prev_outputs = prev_outputs, cache = cache })
    if internal then
      -- The check did not complete: a node fault, not a verdict on the tx.
      fault.raise(string.format(
        "mempool script check of input %d did not complete: %s", i - 1, tostring(err)))
    end
    if not ok then
      local reason = string.format("mempool-script-verify-flag-failed (%s)",
        M.script_error_string(err or "EVAL_FALSE"))
      local details = string.format("input %d of %s (wtxid %s), spending %s:%d",
        i - 1, types.hash256_hex(validation.compute_txid(tx)),
        types.hash256_hex(validation.compute_wtxid(tx)),
        types.hash256_hex(inp.prev_out.hash), inp.prev_out.index)
      return false, reason, details
    end
  end
  return true
end

function M.new(chain_state, config)
  local self = setmetatable({}, Mempool)
  self.chain_state = chain_state
  self.max_size = (config and config.max_mempool_size) or M.DEFAULT_MAX_MEMPOOL_SIZE
  self.min_relay_fee = (config and config.min_relay_fee) or M.DEFAULT_MIN_RELAY_FEE
  self.expiry = (config and config.expiry) or M.DEFAULT_MEMPOOL_EXPIRY
  -- FIX-68 (W120 BUG-9): full-RBF mode (Bitcoin Core v28+ default).
  -- When true (default), accept_transaction skips BIP-125 Rule 1
  -- (opt-in signaling) — any confirmed-feeable replacement is allowed.
  -- When false (legacy), Rule 1 is enforced: every direct conflict must
  -- signal RBF (sequence <= MAX_BIP125_RBF_SEQUENCE) directly or via an
  -- unconfirmed ancestor.  Set via config.fullrbf or main.lua's
  -- --mempool-fullrbf CLI flag.  Mirrors Core's m_pool.m_opts.full_rbf
  -- (validation.cpp ReplacementChecks) and DEFAULT_MEMPOOL_FULL_RBF.
  if config ~= nil and config.fullrbf ~= nil then
    self.fullrbf = config.fullrbf and true or false
  else
    self.fullrbf = M.DEFAULT_MEMPOOL_FULL_RBF
  end
  self.entries = {}            -- txid_hex -> MempoolEntry
  -- wtxid_hex -> txid_hex for segwit entries (BIP-339 getdata(MSG_WTX) lookup;
  -- Core indexes the mempool by wtxid too — txmempool.h `index_by_wtxid`).
  -- Maintained at the single insert/remove sites below; lookups re-verify
  -- against self.entries, so a stale row can never serve the wrong tx.
  self.wtxid_index = {}
  -- map_deltas: user-set fee-priority deltas, keyed by display-order txid_hex
  -- (same key space as self.entries and the persist layer).  Mirrors Core's
  -- CTxMemPool::mapDeltas (std::map<Txid, CAmount>).  A delta may exist for a
  -- txid NOT currently in self.entries (Core keeps it so the tx is prioritised
  -- if it later arrives); an accumulated delta of 0 erases the key entirely.
  -- Populated by prioritise_transaction and survives restart via mempool.dat
  -- (mempool_persist.lua).  Reference: bitcoin-core/src/txmempool.{h,cpp}.
  self.map_deltas = {}         -- txid_hex -> int64 fee delta (satoshis, signed)
  self.outpoint_to_tx = {}    -- outpoint_key -> txid_hex (tracks which tx spends each output)
  self.total_size = 0          -- Sum of serialized sizes (bytes)
  self.total_vsize = 0         -- Sum of virtual sizes: getmempoolinfo.bytes (GetTotalTxSize)
  self.usage_sum = 0           -- Sum of per-tx entry.usage (cluster-independent part)
  -- Capacity of Core's txns_randomized vector: grows by doubling and only
  -- shrinks in remove_transaction below, so it depends on the add/remove history.
  self.randomized_cap = 0
  -- Locally submitted txs not yet requested by a peer (CTxMemPool::m_unbroadcast_txids).
  self.unbroadcast = {}
  self.unbroadcast_count = 0
  self.tx_count = 0
  -- CTxMemPool::m_sequence_number (starts at 1).  Each entry records the
  -- value at insert (entry.sequence) and the counter then advances, so
  -- "entry.sequence < s" means "was in the pool when the sequence was s".
  -- The getdata gate compares it with a peer's last-inv sequence
  -- (net_processing.cpp FindTxForGetData / info_for_relay).
  self.sequence = 1
  -- W96: PolicyScriptChecks/ConsensusScriptChecks gate.
  -- When true, accept_transaction runs script-verify for each input prev script
  -- before adding the tx to the mempool (Core validation.cpp:1135-1157 +
  -- 1158-1190).  Default OFF to preserve backward compatibility with existing
  -- test fixtures that use mock scripts.  Production callers (peer_manager,
  -- sendrawtransaction handler) should pass {verify_input_scripts=true} to
  -- match Core's relay behaviour.
  self.verify_input_scripts = (config and config.verify_input_scripts) == true
  -- Optional caller-supplied max feerate cap (Core ATMPArgs::m_client_maxfeerate,
  -- validation.cpp:1368-1371).  When set, the modified-feerate must not exceed
  -- this value; otherwise the tx is rejected with "max-fee-exceeded".  Units:
  -- satoshis per virtual kilobyte (sat/kvB).
  self.client_max_feerate_kvb = (config and config.client_max_feerate_kvb) or nil
  -- Rolling minimum fee state (txmempool.h:195-197, txmempool.cpp:829-859).
  -- Tracks the minimum feerate that can enter the mempool after evictions.
  -- Decays exponentially over time (ROLLING_FEE_HALFLIFE = 43200s).
  -- Bumped by TrimToSize (track_package_removed) when txs are evicted.
  -- Decay is enabled only after a block has been connected
  -- (block_since_last_rolling_fee_bump, txmempool.cpp:427).
  self.rolling_minimum_fee_rate = 0.0   -- sat/kvB, double precision
  self.last_rolling_fee_update = M.now()
  self.block_since_last_rolling_fee_bump = false
  -- Optional notification callbacks (for ZMQ, etc.)
  self.callbacks = {
    on_tx_removed = nil,  -- function(txid, reason)
  }
  return self
end

--------------------------------------------------------------------------------
-- Transaction Acceptance
--------------------------------------------------------------------------------

--- Accept a transaction into the mempool.
-- @param tx transaction: The transaction to accept
-- @param allow_rbf boolean: Whether to allow RBF replacement (default true)
-- @param opts table|nil: optional admission options.
--   opts.package_member (boolean): when true this tx is being admitted as a
--     member of a package whose AGGREGATE feerate already met the relay floor
--     (CPFP semantics). In that case we skip ONLY the two per-tx fee-floor
--     gates (absolute min-relay-fee + rolling-min-fee) so a low-fee parent
--     bailed out by a high-fee child still enters; EVERY other PreCheck
--     (standardness, dust, sigops, sequence locks, TRUC, PolicyScriptChecks)
--     still runs. Mirrors Core's AcceptMultipleTransactions, which runs full
--     PreChecks per member but applies the relay-fee floor at package level.
-- @return boolean, string, number: success, txid_hex or error message, fee
function Mempool:accept_transaction(tx, allow_rbf, opts)
  -- AbortNode latch: after a fatal internal error the node admits nothing
  -- (raises a system fault: no verdict on the tx, no punishment).
  fault.check_latch("mempool admission")
  if allow_rbf == nil then allow_rbf = true end
  local package_member = opts and opts.package_member == true
  local txid = validation.compute_txid(tx)
  local txid_hex = types.hash256_hex(txid)

  -- 1. Check if we already have this transaction.
  -- Core distinguishes two cases (validation.cpp:823-830):
  --   (a) exact wtxid match → "txn-already-in-mempool"
  --   (b) same txid, different witness → "txn-same-nonwitness-data-in-mempool"
  -- We mirror that distinction so callers (RPC, P2P) can route accordingly.
  local existing = self.entries[txid_hex]
  if existing then
    local incoming_wtxid = validation.compute_wtxid(tx)
    local existing_wtxid_hex = existing.wtxid and types.hash256_hex(existing.wtxid) or nil
    local incoming_wtxid_hex = types.hash256_hex(incoming_wtxid)
    if existing_wtxid_hex == incoming_wtxid_hex then
      return false, "txn-already-in-mempool"
    else
      return false, "txn-same-nonwitness-data-in-mempool"
    end
  end

  -- 2. Basic structure validation.
  -- check_transaction raises the bare Core CheckTransaction token
  -- (bad-txns-vin-empty/-vout-empty/-oversize/-vout-negative/-vout-toolarge/
  -- -txouttotal-toolarge/-inputs-duplicate/-prevout-null; bad-cb-length for a
  -- malformed coinbase).  Surface it verbatim so testmempoolaccept /
  -- sendrawtransaction report the exact reject-reason string, instead of the
  -- old collapsed "invalid transaction structure".  On the rejection path pcall
  -- returns (false, err); strip any "file:line: " prefix belt-and-suspenders.
  local pcall_ok, check_ok, is_coinbase = pcall(validation.check_transaction, tx)
  if not pcall_ok then
    if fault.is_system_fault(check_ok) then error(check_ok, 0) end
    local token = tostring(check_ok):gsub("^.-:%d+:%s*", "")
    return false, token
  end
  if not check_ok then
    return false, "invalid transaction structure"
  end
  if is_coinbase then
    return false, "coinbase transactions not accepted"
  end

  -- 2b. IsStandardTx: version range (Bitcoin Core policy/policy.cpp:102-105).
  -- Versions outside [1, 3] are rejected with reason "version".
  if tx.version < M.TX_MIN_STANDARD_VERSION or tx.version > M.TX_MAX_STANDARD_VERSION then
    return false, string.format("version: tx version %d not in [%d, %d]",
      tx.version, M.TX_MIN_STANDARD_VERSION, M.TX_MAX_STANDARD_VERSION)
  end

  -- 2b2. IsStandardTx weight cap (relay policy, not consensus).
  -- Bitcoin Core: policy/policy.cpp:111-115 — txs with weight greater
  -- than MAX_STANDARD_TX_WEIGHT (400_000) are rejected at relay with
  -- reason "tx-size".  Consensus still allows up to MAX_BLOCK_WEIGHT.
  local tx_weight_check = validation.get_tx_weight(tx)
  if tx_weight_check > M.MAX_STANDARD_TX_WEIGHT then
    return false, string.format("tx-size: weight %d exceeds %d",
      tx_weight_check, M.MAX_STANDARD_TX_WEIGHT)
  end

  -- 2b2b. CVE-2017-12842: non-witness serialized size must be >= 65 bytes.
  -- Bitcoin Core validation.cpp:812-814 (PreChecks, outside IsStandardTx):
  --   if (::GetSerializeSize(TX_NO_WITNESS(tx)) < MIN_STANDARD_TX_NONWITNESS_SIZE)
  --     return state.Invalid(…, "tx-size-small");
  -- MIN_STANDARD_TX_NONWITNESS_SIZE = 65 (policy/policy.h:40).
  -- A 64-byte base transaction can be crafted to collide with an internal
  -- merkle node hash, allowing SPV fraud proofs.  This gate closes that
  -- attack at relay time.
  local nonwitness_size = #serialize.serialize_transaction(tx, false)
  if nonwitness_size < M.MIN_STANDARD_TX_NONWITNESS_SIZE then
    return false, string.format("tx-size-small: non-witness size %d < %d",
      nonwitness_size, M.MIN_STANDARD_TX_NONWITNESS_SIZE)
  end

  -- 2b3. IsStandardTx per-input scriptSig checks (Bitcoin Core policy/policy.cpp:117-134).
  -- Each scriptSig must be (a) push-only and (b) at most MAX_STANDARD_SCRIPTSIG_SIZE bytes.
  for _, inp in ipairs(tx.inputs) do
    local ss = inp.script_sig or ""
    if #ss > M.MAX_STANDARD_SCRIPTSIG_SIZE then
      return false, string.format("scriptsig-size: %d > %d", #ss, M.MAX_STANDARD_SCRIPTSIG_SIZE)
    end
    if #ss > 0 and not script_mod.is_push_only(ss) then
      return false, "scriptsig-not-pushonly"
    end
  end

  -- 2b4. IsStandardTx per-output scriptPubKey check (Bitcoin Core policy/policy.cpp:139-155).
  -- Each output must be a standard script type; nonstandard outputs are rejected with
  -- reason "scriptpubkey".  OP_RETURN (nulldata) outputs are additionally size-limited
  -- to MAX_OP_RETURN_RELAY bytes total across all OP_RETURN outputs in the tx.
  -- "witness_unknown" outputs (v2-v16 with 2-40 byte programs) are accepted as
  -- standard per Bitcoin Core Solver() WITNESS_UNKNOWN + IsStandard() which only
  -- rejects TxoutType::NONSTANDARD, not WITNESS_UNKNOWN (policy.cpp:80-98).
  -- Reference: Bitcoin Core IsStandard() + IsStandardTx() loop, policy.cpp:80-155.
  local datacarrier_bytes_left = M.MAX_OP_RETURN_RELAY
  for _, out in ipairs(tx.outputs) do
    local script_type, type_meta = script_mod.classify_script(out.script_pubkey)
    if script_type == "nonstandard" then
      return false, "scriptpubkey"
    end
    if script_type == "nulldata" then
      local script_size = #out.script_pubkey
      if script_size > datacarrier_bytes_left then
        return false, "datacarrier"
      end
      datacarrier_bytes_left = datacarrier_bytes_left - script_size
    elseif script_type == "multisig" then
      -- W96: IsStandard rejects bare multisig with n > 3 (Core script/solver
      -- IsStandard, policy.cpp:140-141 via Solver TxoutType::MULTISIG).
      -- Reason string "scriptpubkey" matches Core (it falls through the same
      -- IsStandard() == false path).
      -- Additionally, if permit_bare_multisig is false, reject any bare
      -- multisig with reason "bare-multisig" (Core policy.cpp:152-154).
      -- We expose the policy flag via M.PERMIT_BARE_MULTISIG (default true,
      -- Core's DEFAULT_PERMIT_BAREMULTISIG).
      local m, n = 0, 0
      if type(type_meta) == "string" then
        local m_s, n_s = type_meta:match("^(%d+)_(%d+)$")
        m = tonumber(m_s or "") or 0
        n = tonumber(n_s or "") or 0
      end
      if n < 1 or n > 3 or m < 1 or m > n then
        return false, "scriptpubkey"
      end
      if not M.PERMIT_BARE_MULTISIG then
        return false, "bare-multisig"
      end
    end
  end

  -- 2b5. Dust check (Bitcoin Core policy/policy.cpp:158-162).
  -- An output is dust if its value is below GetDustThreshold for its script type.
  -- IsUnspendable outputs (OP_RETURN) have a threshold of 0 (always allowed at value 0+).
  -- Bitcoin Core now allows exactly 1 dust output (MAX_DUST_OUTPUTS_PER_TX=1) to
  -- support ephemeral anchors; more than 1 dust output is rejected with "dust".
  -- Reference: Bitcoin Core GetDustThreshold() + GetDust() + IsStandardTx(), policy.cpp:27-162.
  local dust_count = 0
  for _, out in ipairs(tx.outputs) do
    local spk = out.script_pubkey
    -- IsUnspendable: starts with OP_RETURN (0x6a), threshold = 0 (dust_threshold = 0)
    local is_unspendable = (#spk >= 1 and spk:byte(1) == 0x6a)
    if not is_unspendable then
      -- Compute GetDustThreshold: nSize = serialized output size + estimated input size.
      -- Witness programs get the 75% segwit discount on the input witness portion.
      local nSize = 8 + 1 + #spk  -- value(8) + compactsize(1) + script bytes
      local script_type = script_mod.classify_script(spk)
      local is_witness = (script_type == "p2wpkh" or script_type == "p2wsh"
                          or script_type == "p2tr" or script_type == "p2a")
      if is_witness then
        -- 32(prev_hash) + 4(prev_index) + 1(script_sig_len) + (107/4)(witness) + 4(sequence)
        -- W96 fix: 107/4 = 26 (integer division), not 27.  Bitcoin Core
        -- policy.cpp:58 uses `(107 / WITNESS_SCALE_FACTOR)` which is C++ int
        -- division → 26.  Previously lunarblock added 27, computing dust
        -- thresholds 1 byte too large (~0.3% over-strict relay).
        nSize = nSize + 32 + 4 + 1 + 26 + 4  -- = 67 (Core uses 98 for P2WPKH total)
      else
        -- 32(prev_hash) + 4(prev_index) + 1(script_sig_len) + 107(script_sig) + 4(sequence)
        nSize = nSize + 32 + 4 + 1 + 107 + 4  -- = 148 (Core uses 182 for P2PKH total)
      end
      -- W96 fix: Core CFeeRate::GetFee uses EvaluateFeeUp (CEIL division), not
      -- floor.  For the default 3000 sat/kvB this happens to be a no-op
      -- (3000*nSize % 1000 == 0), but for any other configured dust rate the
      -- two diverge.  Use ceil for parity.  policy/feerate.cpp:20-26 +
      -- util/feefrac.h:202-218 (EvaluateFee<false> = round-up).
      local dust_threshold = math.ceil(M.DUST_RELAY_FEE_RATE * nSize / 1000)
      if out.value < dust_threshold then
        dust_count = dust_count + 1
      end
    end
  end
  -- MAX_DUST_OUTPUTS_PER_TX = 1: allow at most one dust output (ephemeral dust).
  if dust_count > 1 then
    return false, "dust"
  end
  -- NOTE: a single dust output is allowed HERE (the IsStandardTx gate), but is
  -- still subject to the ephemeral-dust 0-fee gate enforced AFTER the fee is
  -- known (step 5b2 below, Core PreCheckEphemeralTx).  dust_count remains in
  -- scope for that check.

  -- 2c. BIP-113 IsFinalTx: nLockTime must be satisfied at the next block.
  -- Reference: Bitcoin Core CheckFinalTxAtTip() (validation.cpp ~line 819).
  -- nextHeight = tipHeight + 1; lockTimeCutoff = MTP of current tip (BIP-113).
  local tip_height = self.chain_state.tip_height
  -- tip_mtp is nil only when the tip's MTP window is not held; 0 then makes
  -- every time-based nLockTime non-final (refuse, never admit early), and the
  -- BIP-68 resolver below refuses every time-type relative lock.
  local tip_mtp = get_tip_mtp(self.chain_state)
  local next_height = tip_height + 1
  if not mining.is_final_tx(tx, next_height, tip_mtp or 0) then
    -- Core mempool token is "non-final" (validation.cpp:820); "bad-txns-nonfinal"
    -- is the block-level token (validation.cpp:4147).
    return false, "non-final"
  end

  -- 3. Check all inputs exist (in UTXO set or mempool)
  local input_total = 0
  local missing_inputs = false
  local conflicts = {}  -- existing mempool txs that spend the same outputs
  -- Per-input UTXO heights for BIP-68 sequence lock checks (step 3b).
  -- Mempool-parent inputs use synthetic height tipHeight+1 (Core convention).
  local input_heights = {}  -- indexed 1..#tx.inputs
  -- Resolved prevouts for IsWitnessStandard (step 3c).
  local resolved_utxos = {}  -- indexed 1..#tx.inputs

  for i, inp in ipairs(tx.inputs) do
    local outpoint_key = M.outpoint_key(inp.prev_out.hash, inp.prev_out.index)

    -- Check if another mempool tx already spends this output
    local existing_spender = self.outpoint_to_tx[outpoint_key]
    if existing_spender then
      if allow_rbf then
        conflicts[existing_spender] = true
      else
        return false, "conflict with existing mempool tx"
      end
    end

    -- Look up UTXO from chain state
    local utxo = self.chain_state.coin_view:get(inp.prev_out.hash, inp.prev_out.index)
    local is_mempool_parent = false

    -- If not in UTXO set, check if it's an output of a mempool tx
    if not utxo then
      local prev_txid_hex = types.hash256_hex(inp.prev_out.hash)
      local parent_entry = self.entries[prev_txid_hex]
      if parent_entry and inp.prev_out.index < #parent_entry.tx.outputs then
        local out = parent_entry.tx.outputs[inp.prev_out.index + 1]
        utxo = {
          value = out.value,
          script_pubkey = out.script_pubkey,
          height = parent_entry.height,
          is_coinbase = false,
        }
        is_mempool_parent = true
      else
        missing_inputs = true
      end
    end

    if utxo then
      resolved_utxos[i] = utxo
      input_total = input_total + utxo.value
      -- Coinbase maturity
      -- Judged at the spend height tip+1, like Core's CheckTxInputs
      -- (nSpendHeight = m_chain.Height() + 1, consensus/tx_verify.cpp): was
      -- tip - height, which refused a coinbase spend one block early.
      if utxo.is_coinbase then
        if next_height - utxo.height < consensus.COINBASE_MATURITY then
          -- Core token: consensus/tx_verify.cpp:180.
          -- Debug message: consensus/tx_verify.cpp:180 "tried to spend
          -- coinbase at depth %d" (the input's depth at the spend height).
          return false, "bad-txns-premature-spend-of-coinbase",
            "tried to spend coinbase at depth " .. tostring(next_height - utxo.height)
        end
      end
      -- Save per-input UTXO height for BIP-68 sequence lock check.
      -- Mempool parents use synthetic height tipHeight+1 per Core convention.
      input_heights[i] = is_mempool_parent and (next_height) or utxo.height
    else
      input_heights[i] = 0
    end
  end

  if missing_inputs then
    -- W96: Core distinguishes two missing-inputs cases (validation.cpp:858-867):
    --   (a) any output of THIS tx is already in the coins cache → "txn-already-known"
    --       (we likely already accepted this tx into a block)
    --   (b) otherwise → "bad-txns-inputs-missingorspent" (real orphan)
    -- We approximate (a) by probing the coin_view for THIS tx's outputs.
    -- Reference: bitcoin-core/src/validation.cpp:858-867.
    local txid_bytes_hash = txid  -- hash256 type
    if self.chain_state.coin_view and self.chain_state.coin_view.get then
      for out_idx = 0, #tx.outputs - 1 do
        local own = self.chain_state.coin_view:get(txid_bytes_hash, out_idx)
        if own then
          return false, "txn-already-known"
        end
      end
    end
    return false, M.REJECT_MISSING_INPUTS
  end

  -- 3c. IsWitnessStandard (Bitcoin Core policy/policy.cpp:265-352).
  -- Enforces witness policy gates for each input: P2A stuffing rejection,
  -- P2SH-wrapped witness redeemScript extraction, non-witness/witness pairing,
  -- P2WSH size/count limits, P2TR annex and tapscript item-size limits.
  -- Coinbase exempt — guaranteed non-coinbase by step 2 above.
  local wit_ok, wit_err = M.is_witness_standard(tx, resolved_utxos)
  if not wit_ok then
    return false, wit_err
  end

  -- 3c2. W96: ValidateInputsStandardness (Core policy/policy.cpp:214-263).
  -- For each non-witness input, classify the prev scriptPubKey and reject:
  --   • NONSTANDARD prev scriptPubKey (with input index).
  --   • WITNESS_UNKNOWN (forward-compat segwit version with no relay support).
  --   • P2SH redeem-script with > MAX_P2SH_SIGOPS (15) sigops.
  -- Also runs CheckSigopsBIP54 to cap total non-witness sigops at
  -- MAX_TX_LEGACY_SIGOPS (2500) — a separate BIP-54 standardness gate.
  do
    local inp_std_ok, inp_std_err = M.validate_inputs_standardness(tx, resolved_utxos)
    if not inp_std_ok then
      return false, inp_std_err
    end
  end

  -- 3d. Sigop cost gate (Bitcoin Core validation.cpp:908,941-943).
  -- GetTransactionSigOpCost with STANDARD_SCRIPT_VERIFY_FLAGS (P2SH+witness).
  -- Transactions whose total sigop cost exceeds MAX_STANDARD_TX_SIGOPS_COST
  -- (16000 = MAX_BLOCK_SIGOPS_COST/5) are rejected with "bad-txns-too-many-sigops".
  -- We also save tx_sigop_cost for vsize adjustment in step 6.
  -- Reference: bitcoin-core/src/validation.cpp:908+941-943.
  local tx_sigop_cost
  do
    local inp_to_resolved = {}
    for i, inp in ipairs(tx.inputs) do
      inp_to_resolved[inp] = resolved_utxos[i]
    end
    local function get_prev_for_sigops(inp)
      return inp_to_resolved[inp]
    end
    local sigop_flags = { verify_p2sh = true, verify_witness = true }
    tx_sigop_cost = validation.get_transaction_sigop_cost(tx, get_prev_for_sigops, sigop_flags)
    if tx_sigop_cost > M.MAX_STANDARD_TX_SIGOPS_COST then
      return false, string.format("bad-txns-too-many-sigops: sigop cost %d > %d",
        tx_sigop_cost, M.MAX_STANDARD_TX_SIGOPS_COST)
    end
  end

  -- 4. Check P2A (anchor) output policy
  local anchor_ok, anchor_err = M.check_anchor_outputs(tx)
  if not anchor_ok then
    return false, anchor_err
  end

  -- 5. Calculate fee
  local output_total = 0
  for _, out in ipairs(tx.outputs) do
    output_total = output_total + out.value
  end
  local fee = input_total - output_total
  if fee < 0 then
    -- Core token: consensus/tx_verify.cpp:197 "bad-txns-in-belowout".
    return false, "bad-txns-in-belowout"
  end

  -- 5b2. Ephemeral-dust 0-fee gate (Bitcoin Core PreCheckEphemeralTx,
  -- policy/ephemeral_policy.cpp:23-31, called from validation.cpp PreChecks
  -- ~line 934-939 when require_standard is set).  The IsStandardTx gate above
  -- permits up to MAX_DUST_OUTPUTS_PER_TX (=1) dust outputs to support
  -- ephemeral anchors, but Core ADDITIONALLY requires that a tx carrying ANY
  -- dust output pay ZERO fee — "we never want to give incentives to mine this
  -- transaction alone".  A fee-paying tx with a dust output is rejected with
  -- reason "dust" / "tx with dust output must be 0-fee".  Without this gate a
  -- fee-paying single-dust tx was accepted by lunarblock that BOTH strict and
  -- default Core reject (genuine relay-policy hole).  dust_count was computed
  -- in step 2b5 above (GetDust); reuse it here now that the fee is known.
  -- Reference: bitcoin-core/src/policy/ephemeral_policy.cpp:23-31.
  if dust_count > 0 and fee ~= 0 then
    return false, "dust: tx with dust output must be 0-fee"
  end

  -- 5b. BIP-68 SequenceLocks: per-input relative locktimes (CSV).
  -- Reference: Bitcoin Core CheckSequenceLocksAtTip() (validation.cpp ~line 887).
  -- Only enforced when CSV is active (tip_height >= csv_height) and tx.version >= 2.
  local csv_height = (self.chain_state.network and self.chain_state.network.csv_height) or 419328
  if tx.version >= 2 and tip_height >= csv_height then
    local enforce_bip68 = true
    -- get_utxo_height(inp): returns the height the UTXO was confirmed (or synthetic).
    -- get_block_mtp(h): the MTP of the ACTIVE-chain block at height h (Core
    --   CalculateSequenceLocks: GetAncestor(coin_height-1)->GetMedianTimePast).
    --   Was the tip MTP for every coin, so every time-type relative lock on a
    --   confirmed coin was measured from the tip instead of from the coin's
    --   block -- a matured lock was refused until (tip MTP - coin MTP) itself
    --   exceeded the lock, i.e. never while the chain keeps moving.
    local function get_utxo_height_for_seq(inp)
      for j, inp2 in ipairs(tx.inputs) do
        if inp2 == inp then
          return input_heights[j] or (next_height)
        end
      end
      return next_height
    end
    local get_block_mtp = make_active_get_block_mtp(self.chain_state, tip_mtp)
    local lk_ok, min_h, min_t = pcall(validation.calculate_sequence_locks,
      tx, next_height, get_utxo_height_for_seq, get_block_mtp, enforce_bip68)
    if not lk_ok then
      -- A coin's MTP window is not held (snapshot boot before backfill):
      -- refuse rather than guess.  Core always has the window.
      local msg = tostring(min_h)
      if msg:find(validation.MISSING_ANCESTOR, 1, true) then
        return false, "non-BIP68-final"
      end
      error(min_h, 0)
    end
    if not validation.check_sequence_locks(min_h, min_t, next_height, tip_mtp or 0) then
      return false, "non-BIP68-final"
    end
  end

  -- 6. Check fee rate using sigop-adjusted vsize.
  -- Bitcoin Core computes vsize = GetVirtualTransactionSize(tx, sigop_cost, bytes_per_sigop)
  -- = ceil(max(weight, sigop_cost * bytes_per_sigop) / WITNESS_SCALE_FACTOR).
  -- This ensures sigop-heavy transactions pay proportionally higher fees.
  -- Reference: bitcoin-core/src/policy/policy.cpp:395-403 + policy.h:182-188.
  local weight = validation.get_tx_weight(tx)
  local vsize = validation.get_virtual_tx_size(weight, tx_sigop_cost, M.DEFAULT_BYTES_PER_SIGOP)
  local fee_rate_per_kb = fee * 1000 / vsize
  -- Package members bypass the per-tx absolute relay-fee floor: the package
  -- aggregate feerate was already validated by accept_package, so a low-fee
  -- parent paid for by a high-fee child must still enter (CPFP). All the
  -- standardness/script gates above still ran.
  -- bypass_limits (Core MemPoolAccept::ATMPArgs::m_bypass_limits, set only for
  -- the reorg re-admission in MaybeUpdateMempoolForReorg): skip the static
  -- relay-fee floor, the rolling minimum fee and LimitMempoolSize; every other
  -- check still runs (validation.cpp CheckFeeRate is gated on !bypass_limits).
  local bypass_limits = opts and opts.bypass_limits == true
  if (not package_member) and (not bypass_limits) and fee_rate_per_kb < self.min_relay_fee then
    -- Core reject-reason for the static min-relay floor is "min relay fee not
    -- met" (validation.cpp:709); the third return is Core's debug message,
    -- "<fee> < <min_relay_feerate.GetFee(vsize)>" (GetFee rounds up).
    return false, "min relay fee not met",
      string.format("%d < %d", fee, math.floor((self.min_relay_fee * vsize + 999) / 1000))
  end

  -- 6b. Rolling minimum fee gate (Bitcoin Core validation.cpp:703-705).
  -- After TrimToSize evicts transactions, a rolling minimum fee is bumped so
  -- those evicted transactions cannot immediately re-enter the mempool.
  -- GetMinFee() decays over time (half-life = ROLLING_FEE_HALFLIFE) after
  -- each block is connected, approaching zero when the pool is well below max.
  -- Reference: CTxMemPool::GetMinFee (txmempool.cpp:829-851);
  --             validation.cpp:703-705 (CheckFeeRate).
  if not package_member and not bypass_limits then
    local min_fee_rate_kvb = self:get_min_fee()  -- sat/kvB
    if min_fee_rate_kvb > 0 then
      -- fee_rate_per_kb is in sat/kvB (fee*1000/vsize = sat*1000/(virtual-bytes) = sat/kvB)
      if fee_rate_per_kb < min_fee_rate_kvb then
        return false, string.format(
          "mempool min fee not met: %.2f < %.2f sat/kvB",
          fee_rate_per_kb, min_fee_rate_kvb)
      end
    end
  end

  -- 6c. Caller fee cap (sendrawtransaction's maxfeerate).  Core's
  -- BroadcastTransaction test-accepts and refuses when the base fee exceeds
  -- maxfeerate.GetFee(vsize), with vsize the sigop-adjusted size; its test
  -- accept never commits.  sendrawtransaction runs no separate test-accept
  -- here, so the cap is checked inside the real acceptance, once fee and
  -- vsize are known and before any conflict (a staged TRUC sibling included)
  -- is evicted in step 8f.  opts.max_fee_per_kvb is sat/kvB; nil or 0 = no cap.
  local max_fee_per_kvb = opts and opts.max_fee_per_kvb
  if max_fee_per_kvb and max_fee_per_kvb > 0
     and fee > M.fee_for_rate(max_fee_per_kvb, vsize) then
    return false, M.MAX_FEE_EXCEEDED
  end

  -- 7. Replacement checks (Core 31 MemPoolAccept::ReplacementChecks,
  -- validation.cpp, and policy/rbf.cpp).  Cluster mempool replaced BIP125's
  -- eviction-count Rule 5 and dropped Rule 2 (no new unconfirmed inputs);
  -- what is left, in Core's order:
  --   Rule 5   at most MAX_REPLACEMENT_CANDIDATES distinct CLUSTERS conflict
  --            directly (GetEntriesForConflicts)
  --   Rule 3/4 PaysForRBF on the modified fees of everything evicted
  --   cluster limits on the staged graph (CheckMemPoolPolicyLimits)
  --   the staged feerate diagram strictly beats the current one
  --            (ImprovesFeerateDiagram)
  -- then, after the cluster check, EntriesAndTxidsDisjoint.  Each reject
  -- returns Core's reject reason and, as a third value, its debug message
  -- (state.ToString() is "<reason>, <details>").
  --
  -- Nothing is evicted here.  The conflicts (a staged TRUC sibling included)
  -- leave the pool only once every later check (max feerate, scripts) has
  -- passed, just before the replacement goes in (step 8f), and never for
  -- opts.test_accept.
  -- BIP125 Rule #1 (opt-in signaling) only under -mempoolfullrbf=0; Core
  -- v28+ defaults full RBF on (policy/rbf.h DEFAULT_MEMPOOL_FULL_RBF).
  -- Judged on the DIRECT conflicts only, before a TRUC sibling joins the set
  -- below: Core checks signaling in PreChecks' conflict scan and does not
  -- re-check the sibling (validation.cpp:958-972 comment).
  if next(conflicts) then
    if not self.fullrbf then
      for conflict_txid_hex in pairs(conflicts) do
        if not self:is_replaceable(conflict_txid_hex) then
          return false, "conflicting tx does not signal RBF"
        end
      end
    end
  end

  -- 7a. In-mempool ancestors (read-only; the TRUC gate needs the direct
  -- parents, and the entry built in step 9 needs the full set).
  local ancestors = {}  -- txid_hex -> true (set of all ancestors)
  local direct_parents = {}  -- txid_hex -> entry (direct parents only)

  for _, inp in ipairs(tx.inputs) do
    local prev_hex = types.hash256_hex(inp.prev_out.hash)
    local parent = self.entries[prev_hex]
    if parent then
      direct_parents[prev_hex] = parent
      ancestors[prev_hex] = true
      -- Include all of parent's ancestors (properly deduped via set)
      for anc_hex in pairs(parent.ancestors) do
        ancestors[anc_hex] = true
      end
    end
  end

  -- 7b. BIP-431 TRUC (v3) policy checks, in PreChecks before
  -- ReplacementChecks as in Core (validation.cpp:952-976,
  -- policy/truc_policy.cpp:171-261 SingleTRUCChecks).  Must be called for
  -- every tx (TRUC and non-TRUC) to enforce the inheritance gates.
  --
  -- Sibling eviction: when the parent's one other child may be evicted, Core
  -- adds that sibling to the CONFLICT SET (m_conflicts) and lets
  -- ReplacementChecks judge it like any other replaced tx -- Rule 5, PaysForRBF
  -- on its fee, the staged cluster limit and the feerate diagram -- and only
  -- FinalizeSubpackage removes it, after every later check (max feerate,
  -- scripts) has passed and never under test-accept.  Package contexts
  -- (allow_rbf=false here, Core m_allow_sibling_eviction=false for
  -- PackageTestAccept / PackageChildWithParents) never evict a sibling: the
  -- TRUC violation is a hard reject there.  This used to call
  -- remove_transaction on the sibling right here, so an invalid-signature,
  -- min-fee C' evicted an honest high-fee child for free, and a
  -- testmempoolaccept or package dry run evicted it for good.
  local sibling_eviction = false
  do
    local truc_ok, truc_err, sibling_hex =
      M.single_truc_checks(self.entries, tx, direct_parents, vsize, conflicts)
    if not truc_ok then
      if sibling_hex and allow_rbf then
        conflicts[sibling_hex] = true
        sibling_eviction = true
      else
        return false, truc_err
      end
    end
  end
  local including_sibling = sibling_eviction and " (including sibling eviction)" or ""

  local all_conflicts = {}  -- All txs to be evicted (conflicts + descendants)
  if next(conflicts) then
    -- Rule #5: distinct conflicting clusters (policy/rbf.cpp:69).
    local num_clusters = #self:conflict_clusters(conflicts)
    if num_clusters > M.MAX_REPLACEMENT_CANDIDATES then
      return false, "too many potential replacements" .. including_sibling, string.format(
        "rejecting replacement %s; too many conflicting clusters (%d > %d)",
        txid_hex, num_clusters, M.MAX_REPLACEMENT_CANDIDATES)
    end

    for conflict_txid_hex in pairs(conflicts) do
      all_conflicts[conflict_txid_hex] = true
      local conflict_entry = self.entries[conflict_txid_hex]
      if conflict_entry then
        for desc_hex in pairs(conflict_entry.descendants) do
          all_conflicts[desc_hex] = true
        end
      end
    end

    -- Rules #3 and #4: PaysForRBF (policy/rbf.cpp:100-125) on modified fees.
    local modified_fee = fee + (self.map_deltas[txid_hex] or 0)
    local conflicting_fees = 0
    for conflict_hex in pairs(all_conflicts) do
      local entry = self.entries[conflict_hex]
      if entry then
        conflicting_fees = conflicting_fees + (entry.modified_fee or entry.fee)
      end
    end
    if modified_fee < conflicting_fees then
      return false, "insufficient fee" .. including_sibling, string.format(
        "rejecting replacement %s, less fees than conflicting txs; %s < %s",
        txid_hex, M.format_money(modified_fee), M.format_money(conflicting_fees))
    end
    local additional_fee = modified_fee - conflicting_fees
    local required_additional = math.ceil(M.INCREMENTAL_RELAY_FEE * vsize / 1000)
    if additional_fee < required_additional then
      return false, "insufficient fee" .. including_sibling, string.format(
        "rejecting replacement %s, not enough additional fees to relay; %s < %s",
        txid_hex, M.format_money(additional_fee), M.format_money(required_additional))
    end

    -- Stage the removals and the replacement, then the cluster limit and the
    -- feerate diagram (validation.cpp ReplacementChecks).
    local parents = {}
    for _, inp in ipairs(tx.inputs) do
      local prev_hex = types.hash256_hex(inp.prev_out.hash)
      if self.entries[prev_hex] then parents[prev_hex] = true end
    end
    local staged = self:check_replacement_staging(all_conflicts, {
      { txid = txid_hex, fee = modified_fee,
        weight = sigops_adjusted_weight(weight, tx_sigop_cost), parents = parents },
    })
    if staged == "too-large-cluster" then
      return false, "too-large-cluster", ""
    elseif staged == "diagram" then
      return false, "replacement-failed", "insufficient feerate: does not improve feerate diagram"
    end

    -- EntriesAndTxidsDisjoint (policy/rbf.cpp:85-98, validation.cpp:1350-1360):
    -- the replacement's in-mempool ancestors must not include a direct
    -- conflict (it would spend what it evicts).
    do
      local repl_ancestors = {}
      for prev_hex in pairs(parents) do
        repl_ancestors[prev_hex] = true
        for anc_hex in pairs(self.entries[prev_hex].ancestors) do
          repl_ancestors[anc_hex] = true
        end
      end
      local hits = {}
      for anc_hex in pairs(repl_ancestors) do
        if conflicts[anc_hex] then hits[#hits + 1] = anc_hex end
      end
      if #hits > 0 then
        table.sort(hits)
        return false, "bad-txns-spends-conflicting-tx", string.format(
          "%s spends conflicting transaction %s", txid_hex, hits[1])
      end
    end
  end

  -- 8. Sum the ancestors collected in step 7a.
  -- Count unique ancestors and sum their sizes/fees
  local ancestor_count = 1  -- include self
  local ancestor_size = vsize  -- include self
  local ancestor_fees = fee  -- include self

  for anc_hex in pairs(ancestors) do
    local anc_entry = self.entries[anc_hex]
    if anc_entry then
      ancestor_count = ancestor_count + 1
      ancestor_size = ancestor_size + anc_entry.vsize
      ancestor_fees = ancestor_fees + anc_entry.fee
    end
  end

  -- 8b. NO ancestor-count / ancestor-size / descendant-count / descendant-size
  -- acceptance gate.  Bitcoin Core v31's cluster mempool DELETED all four:
  -- `too-long-mempool-chain` no longer exists anywhere in Core's tree, and
  -- kernel/mempool_limits.h no longer even has ancestor/descendant SIZE fields.
  -- The surviving `ancestor_count`/`descendant_count` members of MemPoolLimits
  -- are consumed only by wallet coin-selection, via
  -- interfaces::Chain::getPackageLimits (node/interfaces.cpp:709-716 ->
  -- wallet/spend.cpp:879-882) — never by mempool acceptance.
  --
  -- A 26-long chain and a 27-transaction fan-out are both ACCEPTED by Core now;
  -- the connected-component (cluster) gate at the bottom of this function is
  -- what bounds them.  Rejecting here would be over-strict, and would also be
  -- scoped wrong: these gates are ancestor/descendant-scoped, whereas a cluster
  -- is the whole connected component (72 siblings sharing one parent form ONE
  -- 73-transaction cluster while every child has just 2 ancestors).
  --
  -- The ancestor/descendant bookkeeping above and below is KEPT — it feeds
  -- getmempoolentry's ancestorcount/ancestorsize/descendantcount fields, which
  -- Core still reports (rpc/mempool.cpp:512-521).  Only the rejection is gone.
  -- M.MAX_ANCESTORS / M.MAX_DESCENDANTS are likewise kept as constants for the
  -- wallet-facing package-limit query, matching Core's remaining use of them.
  --
  -- TRUC's 2-ancestor / 2-descendant limits are the ONLY surviving
  -- ancestor/descendant enforcement, and they are applied in step 7b above.

  -- 8d. W96: client_max_feerate gate (Core validation.cpp:1368-1371).
  -- When the caller (e.g. RPC sendrawtransaction with `maxfeerate`) supplied
  -- a maximum feerate, abort if this tx's modified feerate exceeds it.  Units
  -- match the gate above (sat/kvB).  This is per-Mempool config, evaluated
  -- against the freshly-computed fee_rate_per_kb.
  if self.client_max_feerate_kvb
     and fee_rate_per_kb > self.client_max_feerate_kvb then
    return false, string.format(
      "max-fee-exceeded: feerate %.2f > %.2f sat/kvB",
      fee_rate_per_kb, self.client_max_feerate_kvb)
  end

  -- 8e. PolicyScriptChecks (Core validation.cpp:1135-1157): every input,
  -- witness included, against STANDARD_SCRIPT_VERIFY_FLAGS.  Witness inputs
  -- used to be skipped here ("left to block-connect"), so a P2WPKH spend with
  -- a wrong signature sat in the mempool and was relayed -- and submitpackage
  -- reported it as accepted (core-regtest seed_submitpackage).  Gated by
  -- self.verify_input_scripts so fixtures with mock scripts keep passing.
  -- opts.skip_scripts: the package test-accept path runs every member's
  -- PreChecks first and the script checks afterwards, as Core's
  -- AcceptMultipleTransactions does.
  if self.verify_input_scripts and not (opts and opts.skip_scripts) then
    local s_ok, s_reason, s_details = M.policy_script_checks(tx, resolved_utxos)
    if not s_ok then
      return false, s_reason, s_details
    end
  end

  -- 8f. Every check has passed.  Core's m_test_accept returns here with the
  -- conflicts still in the pool; otherwise the staged removals are applied
  -- (FinalizeSubpackage) right before the replacement goes in.
  local replaced = {}
  if next(all_conflicts) then
    if opts and opts.test_accept then
      return true, txid_hex, fee, replaced, vsize
    end
    for conflict_hex in pairs(all_conflicts) do
      if self.entries[conflict_hex] then replaced[#replaced + 1] = conflict_hex end
    end
    table.sort(replaced)
    for _, conflict_hex in ipairs(replaced) do
      -- A descendant may already have gone with its evicted parent.
      if self.entries[conflict_hex] then
        self:remove_transaction(conflict_hex, "replaced")
      end
    end
  end

  -- 9. Add to mempool
  -- `weight` and `tx_sigop_cost` were computed above (steps 3d and 6); pass the
  -- sigop-adjusted weight through so the cluster gate below sums exactly what
  -- Core sums (policy.cpp:390 → txmempool.cpp:1017 → TxGraph).
  local entry = M.mempool_entry(tx, txid, fee, vsize, self.chain_state.tip_height, M.now(),
    sigops_adjusted_weight(weight, tx_sigop_cost))
  -- Core CTxMemPoolEntry::GetSigOpCost(): the block assembler and
  -- getblocktemplate's per-tx `sigops` read this, not a prevout-blind recount.
  entry.sigop_cost = tx_sigop_cost
  entry.ancestor_count = ancestor_count - 1  -- exclude self
  entry.ancestor_size = ancestor_size - vsize  -- exclude self
  entry.ancestor_fees = ancestor_fees - fee  -- exclude self
  entry.ancestors = ancestors
  -- Core validation.cpp PreChecks: entry_sequence = bypass_limits ? 0 :
  -- GetSequence().  Reorg re-admissions get 0 so a tx that was just in a
  -- block stays servable to every peer; anything else is servable to a peer
  -- only after a later inv round to it (PeerManager last_inv_sequence).
  -- opts.entry_sequence: a tx put back by the package-RBF rollback keeps the
  -- sequence it had, so the rollback does not open it to peers it was never
  -- announced to.
  if opts and type(opts.entry_sequence) == "number" then
    entry.sequence = opts.entry_sequence
  else
    entry.sequence = bypass_limits and 0 or self.sequence
  end
  self.sequence = self.sequence + 1
  self.entries[txid_hex] = entry
  if entry.wtxid then
    local wtxid_hex = types.hash256_hex(entry.wtxid)
    if wtxid_hex ~= txid_hex then self.wtxid_index[wtxid_hex] = txid_hex end
  end
  if self.tx_count == self.randomized_cap then
    self.randomized_cap = math.max(1, 2 * self.randomized_cap)
  end
  self.tx_count = self.tx_count + 1
  self.total_size = self.total_size + entry.size
  self.total_vsize = self.total_vsize + entry.vsize
  self.usage_sum = self.usage_sum + entry.usage

  -- If a priority delta was set for this txid before it entered the mempool
  -- (e.g. prioritisetransaction on a not-yet-arrived tx, or a delta restored
  -- from mempool.dat), apply it to the entry's modified fee now.  Mirrors
  -- Core CTxMemPool::addUnchecked → ApplyDelta + UpdateModifiedFee
  -- (txmempool.cpp:1014-1023).
  local pending_delta = self.map_deltas[txid_hex]
  if pending_delta and pending_delta ~= 0 then
    entry.modified_fee = entry.fee + pending_delta
  end

  -- Track outpoint spending and parent relationships
  for _, inp in ipairs(tx.inputs) do
    local outpoint_key = M.outpoint_key(inp.prev_out.hash, inp.prev_out.index)
    self.outpoint_to_tx[outpoint_key] = txid_hex

    local prev_hex = types.hash256_hex(inp.prev_out.hash)
    if direct_parents[prev_hex] then
      entry.spends_from[outpoint_key] = prev_hex
    end
  end

  -- Update ALL ancestors with descendant info (not just direct parents)
  -- Each ancestor gets this new tx added as a descendant
  for anc_hex in pairs(ancestors) do
    local anc_entry = self.entries[anc_hex]
    if anc_entry then
      anc_entry.descendants[txid_hex] = true
      anc_entry.descendant_count = anc_entry.descendant_count + 1
      anc_entry.descendant_size = anc_entry.descendant_size + vsize
      anc_entry.descendant_fees = anc_entry.descendant_fees + fee
    end
  end

  -- Cluster mempool: register in union-find and merge with parent clusters
  uf_add(txid_hex)
  for parent_hex in pairs(direct_parents) do
    uf_union(txid_hex, parent_hex)
  end
  -- Cluster limits — the ONLY size/count bound on a connected component of the
  -- mempool, and (with TRUC's 2/2) the only thing standing between a fan-out
  -- and an unbounded cluster.  Bitcoin Core v31 replaced the old
  -- ancestor/descendant limits with these; `too-long-mempool-chain` no longer
  -- exists anywhere in Core's tree.
  --
  -- Core path:
  --   validation.cpp:1341-1344  CheckMemPoolPolicyLimits() ->
  --                             state.Invalid(TX_MEMPOOL_POLICY,
  --                                           "too-large-cluster", "")
  --   txmempool.cpp:1072-1080   CheckMemPoolPolicyLimits ->
  --                             !m_txgraph->IsOversized(Level::TOP)
  --   txgraph.cpp:2059          total_count > m_max_cluster_count ||
  --                             total_size  > m_max_cluster_size
  --
  -- Both comparisons are STRICTLY greater-than, so 64 transactions ACCEPT and
  -- 65 REJECT; 404,000 weight units ACCEPT and 404,001 REJECT.  Core raises the
  -- single reject reason "too-large-cluster" with an EMPTY debug string for
  -- either trigger, so we return exactly that token and append nothing.
  --
  -- Size is summed in WEIGHT units from each entry's sigop-adjusted weight
  -- (see MAX_CLUSTER_WEIGHT / entry_cluster_weight above).  Do not reformulate
  -- this as Σ⌈vsizeᵢ⌉ > 101000 — that is a systematically stricter rule.
  --
  -- NOTE: this is mempool POLICY, not consensus.  Nothing here may affect block
  -- validation; a block containing a 100-transaction chain stays valid.
  -- A replacement's cluster was already sized exactly on the staged graph in
  -- step 7, so the gate below is skipped for it.
  --
  -- The cluster is the connected component of the LIVE dependency graph (Core's
  -- TxGraph splits a cluster when a linking tx leaves), walked from the new tx
  -- and stopped as soon as it is over a limit, so the cost is bounded by the
  -- cluster limit rather than by the pool.  The union-find's get_cluster_stats
  -- scanned every key in the pool on every accept (~1 MB of garbage per tx at
  -- 70k entries), which is what pushed the mainnet node past its 20G cap.
  local cluster_count, cluster_weight = M.live_cluster_stats(
    self.entries, txid_hex, MAX_CLUSTER_COUNT, MAX_CLUSTER_WEIGHT,
    self._pending_link_set)
  if #replaced == 0 and (cluster_count > MAX_CLUSTER_COUNT or cluster_weight > MAX_CLUSTER_WEIGHT) then
    -- Undo: remove the entry we just added
    self:remove_transaction(txid_hex, "cluster-limit")
    return false, "too-large-cluster"
  end

  -- 9. Evict low-fee and expired transactions if mempool exceeds limits.
  -- Core's LimitMempoolSize (validation.cpp:271-276) calls Expire() then
  -- TrimToSize().  We mirror that order: first expire old txs, then trim
  -- by size so that the freshest high-feerate txs survive.
  if not bypass_limits then
    self:expire()
    self:trim()
  end

  return true, txid_hex, fee, replaced
end

--- AcceptToMemoryPool — main entry point matching Bitcoin Core's AcceptToMemoryPool.
-- Validates and adds a transaction to the mempool with full RBF support.
--
-- When `test_accept` is true (Core's `m_test_accept`, validation.cpp:1388),
-- we run the FULL acceptance pipeline (PreChecks + Policy/ConsensusScriptChecks)
-- but roll back any state changes so the mempool is unchanged.  The previous
-- shim short-circuited and returned `accepted=true` for any non-duplicate tx,
-- which silently accepted invalid txs (missing inputs, oversize, dust, etc.).
-- Reference: bitcoin-core/src/validation.cpp:1386-1391.
--
-- @param tx transaction: The transaction to validate and add
-- @param test_accept boolean: When true, validate only without adding (default false)
-- @return table: Result with fields: accepted, txid, fee, vsize, reject_reason
function Mempool:accept_to_memory_pool(tx, test_accept)
  if test_accept then
    -- W96 fix: run full validation, then roll back if accepted.  This mirrors
    -- Core's behaviour where m_test_accept causes early-return after
    -- PolicyScriptChecks/ConsensusScriptChecks pass but before FinalizeSubpackage.
    -- We can't easily reproduce Core's changeset model in pure Lua, so we
    -- accept via accept_transaction (which adds the entry) and then immediately
    -- remove it.  Any side-effect on the rolling-fee state would be incorrect
    -- but the test_accept path is not supposed to affect mempool state, so we
    -- also snapshot/restore the rolling-fee fields.
    local saved_rolling = self.rolling_minimum_fee_rate
    local saved_last_update = self.last_rolling_fee_update
    local saved_since_bump = self.block_since_last_rolling_fee_bump

    -- opts.test_accept: a replacement stops before evicting its conflicts
    -- and is never inserted (4th/5th returns: replaced list, vsize).
    local ok, txid_hex_or_err, fee_or_reason, _, test_vsize =
      self:accept_transaction(tx, nil, { test_accept = true })
    local fee = ok and fee_or_reason or nil
    if ok then
      -- Snapshot vsize before we wipe the entry.
      local entry = self.entries[txid_hex_or_err]
      local vsize = (entry and entry.vsize) or test_vsize or 0
      -- Roll back: drop the entry without bumping rolling-fee state.
      if entry then self:remove_transaction(txid_hex_or_err, "test-accept") end
      -- Restore rolling-fee state so test_accept is side-effect-free.
      self.rolling_minimum_fee_rate = saved_rolling
      self.last_rolling_fee_update = saved_last_update
      self.block_since_last_rolling_fee_bump = saved_since_bump
      return {
        accepted = true,
        txid = txid_hex_or_err,
        fee = fee or 0,
        vsize = vsize,
        reject_reason = nil,
      }
    else
      -- Restore rolling-fee state in case any rejection path mutated it.
      self.rolling_minimum_fee_rate = saved_rolling
      self.last_rolling_fee_update = saved_last_update
      self.block_since_last_rolling_fee_bump = saved_since_bump
      -- A reject that carries its debug message as a third return also
      -- reports Core's state.ToString() ("<reason>, <details>") as
      -- testmempoolaccept's reject-details.
      return {
        accepted = false,
        txid = nil,
        fee = 0,
        vsize = 0,
        reject_reason = txid_hex_or_err,
        reject_details = fee_or_reason
          and M.validation_state_string(txid_hex_or_err, fee_or_reason) or nil,
      }
    end
  end

  local ok, txid_hex_or_err, fee_or_reason = self:accept_transaction(tx)
  local fee = ok and fee_or_reason or nil
  if ok then
    local entry = self.entries[txid_hex_or_err]
    return {
      accepted = true,
      txid = txid_hex_or_err,
      fee = fee or (entry and entry.fee) or 0,
      vsize = (entry and entry.vsize) or 0,
      reject_reason = nil,
    }
  else
    return {
      accepted = false,
      txid = nil,
      fee = 0,
      vsize = 0,
      reject_reason = txid_hex_or_err,
      reject_details = fee_or_reason
        and M.validation_state_string(txid_hex_or_err, fee_or_reason) or nil,
    }
  end
end

--------------------------------------------------------------------------------
-- Transaction Removal
--------------------------------------------------------------------------------

--- Remove a transaction from the mempool.
-- @param txid_hex string: Transaction id as hex string
-- @param reason string: Reason for removal (for logging)
function Mempool:remove_transaction(txid_hex, reason)
  local entry = self.entries[txid_hex]
  if not entry then return end

  -- Remove descendants first (recursive)
  -- Copy the table to avoid modification during iteration
  local desc_list = {}
  for desc_hex in pairs(entry.descendants) do
    desc_list[#desc_list + 1] = desc_hex
  end
  for _, desc_hex in ipairs(desc_list) do
    self:remove_transaction(desc_hex, reason)
  end

  -- Clean up outpoint tracking
  for _, inp in ipairs(entry.tx.inputs) do
    local outpoint_key = M.outpoint_key(inp.prev_out.hash, inp.prev_out.index)
    self.outpoint_to_tx[outpoint_key] = nil
  end

  -- Update ALL ancestors (not just direct parents)
  -- Remove this tx from their descendants set and decrement counts
  for anc_hex in pairs(entry.ancestors) do
    local anc_entry = self.entries[anc_hex]
    if anc_entry then
      anc_entry.descendants[txid_hex] = nil
      anc_entry.descendant_count = anc_entry.descendant_count - 1
      anc_entry.descendant_size = anc_entry.descendant_size - entry.vsize
      anc_entry.descendant_fees = anc_entry.descendant_fees - entry.fee
    end
  end

  self.total_size = self.total_size - entry.size
  self.total_vsize = self.total_vsize - entry.vsize
  self.usage_sum = self.usage_sum - (entry.usage or 0)
  -- txmempool.cpp:289-299: swap-and-pop, shrink_to_fit once under half full;
  -- removing the last element clear()s and keeps the capacity.
  if self.tx_count > 1 and (self.tx_count - 1) * 2 < self.randomized_cap then
    self.randomized_cap = self.tx_count - 1
  end
  self.tx_count = self.tx_count - 1
  self.entries[txid_hex] = nil
  self:remove_unbroadcast(txid_hex)
  if entry.wtxid and self.wtxid_index then
    local wtxid_hex = types.hash256_hex(entry.wtxid)
    if self.wtxid_index[wtxid_hex] == txid_hex then self.wtxid_index[wtxid_hex] = nil end
  end
  -- Release sparse LuaJIT hash backing arrays once the pool empties.
  if self.tx_count == 0 then
    self.entries = {}
    self.wtxid_index = {}
    self.outpoint_to_tx = {}
  end

  -- Cluster mempool: drop the node and split what is left of its cluster
  -- (TxGraph::RemoveTransaction).  No key may outlive its entry.
  uf_remove(txid_hex, self.entries, self._pending_link_set)

  -- Invoke callback if registered (for ZMQ notifications, etc.)
  -- Note: txid_hex is the hex string; callers needing bytes should convert
  if self.callbacks.on_tx_removed then
    self.callbacks.on_tx_removed(txid_hex, reason)
  end
end

--------------------------------------------------------------------------------
-- Block Connection
--------------------------------------------------------------------------------

--- Remove a tx that a connected block confirmed, KEEPING its in-mempool
-- descendants: Core removeForBlock -> removeUnchecked (txmempool.cpp) removes
-- only the confirmed entry; its children stay, now spending a confirmed
-- output, and lose it from their ancestor state.  remove_transaction would
-- take the whole descendant tree with it (right for conflicts / eviction,
-- wrong here: a block that confirms a parent but not its child must not
-- empty the child out of the pool).
-- @param txid_hex string
function Mempool:remove_confirmed(txid_hex)
  local entry = self.entries[txid_hex]
  if not entry then return end
  for desc_hex in pairs(entry.descendants) do
    local de = self.entries[desc_hex]
    if de and de.ancestors[txid_hex] then
      de.ancestors[txid_hex] = nil
      de.ancestor_count = de.ancestor_count - 1
      de.ancestor_size = de.ancestor_size - entry.vsize
      de.ancestor_fees = de.ancestor_fees - entry.fee
      for k, parent_hex in pairs(de.spends_from) do
        if parent_hex == txid_hex then de.spends_from[k] = nil end
      end
    end
  end
  entry.descendants = {}
  self:remove_transaction(txid_hex, "confirmed")
end

--- Handle block connection (remove confirmed transactions).
-- Also resets the rolling fee decay clock: after a block is connected,
-- the rolling minimum fee is eligible to decay toward zero (Bitcoin Core
-- txmempool.cpp:426-427: lastRollingFeeUpdate=GetTime(),
-- blockSinceLastRollingFeeBump=true).
-- @param block block: The connected block
function Mempool:on_block_connected(block)
  -- Fast path (IBD): with no entries, no spent-outpoint index and no
  -- prioritisation deltas, the loop below can neither remove a tx, find a
  -- conflict, nor clear a delta -- it would only hex-encode every txid and
  -- build an outpoint key per input.  Skip straight to the fee-clock reset,
  -- which is the only state change it could make.
  if next(self.entries) == nil and next(self.outpoint_to_tx) == nil
      and next(self.map_deltas) == nil then
    self.last_rolling_fee_update = M.now()
    self.block_since_last_rolling_fee_bump = true
    return
  end
  for _, tx in ipairs(block.transactions) do
    local txid = validation.compute_txid(tx)
    local txid_hex = types.hash256_hex(txid)
    if self.entries[txid_hex] then
      self:remove_confirmed(txid_hex)
    end
    -- A confirmed tx's priority delta is dropped (Core removeForBlock →
    -- ClearPrioritisation, txmempool.cpp:420) so it isn't re-applied to a
    -- future tx that reuses the txid.  Other removal reasons (REPLACED,
    -- EXPIRY, SIZELIMIT, REORG) deliberately preserve the delta.
    self:clear_prioritisation(txid_hex)
    -- Also remove conflicting transactions
    for _, inp in ipairs(tx.inputs) do
      local outpoint_key = M.outpoint_key(inp.prev_out.hash, inp.prev_out.index)
      local conflict = self.outpoint_to_tx[outpoint_key]
      if conflict and conflict ~= txid_hex then
        self:remove_transaction(conflict, "conflict")
        -- removeConflicts → ClearPrioritisation (txmempool.cpp:398).
        self:clear_prioritisation(conflict)
      end
    end
  end
  -- Reset rolling fee decay clock (txmempool.cpp:426-427).
  -- block_since_last_rolling_fee_bump=true enables get_min_fee() to
  -- decay the rolling minimum fee toward zero over time.
  self.last_rolling_fee_update = M.now()
  self.block_since_last_rolling_fee_bump = true
end

--------------------------------------------------------------------------------
-- Block Disconnection (reorg refill)
--------------------------------------------------------------------------------

--- Remove every in-mempool spender of `tx`'s outputs, with all of its
-- descendants.  Core CTxMemPool::removeRecursive when origTx itself is NOT in
-- the pool: "be sure to remove any children that are in the pool" (txmempool.cpp
-- removeRecursive).  Used when a disconnected tx fails re-admission: its
-- in-mempool children are now orphans spending an output that does not exist.
function Mempool:remove_spenders_of(tx, reason)
  local txid = validation.compute_txid(tx)
  for i = 0, #tx.outputs - 1 do
    local child_hex = self.outpoint_to_tx[M.outpoint_key(txid, i)]
    if child_hex and self.entries[child_hex] then
      self:remove_transaction(child_hex, reason or "reorg")
    end
  end
end

-- Sign of fee_a*size_b - fee_b*size_a, exact for integers (FeeFrac's cross
-- multiply; the product does not fit in a double).  Positive means
-- fee_a/size_a is the higher feerate.
local CROSS_BASE = 16777216 -- 2^24; limb products stay inside 2^53
local function cross_limbs(n)
  n = math.floor(math.abs(n))
  if n == 0 then return {0} end
  local p, i = {}, 1
  while n > 0 do
    p[i] = n % CROSS_BASE
    n = math.floor(n / CROSS_BASE)
    i = i + 1
  end
  return p
end

local function cross_mul(a, b)
  local r = {}
  for i = 1, #a do
    for j = 1, #b do
      local k = i + j - 1
      r[k] = (r[k] or 0) + a[i] * b[j]
    end
  end
  local carry = 0
  for i = 1, #r do
    local v = r[i] + carry
    r[i] = v % CROSS_BASE
    carry = math.floor(v / CROSS_BASE)
  end
  while carry > 0 do
    r[#r + 1] = carry % CROSS_BASE
    carry = math.floor(carry / CROSS_BASE)
  end
  return r
end

local function cross_cmp_mag(x, y)
  if #x ~= #y then return #x < #y and -1 or 1 end
  for i = #x, 1, -1 do
    if x[i] ~= y[i] then return x[i] < y[i] and -1 or 1 end
  end
  return 0
end

local function cross_cmp(fee_a, size_b, fee_b, size_a)
  local function mag()
    return cross_cmp_mag(
      cross_mul(cross_limbs(fee_a), cross_limbs(size_b)),
      cross_mul(cross_limbs(fee_b), cross_limbs(size_a)))
  end
  local sa = fee_a < 0 and -1 or (fee_a > 0 and 1 or 0)
  local sb = fee_b < 0 and -1 or (fee_b > 0 and 1 or 0)
  if sa == 0 and sb == 0 then return 0 end
  if sa == 0 then return -sb end
  if sb == 0 then return sa end
  if sa > 0 and sb > 0 then return mag() end
  if sa < 0 and sb < 0 then return -mag() end
  if sa > 0 then return 1 end
  return -1
end

-- True when chunk (fee_a, size_a) sorts strictly after (fee_b, size_b) in
-- FeeFrac order: higher feerate, then smaller size.
local function chunk_better(fee_a, size_a, fee_b, size_b)
  local c = cross_cmp(fee_a, size_b, fee_b, size_a)
  if c ~= 0 then return c > 0 end
  return size_a < size_b
end

-- Chunk-linearize one pre-link cluster.  The next chunk is the highest-feerate
-- ancestor set of a remaining transaction (parents before children inside it).
-- Singletons — the reorg case, where each in-pool child was its own cluster —
-- are one chunk at the transaction's own feerate.
local function chunk_linearize(txids, entries)
  local remaining, nrem = {}, 0
  for i = 1, #txids do
    remaining[txids[i]] = true
    nrem = nrem + 1
  end
  local function anc_set(id, acc)
    if acc[id] then return end
    acc[id] = true
    local e = entries[id]
    if not e then return end
    for _, p in pairs(e.spends_from or {}) do
      if remaining[p] then anc_set(p, acc) end
    end
  end
  local out = {}
  while nrem > 0 do
    local best_fee, best_size, best_ids, best_key
    for id in pairs(remaining) do
      local set = {}
      anc_set(id, set)
      local fee, size, ids = 0, 0, {}
      for s in pairs(set) do
        local e = entries[s]
        fee = fee + (e.modified_fee or e.fee or 0)
        size = size + entry_cluster_weight(e)
        ids[#ids + 1] = s
      end
      local take = best_ids == nil
        or chunk_better(fee, size, best_fee, best_size)
        or (fee == best_fee and size == best_size and id < best_key)
      if take then
        best_fee, best_size, best_ids, best_key = fee, size, ids, id
      end
    end
    table.sort(best_ids, function(a, b)
      local ca = entries[a].ancestor_count or 0
      local cb = entries[b].ancestor_count or 0
      if ca ~= cb then return ca < cb end
      return a < b
    end)
    for i = 1, #best_ids do
      local id = best_ids[i]
      out[#out + 1] = {
        txid = id,
        chunk_fee = best_fee,
        chunk_size = best_size,
        tx_size = entry_cluster_weight(entries[id]),
      }
      remaining[id] = nil
      nrem = nrem - 1
    end
  end
  return out
end

-- Byte-reversed display hex: uint256 operator< is a memcmp of the stored
-- little-endian bytes, so this string order is Core's txid order.
local function txid_byte_order_key(hex)
  local t = {}
  for i = #hex - 1, 1, -2 do t[#t + 1] = hex:sub(i, i + 1) end
  return table.concat(t)
end

local function by_txid_byte_order(a, b)
  return txid_byte_order_key(a) < txid_byte_order_key(b)
end

--- In-pool relatives of one entry as Core v31.1's entryToJSON reports them.
-- Counts, sizes and fees INCLUDE the entry itself and sum MODIFIED fees
-- (txmempool.cpp CalculateAncestorData / CalculateDescendantData walk
-- TxGraph::GetAncestors/GetDescendants, which contain the tx, and add
-- GetModifiedFee).  depends is the in-pool parent set in display-hex order
-- (rpc/mempool.cpp std::set<std::string>); spentby the in-pool children in
-- txid byte order (txmempool.cpp GetChildren, CompareIteratorByHash).
-- The per-entry ancestor_count / descendant_count fields stay self-exclusive:
-- the TRUC and package checks read them that way.
-- @param entries table txid_hex -> entry (the pool's entries)
-- @param txid_hex string
-- @return table {ancestor_count, ancestor_size, ancestor_fees,
--   descendant_count, descendant_size, descendant_fees, depends, spentby}
function M.entry_relatives(entries, txid_hex)
  local e = entries[txid_hex]
  local function mod_fee(x) return x.modified_fee or x.fee or 0 end
  local r = {
    ancestor_count = 1, ancestor_size = e.vsize or 0, ancestor_fees = mod_fee(e),
    descendant_count = 1, descendant_size = e.vsize or 0, descendant_fees = mod_fee(e),
    depends = {}, spentby = {},
  }
  for a in pairs(e.ancestors or {}) do
    local ae = entries[a]
    if ae and a ~= txid_hex then
      r.ancestor_count = r.ancestor_count + 1
      r.ancestor_size = r.ancestor_size + (ae.vsize or 0)
      r.ancestor_fees = r.ancestor_fees + mod_fee(ae)
    end
  end
  for d in pairs(e.descendants or {}) do
    local de = entries[d]
    if de and d ~= txid_hex then
      r.descendant_count = r.descendant_count + 1
      r.descendant_size = r.descendant_size + (de.vsize or 0)
      r.descendant_fees = r.descendant_fees + mod_fee(de)
      for _, parent_hex in pairs(de.spends_from or {}) do
        if parent_hex == txid_hex then
          r.spentby[#r.spentby + 1] = d
          break
        end
      end
    end
  end
  if e.tx and e.tx.inputs then
    local seen = {}
    for _, inp in ipairs(e.tx.inputs) do
      local prev_hex = types.hash256_hex(inp.prev_out.hash)
      if entries[prev_hex] and not seen[prev_hex] then
        seen[prev_hex] = true
        r.depends[#r.depends + 1] = prev_hex
      end
    end
  end
  table.sort(r.depends)
  table.sort(r.spentby, by_txid_byte_order)
  return r
end

-- The connected component of the in-pool graph holding `txid_hex`: the
-- closure under ancestor and descendant sets (siblings meet through a shared
-- ancestor's descendant set).  Core's TxGraph cluster.
local function cluster_members(entries, txid_hex)
  local seen, list, stack = { [txid_hex] = true }, { txid_hex }, { txid_hex }
  while #stack > 0 do
    local e = entries[table.remove(stack)]
    if e then
      for _, set in ipairs({ e.ancestors or {}, e.descendants or {} }) do
        for o in pairs(set) do
          if not seen[o] and entries[o] then
            seen[o] = true
            list[#list + 1] = o
            stack[#stack + 1] = o
          end
        end
      end
    end
  end
  table.sort(list)
  return list
end

-- Chunk feerate of every tx in one cluster: linearize (highest-feerate
-- ancestor set first), then chunk the linearization the way Core's
-- ChunkLinearizationInfo does (cluster_linearize.h): each tx starts a chunk
-- and absorbs the chunk before it while its feerate is STRICTLY higher
-- (FeeFrac operator>>), so equal-feerate chunks stay apart.  Sizes are the
-- sigop-adjusted weights TxGraph holds, fees the modified fees.
local function cluster_chunk_feerates(entries, txids, out)
  local lin = chunk_linearize(txids, entries)
  local chunks = {}
  for i = 1, #lin do
    local e = entries[lin[i].txid]
    local c = { fee = e.modified_fee or e.fee or 0, size = lin[i].tx_size, first = i, last = i }
    while #chunks > 0 do
      local top = chunks[#chunks]
      if cross_cmp(c.fee, top.size, top.fee, c.size) <= 0 then break end
      chunks[#chunks] = nil
      c = { fee = c.fee + top.fee, size = c.size + top.size, first = top.first, last = c.last }
    end
    chunks[#chunks + 1] = c
  end
  for _, c in ipairs(chunks) do
    for i = c.first, c.last do
      out[lin[i].txid] = { fee = c.fee, weight = c.size }
    end
  end
end

--- Chunk fee (modified, sats) and weight of the chunk each tx sits in: Core
-- v31.1 TxGraph::GetMainChunkFeerate, reported by entryToJSON as
-- fees.chunk / chunkweight.
-- @param txid_hex string|nil  one tx (only its cluster is linearized), or nil
--   for the whole pool
-- @return table txid_hex -> {fee=, weight=}
function Mempool:chunk_feerates(txid_hex)
  local out = {}
  if txid_hex then
    if self.entries[txid_hex] then
      cluster_chunk_feerates(self.entries, cluster_members(self.entries, txid_hex), out)
    end
    return out
  end
  for h in pairs(self.entries) do
    if not out[h] then
      cluster_chunk_feerates(self.entries, cluster_members(self.entries, h), out)
    end
  end
  return out
end

-- TxGraphImpl::Trim for one would-be cluster: walk eligible transactions in
-- chunk-feerate order (dependencies first) and keep a tx only when adding it
-- stays within both limits.  A skipped tx takes its descendants with it,
-- because they never become eligible.
local function trim_keep_set(txids, info, dep_edges)
  local deps_left, dependents, parents_of = {}, {}, {}
  local function add_dep(p, c)
    if not p or not c or p == c then return end
    if not info[p] or not info[c] then return end
    deps_left[c] = (deps_left[c] or 0) + 1
    local d = dependents[p]
    if not d then d = {}; dependents[p] = d end
    d[#d + 1] = c
    local ps = parents_of[c]
    if not ps then ps = {}; parents_of[c] = ps end
    ps[#ps + 1] = p
  end
  for i = 1, #dep_edges do
    add_dep(dep_edges[i][1], dep_edges[i][2])
  end

  local included, rejected = {}, {}
  local uf_p, uf_count, uf_size = {}, {}, {}
  local function ffind(x)
    local p = uf_p[x]
    while p ~= x do
      local gp = uf_p[p]
      if gp then uf_p[x] = gp end
      x = p
      p = uf_p[x]
    end
    return x
  end
  local function funion(a, b)
    a, b = ffind(a), ffind(b)
    if a == b then return a end
    if uf_count[a] < uf_count[b] then a, b = b, a end
    uf_p[b] = a
    uf_count[a] = uf_count[a] + uf_count[b]
    uf_size[a] = uf_size[a] + uf_size[b]
    return a
  end

  local eligible = {}
  local function consider(txid)
    if included[txid] or rejected[txid] then return end
    if (deps_left[txid] or 0) ~= 0 then return end
    local inf = info[txid]
    if not inf or inf.tx_size > MAX_CLUSTER_WEIGHT then return end
    eligible[#eligible + 1] = txid
  end
  for i = 1, #txids do consider(txids[i]) end

  local guard = #txids + 1
  while #eligible > 0 and guard > 0 do
    guard = guard - 1
    local best_i, best
    for i = 1, #eligible do
      local txid = eligible[i]
      if not included[txid] and not rejected[txid] then
        local inf = info[txid]
        if not best or chunk_better(inf.chunk_fee, inf.chunk_size, best.chunk_fee, best.chunk_size)
            or (inf.chunk_fee == best.chunk_fee and inf.chunk_size == best.chunk_size
                and txid < best.txid) then
          best, best_i = inf, i
        end
      end
    end
    if not best then break end
    eligible[best_i] = eligible[#eligible]
    eligible[#eligible] = nil
    local txid = best.txid

    uf_p[txid] = txid
    uf_count[txid] = 1
    uf_size[txid] = best.tx_size
    local reps = {}
    local ps = parents_of[txid]
    if ps then
      for i = 1, #ps do
        if included[ps[i]] then reps[ffind(ps[i])] = true end
      end
    end
    local new_count, new_size = 1, best.tx_size
    for r in pairs(reps) do
      new_count = new_count + uf_count[r]
      new_size = new_size + uf_size[r]
    end
    if new_count > MAX_CLUSTER_COUNT or new_size > MAX_CLUSTER_WEIGHT then
      rejected[txid] = true
      uf_p[txid] = nil
    else
      local rep = txid
      for r in pairs(reps) do rep = funion(rep, r) end
      included[txid] = true
      local kids = dependents[txid]
      if kids then
        for i = 1, #kids do
          local ch = kids[i]
          deps_left[ch] = (deps_left[ch] or 1) - 1
          if deps_left[ch] == 0 then consider(ch) end
        end
      end
    end
  end

  local drop = {}
  for i = 1, #txids do
    if not included[txids[i]] then drop[#drop + 1] = txids[i] end
  end
  return drop
end

--- Link in-mempool children to a just-(re)added parent.  Core
-- CTxMemPool::UpdateTransactionsFromBlock: a tx re-added from a disconnected
-- block may already have children in the pool (they were admitted while it was
-- confirmed, so their parent was a UTXO); their ancestor state and the parent's
-- descendant state must include each other, or a later conflict / removal of
-- the parent leaves the child behind spending a non-existent output.
--
-- The union-find merge is deferred to _finalize_reorg_cluster_links.  Core
-- adds every dependency first, then TxGraphImpl::Trim drops whatever would
-- put the merged cluster over cluster_count / cluster size
-- (txmempool.cpp UpdateTransactionsFromBlock -> m_txgraph->Trim).
function Mempool:link_mempool_children(parent_hex)
  local parent = self.entries[parent_hex]
  if not parent then return end
  for i = 0, #parent.tx.outputs - 1 do
    local key = M.outpoint_key(parent.txid, i)
    local child_hex = self.outpoint_to_tx[key]
    local child = child_hex and self.entries[child_hex]
    if child and child_hex ~= parent_hex then
      child.spends_from[key] = parent_hex
      local upper = { [parent_hex] = true }
      for a in pairs(parent.ancestors) do upper[a] = true end
      local lower = { [child_hex] = true }
      for d in pairs(child.descendants) do lower[d] = true end
      for l in pairs(lower) do
        local le = self.entries[l]
        if le then
          for u in pairs(upper) do
            local ue = self.entries[u]
            if ue and u ~= l then
              if not le.ancestors[u] then
                le.ancestors[u] = true
                le.ancestor_count = le.ancestor_count + 1
                le.ancestor_size = le.ancestor_size + ue.vsize
                le.ancestor_fees = le.ancestor_fees + ue.fee
              end
              if not ue.descendants[l] then
                ue.descendants[l] = true
                ue.descendant_count = ue.descendant_count + 1
                ue.descendant_size = ue.descendant_size + le.vsize
                ue.descendant_fees = ue.descendant_fees + le.fee
              end
            end
          end
        end
      end
      -- Record the edge; union after Trim so a child that does not survive
      -- is not left bridging its parents in the union-find.
      if self._pending_cluster_links then
        local n = #self._pending_cluster_links
        self._pending_cluster_links[n + 1] = {parent_hex, child_hex}
        -- The accept gate must not see this edge until it is finalized.
        if self._pending_link_set then
          self._pending_link_set[parent_hex .. child_hex] = true
        end
      else
        uf_union(child_hex, parent_hex)
      end
    end
  end
end

--- Apply the parent/child edges recorded by link_mempool_children and, when
-- the merged cluster exceeds a limit, drop transactions the way
-- TxGraphImpl::Trim does (txgraph.cpp).  Called once per update_for_reorg,
-- after every disconnected tx has been re-admitted — the same point as
-- UpdateTransactionsFromBlock's single Trim.
function Mempool:_finalize_reorg_cluster_links()
  local links = self._pending_cluster_links
  self._pending_cluster_links = nil
  self._pending_link_set = nil
  if not links or #links == 0 then return end

  local live = {}
  for i = 1, #links do
    local p, c = links[i][1], links[i][2]
    if p ~= c and self.entries[p] and self.entries[c] then
      live[#live + 1] = {p, c}
    end
  end
  if #live == 0 then return end

  local root_of = {}
  local function proot(txid)
    local r = root_of[txid]
    if r then return r end
    r = uf_find(txid)
    root_of[txid] = r
    return r
  end

  local gp, gr = {}, {}
  local function gfind(r)
    if gp[r] == nil then gp[r] = r; gr[r] = 0; return r end
    while gp[r] ~= r do
      gp[r] = gp[gp[r]]
      r = gp[r]
    end
    return r
  end
  local function gunion(a, b)
    a, b = gfind(a), gfind(b)
    if a == b then return end
    if (gr[a] or 0) < (gr[b] or 0) then a, b = b, a end
    gp[b] = a
    if gr[a] == gr[b] then gr[a] = gr[a] + 1 end
  end
  for i = 1, #live do
    gunion(proot(live[i][1]), proot(live[i][2]))
  end

  -- Members of every set a live link touches (gp's keys are those roots).
  local by_root = {}
  for r in pairs(gp) do
    for txid in pairs(uf_members_read(r)) do
      if self.entries[txid] and uf_parent[txid] == r then
        local list = by_root[r]
        if not list then list = {}; by_root[r] = list end
        list[#list + 1] = txid
      end
    end
  end

  local groups = {}
  for r, list in pairs(by_root) do
    local g = gfind(r)
    local G = groups[g]
    if not G then
      G = {txids = {}, weight = 0, count = 0, roots = {}}
      groups[g] = G
    end
    G.roots[#G.roots + 1] = r
    for j = 1, #list do
      local txid = list[j]
      G.txids[#G.txids + 1] = txid
      G.count = G.count + 1
      G.weight = G.weight + entry_cluster_weight(self.entries[txid])
    end
  end

  local remove_set = {}
  for _, G in pairs(groups) do
    if G.count > MAX_CLUSTER_COUNT or G.weight > MAX_CLUSTER_WEIGHT then
      local info, edges = {}, {}
      for i = 1, #G.roots do
        local r = G.roots[i]
        local seq = chunk_linearize(by_root[r], self.entries)
        for k = 1, #seq do
          info[seq[k].txid] = seq[k]
          if k > 1 then
            edges[#edges + 1] = {seq[k - 1].txid, seq[k].txid}
          end
        end
      end
      for i = 1, #live do
        local p, c = live[i][1], live[i][2]
        if info[p] and info[c] and proot(p) ~= proot(c) then
          edges[#edges + 1] = {p, c}
        end
      end
      local drop = trim_keep_set(G.txids, info, edges)
      for i = 1, #drop do remove_set[drop[i]] = true end
    end
  end

  for txid in pairs(remove_set) do
    if self.entries[txid] then
      self:remove_transaction(txid, "sizelimit")
    end
  end

  for i = 1, #live do
    local p, c = live[i][1], live[i][2]
    if self.entries[p] and self.entries[c] then
      uf_union(p, c)
    end
  end
end

--- Bring the mempool in line with the chain after blocks were disconnected
-- (and possibly others connected): Core MaybeUpdateMempoolForReorg
-- (validation.cpp), called by InvalidateBlock after EACH disconnected block and
-- by ActivateBestChainStep ONCE after the whole disconnect+connect has
-- committed -- never before, so an aborted reorg leaves the pool untouched.
--
--   1. Re-admit the disconnected txs EARLIEST FIRST (Core iterates the
--      DisconnectedBlockTransactions pool in reverse) with bypass_limits.  A
--      tx confirmed again by a connected block was already dropped from Core's
--      disconnect pool by ConnectTip -> removeForBlock; `confirmed` (txid_hex
--      set) is that filter here.
--   2. A tx that does not make it back in is removeRecursive'd: its
--      in-mempool children go too (remove_spenders_of).  The coinbase never
--      goes back in, so the in-pool spenders of its outputs always go.
--   3. A re-added tx with children already in the pool is linked to them
--      (UpdateTransactionsFromBlock).  Linking can merge clusters that were
--      each within the limit; TxGraphImpl::Trim then keeps the
--      highest-chunk-feerate dependency-closed prefix and drops the rest
--      (with descendants) so count <= 64 and weight <= 404000.
--   4. removeForReorg: drop entries non-final / BIP68-locked / spending an
--      immature coinbase at tip+1, with descendants.
--   5. LimitMempoolSize (Expire + TrimToSize).
--
-- @param disconnected table: blocks in DISCONNECT order (newest first)
-- @param confirmed table|nil: txid_hex -> true for txs in the connected blocks
-- @return number: txs re-admitted
function Mempool:update_for_reorg(disconnected, confirmed)
  confirmed = confirmed or {}
  self._pending_cluster_links = {}
  self._pending_link_set = {}
  local readded = 0
  for b = #(disconnected or {}), 1, -1 do
    local block = disconnected[b]
    if block and block.transactions then
      for i = 1, #block.transactions do
        local tx = block.transactions[i]
        local txid_hex = types.hash256_hex(validation.compute_txid(tx))
        if i == 1 then
          -- The coinbase never re-enters the pool (Core: IsCoinBase()
          -- short-circuits AcceptToMemoryPool), so it is removeRecursive'd:
          -- every in-pool spender of its outputs, which no longer exist,
          -- goes with its descendants.
          pcall(self.remove_spenders_of, self, tx, "reorg")
        elseif not confirmed[txid_hex] then
          local ok, accepted = pcall(self.accept_transaction, self, tx, true,
            { bypass_limits = true })
          if ok and accepted then
            readded = readded + 1
            self:link_mempool_children(txid_hex)
          elseif not self.entries[txid_hex] then
            pcall(self.remove_spenders_of, self, tx, "reorg")
          end
        end
      end
    end
  end
  self:_finalize_reorg_cluster_links()
  self:remove_for_reorg()
  self:expire()
  self:trim()
  return readded
end

--- Single-block form kept for callers/tests: re-admit one disconnected block's
-- txs and re-check the pool against the current tip.
-- @param block block: The disconnected block
function Mempool:block_disconnected(block)
  if not block or not block.transactions then return end
  self:update_for_reorg({ block })
end

--- Evict entries that are no longer valid in the NEXT block after the tip
-- moved backwards or sideways (reorg / invalidateblock).
--
-- Core MaybeUpdateMempoolForReorg -> removeForReorg(filter_final_and_mature)
-- (validation.cpp): for every entry, CheckFinalTxAtTip, recompute the lock
-- points and CheckSequenceLocksAtTip (mempool coins at tip+1, confirmed coins
-- at their own height / MTP(height-1)), and coinbase maturity at tip+1; a
-- failing entry is removed with all its descendants.  Without this, a tx that
-- was final on the old chain stays in the pool after the tip drops or its MTP
-- falls, and the template (which re-checks only nLockTime) can include a
-- BIP-68-non-final tx -> an invalid block.
--
-- An entry with an input that resolves neither to a coin nor to a mempool
-- parent is removed too (Core: no lock points can be computed for it), e.g.
-- a spender of a coinbase whose block was disconnected.
-- @return number: entries evicted (including descendants)
function Mempool:remove_for_reorg()
  local cs = self.chain_state
  if not cs or not cs.tip_height or next(self.entries) == nil then return 0 end
  local tip_height = cs.tip_height
  local next_height = tip_height + 1
  local tip_mtp = get_tip_mtp(cs)
  local csv_height = (cs.network and cs.network.csv_height) or 419328
  local get_block_mtp = make_active_get_block_mtp(cs, tip_mtp)

  local function still_valid(entry)
    local tx = entry.tx
    if not mining.is_final_tx(tx, next_height, tip_mtp or 0) then return false end
    local heights = {}
    for i, inp in ipairs(tx.inputs) do
      local coin = cs.coin_view and cs.coin_view:get(inp.prev_out.hash, inp.prev_out.index)
      if coin then
        if coin.is_coinbase and next_height - coin.height < consensus.COINBASE_MATURITY then
          return false
        end
        heights[i] = coin.height
      elseif self.entries[types.hash256_hex(inp.prev_out.hash)] then
        heights[i] = next_height
      else
        -- Core: CalculateLockPointsAtTip returns nullopt when a coin is in
        -- neither the UTXO view nor the pool, and the filter removes the
        -- entry.  Conflicts with the connected blocks were already removed
        -- by on_block_connected (removeForBlock) before this runs.
        return false
      end
    end
    if tx.version >= 2 and tip_height >= csv_height then
      local idx = {}
      for i, inp in ipairs(tx.inputs) do idx[inp] = i end
      local ok, min_h, min_t = pcall(validation.calculate_sequence_locks, tx, next_height,
        function(inp) return heights[idx[inp]] end, get_block_mtp, true)
      if not ok then
        if tostring(min_h):find(validation.MISSING_ANCESTOR, 1, true) then return false end
        error(min_h, 0)
      end
      if not validation.check_sequence_locks(min_h, min_t, next_height, tip_mtp or 0) then
        return false
      end
    end
    return true
  end

  local ids = {}
  for txid_hex in pairs(self.entries) do ids[#ids + 1] = txid_hex end
  local before = self.tx_count
  for _, txid_hex in ipairs(ids) do
    local entry = self.entries[txid_hex]
    if entry and not still_valid(entry) then
      self:remove_transaction(txid_hex, "reorg")
    end
  end
  return before - self.tx_count
end

--------------------------------------------------------------------------------
-- Mempool Trimming
--------------------------------------------------------------------------------

--- Track the feerate of a removed package for the rolling minimum fee.
-- Called from trim_to_size() after evicting a transaction or cluster.
-- Bumps rolling_minimum_fee_rate if the evicted rate is higher.
-- Also clears block_since_last_rolling_fee_bump so the decay clock restarts.
-- Reference: Bitcoin Core CTxMemPool::trackPackageRemoved (txmempool.cpp:853-859).
-- @param rate_sat_kvb number: feerate in sat/kvB of the removed package
function Mempool:track_package_removed(rate_sat_kvb)
  if rate_sat_kvb > self.rolling_minimum_fee_rate then
    self.rolling_minimum_fee_rate = rate_sat_kvb
    self.block_since_last_rolling_fee_bump = false
  end
end

--- Get the current minimum fee rate required to enter the mempool.
-- Implements the exponential rolling decay from Bitcoin Core's GetMinFee().
-- The decay is only active after a block has been connected
-- (block_since_last_rolling_fee_bump == true).  While the pool is shrinking,
-- the minimum decays toward zero (floor: INCREMENTAL_RELAY_FEE / 2).
--
-- Halflife adjustments (txmempool.cpp:836-841):
--   - pool < 1/4 full → halflife / 4  (fast decay)
--   - pool < 1/2 full → halflife / 2
--   - otherwise       → full ROLLING_FEE_HALFLIFE
--
-- Returns the rolling minimum fee rate in sat/kvB; at least
-- INCREMENTAL_RELAY_FEE sat/kvB when non-zero, else 0.
--
-- Reference: Bitcoin Core CTxMemPool::GetMinFee (txmempool.cpp:829-851).
-- @return number: minimum feerate in sat/kvB
function Mempool:get_min_fee()
  -- If no block has been connected since the last bump, do not decay.
  -- Core: if (!blockSinceLastRollingFeeBump || rollingMinimumFeeRate == 0)
  --        return CFeeRate(llround(rollingMinimumFeeRate));
  if not self.block_since_last_rolling_fee_bump or self.rolling_minimum_fee_rate == 0 then
    return self.rolling_minimum_fee_rate
  end

  local now = M.now()
  if now > self.last_rolling_fee_update + 10 then
    local halflife = M.ROLLING_FEE_HALFLIFE
    -- Adjust halflife based on current pool occupancy (txmempool.cpp:837-841).
    local usage = self:usage_estimate()
    if usage < self.max_size / 4 then
      halflife = halflife / 4
    elseif usage < self.max_size / 2 then
      halflife = halflife / 2
    end

    local dt = now - self.last_rolling_fee_update
    self.rolling_minimum_fee_rate =
      self.rolling_minimum_fee_rate / math.pow(2.0, dt / halflife)
    self.last_rolling_fee_update = now

    -- Floor: once below INCREMENTAL_RELAY_FEE/2, zero it out.
    -- Core: if (rollingMinimumFeeRate < incremental_relay_feerate.GetFeePerK() / 2) → 0
    if self.rolling_minimum_fee_rate < M.INCREMENTAL_RELAY_FEE / 2 then
      self.rolling_minimum_fee_rate = 0
      return 0
    end
  end

  -- Return max(rolling_minimum_fee_rate, INCREMENTAL_RELAY_FEE).
  -- Core: return std::max(CFeeRate(llround(rollingMinimumFeeRate)), incremental_relay_feerate)
  return math.max(self.rolling_minimum_fee_rate, M.INCREMENTAL_RELAY_FEE)
end

--- Expire transactions older than the configured expiry time.
-- Removes all mempool entries whose time < (now - expiry), plus all their
-- descendants.  Returns the count of transactions removed.
-- Reference: Bitcoin Core CTxMemPool::Expire (txmempool.cpp:811-827).
-- @param cutoff_time number: optional Unix timestamp; defaults to now - self.expiry
-- @return number: count of txs removed (including descendants)
function Mempool:expire(cutoff_time)
  cutoff_time = cutoff_time or (M.now() - self.expiry)
  -- Collect all entries that are directly expired.
  local expired = {}
  for txid_hex, entry in pairs(self.entries) do
    if entry.time < cutoff_time then
      expired[txid_hex] = true
    end
  end
  if not next(expired) then return 0 end

  -- Expand to include all descendants (CalculateDescendants equivalent).
  -- We do a worklist expansion: for each expired tx, add its descendants.
  local to_remove = {}
  local worklist = {}
  for txid_hex in pairs(expired) do
    worklist[#worklist + 1] = txid_hex
  end
  local visited = {}
  while #worklist > 0 do
    local hex = table.remove(worklist)
    if not visited[hex] then
      visited[hex] = true
      to_remove[#to_remove + 1] = hex
      local entry = self.entries[hex]
      if entry then
        for desc_hex in pairs(entry.descendants) do
          if not visited[desc_hex] then
            worklist[#worklist + 1] = desc_hex
          end
        end
      end
    end
  end

  -- Remove in order (remove_transaction handles cascading removal, but
  -- some txs in to_remove may already be gone; nil-check is cheap).
  local n = 0
  for _, txid_hex in ipairs(to_remove) do
    if self.entries[txid_hex] then
      self:remove_transaction(txid_hex, "expiry")
      n = n + 1
    end
  end
  return n
end

--- Evict low-fee transactions when mempool exceeds max size.
-- Implements Bitcoin Core CTxMemPool::TrimToSize (txmempool.cpp:861-911).
--
-- Three gates compared to the old trim():
--   Gate 1: loop condition — DynamicMemoryUsage() > sizelimit (Core:868).
--   Gate 2: after each eviction, call track_package_removed(evicted_feerate +
--            INCREMENTAL_RELAY_FEE) to bump the rolling minimum fee so newly
--            evicted txs cannot immediately re-enter (Core:877-878).
--   Gate 3: select the worst (lowest feerate) entry as eviction candidate,
--            using (fee+desc_fees)/(vsize+desc_size) as the descendant feerate
--            proxy (closest analog to Core's GetWorstMainChunk cluster sort).
function Mempool:trim()
  while self.tx_count > 0 and self:usage_estimate() > self.max_size do
    -- Find the entry with the lowest descendant fee rate
    -- (total fee of this tx + descendants) / (total size of this tx + descendants)
    local worst_hex = nil
    local worst_rate = math.huge
    for hex, entry in pairs(self.entries) do
      -- Guard against zero-size (should not happen but prevents /0)
      local total_vsize = entry.vsize + entry.descendant_size
      if total_vsize > 0 then
        -- FIX-72 (mirrors rustoshi trim_to_size + get_modified_fee, mempool.rs
        -- :3061-3097 / :3372): the lowest-feerate eviction pick must consult
        -- the entry's MODIFIED fee (base + prioritisetransaction delta), not the
        -- raw base fee — Core's TrimToSize evicts by GetWorstMainChunk over the
        -- modified-fee ordering (txmempool.cpp:861-911).  So an operator-
        -- prioritised low-base-fee tx is protected from eviction in place.
        -- No-descendant case: the entry's own modified fee drives the rate.
        -- Multi-descendant case keeps raw descendant_fees aggregation (delta
        -- propagation across the cluster is the W106 G8 follow-up, not built
        -- here).  Un-prioritised entries (modified_fee == fee) pick identically.
        local own_fee = entry.modified_fee or entry.fee
        local rate = (own_fee + entry.descendant_fees) / total_vsize
        if rate < worst_rate then
          worst_rate = rate
          worst_hex = hex
        end
      end
    end
    if not worst_hex then break end

    -- Gate 2: bump rolling minimum fee before removing.
    -- evicted_rate is in sat/vB; convert to sat/kvB for the rolling tracker.
    -- Add INCREMENTAL_RELAY_FEE so evicted txs cannot immediately re-enter.
    -- Reference: txmempool.cpp:877-878 (removed += incremental_relay_feerate;
    --             trackPackageRemoved(removed)).
    local evicted_rate_kvb = math.floor(worst_rate * 1000)  -- sat/vB -> sat/kvB
    self:track_package_removed(evicted_rate_kvb + M.INCREMENTAL_RELAY_FEE)

    self:remove_transaction(worst_hex, "evicted")
  end
end

--------------------------------------------------------------------------------
-- Mempool Queries
--------------------------------------------------------------------------------

--- Get all entries sorted by ancestor fee rate for block template construction.
-- Higher ancestor fee rate = better candidate for inclusion.
--
-- FIX-72 (mirrors rustoshi get_sorted_for_mining, mempool.rs:2379-2404): the
-- entry's OWN fee contribution to its mining rank is its modified fee
-- (base + prioritisetransaction delta = entry.modified_fee, kept in sync by
-- prioritise_transaction / accept_transaction), NOT the raw base fee.  Core
-- (txmempool.cpp:636-643 UpdateModifiedFee + the mining selector reading
-- GetModifiedFee) ranks an operator-prioritised tx by its modified fee in
-- place, so a low-base-fee tx bumped above its peers surfaces ahead of them.
--
-- For a tx with no further in-mempool ancestors the rank is purely its own
-- modified feerate.  For a multi-ancestor tx the ancestor aggregation still
-- folds in raw ancestor_fees — delta propagation across the ancestor set is an
-- ACCEPTED separate follow-up (rustoshi W106 G8), deliberately NOT built here.
-- Un-prioritised txs (delta 0 ⇒ modified_fee == fee) sort byte-identically to
-- the prior base-fee behaviour.
-- @return table: Array of mempool entries sorted by ancestor fee rate (descending)
function Mempool:get_sorted_entries()
  local sorted = {}
  for _, entry in pairs(self.entries) do
    sorted[#sorted + 1] = entry
  end
  local function mining_rate(e)
    -- Multi-ancestor: keep raw ancestor aggregation (W106 G8 deferred).
    if e.ancestor_count and e.ancestor_count > 1 then
      return (e.fee + e.ancestor_fees) / (e.vsize + e.ancestor_size)
    end
    -- No further ancestors: rank by this entry's own modified fee.
    local mfee = e.modified_fee or e.fee
    return (mfee + e.ancestor_fees) / (e.vsize + e.ancestor_size)
  end
  table.sort(sorted, function(a, b)
    return mining_rate(a) > mining_rate(b)
  end)
  return sorted
end

--- Count the chunks of the cluster `members` (array of txid_hex) would
-- linearize into: repeatedly take the best-feerate ancestor-closed set, then
-- merge a chunk into its predecessor while it pays strictly more (the chunking
-- of an ancestor-set linearization; Core's optimal linearization has the same
-- chunk count unless feerates tie).
local function count_chunks(entries, members)
  local remaining, left = {}, #members
  for _, h in ipairs(members) do remaining[h] = true end
  local chunks = {}
  while left > 0 do
    local best_fee, best_size, best_set
    for h in pairs(remaining) do
      local e = entries[h]
      local fee, size, set = e.modified_fee or e.fee, e.vsize, { [h] = true }
      for a in pairs(e.ancestors) do
        if remaining[a] then
          local ae = entries[a]
          fee = fee + (ae.modified_fee or ae.fee)
          size = size + ae.vsize
          set[a] = true
        end
      end
      if not best_set or fee * best_size > best_fee * size then
        best_fee, best_size, best_set = fee, size, set
      end
    end
    for h in pairs(best_set) do
      remaining[h] = nil
      left = left - 1
    end
    local fee, size = best_fee, best_size
    while #chunks > 0 and fee * chunks[#chunks].size > chunks[#chunks].fee * size do
      local c = table.remove(chunks)
      fee, size = fee + c.fee, size + c.size
    end
    chunks[#chunks + 1] = { fee = fee, size = size }
  end
  return #chunks
end

--- Core's txns_randomized vector cost (capacity, not size).
function Mempool:randomized_usage()
  return malloc_usage(self.randomized_cap * USAGE_RANDOMIZED_ELEM)
end

--- Cheap running estimate of CTxMemPool::DynamicMemoryUsage(): exact while every
-- tx is its own cluster, and short by the (small) multi-tx cluster overhead
-- otherwise.  Used where Core would call DynamicMemoryUsage() in a loop (trim,
-- the rolling-fee half-life) so those stay O(1).
function Mempool:usage_estimate()
  return self.usage_sum + USAGE_SINGLETON_FIXED * self.tx_count + self:randomized_usage()
end

--- Exact CTxMemPool::DynamicMemoryUsage(): walks the clusters so multi-tx
-- clusters are costed by size and chunk count.  O(pool); for RPC / REST.
function Mempool:dynamic_usage()
  local usage = self.usage_sum + self:randomized_usage()
  local seen = {}
  for h, e in pairs(self.entries) do
    if not seen[h] then
      if next(e.ancestors) == nil and next(e.descendants) == nil then
        usage = usage + USAGE_SINGLETON_FIXED
        seen[h] = true
      else
        local members, queue = { h }, { h }
        seen[h] = true
        while #queue > 0 do
          local cur = self.entries[table.remove(queue)]
          for _, set in ipairs({ cur.ancestors, cur.descendants }) do
            for o in pairs(set) do
              if not seen[o] and self.entries[o] then
                seen[o] = true
                members[#members + 1] = o
                queue[#queue + 1] = o
              end
            end
          end
        end
        usage = usage + cluster_graph_usage(#members, count_chunks(self.entries, members))
      end
    end
  end
  return usage
end

--- Unbroadcast set (CTxMemPool::m_unbroadcast_txids): txs submitted locally
-- (sendrawtransaction) that no peer has asked for yet.
function Mempool:add_unbroadcast(txid_hex)
  if self.entries[txid_hex] and not self.unbroadcast[txid_hex] then
    self.unbroadcast[txid_hex] = true
    self.unbroadcast_count = self.unbroadcast_count + 1
  end
end

function Mempool:remove_unbroadcast(txid_hex)
  if self.unbroadcast[txid_hex] then
    self.unbroadcast[txid_hex] = nil
    self.unbroadcast_count = self.unbroadcast_count - 1
  end
end

--- Get mempool statistics.
-- mempoolminfee returns the effective minimum feerate in sat/kvB:
-- max(min_relay_fee, get_min_fee()) — the rolling minimum includes the
-- post-trim bump and decays over time (Bitcoin Core getmempoolinfo field).
-- @return table: Mempool info
function Mempool:get_info()
  local rolling_min = self:get_min_fee()  -- sat/kvB, may be 0
  local effective_min = math.max(self.min_relay_fee, rolling_min)
  return {
    size = self.tx_count,
    bytes = self.total_vsize,       -- Core GetTotalTxSize(): sum of vsizes
    usage = self:dynamic_usage(),   -- Core DynamicMemoryUsage(), not serialized bytes
    unbroadcastcount = self.unbroadcast_count,
    maxmempool = self.max_size,
    mempoolminfee = effective_min,
    -- FIX-68 (W120 BUG-9): Honest fullrbf reporting — reflects the actual
    -- mempool setting, not a hardcoded `true`.  Operator can toggle via
    -- --mempool-fullrbf=0 / config.fullrbf=false.  Bitcoin Core v28+ hardcodes
    -- `true` in src/rpc/mempool.cpp:1058 because cluster-mempool removed
    -- Rule 1 entirely; lunarblock retains the toggle for backward-compat
    -- with operators who want strict opt-in.  See M.DEFAULT_MEMPOOL_FULL_RBF.
    fullrbf = self.fullrbf,
  }
end

-- FIX-68 (W120 BUG-9): BIP-125 "bip125-replaceable" walker for any tx.
--
-- Bitcoin Core's policy/rbf.cpp IsRBFOptIn(tx, pool) — used by rpc/mempool.cpp
-- (entryToJSON) and rpc/rawtransaction.cpp — first checks the tx itself,
-- and if it doesn't signal, walks its in-mempool ancestors.  Lunarblock's
-- existing Mempool:is_replaceable(txid_hex) does the right walk for mempool
-- entries; this helper extends the contract to also accept a raw tx for the
-- "is this incoming tx replaceable?" path and matches Core's 3-state semantics
-- collapsed to bool (REPLACEABLE_BIP125 => true; UNKNOWN/FINAL => false).
--
-- For txs in the mempool, this is identical to is_replaceable.
-- For txs not in the mempool, we still inspect direct ancestors via the
-- mempool entries (Core's IsRBFOptInEmptyMempool returns UNKNOWN here, but
-- we mirror the wallet-side hint: walk any unconfirmed parents we know
-- about so the RPC field still reflects the actual replaceability state.)
--
-- Reference: bitcoin-core/src/policy/rbf.cpp:24-50.
function Mempool:bip125_replaceable_tx(tx)
  -- 1. Tx itself signals?
  if M.signals_rbf(tx) then return true end
  -- 2. Any unconfirmed ancestor signals?  Walk via prev_out → mempool entry.
  --    Use a BFS over the unconfirmed ancestor graph so we cover transitive
  --    parents, not just direct ones (matches CalculateMemPoolAncestors).
  local seen = {}
  local stack = {}
  for _, inp in ipairs(tx.inputs) do
    local prev_hex = types.hash256_hex(inp.prev_out.hash)
    if not seen[prev_hex] then
      seen[prev_hex] = true
      stack[#stack + 1] = prev_hex
    end
  end
  while #stack > 0 do
    local hex = table.remove(stack)
    local entry = self.entries[hex]
    if entry then
      if M.signals_rbf(entry.tx) then return true end
      for _, inp in ipairs(entry.tx.inputs) do
        local prev_hex = types.hash256_hex(inp.prev_out.hash)
        if not seen[prev_hex] then
          seen[prev_hex] = true
          stack[#stack + 1] = prev_hex
        end
      end
    end
  end
  return false
end

--- Get all transaction ids in the mempool.
-- @return table: Array of txid hex strings
function Mempool:get_raw_mempool()
  local txids = {}
  for hex in pairs(self.entries) do
    txids[#txids + 1] = hex
  end
  return txids
end

--- Get a specific mempool entry.
-- @param txid_hex string: Transaction id as hex string
-- @return table: Mempool entry or nil
function Mempool:get_entry(txid_hex)
  return self.entries[txid_hex]
end

--- Current mempool sequence (CTxMemPool::GetSequence).  Every entry now in
-- the pool has entry.sequence < get_sequence().
function Mempool:get_sequence()
  return self.sequence
end

--- Check if a transaction is in the mempool.
-- @param txid_hex string: Transaction id as hex string
-- @return boolean: True if transaction is in mempool
function Mempool:has(txid_hex)
  return self.entries[txid_hex] ~= nil
end

--- Core CTxMemPool::IsUnbroadcastTx (the set is maintained by add_unbroadcast /
-- remove_unbroadcast above).
function Mempool:is_unbroadcast(txid_hex)
  return self.unbroadcast[txid_hex] == true
end

--------------------------------------------------------------------------------
-- Prioritisation (mapDeltas) — prioritisetransaction / getprioritisedtransactions
--
-- Mirrors Bitcoin Core's CTxMemPool::{PrioritiseTransaction, ApplyDelta,
-- ClearPrioritisation, GetPrioritisedTransactions} (txmempool.cpp:630-687) and
-- CTxMemPoolEntry::GetModifiedFee (kernel/mempool_entry.h:120).  A delta is a
-- signed satoshi amount added to a tx's base fee when ranking it for mining;
-- the fee is not actually paid.  Keys are display-order txid_hex, identical to
-- the keys used by self.entries and the mempool.dat persist layer.
--------------------------------------------------------------------------------

-- int64 bounds, used to clamp accumulated deltas the way Core's
-- SaturatingAdd<int64_t> does (util/overflow.h).  Satoshi-scale deltas are far
-- inside LuaJIT's 2^53 exact-integer range, so the double arithmetic below is
-- lossless in practice; the clamp only matters for pathological inputs.
local INT64_MAX = 9223372036854775807
local INT64_MIN = -9223372036854775808

local function saturating_add_i64(a, b)
  local sum = a + b
  if sum > INT64_MAX then return INT64_MAX end
  if sum < INT64_MIN then return INT64_MIN end
  return sum
end

--- Apply a fee-priority delta for a transaction (Core PrioritiseTransaction).
-- Accumulates ONTO any existing delta (saturating int64 add).  When the
-- resulting accumulated delta becomes 0 the key is erased from map_deltas
-- (Core txmempool.cpp:644-646).  When the tx is currently in the mempool, the
-- entry's modified fee is updated in lockstep so getmempoolentry / mining see
-- the new ranking immediately (Core UpdateModifiedFee, txmempool.cpp:640).
-- The delta is stored even for a txid NOT in the mempool, so it applies if the
-- tx later arrives.
-- @param txid_hex string: display-order txid hex (64 chars)
-- @param delta_sats number: satoshis to add (may be negative)
function Mempool:prioritise_transaction(txid_hex, delta_sats)
  delta_sats = delta_sats or 0
  local current = self.map_deltas[txid_hex] or 0
  local new_delta = saturating_add_i64(current, delta_sats)
  -- Update the in-mempool entry's modified fee (if present) by the increment
  -- applied this call, exactly like Core's it->UpdateModifiedFee(nFeeDelta).
  local entry = self.entries[txid_hex]
  if entry then
    entry.modified_fee = saturating_add_i64(entry.modified_fee or entry.fee, delta_sats)
  end
  if new_delta == 0 then
    self.map_deltas[txid_hex] = nil
  else
    self.map_deltas[txid_hex] = new_delta
  end
end

--- Return entry.fee + map_deltas[txid] (Core CTxMemPoolEntry::GetModifiedFee).
-- Accepts either a display-order txid_hex (string) or a mempool entry table.
-- For a txid not in the mempool, returns the bare stored delta (0 if none).
-- @param txid_or_entry string|table
-- @return number: modified fee in satoshis
function Mempool:get_modified_fee(txid_or_entry)
  local entry, txid_hex
  if type(txid_or_entry) == "string" then
    txid_hex = txid_or_entry
    entry = self.entries[txid_hex]
  else
    entry = txid_or_entry
    txid_hex = entry and entry.txid and types.hash256_hex(entry.txid) or nil
  end
  local base = entry and entry.fee or 0
  local delta = (txid_hex and self.map_deltas[txid_hex]) or 0
  return base + delta
end

--- Drop a txid's stored delta (Core ClearPrioritisation, txmempool.cpp:667).
-- Called when a tx confirms in / is conflicted out by a block so its delta is
-- not re-applied to an unrelated future tx that reuses the txid.
-- @param txid_hex string
function Mempool:clear_prioritisation(txid_hex)
  self.map_deltas[txid_hex] = nil
end

--- Per-tx delta info for getprioritisedtransactions (Core GetPrioritisedTransactions).
-- @return array of { txid_hex, fee_delta, in_mempool, modified_fee|nil }
function Mempool:get_prioritised_transactions()
  local result = {}
  for txid_hex, delta in pairs(self.map_deltas) do
    local entry = self.entries[txid_hex]
    local in_mempool = entry ~= nil
    result[#result + 1] = {
      txid_hex = txid_hex,
      fee_delta = delta,
      in_mempool = in_mempool,
      -- Only meaningful when in mempool (Core sets modified_fee only then).
      modified_fee = in_mempool and (entry.fee + delta) or nil,
    }
  end
  return result
end

--- Look up a mempool entry by wtxid (BIP-339 getdata(MSG_WTX)).
-- Core: FindTxForGetData -> m_mempool.info_for_relay(Wtxid) (net_processing.cpp).
-- Non-segwit txs have wtxid == txid, so they are found under their txid key;
-- segwit txs go through wtxid_index.  Every hit is re-verified against the
-- entry's own wtxid so neither path can hand back a different transaction.
-- @param wtxid_hex string: wtxid as display-order hex
-- @return MempoolEntry|nil
function Mempool:get_entry_by_wtxid(wtxid_hex)
  local function matches(entry)
    if not entry then return false end
    if not entry.wtxid then
      -- Legacy/synthetic entry without a cached wtxid: compute it.
      local _validation = require("lunarblock.validation")
      entry.wtxid = _validation.compute_wtxid(entry.tx)
    end
    return types.hash256_hex(entry.wtxid) == wtxid_hex
  end
  local direct = self.entries[wtxid_hex]
  if matches(direct) then return direct end
  local txid_hex = self.wtxid_index and self.wtxid_index[wtxid_hex]
  local indexed = txid_hex and self.entries[txid_hex]
  if matches(indexed) then return indexed end
  return nil
end

--- Check if a transaction is in the mempool by wtxid.
-- Used by the MSG_WTX inv handler (BIP-339): the hash in a MSG_WTX inv is
-- the wtxid, not the txid.  Core: AlreadyHaveTx -> m_mempool.exists(Wtxid),
-- an indexed lookup.
--
-- O(1): non-segwit txs are keyed by txid == wtxid; segwit txs go through
-- wtxid_index (maintained at the single insert/remove sites), and every hit
-- is re-verified by get_entry_by_wtxid.
--
-- This USED to be a full scan of self.entries that hex-encoded every entry's
-- wtxid (~33 ms per call at 7k entries, ~110 ms at 20k).  It runs once per
-- MSG_WTX inv item not already in the mempool, i.e. for nearly every tx
-- announcement once c95cd22 made peers switch to MSG_WTX.  On mainnet that
-- saturated the single-threaded event loop: sockets were read at 64 KiB per
-- peer per multi-second pass, Recv-Q grew to MB, the requested block sat
-- behind the tx backlog past every stall timeout, and RPC timed out (stalls
-- at 968709 and 968725, 2026-09-26).
-- @param wtxid_hex string: Witness transaction id as hex string
-- @return boolean: True if transaction is in mempool
function Mempool:has_wtxid(wtxid_hex)
  return self:get_entry_by_wtxid(wtxid_hex) ~= nil
end

--- Iterate over all mempool transactions yielding (wtxid_bytes, tx) pairs.
-- Used by compact_block.lua PartiallyDownloadedBlock:init to match short IDs
-- against mempool transactions (BIP-152 step 4).  W112 BUG-4 fix: this method
-- was absent, causing compact_block.lua to silently skip mempool lookup and
-- always fall back to getblocktxn round-trips.
--
-- Returns a stateful iterator suitable for "for wtxid, tx in mempool:iter_by_wtxid() do".
-- @return function, table, nil: standard Lua iterator triple
function Mempool:iter_by_wtxid()
  local _validation = nil  -- lazy-require to avoid circular dependency
  local entries = self.entries
  -- Collect txid keys once so we get a stable iteration.
  local keys = {}
  for k in pairs(entries) do keys[#keys + 1] = k end
  local idx = 0
  return function()
    idx = idx + 1
    local entry = entries[keys[idx]]
    if entry == nil then return nil end
    if entry.wtxid then
      return entry.wtxid.bytes, entry.tx
    else
      -- Non-segwit: wtxid == txid; compute on demand.
      if not _validation then _validation = require("lunarblock.validation") end
      local wtxid = _validation.compute_wtxid(entry.tx)
      return wtxid.bytes, entry.tx
    end
  end
end

--- Check descendant limits for a potential new child transaction.
-- NOT a mempool acceptance gate — Core v31's cluster mempool removed
-- descendant-count/size from acceptance entirely (see step 8b in
-- accept_transaction).  This mirrors the wallet-facing package-limit query
-- (interfaces::Chain::getPackageLimits, node/interfaces.cpp:709-716), which is
-- the only thing in Core that still reads MemPoolLimits::descendant_count.
-- @param parent_txid_hex string: Parent transaction id
-- @param child_vsize number: Virtual size of the potential child
-- @return boolean: True if limits would be satisfied
function Mempool:check_descendant_limits(parent_txid_hex, child_vsize)
  local parent = self.entries[parent_txid_hex]
  if not parent then return true end  -- Parent not in mempool

  local new_desc_count = parent.descendant_count + 1
  local new_desc_size = parent.descendant_size + child_vsize

  if new_desc_count > M.MAX_DESCENDANTS then
    return false
  end
  if new_desc_size > M.MAX_DESCENDANT_SIZE then
    return false
  end
  return true
end

--- Check if a mempool transaction is replaceable (BIP125).
-- A transaction is replaceable if it or any of its unconfirmed ancestors signal RBF.
-- @param txid_hex string: Transaction id as hex string
-- @return boolean: True if transaction is replaceable
function Mempool:is_replaceable(txid_hex)
  local entry = self.entries[txid_hex]
  if not entry then return false end

  -- Check if the transaction itself signals RBF
  if M.signals_rbf(entry.tx) then
    return true
  end

  -- Check if any ancestor signals RBF
  for anc_hex in pairs(entry.ancestors) do
    local anc_entry = self.entries[anc_hex]
    if anc_entry and M.signals_rbf(anc_entry.tx) then
      return true
    end
  end

  return false
end

--------------------------------------------------------------------------------
-- Package Validation (BIP 331)
--------------------------------------------------------------------------------

--- Check if a package is topologically sorted (parents before children).
-- @param txns table: Array of transactions
-- @return boolean, string|nil: success, error message
function M.is_topo_sorted_package(txns)
  -- Build a set of txids that appear later in the package
  local later_txids = {}
  for _, tx in ipairs(txns) do
    local txid = validation.compute_txid(tx)
    local txid_hex = types.hash256_hex(txid)
    later_txids[txid_hex] = true
  end

  -- Check each transaction's inputs
  for _, tx in ipairs(txns) do
    local txid = validation.compute_txid(tx)
    local txid_hex = types.hash256_hex(txid)

    for _, inp in ipairs(tx.inputs) do
      local prev_hex = types.hash256_hex(inp.prev_out.hash)
      -- If the parent appears later in the package, order is wrong
      if later_txids[prev_hex] then
        return false, "package not topologically sorted"
      end
    end

    -- Remove this tx from later_txids as we process it
    later_txids[txid_hex] = nil
  end

  return true
end

--- Check if package transactions have conflicting inputs.
-- @param txns table: Array of transactions
-- @return boolean, string|nil: success, error message
function M.is_consistent_package(txns)
  local inputs_seen = {}  -- outpoint_key -> true

  for _, tx in ipairs(txns) do
    -- Empty vin is not allowed (unconfirmed tx requirement)
    if #tx.inputs == 0 then
      return false, "transaction has no inputs"
    end

    for _, inp in ipairs(tx.inputs) do
      local outpoint_key = M.outpoint_key(inp.prev_out.hash, inp.prev_out.index)
      if inputs_seen[outpoint_key] then
        return false, "conflict in package"
      end
    end

    -- Add all inputs from this tx at once
    for _, inp in ipairs(tx.inputs) do
      local outpoint_key = M.outpoint_key(inp.prev_out.hash, inp.prev_out.index)
      inputs_seen[outpoint_key] = true
    end
  end

  return true
end

--- Check if a package is well-formed (context-free checks).
-- @param txns table: Array of transactions
-- @return boolean, string|nil: success, error message
function M.is_well_formed_package(txns)
  -- Check package count
  if #txns > M.MAX_PACKAGE_COUNT then
    return false, "package-too-many-transactions"
  end

  if #txns == 0 then
    return false, "empty package"
  end

  -- Check for duplicate transactions and compute total weight
  local seen_txids = {}
  local total_weight = 0

  for _, tx in ipairs(txns) do
    local txid = validation.compute_txid(tx)
    local txid_hex = types.hash256_hex(txid)

    if seen_txids[txid_hex] then
      return false, "package-contains-duplicates"
    end
    seen_txids[txid_hex] = true

    total_weight = total_weight + validation.get_tx_weight(tx)
  end

  -- Check total weight (only if > 1 tx, otherwise individual tx check applies)
  if #txns > 1 and total_weight > M.MAX_PACKAGE_WEIGHT then
    return false, "package-too-large"
  end

  -- Check topological sorting
  local ok, err = M.is_topo_sorted_package(txns)
  if not ok then
    return false, "package-not-sorted"
  end

  -- Check for conflicts (no tx spends same input as another)
  ok, err = M.is_consistent_package(txns)
  if not ok then
    return false, err
  end

  return true
end

--- Check if a package is child-with-parents (last tx spends outputs of all others).
-- @param txns table: Array of transactions (sorted, child last)
-- @return boolean: true if package is child-with-parents topology
function M.is_child_with_parents(txns)
  if #txns < 2 then
    return false
  end

  -- The child is the last transaction
  local child = txns[#txns]

  -- Collect the txids of all inputs of the child
  local input_txids = {}
  for _, inp in ipairs(child.inputs) do
    local prev_hex = types.hash256_hex(inp.prev_out.hash)
    input_txids[prev_hex] = true
  end

  -- Every parent (all but the last tx) must be an input of the child
  for i = 1, #txns - 1 do
    local parent = txns[i]
    local parent_txid = validation.compute_txid(parent)
    local parent_hex = types.hash256_hex(parent_txid)
    if not input_txids[parent_hex] then
      return false
    end
  end

  return true
end

--- Check if a package is child-with-parents *tree* topology.
-- Extends is_child_with_parents by additionally verifying that no parent
-- depends on another parent in the same package.  Mirrors Core's
-- IsChildWithParentsTree (policy/packages.cpp).
-- @param txns table: Array of transactions (sorted, child last)
-- @return boolean: true iff is_child_with_parents AND no parent spends another parent
function M.is_child_with_parents_tree(txns)
  if not M.is_child_with_parents(txns) then
    return false
  end

  -- Build set of parent txids (all but the last tx)
  local parent_txids = {}
  for i = 1, #txns - 1 do
    local parent = txns[i]
    local parent_txid = validation.compute_txid(parent)
    local parent_hex = types.hash256_hex(parent_txid)
    parent_txids[parent_hex] = true
  end

  -- Each parent must not spend an output of another parent
  for i = 1, #txns - 1 do
    local parent = txns[i]
    for _, inp in ipairs(parent.inputs) do
      local prev_hex = types.hash256_hex(inp.prev_out.hash)
      if parent_txids[prev_hex] then
        return false
      end
    end
  end

  return true
end

--- Calculate package fee rate.
-- @param txns table: Array of transactions
-- @param fees table: Array of fees for each transaction (parallel to txns)
-- @return number: Package fee rate in sat/vB
function M.calculate_package_fee_rate(txns, fees)
  local total_fees = 0
  local total_vsize = 0

  for i, tx in ipairs(txns) do
    total_fees = total_fees + fees[i]
    local weight = validation.get_tx_weight(tx)
    total_vsize = total_vsize + math.ceil(weight / consensus.WITNESS_SCALE_FACTOR)
  end

  if total_vsize == 0 then
    return 0
  end

  return total_fees / total_vsize
end

--- Compute package hash (SHA256 of sorted concatenated wtxids).
-- @param txns table: Array of transactions
-- @return string: 32-byte package hash
function M.compute_package_hash(txns)
  local crypto = require("lunarblock.crypto")

  -- Collect wtxids
  local wtxids = {}
  for _, tx in ipairs(txns) do
    local wtxid = validation.compute_wtxid(tx)
    wtxids[#wtxids + 1] = wtxid.bytes
  end

  -- Sort wtxids (comparing as big-endian numbers, but stored little-endian)
  -- Bitcoin Core compares in reverse byte order (most significant byte first)
  table.sort(wtxids, function(a, b)
    -- Compare bytes from end to start (reverse order for little-endian)
    for i = 32, 1, -1 do
      local ba = a:byte(i)
      local bb = b:byte(i)
      if ba ~= bb then
        return ba < bb
      end
    end
    return false  -- Equal
  end)

  -- Hash the concatenated wtxids
  return crypto.sha256(table.concat(wtxids))
end

--------------------------------------------------------------------------------
-- Cluster-mempool replacement checks (Core 31 policy/rbf.cpp, validation.cpp
-- ReplacementChecks / PackageRBFChecks, txgraph.cpp GetMainStagingDiagrams)
--------------------------------------------------------------------------------

-- Core FormatMoney (util/moneystr.cpp): fixed 8 decimals, trailing zeros
-- trimmed but at least two kept ("0.00006", "1.00").
local function format_money(n)
  local neg = n < 0
  local a = neg and -n or n
  local s = string.format("%d.%08d", math.floor(a / consensus.COIN), a % consensus.COIN)
  local int, frac = s:match("^(%d+)%.(%d+)$")
  frac = frac:gsub("0+$", "")
  while #frac < 2 do frac = frac .. "0" end
  return (neg and "-" or "") .. int .. "." .. frac
end
M.format_money = format_money

-- Core CFeeRate::ToString() (BTC/kvB), from a fee and a vsize.
local function format_feerate(fee, vsize)
  local per_k = vsize > 0 and math.floor(fee * 1000 / vsize) or 0
  return string.format("%d.%08d BTC/kvB", math.floor(per_k / consensus.COIN), per_k % consensus.COIN)
end

-- Connected components, inside the array `ids`, of the dependency graph given
-- by each entry's spends_from (parent links followed only inside the set).
-- A TxGraph cluster is exactly such a component.
local function set_components(ids, entries)
  local in_set, adj = {}, {}
  for i = 1, #ids do in_set[ids[i]] = true; adj[ids[i]] = {} end
  for i = 1, #ids do
    local id = ids[i]
    for _, p in pairs(entries[id].spends_from or {}) do
      if in_set[p] and p ~= id then
        adj[id][#adj[id] + 1] = p
        adj[p][#adj[p] + 1] = id
      end
    end
  end
  local sorted = {}
  for i = 1, #ids do sorted[i] = ids[i] end
  table.sort(sorted)
  local seen, comps = {}, {}
  for _, seed in ipairs(sorted) do
    if not seen[seed] then
      seen[seed] = true
      local members, stack = {}, {seed}
      while #stack > 0 do
        local id = table.remove(stack)
        members[#members + 1] = id
        for _, other in ipairs(adj[id]) do
          if not seen[other] then seen[other] = true; stack[#stack + 1] = other end
        end
      end
      comps[#comps + 1] = members
    end
  end
  return comps
end

-- Append the chunk feerates ({fee, size}, size in sigop-adjusted weight) of
-- every cluster in `ids` to `out`, as Cluster::AppendChunkFeerates lists them:
-- chunk_linearize per cluster, then adjacent chunks merged until feerates are
-- non-increasing.
local function append_chunk_feerates(ids, entries, out)
  for _, comp in ipairs(set_components(ids, entries)) do
    local lin = chunk_linearize(comp, entries)
    local stack = {}
    local i = 1
    while i <= #lin do
      local c = { fee = lin[i].chunk_fee, size = lin[i].chunk_size }
      local acc = 0
      while i <= #lin and acc < c.size do
        acc = acc + lin[i].tx_size
        i = i + 1
      end
      stack[#stack + 1] = c
      while #stack >= 2 do
        local top, prev = stack[#stack], stack[#stack - 1]
        if cross_cmp(top.fee, prev.size, prev.fee, top.size) <= 0 then break end
        prev.fee = prev.fee + top.fee
        prev.size = prev.size + top.size
        stack[#stack] = nil
      end
    end
    for k = 1, #stack do out[#out + 1] = stack[k] end
  end
end

local function sort_chunks(chunks)
  table.sort(chunks, function(a, b) return chunk_better(a.fee, a.size, b.fee, b.size) end)
  return chunks
end

-- Port of CompareChunks (util/feefrac.cpp) over two chunk lists sorted by
-- descending feerate.  Returns 1 when chunks0 is strictly better somewhere and
-- nowhere worse, -1 for the reverse, 0 when equal, nil when incomparable.
local function compare_chunks(chunks0, chunks1)
  local chunk = { chunks0, chunks1 }
  local next_index = { 1, 1 }
  local accum = { { fee = 0, size = 0 }, { fee = 0, size = 0 } }
  local better = { false, false }
  local function next_point(d)
    local c = chunk[d][next_index[d]]
    return { fee = accum[d].fee + c.fee, size = accum[d].size + c.size }
  end
  local function advance(d)
    local c = chunk[d][next_index[d]]
    accum[d] = { fee = accum[d].fee + c.fee, size = accum[d].size + c.size }
    next_index[d] = next_index[d] + 1
  end
  while true do
    local done0 = next_index[1] > #chunk[1]
    local done1 = next_index[2] > #chunk[2]
    if done0 and done1 then break end
    local side
    if done0 then side = 2
    elseif done1 then side = 1
    else side = (next_point(1).size > next_point(2).size) and 2 or 1 end
    local other = 3 - side
    local p = next_point(side)
    local a = accum[other]
    local ap_fee, ap_size = p.fee - a.fee, p.size - a.size
    local cmp
    if done0 or done1 then
      cmp = cross_cmp(ap_fee, 1, 0, ap_size)
    else
      local b = next_point(other)
      cmp = cross_cmp(ap_fee, b.size - a.size, b.fee - a.fee, ap_size)
      if b.size == p.size then advance(other) end
    end
    if cmp > 0 then better[side] = true end
    if cmp < 0 then better[other] = true end
    advance(side)
    if better[1] and better[2] then return nil end
  end
  if better[1] == better[2] then return 0 end
  return better[1] and 1 or -1
end
M.compare_chunks = compare_chunks

--- The live clusters (connected components of the mempool) holding `seeds`
-- (txid_hex -> true).  Walks the entries' ancestor/descendant sets, so unlike
-- the union-find it never keeps two clusters merged after the transaction
-- linking them has left.
function Mempool:conflict_clusters(seeds)
  local seen, comps = {}, {}
  local sorted = {}
  for id in pairs(seeds) do sorted[#sorted + 1] = id end
  table.sort(sorted)
  for _, seed in ipairs(sorted) do
    if self.entries[seed] and not seen[seed] then
      seen[seed] = true
      local members, stack = {}, {seed}
      while #stack > 0 do
        local id = table.remove(stack)
        members[#members + 1] = id
        local e = self.entries[id]
        for _, rel in ipairs({ e.ancestors, e.descendants }) do
          for other in pairs(rel) do
            if self.entries[other] and not seen[other] then
              seen[other] = true
              stack[#stack + 1] = other
            end
          end
        end
      end
      comps[#comps + 1] = members
    end
  end
  return comps
end

--- Stage a replacement the way Core's ChangeSet does and run the two checks
-- that read the staged graph: CheckMemPoolPolicyLimits and
-- ImprovesFeerateDiagram.
-- @param all_conflicts table txid_hex -> true: every tx the replacement evicts
-- @param additions array of {txid, fee (modified), weight (sigop-adjusted),
--   parents (txid_hex -> true: in-mempool parents and parents among additions)}
-- @return nil when both pass, "too-large-cluster" or "diagram" otherwise
function Mempool:check_replacement_staging(all_conflicts, additions)
  local seeds = {}
  for id in pairs(all_conflicts) do seeds[id] = true end
  for _, a in ipairs(additions) do
    for p in pairs(a.parents) do
      if self.entries[p] then seeds[p] = true end
    end
  end
  local comps = self:conflict_clusters(seeds)

  local old_chunks = {}
  local st_entries, st_ids = {}, {}
  for _, members in ipairs(comps) do
    append_chunk_feerates(members, self.entries, old_chunks)
    for _, id in ipairs(members) do
      if not all_conflicts[id] then
        st_entries[id] = self.entries[id]
        st_ids[#st_ids + 1] = id
      end
    end
  end
  local is_addition = {}
  for _, a in ipairs(additions) do is_addition[a.txid] = true end
  for _, a in ipairs(additions) do
    local spends_from, nparents = {}, 0
    for p in pairs(a.parents) do
      if not all_conflicts[p] and (st_entries[p] or is_addition[p]) then
        spends_from[#spends_from + 1] = p
        nparents = nparents + 1
      end
    end
    st_entries[a.txid] = {
      fee = a.fee, modified_fee = a.fee, adjusted_weight = a.weight,
      spends_from = spends_from, ancestor_count = nparents,
    }
    st_ids[#st_ids + 1] = a.txid
  end

  -- Clusters the change does not touch keep their (already valid) size.
  for _, comp in ipairs(set_components(st_ids, st_entries)) do
    local weight = 0
    for _, id in ipairs(comp) do weight = weight + entry_cluster_weight(st_entries[id]) end
    if #comp > MAX_CLUSTER_COUNT or weight > MAX_CLUSTER_WEIGHT then
      return "too-large-cluster"
    end
  end

  local new_chunks = {}
  append_chunk_feerates(st_ids, st_entries, new_chunks)
  if compare_chunks(sort_chunks(new_chunks), sort_chunks(old_chunks)) ~= 1 then
    return "diagram"
  end
  return nil
end

local function hex_wtxid(tx)
  return types.hash256_hex(validation.compute_wtxid(tx))
end

--- Fee, sigop-adjusted size, in-mempool parents and direct mempool conflicts
-- of a package member, resolving inputs from the chain, the mempool, or an
-- earlier member of the package (Core PreChecks inputs, CCoinsViewMemPool +
-- PackageAddTransaction).
-- @return info table, or nil and the reject string
function Mempool:package_member_info(tx, package_txs)
  local txid_hex = types.hash256_hex(validation.compute_txid(tx))
  local info = {
    tx = tx, txid = txid_hex, wtxid = hex_wtxid(tx),
    mempool_parents = {}, conflicts = {}, package_parents = {},
  }
  local resolved = {}
  local input_total = 0
  for _, inp in ipairs(tx.inputs) do
    local key = M.outpoint_key(inp.prev_out.hash, inp.prev_out.index)
    local spender = self.outpoint_to_tx[key]
    if spender and not package_txs[spender] then info.conflicts[spender] = true end
    local prev_hex = types.hash256_hex(inp.prev_out.hash)
    local utxo = self.chain_state.coin_view:get(inp.prev_out.hash, inp.prev_out.index)
    if not utxo then
      local src = self.entries[prev_hex] and self.entries[prev_hex].tx or package_txs[prev_hex]
      local out = src and src.outputs[inp.prev_out.index + 1]
      if out then
        utxo = { value = out.value, script_pubkey = out.script_pubkey }
        if self.entries[prev_hex] then
          info.mempool_parents[prev_hex] = true
        else
          info.package_parents[prev_hex] = true
        end
      end
    end
    if not utxo then return nil, M.REJECT_MISSING_INPUTS end
    resolved[inp] = utxo
    input_total = input_total + utxo.value
  end
  local output_total = 0
  for _, out in ipairs(tx.outputs) do output_total = output_total + out.value end
  local sigops = validation.get_transaction_sigop_cost(tx,
    function(inp) return resolved[inp] end, { verify_p2sh = true, verify_witness = true })
  local weight = validation.get_tx_weight(tx)
  info.fee = input_total - output_total
  info.modified_fee = info.fee + (self.map_deltas[txid_hex] or 0)
  info.vsize = validation.get_virtual_tx_size(weight, sigops, M.DEFAULT_BYTES_PER_SIGOP)
  info.weight = sigops_adjusted_weight(weight, sigops)
  return info
end

--- Package RBF: evaluate together the members AcceptPackage could not take
-- one by one when at least one of them conflicts with the mempool
-- (AcceptMultipleTransactions + PackageRBFChecks, validation.cpp).
-- `eval` is a list of {tx, id = {txid, wtxid}}.  Txids it evicts are
-- appended to `replaced`.
-- @return state, results: as process_new_package (state nil on success;
--   results holds only what this evaluation decided)
function Mempool:package_rbf_eval(eval, replaced)
  local TX_FAILED = { kind = "tx", reason = "transaction failed" }
  local function policy(reason, details)
    return { kind = "policy", reason = reason, details = details }, {}
  end
  local function invalid(info, reason, details)
    return { kind = "invalid", txid = info.txid, wtxid = info.wtxid,
             reason = reason, details = details }
  end

  local package_txs = {}
  for _, m in ipairs(eval) do package_txs[m.id.txid] = m.tx end
  local infos = {}
  for i, m in ipairs(eval) do
    local info, err = self:package_member_info(m.tx, package_txs)
    if not info then
      return TX_FAILED, { [m.id.wtxid] = invalid(m.id, err) }
    end
    infos[i] = info
  end

  local total_fees, total_vsize = 0, 0
  local includes = {}
  for i, info in ipairs(infos) do
    total_fees = total_fees + info.modified_fee
    total_vsize = total_vsize + info.vsize
    includes[i] = info.wtxid
  end

  -- CheckFeeRate on the package feerate (validation.cpp, before
  -- PackageRBFChecks); the failure is reported on the last transaction.
  local last = infos[#infos]
  local min_fee_k = math.max(self.min_relay_fee, self:get_min_fee())
  if total_fees * 1000 < min_fee_k * total_vsize then
    local token = total_fees * 1000 < self.min_relay_fee * total_vsize
      and "min relay fee not met" or "mempool min fee not met"
    return TX_FAILED, { [last.wtxid] = invalid(last, token, string.format("%d < %d",
      total_fees, math.ceil(min_fee_k * total_vsize / 1000))) }
  end

  -- PackageRBFChecks (validation.cpp).
  if #infos ~= 2 or not infos[2].package_parents[infos[1].txid] then
    return policy("package RBF failed: package must be 1-parent-1-child")
  end
  for _, info in ipairs(infos) do
    if next(info.mempool_parents) then
      return policy("package RBF failed: new transaction cannot have mempool ancestors")
    end
  end
  local parent, child = infos[1], infos[2]
  local direct = {}
  for _, info in ipairs(infos) do
    for c in pairs(info.conflicts) do direct[c] = true end
  end
  local num_clusters = #self:conflict_clusters(direct)
  if num_clusters > M.MAX_REPLACEMENT_CANDIDATES then
    return policy("package RBF failed: too many potential replacements", string.format(
      "rejecting replacement %s; too many conflicting clusters (%d > %d)",
      child.txid, num_clusters, M.MAX_REPLACEMENT_CANDIDATES))
  end
  local all_conflicts = {}
  for c in pairs(direct) do
    all_conflicts[c] = true
    for d in pairs(self.entries[c].descendants) do all_conflicts[d] = true end
  end
  local conflicting_fees = 0
  for c in pairs(all_conflicts) do
    local e = self.entries[c]
    if e then conflicting_fees = conflicting_fees + (e.modified_fee or e.fee) end
  end
  if total_fees < conflicting_fees then
    return policy("package RBF failed: insufficient anti-DoS fees", string.format(
      "rejecting replacement %s, less fees than conflicting txs; %s < %s",
      child.txid, format_money(total_fees), format_money(conflicting_fees)))
  end
  local required = math.ceil(M.INCREMENTAL_RELAY_FEE * total_vsize / 1000)
  if total_fees - conflicting_fees < required then
    return policy("package RBF failed: insufficient anti-DoS fees", string.format(
      "rejecting replacement %s, not enough additional fees to relay; %s < %s",
      child.txid, format_money(total_fees - conflicting_fees), format_money(required)))
  end
  -- The package must be a chunk of its own, not a child paying anti-DoS fees.
  if cross_cmp(total_fees, parent.vsize, parent.modified_fee, total_vsize) <= 0 then
    return policy("package RBF failed: package feerate is less than or equal to parent feerate",
      string.format("package feerate %s <= parent feerate is %s",
        format_feerate(total_fees, total_vsize), format_feerate(parent.modified_fee, parent.vsize)))
  end
  local staged = self:check_replacement_staging(all_conflicts, {
    { txid = parent.txid, fee = parent.modified_fee, weight = parent.weight, parents = {} },
    { txid = child.txid, fee = child.modified_fee, weight = child.weight,
      parents = { [parent.txid] = true } },
  })
  if staged == "too-large-cluster" then
    return policy("too-large-cluster")
  elseif staged == "diagram" then
    return policy("package RBF failed: insufficient feerate",
      "does not improve feerate diagram")
  end

  -- Apply.  The conflicts leave first; both members then go through the
  -- single-transaction pipeline (fee floors bypassed as package members) for
  -- the PreChecks and script checks not run above.  If one of them fails the
  -- members come back out and the evicted transactions are re-admitted.
  local evicted = {}
  for c in pairs(all_conflicts) do
    if self.entries[c] then evicted[#evicted + 1] = self.entries[c] end
  end
  table.sort(evicted, function(a, b)
    if a.ancestor_count ~= b.ancestor_count then return a.ancestor_count < b.ancestor_count end
    return types.hash256_hex(a.txid) < types.hash256_hex(b.txid)
  end)
  local evicted_ids = {}
  for i, e in ipairs(evicted) do evicted_ids[i] = types.hash256_hex(e.txid) end
  for _, id in ipairs(evicted_ids) do
    if self.entries[id] then self:remove_transaction(id, "replaced") end
  end
  local inserted = {}
  for _, info in ipairs(infos) do
    local ok, r, d = self:accept_transaction(info.tx, false, { package_member = true })
    if not ok then
      for k = #inserted, 1, -1 do self:remove_transaction(inserted[k], "package-rollback") end
      for _, e in ipairs(evicted) do
        self:accept_transaction(e.tx, false,
          { bypass_limits = true, entry_sequence = e.sequence })
      end
      return TX_FAILED, { [info.wtxid] = invalid(info, r, d) }
    end
    inserted[#inserted + 1] = r
  end
  for _, id in ipairs(evicted_ids) do replaced[#replaced + 1] = id end
  local feerate_k = math.floor(total_fees * 1000 / total_vsize)
  local results = {}
  for _, info in ipairs(infos) do
    local e = self.entries[info.txid]
    results[info.wtxid] = { kind = "valid", txid = info.txid, wtxid = info.wtxid,
      vsize = e.vsize, fee = e.fee, effective_feerate = feerate_k,
      effective_includes = includes }
  end
  return nil, results
end

--- Accept a package of transactions into the mempool.
-- Implements CPFP: a child with high fee can pay for low-fee parents.
-- @param txns table: Array of transactions (topologically sorted, parents first)
-- @param test_accept boolean: When true, run full validation but skip mempool insertion
--   (mirrors Core's m_test_accept — no state is mutated when this flag is set).
-- @return boolean, table|string: success, {txid_hexes, package_fee_rate} or error message
function Mempool:accept_package(txns, test_accept)
  -- 1. Well-formed package check
  local ok, err = M.is_well_formed_package(txns)
  if not ok then
    return false, err
  end

  -- 2. Basic validation for each transaction
  for i, tx in ipairs(txns) do
    local pcall_ok, check_ok, is_coinbase = pcall(validation.check_transaction, tx)
    if not pcall_ok or not check_ok then
      return false, "invalid transaction at index " .. i
    end
    if is_coinbase then
      return false, "coinbase transactions not accepted"
    end
    -- IsStandardTx weight cap applies to each tx individually within a
    -- package (Bitcoin Core: policy/policy.cpp:111-115).
    local tx_weight_pkg = validation.get_tx_weight(tx)
    if tx_weight_pkg > M.MAX_STANDARD_TX_WEIGHT then
      return false, string.format("tx-size: weight %d exceeds %d at index %d",
        tx_weight_pkg, M.MAX_STANDARD_TX_WEIGHT, i)
    end
  end

  -- 3. Build map of package txids for intra-package dependency resolution
  local package_txid_to_idx = {}  -- txid_hex -> index in txns
  local package_txid_to_tx = {}   -- txid_hex -> tx
  for i, tx in ipairs(txns) do
    local txid = validation.compute_txid(tx)
    local txid_hex = types.hash256_hex(txid)
    package_txid_to_idx[txid_hex] = i
    package_txid_to_tx[txid_hex] = tx
  end

  -- 4. Calculate fees for each transaction
  local fees = {}
  local total_fees = 0
  local total_vsize = 0

  for i, tx in ipairs(txns) do
    local input_total = 0
    local missing_inputs = false

    for _, inp in ipairs(tx.inputs) do
      local outpoint_key = M.outpoint_key(inp.prev_out.hash, inp.prev_out.index)
      local prev_hex = types.hash256_hex(inp.prev_out.hash)

      -- Check for conflicts with existing mempool transactions
      local existing_spender = self.outpoint_to_tx[outpoint_key]
      if existing_spender and not package_txid_to_idx[existing_spender] then
        return false, "conflict with existing mempool tx"
      end

      -- Look up UTXO (chain state, mempool, or intra-package)
      local utxo = self.chain_state.coin_view:get(inp.prev_out.hash, inp.prev_out.index)

      if not utxo then
        -- Check mempool parent
        local parent_entry = self.entries[prev_hex]
        if parent_entry and inp.prev_out.index < #parent_entry.tx.outputs then
          local out = parent_entry.tx.outputs[inp.prev_out.index + 1]
          utxo = {
            value = out.value,
            script_pubkey = out.script_pubkey,
            height = parent_entry.height,
            is_coinbase = false,
          }
        end
      end

      if not utxo then
        -- Check intra-package parent
        local parent_tx = package_txid_to_tx[prev_hex]
        if parent_tx and inp.prev_out.index < #parent_tx.outputs then
          local out = parent_tx.outputs[inp.prev_out.index + 1]
          utxo = {
            value = out.value,
            script_pubkey = out.script_pubkey,
            height = self.chain_state.tip_height,
            is_coinbase = false,
          }
        end
      end

      if not utxo then
        missing_inputs = true
        break
      end

      input_total = input_total + utxo.value

      -- Coinbase maturity check
      if utxo.is_coinbase then
        if self.chain_state.tip_height + 1 - utxo.height < consensus.COINBASE_MATURITY then
          return false, "spending immature coinbase"
        end
      end
    end

    if missing_inputs then
      return false, "missing inputs for transaction at index " .. i
    end

    -- Calculate output total
    local output_total = 0
    for _, out in ipairs(tx.outputs) do
      output_total = output_total + out.value
    end

    local fee = input_total - output_total
    if fee < 0 then
      return false, "outputs exceed inputs at index " .. i
    end

    fees[i] = fee
    total_fees = total_fees + fee

    local weight = validation.get_tx_weight(tx)
    local vsize = math.ceil(weight / consensus.WITNESS_SCALE_FACTOR)
    total_vsize = total_vsize + vsize
  end

  -- 5. Calculate package fee rate (sat/vB)
  local package_fee_rate = total_fees / total_vsize
  local package_fee_rate_per_kb = package_fee_rate * 1000

  -- 6. Check package fee rate meets minimum relay fee
  if package_fee_rate_per_kb < self.min_relay_fee then
    return false, string.format("package fee rate too low: %.2f < %d sat/KB",
      package_fee_rate_per_kb, self.min_relay_fee)
  end

  -- 7. Accept each transaction into the mempool by routing it through the
  --    SAME single-tx admission pipeline (accept_transaction) the P2P/RPC
  --    single-tx path uses.  This is the DoS fix: the previous inline loop
  --    inserted entries directly into self.entries after running only
  --    check_transaction + a per-tx weight cap, silently bypassing every
  --    other PreCheck — IsStandardTx (version/dust/scriptSig/scriptPubKey),
  --    IsWitnessStandard, ValidateInputsStandardness, sigop cap, anchor
  --    policy, BIP-68 sequence locks, TRUC inheritance, and PolicyScriptChecks
  --    (input-script verification).  An attacker could smuggle non-standard /
  --    invalid-script / TRUC-violating txs into the mempool (and thus into
  --    relay) by wrapping them in a submitpackage call.  Core runs full
  --    PreChecks for every package member (validation.cpp
  --    AcceptMultipleTransactionsInternal:1447-1449 + PolicyScriptChecks:1538);
  --    we now do the same.  Members are admitted in package (topological)
  --    order so an intra-package parent is already in self.entries by the time
  --    its child resolves its inputs.  The per-tx fee-floor gates are bypassed
  --    via {package_member=true} because the package aggregate feerate was
  --    already validated in step 6 (CPFP semantics); all other gates run.
  local accepted_txids = {}
  -- Track which members WE inserted (for test_accept rollback and for undo on
  -- a mid-package rejection).  Reverse order on undo so children come out
  -- before parents.
  local inserted = {}

  local function undo_inserted()
    for k = #inserted, 1, -1 do
      self:remove_transaction(inserted[k], "package-rollback")
    end
  end

  for i, tx in ipairs(txns) do
    local txid = validation.compute_txid(tx)
    local txid_hex = types.hash256_hex(txid)

    -- Skip if already in mempool (Core: already-in-mempool members are not
    -- re-validated; they count as part of the package).
    if self.entries[txid_hex] then
      accepted_txids[#accepted_txids + 1] = txid_hex
    else
      -- allow_rbf=false: a package member that conflicts with an existing
      -- mempool tx is a package error, not a silent RBF (matches the original
      -- step-4 "conflict with existing mempool tx" reject).  package_member
      -- bypasses ONLY the per-tx fee floor.
      local ok_add, txid_or_err = self:accept_transaction(tx, false,
        { package_member = true })
      if not ok_add then
        -- Roll back any members we already inserted so the package is atomic.
        undo_inserted()
        return false, string.format("%s (package tx at index %d)",
          tostring(txid_or_err), i)
      end
      inserted[#inserted + 1] = txid_or_err
      accepted_txids[#accepted_txids + 1] = txid_or_err
    end
  end

  -- 8. test_accept (dry-run): roll back everything we inserted so the mempool
  --    is left unchanged, mirroring Core's m_test_accept early-return after
  --    the checks pass.  Snapshot/restore the rolling-fee state so the dry-run
  --    is fully side-effect-free.  accept_transaction already ran expire()/
  --    trim() per member on the real path, so no extra trim is needed here.
  if test_accept then
    local saved_rolling = self.rolling_minimum_fee_rate
    local saved_last_update = self.last_rolling_fee_update
    local saved_since_bump = self.block_since_last_rolling_fee_bump
    undo_inserted()
    self.rolling_minimum_fee_rate = saved_rolling
    self.last_rolling_fee_update = saved_last_update
    self.block_since_last_rolling_fee_bump = saved_since_bump
  end

  return true, {
    txids = accepted_txids,
    fees = fees,
    package_fee_rate = package_fee_rate,
    total_fees = total_fees,
    total_vsize = total_vsize,
  }
end

--- Core TxValidationState/PackageValidationState::ToString: the reject reason,
-- then ", <debug message>" when there is one.
function M.validation_state_string(reason, details)
  if details ~= nil and details ~= "" then
    return tostring(reason) .. ", " .. tostring(details)
  end
  return tostring(reason)
end

-- TX_RECONSIDERABLE: a member that failed only on feerate may still enter
-- with its child (Core CheckFeeRate, validation.cpp:703-711; the RBF fee and
-- diagram checks, validation.cpp:1013 and 1031).
local function is_reconsiderable(reason)
  return reason == "min relay fee not met"
    or reason == "insufficient fee"
    or reason == "insufficient fee (including sibling eviction)"
    or reason == "replacement-failed"
    or (type(reason) == "string" and reason:sub(1, 23) == "mempool min fee not met")
end

-- Core CFeeRate(fee, vsize).GetFeePerK(): sat/kvB rounded down.
local function fee_per_k(fee, vsize)
  if not vsize or vsize <= 0 then return 0 end
  return math.floor(fee * 1000 / vsize)
end

-- Core CFeeRate::GetFee(vsize): rounded up.
local function fee_for_vsize(rate_per_k, vsize)
  return math.floor((rate_per_k * vsize + 999) / 1000)
end

--- Prevouts of an admissible tx, from the UTXO set or a mempool parent (the
-- same lookup accept_transaction's step 3 does).
function Mempool:_resolve_coins(tx)
  local coins = {}
  for i, inp in ipairs(tx.inputs) do
    local utxo = self.chain_state.coin_view:get(inp.prev_out.hash, inp.prev_out.index)
    if not utxo then
      local parent = self.entries[types.hash256_hex(inp.prev_out.hash)]
      local out = parent and parent.tx.outputs[inp.prev_out.index + 1]
      if out then
        utxo = { value = out.value, script_pubkey = out.script_pubkey }
      end
    end
    coins[i] = utxo
  end
  return coins
end

--- ProcessNewPackage (Core validation.cpp): the package path behind
-- submitpackage (test_accept=false, MemPoolAccept::AcceptPackage) and a
-- multi-tx testmempoolaccept (test_accept=true, AcceptMultipleTransactions
-- with m_package_feerates=false).
--
-- Unlike accept_package (all-or-nothing), this follows Core's per-member
-- semantics:
--   * submitpackage first tries every member on its own.  A member that is
--     valid alone stays in the mempool even when a later member fails, and
--     its fees count only for itself.  Members that failed only on feerate
--     (TX_RECONSIDERABLE) or missing inputs are then evaluated together at
--     the package feerate.  Any other failure (a bad signature, say) ends the
--     package with "transaction failed" and no package evaluation.
--   * test accept checks every member at its own feerate: PreChecks for all
--     members first, then script checks, stopping at the first failure; the
--     members after it get no result.  Nothing is left in the mempool.
--
-- A member tried alone may replace mempool transactions, and members
-- evaluated together that conflict with the mempool go through package RBF
-- (package_rbf_eval).
--
-- @return state, results, replaced
--   state:   nil on success, else {kind = "policy"|"tx", reason, details}
--   results: wtxid_hex -> {kind = "valid"|"invalid"|"mempool_entry"|
--            "different_witness", txid, wtxid, vsize, fee, effective_feerate
--            (sat/kvB), effective_includes (wtxids), reason, details,
--            other_wtxid}.  A member with no entry was not validated.
--   replaced: txids evicted by the package, in Core's std::set<Txid> order.
function Mempool:process_new_package(txns, test_accept)
  local ok_wf, wf_err = M.is_well_formed_package(txns)
  if not ok_wf then
    return { kind = "policy", reason = wf_err }, {}, {}
  end

  local ids = {}
  for i, tx in ipairs(txns) do
    ids[i] = {
      txid = types.hash256_hex(validation.compute_txid(tx)),
      wtxid = types.hash256_hex(validation.compute_wtxid(tx)),
    }
  end

  local saved_rolling = self.rolling_minimum_fee_rate
  local saved_last_update = self.last_rolling_fee_update
  local saved_since_bump = self.block_since_last_rolling_fee_bump
  local function restore_rolling()
    self.rolling_minimum_fee_rate = saved_rolling
    self.last_rolling_fee_update = saved_last_update
    self.block_since_last_rolling_fee_bump = saved_since_bump
  end

  local function invalid(id, reason, details)
    return { kind = "invalid", txid = id.txid, wtxid = id.wtxid,
             reason = reason, details = details }
  end
  local function valid(id, entry, eff_rate, includes)
    return { kind = "valid", txid = id.txid, wtxid = id.wtxid,
             vsize = entry.vsize, fee = entry.fee,
             effective_feerate = eff_rate, effective_includes = includes }
  end
  local function modified_fee(entry)
    return entry.modified_fee or entry.fee
  end
  local TX_FAILED = { kind = "tx", reason = "transaction failed" }

  -- Members admitted provisionally (PreChecks passed, scripts pending or a
  -- package verdict pending) and the rollback that takes them out again.
  local function rollback(inserted)
    for k = #inserted, 1, -1 do
      if self.entries[inserted[k]] then
        self:remove_transaction(inserted[k], "package-rollback")
      end
    end
    restore_rolling()
  end

  -- Script checks for members already provisionally in the mempool.
  local function scripts_ok(tx)
    if not self.verify_input_scripts then return true end
    return M.policy_script_checks(tx, self:_resolve_coins(tx))
  end

  -- AcceptMultipleTransactions.  package_feerates: CPFP (fee floor on the
  -- aggregate) vs each member at its own feerate (test accept).
  local function accept_multiple(members, package_feerates, keep)
    local results, inserted = {}, {}
    for _, m in ipairs(members) do
      local ok, r, d = self:accept_transaction(m.tx, false,
        { package_member = package_feerates, skip_scripts = true })
      if not ok then
        rollback(inserted)
        results[m.id.wtxid] = invalid(m.id, r, d)
        return TX_FAILED, results
      end
      inserted[#inserted + 1] = m.id.txid
    end

    local total_fee, total_vsize, all_wtxids = 0, 0, {}
    for i, m in ipairs(members) do
      local e = self.entries[m.id.txid]
      total_fee = total_fee + modified_fee(e)
      total_vsize = total_vsize + e.vsize
      all_wtxids[i] = m.id.wtxid
    end
    if package_feerates then
      local reason, details
      local pool_min = self:get_min_fee()
      local pool_reject = pool_min > 0 and fee_for_vsize(pool_min, total_vsize) or 0
      local relay_min = fee_for_vsize(self.min_relay_fee, total_vsize)
      if pool_reject > 0 and total_fee < pool_reject then
        reason, details = "mempool min fee not met", string.format("%d < %d", total_fee, pool_reject)
      elseif total_fee < relay_min then
        reason, details = "min relay fee not met", string.format("%d < %d", total_fee, relay_min)
      end
      if reason then
        rollback(inserted)
        local last = members[#members].id
        results[last.wtxid] = invalid(last, reason, details)
        return TX_FAILED, results
      end
    end

    for _, m in ipairs(members) do
      local ok, r, d = scripts_ok(m.tx)
      if not ok then
        rollback(inserted)
        results[m.id.wtxid] = invalid(m.id, r, d)
        return TX_FAILED, results
      end
      local e = self.entries[m.id.txid]
      if package_feerates then
        results[m.id.wtxid] = valid(m.id, e, fee_per_k(total_fee, total_vsize), all_wtxids)
      else
        results[m.id.wtxid] = valid(m.id, e, fee_per_k(modified_fee(e), e.vsize), { m.id.wtxid })
      end
    end
    if not keep then rollback(inserted) end
    return nil, results
  end

  local members = {}
  for i, tx in ipairs(txns) do members[i] = { tx = tx, id = ids[i] } end

  if test_accept then
    local state, results = accept_multiple(members, false, false)
    restore_rolling()
    return state, results, {}
  end

  if #txns > 1 and not M.is_child_with_parents(txns) then
    return { kind = "policy", reason = "package-not-child-with-parents" }, {}, {}
  end

  local replaced = {}
  local function add_replaced(list)
    for _, id in ipairs(list or {}) do replaced[#replaced + 1] = id end
  end
  -- Whether a member spends an outpoint a mempool tx outside `set` spends.
  local function conflicts_with_mempool(set)
    local in_set = {}
    for _, m in ipairs(set) do in_set[m.id.txid] = true end
    for _, m in ipairs(set) do
      for _, inp in ipairs(m.tx.inputs) do
        local spender = self.outpoint_to_tx[M.outpoint_key(inp.prev_out.hash, inp.prev_out.index)]
        if spender and not in_set[spender] then return true end
      end
    end
    return false
  end

  local results_final, nonfinal, eval = {}, {}, {}
  local quit_early = false
  for _, m in ipairs(members) do
    local entry = self.entries[m.id.txid]
    if entry then
      local entry_wtxid = entry.wtxid and types.hash256_hex(entry.wtxid) or m.id.txid
      if entry_wtxid == m.id.wtxid then
        results_final[m.id.wtxid] = { kind = "mempool_entry", txid = m.id.txid,
          wtxid = m.id.wtxid, vsize = entry.vsize, fee = entry.fee }
      else
        results_final[m.id.wtxid] = { kind = "different_witness", txid = m.id.txid,
          wtxid = m.id.wtxid, other_wtxid = entry_wtxid }
      end
    else
      local ok, r, d, rep = self:accept_transaction(m.tx)
      if ok then
        add_replaced(rep)
        local e = self.entries[m.id.txid]
        results_final[m.id.wtxid] = valid(m.id, e, fee_per_k(modified_fee(e), e.vsize), { m.id.wtxid })
      elseif #txns == 1 or not (is_reconsiderable(r) or M.is_missing_inputs(r)) then
        quit_early = true
        nonfinal[m.id.wtxid] = invalid(m.id, r, d)
      else
        nonfinal[m.id.wtxid] = invalid(m.id, r, d)
        eval[#eval + 1] = m
      end
    end
  end

  local state, multi = nil, {}
  if quit_early then
    state = TX_FAILED
  elseif #eval == 1 then
    -- AcceptSubPackage of one member is a plain single-tx acceptance.
    local m = eval[1]
    local ok, r, d, rep = self:accept_transaction(m.tx)
    if ok then
      add_replaced(rep)
      local e = self.entries[m.id.txid]
      multi[m.id.wtxid] = valid(m.id, e, fee_per_k(modified_fee(e), e.vsize), { m.id.wtxid })
    else
      multi[m.id.wtxid] = invalid(m.id, r, d)
      state = TX_FAILED
    end
  elseif #eval > 1 and conflicts_with_mempool(eval) then
    state, multi = self:package_rbf_eval(eval, replaced)
  elseif #eval > 1 then
    state, multi = accept_multiple(eval, true, true)
  end

  local results = {}
  for _, m in ipairs(members) do
    local w = m.id.wtxid
    local res = multi[w] or results_final[w] or nonfinal[w]
    -- LimitMempoolSize may have evicted an accepted member.
    if res and (res.kind == "valid" or res.kind == "mempool_entry"
                or res.kind == "different_witness")
       and not self.entries[m.id.txid] then
      res = invalid(m.id, "mempool full")
      state = TX_FAILED
    end
    results[w] = res
  end
  -- Core keeps replaced txids in a std::set<Txid>: uint256 byte order, i.e.
  -- the hex string compared from its last byte.
  local function blob_key(h)
    local t = {}
    for i = #h - 1, 1, -2 do t[#t + 1] = h:sub(i, i + 1) end
    return table.concat(t)
  end
  table.sort(replaced, function(x, y) return blob_key(x) < blob_key(y) end)
  return state, results, replaced
end

--- Compute the set of missing-parent txids for `tx` against the current
-- chain + mempool. Helper used by the orphan-pool wiring on the
-- "missing inputs" reject path so the orphan-pool entry knows which
-- parent arrivals should re-trigger evaluation.  Returns a set
-- {parent_txid_hex=true} or an empty table.
function Mempool:missing_parents_for(tx)
  local missing = {}
  if not tx or not tx.inputs then return missing end
  for _, inp in ipairs(tx.inputs) do
    local utxo = self.chain_state.coin_view:get(inp.prev_out.hash, inp.prev_out.index)
    if not utxo then
      local prev_txid_hex = types.hash256_hex(inp.prev_out.hash)
      local parent_entry = self.entries[prev_txid_hex]
      if not (parent_entry and inp.prev_out.index < #parent_entry.tx.outputs) then
        missing[prev_txid_hex] = true
      end
    end
  end
  return missing
end

--------------------------------------------------------------------------------
-- Orphan transaction pool (BIP-37 / Core txorphanage parity, simplified).
--
-- A transaction whose parent is not yet in the UTXO set or mempool is
-- "orphan": it cannot be validated until its missing parent arrives.  Core
-- buffers up to MAX_ORPHAN_TRANSACTIONS=100 such txs in
-- bitcoin-core/src/node/txorphanage.cpp; on parent-tx arrival the children
-- are re-checked.  We mirror the headline limits — total cap, per-tx size
-- cap, per-peer cap, oldest-first eviction — without the Core 31.99
-- "latency-score" / wtxid-announcer multi-peer bookkeeping.
--
-- The pool is intentionally a separate object (not a Mempool method): it
-- has independent lifetimes (Mempool tracks accepted txs; OrphanPool tracks
-- rejected-with-missing-parent ones), independent eviction, and the only
-- bridge is `attempt_resolve_for_tx` which the p2p tx-handler calls on
-- accept of a parent.  Keeping the surfaces separate avoids touching the
-- 1400-line accept_transaction pipeline and keeps the live-fragility blast
-- radius minimal.
--
-- Memory bounds (Core parity):
--   MAX_ORPHAN_TRANSACTIONS = 100   (bitcoin-core/src/node/txorphanage.cpp)
--   MAX_ORPHAN_TX_SIZE      = 100000 bytes / tx  (per-tx serialized cap;
--                              maps to Core's MAX_STANDARD_TX_WEIGHT/4)
--   MAX_ORPHANS_PER_PEER    = 100   (per-peer cap; in Core a peer's share
--                              is implicitly bounded by the global cap +
--                              reservation logic — we use a flat 100 to
--                              keep the bookkeeping simple)
--   ORPHAN_TX_EXPIRE_TIME   = 300 seconds (5 min) — stale orphans whose
--                              parent chain never arrived are evicted by
--                              expire_stale().  Mirror of the constant used
--                              in Core before the weight-based rewrite
--                              (txorphanage.cpp, Core PR #22503).
--------------------------------------------------------------------------------

M.MAX_ORPHAN_TRANSACTIONS = 100
M.MAX_ORPHAN_TX_SIZE      = 100000
M.MAX_ORPHANS_PER_PEER    = 100
M.ORPHAN_TX_EXPIRE_TIME   = 300  -- seconds; Core txorphanage.h (pre-weight-rewrite)

local OrphanPool = {}
OrphanPool.__index = OrphanPool
M.OrphanPool = OrphanPool

--- Create a new orphan tx pool.
-- @param config table|nil: optional {max_orphans, max_per_peer, max_tx_size}
-- @return OrphanPool
function M.new_orphan_pool(config)
  local self = setmetatable({}, OrphanPool)
  self.max_orphans  = (config and config.max_orphans)  or M.MAX_ORPHAN_TRANSACTIONS
  self.max_per_peer = (config and config.max_per_peer) or M.MAX_ORPHANS_PER_PEER
  self.max_tx_size  = (config and config.max_tx_size)  or M.MAX_ORPHAN_TX_SIZE

  -- Primary storage keyed by wtxid_hex (BIP-339 / Core txorphanage.cpp).
  -- Secondary txid→wtxid index allows O(1) child lookup: missing_parents
  -- carries txid_hex values (from input prevout hashes), so we need to
  -- map those back to the wtxid primary key.
  self.entries      = {}  -- wtxid_hex -> {tx, txid_hex, peer_id, time, size, missing_parents={txid_hex=true,...}}
  self.txid_to_wtxid = {} -- txid_hex  -> wtxid_hex  (secondary index for dedup + child resolution)
  self.count   = 0
  -- Per-peer announcement counts (peer_id -> count).
  self.by_peer = {}
  -- Insertion order list for oldest-first eviction.  We accept the O(n)
  -- shift on eviction because n <= max_orphans (100 by default).
  self.order   = {}    -- ordered list of wtxid_hex
  return self
end

--- Try to add an orphan transaction.
-- Caller must have already determined the tx has missing inputs and the
-- missing-parent txid set.
-- Primary key is wtxid_hex (BIP-339): two txids with the same txid but
-- different witnesses are distinct orphans.  A secondary txid→wtxid map
-- enables O(1) dedup by txid and child-resolution lookups.
-- @param tx table: the orphan transaction
-- @param wtxid_hex string: hex-encoded wtxid of the orphan (primary key)
-- @param peer_id any: peer-keyed identifier (e.g. "ip:port" or numeric id)
-- @param missing_parents table|nil: set of {parent_txid_hex=true} (optional)
-- @return boolean, string|nil: true on accept; false + reason on reject
function OrphanPool:add(tx, wtxid_hex, peer_id, missing_parents)
  if type(tx) ~= "table" or type(wtxid_hex) ~= "string" then
    return false, "bad-orphan-args"
  end
  if self.entries[wtxid_hex] then
    return false, "already-have-orphan"
  end
  -- Compute txid for the secondary index (needed for child resolution via
  -- missing_parents which carries txid_hex values from input prevouts).
  local ok_txid, txid_raw = pcall(validation.compute_txid, tx)
  local txid_hex = (ok_txid and txid_raw) and types.hash256_hex(txid_raw) or wtxid_hex
  -- Reject if a different witness variant of the same txid is already present
  -- (txid-malleation: same inputs/outputs, different witness).
  if self.txid_to_wtxid[txid_hex] then
    return false, "already-have-orphan"
  end

  -- Per-tx size cap. We use the witness-included serialization since that
  -- is what the wire delivered and what Core's MAX_STANDARD_TX_WEIGHT/4
  -- bound effectively constrains.
  local ok_ser, ser = pcall(serialize.serialize_transaction, tx, true)
  if not ok_ser or type(ser) ~= "string" then
    return false, "bad-orphan-serialize"
  end
  local size = #ser
  if size > self.max_tx_size then
    return false, "orphan-too-large"
  end

  -- Per-peer cap.  Reject the new orphan rather than evicting from the
  -- offending peer — Core does symmetric eviction but a flat reject is
  -- safer for our simpler model and a misbehaving peer just gets its 101st
  -- orphan dropped on the floor.
  local pid = peer_id or "anonymous"
  if (self.by_peer[pid] or 0) >= self.max_per_peer then
    return false, "orphan-per-peer-cap"
  end

  -- Global cap: evict oldest first to make room.
  while self.count >= self.max_orphans do
    if not self:_evict_oldest() then break end
  end
  if self.count >= self.max_orphans then
    -- Defensive: should not happen unless eviction is broken.
    return false, "orphan-cap-evict-failed"
  end

  self.entries[wtxid_hex] = {
    tx              = tx,
    txid_hex        = txid_hex,
    peer_id         = pid,
    time            = os.time(),
    size            = size,
    missing_parents = missing_parents or {},
  }
  self.txid_to_wtxid[txid_hex] = wtxid_hex
  self.count = self.count + 1
  self.by_peer[pid] = (self.by_peer[pid] or 0) + 1
  self.order[#self.order + 1] = wtxid_hex
  return true
end

--- Evict the oldest orphan. Returns true if one was evicted.
function OrphanPool:_evict_oldest()
  local victim_wtxid = self.order[1]
  if not victim_wtxid then return false end
  -- Shift order list (O(n) but n <= 100).
  table.remove(self.order, 1)
  return self:_remove_internal(victim_wtxid) ~= nil
end

--- Internal removal (does not touch self.order — caller must).
-- @param wtxid_hex string: primary key
-- @return entry|nil
function OrphanPool:_remove_internal(wtxid_hex)
  local entry = self.entries[wtxid_hex]
  if not entry then return nil end
  self.entries[wtxid_hex] = nil
  -- Remove secondary txid→wtxid index entry.
  if entry.txid_hex then
    self.txid_to_wtxid[entry.txid_hex] = nil
  end
  self.count = self.count - 1
  local pid = entry.peer_id
  if pid then
    local n = (self.by_peer[pid] or 1) - 1
    if n <= 0 then
      self.by_peer[pid] = nil
    else
      self.by_peer[pid] = n
    end
  end
  return entry
end

--- Public: remove an orphan by wtxid_hex (primary key).
function OrphanPool:remove(wtxid_hex)
  if not self.entries[wtxid_hex] then return false end
  for i, w in ipairs(self.order) do
    if w == wtxid_hex then
      table.remove(self.order, i)
      break
    end
  end
  self:_remove_internal(wtxid_hex)
  return true
end

--- Test if the pool already has this orphan (by wtxid_hex, primary key).
function OrphanPool:has(wtxid_hex)
  return self.entries[wtxid_hex] ~= nil
end

--- Test if the pool already has an orphan with this txid_hex (secondary index).
function OrphanPool:has_by_txid(txid_hex)
  return self.txid_to_wtxid[txid_hex] ~= nil
end

--- Number of orphans currently held.
function OrphanPool:size()
  return self.count
end

--- Drop all orphans contributed by `peer_id` (e.g. on disconnect).
-- @return integer: number of orphans removed.
function OrphanPool:remove_for_peer(peer_id)
  if not peer_id or not self.by_peer[peer_id] then return 0 end
  local removed = 0
  -- Walk entries; keep order list rebuild simple (n <= 100).
  local kept = {}
  for _, wtxid_hex in ipairs(self.order) do
    local e = self.entries[wtxid_hex]
    if e and e.peer_id == peer_id then
      self:_remove_internal(wtxid_hex)
      removed = removed + 1
    else
      kept[#kept + 1] = wtxid_hex
    end
  end
  self.order = kept
  return removed
end

--- Evict orphans that have been sitting in the pool for longer than
-- ORPHAN_TX_EXPIRE_TIME seconds (default 300 s / 5 min).  Mirrors
-- Core's LimitOrphans() time-gate: orphans whose parent chain never
-- arrived within the expiry window are almost certainly for dead tx
-- chains and waste memory / inflate the available capacity for genuine
-- orphans.
--
-- @param now number|nil: current UNIX timestamp (os.time() if omitted)
-- @return integer: number of orphans evicted
function OrphanPool:expire_stale(now)
  now = now or M.now()
  local cutoff = now - (self.expire_time or M.ORPHAN_TX_EXPIRE_TIME)
  local evicted = 0
  -- Walk insertion order; collect the stale ones first to avoid
  -- mutating self.order while iterating it.
  local stale = {}
  for _, wtxid_hex in ipairs(self.order) do
    local e = self.entries[wtxid_hex]
    if e and e.time <= cutoff then
      stale[#stale + 1] = wtxid_hex
    end
  end
  for _, wtxid_hex in ipairs(stale) do
    if self:remove(wtxid_hex) then
      evicted = evicted + 1
    end
  end
  return evicted
end

--- A new tx (`parent_txid_hex`) has just been accepted to the chain or
-- mempool — find any orphans that listed it as a missing parent and
-- return them in insertion order.  Caller is expected to re-feed them
-- through `mempool:accept_transaction(...)` and remove them from the
-- pool with `pool:remove(wtxid_hex)` on either acceptance or persistent
-- rejection.
--
-- @param parent_txid_hex string: txid (not wtxid) of the newly-accepted parent
-- @return list of {tx, wtxid_hex, txid_hex, peer_id} entries
function OrphanPool:children_of(parent_txid_hex)
  local out = {}
  for _, wtxid_hex in ipairs(self.order) do
    local e = self.entries[wtxid_hex]
    if e and e.missing_parents[parent_txid_hex] then
      out[#out + 1] = {
        tx        = e.tx,
        wtxid_hex = wtxid_hex,
        txid_hex  = e.txid_hex,
        peer_id   = e.peer_id,
      }
    end
  end
  return out
end

--- On block connected: drop any orphan that names a tx in this block as
-- one of its missing parents (the parent is now spendable from the UTXO
-- set, so the orphan is either resolvable or no longer interesting).
-- The caller is responsible for re-feeding resolvable ones through
-- accept_transaction; this function only cleans the buffer.
-- @param block block: connected block
-- @return list of removed orphan entries (for caller's re-feed loop)
function OrphanPool:on_block_connected(block)
  if not block or not block.transactions then return {} end
  -- Empty pool: children_of can only return {} (it filters on entries), so
  -- skip hex-encoding every txid of the block.
  if next(self.entries) == nil then return {} end
  local resolved = {}
  for _, tx in ipairs(block.transactions) do
    local txid = validation.compute_txid(tx)
    local parent_hex = types.hash256_hex(txid)
    local children = self:children_of(parent_hex)
    for _, c in ipairs(children) do
      resolved[#resolved + 1] = c
    end
  end
  return resolved
end

return M
