-- spec/verify_neon_bip68_coin_mtp_ancestry_spec.lua
--
-- BIP-68 time-based relative locks read the coin's MTP along the block's own
-- ancestry, not the persisted height index (item
-- verify-neon-lunarblock-findings, Neon finding 14, claim (a)).
--
-- Core v31.1 CalculateSequenceLocks (consensus/tx_verify.cpp):
--   nCoinTime = block.GetAncestor(max(nCoinHeight - 1, 0))->GetMedianTimePast()
-- where `block` is the index of the block being connected.  A heavier
-- header-only fork does not touch that ancestry.
--
-- lunarblock master (076d240): accept_block's get_block_mtp read
-- CF.HEIGHT_INDEX[h].  HeaderChain:accept_header re-points that index along a
-- new best header chain before its bodies arrive (_point_heights_at), so a
-- block extending the active tip (submitblock, generateblock) evaluated its
-- time locks against the other fork's MTP.  Both directions:
--   * fork with later timestamps: a valid block is rejected;
--   * fork with earlier timestamps: an invalid block is accepted.
--
-- Chain: 0..101 common; A 102..108 connected (T1 confirmed in A_108, so the
-- coin height is 108 and its MTP is read at 107); fork B = headers 102..110
-- only (more work than A).  A_109 extends the active tip with T2 spending T1:0.

local types = require("lunarblock.types")
local utxo = require("lunarblock.utxo")
local consensus = require("lunarblock.consensus")
local validation = require("lunarblock.validation")
local storage_mod = require("lunarblock.storage")
local sync = require("lunarblock.sync")
local mining = require("lunarblock.mining")
local crypto = require("lunarblock.crypto")

local REGTEST = consensus.networks.regtest
local BITS = REGTEST.pow_limit_bits
local SPK = "\x51"
local NET = setmetatable({checkpoints = {}}, {__index = REGTEST})
local BASE = os.time() - 2000000
local SPACING = 600
local SEQ_TIME = 0x00400000     -- type flag: time-based, units of 512 s

local function cb_tx(height)
  return types.transaction(1,
    {types.txin(types.outpoint(types.hash256_zero(), 0xFFFFFFFF),
                string.char(1, height, 0x00), 0xFFFFFFFF)},
    {types.txout(5000000000, SPK)}, 0)
end

local function mk_block(height, prev_hash, ts, txs)
  local all = {cb_tx(height)}
  for _, t in ipairs(txs or {}) do all[#all + 1] = t end
  local hashes = {}
  for i, t in ipairs(all) do hashes[i] = validation.compute_txid(t) end
  local header = types.block_header(0x20000000, prev_hash,
    crypto.compute_merkle_root(hashes), ts, BITS, 0)
  local b = types.block(header, all)
  assert(mining.mine_block(b, 0x7FFFFFFF))
  return b
end

-- Fork B header timestamps.
local FORK_LATER = function(h) return BASE + 100000 + h * SPACING end
-- Just above each parent's MTP: MTP(B_107) ~ BASE + 99*600, far below
-- MTP(A_107) = BASE + 102*600.
local FORK_EARLIER = function(h) return BASE + 99 * SPACING + (h - 101) end

describe("BIP-68 coin MTP vs a heavier header-only fork (Core GetAncestor)", function()
  local path, db

  before_each(function()
    path = (os.getenv("TMPDIR") or "/tmp") .. "/lunarblock_vn_bip68_"
      .. os.time() .. "_" .. math.random(1e9)
    db = storage_mod.open(path)
  end)
  after_each(function()
    if db then pcall(db.close) end
    os.execute("rm -rf '" .. path .. "'")
  end)

  -- Build the chain, optionally the header-only fork, then accept A_109 whose
  -- T2 carries nSequence `seq`.  Returns ok, err.
  local function run(fork_ts, seq)
    local cs = utxo.new_chain_state(db, REGTEST)
    cs:init()
    local hashes, prev = {}, types.hash256_zero()
    local cb1_txid, t1
    for h = 0, 108 do
      local txs = {}
      if h == 108 then
        t1 = types.transaction(2,
          {types.txin(types.outpoint(cb1_txid, 0), "", 0xFFFFFFFE)},
          {types.txout(4999000000, SPK)}, 0)
        txs = {t1}
      end
      local b = mk_block(h, prev, BASE + h * SPACING, txs)
      if h == 1 then cb1_txid = validation.compute_txid(b.transactions[1]) end
      local bh = validation.compute_block_hash(b.header)
      db.put_header(bh, b.header)
      db.put_block(bh, b)
      db.put_height_index(h, bh)
      assert(cs:connect_block(b, h, bh, nil, nil, true))
      hashes[h], prev = bh, bh
    end
    assert.equal(108, cs.tip_height)

    local hc = sync.new_header_chain(NET, db)
    hc:init()
    for h = 0, 108 do assert(hc:add_mined_tip(db.get_header(hashes[h]), h)) end

    if fork_ts then
      local bprev = hashes[101]
      for h = 102, 110 do
        local hb = mk_block(h, bprev, fork_ts(h), {})
        local ok, err = hc:accept_header(hb.header, {min_pow_checked = true})
        assert(ok, "B header " .. h .. " rejected: " .. tostring(err))
        bprev = validation.compute_block_hash(hb.header)
      end
      assert.equal(110, hc.header_tip_height)
      -- The persisted index now names B at 107 (the precondition).
      assert.is_false(types.hash256_eq(db.get_hash_by_height(107), hashes[107]))
    end

    local t2 = types.transaction(2,
      {types.txin(types.outpoint(validation.compute_txid(t1), 0), "", seq)},
      {types.txout(4998000000, SPK)}, 0)
    local a109 = mk_block(109, hashes[108], BASE + 109 * SPACING, {t2})
    local bh = validation.compute_block_hash(a109.header)
    local pc, ok, err = pcall(cs.accept_block, cs, a109, 109, bh,
      {skip_scripts = true, requested = true})
    if not pc then return nil, tostring(ok) end
    return ok, err
  end

  -- Lock of 0 units: min_time = MTP(A_107) - 1 < MTP(A_108).  Core: valid.
  it("control: no fork, a 0-unit time lock is satisfied", function()
    local ok, err = run(nil, SEQ_TIME)
    assert.is_truthy(ok, tostring(err))
  end)

  it("a fork with later timestamps does not reject the valid block", function()
    local ok, err = run(FORK_LATER, SEQ_TIME)
    assert.is_truthy(ok, "rejected a block Core accepts: " .. tostring(err))
  end)

  -- Lock of 2 units (1024 s): min_time = MTP(A_107) + 1023 >= MTP(A_108)
  -- (600 s later).  Core: invalid (bad-txns-nonfinal).
  it("control: no fork, a 2-unit time lock is not satisfied", function()
    local ok, err = run(nil, SEQ_TIME + 2)
    assert.is_falsy(ok)
    assert.truthy(tostring(err):find("BIP68 sequence locks not satisfied", 1, true), tostring(err))
  end)

  it("a fork with earlier timestamps does not make the invalid block valid", function()
    local ok, err = run(FORK_EARLIER, SEQ_TIME + 2)
    assert.is_falsy(ok, "accepted a block Core rejects")
    assert.truthy(tostring(err):find("BIP68 sequence locks not satisfied", 1, true), tostring(err))
  end)
end)

describe("make_get_block_mtp keeps its storage-only form", function()
  it("without a chainstate it still answers from the height index", function()
    local f = utxo.make_get_block_mtp({
      CF = { HEIGHT_INDEX = "h" },
      get = function() return nil end,
    })
    local v, why = f(5)
    assert.is_nil(v)
    assert.truthy(tostring(why):find("no header at height 5", 1, true))
  end)
end)
