-- spec/verify_neon_generateblock_failed_connect_spec.lua
--
-- A rejected generateblock must leave the UTXO set as it found it (item
-- verify-neon-lunarblock-findings, Neon finding 17).
--
-- Core v31.1 rpc/mining.cpp generateBlock: TestBlockValidity on a throwaway
-- CCoinsViewCache before ProcessNewBlock; a failure throws
-- "TestBlockValidity failed: ..." and changes no chainstate.
--
-- lunarblock master (076d240): connect_block spends and adds coins tx by tx;
-- when a later tx fails (here bad-txns-in-belowout) the earlier tx's spend
-- and outputs stay dirty in coin_view.  submitblock and the P2P path call
-- coin_view:discard_dirty() on failure; generateblock and generatetoaddress
-- did not.  The next valid spend of the coin was rejected as missing, and the
-- next successful block's flush persisted the phantom spend and output.

local types = require("lunarblock.types")
local utxo = require("lunarblock.utxo")
local consensus = require("lunarblock.consensus")
local validation = require("lunarblock.validation")
local storage_mod = require("lunarblock.storage")
local mining = require("lunarblock.mining")
local mempool_mod = require("lunarblock.mempool")
local rpc_mod = require("lunarblock.rpc")
local serialize = require("lunarblock.serialize")
local crypto = require("lunarblock.crypto")
local cjson = require("cjson")

local REGTEST = consensus.networks.regtest
local BITS = REGTEST.pow_limit_bits
local SPK = "\x51"
local BASE = os.time() - 200000
local ADDR = "bcrt1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqdku202"

local function cb_tx(height)
  return types.transaction(1,
    {types.txin(types.outpoint(types.hash256_zero(), 0xFFFFFFFF),
                string.char(1, height, 0x00), 0xFFFFFFFF)},
    {types.txout(5000000000, SPK)}, 0)
end

local function mk_block(height, prev_hash, ts)
  local all = {cb_tx(height)}
  local header = types.block_header(0x20000000, prev_hash,
    crypto.compute_merkle_root({validation.compute_txid(all[1])}), ts, BITS, 0)
  local b = types.block(header, all)
  assert(mining.mine_block(b, 0x7FFFFFFF))
  return b
end

local function hx(t)
  return rpc_mod.hex_encode(serialize.serialize_transaction(t, true))
end

describe("a rejected generateblock leaves no UTXO mutations (Core TestBlockValidity)", function()
  local path, db, cs, server, cbid, t1, t2

  local function call(m, p)
    local body = server:handle_request(cjson.encode({method = m, params = p, id = 1}))
    assert(type(body) == "string", "handle_request returned " .. tostring(body))
    return cjson.decode(body)
  end
  local function failed(resp) return resp.error ~= nil and resp.error ~= cjson.null end
  local function msg(resp) return failed(resp) and tostring(resp.error.message) or "" end

  before_each(function()
    path = (os.getenv("TMPDIR") or "/tmp") .. "/lunarblock_vn_genfail_"
      .. os.time() .. "_" .. math.random(1e9)
    db = storage_mod.open(path)
    cs = utxo.new_chain_state(db, REGTEST)
    cs:init()
    local prev = types.hash256_zero()
    cbid = {}
    for h = 0, 101 do
      local b = mk_block(h, prev, BASE + h * 10)
      cbid[h] = validation.compute_txid(b.transactions[1])
      local bh = validation.compute_block_hash(b.header)
      db.put_header(bh, b.header); db.put_block(bh, b); db.put_height_index(h, bh)
      assert(cs:connect_block(b, h, bh, nil, nil, true))
      prev = bh
    end
    server = rpc_mod.new({network = REGTEST, chain_state = cs, storage = db,
                          mempool = mempool_mod.new(cs), mining = mining})
    -- T1: valid spend of cb1 (OP_TRUE).  T2: spends cb2 and creates value.
    t1 = types.transaction(1,
      {types.txin(types.outpoint(cbid[1], 0), "", 0xFFFFFFFE)},
      {types.txout(4999000000, SPK)}, 0)
    t2 = types.transaction(1,
      {types.txin(types.outpoint(cbid[2], 0), "", 0xFFFFFFFE)},
      {types.txout(9000000000, SPK)}, 0)
    local resp = call("generateblock", {ADDR, {hx(t1), hx(t2)}})
    assert(failed(resp), "generateblock [T1, T2] should fail")
    assert.equal(101, cs.tip_height)
  end)

  after_each(function()
    if db then pcall(db.close) end
    os.execute("rm -rf '" .. path .. "'")
  end)

  it("the coin T1 spent is still unspent and T1's output does not exist", function()
    assert.is_not_nil(cs.coin_view:get(cbid[1], 0), "cb1 spent by a rejected block")
    assert.is_nil(cs.coin_view:get(validation.compute_txid(t1), 0),
      "T1:0 from a rejected block is in coin_view")
  end)

  it("a valid generateblock spending the same coin then succeeds", function()
    local resp = call("generateblock", {ADDR, {hx(t1)}})
    assert.is_false(failed(resp), "valid spend rejected: " .. msg(resp))
    assert.equal(102, cs.tip_height)
  end)

  it("nothing from the rejected block reaches disk after the next block", function()
    local r2 = call("generatetoaddress", {1, ADDR})
    assert.is_false(failed(r2), msg(r2))
    assert.equal(102, cs.tip_height)
    db.close(); db = storage_mod.open(path)
    local cs2 = utxo.new_chain_state(db, REGTEST)
    cs2:init()
    assert.is_not_nil(cs2.coin_view:get(cbid[1], 0), "cb1 spend was persisted")
    assert.is_nil(cs2.coin_view:get(validation.compute_txid(t1), 0),
      "phantom T1:0 was persisted")
  end)

  it("the same rejected call again fails for its own reason, not BIP30", function()
    local resp = call("generateblock", {ADDR, {hx(t1), hx(t2)}})
    assert.is_true(failed(resp))
    assert.truthy(msg(resp):find("bad-txns-in-belowout", 1, true), msg(resp))
  end)
end)
