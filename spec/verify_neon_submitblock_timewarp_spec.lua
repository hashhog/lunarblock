-- spec/verify_neon_submitblock_timewarp_spec.lua
--
-- BIP-94 time-timewarp-attack on the tip-extending submitblock path (item
-- verify-neon-lunarblock-findings, Neon finding 13).
--
-- Core v31.1 ContextualCheckBlockHeader (validation.cpp): when
-- consensusParams.enforce_BIP94 (testnet4; regtest only with -test=bip94),
-- a block at nHeight % 2016 == 0 whose nTime < pprev->nTime - MAX_TIMEWARP
-- (600) is invalid, "time-timewarp-attack".  Every block goes through it,
-- submitblock included (ProcessNewBlock -> AcceptBlock -> AcceptBlockHeader).
--
-- lunarblock master (076d240) checked it on the P2P header path
-- (HeaderChain:accept_header) and the side-branch submitblock path, but the
-- tip-extending submitblock arm checked only time-too-old before
-- accept_block, so it connected a timewarp block Core rejects.
--
-- The network is regtest with enforce_bip94 = true: Core's -regtest
-- -test=bip94, the same code path testnet4 runs with real difficulty.

local ffi = require("ffi")
local types = require("lunarblock.types")
local utxo = require("lunarblock.utxo")
local fault = require("lunarblock.fault")
local consensus = require("lunarblock.consensus")
local validation = require("lunarblock.validation")
local script = require("lunarblock.script")
local crypto = require("lunarblock.crypto")
local mining = require("lunarblock.mining")
local storage_mod = require("lunarblock.storage")
local sync = require("lunarblock.sync")
local serialize = require("lunarblock.serialize")
local rpc_mod = require("lunarblock.rpc")
local cjson = require("cjson")

-- Connecting 2016 blocks into a fresh RocksDB instance (default max_open_files
-- = -1) opens hundreds of SST handles while earlier specs in the same busted
-- process may still have un-GC'd RocksDB handles. Under the default 1024 soft
-- FD ceiling (systemd / bwrap), RocksDB hits EMFILE ("Too many open files"),
-- latches the process-wide fault latch (src/utxo.lua), and cascades across
-- subsequent specs. Raise RLIMIT_NOFILE soft ceiling up to 65536 (clamped to
-- rlim_max) on Linux x86_64 before opening any RocksDB handle.
local MIN_NOFILE = 65536
local RLIMIT_NOFILE = 7

local function get_nofile_rlimit()
  if ffi.os ~= "Linux" or ffi.arch ~= "x64" then return nil end
  local ok, cur, max = pcall(function()
    pcall(ffi.cdef, [[
      struct rlimit { unsigned long rlim_cur; unsigned long rlim_max; };
      int getrlimit(int resource, struct rlimit *rlim);
      int setrlimit(int resource, const struct rlimit *rlim);
    ]])
    local rl = ffi.new("struct rlimit")
    if ffi.C.getrlimit(RLIMIT_NOFILE, rl) ~= 0 then return nil end
    return tonumber(rl.rlim_cur), tonumber(rl.rlim_max)
  end)
  if not ok then return nil end
  return cur, max
end

local function ensure_nofile_limit(target)
  if ffi.os ~= "Linux" or ffi.arch ~= "x64" then return end
  pcall(function()
    pcall(ffi.cdef, [[
      struct rlimit { unsigned long rlim_cur; unsigned long rlim_max; };
      int getrlimit(int resource, struct rlimit *rlim);
      int setrlimit(int resource, const struct rlimit *rlim);
    ]])
    local rl = ffi.new("struct rlimit")
    if ffi.C.getrlimit(RLIMIT_NOFILE, rl) ~= 0 then return end
    local target_u = ffi.cast("unsigned long", target)
    if rl.rlim_cur < target_u and rl.rlim_max > rl.rlim_cur then
      -- Preserve rl.rlim_max verbatim (avoiding double precision loss on RLIM_INFINITY).
      rl.rlim_cur = (rl.rlim_max < target_u) and rl.rlim_max or target_u
      ffi.C.setrlimit(RLIMIT_NOFILE, rl)
    end
  end)
end

ensure_nofile_limit(MIN_NOFILE)

local SPK = script.make_p2pkh_script(string.rep("\x42", 20))
local N = consensus.DIFFICULTY_ADJUSTMENT_INTERVAL   -- 2016
local BASE = os.time() - (N + 50) * 600

local function subsidy(h) return math.floor(5000000000 / (2 ^ math.floor(h / 150))) end

local function net_with_bip94(on)
  local net = {}
  for k, v in pairs(consensus.networks.regtest) do net[k] = v end
  net.enforce_bip94 = on
  return net
end

local function simple_block(net, h, prev, ts)
  local cb = types.transaction(1,
    {types.txin(types.outpoint(types.hash256_zero(), 0xFFFFFFFF),
                string.char(2, h % 256, math.floor(h / 256) % 256), 0xFFFFFFFF)},
    {types.txout(subsidy(h), SPK)}, 0)
  local merkle = crypto.compute_merkle_root({validation.compute_txid(cb)})
  return types.block(types.block_header(0x20000000, prev, merkle, ts, net.pow_limit_bits, 0), {cb})
end

local function mined_block(net, h, prev, ts)
  local wr = crypto.compute_merkle_root({types.hash256_zero()})
  local commitment = crypto.hash256(wr.bytes .. string.rep("\0", 32))
  local cb = mining.create_coinbase_tx(h, subsidy(h), "/tw/", commitment, SPK)
  local merkle = crypto.compute_merkle_root({validation.compute_txid(cb)})
  local blk = types.block(types.block_header(0x20000000, prev, merkle, ts, net.pow_limit_bits, 0), {cb})
  assert(mining.mine_block(blk, 0x7FFFFFFF))
  return blk
end

-- A chain of heights 0..N-1 (the tip is the last block of a retarget period;
-- the next block, height N, is the first of the next period).  Connecting
-- 2016 blocks takes minutes, so the chain is built once into a template
-- datadir and every test gets its own copy: no test depends on another's
-- verdict.  enforce_bip94 changes no block of the template (regtest does not
-- retarget), so both networks below share it.
local TEMPLATE = nil
local function template()
  if TEMPLATE then return TEMPLATE end
  -- Release any un-GC'd RocksDB handles from earlier specs before opening
  -- a 2016-block DB.
  collectgarbage("collect")
  collectgarbage("collect")
  local net = net_with_bip94(false)
  local t = { path = (os.getenv("TMPDIR") or "/tmp") .. "/lunarblock_vn_timewarp_tpl_"
    .. os.time() .. "_" .. math.random(1e9), hashes = {} }
  local db = nil
  local ok, err = pcall(function()
    db = storage_mod.open(t.path)
    local cs = utxo.new_chain_state(db, net)
    cs:init()
    local prev = types.hash256_zero()
    for h = 0, N - 1 do
      local b = simple_block(net, h, prev, BASE + h * 600)
      local bh = validation.compute_block_hash(b.header)
      db.put_header(bh, b.header); db.put_block(bh, b); db.put_height_index(h, bh)
      assert(cs:connect_block(b, h, bh, nil, nil, true))
      t.hashes[h] = bh; prev = bh
    end
    db.close()
    db = nil
    t.prev_hash, t.prev_ts = prev, BASE + (N - 1) * 600
  end)
  if not ok then
    if db then pcall(db.close) end
    os.execute("rm -rf '" .. t.path .. "'")
    error(err, 0)
  end
  TEMPLATE = t
  return t
end

local function close(f)
  if f and f.db then pcall(f.db.close) end
  if f and f.path then os.execute("rm -rf '" .. f.path .. "'") end
  collectgarbage("collect")
  collectgarbage("collect")
end

local function fixture(net)
  local t = template()
  local f = {}
  f.path = (os.getenv("TMPDIR") or "/tmp") .. "/lunarblock_vn_timewarp_"
    .. os.time() .. "_" .. math.random(1e9)
  local ok, err = pcall(function()
    assert(os.execute("cp -r '" .. t.path .. "' '" .. f.path .. "'"))
    f.db = storage_mod.open(f.path)
    f.cs = utxo.new_chain_state(f.db, net)
    f.cs:init()
    assert.equal(N - 1, f.cs.tip_height)
    f.hc = sync.new_header_chain(net, f.db)
    f.hc:init()
    local g = f.db.get_header(t.hashes[0])
    f.hc.headers[types.hash256_hex(t.hashes[0])] =
      {header = g, height = 0, total_work = f.hc:work_for_bits(g.bits)}
    f.hc.height_to_hash[0] = types.hash256_hex(t.hashes[0])
    for h = 1, N - 1 do assert(f.hc:add_mined_tip(f.db.get_header(t.hashes[h]), h)) end
    f.prev_hash, f.prev_ts = t.prev_hash, t.prev_ts
    f.rpc = rpc_mod.new({rpcport = 0, network = net, chain_state = f.cs,
                         storage = f.db, header_chain = f.hc})
    f.submit = function(blk)
      return f.rpc.methods["submitblock"](f.rpc,
        {mining.hex_encode(serialize.serialize_block(blk))})
    end
  end)
  if not ok then
    close(f)
    error(err, 0)
  end
  return f
end

describe("BIP94 timewarp on tip-extending submitblock (enforce_bip94 on)", function()
  local NET = net_with_bip94(true)
  local f
  -- A fresh 2016-block chain per test: no test depends on another's verdict.
  before_each(function() f = fixture(NET) end)
  after_each(function() close(f) end)

  -- prev - 1200 is above the MTP (prev - 3000), so not time-too-old, but
  -- below prev - MAX_TIMEWARP (600).
  it("control: the P2P header path rejects the header with time-timewarp-attack", function()
    local blk = mined_block(NET, N, f.prev_hash, f.prev_ts - 1200)
    local ok, err = f.hc:accept_header(blk.header)
    assert.is_false(ok)
    assert.equal("time-timewarp-attack", err)
  end)

  it("submitblock rejects a retarget-height block 1200 s before its parent", function()
    local blk = mined_block(NET, N, f.prev_hash, f.prev_ts - 1200)
    local res = f.submit(blk)
    assert.equal("time-timewarp-attack", res)
    assert.equal(N - 1, f.cs.tip_height)
  end)

  it("submitblock rejects it at 601 s before its parent (one past the limit)", function()
    local blk = mined_block(NET, N, f.prev_hash, f.prev_ts - 601)
    assert.equal("time-timewarp-attack", f.submit(blk))
    assert.equal(N - 1, f.cs.tip_height)
  end)

  it("control: accepts the block at exactly 600 s before its parent", function()
    local blk = mined_block(NET, N, f.prev_hash, f.prev_ts - 600)
    assert.equal(cjson.null, f.submit(blk))
    assert.equal(N, f.cs.tip_height)
  end)

  it("control: a non-retarget height is not timewarp-checked", function()
    local first = mined_block(NET, N, f.prev_hash, f.prev_ts - 600)
    assert.equal(cjson.null, f.submit(first))
    -- height N + 1, 1200 s before its parent (> MAX_TIMEWARP = 600 s), still
    -- 600 s above MTP (prev - 2400): exercises the height % 2016 == 0 guard.
    local blk = mined_block(NET, N + 1, f.cs.tip_hash, f.prev_ts - 600 - 1200)
    assert.equal(cjson.null, f.submit(blk))
    assert.equal(N + 1, f.cs.tip_height)
  end)
end)

describe("BIP94 timewarp on tip-extending submitblock (enforce_bip94 off)", function()
  local NET = net_with_bip94(false)
  local f
  setup(function() f = fixture(NET) end)
  teardown(function()
    close(f)
    if TEMPLATE then
      os.execute("rm -rf '" .. TEMPLATE.path .. "'")
      TEMPLATE = nil
    end
  end)

  it("control: plain regtest (no -test=bip94) accepts the same block, like Core", function()
    local blk = mined_block(NET, N, f.prev_hash, f.prev_ts - 1200)
    assert.equal(cjson.null, f.submit(blk))
    assert.equal(N, f.cs.tip_height)
  end)
end)

describe("BIP94 timewarp suite FD hygiene and fault latch", function()
  it("raises soft RLIMIT_NOFILE on Linux and leaves fault latch clear after running", function()
    if ffi.os == "Linux" and ffi.arch == "x64" then
      local cur, max = get_nofile_rlimit()
      assert.is_number(cur)
      assert.is_number(max)
      if max >= MIN_NOFILE then
        assert.is_true(cur >= MIN_NOFILE,
          string.format("expected soft RLIMIT_NOFILE >= %d, got %d (max %d)",
            MIN_NOFILE, cur, max))
      else
        assert.equal(max, cur)
      end
    end
    assert.is_false(fault.is_latched(),
      "process-wide fault latch must remain clear: " .. tostring(fault.reason()))
  end)
end)
