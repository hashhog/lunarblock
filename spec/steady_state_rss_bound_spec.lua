--- Steady-state mainnet tip-follow RSS / memory bound regression specs.
--
-- Covers the unbounded growth paths and GC/RocksDB pacing issues behind
-- lunarblock's steady mainnet RSS climb (+9.7%/day, DONE v2.2 cell 1b(c)):
--   1. PeerManager.known_addresses unbounded growth under sustained addr/addrv2 gossip
--   2. PeerManager.v1_only_addrs and expired banned entries never capped / swept on tick
--   3. RocksDB native heap: uncharged index/filter blocks outside LRU block cache,
--      uncapped aggregate write buffers across 12 CFs, and missing GC finalizers on
--      abandoned writebatch / iterator handles
--   4. Mempool pinning duplicate _cached_base_data / _cached_witness_data blobs
--   5. ChainState ignoring opts.dbcache when constructing CoinView
--   6. FeeEstimator.unconfirmed retaining stale entries indefinitely
--   7. RPCServer._completed_waits appending without bound
--   8. Main-loop LuaJIT GC pacing (default pause=200 allowing multi-day multi-GiB
--      dead-heap ramps between incremental cycles)

local peerman = require("lunarblock.peerman")
local peer_mod = require("lunarblock.peer")
local p2p = require("lunarblock.p2p")
local storage = require("lunarblock.storage")
local utxo = require("lunarblock.utxo")
local mempool_mod = require("lunarblock.mempool")
local validation = require("lunarblock.validation")
local serialize = require("lunarblock.serialize")
local types = require("lunarblock.types")
local fee_mod = require("lunarblock.fee")
local rpc_mod = require("lunarblock.rpc")
local main_mod = require("lunarblock.main")
local consensus = require("lunarblock.consensus")
local socket = require("socket")

local NET = {
  name = "regtest",
  magic_bytes = "\xfa\xbf\xb5\xda",
  port = 18444,
  default_port = 18444,
  dns_seeds = {},
}

local function count_keys(t)
  local n = 0
  if not t then return 0 end
  for _ in pairs(t) do n = n + 1 end
  return n
end

local function make_temp_dir(tag)
  local base = os.tmpname()
  os.remove(base)
  local dir = base .. "_" .. tag
  assert(os.execute(string.format("mkdir -p %q", dir)) == 0, "mkdir failed: " .. dir)
  return dir
end

local function rm_rf(dir)
  if dir and dir ~= "" and dir ~= "/" then
    os.execute(string.format("rm -rf %q", dir))
  end
end

local function read_rocksdb_options_text(dir)
  local p = io.popen(string.format("ls -1 %q/OPTIONS-* 2>/dev/null | sort | tail -n 1", dir))
  if not p then return nil end
  local path = p:read("*l")
  p:close()
  if not path or path == "" then return nil end
  local f = io.open(path, "r")
  if not f then return nil end
  local data = f:read("*a")
  f:close()
  return data
end

describe("steady-state tip-follow RSS and memory bounds", function()
  describe("PeerManager address and ban tables", function()
    it("bounds known_addresses under sustained addr/addrv2 gossip and retains fresh entries", function()
      local pm = peerman.new(NET, nil, {
        data_dir = "/nonexistent-rss-bound-test",
        max_known_addresses = 500,
      })

      local now = os.time()
      -- Feed 2000 distinct routable IPv4 and Torv3 addrv2 addresses across rotating peers
      -- so the per-peer addr rate-limit token bucket does not mask unbounded map growth.
      local batch_size = 50
      local total_sent = 2000
      local mono = socket.gettime()
      for b = 0, (total_sent / batch_size) - 1 do
        local peer = {
          ip = string.format("198.51.100.%d", (b % 250) + 1),
          port = 8333,
          addr_token_bucket = 1000,
          addr_token_timestamp = mono,
        }
        local addrs = {}
        for j = 1, batch_size do
          local idx = b * batch_size + j
          local a = 11 + math.floor(idx / 65025)
          local b2 = math.floor(idx / 255) % 255
          local c = (idx % 254) + 1
          addrs[#addrs + 1] = {
            timestamp = now - 5000 + idx,
            services = p2p.SERVICES.NODE_NETWORK,
            ip = string.format("%d.%d.%d.1", a, b2, c),
            port = 8333,
          }
        end
        pm:handle_addr(peer, p2p.serialize_addr(addrs))
      end

      -- Also feed distinct Torv3 addrv2 entries (which bypass addrman buckets).
      for b = 0, 19 do
        local peer = {
          ip = string.format("203.0.113.%d", b + 1),
          port = 8333,
          addr_token_bucket = 1000,
          addr_token_timestamp = mono,
        }
        local addrs = {}
        for j = 1, 50 do
          local idx = b * 50 + j
          local raw = string.format("torv3addr%023d", idx)
          addrs[#addrs + 1] = {
            timestamp = now + idx,
            services = p2p.SERVICES.NODE_NETWORK,
            network_id = p2p.NET_ID.TORV3,
            addr_bytes = raw,
            port = 8333,
          }
        end
        pm:handle_addrv2(peer, p2p.serialize_addrv2(addrs))
      end

      local final_count = pm:get_known_address_count()
      assert.is_true(final_count <= 500,
        string.format("known_addresses grew unboundedly to %d (limit 500)", final_count))
      assert.is_true(final_count > 0, "known_addresses should retain recent entries")
      local cap = peerman.MAX_KNOWN_ADDRESSES
      assert.is_number(cap)
      assert.is_true(cap > 0 and cap <= 65536, "expected a finite MAX_KNOWN_ADDRESSES cap")
    end)

    it("caps v1_only_addrs and sweeps expired v1_only_addrs and bans during maintenance", function()
      local dir = make_temp_dir("peerman_rss")
      local ok, err = pcall(function()
        local pm = peerman.new(NET, nil, {
          data_dir = dir,
          max_v1_only_addrs = 200,
        })

        local now = os.time()
        -- Simulate 600 failed BIP-324 outbound handshakes via disconnect_peer.
        for i = 1, 600 do
          local ip = string.format("198.18.%d.%d", math.floor(i / 250), (i % 250) + 1)
          local p = {
            ip = ip,
            port = 8333,
            inbound = false,
            use_v2 = true,
            v2_transport = {},
            v2_active = false,
            state = peer_mod.STATE.CONNECTING,
            bytes_recv = 0,
            bytes_sent = 0,
            nonce = i,
            disconnect = function() end,
          }
          pm:disconnect_peer(p, "v2 handshake failed")
        end
        local after_insert = count_keys(pm.v1_only_addrs)
        assert.is_true(after_insert <= 200,
          string.format("v1_only_addrs grew to %d (limit 200)", after_insert))

        -- Age all entries past V2_RETRY_AFTER and plant expired bans, then trigger
        -- the periodic maintenance sweep inside tick().
        for k in pairs(pm.v1_only_addrs) do
          pm.v1_only_addrs[k] = now - (pm.V2_RETRY_AFTER + 60)
        end
        for i = 1, 50 do
          pm.banned[string.format("198.19.0.%d", i)] = now - 10
        end
        pm._last_addrman_save = now - 1000
        pm:tick()

        assert.equals(0, count_keys(pm.v1_only_addrs),
          "expired v1_only_addrs entries were not swept by tick()")
        assert.equals(0, count_keys(pm.banned),
          "expired bans were not swept by tick()")
        assert.is_number(peerman.MAX_V1_ONLY_ADDRS)
        assert.is_true(peerman.MAX_V1_ONLY_ADDRS > 0 and peerman.MAX_V1_ONLY_ADDRS <= 16384)
      end)
      rm_rf(dir)
      if not ok then error(err, 0) end
    end)
  end)

  describe("RocksDB native memory bounds and FFI resource reclamation", function()
    it("charges index/filter blocks to LRU block cache, caps aggregate write buffers, and finalizes leaked handles", function()
      local dir = make_temp_dir("rocksdb_rss")
      local db
      local ok, err = pcall(function()
        db = storage.open(dir, 64)
        local opts_text = read_rocksdb_options_text(dir)
        assert.is_string(opts_text, "expected RocksDB OPTIONS file in datadir")

        assert.is_truthy(opts_text:match("cache_index_and_filter_blocks=true"),
          "RocksDB OPTIONS must record cache_index_and_filter_blocks=true")
        assert.is_true(db._cache_index_and_filter_blocks == true,
          "storage.open must enable cache_index_and_filter_blocks")

        local wb_total = tonumber(opts_text:match("db_write_buffer_size=(%d+)"))
        assert.is_number(wb_total)
        assert.is_true(wb_total > 0 and wb_total <= 256 * 1024 * 1024,
          "RocksDB OPTIONS db_write_buffer_size must be bounded (>0, <=256 MiB), got " .. tostring(wb_total))
        assert.is_number(db._db_write_buffer_bytes,
          "storage.open must configure aggregate db_write_buffer_size")
        assert.is_true(db._db_write_buffer_bytes > 0 and db._db_write_buffer_bytes <= 256 * 1024 * 1024,
          "db_write_buffer_bytes out of bounds: " .. tostring(db._db_write_buffer_bytes))

        -- Write some keys, then intentionally drop iterators and batches without
        -- calling .destroy() and verify GC finalizers + db.close() cleanly reclaim them.
        for i = 1, 20 do
          db.put(storage.CF.UTXO, string.format("k%035d", i), "val" .. i)
        end
        for _ = 1, 200 do
          local it = db.iterator(storage.CF.UTXO)
          it.seek_to_first()
          local b = db.batch()
          b.put(storage.CF.META, "tmp", "v")
          -- deliberately dropped without .destroy()
        end
        collectgarbage("collect")
        collectgarbage("collect")
        -- Must have all abandoned iterators reclaimed cleanly before close
        local dangling_before_close = db._open_iters and count_keys(db._open_iters) or 0
        assert.equals(0, dangling_before_close,
          "abandoned iterators were not reclaimed by GC finalizers")

        -- Exercise the incremental-GC teardown window: drop iterators without
        -- .destroy(), advance GC only incrementally (without completing
        -- finalization), keep one live iterator, and call db.close(). Because
        -- _open_iters is non-weak (storing raw uintptr_t), db.close() must
        -- destroy every pending and live iterator before rocksdb_close(), and
        -- deferred ffi.gc finalizers plus late live_it.destroy() must be safe
        -- no-ops afterwards.
        collectgarbage("stop")
        for _ = 1, 10 do
          local dropped = db.iterator(storage.CF.UTXO)
          dropped.seek_to_first()
        end
        local live_it = db.iterator(storage.CF.UTXO)
        live_it.seek_to_first()
        -- Advance incremental GC partially without completing finalization
        collectgarbage("step", 1)
        assert.is_nil(getmetatable(db._open_iters),
          "db._open_iters must be non-weak (storing raw addresses) to prevent GC atomic-phase close race")
        assert.is_true(count_keys(db._open_iters) >= 1,
          "db._open_iters must retain raw addresses of unfinalized/live iterators")
        db.close()
        assert.equals(0, count_keys(db._open_iters),
          "db.close() must destroy every remaining live/unfinalized iterator")
        collectgarbage("restart")
        -- Run deferred finalizers after rocksdb_close() and late manual destroy:
        -- neither may crash or double-free.
        collectgarbage("collect")
        collectgarbage("collect")
        live_it.destroy()
        assert.is_nil(live_it._it)
      end)
      collectgarbage("restart")
      if db and db._db ~= nil then pcall(db.close) end
      rm_rf(dir)
      if not ok then error(err, 0) end
    end)
  end)

  describe("Mempool, CoinView, FeeEstimator, and RPC bounds", function()
    it("strips duplicate _cached_base_data and _cached_witness_data on mempool_entry creation", function()
      local prev = types.hash256(string.rep("\x11", 32))
      local tx = types.transaction(
        2,
        { types.txin(types.outpoint(prev, 0), "", 0xfffffffd, { string.rep("s", 72), string.rep("p", 33) }) },
        { types.txout(50000, "\x00\x14" .. string.rep("a", 20)) },
        0
      )
      -- Populate cached serialization blobs as block/reorg decoding does.
      tx._cached_base_data = serialize.serialize_transaction(tx, false)
      tx._cached_witness_data = serialize.serialize_transaction(tx, true)
      local txid = validation.compute_txid(tx)
      local entry = mempool_mod.mempool_entry(tx, txid, 1000, 141, 100, 1700000000)

      assert.is_nil(entry.tx._cached_base_data,
        "mempool entry must not pin duplicate _cached_base_data")
      assert.is_nil(entry.tx._cached_witness_data,
        "mempool entry must not pin duplicate _cached_witness_data")
      assert.is_not_nil(entry.tx._cached_txid)
      assert.is_not_nil(entry.tx._cached_wtxid)
    end)

    it("forwards opts.dbcache from utxo.new_chain_state into CoinView.max_cache_bytes", function()
      local db = storage.new_memory_storage()
      local cs = utxo.new_chain_state(db, consensus.networks.regtest, { dbcache = 64 })
      assert.equals(64 * 1024 * 1024, cs.coin_view.max_cache_bytes)
    end)

    it("prunes stale unconfirmed entries from FeeEstimator on_block", function()
      local fe = fee_mod.new(144)
      for i = 1, 1000 do
        fe:track_tx(string.format("%064x", i), 5.0, 100)
      end
      -- Add one fresh entry near the later height that must survive pruning.
      local later_height = 100 + fe.max_target * 16 + 10
      fe:track_tx(string.rep("f", 64), 10.0, later_height - 5)

      fe:on_block(later_height)
      assert.equals(1, count_keys(fe.unconfirmed),
        "FeeEstimator:on_block must prune stale unconfirmed entries while keeping recent ones")
      assert.is_not_nil(fe.unconfirmed[string.rep("f", 64)])
    end)

    it("bounds RPCServer._completed_waits across repeated deferred wait completions", function()
      local server = rpc_mod.new({
        rpcport = 0,
        rpcuser = "u",
        rpcpassword = "p",
        network = consensus.networks.regtest,
      })
      server._deferred_waits = {}
      for i = 1, 300 do
        server._deferred_waits[#server._deferred_waits + 1] = {
          tip = function() return string.format("%064x", i), i end,
          predicate = function() return true end,
          deadline = socket.gettime() + 60,
          id = i,
        }
        server:drain_deferred_waits()
      end
      assert.is_true(#server._completed_waits <= 64,
        string.format("_completed_waits grew unboundedly to %d", #server._completed_waits))
    end)
  end)

  describe("Main-loop incremental GC pacing", function()
    it("exposes and configures bounded incremental GC pause/stepmul (below LuaJIT default 200)", function()
      assert.is_function(main_mod.configure_gc,
        "main.lua must expose configure_gc() to tune incremental LuaJIT GC pacing")
      assert.is_number(main_mod.GC_PAUSE)
      assert.is_number(main_mod.GC_STEPMUL)
      assert.is_true(main_mod.GC_PAUSE >= 105 and main_mod.GC_PAUSE <= 130,
        "GC_PAUSE should be tightened well below LuaJIT default 200, got " .. tostring(main_mod.GC_PAUSE))
      assert.is_true(main_mod.GC_STEPMUL >= 250,
        "GC_STEPMUL should be >= 250 to pace steady-state allocations, got " .. tostring(main_mod.GC_STEPMUL))

      local prev_pause = collectgarbage("setpause", 200)
      local prev_stepmul = collectgarbage("setstepmul", 200)
      local ok, err = pcall(function()
        main_mod.configure_gc()
        -- Verify the runtime GC settings actually took effect (setpause returns previous value).
        local applied_pause = collectgarbage("setpause", main_mod.GC_PAUSE)
        local applied_stepmul = collectgarbage("setstepmul", main_mod.GC_STEPMUL)
        assert.equals(main_mod.GC_PAUSE, applied_pause)
        assert.equals(main_mod.GC_STEPMUL, applied_stepmul)
      end)
      collectgarbage("setpause", prev_pause)
      collectgarbage("setstepmul", prev_stepmul)
      if not ok then error(err, 0) end
    end)

    it("keeps steady-state simulated tip-follow heap flat over 4000 steady-state cycles without full GC", function()
      local prev_pause = collectgarbage("setpause", 200)
      local prev_stepmul = collectgarbage("setstepmul", 200)
      local ok, err = pcall(function()
        if main_mod.configure_gc then
          main_mod.configure_gc()
        end
        local pm = peerman.new(NET, nil, {
          data_dir = "/nonexistent-rss-sim",
          max_known_addresses = 500,
          max_v1_only_addrs = 200,
        })
        local fe = fee_mod.new(10)  -- max_age = 160 blocks so steady state is reached in warmup
        local mono = socket.gettime()

        local function run_cycles(from_i, to_i)
          local now = os.time()
          local peak_kb = 0
          for i = from_i, to_i do
            -- Overlay addrv2 gossip churn (bypasses fixed addrman buckets; hits known_addresses directly)
            local peer = {
              ip = string.format("198.51.100.%d", (i % 200) + 1),
              port = 8333,
              addr_token_bucket = 1000,
              addr_token_timestamp = mono,
            }
            pm:handle_addrv2(peer, p2p.serialize_addrv2({
              { timestamp = now + i, services = p2p.SERVICES.NODE_NETWORK,
                network_id = p2p.NET_ID.TORV3,
                addr_bytes = string.format("rsssim%026d", i), port = 8333 },
            }))
            -- Tx/fee tracking churn (including stale unconfirmed entries)
            fe:track_tx(string.format("%064x", i), 2.0, i)
            if i % 25 == 0 then
              fe:on_block(i)
              local kb = collectgarbage("count")
              if kb > peak_kb then peak_kb = kb end
            end
            -- Transient block-sized allocation garbage (simulating block decode/relay)
            local _ = string.rep("x", 8192) .. tostring(i)
          end
          local final_kb = collectgarbage("count")
          if final_kb > peak_kb then peak_kb = final_kb end
          return peak_kb
        end

        -- Warm up past all caps (500 known_addresses, 160 fee blocks), then compare
        -- phase-independent window peaks across two consecutive 2000-cycle windows
        -- (4000 steady-state cycles total) with NO stop-the-world collectgarbage("collect").
        run_cycles(1, 1000)
        local peak_w1 = run_cycles(1001, 3000)
        local peak_w2 = run_cycles(3001, 5000)

        -- Under bounded tables + tightened incremental GC, the sawtooth ceiling stays
        -- flat between consecutive steady-state windows (no linear climb).
        local growth_ratio = (peak_w2 - peak_w1) / math.max(peak_w1, 1024)
        assert.is_true(growth_ratio < 0.15,
          string.format("steady-state Lua heap window peak grew %.1f%% (w1_peak=%.1f KB, w2_peak=%.1f KB)",
            growth_ratio * 100, peak_w1, peak_w2))
        assert.is_true(pm:get_known_address_count() <= 500)
        assert.is_true(count_keys(fe.unconfirmed) <= 200)
      end)
      collectgarbage("setpause", prev_pause)
      collectgarbage("setstepmul", prev_stepmul)
      if not ok then error(err, 0) end
    end)
  end)
end)
