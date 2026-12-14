local ffi = require("ffi")
local types = require("lunarblock.types")
local serialize = require("lunarblock.serialize")
local crypto = require("lunarblock.crypto")
local consensus = require("lunarblock.consensus")
local validation = require("lunarblock.validation")
local script = require("lunarblock.script")
local fault = require("lunarblock.fault")
local storage_mod = require("lunarblock.storage")
local perf = require("lunarblock.perf")
local sig_cache = require("lunarblock.sig_cache")
local mining = require("lunarblock.mining")
local blockfilter = require("lunarblock.blockfilter")
local prune_mod = require("lunarblock.prune")
local bit = require("bit")
local chaintips_mod = require("lunarblock.chaintips")
local band, bor, rshift, lshift = bit.band, bit.bor, bit.rshift, bit.lshift
-- MIN_BLOCKS_TO_KEEP: reused from prune_mod (= 288).  Blocks this far ahead
-- of the active tip are not stored when the block was not explicitly requested
-- (fTooFarAhead gate, Core validation.cpp:4325).
local MIN_BLOCKS_TO_KEEP = prune_mod.MIN_BLOCKS_TO_KEEP
local M = {}

-- [CB-PROF] wall-clock breakdown of connect_block, OFF unless
-- LUNARBLOCK_CB_PROFILE=1.  Measurement only: every timed region runs the
-- same code whether the flag is on or off.  Emitted every PROF.every blocks.
local PROF_ON = os.getenv("LUNARBLOCK_CB_PROFILE") == "1"
local PROF = {
  every = tonumber(os.getenv("LUNARBLOCK_CB_PROFILE_EVERY") or "") or 100,
}
local function prof_reset()
  PROF.n = 0
  PROF.t = {}
  PROF.c = {}
end
prof_reset()
local function prof_add(k, dt, cnt)
  PROF.t[k] = (PROF.t[k] or 0) + dt
  PROF.c[k] = (PROF.c[k] or 0) + (cnt or 1)
end
M._PROF_ON = PROF_ON
M._prof_add = prof_add

-- Threads for connect_block's parallel coin prefetch (CoinView:prefetch).
-- 0 disables it (serial reads, the pre-2026-09-24 behaviour).
local PREFETCH_THREADS = tonumber(os.getenv("LUNARBLOCK_PREFETCH_THREADS") or "") or 16
function M.set_prefetch_threads(n) PREFETCH_THREADS = n end

-- BIP-68 applies only when version >= 2. Core stores version as uint32_t and
-- compares it UNSIGNED (fEnforceBIP68 = tx.version >= 2, tx_verify.cpp:51), so a
-- high-bit version (e.g. 0x80000002) STILL enforces BIP-68. lunarblock reads the
-- version via read_i32le (signed), so a signed >= 2 would treat 0x80000002 as a
-- negative number (< 2) and SKIP enforcement, false-accepting a tx with an unmet
-- relative timelock (a chain split). Reinterpret as unsigned 32-bit (% 2^32) before
-- comparing -- the same unsigned semantics the OP_CSV path already uses.
local function bip68_version_active(version)
  return (version % 4294967296) >= 2
end
M.bip68_version_active = bip68_version_active

--------------------------------------------------------------------------------
-- BIP-30: duplicate-coinbase prevention
--------------------------------------------------------------------------------
-- Per Core validation.cpp:6189 IsBIP30Repeat, two mainnet blocks
-- INTENTIONALLY duplicate an earlier coinbase txid; BIP-30 enforcement
-- must skip these (otherwise our chain replays the historical
-- duplicate and bails). Both pre-date BIP-34 activation.
--
-- Hashes are big-endian display (uint256.ToString) — we reverse them
-- to internal little-endian on lookup. types.hash256_from_hex does
-- exactly that, so we can just call it.
--
-- For all OTHER blocks, BIP-30 enforcement depends on height:
--   1. If the block is one of the two BIP-30 repeat blocks (91842, 91880) →
--      exempt (IsBIP30Repeat).
--   2. If BIP-34 is active at the canonical height/hash for this chain,
--      AND the block height is < BIP34_IMPLIES_BIP30_LIMIT (1,983,702) →
--      skip BIP-30 (BIP-34's height-in-coinbase makes txids unique so
--      duplicate coinbases are impossible).
--   3. Otherwise (pre-BIP34 or height >= 1,983,702) → enforce BIP-30.
--
-- Reference: Bitcoin Core validation.cpp:2402-2476.
-- W79: added BIP34-bypass optimization and BIP34_IMPLIES_BIP30_LIMIT constant.
local BIP30_EXEMPT_MAINNET = {
  -- height -> big-endian display hash (uint256.ToString format)
  -- These are the IsBIP30Repeat blocks: h=91842 and h=91880 which duplicate
  -- their predecessors at h=91722 and h=91812 (IsBIP30Unspendable).
  [91842] = "00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec",
  [91880] = "00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721",
}

-- Above this height, BIP-34's coinbase-uniqueness guarantee breaks down
-- because pre-BIP-34 coinbases with indicated heights at this level can
-- collide. BIP-30 must always be enforced at or above this height, even
-- post-BIP-34. Per Core validation.cpp:2430.
local BIP34_IMPLIES_BIP30_LIMIT = 1983702

-- Returns true iff the (network, height, block_hash) triple matches one
-- of the historical BIP-30 exemption blocks (IsBIP30Repeat).
-- Network-aware so testnet/regtest don't inherit the mainnet exemption.
local function is_bip30_exempt(network_name, height, block_hash)
  if network_name ~= "mainnet" then return false end
  local exempt_hex = BIP30_EXEMPT_MAINNET[height]
  if not exempt_hex then return false end
  local expect = types.hash256_from_hex(exempt_hex)
  return block_hash and types.hash256_eq(block_hash, expect)
end
M.is_bip30_exempt = is_bip30_exempt

-- IsBIP30Unspendable: the two predecessor blocks at h=91722 and h=91812
-- whose coinbase outputs were later duplicated by h=91842 and h=91880.
-- During DISCONNECT of h=91722 or h=91812, the UTXO for the original
-- coinbase no longer exists (it was overwritten by the duplicate-coinbase
-- connect) so the output-mismatch check must be suppressed.
-- Reference: Bitcoin Core validation.cpp:2201-2202.
local BIP30_UNSPENDABLE_MAINNET = {
  -- height -> big-endian display hash (IsBIP30Unspendable blocks)
  [91722] = "00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e",
  [91812] = "00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f",
}

-- Returns true iff (network, height, block_hash) is one of the two
-- IsBIP30Unspendable blocks — the disconnect-time BIP-30 exception.
-- Different set from is_bip30_exempt (which is for CONNECT time).
local function is_bip30_unspendable(network_name, height, block_hash)
  if network_name ~= "mainnet" then return false end
  local hex = BIP30_UNSPENDABLE_MAINNET[height]
  if not hex then return false end
  local expect = types.hash256_from_hex(hex)
  return block_hash and types.hash256_eq(block_hash, expect)
end
M.is_bip30_unspendable = is_bip30_unspendable

-- IsUnspendable: mirrors CScript::IsUnspendable() in script.h:563-566.
-- A script is provably unspendable iff:
--   (a) it starts with OP_RETURN (0x6a), OR
--   (b) it is longer than MAX_SCRIPT_SIZE (10000 bytes).
-- Used by disconnect_block to skip outputs that were never added to the
-- UTXO set during connect_block.
-- Reference: bitcoin-core/src/script/script.h:563-566.
local function is_unspendable(script_pubkey)
  local len = #script_pubkey
  if len == 0 then return false end
  if script_pubkey:byte(1) == 0x6a then return true end  -- OP_RETURN
  if len > M.MAX_SCRIPT_SIZE then return true end
  return false
end
M.is_unspendable = is_unspendable

-- AccessByTxid: scan outputs 0..MAX_OUTPUTS_PER_BLOCK-1 for a non-spent
-- coin belonging to `txid`.  Used by apply_tx_in_undo when undo.nHeight==0
-- (older undo records omitted height/coinbase data for non-last spends).
-- Reference: bitcoin-core/src/coins.cpp:386-395.
local MAX_OUTPUTS_PER_BLOCK = 125000  -- 4000000 / (4 * ~8 bytes) rounded up
local function access_by_txid(coin_view, txid)
  for n = 0, MAX_OUTPUTS_PER_BLOCK - 1 do
    local coin = coin_view:get(txid, n)
    if coin then return coin end
  end
  return nil
end
M.access_by_txid = access_by_txid

-- DisconnectBlock / ApplyTxInUndo tri-state result codes.
-- Mirrors Bitcoin Core validation.h:451-455.
-- DISCONNECT_OK      : all good
-- DISCONNECT_UNCLEAN : rolled back, but UTXO set was inconsistent with block
--                      (mismatched vouts, overwriting an unspent coin, etc.)
-- DISCONNECT_FAILED  : something else went wrong — caller MUST abort the reorg
M.DISCONNECT_OK      = "ok"
M.DISCONNECT_UNCLEAN = "unclean"
M.DISCONNECT_FAILED  = "failed"

-- ApplyTxInUndo: standalone helper mirroring Core validation.cpp:2149-2175.
-- Restores a single Coin to the UTXO view using one undo record.
--
-- Gate breakdown:
--   1. view.HaveCoin(out) → fClean=false  (overwriting unspent coin)
--   2. if undo.height == 0 → AccessByTxid sibling recovery; FAILED if none
--   3. AddCoin(out, undo, !fClean)         (Core: possible_overwrite = !fClean)
--   4. return DISCONNECT_OK / UNCLEAN / FAILED
--
-- @param coin_view CoinView
-- @param undo table: utxo_entry to restore (mutated in place when height==0)
-- @param prev_out_hash hash256: txid of the outpoint being restored
-- @param prev_out_index number: vout index
-- @return string: M.DISCONNECT_OK / M.DISCONNECT_UNCLEAN / M.DISCONNECT_FAILED
function M.apply_tx_in_undo(coin_view, undo, prev_out_hash, prev_out_index)
  local fClean = true

  -- Gate 1: HaveCoin → overwriting unspent coin (Core:2153).
  if coin_view:have(prev_out_hash, prev_out_index) then
    fClean = false
  end

  -- Gate 2: missing-metadata sibling recovery (Core:2155-2165).
  if undo.height == 0 then
    local alternate = access_by_txid(coin_view, prev_out_hash)
    if alternate then
      undo.height = alternate.height
      undo.is_coinbase = alternate.is_coinbase
    else
      return M.DISCONNECT_FAILED
    end
  end

  -- Gate 3: AddCoin (Core:2172).
  -- Lunarblock's CoinView:add does not yet take a possible_overwrite flag;
  -- the existing logic computes mark_fresh from cache state, which under
  -- the "unspent coin already in parent view" case yields the same effective
  -- behavior provided the parent coin was previously read into cache.  We
  -- pre-fetch via :get to guarantee that condition before the :add call so
  -- the FRESH suppression matches Core's possible_overwrite=true semantics.
  if not fClean then
    coin_view:get(prev_out_hash, prev_out_index)  -- materialize into cache
  end
  coin_view:add(prev_out_hash, prev_out_index, undo)

  if fClean then return M.DISCONNECT_OK end
  return M.DISCONNECT_UNCLEAN
end

-- Returns true if BIP-30 enforcement can be skipped because BIP-34 activated
-- at the canonical height/hash for this network (making coinbase txids unique).
-- Mirrors Core validation.cpp:2460-2462:
--   fEnforceBIP30 = fEnforceBIP30 && (!pindexBIP34height ||
--     !(pindexBIP34height->GetBlockHash() == params.GetConsensus().BIP34Hash))
-- We need the BIP34 activation block's hash to confirm we're on the canonical
-- chain. bip34_hash is nil for networks with no meaningful BIP30 history
-- (testnet4, regtest) — those always enforce BIP30 (harmless for their heights).
-- @param network table: network params (must have bip34_height, bip34_hash)
-- @param height number: block height being connected
-- @param get_ancestor_hash function(height) -> hash256|nil: look up a block hash
-- @return boolean: true if BIP30 enforcement should be skipped
local function bip34_bypasses_bip30(network, height, get_ancestor_hash)
  -- Core: pindex->pprev->GetAncestor(BIP34Height) is nullptr unless the
  -- PARENT is at or above BIP34Height, i.e. height - 1 >= bip34_height.
  -- So the block AT the BIP34 height itself still enforces BIP30 (this used
  -- to be `height < bip34_height`, which let block 227,931 match its OWN
  -- hash and skip the check -- looser than Core at exactly one height).
  if not network.bip34_height or height - 1 < network.bip34_height then
    return false
  end
  -- If the network has no canonical BIP34 hash, can't confirm the bypass.
  if not network.bip34_hash then
    return false
  end
  -- Heights >= BIP34_IMPLIES_BIP30_LIMIT must always enforce BIP30, even
  -- post-BIP34 (pre-BIP34 coinbases can collide at these heights).
  -- Reference: validation.cpp:2430, 2467.
  if height >= BIP34_IMPLIES_BIP30_LIMIT then
    return false
  end
  -- Look up the block at the BIP34 activation height and compare its hash
  -- against the canonical BIP34 activation hash for this chain.
  if not get_ancestor_hash then
    return false
  end
  local ancestor = get_ancestor_hash(network.bip34_height)
  if not ancestor then
    return false
  end
  local canonical = types.hash256_from_hex(network.bip34_hash)
  return types.hash256_eq(ancestor, canonical)
end
M.bip34_bypasses_bip30 = bip34_bypasses_bip30

--------------------------------------------------------------------------------
-- Fast UTXO Serialization (FFI-based, avoids buffer_writer/reader overhead)
--------------------------------------------------------------------------------

-- Pre-allocated buffer for UTXO serialization (max: 8 + 5 + 10000 + 4 + 1)
local _utxo_buf = ffi.new("uint8_t[?]", 16384)

-- Write a 64-bit signed LE value into buf at offset, return new offset
local function _write_i64le(buf, off, val)
  local lo, hi
  if val < 0 then
    lo = val % 4294967296
    hi = math.floor(val / 4294967296)
    if lo < 0 then lo = lo + 4294967296; hi = hi - 1 end
    if hi < 0 then hi = hi + 4294967296 end
  else
    lo = val % 4294967296
    hi = math.floor(val / 4294967296)
  end
  buf[off]   = band(lo, 0xFF)
  buf[off+1] = band(rshift(lo, 8), 0xFF)
  buf[off+2] = band(rshift(lo, 16), 0xFF)
  buf[off+3] = band(rshift(lo, 24), 0xFF)
  buf[off+4] = band(hi, 0xFF)
  buf[off+5] = band(rshift(hi, 8), 0xFF)
  buf[off+6] = band(rshift(hi, 16), 0xFF)
  buf[off+7] = band(rshift(hi, 24), 0xFF)
  return off + 8
end

-- Write a varint into buf at offset, return new offset
local function _write_varint(buf, off, val)
  if val < 0xFD then
    buf[off] = val
    return off + 1
  elseif val <= 0xFFFF then
    buf[off] = 0xFD
    buf[off+1] = band(val, 0xFF)
    buf[off+2] = band(rshift(val, 8), 0xFF)
    return off + 3
  elseif val <= 0xFFFFFFFF then
    buf[off] = 0xFE
    buf[off+1] = band(val, 0xFF)
    buf[off+2] = band(rshift(val, 8), 0xFF)
    buf[off+3] = band(rshift(val, 16), 0xFF)
    buf[off+4] = band(rshift(val, 24), 0xFF)
    return off + 5
  end
  -- 8-byte varint (unlikely for script lengths)
  buf[off] = 0xFF
  return _write_i64le(buf, off + 1, val)
end

-- Write a uint32 LE into buf at offset, return new offset
local function _write_u32le(buf, off, val)
  buf[off]   = band(val, 0xFF)
  buf[off+1] = band(rshift(val, 8), 0xFF)
  buf[off+2] = band(rshift(val, 16), 0xFF)
  buf[off+3] = band(rshift(val, 24), 0xFF)
  return off + 4
end

--------------------------------------------------------------------------------
-- UTXO Entry
--------------------------------------------------------------------------------

-- A UTXO entry represents a single unspent transaction output
-- Stored in the database keyed by outpoint (txid + vout_index)
function M.utxo_entry(value, script_pubkey, height, is_coinbase)
  return {
    value = value,                 -- int64 satoshis
    script_pubkey = script_pubkey, -- raw script bytes
    height = height,               -- block height where this output was created
    is_coinbase = is_coinbase,     -- boolean, for maturity check
  }
end

--------------------------------------------------------------------------------
-- UTXO Entry Serialization
--------------------------------------------------------------------------------

function M.serialize_utxo_entry(entry)
  local buf = _utxo_buf
  local off = _write_i64le(buf, 0, entry.value)
  local sp = entry.script_pubkey
  local sp_len = #sp
  off = _write_varint(buf, off, sp_len)
  ffi.copy(buf + off, sp, sp_len)
  off = off + sp_len
  off = _write_u32le(buf, off, entry.height)
  buf[off] = entry.is_coinbase and 1 or 0
  off = off + 1
  return ffi.string(buf, off)
end

function M.deserialize_utxo_entry(data)
  -- Fast inline deserialization avoiding buffer_reader closure overhead
  local pos = 1
  -- read i64le (value)
  local b1, b2, b3, b4, b5, b6, b7, b8 = data:byte(pos, pos + 7)
  local lo = b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
  local hi = b5 + b6 * 256 + b7 * 65536 + b8 * 16777216
  local value
  if hi >= 2147483648 then
    local comp_lo = 4294967295 - lo
    local comp_hi = 4294967295 - hi
    value = -(comp_lo + comp_hi * 4294967296 + 1)
  else
    value = lo + hi * 4294967296
  end
  pos = pos + 8

  -- read varint (script length)
  local first = data:byte(pos)
  pos = pos + 1
  local script_len
  if first < 0xFD then
    script_len = first
  elseif first == 0xFD then
    local sb1, sb2 = data:byte(pos, pos + 1)
    script_len = sb1 + sb2 * 256
    pos = pos + 2
  elseif first == 0xFE then
    local sb1, sb2, sb3, sb4 = data:byte(pos, pos + 3)
    script_len = sb1 + sb2 * 256 + sb3 * 65536 + sb4 * 16777216
    pos = pos + 4
  else
    -- 8-byte varint (extremely unlikely)
    local r = serialize.buffer_reader(data:sub(pos))
    script_len = r.read_u64le()
    pos = pos + 8
  end

  -- read script bytes
  local script_pubkey = data:sub(pos, pos + script_len - 1)
  pos = pos + script_len

  -- read u32le (height)
  b1, b2, b3, b4 = data:byte(pos, pos + 3)
  local height = b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
  pos = pos + 4

  -- read u8 (is_coinbase)
  local is_coinbase = data:byte(pos) == 1

  return M.utxo_entry(value, script_pubkey, height, is_coinbase)
end

--------------------------------------------------------------------------------
-- Undo Data Types
--------------------------------------------------------------------------------

-- TxUndo: stores the UTXOs spent by a single transaction's inputs.
-- Each entry is a UTXO entry (value, script_pubkey, height, is_coinbase).
-- Format: { prev_outputs = { utxo_entry, ... } }
function M.tx_undo(prev_outputs)
  return {
    prev_outputs = prev_outputs or {},  -- array of utxo_entry
  }
end

-- BlockUndo: stores undo data for all non-coinbase transactions in a block.
-- The coinbase has no inputs to undo, so vtxundo[1] corresponds to block.transactions[2].
-- Format: { tx_undo = { TxUndo, ... } }
function M.block_undo(tx_undo)
  return {
    tx_undo = tx_undo or {},  -- array of tx_undo (one per non-coinbase tx)
  }
end

--------------------------------------------------------------------------------
-- Undo Data Serialization
--------------------------------------------------------------------------------

-- Serialize a single undo entry (spent UTXO).
-- Format matches Bitcoin Core's TxInUndoFormatter (undo.h):
--   VARINT(height * 2 + coinbase_flag)   -- Core MSB base-128 VarInt (NOT CompactSize)
--   [VARINT(0) dummy byte if height > 0] -- version dummy, per Core compat note
--   TxOutCompression(value, script)      -- VARINT(CompressAmount) + ScriptCompression
-- Reference: bitcoin-core/src/undo.h TxInUndoFormatter::Ser
function M.serialize_undo_entry(entry)
  local w = serialize.buffer_writer()
  -- Encode height and coinbase flag together: (height * 2) + coinbase_flag
  -- MUST use Core MSB base-128 VarInt (write_corevarint), NOT CompactSize.
  -- For code=128 (height=64, no-coinbase): Core emits [0x80 0x00] (2 bytes);
  -- CompactSize would emit [0x80] (1 byte) — wire-incompatible.
  local code = entry.height * 2 + (entry.is_coinbase and 1 or 0)
  M.write_corevarint(w, code)
  -- For compatibility with older undo format, write a dummy VARINT(0) if height > 0.
  -- Core Unser reads this back with VARINT(nVersionDummy); VARINT(0) == [0x00].
  if entry.height > 0 then
    M.write_corevarint(w, 0)  -- version dummy (encodes as single byte 0x00)
  end
  -- Write the TxOut data using TxOutCompression:
  --   VARINT(CompressAmount(value)) + ScriptCompression(script_pubkey)
  -- This matches Core's Using<TxOutCompression>(txout.out) in TxInUndoFormatter::Ser.
  M.write_corevarint(w, M.compress_amount(entry.value))
  w.write_bytes(M.compress_script(entry.script_pubkey))
  return w.result()
end

-- Deserialize a single undo entry (spent UTXO).
-- Mirrors TxInUndoFormatter::Unser in bitcoin-core/src/undo.h.
function M.deserialize_undo_entry(reader)
  if type(reader) == "string" then
    reader = serialize.buffer_reader(reader)
  end
  -- code uses Core MSB base-128 VarInt (NOT CompactSize)
  local code = tonumber(M.read_corevarint(reader))
  local height = math.floor(code / 2)
  local is_coinbase = (code % 2) == 1
  -- Read and discard dummy VARINT if height > 0 (Core compat, see Ser above)
  if height > 0 then
    M.read_corevarint(reader)  -- version dummy
  end
  -- Read TxOutCompression: VARINT(compressed_amount) + ScriptCompression
  local compressed_amount = M.read_corevarint(reader)
  local value = M.decompress_amount(compressed_amount)
  local script_pubkey = M.decompress_script(reader)
  return M.utxo_entry(value, script_pubkey, height, is_coinbase)
end

-- Serialize TxUndo (undo data for one transaction).
-- Format: varint(num_inputs) | undo_entry | undo_entry | ...
function M.serialize_tx_undo(tx_undo)
  local w = serialize.buffer_writer()
  w.write_varint(#tx_undo.prev_outputs)
  for _, entry in ipairs(tx_undo.prev_outputs) do
    w.write_bytes(M.serialize_undo_entry(entry))
  end
  return w.result()
end

-- Deserialize TxUndo.
function M.deserialize_tx_undo(reader)
  if type(reader) == "string" then
    reader = serialize.buffer_reader(reader)
  end
  local count = reader.read_varint()
  local prev_outputs = {}
  for i = 1, count do
    prev_outputs[i] = M.deserialize_undo_entry(reader)
  end
  return M.tx_undo(prev_outputs)
end

-- Serialize BlockUndo (undo data for a full block).
-- Format: varint(num_tx) | tx_undo | tx_undo | ... | checksum (32 bytes SHA256)
-- Reference implementation (the pre-2026-10-04 path, built from the
-- per-entry buffer_writer helpers above).  Kept as the byte-for-byte oracle
-- for the fast path below (spec/undo_serialize_fast_spec.lua) and as its
-- fallback.  Not on the block-connect path.
function M._serialize_block_undo_reference(block_undo)
  local w = serialize.buffer_writer()
  w.write_varint(#block_undo.tx_undo)
  for _, txu in ipairs(block_undo.tx_undo) do
    w.write_bytes(M.serialize_tx_undo(txu))
  end
  local data = w.result()
  -- Append SHA256 checksum of the data
  local checksum = crypto.sha256(data)
  return data .. checksum
end


-- Deserialize BlockUndo.
-- Verifies the SHA256 checksum at the end.
function M.deserialize_block_undo(data)
  if #data < 33 then  -- At minimum: 1 byte varint + 32 byte checksum
    return nil, "undo data too short"
  end
  -- Split data and checksum
  local payload = data:sub(1, -33)
  local stored_checksum = data:sub(-32)
  local computed_checksum = crypto.sha256(payload)
  if stored_checksum ~= computed_checksum then
    return nil, "undo data checksum mismatch"
  end
  local reader = serialize.buffer_reader(payload)
  local count = reader.read_varint()
  local tx_undo = {}
  for i = 1, count do
    tx_undo[i] = M.deserialize_tx_undo(reader)
  end
  return M.block_undo(tx_undo)
end

--------------------------------------------------------------------------------
-- AssumeUTXO Snapshot Format
--------------------------------------------------------------------------------

-- Snapshot wire format matching Bitcoin Core (bitcoin-core/src/node/utxo_snapshot.h
-- and bitcoin-core/src/rpc/blockchain.cpp WriteUTXOSnapshot).
--
-- Header (51 bytes, see SnapshotMetadata::Serialize):
--   magic_bytes[5]      = 'utxo' + 0xff   (SNAPSHOT_MAGIC_BYTES)
--   version[2]          = uint16 LE       (SnapshotMetadata::VERSION = 2)
--   network_magic[4]    = MessageStartChars
--   base_blockhash[32]  = uint256 (LE on the wire, matches storage order)
--   coins_count[8]      = uint64 LE
--
-- Body (grouped by txid; see WriteUTXOSnapshot in rpc/blockchain.cpp):
--   For each txid (in lexicographic key order from leveldb):
--     txid[32]                    = raw 32 bytes (no length prefix)
--     coins_per_txid (CompactSize)= number of coins for this txid
--     For each coin:
--       vout_index (CompactSize)
--       code (Core VARINT)        = (height * 2) + (coinbase ? 1 : 0)
--       compressed_amount (Core VARINT) = CompressAmount(value)
--       script_pubkey             = ScriptCompression (compressed type byte
--                                   + raw, OR Core VARINT(size+6) + raw bytes)
--
-- IMPORTANT: Core uses TWO different variable-length encodings:
--   1. CompactSize (Bitcoin's varint): 1/3/5/9 byte LE encoding used for
--      counts in the snapshot body (coins_per_txid, vout).  This matches
--      what serialize.lua:write_varint already does.
--   2. Core VARINT: MSB base-128 encoding (see serialize.h:WriteVarInt).
--      Used inside Coin::Serialize for `code` and inside AmountCompression
--      and ScriptCompression.  We implement this below as
--      _write_corevarint / _read_corevarint.
--
-- Mixing the two is the bug this commit fixes — the prior implementation
-- emitted coin data with `write_varint` (CompactSize) for `code`, no
-- amount compression, and a varstring for the script.

-- Snapshot magic bytes (Bitcoin Core compatible)
M.SNAPSHOT_MAGIC = "utxo\xff"
M.SNAPSHOT_VERSION = 2

-- ScriptCompression special-script count (compressor.h:ScriptCompression)
M.N_SPECIAL_SCRIPTS = 6
-- Maximum tx output script size that ScriptCompression accepts
-- (matches MAX_SCRIPT_SIZE in script.h).
M.MAX_SCRIPT_SIZE = 10000

--------------------------------------------------------------------------------
-- Core VARINT (MSB base-128) helpers
--
-- Bitcoin Core's WriteVarInt (serialize.h) is NOT the CompactSize encoding.
-- It writes 7 bits at a time, MSB-first, with the high bit of every byte
-- except the last set to 1.  After each non-final byte, the value is
-- decremented by 1 (Mode::DEFAULT) so that the encoding is unique.
-- This implementation accepts/produces uint64-range values via LuaJIT
-- cdata so it stays correct above 2^53 (snapshot reading hits 64-bit
-- intermediate values inside DecompressAmount).
--------------------------------------------------------------------------------

-- u64 cdata for >32-bit safe arithmetic (LuaJIT FFI).
local u64_t = ffi.typeof("uint64_t")

local function _to_u64(v)
  if type(v) == "cdata" then return ffi.cast(u64_t, v) end
  return ffi.cast(u64_t, v)
end

-- Hoisted cdata constants for the rare exact-tail of read_corevarint (see
-- below).  Allocated once at module load, NOT per byte, so the exact path
-- adds no per-call boxing of these literals.
local U64_VARINT_GUARD = u64_t(0x01FFFFFFFFFFFFFFULL)  -- UINT64_MAX >> 7
local U64_128 = u64_t(128)
local U64_1 = u64_t(1)
-- Largest accumulator value for which (n*128 + 127 + 1) is still < 2^53 and
-- therefore exact in a Lua double: floor((2^53 - 128) / 128) = 70368744177663.
-- While the running varint accumulator stays below this, plain-Lua-number
-- arithmetic is bit-for-bit exact; once it could cross into the lossy band we
-- hand the (still-exact) accumulator to an exact cdata tail.
local VARINT_LOSSY_THRESHOLD = 70368744177663
local VARINT_GUARD_NUM = 144115188075855871  -- 0x01FFFFFFFFFFFFFF as a number

--- Write a Core VARINT (MSB base-128 with -1 carry).
-- @param w buffer_writer
-- @param val number|cdata: non-negative integer in uint64 range
function M.write_corevarint(w, val)
  local n = _to_u64(val)
  -- We need the bytes in MSB-first order.  Emit to a stack-like array,
  -- then write in reverse.
  local tmp = ffi.new("uint8_t[10]")
  local len = 0
  while true do
    -- low 7 bits
    local low7 = tonumber(n % u64_t(128))
    -- high bit set if this is not the final byte (we set it for every
    -- non-zero "len" because the loop reverses the byte order: the byte
    -- written FIRST in the buffer is the highest-order byte and must have
    -- 0x80 set; the byte written LAST must have 0x80 clear).
    tmp[len] = low7 + (len > 0 and 0x80 or 0)
    if n <= u64_t(0x7F) then break end
    n = (n / u64_t(128)) - u64_t(1)
    len = len + 1
  end
  -- Write bytes in reverse (most-significant first).
  for i = len, 0, -1 do
    w.write_u8(tmp[i])
  end
end

-- Exact cdata tail for read_corevarint.  Only entered for the rare adversarial
-- case where the running accumulator would cross out of the 53-bit-exact band
-- (i.e. a varint encoding a value above ~2^53 — far outside any legitimate
-- snapshot field, which are all <= MAX_MONEY = 2.1e15 < 2^53).  Continues the
-- ReadVarInt loop in 64-bit cdata arithmetic so the overflow guard's
-- accept/reject decision and the decoded value stay BIT-FOR-BIT identical to
-- the pre-perf-fix all-cdata implementation across the full uint64 range.
-- @param r buffer_reader
-- @param n_double number: accumulator so far (guaranteed exact, < 2^53)
-- @param guard number: iteration count already consumed
-- @param b number: the byte to process first (guard for it already checked)
-- @return cdata uint64_t
local function _read_corevarint_exact_tail(r, n_double, guard, b)
  local n = U64_1 * 0 + n_double  -- exact promotion of the (still-exact) double
  while true do
    -- size check matching ReadVarInt:
    -- if (n > (UINT64_MAX >> 7)) throw "size too large".  UINT64_MAX >> 7
    -- == 0x01FFFFFFFFFFFFFF.  The guard for the FIRST byte handled here was
    -- already evaluated by the caller (numeric, on the same exact n), so this
    -- check is redundant-but-identical on the first pass.
    if n > U64_VARINT_GUARD then
      error("read_corevarint: size too large")
    end
    n = (n * U64_128) + u64_t(b % 128)  -- band 0x7F
    if b >= 0x80 then
      n = n + U64_1
    else
      return n
    end
    guard = guard + 1
    if guard > 18 then
      error("read_corevarint: encoded length exceeds uint64 range")
    end
    b = r.read_u8()
  end
end

--- Read a Core VARINT.
-- Perf: the accumulator is a plain Lua double on the hot path, which is
-- bit-for-bit exact for every value < 2^53 — i.e. ALL legitimate snapshot
-- fields (heights, vouts, compressed amounts <= MAX_MONEY).  This removes the
-- per-byte boxed-uint64 (cdata) allocations that previously stormed the GC on
-- a ~165M-coin AssumeUTXO import.  The instant the accumulator could grow into
-- the lossy band (>= 2^53) we hand off to _read_corevarint_exact_tail, which
-- finishes in 64-bit cdata so the overflow-guard decision and decoded value
-- remain byte-identical to the old all-cdata path over the full uint64 range
-- (proven exhaustively; see spec/utxo_corevarint_debox_spec.lua).
-- @param r buffer_reader
-- @return number (value < 2^53) or cdata uint64_t (rare out-of-domain tail)
function M.read_corevarint(r)
  local n = 0
  local guard = 0
  while true do
    guard = guard + 1
    if guard > 18 then
      error("read_corevarint: encoded length exceeds uint64 range")
    end
    local b = r.read_u8()
    -- size check matching ReadVarInt (numeric; exact because n < 2^53 here):
    -- if (n > (UINT64_MAX >> 7)) throw "size too large".
    if n > VARINT_GUARD_NUM then
      error("read_corevarint: size too large")
    end
    -- If the next multiply could push n out of the 53-bit-exact band, finish
    -- in exact cdata so no decision/value can drift.  n is still exact here.
    if n >= VARINT_LOSSY_THRESHOLD then
      return _read_corevarint_exact_tail(r, n, guard, b)
    end
    n = (n * 128) + (b % 128)  -- band 0x7F
    if b >= 0x80 then
      -- not the final byte: increment carry and continue
      n = n + 1
    else
      return n
    end
  end
end

--------------------------------------------------------------------------------
-- Amount compression (compressor.cpp:CompressAmount/DecompressAmount).
--
-- Pure integer arithmetic.  All intermediates fit in uint64 because amounts
-- are bounded by MAX_MONEY (21e6 * 1e8 = 2.1e15 < 2^53).  Returned values
-- are LuaJIT cdata uint64 so write_corevarint can consume them directly
-- and so we never lose bits when the compressed value drifts above 2^53.
--------------------------------------------------------------------------------

--- Compress an amount (in satoshis, must be 0 <= n <= MAX_MONEY).
-- @param n number|cdata
-- @return cdata uint64_t
function M.compress_amount(n)
  local v = _to_u64(n)
  if v == u64_t(0) then return u64_t(0) end
  local e = 0
  while (v % u64_t(10) == u64_t(0)) and e < 9 do
    v = v / u64_t(10)
    e = e + 1
  end
  if e < 9 then
    local d = tonumber(v % u64_t(10))
    -- d is in [1..9] because we just divided out all trailing zeros
    v = v / u64_t(10)
    return u64_t(1) + (v * u64_t(9) + u64_t(d - 1)) * u64_t(10) + u64_t(e)
  else
    return u64_t(1) + (v - u64_t(1)) * u64_t(10) + u64_t(9)
  end
end

--- Decompress an amount produced by compress_amount.
-- Perf: a plain compressed amount is a Lua number (read_corevarint hot path)
-- well under 2^53 (compress_amount(MAX_MONEY) = 1.89e12), so the arithmetic is
-- done in exact Lua doubles, avoiding the per-call boxed-uint64 churn on the
-- AssumeUTXO import path.  If the caller passes a cdata (the rare out-of-domain
-- read_corevarint exact tail, value > 2^53), we fall back to the original
-- 64-bit cdata arithmetic so the decoded value stays bit-for-bit identical to
-- the old all-cdata implementation over the full uint64 range (proven
-- exhaustively; see spec/utxo_corevarint_debox_spec.lua).
-- @param x number|cdata
-- @return number satoshis
function M.decompress_amount(x)
  if type(x) == "cdata" then
    -- exact 64-bit path, byte-identical to the pre-perf-fix implementation.
    local v = _to_u64(x)
    if v == u64_t(0) then return 0 end
    v = v - u64_t(1)
    local e = tonumber(v % u64_t(10))
    v = v / u64_t(10)
    local n
    if e < 9 then
      local d = tonumber(v % u64_t(9)) + 1
      v = v / u64_t(9)
      n = v * u64_t(10) + u64_t(d)
    else
      n = v + u64_t(1)
    end
    for _ = 1, e do
      n = n * u64_t(10)
    end
    return tonumber(n)
  end
  -- plain-number fast path (x < 2^53 → exact in a Lua double)
  local v = x
  if v == 0 then return 0 end
  v = v - 1
  local e = v % 10
  v = (v - e) / 10  -- exact integer divide
  local n
  if e < 9 then
    local d = (v % 9) + 1
    v = (v - (v % 9)) / 9  -- exact integer divide
    n = v * 10 + d
  else
    n = v + 1
  end
  for _ = 1, e do
    n = n * 10
  end
  return n
end

--------------------------------------------------------------------------------
-- Script compression (compressor.cpp:CompressScript/DecompressScript).
--
-- Phase 1 (this commit, per task TODO): we only emit the "raw" branch
--   VARINT(size + 6) + raw_bytes
-- which Core's DecompressScript handles (nSize >= nSpecialScripts case).
-- Compressed types 0x00 (P2PKH) / 0x01 (P2SH) / 0x02-0x05 (P2PK) are read
-- on the load path so we round-trip third-party snapshots, but we do not
-- yet emit them on dump.  This is honest: the file is bigger than Core's
-- but the format is byte-compatible.  TODO: detect the recognized types
-- on dump for byte-for-byte parity with Core.
--------------------------------------------------------------------------------

--- Detect a P2PKH script: OP_DUP OP_HASH160 0x14 <20> OP_EQUALVERIFY OP_CHECKSIG.
-- @param s string
-- @return string|nil 20-byte hash160 or nil
local function _is_p2pkh(s)
  if #s ~= 25 then return nil end
  if s:byte(1) ~= 0x76 or s:byte(2) ~= 0xA9 or s:byte(3) ~= 20
     or s:byte(24) ~= 0x88 or s:byte(25) ~= 0xAC then
    return nil
  end
  return s:sub(4, 23)
end

--- Detect a P2SH script: OP_HASH160 0x14 <20> OP_EQUAL.
-- @param s string
-- @return string|nil 20-byte hash160 or nil
local function _is_p2sh(s)
  if #s ~= 23 then return nil end
  if s:byte(1) ~= 0xA9 or s:byte(2) ~= 20 or s:byte(23) ~= 0x87 then
    return nil
  end
  return s:sub(3, 22)
end

--- Detect a compressed-pubkey-only P2PK: 0x21 <33> OP_CHECKSIG with prefix 0x02/0x03.
-- @param s string
-- @return number|nil prefix (0x02 or 0x03), string|nil 32-byte x-coord
local function _is_p2pk_compressed(s)
  if #s ~= 35 then return nil end
  if s:byte(1) ~= 33 or s:byte(35) ~= 0xAC then return nil end
  local prefix = s:byte(2)
  if prefix ~= 0x02 and prefix ~= 0x03 then return nil end
  return prefix, s:sub(3, 34)
end

--- Detect an uncompressed-pubkey P2PK: 0x41 <65> OP_CHECKSIG with prefix 0x04.
-- Core's IsToPubKey (compressor.cpp:47-51) requires pubkey.IsFullyValid() before
-- compressing; we require the pubkey to be fully on the curve via
-- crypto.decompress_pubkey to match.  Returns the tag byte (0x04|parity) and the
-- 32-byte x-coordinate so compress_script can write them directly.
-- @param s string
-- @return number|nil tag (0x04 or 0x05), string|nil 32-byte x-coord
local function _is_p2pk_uncompressed(s)
  if #s ~= 67 then return nil end
  if s:byte(1) ~= 65 or s:byte(2) ~= 0x04 or s:byte(67) ~= 0xAC then return nil end
  -- Extract the 65-byte uncompressed pubkey (bytes 2..66).
  local pub65 = s:sub(2, 66)
  -- Verify point validity; invalid points are not compressible (Core parity).
  -- Build the compressed form from the 32-byte x (bytes 2..33 of pub65) to test.
  local x = pub65:sub(2, 33)
  local parity = pub65:byte(65)  -- last byte of y-coordinate, determines even/odd
  local tag = 0x04 + (parity % 2)  -- 0x04 if y is even, 0x05 if y is odd
  -- Mirror Core: IsToPubKey uses pubkey.IsFullyValid().  We decompress the
  -- compressed form to test validity.  Failures leave the script uncompressed
  -- (falls through to raw path).
  local compressed_test = string.char(0x02 + (parity % 2)) .. x
  local ok = crypto.decompress_pubkey(compressed_test)
  if not ok then return nil end
  return tag, x
end

--- Compress a scriptPubKey using ScriptCompression.
-- Mirrors Bitcoin Core compressor.cpp:CompressScript (all 6 special types).
-- Emits the compressed form:
--   P2PKH  (25B): 0x00 + hash160 (20B) — type tag 0
--   P2SH   (23B): 0x01 + hash160 (20B) — type tag 1
--   cP2PK  (35B): 0x02/0x03 + x (32B)  — type tag 2 or 3
--   uP2PK  (67B): 0x04/0x05 + x (32B)  — type tag 4 or 5
--   other:        VARINT(size+6) + raw bytes
-- Reference: bitcoin-core/src/compressor.cpp:55-83.
-- @param script_bytes string
-- @return string serialized form (special type OR size+6 VARINT prefix + raw)
function M.compress_script(script_bytes)
  -- P2PKH: tag 0x00 + hash160 (20B) — 21 bytes total
  local hash160 = _is_p2pkh(script_bytes)
  if hash160 then
    return string.char(0x00) .. hash160
  end
  -- P2SH: tag 0x01 + hash160 (20B) — 21 bytes total
  hash160 = _is_p2sh(script_bytes)
  if hash160 then
    return string.char(0x01) .. hash160
  end
  -- Compressed P2PK: tag 0x02/0x03 + x (32B) — 33 bytes total
  local prefix, x = _is_p2pk_compressed(script_bytes)
  if prefix then
    return string.char(prefix) .. x
  end
  -- Uncompressed P2PK: tag 0x04/0x05 + x (32B) — 33 bytes total
  local tag
  tag, x = _is_p2pk_uncompressed(script_bytes)
  if tag then
    return string.char(tag) .. x
  end
  -- Raw path: VARINT(size + N_SPECIAL_SCRIPTS) + raw bytes
  local w = serialize.buffer_writer()
  M.write_corevarint(w, #script_bytes + M.N_SPECIAL_SCRIPTS)
  w.write_bytes(script_bytes)
  return w.result()
end

--- Get the on-disk byte length for a recognized type byte.
-- Mirrors compressor.cpp:GetSpecialScriptSize.
-- @param nSize number type indicator (already in [0..5])
-- @return number raw payload length
-- Fast BlockUndo serializer (ARCH-2, 2026-10-04).  Same bytes as
-- _serialize_block_undo_reference, written in one pass into a reused FFI
-- buffer.  MEASURED ([CB-PROF] undo_ser, 650001-650100): the reference path
-- cost ~180 ms/block, because buffer_writer keeps one Lua string per byte
-- and every serialize_undo_entry built a fresh writer (≈20 closures), a
-- uint8_t[10] cdata per VARINT and uint64 cdata arithmetic in
-- compress_amount -- tens of thousands of allocations per block.  Core
-- writes the same CBlockUndo with one stream (undo.h TxInUndoFormatter,
-- node/blockstorage.cpp WriteBlockUndo).
--
-- Exactness: amounts and VARINT codes are computed in doubles only while
-- every intermediate stays below 2^53 (value < 1e14 sat => CompressAmount
-- result < 1e16/... see AMOUNT_FAST_MAX); anything else -- a cdata value,
-- a larger amount, a non-integer -- takes the reference uint64 helpers for
-- that one field.  Scripts use the reference shape tests (_is_p2pkh, ...),
-- including the decompress_pubkey validity check for uncompressed P2PK.
local AMOUNT_FAST_MAX = 1e14          -- 90 * 1e14 < 2^53
local VARINT_FAST_MAX = 2^53
local _undo_buf, _undo_cap = nil, 0

local function _undo_reserve(off, need)
  if off + need <= _undo_cap then return end
  local cap = math.max(65536, _undo_cap * 2, off + need)
  local nb = ffi.new("uint8_t[?]", cap)
  if _undo_buf ~= nil and off > 0 then ffi.copy(nb, _undo_buf, off) end
  _undo_buf, _undo_cap = nb, cap
end

local function _undo_put_str(off, s)
  local n = #s
  _undo_reserve(off, n)
  ffi.copy(_undo_buf + off, s, n)
  return off + n
end

-- Core MSB base-128 VARINT (serialize.h WriteVarInt) of a non-negative
-- integer < 2^53 held in a double.
local _vtmp = ffi.new("uint8_t[10]")
local function _undo_put_corevarint(off, n)
  if type(n) ~= "number" or n < 0 or n >= VARINT_FAST_MAX or n ~= math.floor(n) then
    -- Reference path for anything the double path cannot prove exact.
    local w = serialize.buffer_writer()
    M.write_corevarint(w, n)
    return _undo_put_str(off, w.result())
  end
  local len = 0
  while true do
    local low7 = n % 128
    _vtmp[len] = low7 + (len > 0 and 0x80 or 0)
    if n <= 0x7F then break end
    n = (n - low7) / 128 - 1
    len = len + 1
  end
  _undo_reserve(off, len + 1)
  local buf = _undo_buf
  for i = len, 0, -1 do
    buf[off] = _vtmp[i]
    off = off + 1
  end
  return off
end

-- CompactSize (serialize.h WriteCompactSize) of a Lua count.
local function _undo_put_compactsize(off, v)
  _undo_reserve(off, 9)
  local buf = _undo_buf
  if v < 0xFD then
    buf[off] = v
    return off + 1
  elseif v <= 0xFFFF then
    buf[off] = 0xFD
    buf[off + 1] = v % 256
    buf[off + 2] = math.floor(v / 256) % 256
    return off + 3
  elseif v <= 0xFFFFFFFF then
    buf[off] = 0xFE
    buf[off + 1] = v % 256
    buf[off + 2] = math.floor(v / 256) % 256
    buf[off + 3] = math.floor(v / 65536) % 256
    buf[off + 4] = math.floor(v / 16777216) % 256
    return off + 5
  end
  -- Not reachable for array lengths; keep the reference encoding.
  local w = serialize.buffer_writer()
  w.write_varint(v)
  return _undo_put_str(off, w.result())
end

-- CompressAmount (compressor.cpp) in doubles; nil when not provably exact.
local function _compress_amount_fast(n)
  if type(n) ~= "number" or n < 0 or n >= AMOUNT_FAST_MAX or n ~= math.floor(n) then
    return nil
  end
  if n == 0 then return 0 end
  local e = 0
  while n % 10 == 0 and e < 9 do
    n = n / 10
    e = e + 1
  end
  if e < 9 then
    local d = n % 10
    n = (n - d) / 10
    return 1 + (n * 9 + d - 1) * 10 + e
  end
  return 1 + (n - 1) * 10 + 9
end

local function _undo_put_entry(off, entry)
  local height = entry.height
  local code
  if type(height) == "number" then
    code = height * 2 + (entry.is_coinbase and 1 or 0)
  else
    code = _to_u64(height) * u64_t(2) + u64_t(entry.is_coinbase and 1 or 0)
  end
  off = _undo_put_corevarint(off, code)
  if height > 0 then
    _undo_reserve(off, 1)
    _undo_buf[off] = 0          -- version dummy VARINT(0)
    off = off + 1
  end
  local ca = _compress_amount_fast(entry.value)
  if ca then
    off = _undo_put_corevarint(off, ca)
  else
    local w = serialize.buffer_writer()
    M.write_corevarint(w, M.compress_amount(entry.value))
    off = _undo_put_str(off, w.result())
  end
  -- ScriptCompression (compressor.cpp CompressScript), same shape tests and
  -- order as M.compress_script.
  local s = entry.script_pubkey
  local slen = #s
  local h = (slen == 25 and _is_p2pkh(s)) or nil
  if h then
    _undo_reserve(off, 21); _undo_buf[off] = 0x00
    return _undo_put_str(off + 1, h)
  end
  h = (slen == 23 and _is_p2sh(s)) or nil
  if h then
    _undo_reserve(off, 21); _undo_buf[off] = 0x01
    return _undo_put_str(off + 1, h)
  end
  if slen == 35 then
    local prefix, x = _is_p2pk_compressed(s)
    if prefix then
      _undo_reserve(off, 33); _undo_buf[off] = prefix
      return _undo_put_str(off + 1, x)
    end
  end
  if slen == 67 then
    local tag, x = _is_p2pk_uncompressed(s)
    if tag then
      _undo_reserve(off, 33); _undo_buf[off] = tag
      return _undo_put_str(off + 1, x)
    end
  end
  off = _undo_put_corevarint(off, slen + M.N_SPECIAL_SCRIPTS)
  return _undo_put_str(off, s)
end

function M.serialize_block_undo(block_undo)
  local off = 0
  local txs = block_undo.tx_undo
  off = _undo_put_compactsize(off, #txs)
  for i = 1, #txs do
    local prev = txs[i].prev_outputs
    off = _undo_put_compactsize(off, #prev)
    for j = 1, #prev do
      off = _undo_put_entry(off, prev[j])
    end
  end
  local data = ffi.string(_undo_buf, off)
  -- Append SHA256 checksum of the data
  return data .. crypto.sha256(data)
end

local function _special_script_size(nSize)
  if nSize == 0 or nSize == 1 then return 20 end
  if nSize >= 2 and nSize <= 5 then return 32 end
  return 0
end

--- Decompress a scriptPubKey using ScriptCompression.
-- Reads from the buffer_reader and returns the reconstructed scriptPubKey.
-- For type 0x04/0x05 (uncompressed P2PK) we recover the full y-coordinate
-- via libsecp256k1 (compressor.cpp:DecompressScript): build a 33-byte
-- compressed pubkey `(0x02 | (tag & 1)) + x[32]`, parse, and re-serialize
-- as 65-byte uncompressed.  The reconstructed script is the 67-byte form
-- `0x41 + pubkey[65] + 0xAC`.  This matches Core 840k+ snapshots which
-- contain Satoshi-era P2PK coinbases using these tags.
-- @param r buffer_reader
-- @return string script_pubkey
function M.decompress_script(r)
  local nSize = tonumber(M.read_corevarint(r))
  if nSize == 0x00 then
    local h = r.read_bytes(20)
    return "\x76\xa9\x14" .. h .. "\x88\xac"  -- P2PKH
  elseif nSize == 0x01 then
    local h = r.read_bytes(20)
    return "\xa9\x14" .. h .. "\x87"  -- P2SH
  elseif nSize == 0x02 or nSize == 0x03 then
    local x = r.read_bytes(32)
    return "\x21" .. string.char(nSize) .. x .. "\xac"  -- compressed P2PK
  elseif nSize == 0x04 or nSize == 0x05 then
    -- Uncompressed P2PK: build SEC1 compressed input from (tag, x), then
    -- call libsecp256k1 to recover the 65-byte uncompressed pubkey.
    -- Per compressor.cpp:DecompressScript, the compressed prefix is
    --   0x02 | (nSize - 0x02)  == 0x02 for tag 0x04, 0x03 for tag 0x05.
    local x = r.read_bytes(32)
    local compressed = string.char(0x02 + (nSize - 0x04)) .. x
    local uncompressed, err = crypto.decompress_pubkey(compressed)
    if not uncompressed then
      -- Mirror Core: an invalid x-coordinate makes the coin unspendable.
      -- Core leaves the destination empty in that case (see ExtractDestination
      -- on a malformed script); we use OP_RETURN as a flagged-unspendable
      -- placeholder so downstream code can detect and skip it.
      return "\x6a"
    end
    return "\x41" .. uncompressed .. "\xac"  -- 67-byte uncompressed P2PK
  else
    local size = nSize - M.N_SPECIAL_SCRIPTS
    if size > M.MAX_SCRIPT_SIZE then
      -- Core skips overly-long scripts; we do the same for safety.
      r.read_bytes(size)
      return "\x6a"
    end
    return r.read_bytes(size)
  end
end

--- Create snapshot metadata structure.
-- @param network_magic string: 4-byte network identifier
-- @param base_blockhash hash256: hash of snapshot base block
-- @param coins_count number: total UTXO count
-- @return table: snapshot metadata
function M.snapshot_metadata(network_magic, base_blockhash, coins_count)
  return {
    magic = M.SNAPSHOT_MAGIC,
    version = M.SNAPSHOT_VERSION,
    network_magic = network_magic,
    base_blockhash = base_blockhash,
    coins_count = coins_count,
  }
end

--- Serialize snapshot metadata to binary format.
-- @param metadata table: snapshot metadata
-- @return string: serialized metadata
function M.serialize_snapshot_metadata(metadata)
  local w = serialize.buffer_writer()
  w.write_bytes(M.SNAPSHOT_MAGIC)  -- 5 bytes
  w.write_u16le(metadata.version)   -- 2 bytes
  w.write_bytes(metadata.network_magic)  -- 4 bytes
  w.write_hash256(metadata.base_blockhash)  -- 32 bytes
  w.write_u64le(metadata.coins_count)  -- 8 bytes
  return w.result()  -- Total: 51 bytes
end

--- Deserialize snapshot metadata from binary format.
-- @param data string: raw snapshot file header
-- @return table|nil, string|nil: metadata or nil, error message
function M.deserialize_snapshot_metadata(data)
  if #data < 51 then
    return nil, "snapshot metadata too short"
  end

  local r = serialize.buffer_reader(data)

  -- Validate magic bytes
  local magic = r.read_bytes(5)
  if magic ~= M.SNAPSHOT_MAGIC then
    return nil, "invalid snapshot magic bytes"
  end

  local version = r.read_u16le()
  if version > M.SNAPSHOT_VERSION then
    return nil, string.format("unsupported snapshot version %d (max %d)",
      version, M.SNAPSHOT_VERSION)
  end

  local network_magic = r.read_bytes(4)
  local base_blockhash = types.hash256(r.read_bytes(32))
  local coins_count = r.read_u64le()

  return {
    magic = magic,
    version = version,
    network_magic = network_magic,
    base_blockhash = base_blockhash,
    coins_count = coins_count,
  }
end

--- Serialize a coin for snapshot format (Core-byte-compatible).
-- Format matches bitcoin-core/src/coins.h Coin::Serialize:
--   VARINT_core(code = height*2 + coinbase)
--   VARINT_core(CompressAmount(value))
--   ScriptCompression(script_pubkey)
-- where ScriptCompression for the raw branch is VARINT_core(size+6) || raw.
-- @param entry table: UTXO entry
-- @return string: serialized coin (does NOT include vout prefix; the
--                 caller emits CompactSize(vout) before this byte string)
function M.serialize_snapshot_coin(entry)
  local w = serialize.buffer_writer()
  local code = entry.height * 2 + (entry.is_coinbase and 1 or 0)
  M.write_corevarint(w, code)
  M.write_corevarint(w, M.compress_amount(entry.value))
  w.write_bytes(M.compress_script(entry.script_pubkey))
  return w.result()
end

--- Deserialize a coin from Core snapshot format.
-- @param reader buffer_reader: reader positioned at coin data
-- @return table: UTXO entry
function M.deserialize_snapshot_coin(reader)
  local code = tonumber(M.read_corevarint(reader))
  local height = math.floor(code / 2)
  local is_coinbase = (code % 2) == 1
  local compressed_amount = M.read_corevarint(reader)
  local value = M.decompress_amount(compressed_amount)
  local script_pubkey = M.decompress_script(reader)
  return M.utxo_entry(value, script_pubkey, height, is_coinbase)
end

--------------------------------------------------------------------------------
-- Outpoint Key
--------------------------------------------------------------------------------

-- Pre-allocated 36-byte FFI buffer for outpoint key construction.
-- Using ffi.copy + ffi.string avoids the two Lua string allocations
-- (txid.bytes .. string.char(...)) that the old code produced per call.
local _outpoint_buf = ffi.new("uint8_t[36]")

-- Generate a 36-byte key for database lookups (32-byte txid + 4-byte vout index)
-- Hot path: uses FFI buffer to avoid intermediate string allocations.
function M.outpoint_key(txid_hash256, vout_index)
  ffi.copy(_outpoint_buf, txid_hash256.bytes, 32)
  _outpoint_buf[32] = band(vout_index, 0xFF)
  _outpoint_buf[33] = band(rshift(vout_index, 8), 0xFF)
  _outpoint_buf[34] = band(rshift(vout_index, 16), 0xFF)
  _outpoint_buf[35] = band(rshift(vout_index, 24), 0xFF)
  return ffi.string(_outpoint_buf, 36)
end

--------------------------------------------------------------------------------
-- CoinView Cache with Flush Strategy
--------------------------------------------------------------------------------

-- UTXO cache implementation matching Bitcoin Core's CCoinsViewCache.
-- Reference: /home/max/hashhog/bitcoin/src/coins.cpp
--
-- ## Cache Entry Flags
-- - dirty: Entry has been modified since last flush
-- - fresh: Entry was created since last flush (not in parent/disk)
--
-- ## Key Optimization
-- If an entry is FRESH and then spent before flush, we can skip the disk
-- write entirely (the entry never existed on disk, so no delete needed).
--
-- ## Memory Management
-- Track estimated memory usage. Flush when exceeding MAX_CACHE_SIZE.
-- Default: 450MB (configurable via --dbcache)
--
-- ## Cache sizing formula:
--   Base overhead per entry: ~100 bytes (key + metadata + pointers)
--   Script size: variable (avg ~34 bytes for P2WPKH/P2TR)
--   Total per entry: ~180 bytes average
--   450MB / 180 bytes ≈ 2.5M entries

-- Flag constants (matching Bitcoin Core's CCoinsCacheEntry::Flags)
local FLAG_DIRTY = 0x01  -- Entry differs from parent cache
local FLAG_FRESH = 0x02  -- Parent cache does not have this entry

-- Cache entry structure
-- {
--   value = int64,
--   script_pubkey = string,
--   height = uint32,
--   is_coinbase = bool,
--   flags = uint8 (DIRTY | FRESH)
-- }

local CoinView = {}
CoinView.__index = CoinView

-- Default cache size: 450MB — matches Bitcoin Core's default dbcache.
-- A larger cache reduces RocksDB reads and avoids frequent table rebuilds
-- that trigger expensive full GC cycles on large heaps.
local DEFAULT_CACHE_SIZE_MB = 450
local BYTES_PER_MB = 1024 * 1024

-- Estimated memory per cache entry (for memory tracking).
-- LuaJIT hash table entries use ~8-10KB actual RSS per entry due to
-- table node overhead, GC metadata, string interning, and allocator
-- fragmentation.  We use 8KB to trigger eviction early enough.
local BASE_ENTRY_OVERHEAD = 7800
local SCRIPT_OVERHEAD = 200

--- Estimate memory usage of a single cache entry.
-- @param entry table: UTXO entry with script_pubkey
-- @return number: estimated bytes
local function estimate_entry_memory(entry)
  local script_len = entry and entry.script_pubkey and #entry.script_pubkey or SCRIPT_OVERHEAD
  return BASE_ENTRY_OVERHEAD + script_len
end

--- Configure UTXO cache based on dbcache setting.
-- @param opts table: {dbcache=MB}
-- @return number: max cache size in bytes
function M.configure_cache_size(opts)
  local dbcache_mb = opts and opts.dbcache or DEFAULT_CACHE_SIZE_MB
  return dbcache_mb * BYTES_PER_MB
end

--- Create a new CoinView cache.
-- Uses a layered design with metatable fallback to disk.
-- @param storage: database handle
-- @param opts table: {dbcache=MB}
-- @return CoinView
function M.new_coin_view(storage, opts)
  local self = setmetatable({}, CoinView)
  self.storage = storage
  self.max_cache_bytes = M.configure_cache_size(opts)

  -- Main cache: outpoint_key -> {value, script_pubkey, height, is_coinbase, flags}
  -- Uses metatable to provide disk fallback
  self.cache = {}

  -- Track dirty entries in a linked list for efficient iteration during flush
  -- dirty_list[key] = true for all dirty entries
  self.dirty_list = {}
  self.dirty_count = 0

  -- Track memory usage
  self.cached_memory_usage = 0

  -- F0: keys whose put/delete sits in a caller-owned reorg batch that has
  -- NOT been committed yet (CoinView:flush(.., reorg_batch)).  For these the
  -- cache entry is the ONLY record of the coin's state -- the disk still
  -- holds the pre-reorg value -- so eviction must never drop them.  Emptied
  -- by reorg_batch_committed() after the shared batch is written and by
  -- clear_cache() when the batch is abandoned.
  self.batch_pending = {}

  -- Persistent write batch: reused across flushes to avoid create/destroy overhead
  self._persistent_batch = storage.batch()

  -- Statistics
  self.stats = {
    hits = 0,
    misses = 0,
    fresh_spent_skipped = 0,  -- entries that were fresh and spent (no disk write)
    disk_reads = 0,
    disk_writes = 0,
    disk_deletes = 0,
    flushes = 0,
  }

  return self
end

--- Check if an entry has the DIRTY flag.
-- @param entry table: cache entry
-- @return boolean
local function is_dirty(entry)
  return entry and entry.flags and bit.band(entry.flags, FLAG_DIRTY) ~= 0
end

--- Check if an entry has the FRESH flag.
-- @param entry table: cache entry
-- @return boolean
local function is_fresh(entry)
  return entry and entry.flags and bit.band(entry.flags, FLAG_FRESH) ~= 0
end

--- Set the DIRTY flag on an entry.
-- @param entry table: cache entry
local function set_dirty(entry)
  entry.flags = bit.bor(entry.flags or 0, FLAG_DIRTY)
end

--- Set the FRESH flag on an entry.
-- @param entry table: cache entry
local function set_fresh(entry)
  entry.flags = bit.bor(entry.flags or 0, FLAG_FRESH)
end

--- Clear all flags on an entry.
-- @param entry table: cache entry
local function clear_flags(entry)
  entry.flags = 0
end

--- Fetch an entry from disk (cache miss).
-- @param self CoinView
-- @param key string: outpoint key
-- @return table|nil: UTXO entry or nil
function CoinView:_fetch_from_disk(key)
  local _p0 = PROF_ON and perf.now()
  local data = self.storage.get(storage_mod.CF.UTXO, key)
  if _p0 then
    prof_add(data and "disk_hit" or "disk_miss", perf.now() - _p0)
  end
  if not data then return nil end

  self.stats.disk_reads = self.stats.disk_reads + 1
  local entry = M.deserialize_utxo_entry(data)
  entry.flags = 0  -- Not dirty, not fresh (it came from disk)

  return entry
end

--- Get a UTXO entry by txid and vout.
-- Looks up in cache first, falls back to disk.
-- @param txid hash256: transaction ID
-- @param vout number: output index
-- @return table|nil: UTXO entry or nil if spent/not found
function CoinView:get(txid, vout)
  local key = M.outpoint_key(txid, vout)

  -- Check in-memory cache first
  local entry = self.cache[key]
  if entry then
    -- Entry found in cache
    if entry.spent then
      -- Entry exists but is marked as spent
      return nil
    end
    self.stats.hits = self.stats.hits + 1
    return entry
  end

  -- Cache miss - try to load from disk
  self.stats.misses = self.stats.misses + 1
  entry = self:_fetch_from_disk(key)
  if not entry then return nil end

  -- Cache the entry for intra-block lookups.
  -- The cache is cleared completely after each block flush to prevent
  -- LuaJIT hash table memory from growing unboundedly.
  local mem_usage = estimate_entry_memory(entry)
  self.cache[key] = entry
  self.cached_memory_usage = self.cached_memory_usage + mem_usage

  return entry
end

--- Check if a UTXO exists without caching it (like Bitcoin Core's PeekCoin).
-- @param txid hash256: transaction ID
-- @param vout number: output index
-- @return boolean
function CoinView:have(txid, vout, known_absent)
  local key = M.outpoint_key(txid, vout)

  -- Check cache first
  local entry = self.cache[key]
  if entry then
    return not entry.spent
  end

  -- known_absent: set of keys a CoinView:prefetch in this same connect_block
  -- found absent on disk (disk cannot change until the block's flush), so
  -- the answer is the one the disk read below would give.
  if known_absent and known_absent[key] then
    return false
  end

  -- Check disk
  local _p0 = PROF_ON and perf.now()
  local data = self.storage.get(storage_mod.CF.UTXO, key)
  if _p0 then prof_add("have_disk", perf.now() - _p0) end
  return data ~= nil
end

--- Add a new UTXO to the cache.
-- Marks the entry as DIRTY and FRESH.
-- @param txid hash256: transaction ID
-- @param vout number: output index
-- @param entry table: UTXO entry (value, script_pubkey, height, is_coinbase)
function CoinView:add(txid, vout, entry, known_absent)
  -- W93 Gate 16 (Core: coins.cpp:91 CCoinsViewCache::AddCoin):
  -- `if (coin.out.scriptPubKey.IsUnspendable()) return;`.
  -- Defence-in-depth: connect_block's per-tx loop already filters provably
  -- unspendable outputs (OP_RETURN, over-size) before calling :add, but
  -- snapshot loaders, reorg apply_tx_in_undo paths, and future call sites
  -- must NOT be able to plant an unspendable coin into the UTXO set.  Core
  -- has the guard at the lowest-level AddCoin primitive for exactly this
  -- reason.  Mirrors W92 disconnect-side is_unspendable symmetry.
  if entry and entry.script_pubkey and is_unspendable(entry.script_pubkey) then
    return
  end

  local key = M.outpoint_key(txid, vout)
  local existing = self.cache[key]

  -- Prepare the new entry with flags
  local new_entry = {
    value = entry.value,
    script_pubkey = entry.script_pubkey,
    height = entry.height,
    is_coinbase = entry.is_coinbase,
    flags = 0,
  }

  -- Determine FRESH flag
  -- An entry can only be marked FRESH if it doesn't exist in the parent
  -- (i.e., it was just created and never flushed to disk)
  local mark_fresh = true
  if existing then
    -- FRESH provenance: INHERIT from the existing entry (w100 G8/B2 fix).
    -- Any cached entry without the FRESH flag — a clean read-through, a
    -- flushed entry, or a spent tombstone awaiting its disk delete — may be
    -- disk-resident; re-marking it fresh would make CoinView:spend skip the
    -- disk delete and leave a phantom UTXO on disk forever.  (The old rule
    -- only caught dirty-and-not-fresh, so a CLEAN disk-backed hit was
    -- wrongly re-marked fresh.)
    mark_fresh = is_fresh(existing)
    -- Update memory tracking
    self.cached_memory_usage = self.cached_memory_usage - estimate_entry_memory(existing)

    -- Remove from dirty list if it was there
    if is_dirty(existing) and self.dirty_list[key] then
      self.dirty_list[key] = nil
      self.dirty_count = self.dirty_count - 1
    end
  else
    -- Cache miss: the outpoint can still be DISK-resident (post-flush
    -- eviction, crash-replay re-connect).  FRESH is only safe when the coin
    -- is provably absent from the store, so probe it — Core's replay path
    -- does the same (AddCoins check_for_overwrite; clearbit fb4051b and
    -- beamchain 8cfc3d3 are the fleet siblings of this fix).
    --
    -- known_absent (see CoinView:prefetch) is the same disk probe, issued in
    -- parallel before the tx loop: disk is not written between the two, so
    -- a key found absent there is absent here and mark_fresh stays true.
    local _p0 = PROF_ON and perf.now()
    if known_absent and known_absent[key] then
      -- provably absent from the store: FRESH is safe
    elseif self:_fetch_from_disk(key) ~= nil then
      mark_fresh = false
    end
    if _p0 then prof_add("add_probe", perf.now() - _p0) end
  end

  -- Set flags
  set_dirty(new_entry)
  if mark_fresh then
    set_fresh(new_entry)
  end

  -- Add to cache and dirty list
  self.cache[key] = new_entry
  self.dirty_list[key] = true
  self.dirty_count = self.dirty_count + 1
  self.cached_memory_usage = self.cached_memory_usage + estimate_entry_memory(new_entry)
end

--- Spend a UTXO (mark as spent).
-- Returns the entry for undo data. The entry remains in cache marked as spent.
-- @param txid hash256: transaction ID
-- @param vout number: output index
-- @return table|nil: spent UTXO entry (for undo data) or nil if not found
-- @return string|nil: error message if not found
function CoinView:spend(txid, vout)
  local key = M.outpoint_key(txid, vout)

  -- First, make sure we have the entry (will fetch from disk if needed)
  local entry = self:get(txid, vout)
  if not entry then
    return nil, "UTXO not found"
  end

  -- Create a copy for undo data before modifying
  local undo_entry = M.utxo_entry(
    entry.value, entry.script_pubkey, entry.height, entry.is_coinbase
  )

  -- Check if this is a fresh entry being spent
  -- If FRESH, we can skip the disk write entirely!
  if is_fresh(entry) then
    self.stats.fresh_spent_skipped = self.stats.fresh_spent_skipped + 1
    -- Remove from cache and dirty list entirely - no disk operation needed
    if self.dirty_list[key] then
      self.dirty_list[key] = nil
      self.dirty_count = self.dirty_count - 1
    end
    self.cached_memory_usage = self.cached_memory_usage - estimate_entry_memory(entry)
    self.cache[key] = nil
    return undo_entry
  end

  -- Not fresh - mark as spent and dirty
  -- The entry stays in cache to track that we need to delete from disk
  entry.spent = true
  if not is_dirty(entry) then
    set_dirty(entry)
    self.dirty_list[key] = true
    self.dirty_count = self.dirty_count + 1
  end

  return undo_entry
end

--- Prefetch a block's coins from disk with parallel point reads.
-- Reads, concurrently, every key in input_keys / output_keys that is not
-- already in the cache (a cached entry or tombstone is authoritative and is
-- never overridden).  Present input coins are inserted into the cache as
-- CLEAN entries, exactly as CoinView:get's miss path would insert them
-- (same deserializer, flags = 0, same memory accounting).  Keys found absent
-- are returned as a set; CoinView:add / :have consult it in place of their
-- own disk probe.  Output keys found PRESENT are not cached (the serial
-- probe runs for them as before).
--
-- Verdict-neutral by construction: it only moves reads the serial pass would
-- make anyway to an earlier point with no intervening disk write (the block's
-- writes land in its single flush at the end of connect_block), and a key
-- whose parallel read errored is left to the serial path.
-- @return set (key -> true) of keys absent on disk, or nil if unavailable
function CoinView:prefetch(input_keys, output_keys, nthreads)
  local storage = self.storage
  if not storage.parallel_get then return nil end
  local cache = self.cache
  local keys, kinds, seen = {}, {}, {}
  local n = 0
  for i = 1, #input_keys do
    local k = input_keys[i]
    if cache[k] == nil and not seen[k] then
      seen[k] = true
      n = n + 1; keys[n] = k; kinds[n] = true
    end
  end
  for i = 1, #output_keys do
    local k = output_keys[i]
    if cache[k] == nil and not seen[k] then
      seen[k] = true
      n = n + 1; keys[n] = k; kinds[n] = false
    end
  end
  local absent = {}
  if n == 0 then return absent end
  local res = storage.parallel_get(storage_mod.CF.UTXO, keys, 36, nthreads)
  if not res then return nil end
  for i = 1, n do
    local v = res[i]
    if v == false then
      absent[keys[i]] = true
    elseif v and kinds[i] then
      -- A record that fails to decode is left uncached so the serial get
      -- raises the same error at the same point it always did.
      local ok, entry = pcall(M.deserialize_utxo_entry, v)
      if ok and entry then
        self.stats.disk_reads = self.stats.disk_reads + 1
        entry.flags = 0
        cache[keys[i]] = entry
        self.cached_memory_usage = self.cached_memory_usage + estimate_entry_memory(entry)
      end
    end
  end
  return absent
end

--- Check if cache should be flushed based on memory usage.
-- @return boolean
function CoinView:should_flush()
  return self.cached_memory_usage >= self.max_cache_bytes
end

--- Flush dirty entries to disk.
-- Writes modified entries and deletes spent entries.
-- @param reallocate boolean: if true, clear cache after flush (default: false)
-- @param extra_batch_fn function|nil: optional callback(batch) to add extra
--        operations to the same atomic write batch (e.g. chain tip update)
-- @param sync boolean|nil: if true, force sync write (default: false)
-- @param reorg_batch table|nil: optional shared write-batch (Pattern D
--        multi-block atomicity).  When provided, dirty UTXO entries +
--        extra_batch_fn ops are APPENDED to this batch instead of
--        committed; the caller (multi-block reorg) is responsible for
--        eventually calling batch.write() on the shared batch.  In this
--        mode, the per-flush write/clear of self._persistent_batch is
--        skipped — there is no on-disk state visible until the shared
--        batch commits.  Dirty tracking and cache flag clearing still
--        happen so subsequent disconnect/connect_block calls within the
--        same reorg don't re-emit the same ops.  See
--        ChainState:accept_side_branch_block.
function CoinView:flush(reallocate, extra_batch_fn, sync, reorg_batch)
  if self.dirty_count == 0 and not extra_batch_fn then return end

  -- Reuse persistent batch to avoid create/destroy overhead per flush.
  -- In Pattern D multi-block reorg mode, append to the caller-supplied
  -- shared batch instead so the entire disconnect+connect sequence
  -- commits as a single atomic write.
  local batch
  if reorg_batch then
    batch = reorg_batch  -- do NOT clear; appending to shared batch
  else
    batch = self._persistent_batch
    batch.clear()
  end
  local writes = 0
  local deletes = 0
  local _pf0 = PROF_ON and perf.now()

  -- WRITE BEFORE FORGET (Core CCoinsViewCache::Flush: the cache is cleared
  -- only after BatchWrite succeeds).  Phase 1 builds the batch WITHOUT
  -- touching the cache; phase 3 drops spent entries / clears dirty flags
  -- only after the write returned.  Pre-fix the cache was mutated first, so
  -- a failed write had already dropped spent entries from the cache: a later
  -- read fell through to disk, where the coin was still unspent.
  local spent_keys = {}
  local written_entries = {}
  local written_keys = {}
  for key, _ in pairs(self.dirty_list) do
    local entry = self.cache[key]
    if entry then
      if entry.spent then
        -- Delete from disk (entry was spent and was on disk)
        batch.delete(storage_mod.CF.UTXO, key)
        deletes = deletes + 1
        spent_keys[#spent_keys + 1] = key
      else
        -- Write to disk
        local data = M.serialize_utxo_entry(entry)
        batch.put(storage_mod.CF.UTXO, key, data)
        writes = writes + 1
        written_entries[#written_entries + 1] = entry
        written_keys[#written_keys + 1] = key
      end
    end
  end

  -- Allow caller to add extra operations (e.g. chain tip) to the same batch
  if extra_batch_fn then
    extra_batch_fn(batch)
  end

  -- Phase 2: execute batch — UNLESS we're in Pattern D deferred mode, where
  -- the caller (accept_side_branch_block) commits the shared batch once at
  -- the end of the multi-block reorg.
  -- A failed write is retried once; a second failure is a fatal internal
  -- error (Core FatalError "Failed to write to coin database" -> AbortNode):
  -- the latch stops every connect/submit/mempool path and the shutdown skips
  -- the chainstate flush.  The cache is untouched either way.
  local _pf1 = _pf0 and perf.now()
  if not reorg_batch then
    local ok_w, err_w = pcall(batch.write, sync or false)
    if not ok_w then
      if not fault.is_system_fault(err_w) then error(err_w, 0) end
      print("[CHAINSTATE-WRITE] coins/tip batch write failed, retrying once: "
        .. tostring(err_w))
      local ok_w2, err_w2 = pcall(batch.write, sync or false)
      if not ok_w2 then
        fault.latch("chainstate batch write failed twice: " .. tostring(err_w2))
        fault.raise("chainstate batch write failed: " .. tostring(err_w2))
      end
    end
  end

  -- Phase 3: forget — only now that the write returned.
  for i = 1, #spent_keys do
    local key = spent_keys[i]
    local entry = self.cache[key]
    if entry then
      -- In Pattern D deferred mode, KEEP the spent entry in cache
      -- (with spent=true) so subsequent CoinView:have / :get during
      -- the same multi-block reorg see the spent state from cache
      -- instead of falling through to disk — the disk delete is
      -- queued in the shared batch and won't be visible until the
      -- final commit.  Clear the dirty flag so the next flush
      -- doesn't double-emit the delete.
      if reorg_batch then
        clear_flags(entry)
        self.batch_pending[key] = true
      else
        -- Non-deferred path: drop the entry from cache (the disk
        -- delete is committed, so the disk read fallback after this
        -- point correctly returns nil).
        self.cached_memory_usage = self.cached_memory_usage
          - estimate_entry_memory(entry)
        self.cache[key] = nil
      end
    end
  end
  for i = 1, #written_entries do
    clear_flags(written_entries[i])
  end
  if reorg_batch then
    -- The puts are only in the uncommitted shared batch: disk still holds
    -- the pre-reorg state for these keys (absent, or a coin a disconnect
    -- just restored), so their cache entries must survive eviction too.
    for i = 1, #written_keys do
      self.batch_pending[written_keys[i]] = true
    end
  end
  if _pf0 then
    -- [CB-PROF] split of the per-block flush: Lua side (dirty-set walk,
    -- serialization, batch building incl. caller extras) vs the RocksDB
    -- write call itself (WAL append / memtable insert).
    prof_add("flush_lua", _pf1 - _pf0, writes + deletes)
    prof_add("flush_dbwrite", perf.now() - _pf1)
  end

  -- Update stats
  self.stats.disk_writes = self.stats.disk_writes + writes
  self.stats.disk_deletes = self.stats.disk_deletes + deletes
  self.stats.flushes = self.stats.flushes + 1

  -- Clear dirty tracking
  self.dirty_list = {}
  self.dirty_count = 0

  -- Optionally reallocate (clear) the cache
  local pending = self.batch_pending
  if reallocate then
    -- F0: entries whose state lives only in an uncommitted reorg batch are
    -- never dropped (Core: Uncache/Flush never forget a modification before
    -- it is written to the parent view).
    local kept, kept_usage = {}, 0
    for key, _ in pairs(pending) do
      local entry = self.cache[key]
      if entry then
        kept[key] = entry
        kept_usage = kept_usage + estimate_entry_memory(entry)
      end
    end
    self.cache = kept
    self.cached_memory_usage = kept_usage
    -- Incremental GC step to nudge collection without traversing the
    -- entire heap (full collect on a multi-GB heap causes GC thrashing).
    collectgarbage("step", 100)
  else
    -- Evict clean entries when cache exceeds the limit.
    -- LuaJIT doesn't shrink hash tables on deletion, so we rebuild
    -- the table with only the entries we want to keep.  This forces
    -- a fresh allocation and lets the old table be GC'd.
    if self.cached_memory_usage > self.max_cache_bytes then
      local new_cache = {}
      local new_usage = 0
      local target = self.max_cache_bytes / 4
      for key, entry in pairs(self.cache) do
        -- F0: a spent tombstone or a written coin whose delete/put is
        -- still only in an uncommitted reorg batch (pending[key]) differs
        -- from disk; dropping it let the next get() read the PRE-reorg
        -- disk record (double spend ACCEPTED inside a reorg branch, or a
        -- restored coin reading as missing).  Only entries whose state
        -- equals disk -- clean and not pending -- are evictable.
        if is_dirty(entry) or pending[key]
            or (new_usage < target and not entry.spent) then
          new_cache[key] = entry
          new_usage = new_usage + estimate_entry_memory(entry)
        end
      end
      self.cache = new_cache
      self.cached_memory_usage = new_usage
      -- Incremental GC step to nudge collection of the old table
      collectgarbage("step", 100)
    end
  end
end

--- Sync dirty entries to disk without clearing the cache.
-- Like flush but keeps entries in cache (just clears dirty flags).
function CoinView:sync()
  self:flush(false)
end

--- Clear the cache without flushing.
-- WARNING: This will lose unflushed changes!
function CoinView:clear_cache()
  self.cache = {}
  self.dirty_list = {}
  self.dirty_count = 0
  self.cached_memory_usage = 0
  self.batch_pending = {}
end

--- The caller-owned reorg batch has been written: every key it touched now
-- reads the same from disk as from the cache, so those entries become
-- ordinary (evictable) clean entries again.
function CoinView:reorg_batch_committed()
  self.batch_pending = {}
end

--- Discard all dirty (uncommitted) cache mutations.
-- Used by connect_block on validation failure: if we're partway through a
-- block and `assert(...)` fires (e.g. tapscript SCRIPT_SIZE), the in-memory
-- cache has already been mutated by `:spend(...)` and `:add(...)` calls for
-- earlier transactions in the block. The flush at the end of connect_block
-- never ran, so on-disk state is still consistent — but the cache contains
-- spent entries and fresh adds that don't exist on disk. A retry of the same
-- block (or a sibling block) would then see "Missing UTXO" because spent
-- entries return nil from :get(). This method drops every dirty entry
-- (spent or fresh-added) so the cache mirrors disk again. Clean entries
-- are kept (they are read-only caches, not mutations).
--
-- Closes the secondary symptom of the 944,186 wedge: tapscript SCRIPT_SIZE
-- failed mid-block, then retries reported "Missing UTXO for input 1 of tx
-- 98a09ed2..." because that tx's input had been pre-spent in the cache by
-- the failed first attempt.
function CoinView:discard_dirty()
  for key, _ in pairs(self.dirty_list) do
    local entry = self.cache[key]
    if entry then
      self.cached_memory_usage = self.cached_memory_usage - estimate_entry_memory(entry)
      self.cache[key] = nil
    end
  end
  self.dirty_list = {}
  self.dirty_count = 0
end

--- Remove an entry from cache if it's not dirty.
-- Used to free memory for entries we don't need anymore.
-- @param txid hash256: transaction ID
-- @param vout number: output index
function CoinView:uncache(txid, vout)
  local key = M.outpoint_key(txid, vout)
  local entry = self.cache[key]
  if entry and not is_dirty(entry) then
    self.cached_memory_usage = self.cached_memory_usage - estimate_entry_memory(entry)
    self.cache[key] = nil
  end
end

--- Get the number of entries in cache.
-- @return number
function CoinView:get_cache_size()
  local count = 0
  for _ in pairs(self.cache) do
    count = count + 1
  end
  return count
end

--- Get the number of dirty entries.
-- @return number
function CoinView:get_dirty_count()
  return self.dirty_count
end

--- Get estimated memory usage in bytes.
-- @return number
function CoinView:get_memory_usage()
  return self.cached_memory_usage
end

--- Get cache statistics.
-- @return table: stats including hits, misses, disk operations, etc.
function CoinView:cache_stats()
  local total_lookups = self.stats.hits + self.stats.misses
  return {
    -- Lookup stats
    hits = self.stats.hits,
    misses = self.stats.misses,
    hit_rate = total_lookups > 0 and (self.stats.hits / total_lookups) or 0,

    -- Cache state
    count = self:get_cache_size(),
    dirty_count = self.dirty_count,
    memory_usage = self.cached_memory_usage,
    max_memory = self.max_cache_bytes,

    -- I/O stats
    disk_reads = self.stats.disk_reads,
    disk_writes = self.stats.disk_writes,
    disk_deletes = self.stats.disk_deletes,
    flushes = self.stats.flushes,

    -- Optimization stats
    fresh_spent_skipped = self.stats.fresh_spent_skipped,
  }
end

--- Perform a sanity check on the cache state.
-- Verifies internal consistency (for debugging).
-- @return boolean: true if consistent
-- @return string|nil: error message if inconsistent
function CoinView:sanity_check()
  local computed_dirty = 0
  local computed_memory = 0

  for key, entry in pairs(self.cache) do
    computed_memory = computed_memory + estimate_entry_memory(entry)

    if is_dirty(entry) then
      computed_dirty = computed_dirty + 1
      if not self.dirty_list[key] then
        return false, "dirty entry not in dirty_list: " .. key
      end
    end

    -- Spent entries must be dirty (unless fresh, in which case they're removed)
    if entry.spent and not is_dirty(entry) then
      return false, "spent entry not dirty: " .. key
    end

    -- An unspent entry shouldn't be fresh if not dirty
    if not entry.spent and is_fresh(entry) and not is_dirty(entry) then
      return false, "fresh but not dirty entry: " .. key
    end
  end

  -- Verify dirty list matches
  for key in pairs(self.dirty_list) do
    local entry = self.cache[key]
    if not entry or not is_dirty(entry) then
      return false, "dirty_list entry not in cache or not dirty: " .. key
    end
  end

  if computed_dirty ~= self.dirty_count then
    return false, string.format("dirty_count mismatch: computed=%d, tracked=%d",
      computed_dirty, self.dirty_count)
  end

  return true
end

--------------------------------------------------------------------------------
-- ChainState Manager
--------------------------------------------------------------------------------

local ChainState = {}
ChainState.__index = ChainState

function M.new_chain_state(storage, network, opts)
  local self = setmetatable({}, ChainState)
  self.storage = storage
  self.network = network or consensus.networks.mainnet
  self.coin_view = M.new_coin_view(storage, opts)
  self.tip_hash = nil
  self.tip_height = -1
  -- Optional block pruner (lunarblock.prune).  nil ⇒ archive node (pruning
  -- disabled = the default).  Wired by main.lua via :set_pruner after the
  -- pruner is built from --prune.  accept_side_branch_block consults it to
  -- decide the reorg-depth bound: archive nodes follow the most-work chain to
  -- ANY depth (Core parity — no reorg cap); pruned nodes are bounded by the
  -- retained undo-block window.
  self.pruner = nil
  -- Set of invalidated block hashes (keyed by hash bytes for fast lookup)
  self.invalid_blocks = {}
  -- Core CBlockIndex::nSequenceId, the equal-work tie-break of chain
  -- selection (see ChainState:block_sequence_id).  In memory only, as in
  -- Core: ids start at SEQ_ID_INIT_FROM_DISK + 1 on every start.
  self.block_seq = {}
  self.next_block_seq = 2
  -- Active tip loaded at init (Core marks that chain SEQ_ID_BEST_CHAIN_FROM_DISK).
  self.boot_tip_hash = nil
  self.boot_tip_height = -1
  -- Signature verification cache (avoids re-verifying scripts during IBD/reorg)
  self.sig_cache = sig_cache.new(50000)
  -- Optional notification callbacks (for ZMQ, etc.)
  self.callbacks = {
    on_block_connected = nil,     -- function(block_hash, block_data)
    on_block_disconnected = nil,  -- function(block_hash)
  }
  -- Pattern C0 (2026-05-06): inline txindex maintenance.  When enabled,
  -- connect_block writes (txid → block_hash || height_le) into CF.TX_INDEX
  -- inside the per-block atomic batch, and disconnect_block deletes those
  -- same keys inside the disconnect batch.  This is the lunarblock analog
  -- of bitcoin-core/src/index/txindex.cpp's CustomAppend / CustomRemove
  -- via BaseIndex::BlockConnected / BlockDisconnected.  See findings
  -- CORE-PARITY-AUDIT/_txindex-revert-on-reorg-fleet-result-2026-05-05.md.
  --
  -- The value layout is `block_hash (32B) || height (4B LE)` so the
  -- existing rpc.lua / rest.lua getrawtransaction reader (which reads
  -- bytes 1..32 as the block hash) keeps working unmodified.  Wiring is
  -- inline rather than via indexmanager.lua / txindex.lua because those
  -- modules were never plumbed into the block-connect callback (dead code
  -- today, only exercised by spec/txindex_spec.lua).  Inline wiring is
  -- the smallest correct fix per the 2026-05-05 audit.
  self.txindex_enabled = false
  -- BUG-3 fix: track whether a snapshot has already been activated.
  -- Core validation.cpp:5600-5601 stores m_from_snapshot_blockhash and
  -- refuses a second ActivateSnapshot call.
  self.from_snapshot_blockhash = nil
  -- BIP-157 Phase 2 (2026-05-07): inline block-filter index maintenance.
  -- Pattern C0 sibling for blockfilterindex.  When enabled, connect_block
  -- builds the BIP-158 basic GCS filter for the block (using the spent
  -- script_pubkeys we already collect into block_undo) and writes
  --   CF.BLOCK_FILTER[block_hash]            -> {filter_hash, filter_header,
  --                                              filter_data}
  --   CF.BLOCK_FILTER_HEIGHT[height (4B BE)] -> block_hash
  --   CF.META["filterindex_height"]          -> height (4B LE)
  --   CF.META["filterindex_last_header"]     -> filter_header (32B)
  -- inside the per-block atomic batch.  disconnect_block deletes those
  -- same keys atomically and rewinds last_header to the previous block's
  -- filter header (read from CF.BLOCK_FILTER_HEIGHT[height-1] before the
  -- batch commits — symmetric with bitcoin-core's
  -- src/index/blockfilterindex.cpp::CustomRemove which does
  --   m_last_header = ReadFilterHeader(block.height - 1, *block.prev_hash))
  -- Wiring is inline rather than via indexmanager.lua / blockfilter.lua's
  -- new_index() because those modules' put_filter / disconnect_block call
  -- self.storage.batch() directly (their own mini-batch), which would
  -- leave a window where chain_tip rewound but the filter index didn't
  -- (or vice versa) on a hard crash mid-reorg.  Rolling the writes into
  -- the connect/disconnect atomic batch (and the multi-block reorg
  -- batch via Pattern D) is the smallest correct fix.
  self.filterindex_enabled = false
  -- coinstatsindex (2026-06-08): per-height MuHash3072 + cumulative stats.
  -- Mirrors bitcoin-core/src/index/coinstatsindex.cpp (CustomAppend /
  -- RevertBlock).  When enabled, connect_block writes a per-height snapshot
  --   CF.COIN_STATS[height (4B BE)] -> CoinStatsRecord (serialised below)
  -- and disconnect_block removes that snapshot and rolls the running
  -- accumulator back to the H-1 snapshot's persisted state.  gettxoutsetinfo
  -- with a hash_or_height arg reads the snapshot directly.
  -- Off by default (DEFAULT_COINSTATSINDEX = false in Core).
  self.coinstatsindex_enabled = false
  -- In-memory un-finalized MuHash3072 accumulator.  nil when
  -- coinstatsindex_enabled is false or before the first connect_block.
  -- After :init() it is restored from the on-disk snapshot at tip height
  -- (or initialised as a fresh empty accumulator for genesis-synced nodes).
  self._csi_mh = nil
  -- Running cumulative totals (mirrors Core's DBVal fields).
  self._csi_txouts    = 0
  self._csi_bogosize  = 0
  self._csi_total_amt = 0
  -- txospenderindex (2026-06-12): inline "spent outpoint -> spending tx" index.
  -- Mirrors bitcoin-core/src/index/txospenderindex.cpp (CustomAppend /
  -- CustomRemove).  When enabled, connect_block writes, for every non-coinbase
  -- input of every tx in the block, CF.TXO_SPENDER[spent_outpoint] ->
  -- (spending_txid || block_hash || tx_len || tx_bytes), inside the same atomic
  -- batch as chain_tip.  disconnect_block RE-DERIVES those keys from the
  -- disconnected block's OWN inputs and deletes them (reorg-safe, no undo data
  -- needed — exactly Core's CustomRemove(BuildSpenderPositions(block))).  Off by
  -- default (Core DEFAULT_TXOSPENDERINDEX = false).  Data source for the
  -- CONFIRMED-spend path of the gettxspendingprevout RPC.
  self.txospenderindex_enabled = false
  -- W77-CB: rolling-window sub-phase breakdown of connect_block.  W75-CONN
  -- in sync.lua measures the callback as a black box (cb_avg ≈ 700–850ms
  -- during IBD, dominating the ~900ms/block budget).  This inner window
  -- breaks that time into tx_loop / parallel_verify / undo_write /
  -- utxo_flush / callback so we can identify which phase is actually slow.
  self.cb_log_every = 500
  self.cb_lifetime = 0
  self.cb_win = { n = 0, tx_loop_t = 0, parallel_t = 0, undo_t = 0,
                  flush_t = 0, cb_t = 0, total_t = 0,
                  tx_max = 0, flush_max = 0, total_max = 0 }
  return self
end

-- Late toggle for txindex.  Used by main.lua after parse_args to flip the
-- flag on without forcing every test/harness to wire constructor args.
-- Disabled-by-default to keep IBD perf identical for the live mainnet
-- node (which is intentionally not restarted in the Pattern C0 wave).
function ChainState:set_txindex_enabled(enabled)
  self.txindex_enabled = enabled and true or false
end

-- Wire the block pruner (lunarblock.prune) so the reorg orchestrator can tell
-- an archive node (unbounded reorg, Core parity) from a pruned one (reorg
-- bounded by the retained undo-block window).  Called by main.lua after the
-- pruner is constructed from --prune.  nil / disabled pruner ⇒ archive.
function ChainState:set_pruner(pruner)
  self.pruner = pruner
end

-- Late toggle for BIP-157 block-filter index.  Mirrors set_txindex_enabled.
-- Off by default so the live mainnet IBD path is bit-for-bit unchanged
-- unless the operator passes --blockfilterindex on next restart.
function ChainState:set_filterindex_enabled(enabled)
  self.filterindex_enabled = enabled and true or false
end

-- Late toggle for the coinstatsindex.  Off by default (matches Core's
-- DEFAULT_COINSTATSINDEX = false).  Must be called BEFORE :init() so the
-- in-memory accumulator is seeded from the tip snapshot.
function ChainState:set_coinstatsindex_enabled(enabled)
  self.coinstatsindex_enabled = enabled and true or false
end

-- Late toggle for the txospenderindex.  Off by default (matches Core's
-- DEFAULT_TXOSPENDERINDEX = false).  Like txindex/filterindex, the index is
-- maintained inline inside connect_block / disconnect_block, so it advances
-- atomically with the chain tip; no separate background catch-up is needed for
-- a from-genesis IBD.  (A backfill on an already-synced node would walk the
-- block store the same way reindex_chainstate does, but the default flow is to
-- enable it before sync.)
function ChainState:set_txospenderindex_enabled(enabled)
  self.txospenderindex_enabled = enabled and true or false
end

-- txospenderindex query: return the on-chain tx that spent `outpoint`, or nil
-- when the outpoint is unspent on-chain (or the index is disabled).  Mirrors
-- Core TxoSpenderIndex::FindSpender (std::nullopt when unspent).
--   outpoint = { hash = <hash256>, index = <uint32> }
-- Returns, on a hit:
--   { spending_txid = <hash256>, block_hash = <hash256>, spending_tx_bytes = <string> }
function ChainState:find_spender(outpoint)
  if not self.txospenderindex_enabled then
    return nil
  end
  local kw = serialize.buffer_writer()
  kw.write_bytes(outpoint.hash.bytes)
  kw.write_u32le(outpoint.index)
  local data = self.storage.get(storage_mod.CF.TXO_SPENDER, kw.result())
  if not data or #data < 32 + 32 + 4 then
    return nil
  end
  local r = serialize.buffer_reader(data)
  local spending_txid = types.hash256(r.read_bytes(32))
  local block_hash    = types.hash256(r.read_bytes(32))
  local tx_len        = r.read_u32le()
  local spending_tx_bytes = r.read_bytes(tx_len)
  return {
    spending_txid = spending_txid,
    block_hash = block_hash,
    spending_tx_bytes = spending_tx_bytes,
  }
end

-- ── CoinStatsRecord helpers ─────────────────────────────────────────────────
-- Per-height record persisted in CF.COIN_STATS under a 4-byte big-endian
-- height key.  Mirrors clearbit's CoinStats / index/coinstatsindex.cpp DBVal.
--
-- On-disk layout (all little-endian integers unless noted):
--   block_hash  : 32 bytes (raw)
--   height      : uint32 LE
--   mu_num      : 384 bytes (MuHash3072 numerator, LE Num3072)
--   mu_den      : 384 bytes (MuHash3072 denominator, LE Num3072)
--   txouts      : uint64 LE
--   bogosize    : uint64 LE
--   total_amount: int64 LE  (satoshis)
--
-- Total: 32 + 4 + 384 + 384 + 8 + 8 + 8 = 828 bytes.

local CSI_MUHASH_BYTES = 384  -- one Num3072

local function _csi_encode_height(h)
  return string.char(
    math.floor(h / 16777216) % 256,
    math.floor(h / 65536) % 256,
    math.floor(h / 256) % 256,
    h % 256
  )
end

local function _csi_serialize(block_hash_bytes, height, mu, txouts, bogosize, total_amount)
  -- mu:serialize() returns num||den (768 bytes)
  local mu_bytes = mu:serialize()
  local w = serialize.buffer_writer()
  w.write_bytes(block_hash_bytes)          -- 32
  w.write_u32le(height)                    -- 4
  w.write_bytes(mu_bytes)                  -- 768
  w.write_u64le(txouts)                    -- 8
  w.write_u64le(bogosize)                  -- 8
  w.write_i64le(total_amount)              -- 8
  return w.result()
end

-- Returns: block_hash_bytes(32), height, mu, txouts, bogosize, total_amount
-- or nil on error.
local function _csi_deserialize(data)
  if not data or #data < 820 then return nil end
  local r = serialize.buffer_reader(data)
  local hash_bytes = r.read_bytes(32)
  local height     = r.read_u32le()
  local mu_bytes   = r.read_bytes(768)
  local txouts     = r.read_u64le()
  local bogosize   = r.read_u64le()
  local total_amt  = r.read_i64le()
  local muhash_mod = require("lunarblock.muhash")
  local mu = muhash_mod.deserialize(mu_bytes)
  return hash_bytes, height, mu, txouts, bogosize, total_amt
end

-- bogosize contribution for one coin (Core kernel/coinstats.cpp:35-43).
-- 32 (txid) + 4 (vout) + 4 (height<<1|cb code) + 8 (value)
-- + 2 (CompactSize len field) + scriptPubKey.size()
local function _csi_bogosize(script_len)
  return 32 + 4 + 4 + 8 + 2 + script_len
end

--- Serialize one (outpoint, coin) tuple in Bitcoin Core's TxOutSer format
-- (bitcoin-core/src/kernel/coinstats.cpp:46).  This is the per-element
-- payload that ApplyCoinHash feeds into HashWriter (HASH_SERIALIZED) or
-- MuHash3072::Insert (MUHASH).
--
-- Layout (all little-endian):
--   txid    : 32 bytes (raw, on-disk byte order)
--   vout    : uint32 LE (4 bytes)
--   code    : uint32 LE = (nHeight << 1) | fCoinBase   (4 bytes)
--   value   : int64 LE  (8 bytes)
--   scriptPubKey : CompactSize len || raw bytes
--
-- The on-disk UTXO key already encodes (txid || vout LE), so we hand that
-- back unchanged for the first 36 bytes.
--
-- NOTE: forward-declared here (before connect_block) so the coinstatsindex
-- step in connect_block can reference it.  M.serialize_txoutser is set
-- at the original site below so callers that import via M still work.
local function _serialize_txoutser(key, entry)
  -- key is exactly 36 bytes: 32 raw txid + 4 vout LE.
  assert(#key == 36, "txoutser: expected 36-byte UTXO key")
  local code = entry.height * 2 + (entry.is_coinbase and 1 or 0)
  local w = serialize.buffer_writer()
  w.write_bytes(key)
  w.write_u32le(code)
  w.write_i64le(entry.value)
  w.write_varint(#entry.script_pubkey)
  w.write_bytes(entry.script_pubkey)
  return w.result()
end

-- Restore in-memory accumulators from the on-disk snapshot at `height`.
-- Called by :init() when coinstatsindex is enabled and the chain has blocks.
function ChainState:_csi_load_at_height(height)
  local key = _csi_encode_height(height)
  local data = self.storage.get(storage_mod.CF.COIN_STATS, key)
  if data then
    local _h, _ht, mu, txouts, bogosize, total_amt = _csi_deserialize(data)
    if mu then
      self._csi_mh         = mu
      self._csi_txouts     = txouts
      self._csi_bogosize   = bogosize
      self._csi_total_amt  = total_amt
      return true
    end
  end
  return false
end

-- Initialise the in-memory accumulator after :init().  If no snapshot exists
-- at the current tip we do a full UTXO walk (only happens the first time
-- coinstatsindex is enabled on an existing node, and is equivalent to Core's
-- "backfill" on startup with -coinstatsindex on an already-synced node — but
-- for regtest with 150 blocks it is fast).
function ChainState:_csi_bootstrap()
  if not self.coinstatsindex_enabled then return end
  local tip_h = self.tip_height or 0
  if tip_h <= 0 then
    -- Genesis / empty chain: start with a fresh empty accumulator.
    local muhash_mod = require("lunarblock.muhash")
    self._csi_mh        = muhash_mod.new()
    self._csi_txouts    = 0
    self._csi_bogosize  = 0
    self._csi_total_amt = 0
    return
  end
  if self:_csi_load_at_height(tip_h) then
    return  -- found persisted snapshot at tip: done
  end
  -- No snapshot at tip — walk the UTXO set from scratch.
  -- This handles the "first run with --coinstatsindex on existing node" case.
  local muhash_mod = require("lunarblock.muhash")
  local mh = muhash_mod.new()
  local txouts = 0
  local bogosize = 0
  local total_amt = 0
  local iter = self.storage.iterator(storage_mod.CF.UTXO)
  iter.seek_to_first()
  while iter.valid() do
    local key  = iter.key()
    local data = iter.value()
    if key and #key == 36 and data then
      local ok, entry = pcall(M.deserialize_utxo_entry, data)
      if ok and entry then
        local ser = _serialize_txoutser(key, entry)
        mh:insert(ser)
        txouts    = txouts + 1
        bogosize  = bogosize + _csi_bogosize(#entry.script_pubkey)
        total_amt = total_amt + (entry.value or 0)
      end
    end
    iter.next()
  end
  iter.destroy()
  self._csi_mh        = mh
  self._csi_txouts    = txouts
  self._csi_bogosize  = bogosize
  self._csi_total_amt = total_amt
  -- Persist so future restarts are instant.
  local tip_hash_bytes = self.tip_hash and self.tip_hash.bytes or string.rep("\0", 32)
  local rec = _csi_serialize(tip_hash_bytes, tip_h, mh, txouts, bogosize, total_amt)
  local key = _csi_encode_height(tip_h)
  self.storage.put(storage_mod.CF.COIN_STATS, key, rec)
end

-- Read (and cache) the assumeUTXO snapshot base height persisted by
-- HeaderChain:set_snapshot_base_height (sync.lua) under CF.META key
-- "snapshot_base_height" as a u32 LE.  Returns the height, or nil for a
-- genesis-synced / production node that never imported a snapshot.
--
-- (Formerly drove a BIP68 time-lock relaxation for coins at or below
-- base+10, which skipped the lock -- fail-open.  Removed: the pre-base header
-- backfill supplies the window, and a missing one now fails closed.)
function ChainState:get_snapshot_base_height()
  -- _snapshot_base_height: nil = not yet read; false = read, none present.
  if self._snapshot_base_height == nil then
    local data = self.storage.get(self.storage.CF.META, "snapshot_base_height")
    if data and #data >= 4 then
      local r = serialize.buffer_reader(data:sub(1, 4))
      self._snapshot_base_height = r.read_u32le()
    else
      self._snapshot_base_height = false
    end
  end
  if self._snapshot_base_height == false then
    return nil
  end
  return self._snapshot_base_height
end

--------------------------------------------------------------------------------
-- Snapshot record (history below the base is not held)
--------------------------------------------------------------------------------
--
-- A chainstate bootstrapped from a UTXO snapshot (--import-utxo, or the
-- loadtxoutset RPC before its background pass validated) never holds the
-- block bodies below the snapshot base.  Core keeps that fact on disk (the
-- snapshot chainstate's base blockhash, m_from_snapshot_blockhash) and, while
-- the historical chainstate is unfinished, reports getchainstates
-- snapshot_blockhash + validated:false and advertises NODE_NETWORK_LIMITED
-- without NODE_NETWORK, also after a restart (init.cpp:1947).
--
-- lunarblock persists the base blockhash under CF.META "snapshot_blockhash"
-- (32 raw bytes).  Datadirs imported before that key existed are recognised
-- by the snapshot base height HeaderChain:inject_snapshot_base persists
-- (CF.META "snapshot_base_height") plus the base's height-index row.
M.SNAPSHOT_BLOCKHASH_KEY = "snapshot_blockhash"

--- Persist the snapshot base blockhash of this datadir.
-- @param storage table: chainstate storage
-- @param hash hash256: snapshot base block hash
function M.write_snapshot_record(storage, hash)
  storage.put(storage.CF.META, M.SNAPSHOT_BLOCKHASH_KEY, hash.bytes, true)
end

--- Read the snapshot base blockhash of this datadir (uncached).
-- @param storage table: chainstate storage
-- @return hash256|nil: the base hash, or nil for a genesis-synced datadir
function M.read_snapshot_record(storage)
  if not storage or not storage.get or not storage.CF or not storage.CF.META then
    return nil
  end
  local data = storage.get(storage.CF.META, M.SNAPSHOT_BLOCKHASH_KEY)
  if data and #data == 32 then
    return types.hash256(data)
  end
  local hdata = storage.get(storage.CF.META, "snapshot_base_height")
  if hdata and #hdata >= 4 and storage.get_hash_by_height then
    local height = serialize.buffer_reader(hdata:sub(1, 4)).read_u32le()
    return storage.get_hash_by_height(height)
  end
  return nil
end

function ChainState:init()
  -- A loadtxoutset / --import-utxo that crashed or failed while writing the
  -- coins (load_snapshot pass 2) left the in-progress marker: the old coins
  -- are gone and the snapshot's are only partly written.  Never run on that
  -- set.  --import-utxo sets resume_interrupted_snapshot_load because its
  -- load rewrites the whole set and clears the marker.
  if not self.resume_interrupted_snapshot_load then
    local marker = M.read_snapshot_load_marker(self.storage)
    if marker then
      error(string.format(
        "chainstate: a UTXO snapshot load (base %s) was interrupted while "
        .. "writing the coins, so the UTXO set is incomplete. Re-run "
        .. "--import-utxo with the same snapshot to finish it, or start from "
        .. "an empty datadir.",
        types.hash256_hex(types.hash256(marker))), 0)
    end
  end
  local hash, height = self.storage.get_chain_tip()
  if hash then
    self.tip_hash = hash
    self.tip_height = height
  else
    -- No chain tip stored yet: build and connect the genesis block
    self:connect_genesis()
  end
  self.boot_tip_hash = self.tip_hash
  self.boot_tip_height = self.tip_height
  -- Load invalid blocks set from storage
  self:load_invalid_blocks()
  -- Seed the coinstatsindex in-memory accumulator from the tip snapshot
  -- (or do a full UTXO walk if coinstatsindex is freshly enabled on an
  -- existing node — equivalent to Core's backfill on startup).
  self:_csi_bootstrap()
end

--- Build and connect the genesis block to initialize the chain.
-- Called when no chain tip is found in storage (fresh start).
function ChainState:connect_genesis()
  local gen = self.network.genesis

  -- Build the genesis coinbase transaction exactly matching Bitcoin Core
  -- scriptSig: PUSH4(486604799_le) PUSH1(0x04) PUSH_N(message)
  -- Note: Bitcoin Core always uses 486604799 (0x1d00ffff) in genesis scriptSig
  -- regardless of network, as it's hardcoded in CreateGenesisBlock.
  local msg = gen.coinbase_message
  -- 486604799 = 0x1d00ffff, LE = ff ff 00 1d
  local bits_le = "\xff\xff\x00\x1d"
  -- scriptSig: 04 <bits_le> 01 04 <push(message)>. CScript's push of a
  -- message longer than 75 bytes is OP_PUSHDATA1 <len> <message>; testnet4's
  -- 76-byte timestamp needs it (same encoding as HeaderChain:add_genesis).
  local msg_push
  if #msg > 75 then
    msg_push = "\x4c" .. string.char(#msg) .. msg
  else
    msg_push = string.char(#msg) .. msg
  end
  local script_sig = "\x04" .. bits_le .. "\x01\x04" .. msg_push

  local coinbase_input = types.txin(
    types.outpoint(types.hash256_zero(), 0xFFFFFFFF),
    script_sig,
    0xFFFFFFFF
  )

  -- Genesis coinbase output: 50 BTC to pubkey
  -- Use network-specific pubkey if provided, otherwise default to Satoshi's key
  local subsidy = consensus.get_block_subsidy(0)
  local pubkey_hex = gen.coinbase_pubkey_hex or "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"
  local pubkey = ""
  for i = 1, #pubkey_hex, 2 do
    pubkey = pubkey .. string.char(tonumber(pubkey_hex:sub(i, i+1), 16))
  end
  -- OP_PUSH<len> <pubkey> OP_CHECKSIG
  local output_script = string.char(#pubkey) .. pubkey .. "\xac"
  local coinbase_output = types.txout(subsidy, output_script)

  local coinbase_tx = types.transaction(1, {coinbase_input}, {coinbase_output}, 0)

  -- Compute merkle root (single tx)
  local txid = validation.compute_txid(coinbase_tx)
  local merkle_root = txid  -- single tx: merkle root == txid

  -- Build genesis block header with correct merkle root
  local header = types.block_header(
    gen.version,
    types.hash256_zero(),
    merkle_root,
    gen.timestamp,
    gen.bits,
    gen.nonce
  )

  local block_hash = validation.compute_block_hash(header)
  local block = types.block(header, {coinbase_tx})

  -- Store the full block and header
  self.storage.put_block(block_hash, block)
  self.storage.put_header(block_hash, header)
  self.storage.put_height_index(0, block_hash)

  -- DELIBERATELY do NOT add the genesis coinbase output to the UTXO set.
  --
  -- Bitcoin Core's ConnectBlock short-circuits on the genesis hash and
  -- skips connection of its transactions entirely
  -- (bitcoin-core/src/validation.cpp:2337-2343); the genesis coinbase
  -- is therefore unspendable AND absent from the chainstate.  Any UTXO-
  -- set hash (HASH_SERIALIZED via gettxoutsetinfo.hash_serialized_3,
  -- MUHASH via gettxoutsetinfo.hash_type=muhash, or the dumptxoutset
  -- on-wire bytes) is computed over the chainstate, so seeding the
  -- genesis coinbase here makes every cross-impl UTXO-set comparison
  -- diverge from Core by exactly one entry.
  --
  -- Found by Wave 9 reorg-via-submitblock corpus 2026-05-07: lunarblock
  -- post-reorg utxo_after diverged from Core; root cause was this seed
  -- (off-by-one).  Pre-fix dump_snapshot worked around the same gap
  -- with an inline genesis-txid skip (still in tree below); compute_utxo_hash
  -- and compute_muhash had no such workaround so the divergence
  -- surfaced via gettxoutsetinfo.  Fixing at the source keeps every
  -- consumer of CF.UTXO byte-compatible with Core.
  --
  -- See: bitcoin-core/src/validation.cpp ConnectBlock genesis special-case;
  --      CORE-PARITY-AUDIT/_reorg-via-submitblock-fleet-result-2026-05-05.md.

  -- BIP-157/158: build the block filter for genesis (height 0) too.
  -- Bitcoin Core's BlockFilterIndex indexes EVERY connected block including
  -- the genesis (index/blockfilterindex.cpp CustomAppend runs for height 0),
  -- and the genesis filter HEADER is the first link in the chain:
  --   header[0] = SHA256d(SHA256d(genesis_filter) || 0x00*32).
  -- If we skip genesis here, block 1's header chains from all-zero instead of
  -- from the genesis filter header, so EVERY filter header on the chain would
  -- diverge from Core by one link (the `filter` field would still match but
  -- the `header`/getblockfilter "header" would not).  The genesis block has
  -- no inputs to spend (no undo data), so the element set is just the
  -- non-empty, non-OP_RETURN output scriptPubKeys of its coinbase (the P2PK
  -- output → a 1-element filter, matching Core's "014756c0" on regtest).
  -- Mirrors the inline connect_block path; written through the storage's own
  -- batch (genesis is connected exactly once at fresh init, outside the
  -- per-block reorg-atomic flush, so a dedicated batch is sufficient).
  if self.filterindex_enabled then
    local filter_data = blockfilter.build_basic_filter(block, block_hash, nil)
    local filter_hash = blockfilter.compute_filter_hash(filter_data)
    local filter_header = blockfilter.compute_filter_header(
      filter_hash, types.hash256_zero())

    local fw = serialize.buffer_writer()
    fw.write_hash256(filter_hash)
    fw.write_hash256(filter_header)
    fw.write_varstr(filter_data)
    local filter_blob = fw.result()

    local filter_height_key = string.char(0, 0, 0, 0)  -- height 0, 4-byte BE

    local gbatch = self.storage.batch()
    gbatch.put(storage_mod.CF.BLOCK_FILTER, block_hash.bytes, filter_blob)
    gbatch.put(storage_mod.CF.BLOCK_FILTER_HEIGHT, filter_height_key,
               block_hash.bytes)
    gbatch.put(storage_mod.CF.META, "filterindex_height",
               string.char(0, 0, 0, 0))  -- height 0, 4-byte LE
    gbatch.put(storage_mod.CF.META, "filterindex_last_header",
               filter_header.bytes)
    gbatch.write()
    gbatch.destroy()

    -- Seed the in-flight header so the first connect_block (height 1) chains
    -- from the genesis filter header even before its CF.META write lands.
    self._filterindex_pending_header = filter_header
  end

  -- Set chain tip to genesis
  self.tip_hash = block_hash
  self.tip_height = 0
  self.storage.set_chain_tip(block_hash, 0, true)
  -- Seed cumulative tx count (m_chain_tx_count analogue): genesis has exactly
  -- one transaction (the coinbase).  Read by getchaintxstats.
  self.storage.put_chaintx_at_height(0, #block.transactions, true)
end

--- Reindex the chainstate from on-disk blocks. Used to recover from a
-- corrupt UTXO set (e.g., the post-EMFILE wedge documented in
-- project_lunarblock_wedge_2026_04_28).
--
-- Walks CF.UTXO and CF.UNDO and deletes everything, then iterates the
-- height-index from height 1 to header_tip_height, re-executing
-- connect_block on each block in order. The genesis block's UTXO set
-- is reseeded by re-applying the genesis coinbase outputs (same shape
-- as connect_genesis but without put_block, since genesis is already
-- in storage).
--
-- Script validation is skipped during reindex (the blocks were
-- validated when they were first downloaded and the chain tip the
-- header chain knows about is what we trust).
--
-- @param header_tip_height number: the height to replay up to (usually
--        the current header_chain.header_tip_height — the highest
--        block whose body lives in CF.BLOCKS).
-- @param progress_fn function|nil: optional callback (height, total)
--        invoked every 1000 blocks for progress logging.
function ChainState:reindex_chainstate(header_tip_height, progress_fn)
  local _t0 = perf.now()

  -- 1. Wipe CF.UTXO and CF.UNDO. We do this in 64k-key batches so a
  --    multi-million-row UTXO set doesn't become one giant write batch.
  local function wipe_cf(cf, label)
    local iter = self.storage.iterator(cf)
    iter.seek_to_first()
    local batch = self.storage.batch()
    local count = 0
    local total = 0
    while iter.valid() do
      batch.delete(cf, iter.key())
      count = count + 1
      total = total + 1
      if count >= 65536 then
        batch.write(false)
        batch.clear()
        count = 0
        if progress_fn then
          progress_fn(string.format("reindex: wiped %s %d keys", label, total), nil)
        end
      end
      iter.next()
    end
    if count > 0 then
      batch.write(false)
    end
    batch.destroy()
    iter.destroy()
    -- Final sync to make sure the wipe is durable.
    self.storage.set_chain_tip(types.hash256_zero(), 0, true)
    return total
  end

  local utxos_wiped = wipe_cf(storage_mod.CF.UTXO, "CF.UTXO")
  local undos_wiped = wipe_cf(storage_mod.CF.UNDO, "CF.UNDO")
  if progress_fn then
    progress_fn(string.format("reindex: wiped %d utxos, %d undos", utxos_wiped, undos_wiped), nil)
  end

  -- 2. Reset in-memory chainstate.
  self.coin_view:clear_cache()
  self.tip_hash = nil
  self.tip_height = -1

  -- 3. Reseed genesis chain-tip pointer.  We do NOT add the genesis
  --    coinbase to the UTXO set: Core's ConnectBlock short-circuits on
  --    genesis (validation.cpp:2337-2343) and lunarblock's
  --    connect_genesis() now matches that.  Reindexing must produce the
  --    same chainstate as a fresh-from-genesis IBD or every UTXO-set
  --    hash (HASH_SERIALIZED / MUHASH / dumptxoutset bytes) splits from
  --    Core by exactly one entry.
  local gen_hash = self.storage.get_hash_by_height(0)
  if not gen_hash then
    return nil, "reindex: genesis block missing from height index"
  end
  local gen_block = self.storage.get_block(gen_hash)
  if not gen_block then
    return nil, "reindex: genesis block body missing from CF.BLOCKS"
  end
  -- Force a flush() of (now empty) dirty entries that carries the
  -- chain_tip update inside the same atomic batch.  flush()'s
  -- early-return at dirty_count==0 is bypassed because we pass an
  -- extra_batch_fn.
  self.coin_view:flush(false, function(batch)
    local w = serialize.buffer_writer()
    w.write_hash256(gen_hash)
    w.write_u32le(0)
    batch.put(storage_mod.CF.META, "chain_tip", w.result())
    -- Reseed cumulative tx count for genesis (replayed blocks 1..tip rewrite
    -- their own chaintx entries inside connect_block below).
    batch.put(storage_mod.CF.META, self.storage.chaintx_meta_key(0),
              self.storage.encode_chaintx_count(#gen_block.transactions))
  end, true)
  self.tip_hash = gen_hash
  self.tip_height = 0

  -- 4. Replay blocks 1 → header_tip_height.
  local _last_progress_t = perf.now()
  for height = 1, header_tip_height do
    local block_hash = self.storage.get_hash_by_height(height)
    if not block_hash then
      return nil, string.format("reindex: missing height index for h=%d (header_tip=%d)",
        height, header_tip_height)
    end
    local block = self.storage.get_block(block_hash)
    if not block then
      return nil, string.format("reindex: missing block body for h=%d hash=%s",
        height, types.hash256_hex(block_hash))
    end
    -- Skip script validation during reindex: blocks were validated when
    -- they were first downloaded. Use nosync=true (the periodic sync at
    -- every 200 blocks in the IBD loop is mirrored by the explicit
    -- sync flush below every 5000 blocks).
    local ok, err = self:connect_block(
      block, height, block_hash, nil, nil, true, nil, true, nil)
    if not ok then
      return nil, string.format("reindex: connect_block failed at h=%d: %s",
        height, tostring(err))
    end
    if height % 5000 == 0 then
      -- Force fsync to bound recovery cost if reindex is interrupted.
      self.coin_view:flush(false, nil, true)
    end
    if progress_fn and (height % 1000 == 0 or perf.now() - _last_progress_t > 5) then
      progress_fn(nil, height)
      _last_progress_t = perf.now()
    end
  end

  -- 5. Final sync.
  self.coin_view:flush(false, nil, true)
  local _t1 = perf.now()
  return true, string.format("reindex complete: %d blocks in %.1fs",
    header_tip_height, _t1 - _t0)
end

--- Verify post-restart chainstate consistency and auto-rollback if a
--- previously-applied block has missing UTXOs (BUG-REPORT.md fix #3).
---
--- Walks back `max_blocks` from the current tip; for each block, fetches
--- the block body from CF.BLOCKS and checks that every input in the first
--- `txs_per_block` non-coinbase transactions resolves to a UTXO either
--- still in CF.UTXO or in the block's own undo data (i.e. it WAS in
--- CF.UTXO before connect_block spent it). If a block fails the check,
--- we keep walking back (each failed block becomes a candidate for
--- rollback) until we find the highest height H where consistency holds.
--- We then disconnect every block from current tip down to H+1, leaving
--- chain_tip at H. On the next IBD pass, blocks H+1, H+2, ... will be
--- re-downloaded and re-applied — at which point the operator's choices
--- diverge:
---
---   - If the rollback restored consistency, IBD resumes cleanly.
---   - If even the rolled-back state fails to apply the next block (i.e.
---     the corruption is older than `max_blocks`), the bounded retry in
---     sync.lua's connect_pending_blocks (cb_fail_threshold) surfaces a
---     clear "run --reindex-chainstate" error.
---
--- Defence-in-depth: if disconnect_block fails (e.g. missing undo data),
--- we surface the partial-rollback height to the caller so the operator
--- knows the auto-recovery is incomplete and `--reindex-chainstate` is
--- needed.
---
--- @param max_blocks number|nil: how far back to scan (default 200).
---        Anything older than this predates a reasonable crash window;
---        if it's corrupt, --reindex-chainstate is the right tool, not
---        rollback.
--- @param txs_per_block number|nil: number of non-coinbase transactions
---        per block to spot-check (default 5). The wedge symptom (a
---        single tx with a missing input) is detectable from any tx; we
---        don't need to scan all of them on every restart.
--- @return number, number, table: (rolled_back_count, final_tip_height,
---        details_table). details_table has fields:
---          - found_inconsistency: bool
---          - first_bad_height: number|nil  (highest h with missing UTXO)
---          - reason: string|nil  (description of the miss)
---          - undo_missing: bool  (true if a rollback failed for lack of undo)
function ChainState:verify_chainstate_consistency(max_blocks, txs_per_block)
  max_blocks = max_blocks or 200
  txs_per_block = txs_per_block or 5

  local details = {
    found_inconsistency = false,
    first_bad_height = nil,
    reason = nil,
    undo_missing = false,
  }

  if not self.tip_hash or self.tip_height < 1 then
    return 0, self.tip_height or 0, details
  end

  -- Walk back from tip, looking for the highest block whose inputs are
  -- inconsistent with the chainstate. This is the "bad" block we'll roll
  -- back through. Stop at the first height where the invariant holds AND
  -- nothing above it has been flagged. (i.e. first_bad_height tracks the
  -- highest known-bad; we roll back to one below that.)
  local check_until_height = math.max(self.tip_height - max_blocks + 1, 1)
  local h = self.tip_height
  while h >= check_until_height do
    local block_hash = self.storage.get_hash_by_height(h)
    if not block_hash then
      -- Missing height-index entry — inconsistency, but unrelated to UTXO.
      -- Don't trigger rollback for this; it's a separate corruption mode.
      break
    end
    local block_data = self.storage.get(storage_mod.CF.BLOCKS, block_hash.bytes)
    if not block_data then
      -- Block body missing for an applied block: chain_tip diverged from
      -- block storage (Apr 28 wedge symptom). Mark as bad.
      details.found_inconsistency = true
      details.first_bad_height = h
      details.reason = string.format(
        "block body missing for applied height %d (hash=%s)",
        h, types.hash256_hex(block_hash))
      h = h - 1
      goto continue
    end
    local ok_d, block = pcall(serialize.deserialize_block, block_data)
    if not ok_d or not block then
      details.found_inconsistency = true
      details.first_bad_height = h
      details.reason = string.format(
        "block body unparseable at height %d: %s",
        h, tostring(block))
      h = h - 1
      goto continue
    end

    -- For each non-coinbase tx (up to txs_per_block), check inputs.
    -- An input is "consistent" iff its outpoint is either:
    --   (a) currently in CF.UTXO (hasn't been spent since), OR
    --   (b) recorded in this block's undo data (was spent BY this block,
    --       which means it was in CF.UTXO when we connected — fine).
    local block_undo_raw = self.storage.get_undo(block_hash)
    local block_undo = nil
    if block_undo_raw then
      local ok_u, parsed = pcall(M.deserialize_block_undo, block_undo_raw)
      if ok_u then block_undo = parsed end
    end

    local block_consistent = true
    local checked = 0
    for tx_idx = 2, #block.transactions do  -- skip coinbase
      if checked >= txs_per_block then break end
      local tx = block.transactions[tx_idx]
      checked = checked + 1
      for inp_idx, inp in ipairs(tx.inputs) do
        local in_utxo = self.coin_view:get(inp.prev_out.hash, inp.prev_out.index) ~= nil
        local in_undo = false
        if block_undo and block_undo.tx_undo then
          local tx_undo = block_undo.tx_undo[tx_idx - 1]
          if tx_undo and tx_undo.prev_outputs and tx_undo.prev_outputs[inp_idx] then
            in_undo = true
          end
        end
        if not in_utxo and not in_undo then
          block_consistent = false
          details.found_inconsistency = true
          details.first_bad_height = h
          details.reason = string.format(
            "h=%d tx=%s input %d: outpoint %s:%d not in UTXO or undo",
            h, types.hash256_hex(validation.compute_txid(tx)),
            inp_idx,
            types.hash256_hex(inp.prev_out.hash),
            inp.prev_out.index)
          break
        end
      end
      if not block_consistent then break end
    end

    if block_consistent then
      -- Found the highest known-good block. Stop walking back.
      break
    end

    h = h - 1
    ::continue::
  end

  if not details.found_inconsistency then
    return 0, self.tip_height, details
  end

  -- Roll back blocks from current tip down to first_bad_height (inclusive).
  -- Each disconnect uses the block's stored undo data to restore the UTXO
  -- set. If undo data is missing, we cannot safely roll back further; we
  -- stop and surface the partial-recovery height.
  local rollback_target = details.first_bad_height - 1
  if rollback_target < 0 then rollback_target = 0 end

  local rolled = 0
  while self.tip_height > rollback_target do
    local current_height = self.tip_height
    local current_hash = self.tip_hash
    local block_data = self.storage.get(storage_mod.CF.BLOCKS, current_hash.bytes)
    if not block_data then
      -- Missing block body for the current tip: cannot disconnect
      -- properly. Fall back to a manual chain_tip overwrite (advance
      -- the tip pointer down without disconnecting outputs/inputs).
      -- The result is a chainstate that may have stale UTXO entries,
      -- but it's no worse than what triggered the rollback. The
      -- bounded retry in sync.lua will re-download and re-apply.
      details.undo_missing = true
      break
    end
    local ok_d, block = pcall(serialize.deserialize_block, block_data)
    if not ok_d or not block then
      details.undo_missing = true
      break
    end
    -- Compute previous-block hash from the block header.
    local prev_hash = block.header.prev_hash
    local ok_dis, dis_err = self:disconnect_block(block, current_height,
      current_hash, prev_hash)
    if not ok_dis then
      details.undo_missing = true
      details.reason = (details.reason or "") ..
        string.format(" | disconnect_block failed at h=%d: %s",
          current_height, tostring(dis_err))
      break
    end
    rolled = rolled + 1
  end

  -- Make the rollback durable.
  self.coin_view:flush(false, nil, true)

  return rolled, self.tip_height, details
end

--- Load invalid blocks set from persistent storage.
function ChainState:load_invalid_blocks()
  local data = self.storage.get(storage_mod.CF.META, "invalid_blocks")
  if not data then
    self.invalid_blocks = {}
    return
  end

  -- Format: concatenation of 32-byte hashes
  self.invalid_blocks = {}
  local i = 1
  while i + 31 <= #data do
    local hash_bytes = data:sub(i, i + 31)
    self.invalid_blocks[hash_bytes] = true
    i = i + 32
  end
end

--- Save invalid blocks set to persistent storage.
function ChainState:save_invalid_blocks()
  local parts = {}
  for hash_bytes, _ in pairs(self.invalid_blocks) do
    parts[#parts + 1] = hash_bytes
  end
  -- Sort for deterministic ordering
  table.sort(parts)
  local data = table.concat(parts)
  self.storage.put(storage_mod.CF.META, "invalid_blocks", data, true)
end

--- Check if a block is marked as invalid.
-- @param block_hash hash256: The block hash to check
-- @return boolean: true if the block is invalid
function ChainState:is_block_invalid(block_hash)
  return self.invalid_blocks[block_hash.bytes] == true
end

--- Index a block that failed validation on top of the active tip and mark it
--- failed (Core AcceptBlock + ConnectTip -> InvalidBlockFound).
-- Core's AcceptBlock adds the header to the block index and writes the block
-- to disk BEFORE ContextualCheckBlock / ConnectBlock; a verdict there sets
-- BLOCK_FAILED_VALID on that entry, so getchaintips keeps listing it as an
-- "invalid" tip.  The submitblock tip path wrote the header and body only
-- inside the connect batch, so a rejected block left no trace at all.
-- Header, body and the invalid set go in one batch: the body is never
-- indexed without the mark (activate_best_chain would otherwise pick it up
-- as a candidate).  The caller decides that `block_hash` has a verdict.
-- @param block_hash hash256
-- @param header_data string: the 80-byte serialized header
-- @param block_data string: the serialized block
function ChainState:record_failed_block(block_hash, header_data, block_data)
  self.invalid_blocks[block_hash.bytes] = true
  local parts = {}
  for hash_bytes, _ in pairs(self.invalid_blocks) do
    parts[#parts + 1] = hash_bytes
  end
  table.sort(parts)
  local batch = self.storage.batch()
  batch.put(storage_mod.CF.HEADERS, block_hash.bytes, header_data)
  batch.put(storage_mod.CF.BLOCKS, block_hash.bytes, block_data)
  batch.put(storage_mod.CF.META, "invalid_blocks", table.concat(parts))
  local ok, err = pcall(batch.write, true)
  batch.destroy()
  if not ok then error(err, 0) end
end

--- Record that a block body arrived (Core ReceivedBlockTransactions:
--- pindexNew->nSequenceId = nBlockSequenceId++).  The first arrival counts.
-- Recorded where a block enters off the active tip (accept_side_branch_block);
-- a block connected straight onto the tip is not recorded and reads as 1
-- below, i.e. ahead of every side-branch block received since the start.
-- A block whose body is already stored (a reorg or preciousblock re-running
-- the orchestrator on it) keeps the id it reads as now: Core never renumbers.
-- @param hash_bytes string: raw block hash
-- @param height number: the block's height
function ChainState:note_block_received(hash_bytes, height)
  if self.block_seq[hash_bytes] ~= nil then return end
  if self.storage.get(storage_mod.CF.BLOCKS, hash_bytes) ~= nil then
    self.block_seq[hash_bytes] = self:block_sequence_id(hash_bytes, height)
    return
  end
  self.block_seq[hash_bytes] = self.next_block_seq
  self.next_block_seq = self.next_block_seq + 1
end

--- Core nSequenceId of a block, for the equal-work tie-break
--- (CBlockIndexWorkComparator: lower id wins).  Blocks not received since
--- the start read as Core's values after LoadBlockIndex: 0 on the chain that
--- was active at load (SEQ_ID_BEST_CHAIN_FROM_DISK), 1 elsewhere
--- (SEQ_ID_INIT_FROM_DISK).
-- @param hash_bytes string: raw block hash
-- @param height number: the block's height
-- @return number
function ChainState:block_sequence_id(hash_bytes, height)
  local s = self.block_seq[hash_bytes]
  if s then return s end
  local cur, h = self.boot_tip_hash, self.boot_tip_height
  if not cur or height > h then return 1 end
  while h > height do
    local hdr = self.storage.get_header(cur)
    if not hdr then return 1 end
    cur, h = hdr.prev_hash, h - 1
  end
  return cur.bytes == hash_bytes and 0 or 1
end

--------------------------------------------------------------------------------
-- Active-chain lookups in O(depth from the tip) (Core: CChain / FindFork)
--------------------------------------------------------------------------------
-- `self.header_index` (optional, wired by main.lua to the HeaderChain) gives
-- in-memory {header, height} by hash hex.  Without it every lookup falls back
-- to storage.get_header.  The active chain is walked DOWN from the tip lazily
-- and memoized until the tip changes, so a question about height h costs
-- O(tip - h) once -- never a walk to genesis per call (LB-2 / LB-4).

local ZERO32 = string.rep("\0", 32)

-- Parent of `hash` (hash256) and, when known, the height of `hash`.
function ChainState:_parent_of(hash)
  self.parent_steps = (self.parent_steps or 0) + 1
  local hi = self.header_index
  if hi and hi.headers then
    local e = hi.headers[types.hash256_hex(hash)]
    if e then return e.header.prev_hash, e.height end
  end
  self.header_storage_reads = (self.header_storage_reads or 0) + 1
  local hdr = self.storage.get_header(hash)
  return hdr and hdr.prev_hash or nil, nil
end

function ChainState:_active_memo()
  local tip_b = self.tip_hash and self.tip_hash.bytes
  local m = self._amemo
  if not m or m.tip ~= tip_b or m.tip_h ~= self.tip_height then
    m = { tip = tip_b, tip_h = self.tip_height or -1, h2b = {}, b2h = {},
          low = nil, cur = self.tip_hash, cur_h = self.tip_height, done = false }
    self._amemo = m
  end
  return m
end

-- Extend the memoized active-chain walk down to height `h` (inclusive).
function ChainState:_active_extend(m, h)
  while not m.done and (m.low == nil or m.low > h) do
    local cur, ch = m.cur, m.cur_h
    if not cur or not ch or ch < 0 then m.done = true break end
    m.h2b[ch] = cur
    m.b2h[cur.bytes] = ch
    m.low = ch
    if ch == 0 then m.done = true break end
    local prev = self:_parent_of(cur)
    if not prev then m.done = true break end
    m.cur, m.cur_h = prev, ch - 1
  end
end

--- Active-chain block at height h (hash256) or nil.
function ChainState:active_hash_at(h)
  if not h or not self.tip_hash then return nil end
  local m = self:_active_memo()
  if h > m.tip_h or h < 0 then return nil end
  self:_active_extend(m, h)
  return m.h2b[h]
end

--- Height of `hash` if it is on the active chain, else nil.  `floor` bounds
--- the fallback walk for a hash whose height is not in memory.
function ChainState:active_height_of(hash, floor)
  if not hash or not self.tip_hash then return nil end
  local m = self:_active_memo()
  local h = m.b2h[hash.bytes]
  if h then return h end
  local hi = self.header_index
  local e = hi and hi.headers and hi.headers[types.hash256_hex(hash)]
  if e then
    local a = self:active_hash_at(e.height)
    if a and a.bytes == hash.bytes then return e.height end
    return nil
  end
  self:_active_extend(m, floor or 0)
  return m.b2h[hash.bytes]
end

--- Check if a block has an invalid ancestor (itself included).
--- Walks parents only until the first ACTIVE-chain ancestor: blocks on the
--- active chain are valid and so are all of their ancestors, so nothing
--- below the fork point can be invalid.  Cost O(fork depth) (Core: the
--- BLOCK_FAILED_MASK on pprev is checked in O(1); this is the nearest
--- equivalent without a per-entry status word).  Used to walk to genesis on
--- every call (~970k storage reads per side-branch accept, LB-4).
-- @param block_hash hash256: The block hash to check
-- @return boolean: true if any ancestor is invalid
function ChainState:has_invalid_ancestor(block_hash)
  local current_hash = block_hash
  local use_active = self.header_index ~= nil and self.tip_hash ~= nil
  while current_hash do
    if self:is_block_invalid(current_hash) then
      return true
    end
    local prev, h = self:_parent_of(current_hash)
    if use_active and h then
      local a = self:active_hash_at(h)
      if a and a.bytes == current_hash.bytes then return false end
    end
    if not prev or prev.bytes == ZERO32 then
      break
    end
    current_hash = prev
  end
  return false
end

--------------------------------------------------------------------------------
-- BIP30/BIP34 ancestor lookup (Core: pindex->pprev->GetAncestor(BIP34Height))
--------------------------------------------------------------------------------

--- Does the header ancestry of `prev_hash` (at `prev_height`) run through the
-- pinned snapshot base at `base`?  Walks stored headers down to the base once
-- and memoizes the last verified hash, so the steady state (each block's
-- parent is the previously verified block) is O(1).
-- @return boolean
function ChainState:_descends_from_snapshot_base(prev_hash, prev_height, base)
  if not prev_hash or prev_height < base then return false end
  local memo = self._bip30_lineage_ok
  if memo and memo == prev_hash.bytes then return true end
  local au_data = consensus.assumeutxo_for_height(self.network, base)
  if not au_data or type(au_data.blockhash) ~= "string" then return false end
  local cur_hash, cur_height = prev_hash, prev_height
  while cur_height > base do
    if memo and cur_hash.bytes == memo then
      self._bip30_lineage_ok = prev_hash.bytes
      return true
    end
    local hdr = self.storage.get_header(cur_hash)
    if not hdr then return false end
    cur_hash = hdr.prev_hash
    cur_height = cur_height - 1
  end
  if types.hash256_hex(cur_hash) ~= au_data.blockhash then return false end
  self._bip30_lineage_ok = prev_hash.bytes
  return true
end

--- Hash of the ancestor at height `h` of the block being connected at
-- `height` whose parent is `prev_hash` (Core pindex->pprev->GetAncestor(h)).
-- Only used for the BIP34 hash comparison that decides whether BIP30 runs.
--
-- 1. The connected-block height index.  On a genesis-synced chainstate it
--    holds the active chain, which the block extends.
-- 2. SNAPSHOT CHAINSTATE (2026-09-26).  An assumeutxo-bootstrapped datadir
--    never downloads headers below the base (the header chain forward-syncs
--    from the base; only a short pinned tail is grafted), so step 1 misses
--    for BIP34 height 227,931 and BIP30 used to fail OPEN into a HaveCoin
--    probe for every output of every block -- stricter than Core, and a
--    large per-block cost.  Core, which always holds the full header tree,
--    resolves the ancestor through the block's own ancestry.  We do the same
--    as far as our headers go: the block's parent must descend (stored-header
--    walk) from the pinned, hash-verified snapshot base.  That base is a
--    block of this network's canonical chain above the BIP34 height -- the
--    same trust that makes its UTXO set usable at all -- so its (and hence
--    this block's) ancestor at the BIP34 height is the network's BIP34 hash.
--    Any gap in the walk, a base below `h`, a lineage that does not pass
--    through the pinned base, or a network without a BIP34 hash returns nil,
--    which keeps BIP30 enforced (fail-closed, never looser than Core).
-- @return hash256|nil
function ChainState:bip30_ancestor_hash(prev_hash, height, h)
  if height - 1 < h then return nil end
  local stored = self.storage.get_hash_by_height(h)
  if stored then return stored end
  local net = self.network
  if h ~= net.bip34_height or not net.bip34_hash then return nil end
  local base = self:get_snapshot_base_height()
  if not base or base <= h or height <= base then return nil end
  if not self:_descends_from_snapshot_base(prev_hash, height - 1, base) then
    return nil
  end
  return types.hash256_from_hex(net.bip34_hash)
end

--------------------------------------------------------------------------------
-- Connect Block
--------------------------------------------------------------------------------

--- Connect a block to the chain, updating the UTXO set.
-- @param block The block to connect
-- @param height The height of the block
-- @param block_hash The hash of the block
-- @param prev_block_mtp The median time past of the previous block (for BIP68)
-- @param get_block_mtp Function to get MTP for a given height (for BIP68)
-- @param skip_script_validation If true, skip script verification (assumevalid optimization)
-- @param use_parallel If true, attempt parallel signature verification (default: auto)
-- @param nosync If true, skip fsync on flush (caller is responsible for periodic sync)
-- @param caller_batch_fn function|nil: optional callback(batch) to add extra operations
--        (e.g. block/header/height_index storage) to the same atomic write batch
-- @param reorg_batch table|nil: optional shared write-batch (Pattern D
--        multi-block atomicity).  When set, this connect's UTXO/undo/txindex/
--        caller_batch_fn/chain_tip ops are appended to the shared batch
--        instead of committed; the caller (accept_side_branch_block)
--        commits once at the end of the multi-block reorg.
-- @return true on success, nil and error message on failure
function ChainState:connect_block(block, height, block_hash, prev_block_mtp, get_block_mtp, skip_script_validation, use_parallel, nosync, caller_batch_fn, reorg_batch)
  local _cb_t0 = perf.now()

  -- W93 Gate 1 (Core:2339-2343): genesis-hash short-circuit.
  -- "Special case for the genesis block, skipping connection of its transactions
  --  (its coinbase is unspendable)."  Lunarblock's normal entry point is
  -- connect_genesis(), but if connect_block is ever called with the genesis
  -- block (e.g. during replay-from-zero / a reorg test) we must NOT attempt to
  -- look up the (non-existent) coinbase inputs.  We just record the tip and
  -- return.  Reference: bitcoin-core/src/validation.cpp:2339-2343.
  if self.network.genesis_hash then
    local gen_hash = types.hash256_from_hex(self.network.genesis_hash)
    if types.hash256_eq(block_hash, gen_hash) then
      self.tip_hash = block_hash
      self.tip_height = height
      -- Seed the cumulative tx count for genesis (m_chain_tx_count analogue):
      -- 1 transaction (the unspendable coinbase) at height 0.  Direct write —
      -- the genesis path bypasses the per-block atomic batch.
      if self.storage.put_chaintx_at_height then
        local gtx = block.transactions and #block.transactions or 1
        self.storage.put_chaintx_at_height(height, gtx, true)
      end
      return true, 0
    end
  end

  -- W93 Gate 2 (Core:2332-2333): verify that the view's current state
  -- corresponds to the previous block.  Core's `assert(hashPrevBlock ==
  -- view.GetBestBlock())` is a hard invariant — if a caller passed a block
  -- whose parent is not our current tip, we have a programmer bug, not a
  -- consensus failure.  We surface this as an error so callers can recover
  -- rather than killing the node with an assert (Lua's assert is fatal).
  -- Skipped for height == 0 (pre-tip), when reorg_batch is set (the
  -- shared-batch reorg path manages its own tip pointer mid-rewind, so the
  -- in-memory tip_hash temporarily lags behind the on-disk state), AND when
  -- block.header.prev_hash is the zero sentinel (legacy test fixtures use
  -- hash256_zero() as a "don't-care" parent — those callers explicitly opt
  -- out of the tip-link check).
  if height > 0 and not reorg_batch and self.tip_hash and block.header
      and block.header.prev_hash
      and not types.hash256_eq(block.header.prev_hash, types.hash256_zero()) then
    if not types.hash256_eq(self.tip_hash, block.header.prev_hash) then
      return nil, string.format(
        "connect_block: prev_hash mismatch — view tip is %s but block parent is %s",
        types.hash256_hex(self.tip_hash),
        types.hash256_hex(block.header.prev_hash))
    end
  end

  -- Build undo data as we go - one TxUndo per non-coinbase transaction
  local block_undo = M.block_undo({})
  local total_fees = 0
  local total_sigop_cost = 0

  -- Check if BIP68 (CSV) is active at this height
  local enforce_bip68 = height >= self.network.csv_height

  -- ContextualCheckBlock: enforce IsFinalTx for every transaction
  -- (Bitcoin Core validation.cpp:4146). Consensus rule — runs even under
  -- skip_script_validation (assumevalid only skips script verification).
  -- lock_time_cutoff = MTP when BIP-113/CSV is active, block timestamp otherwise.
  local lock_time_cutoff
  if enforce_bip68 and prev_block_mtp then
    lock_time_cutoff = prev_block_mtp
  else
    lock_time_cutoff = block.header.timestamp
  end
  local _pp = PROF_ON and perf.now()
  for _, tx in ipairs(block.transactions) do
    if not mining.is_final_tx(tx, height, lock_time_cutoff) then
      return nil, "non-final transaction: bad-txns-nonfinal"
    end
  end

  -- Coin prefetch: issue every disk read the tx loop below will make (input
  -- coins via CoinView:get, output FRESH probes via CoinView:add, and the
  -- BIP30 HaveCoin probes) up front, in parallel.  MEASURED 2026-09-24: on
  -- the live 650000->675000 R4 slice the validation thread was in pread64
  -- in 234 of 400 /proc samples; [CB-PROF] over 650001-650300 put the serial
  -- input fetch at 1.2-3.8 s and the BIP30 probes at 1.4-3.2 s of a
  -- 3.2-7.0 s connect_block (81-89% of it).  (BIP30 ran there at h>650000 because a
  -- snapshot-booted height index has no block at BIP34 height 227931; since
  -- 2026-09-26 bip30_ancestor_hash resolves it through the pinned snapshot
  -- base lineage, so post-BIP34 blocks skip the BIP30 probes as in Core.)  All decisions
  -- stay in the serial loop; see CoinView:prefetch for why this is
  -- verdict-neutral.  Skipped in shared-batch reorg mode (disk lags the
  -- cache there) and when LUNARBLOCK_PREFETCH_THREADS=0.
  local known_absent = nil
  if not reorg_batch and PREFETCH_THREADS > 0 and #block.transactions > 1
      and self.coin_view.prefetch then
    local _pf0 = PROF_ON and perf.now()
    local in_keys, out_keys = {}, {}
    local ni, no = 0, 0
    local outpoint_key = M.outpoint_key
    for tx_idx, tx in ipairs(block.transactions) do
      if tx_idx > 1 then
        for _, inp in ipairs(tx.inputs) do
          ni = ni + 1
          in_keys[ni] = outpoint_key(inp.prev_out.hash, inp.prev_out.index)
        end
      end
      local txid = validation.compute_txid(tx)
      for vout_idx = 1, #tx.outputs do
        no = no + 1
        out_keys[no] = outpoint_key(txid, vout_idx - 1)
      end
    end
    known_absent = self.coin_view:prefetch(in_keys, out_keys, PREFETCH_THREADS)
    if _pf0 then prof_add("prefetch", perf.now() - _pf0, ni + no) end
  end

  -- BIP-30: tx-overwrite prevention. Per Core validation.cpp:2402-2476,
  -- ConnectBlock enforces "no transaction in this block may have a txid
  -- whose outputs already exist as UTXOs", with two known mainnet
  -- exemption blocks (h=91842, h=91880) that intentionally duplicate
  -- earlier coinbases (IsBIP30Repeat).
  --
  -- Core also short-circuits the check post-BIP34 (since BIP-34 makes
  -- coinbase txids unique by embedding height) but explicitly preserves
  -- enforcement at height >= 1,983,702 because some pre-BIP-34 coinbases
  -- had indicated heights at that level and could collide (BIP34_IMPLIES_
  -- BIP30_LIMIT). W79: wired in bip34_bypasses_bip30() to implement the
  -- proper BIP34-hash-confirmed skip, matching Core's logic exactly.
  --
  -- Pre-fix lunarblock enforced BIP-30 always (correct but over-broad).
  -- The only observable difference is performance: post-BIP34 mainnet IBD
  -- was doing an extra HaveCoin scan per tx per block needlessly. With the
  -- fix, those 700k+ blocks skip the scan. Consensus outcome is identical.
  local enforce_bip30 = not is_bip30_exempt(self.network.name, height, block_hash)
  if enforce_bip30 then
    -- BIP34 bypass: if BIP34 is confirmed active at the canonical hash for
    -- this chain, skip BIP30 for blocks below BIP34_IMPLIES_BIP30_LIMIT.
    -- get_ancestor_hash is Core's pindex->pprev->GetAncestor(h): the
    -- height index, or on a snapshot chainstate the pinned-base lineage
    -- (ChainState:bip30_ancestor_hash).
    local self_ref = self
    local prev_hash = block.header and block.header.prev_hash
    local function get_ancestor_hash(h)
      return self_ref:bip30_ancestor_hash(prev_hash, height, h)
    end
    if bip34_bypasses_bip30(self.network, height, get_ancestor_hash) then
      enforce_bip30 = false
    end
  end
  if enforce_bip30 then
    for _, tx in ipairs(block.transactions) do
      local check_txid = validation.compute_txid(tx)
      for vout_idx = 1, #tx.outputs do
        if self.coin_view:have(check_txid, vout_idx - 1, known_absent) then
          return nil, "bad-txns-BIP30: tried to overwrite transaction"
        end
      end
    end
  end

  -- ---------------------------------------------------------------------------
  -- GetBlockScriptFlags — computed ONCE per block, BEFORE anything that could
  -- skip it.  This single table is the authority for BOTH sigop counting and
  -- script verification, exactly like Core: ConnectBlock computes
  --   const auto flags{GetBlockScriptFlags(*pindex, m_chainman)}
  -- once (validation.cpp:2521) and then feeds the SAME value to
  -- GetTransactionSigOpCost (:2565) and CheckInputScripts (:2596).
  --
  -- Two things this MUST NOT be:
  --   (a) hash-blind.  Sigops used to be counted with a height-only
  --       {p2sh=true, witness=height>=segwit} table that never consulted
  --       script_flag_exceptions.  At mainnet block 170060 the exception value
  --       is SCRIPT_VERIFY_NONE, so Core does NOT add P2SH sigops
  --       (tx_verify.cpp:150-152) and CountWitnessSigOps short-circuits to 0
  --       (interpreter.cpp:2140-2142).  Counting them here inflates the block's
  --       sigop cost relative to Core — a false-reject risk on a consensus
  --       counter.
  --   (b) computed inside the `skip_script_validation` guard.  Sigops are
  --       counted on EVERY connect (assumevalid IBD, reorg replay, import)
  --       while scripts are not, so the flag computation is hoisted out here.
  -- Reference: bitcoin-core/src/validation.cpp:2249-2289, 2521, 2565, 2596;
  --            consensus/tx_verify.cpp:143-162.
  local block_script_flags =
    consensus.get_block_script_flags(self.network, height, block_hash)

  -- Sigop counting consumes the final, exception-aware flags (Core passes the
  -- identical `flags` value to GetTransactionSigOpCost).
  local sigop_flags = block_script_flags

  -- W160 cache key bits are a function of the per-block flag table only
  -- (plus a namespace constant). Computed once, not per input.
  -- Core's SignatureCacheHasher mixes in the FULL flags integer
  -- (sigcache.cpp:39-50). Collapsing BIP34/66/65/CSV/WITNESS into a few
  -- bits dropped TAPROOT and NULLDUMMY. A cache entry that passed under a
  -- looser flag context could be HIT by a later strict-flag context.
  local block_cache_flags = 0
  if block_script_flags.verify_p2sh                then block_cache_flags = block_cache_flags +     1 end
  if block_script_flags.verify_dersig              then block_cache_flags = block_cache_flags +     2 end
  if block_script_flags.verify_checklocktimeverify then block_cache_flags = block_cache_flags +     4 end
  if block_script_flags.verify_checksequenceverify then block_cache_flags = block_cache_flags +     8 end
  if block_script_flags.verify_witness             then block_cache_flags = block_cache_flags +    16 end
  if block_script_flags.verify_nulldummy           then block_cache_flags = block_cache_flags +    32 end
  if block_script_flags.verify_taproot             then block_cache_flags = block_cache_flags +    64 end
  -- Constant namespace offset for the block-connect ("consensus")
  -- verification context, distinguishing these cache entries from any
  -- relay/standardness verification that runs the STANDARD flag set
  -- (STRICTENC, LOW_S, NULLFAIL, MINIMALDATA, MINIMALIF,
  -- WITNESS_PUBKEYTYPE, CONST_SCRIPTCODE — see mempool.lua). NONE of
  -- those are block-consensus flags (GetBlockScriptFlags omits them);
  -- this is purely a cache-key namespace constant, not an enabled flag.
  block_cache_flags = block_cache_flags + 128 + 256 + 512 + 1024 + 2048 + 4096 + 8192

  -- Parallel script verification (Core CCheckQueue shape).
  -- Each worker owns a lua_State and runs the same verify_input_script as
  -- the serial path. LUNARBLOCK_PARALLEL_VERIFY=0/off is a kill switch.
  -- use_parallel=false forces serial; nil = auto (queue if workers exist).
  local script_workers = validation.script_check_workers()
  local parallel_env = os.getenv("LUNARBLOCK_PARALLEL_VERIFY")
  local parallel_kill_switch = (parallel_env == "0") or (parallel_env == "off")
  local use_script_queue = false
  if use_parallel == nil then
    if not parallel_kill_switch and script_workers > 0 and not skip_script_validation then
      use_script_queue = true
    end
  else
    use_script_queue = use_parallel and script_workers > 0 and not parallel_kill_switch
      and not skip_script_validation
  end
  local script_jobs = use_script_queue and {} or nil
  local pending_cache_inserts = use_script_queue and {} or nil

  -- Pattern C0 txindex (see ChainState ctor).  Collect this block's txids
  -- here so we can write them into CF.TX_INDEX inside the atomic batch
  -- below, alongside the UTXO/undo/chain_tip mutations.  An empty list
  -- when txindex is disabled costs nothing.
  local block_txid_bytes = self.txindex_enabled and {} or nil
  if _pp then local n = perf.now(); prof_add("pre", n - _pp); _pp = n end

  for tx_idx, tx in ipairs(block.transactions) do
    local txid = validation.compute_txid(tx)
    local is_coinbase = (tx_idx == 1)

    if block_txid_bytes then
      block_txid_bytes[#block_txid_bytes + 1] = txid.bytes
    end

    if is_coinbase then
      -- Coinbase only has legacy sigops (no UTXOs to look up)
      local coinbase_sigops = validation.get_legacy_sigop_count(tx) * consensus.WITNESS_SCALE_FACTOR
      total_sigop_cost = total_sigop_cost + coinbase_sigops
      -- W93 Gate 14 (Core:2569-2572): bad-blk-sigops also applies after the
      -- coinbase's sigops are counted.  Mirrors Core's per-iteration check.
      if total_sigop_cost > consensus.MAX_BLOCK_SIGOPS_COST then
        return nil, "bad-blk-sigops: too many sigops"
      end
    else
      -- First pass: collect UTXOs and check BIP68 sequence locks
      -- We need to look up all UTXOs before we can check sequence locks
      local utxo_cache = {}  -- inp_idx -> utxo

      if _pp then local n = perf.now(); prof_add("misc", n - _pp); _pp = n end
      for inp_idx, inp in ipairs(tx.inputs) do
        -- Look up the UTXO being spent
        local utxo = self.coin_view:get(inp.prev_out.hash, inp.prev_out.index)
        assert(utxo, string.format("Missing UTXO for input %d of tx %s",
          inp_idx, types.hash256_hex(txid)))
        utxo_cache[inp_idx] = utxo
      end

      -- Build a reverse map from input object identity to index for O(1) lookup.
      -- Avoids O(n) linear scan in get_prev_output / get_utxo_height callbacks.
      local inp_to_idx = {}
      for idx, input in ipairs(tx.inputs) do
        inp_to_idx[input] = idx
      end

      -- Calculate sigop cost for this transaction
      local function get_prev_output(inp)
        local idx = inp_to_idx[inp]
        return idx and utxo_cache[idx] or nil
      end
      if _pp then local n = perf.now(); prof_add("inputs_get", n - _pp, #tx.inputs); _pp = n end
      local tx_sigop_cost = validation.get_transaction_sigop_cost(tx, get_prev_output, sigop_flags)
      total_sigop_cost = total_sigop_cost + tx_sigop_cost

      -- W93 Gate 14 (Core:2569-2572): bad-blk-sigops INSIDE the tx loop so we
      -- bail at the first overflow instead of completing every script
      -- verification in the block.  Core's check runs after every tx; we mirror
      -- that here.  Error string matches Core's BLOCK_CONSENSUS reject reason
      -- ("bad-blk-sigops") so diff-test corpora produce identical rejections.
      if total_sigop_cost > consensus.MAX_BLOCK_SIGOPS_COST then
        return nil, "bad-blk-sigops: too many sigops"
      end

      -- BIP68: Check relative lock-times (sequence locks)
      -- Only enforce if BIP68 is active and we have the required MTP information
      if enforce_bip68 and bip68_version_active(tx.version) and prev_block_mtp and get_block_mtp then
        -- Helper to get UTXO height for each input
        local function get_utxo_height(inp)
          local idx = inp_to_idx[inp]
          return idx and utxo_cache[idx].height or nil
        end

        -- Calculate and check sequence locks.  No snapshot relaxation: a coin
        -- MTP that cannot be computed exactly raises MISSING_ANCESTOR (no
        -- verdict) inside calculate_sequence_locks.
        local snapshot_base_height = self:get_snapshot_base_height()
        local min_height, min_time = validation.calculate_sequence_locks(
          tx, height, get_utxo_height, get_block_mtp, enforce_bip68,
          snapshot_base_height
        )

        assert(validation.check_sequence_locks(min_height, min_time, height, prev_block_mtp),
          string.format("BIP68 sequence locks not satisfied for tx %s (min_height=%d >= %d or min_time=%d >= %d)",
            types.hash256_hex(txid), min_height, height, min_time, prev_block_mtp))
      end

      if _pp then local n = perf.now(); prof_add("sigops_bip68", n - _pp); _pp = n end
      -- Second pass: validate each input and collect undo data
      local input_total = 0
      local tx_undo = M.tx_undo({})

      -- Build prev_outputs once per TX for the Taproot key-path checker.
      -- (utxo_cache is built in the first pass above; lazy because only
      -- Taproot key-path actually needs it.)
      --
      -- HOISTED 2026-08-19. This memo and its closure used to be declared
      -- INSIDE the per-input loop below, so `tx_prev_outputs` was reset to nil
      -- on every iteration and the "build once per tx" it promised never
      -- happened: each input that consulted it rebuilt the whole array. For a
      -- tx with N inputs that is N array allocations plus N*N small tables --
      -- O(N^2) -- which is why individual blocks carrying large consolidation
      -- transactions showed 12-25 SECOND connect times in the [W77-CB] logs
      -- while the median block was ~3.4 s. Declaring it here, in per-tx scope,
      -- makes the comment true. Behaviour is otherwise identical: same values,
      -- same laziness, still built only if a Taproot key-path input asks.
      local tx_prev_outputs = nil
      local tx_cache = nil
      local function get_tx_prev_outputs()
        if tx_prev_outputs then return tx_prev_outputs end
        tx_prev_outputs = {}
        for pi = 1, #tx.inputs do
          local pu = utxo_cache[pi]
          tx_prev_outputs[pi] = { value = pu.value, script_pubkey = pu.script_pubkey }
        end
        return tx_prev_outputs
      end
      -- Core PrecomputedTransactionData: hashPrevouts / hashSequence /
      -- hashOutputs (BIP143) and the BIP341 single-SHA256 siblings are
      -- identical across every input of this tx. Built lazily so a
      -- sigcache hit on every input never hashes the prefix. Shared
      -- across every checker constructed for this tx.
      local function get_tx_cache()
        if tx_cache then return tx_cache end
        tx_cache = validation.precomputed_tx_data(tx, get_tx_prev_outputs())
        return tx_cache
      end

      for inp_idx, inp in ipairs(tx.inputs) do
        local utxo = utxo_cache[inp_idx]

        -- Save the UTXO for undo data BEFORE spending
        tx_undo.prev_outputs[inp_idx] = M.utxo_entry(
          utxo.value, utxo.script_pubkey, utxo.height, utxo.is_coinbase
        )

        -- Coinbase maturity check.
        -- Core: tx_verify.cpp:179-182 "bad-txns-premature-spend-of-coinbase".
        if utxo.is_coinbase then
          assert(height - utxo.height >= consensus.COINBASE_MATURITY,
            string.format("bad-txns-premature-spend-of-coinbase: tried to spend coinbase at depth %d",
              height - utxo.height))
        end

        -- Per-input amount MoneyRange check (CVE-2010-5139 defense on inputs).
        -- Core: tx_verify.cpp:186 "bad-txns-inputvalues-outofrange":
        --   nValueIn += coin.out.nValue;
        --   if (!MoneyRange(coin.out.nValue) || !MoneyRange(nValueIn))
        -- Check individual input value first, then the running sum.
        assert(consensus.is_valid_amount(utxo.value),
          "bad-txns-inputvalues-outofrange: input value out of range")
        assert(consensus.is_valid_amount(input_total + utxo.value),
          "bad-txns-inputvalues-outofrange: accumulated input value out of range")

        -- Script verification (skip if assumevalid optimization is active)
        if not skip_script_validation then
          -- W160 BUG-9 fix: cache key must use wtxid (witness-bearing) not
          -- txid (non-witness). sig_cache.lua:6-7 documents the contract:
          -- "Callers should pass the wtxid (witness txid) so that segwit
          -- witness mutation produces a cache miss". Using txid here meant
          -- a SegWit tx with a malleated witness had the same cache key
          -- as the canonical tx → cache HIT on the malleated witness →
          -- invalid signature admitted. Core uses wtxid in
          -- SignatureCacheHasher::ComputeEntry (sigcache.cpp:39-50).
          local wtxid_bytes = validation.compute_wtxid(tx).bytes

          -- Check signature cache first
          if self.sig_cache:lookup(wtxid_bytes, inp_idx, block_cache_flags) then
            goto skip_verification
          end

          -- Taproot rules follow the block's script flags, not the
          -- deployment height: Core's GetBlockScriptFlags sets
          -- SCRIPT_VERIFY_TAPROOT for every block except the listed
          -- exceptions, and PrecomputedTransactionData::Init always hashes
          -- every input's spent output.  Gating on taproot_height left a
          -- witness v1 spend below 709632 checked with a one-element
          -- prevout vector: a wrong BIP341 sighash (valid blocks rejected)
          -- and a nil index under ANYONECANPAY at input > 0.
          local taproot_active = block_script_flags.verify_taproot and true or false
          local job = {
            tx = tx,
            input_index = inp_idx - 1,
            amount = utxo.value,
            script_pubkey = utxo.script_pubkey,
            flags = block_script_flags,
            taproot_active = taproot_active,
            -- Prevouts are BIP341-only; skip the encode/decode round-trip
            -- on the worker when the block's flags carry no Taproot.
            prev_outputs = taproot_active and get_tx_prev_outputs() or nil,
            cache = get_tx_cache(),
          }
          if script_jobs then
            -- Core: push CScriptCheck onto the queue; wait at end of block.
            script_jobs[#script_jobs + 1] = job
            pending_cache_inserts[#pending_cache_inserts + 1] = {
              wtxid_bytes, inp_idx, block_cache_flags
            }
            goto skip_verification
          end
          -- _checked: an INTERNAL result (the check did not complete) is
          -- re-run once and otherwise latches + raises a system fault; only
          -- a SCRIPT_ERROR comes back as (nil, err).
          local ok, err = validation.verify_input_script_checked(
            job.tx, job.input_index, job.amount, job.script_pubkey, job.flags,
            {
              taproot_active = job.taproot_active,
              prev_outputs = job.prev_outputs,
              cache = job.cache,
            })
          assert(ok, string.format("Script verification failed for input %d of tx %s: %s",
            inp_idx, types.hash256_hex(txid), err or "verify_input_script returned false"))

          -- Cache successful verification (W160 BUG-9: keyed on wtxid).
          self.sig_cache:insert(wtxid_bytes, inp_idx, block_cache_flags)
          ::skip_verification::
        end

        input_total = input_total + utxo.value

        -- Spend the UTXO
        self.coin_view:spend(inp.prev_out.hash, inp.prev_out.index)
      end

      -- Store this transaction's undo data
      -- block_undo.tx_undo[1] corresponds to block.transactions[2] (first non-coinbase)
      block_undo.tx_undo[#block_undo.tx_undo + 1] = tx_undo

      -- Check output total <= input total
      local output_total = 0
      for _, out in ipairs(tx.outputs) do
        output_total = output_total + out.value
      end
      -- Core: tx_verify.cpp:196-199 "bad-txns-in-belowout".
      assert(input_total >= output_total,
        string.format("bad-txns-in-belowout: value in (%d) < value out (%d)",
          input_total, output_total))
      -- Accumulated fees MoneyRange check.
      -- Core: validation.cpp:2543-2546 "bad-txns-accumulated-fee-outofrange".
      local tx_fee = input_total - output_total
      assert(consensus.is_valid_amount(total_fees + tx_fee),
        "bad-txns-accumulated-fee-outofrange: accumulated fee in block out of range")
      total_fees = total_fees + tx_fee
    end

    if _pp then local n = perf.now(); prof_add("inputs_loop", n - _pp); _pp = n end
    -- Add outputs to UTXO set
    for vout_idx, out in ipairs(tx.outputs) do
      -- Don't add provably unspendable outputs (OP_RETURN or over-size).
      -- Reference: CScript::IsUnspendable() bitcoin-core/src/script/script.h:563.
      if not is_unspendable(out.script_pubkey) then
        self.coin_view:add(txid, vout_idx - 1, M.utxo_entry(
          out.value, out.script_pubkey, height, is_coinbase
        ), known_absent)
      end
    end
    if _pp then local n = perf.now(); prof_add("outputs_add", n - _pp, #tx.outputs); _pp = n end
  end

  local _cb_t_tx = perf.now()

  -- Wait for queued script checks. Insert sig_cache entries only after the
  -- whole batch passes so a failing check cannot poison the cache.
  if script_jobs and #script_jobs > 0 then
    local ok, err = validation.verify_script_checks(script_jobs)
    assert(ok, "Parallel script verification failed: " .. (err or "unknown error"))
    for i = 1, #pending_cache_inserts do
      local e = pending_cache_inserts[i]
      self.sig_cache:insert(e[1], e[2], e[3])
    end
  end
  local _cb_t_parallel = perf.now()

  -- W93 Gate 14 (Core:2569-2572): defence-in-depth, the loop above also bails
  -- inside the per-tx iteration but we keep a final assertion in case a future
  -- code edit moves the per-iter check.  Error string mirrors Core.
  if total_sigop_cost > consensus.MAX_BLOCK_SIGOPS_COST then
    return nil, "bad-blk-sigops: too many sigops"
  end

  -- W93 Gate 17 (Core:2610-2614): bad-cb-amount — the coinbase tx may not pay
  -- itself more than subsidy + fees.  Error string matches Core's
  -- BLOCK_CONSENSUS reject reason ("bad-cb-amount") for diff-test parity.
  -- Per-output MoneyRange checks happen earlier in check_block.
  -- Pass the network's subsidy halving interval so regtest (150-block interval,
  -- Core kernel/chainparams.cpp:535) computes the correct cap; mainnet/testnet
  -- have no field set and fall back to the 210000 default (Core GetBlockSubsidy
  -- reads consensusParams.nSubsidyHalvingInterval per network).
  local subsidy = consensus.get_block_subsidy(
    height, self.network.subsidy_halving_interval)
  local coinbase_value = 0
  for _, out in ipairs(block.transactions[1].outputs) do
    coinbase_value = coinbase_value + out.value
  end
  if coinbase_value > subsidy + total_fees then
    return nil, string.format(
      "bad-cb-amount: coinbase pays too much (actual=%d vs limit=%d)",
      coinbase_value, subsidy + total_fees)
  end

  -- Serialize undo data (only if there are non-coinbase transactions). The
  -- actual write goes into the atomic batch below — pre-2026-04-30 this was
  -- a separate `self.storage.put_undo()` call OUTSIDE the atomic batch, which
  -- meant a hard crash between the undo write and the UTXO/chain_tip flush
  -- could leave undo missing for a block whose chain_tip update did land.
  -- Per BUG-REPORT.md fix #2, every block-connect mutation must commit as a
  -- single WriteBatch with the chain-tip update as the LAST operation.
  local undo_data_for_batch = nil
  if #block_undo.tx_undo > 0 then
    undo_data_for_batch = M.serialize_block_undo(block_undo)
  end
  local _cb_t_undo = perf.now()

  -- Flush dirty UTXO entries, undo data, caller extras (block body, etc.),
  -- and the chain-tip update — all in the SAME atomic batch. This is the
  -- per-block atomic write barrier. There is NO state on disk where chain_tip
  -- advanced but the UTXO mutations / undo / block body did not. This closes
  -- the post-EMFILE wedge documented in
  -- project_lunarblock_wedge_2026_04_28: pre-fix, chain_tip could advance
  -- past blocks whose put_block / put_undo had not yet been written.
  --
  -- Order inside the batch: UTXO writes/deletes (added by coin_view:flush) ->
  -- undo data -> caller extras (block body / height index) -> chain_tip.
  -- Chain-tip is written LAST so that any partial pre-commit visibility (none
  -- with WriteBatch under WAL semantics, but defence-in-depth) can never show
  -- a tip ahead of the data that backs it.
  --
  -- When nosync is true, skip the expensive fsync — the caller (e.g. the IBD
  -- loop) is responsible for issuing a periodic sync flush to bound data loss.
  local tip_hash_capture = block_hash
  local tip_height_capture = height
  local do_sync = not nosync
  -- Serialize chain tip using FFI buffer instead of buffer_writer
  local tip_buf = ffi.new("uint8_t[36]")
  ffi.copy(tip_buf, tip_hash_capture.bytes, 32)
  tip_buf[32] = band(tip_height_capture, 0xFF)
  tip_buf[33] = band(rshift(tip_height_capture, 8), 0xFF)
  tip_buf[34] = band(rshift(tip_height_capture, 16), 0xFF)
  tip_buf[35] = band(rshift(tip_height_capture, 24), 0xFF)
  local tip_data = ffi.string(tip_buf, 36)
  -- Pattern C0: pre-compute the per-tx txindex value (block_hash || height
  -- LE) once per block; tip_buf above is exactly that 36-byte layout.
  -- Reusing it avoids per-tx string allocation overhead.
  local txindex_value = block_txid_bytes and tip_data or nil

  -- m_chain_tx_count analogue: cumulative number of transactions in the chain
  -- from genesis up to and including this block.  O(1) running counter —
  -- prev_cumulative (at height-1, on the active chain) + #block.transactions.
  -- Written into the SAME atomic batch as chain_tip so the cumulative count
  -- can never be ahead of (or behind) the tip it describes.  Read by the
  -- getchaintxstats RPC.  See bitcoin-core/src/chain.h m_chain_tx_count and
  -- rpc/blockchain.cpp getchaintxstats.
  local chaintx_key = nil
  local chaintx_value = nil
  do
    local prev_cumulative
    -- Inside a multi-block reorg the earlier side blocks' counts live only
    -- in the uncommitted shared batch; disk still holds the REPLACED
    -- blocks' counts at those heights.  accept_side_branch_block carries
    -- the running counts here (Core: m_chain_tx_count comes from pprev, not
    -- from what has been flushed).
    local reorg_chaintx = reorg_batch and self._reorg_chaintx
    if height <= 0 then
      prev_cumulative = 0
    elseif reorg_chaintx and reorg_chaintx[height - 1] then
      prev_cumulative = reorg_chaintx[height - 1]
    else
      prev_cumulative = self.storage.get_chaintx_at_height(height - 1)
      -- Genesis was seeded with chaintx:0 = 1; if the prev entry is somehow
      -- absent (e.g. a node that connected genesis before this counter
      -- existed), fall back so we still record a monotonic, correct-shape
      -- value at this height (txcount stays consistent from here forward).
      if not prev_cumulative then
        prev_cumulative = height  -- height blocks before this one (genesis..height-1)
      end
    end
    local block_tx_count = block.transactions and #block.transactions or 0
    chaintx_key = self.storage.chaintx_meta_key(height)
    chaintx_value = self.storage.encode_chaintx_count(prev_cumulative + block_tx_count)
    if reorg_chaintx then
      reorg_chaintx[height] = prev_cumulative + block_tx_count
    end
  end

  -- BIP-157 Phase 2: build the basic block filter and chain its header
  -- onto the previous block's filter header, all OUTSIDE the batch
  -- closure (filter construction is pure CPU work; only the resulting
  -- bytes go into the atomic batch).  Skipped when the filter index is
  -- disabled, so default-config IBD pays nothing.
  --
  -- The undo data we feed into extract_basic_filter_elements is a flat
  -- list of {script_pubkey = ...} tables.  block_undo is structured as
  -- {tx_undo = { {prev_outputs = { utxo_entry, ... }}, ... }} where each
  -- utxo_entry already carries .script_pubkey, so we just flatten.
  local filter_blob, filter_height_key, filter_header_bytes
  if self.filterindex_enabled then
    local flat_undo = {}
    for _, txu in ipairs(block_undo.tx_undo) do
      for _, prev in ipairs(txu.prev_outputs) do
        flat_undo[#flat_undo + 1] = { script_pubkey = prev.script_pubkey }
      end
    end
    local filter_data = blockfilter.build_basic_filter(block, block_hash, flat_undo)
    local filter_hash = blockfilter.compute_filter_hash(filter_data)
    -- prev_header is the on-disk last_header (filter index advances
    -- strictly with the active chain tip; under Pattern D multi-block
    -- reorg, _last_header will already have been rolled back by the
    -- preceding disconnect_block calls in the same shared batch and we
    -- read it from the in-memory cache via ChainState — but for the
    -- common single-block-extension case we just read the latest CF.META
    -- entry).  We cache the in-flight value across this same connect
    -- to keep the chain consistent if the caller is replaying multiple
    -- blocks back-to-back.
    local prev_header
    if self._filterindex_pending_header then
      prev_header = self._filterindex_pending_header
    else
      local raw = self.storage.get(storage_mod.CF.META, "filterindex_last_header")
      if raw and #raw == 32 then
        prev_header = types.hash256(raw)
      else
        prev_header = types.hash256_zero()
      end
    end
    local filter_header = blockfilter.compute_filter_header(filter_hash, prev_header)
    -- Serialize the per-block filter blob (filter_hash || filter_header
    -- || varstr(filter_data)) — same layout that blockfilter.lua's
    -- index.put_filter wrote when it owned its own batch, so existing
    -- readers (rest.lua lookup_filter, blockfilter.new_index().get_filter,
    -- the build_async coroutine) keep working unmodified.
    local fw = serialize.buffer_writer()
    fw.write_hash256(filter_hash)
    fw.write_hash256(filter_header)
    fw.write_varstr(filter_data)
    filter_blob = fw.result()
    -- 4-byte big-endian height key (matches blockfilter.lua encode_height
    -- so the height index is byte-compatible with the legacy module).
    filter_height_key = string.char(
      math.floor(height / 16777216) % 256,
      math.floor(height / 65536) % 256,
      math.floor(height / 256) % 256,
      height % 256
    )
    filter_header_bytes = filter_header.bytes
    -- Cache the in-flight header so the next connect_block in the same
    -- multi-block reorg picks it up before this batch lands on disk.
    self._filterindex_pending_header = filter_header
  end

  -- coinstatsindex: compute the per-block delta BEFORE the flush so we can
  -- write the snapshot inside the same atomic batch as chain_tip.
  -- Mirrors bitcoin-core/src/index/coinstatsindex.cpp::CustomAppend.
  --
  -- Approach:
  --   1. For every spendable output CREATED by this block (all tx outputs
  --      that are not OP_RETURN / over-size): Insert(TxOutSer) into _csi_mh,
  --      add to txouts/bogosize/total_amount.
  --   2. For every coin SPENT by this block (from block_undo.tx_undo, which
  --      holds the pre-spend coin state): Remove(TxOutSer) from _csi_mh,
  --      subtract from txouts/bogosize/total_amount.
  -- Then serialize the updated accumulator into a CoinStatsRecord and
  -- include the write in the batch.
  local csi_rec_bytes = nil
  if self.coinstatsindex_enabled and self._csi_mh then
    local mh = self._csi_mh
    -- Build the per-output UTXO key the same way connect_block stores it:
    -- txid(32) || vout(4 LE), as a 36-byte string (the CF.UTXO key prefix).
    local function make_utxo_key(txid_bytes, vout)
      local w = serialize.buffer_writer()
      w.write_bytes(txid_bytes)
      w.write_u32le(vout)
      return w.result()
    end
    -- Step 1: add created spendable outputs.
    -- Skip the duplicate-coinbase at IsBIP30Unspendable blocks (h=91722 and
    -- h=91812 on mainnet) — those coinbase outputs were overwritten by later
    -- blocks and are counted as m_total_unspendables_bip30 in Core, not as
    -- spendable coins.  Mirrors bitcoin-core/src/index/coinstatsindex.cpp:128-131.
    local bip30_unspendable_block = is_bip30_unspendable(
      self.network.name, height, block_hash)
    for tx_idx, tx in ipairs(block.transactions) do
      local is_cb = (tx_idx == 1)
      -- BIP30 unspendable: skip the entire coinbase tx (the duplicate
      -- coinbase outputs were never spendable and must not enter the hash).
      if is_cb and bip30_unspendable_block then
        -- (analogous to Core m_total_unspendables_bip30 += block_subsidy; continue)
      else
        local txid = validation.compute_txid(tx)
        local txid_bytes = txid.bytes
        for vout_idx = 1, #tx.outputs do
          local out = tx.outputs[vout_idx]
          if not is_unspendable(out.script_pubkey) then
            local coin_height = height
            local coin_cb    = is_cb
            local key = make_utxo_key(txid_bytes, vout_idx - 1)
            -- Construct a minimal entry for _serialize_txoutser
            local entry = {
              height       = coin_height,
              is_coinbase  = coin_cb,
              value        = out.value,
              script_pubkey = out.script_pubkey,
            }
            local ser = _serialize_txoutser(key, entry)
            mh:insert(ser)
            self._csi_txouts    = self._csi_txouts + 1
            self._csi_bogosize  = self._csi_bogosize + _csi_bogosize(#out.script_pubkey)
            self._csi_total_amt = self._csi_total_amt + out.value
          end
        end
      end
    end
    -- Step 2: remove spent coins (from undo data).
    -- block_undo.tx_undo[i] = undo for block.transactions[i+1] (coinbase has none).
    for tx_idx = 2, #block.transactions do
      local tx = block.transactions[tx_idx]
      local undo_entry_set = block_undo.tx_undo[tx_idx - 1]
      if undo_entry_set then
        for inp_idx, inp in ipairs(tx.inputs) do
          local prev_coin = undo_entry_set.prev_outputs[inp_idx]
          if prev_coin and not is_unspendable(prev_coin.script_pubkey) then
            local key = make_utxo_key(inp.prev_out.hash.bytes, inp.prev_out.index)
            local entry = {
              height       = prev_coin.height,
              is_coinbase  = prev_coin.is_coinbase,
              value        = prev_coin.value,
              script_pubkey = prev_coin.script_pubkey,
            }
            local ser = _serialize_txoutser(key, entry)
            mh:remove(ser)
            self._csi_txouts    = self._csi_txouts - 1
            self._csi_bogosize  = self._csi_bogosize - _csi_bogosize(#prev_coin.script_pubkey)
            self._csi_total_amt = self._csi_total_amt - prev_coin.value
          end
        end
      end
    end
    -- Serialize the snapshot for this height.
    csi_rec_bytes = _csi_serialize(
      block_hash.bytes, height, mh,
      self._csi_txouts, self._csi_bogosize, self._csi_total_amt)
  end

  -- txospenderindex: build the (spent_outpoint -> spending tx record) pairs for
  -- every NON-coinbase input in this block, OUTSIDE the batch closure (pure CPU
  -- work; only the resulting bytes go into the atomic batch).  Mirrors Core
  -- BuildSpenderPositions(block) — the coinbase's null prevout is skipped.
  -- Each record holds the spending txid, the confirming block hash, and the
  -- full wire-serialized spending tx (so return_spending_tx can be answered
  -- without a second DB trip).  Empty list when the index is disabled costs
  -- nothing.  Skipped at genesis (height 0): coinbase-only, no spends.
  local txospender_writes = nil
  if self.txospenderindex_enabled and height > 0 then
    txospender_writes = {}
    for tx_idx, tx in ipairs(block.transactions) do
      if tx_idx ~= 1 then  -- skip coinbase (tx[1]); its input has a null prevout
        local sp_txid = validation.compute_txid(tx)
        local sp_tx_bytes = serialize.serialize_transaction(tx, true)  -- with witness
        -- Serialize the value once per tx; all of this tx's inputs share it.
        local vw = serialize.buffer_writer()
        vw.write_bytes(sp_txid.bytes)        -- spending txid (32B, internal order)
        vw.write_bytes(block_hash.bytes)     -- confirming block hash (32B)
        vw.write_u32le(#sp_tx_bytes)         -- tx length (4B LE)
        vw.write_bytes(sp_tx_bytes)          -- full wire tx (witness)
        local value_bytes = vw.result()
        for _, inp in ipairs(tx.inputs) do
          -- Key = spent outpoint: txid(32) || vout(4 LE) — same 36-byte layout
          -- as the CF.UTXO key.
          local kw = serialize.buffer_writer()
          kw.write_bytes(inp.prev_out.hash.bytes)
          kw.write_u32le(inp.prev_out.index)
          txospender_writes[#txospender_writes + 1] = { kw.result(), value_bytes }
        end
      end
    end
  end

  self.coin_view:flush(false, function(batch)
    -- Undo data into the same atomic batch (was a separate put before
    -- 2026-04-30; see comment block above).
    if undo_data_for_batch then
      batch.put(storage_mod.CF.UNDO, block_hash.bytes, undo_data_for_batch)
    end
    -- Pattern C0 txindex (txid → block_hash||height_le).  Writing inside
    -- the same atomic batch as the UTXO/undo/chain_tip update guarantees
    -- there is no on-disk state in which the tip advanced past a block
    -- whose txindex entries are still missing.  Symmetrical with the
    -- delete in disconnect_block; reverts cleanly on reorg.  Skipped
    -- when txindex_enabled is false (default).
    if block_txid_bytes then
      for i = 1, #block_txid_bytes do
        batch.put(storage_mod.CF.TX_INDEX, block_txid_bytes[i], txindex_value)
      end
    end
    -- BIP-157 Phase 2 block-filter index.  Atomic with chain_tip so a
    -- crash between filter-write and tip-advance is impossible.  See
    -- bitcoin-core/src/index/blockfilterindex.cpp::CustomAppend (the
    -- mainline path) and ::CustomRemove (mirror in disconnect_block).
    if filter_blob then
      batch.put(storage_mod.CF.BLOCK_FILTER, block_hash.bytes, filter_blob)
      batch.put(storage_mod.CF.BLOCK_FILTER_HEIGHT, filter_height_key,
                block_hash.bytes)
      -- best_height (4-byte LE, matching blockfilter.lua's encoding).
      local hbuf = ffi.new("uint8_t[4]")
      hbuf[0] = band(height, 0xFF)
      hbuf[1] = band(rshift(height, 8), 0xFF)
      hbuf[2] = band(rshift(height, 16), 0xFF)
      hbuf[3] = band(rshift(height, 24), 0xFF)
      batch.put(storage_mod.CF.META, "filterindex_height",
                ffi.string(hbuf, 4))
      batch.put(storage_mod.CF.META, "filterindex_last_header",
                filter_header_bytes)
    end
    -- Cumulative chain tx count (m_chain_tx_count analogue) keyed by height.
    -- Folded into the same atomic batch as chain_tip; overwritten on reorg
    -- by the next connect at this height, so an active-chain height always
    -- maps to the active-chain block's cumulative count.
    if chaintx_key then
      batch.put(storage_mod.CF.META, chaintx_key, chaintx_value)
    end
    -- coinstatsindex: write per-height snapshot (MuHash + cumulative stats).
    -- Keyed by 4-byte big-endian height, same encoding as HEIGHT_INDEX.
    -- Atomic with chain_tip so a crash can never leave chain_tip ahead of
    -- the coinstatsindex snapshot.  Mirrors Core CustomAppend + WriteBatch.
    if csi_rec_bytes then
      local csi_height_key = _csi_encode_height(height)
      batch.put(storage_mod.CF.COIN_STATS, csi_height_key, csi_rec_bytes)
    end
    -- txospenderindex: write every (spent_outpoint -> spending tx record) pair
    -- atomically with chain_tip so a crash can never leave the tip ahead of
    -- (or behind) the spender entries it describes.  Symmetrical with the
    -- re-derive-and-delete in disconnect_block; reverts cleanly on reorg.
    -- Mirrors Core CustomAppend(BuildSpenderPositions) + WriteBatch.
    if txospender_writes then
      for i = 1, #txospender_writes do
        batch.put(storage_mod.CF.TXO_SPENDER,
                  txospender_writes[i][1], txospender_writes[i][2])
      end
      -- Persist best-indexed height (4B LE) so getindexinfo can report it and a
      -- restart knows where the index reached.  Folded into the same atomic
      -- batch; overwritten by the next connect at this height on a reorg.
      local hbuf = ffi.new("uint8_t[4]")
      hbuf[0] = band(height, 0xFF)
      hbuf[1] = band(rshift(height, 8), 0xFF)
      hbuf[2] = band(rshift(height, 16), 0xFF)
      hbuf[3] = band(rshift(height, 24), 0xFF)
      batch.put(storage_mod.CF.META, "txospenderindex_height",
                ffi.string(hbuf, 4))
    end
    -- Include caller's extra operations (e.g. block body / height index from
    -- the IBD path, or block/header/height_index from submitblock) in the
    -- same atomic write batch BEFORE chain_tip — see ordering note above.
    if caller_batch_fn then
      caller_batch_fn(batch)
    end
    -- Chain-tip last in the batch (defence-in-depth ordering).
    batch.put(storage_mod.CF.META, "chain_tip", tip_data)
  end, do_sync, reorg_batch)
  local _cb_t_flush = perf.now()

  -- Update in-memory tip (only after the atomic write succeeds)
  self.tip_hash = block_hash
  self.tip_height = height

  -- Invoke callback if registered (for ZMQ notifications, etc.).  Inside a
  -- reorg (shared, not-yet-committed batch) the observers -- mempool
  -- removeForBlock, fee estimator, orphan drain, wallet, announce, ZMQ, tip
  -- notifier -- are QUEUED and fired by accept_side_branch_block only after
  -- the batch commits; an aborted reorg drops them (LB-7).  Core fires the
  -- validation-interface signals for a reorg after ActivateBestChainStep.
  local deferred = reorg_batch and self._reorg_deferred
  if deferred then
    deferred[#deferred + 1] = { connected = true, hash = block_hash,
      block = block, height = height }
  elseif self.callbacks.on_block_connected then
    self.callbacks.on_block_connected(block_hash, block)
  end
  local _cb_t_cb = perf.now()

  -- W77-CB: accumulate sub-phase timings and emit every cb_log_every blocks.
  do
    local w = self.cb_win
    local tx    = _cb_t_tx - _cb_t0
    local par   = _cb_t_parallel - _cb_t_tx
    local undo  = _cb_t_undo - _cb_t_parallel
    local flush = _cb_t_flush - _cb_t_undo
    local cb    = _cb_t_cb - _cb_t_flush
    local total = _cb_t_cb - _cb_t0
    w.n         = w.n + 1
    w.tx_loop_t = w.tx_loop_t + tx
    w.parallel_t = w.parallel_t + par
    w.undo_t    = w.undo_t + undo
    w.flush_t   = w.flush_t + flush
    w.cb_t      = w.cb_t + cb
    w.total_t   = w.total_t + total
    if tx    > w.tx_max    then w.tx_max    = tx end
    if flush > w.flush_max then w.flush_max = flush end
    if total > w.total_max then w.total_max = total end
    self.cb_lifetime = self.cb_lifetime + 1
    if PROF_ON then
      prof_add("par_wait", par); prof_add("undo_ser", undo)
      prof_add("flush", flush); prof_add("callback", cb)
      prof_add("total", total)
      prof_add("txs", 0, #block.transactions)
      PROF.n = PROF.n + 1
      if PROF.n >= PROF.every then
        local keys = {}
        for k in pairs(PROF.t) do keys[#keys + 1] = k end
        table.sort(keys)
        local parts = {}
        for _, k in ipairs(keys) do
          parts[#parts + 1] = string.format("%s=%.1fms/%.0f", k,
            PROF.t[k] / PROF.n * 1000, PROF.c[k] / PROF.n)
        end
        print(string.format("[CB-PROF] h=%d blocks=%d per-block: %s",
          height, PROF.n, table.concat(parts, " ")))
        prof_reset()
      end
    end
    if w.n >= self.cb_log_every then
      print(string.format(
        "[W77-CB] window=%d total=%d tx_avg=%.1fms par_avg=%.1fms undo_avg=%.1fms flush_avg=%.1fms cb_avg=%.1fms total_avg=%.1fms tx_max=%.0fms flush_max=%.0fms total_max=%.0fms",
        w.n, self.cb_lifetime,
        (w.tx_loop_t / w.n) * 1000, (w.parallel_t / w.n) * 1000,
        (w.undo_t    / w.n) * 1000, (w.flush_t    / w.n) * 1000,
        (w.cb_t      / w.n) * 1000, (w.total_t    / w.n) * 1000,
        w.tx_max * 1000, w.flush_max * 1000, w.total_max * 1000))
      self.cb_win = { n = 0, tx_loop_t = 0, parallel_t = 0, undo_t = 0,
                      flush_t = 0, cb_t = 0, total_t = 0,
                      tx_max = 0, flush_max = 0, total_max = 0 }
    end
  end

  return true, total_fees
end

--------------------------------------------------------------------------------
-- Accept Block (unified entry-point helper — mirrors Core ProcessNewBlock)
--------------------------------------------------------------------------------
-- All 5 block-acceptance entry points (submitblock RPC, IBD
-- connect_callback, generateblock RPC, generatetoaddress RPC,
-- import-blocks CLI) MUST route through this function instead of calling
-- connect_block directly.
--
-- Mirrors Bitcoin Core's Chainstate::ProcessNewBlock pipeline
-- (validation.cpp) in three stages:
--
--   Stage 1: context-free  — validation.check_block (PoW, merkle, weight,
--            per-tx sanity, legacy-sigop cap, witness commitment, BIP-34
--            byte-prefix when height is supplied)
--   Stage 2: MTP computation — derives prev_block_mtp from the 11-block
--            sliding window so IsFinalTx and BIP-68 use the correct
--            cutoff.  Pre-refactor ALL callers passed nil, silently
--            disabling BIP-113 IsFinalTx (used block timestamp instead of
--            MTP post-CSV) and disabling BIP-68 time-based sequence locks
--            (the `prev_block_mtp and get_block_mtp` guard short-circuited
--            to false).
--   Stage 3: contextual  — chain_state:connect_block (IsFinalTx, BIP-30,
--            BIP-68, sigop-cost cap, per-input UTXO + scripts, coinbase
--            value).
--
-- @param block table: deserialized block
-- @param height number: block height (new tip height)
-- @param block_hash hash256: pre-computed block hash
-- @param opts table: {
--   skip_check_block  = bool,   -- skip Stage 1 (only for genesis; default false)
--   skip_scripts      = bool,   -- assumevalid skip (default false)
--   use_parallel      = bool|nil, -- nil = auto-detect
--   nosync            = bool,   -- skip fsync (default false)
--   caller_batch_fn   = fn|nil, -- injected into connect_block's atomic batch
-- }
-- @return true, fees on success; nil, error_string on failure
-- Note: on failure the caller must call coin_view:discard_dirty() if the
-- connect attempt left partial in-memory mutations.

--- Compute median-time-past for a given chain tip hash (11-block window).
-- This is the storage-layer counterpart of rpc.lua's local
-- get_median_time_past.  Kept in utxo.lua so accept_block can use it
-- without a circular require on rpc.lua.
local function compute_mtp_from_storage(storage, tip_hash)
  if not storage or not tip_hash then
    return os.time()
  end
  -- FAIL CLOSED on a partial window.  Core's GetMedianTimePast always reads
  -- min(11, height+1) headers; the window may only be short because it
  -- reached GENESIS.  On a snapshot-booted node whose pre-base headers are not
  -- held, the walk stops early at a missing header: answering from the
  -- headers that happen to be present biases the median late (mainnet
  -- 932256: 1765808303 from 5 headers vs Core 1765804000), and answering
  -- os.time() for an absent tip is worse.  Return nil + reason instead.
  local timestamps = {}
  local current_hash = tip_hash
  local reached_genesis = false
  for _ = 1, 11 do
    local header = storage.get_header(current_hash)
    if not header then break end
    timestamps[#timestamps + 1] = header.timestamp
    current_hash = header.prev_hash
    if types.hash256_eq(current_hash, types.hash256_zero()) then
      reached_genesis = true
      break
    end
  end
  if #timestamps < 11 and not reached_genesis then
    return nil, string.format(
      "%s: MTP window of %s has %d of 11 headers (header %s not held)",
      validation.MISSING_ANCESTOR, types.hash256_hex(tip_hash), #timestamps,
      types.hash256_hex(current_hash))
  end
  table.sort(timestamps)
  -- Bitcoin Core: pbegin[(pend-pbegin)/2] (upper-middle for even n).
  -- Lua 1-indexed equivalent: floor(n/2)+1.
  local n = #timestamps
  return timestamps[math.floor(n / 2) + 1]
end
M.compute_mtp_from_storage = compute_mtp_from_storage

--- get_block_mtp(h) for BIP-68: MTP of the active-chain block AT height h.
--- nil + reason (fail closed) if not computable.
---
--- With `chain_state`, the block at h is resolved along the ancestry of the
--- chain_state tip (ChainState:active_hash_at), which is the parent of the
--- block being connected: Core's CalculateSequenceLocks uses
--- block.GetAncestor(nCoinHeight - 1).  The persisted height index is NOT
--- that ancestry: HeaderChain:accept_header re-points it along a heavier
--- header-only fork before any of that fork's bodies arrive, so a block that
--- extends the active tip (submitblock, generate*) would have read the other
--- fork's MTP.  Without `chain_state` the height index is used (callers that
--- have no chainstate, e.g. snapshot tooling).
function M.make_get_block_mtp(storage_ref, chain_state)
  if chain_state then
    return function(h)
      local h_hash = chain_state:active_hash_at(h)
      if not h_hash then
        return nil, string.format("%s: no active-chain block at height %d",
          validation.MISSING_ANCESTOR, h)
      end
      return compute_mtp_from_storage(storage_ref, h_hash)
    end
  end
  return function(h)
    -- Look up the block hash at height h from the height index.
    local h_key = string.char(
      math.floor(h / 16777216) % 256,
      math.floor(h / 65536) % 256,
      math.floor(h / 256) % 256,
      h % 256
    )
    local hash_bytes = storage_ref.get(storage_ref.CF.HEIGHT_INDEX, h_key)
    -- FAIL CLOSED: a missing ancestor is NOT time 0 (which satisfies every
    -- relative time lock).  calculate_sequence_locks raises on nil.
    if not hash_bytes then
      return nil, string.format("%s: no header at height %d",
        validation.MISSING_ANCESTOR, h)
    end
    local h_hash = types.hash256(hash_bytes)
    return compute_mtp_from_storage(storage_ref, h_hash)
  end
end


--- Contextual difficulty (nBits) check — Core ContextualCheckBlockHeader
-- (bitcoin-core/src/validation.cpp:4088-4089): a block's declared nBits MUST
-- equal GetNextWorkRequired(pindexPrev) or the block is rejected "bad-diffbits".
--
-- This mirrors the header-first / P2P gate in sync.lua:1243-1254.  That gate
-- was the ONLY place lunarblock enforced diffbits: the submitblock RPC + mining
-- paths route through accept_block / accept_side_branch_block, which never
-- compared header.bits to the required work.  A block with valid PoW but the
-- WRONG nBits (e.g. 0x207ffffe when 0x207fffff is required on a regtest
-- no-retarget chain) was therefore ACCEPTED here while Bitcoin Core rejects it
-- — a consensus fork.
--
-- get_next_work_required already handles every network mode internally:
-- regtest fPowNoRetargeting (consensus.lua:425 → prev.header.bits), testnet
-- min-difficulty walk-back, BIP94/testnet4, and mainnet retargets — so this
-- check respects the regtest no-retarget branch by construction.
--
-- The ancestor lookup walks the block's OWN ancestry via prev_hash (Core
-- pindexPrev->GetAncestor, pow.cpp) using the stored headers, matching
-- sync.lua's get_ancestor_entry.  This makes fork blocks compute against their
-- own chain rather than whatever competing header sits at that height in the
-- height index.  POISON-IMMUNITY: the height index (CF.HEIGHT_INDEX) is
-- rewritten for every accepted header regardless of work, so it is
-- attacker-poisonable and is deliberately never consulted here.
--
-- SNAPSHOT BASE (2026-08-09).  On a snapshot-bootstrapped datadir the storage
-- walk bottoms out at the base (the pre-base headers were never downloaded),
-- so at the first retarget boundary above the base the period-first ancestor
-- is unreachable.  Pre-fix, get_next_work_required silently returned the OLD
-- period's bits and this function would have FALSE-REJECTED the honest
-- boundary block — which is exactly why accept_block's caller was allowed to
-- skip it during IBD, leaving no connect-time backstop at all.  It is now
-- resolved from the pinned, hash-verified pre-base anchor (same constant
-- sync.lua uses), so the check is correct on that path and no longer needs to
-- be skipped.
-- @return true on match; false, "bad-diffbits: ..." / "diffbits-unresolvable:
--         ..." on mismatch.
function ChainState:check_diffbits(header, height)
  if not height or height <= 0 then return true end
  if not self.storage then return true end

  local expected_bits, unresolvable, base =
    self:next_work_required(header.prev_hash, height, header.timestamp)
  if not expected_bits then
    -- FAIL-CLOSED.  Never fall back to "whatever the block declares".
    return false, string.format("diffbits-unresolvable: %s (snapshot base %s)",
      tostring(unresolvable), tostring(base))
  end
  if header.bits ~= expected_bits then
    return false, string.format("bad-diffbits: expected 0x%08x got 0x%08x",
      expected_bits, header.bits)
  end
  return true
end

--- Required nBits for a block at `height` built on `prev_hash` with time
-- `timestamp` (Core GetNextWorkRequired(pindexPrev, pblock)).  The ancestor
-- walk follows prev_hash through stored headers and resolves pre-snapshot-base
-- ancestors from the pinned anchor; see check_diffbits above.  Shared by
-- check_diffbits (the connect-time gate) and the block-template builder
-- (mining.lua, Core BlockAssembler::CreateNewBlock miner.cpp:220).
-- @return bits | nil, reason, snapshot_base_height
function ChainState:next_work_required(prev_hash, height, timestamp)
  local base = self:get_snapshot_base_height()
  local header = { prev_hash = prev_hash }

  local get_ancestor = function(target_height)
    if target_height < 0 or target_height >= height then return nil end
    -- Below the snapshot base the chain simply stops.  Walk down to the BASE
    -- instead and resolve the rest from the pinned anchor (gated on the
    -- base hash below, so the anchor only ever applies to a lineage that
    -- genuinely runs through the pinned base).
    local pre_base = base ~= nil and target_height < base and height > base
    local stop_height = pre_base and base or target_height

    local cur_hash = header.prev_hash
    local cur_height = height - 1
    while cur_height > stop_height do
      local hdr = self.storage.get_header(cur_hash)
      if not hdr then return nil end
      cur_hash = hdr.prev_hash
      cur_height = cur_height - 1
    end
    if cur_height ~= stop_height then return nil end

    if not pre_base then
      local hdr = self.storage.get_header(cur_hash)
      if not hdr then return nil end
      return { header = hdr, height = cur_height }
    end

    -- Lineage gate: cur_hash is the hash of the block at `base` on THIS
    -- block's own ancestry.  It must be the pinned snapshot base, otherwise
    -- the pinned pre-base datum does not describe this chain.
    local au_data = consensus.assumeutxo_for_height(self.network, base)
    if not au_data or type(au_data.blockhash) ~= "string" then return nil end
    if types.hash256_hex(cur_hash) ~= au_data.blockhash then return nil end

    local a = consensus.pre_base_ancestor(au_data, target_height)
    if not a then return nil end
    return {
      header = { timestamp = a.timestamp, bits = a.bits },
      height = target_height,
      pinned = true,
    }
  end

  local expected_bits, unresolvable = consensus.get_next_work_required(
    height, timestamp, self.network, get_ancestor)
  return expected_bits, unresolvable, base
end

function ChainState:accept_block(block, height, block_hash, opts)
  opts = opts or {}
  -- AbortNode latch: after a fatal internal error nothing is connected.
  fault.check_latch("block connect")

  -- LB-3: a block marked invalid (invalidateblock, or an earlier verdict) or
  -- a child of one is never connected (Core AcceptBlockHeader:
  -- BLOCK_FAILED_MASK -> "duplicate-invalid" / BLOCK_INVALID_PREV
  -- "bad-prevblk"; FindMostWorkChain skips failed entries).  Without this
  -- the P2P drive reconnected an invalidated block it recovered from
  -- storage at the next block.
  if block_hash and self.invalid_blocks[block_hash.bytes] then
    return nil, "duplicate-invalid"
  end
  if block and block.header and block.header.prev_hash
      and self.invalid_blocks[block.header.prev_hash.bytes] then
    return nil, "bad-prevblk (duplicate-invalid parent)"
  end

  -- G19c (W97): fTooFarAhead gate (Core validation.cpp:4325 + 4339).
  -- An unrequested block more than MIN_BLOCKS_TO_KEEP (288) blocks ahead
  -- of the active tip is dropped without storing.  This prevents an
  -- attacker from pinning block bodies far above the tip to defeat pruning.
  -- opts.requested = true exempts explicitly-requested blocks (e.g. from the
  -- block-download pipeline where inflight tracking constitutes a request).
  if not opts.requested then
    local active_height = self.tip_height or -1
    local f_too_far_ahead = height > active_height + MIN_BLOCKS_TO_KEEP
    if f_too_far_ahead then
      return nil, "too-far-ahead"
    end
  end

  -- Stage 1: context-free validation (check_block).
  -- Covers: header PoW, future-time gate, >=1 tx, first-coinbase,
  -- no-other-coinbase, per-tx check_transaction (neg-output, too-large,
  -- dup-input, etc.), block weight cap, legacy-sigop cap, merkle root
  -- recompute (CVE-2012-2459 malleation guard), witness commitment
  -- recompute, BIP-34 byte-prefix if height is supplied and active.
  -- Always runs unless opts.skip_check_block is true (genesis only).
  if not opts.skip_check_block then
    local ok_val, val_err = pcall(validation.check_block, block, self.network, height)
    if not ok_val then
      return nil, tostring(val_err)
    end
    -- check_block returns true on success; any non-true value is a bug
    if not val_err then
      return nil, "check_block returned false (unexpected)"
    end
  end

  -- Stage 1b: contextual difficulty (nBits) check.  Core folds this into
  -- ContextualCheckBlockHeader (validation.cpp:4086-4089).
  --
  -- [FIX 2026-08-09] This used to sit INSIDE the `if not opts.skip_check_block`
  -- block above, so the IBD / block-download path (main.lua:1347 passes
  -- skip_check_block=true) had NO connect-time nBits check at all — the header
  -- gate in sync.lua was the only enforcement, and that gate had a hole at the
  -- first retarget boundary above a snapshot base.  The stated justification
  -- for the skip ("sync.lua already enforced diffbits, with the snapshot-base
  -- relaxation ... re-checking here would false-reject") died with the
  -- relaxation: check_diffbits now resolves the pre-base ancestor from the
  -- pinned anchor and is correct on that path too.  Defence in depth — this
  -- runs on EVERY connected block regardless of which path delivered it.
  --
  -- Cost: one storage.get_header per connected block, plus a walk of up to
  -- 2016 headers once per retarget period.  MEASURED (not assumed) against a
  -- real RocksDB store holding the 944183..945503 mainnet header range,
  -- 2026-08-09: 11.1 us per non-boundary block, 11.8 ms at a boundary
  -- => ~17 us/block amortised.  Negligible next to script validation, but
  -- visible on a full --reindex-chainstate replay.
  local ok_db, db_err = self:check_diffbits(block.header, height)
  if not ok_db then
    return nil, db_err
  end

  -- Stage 2: compute prev_block_mtp for IsFinalTx (BIP-113) and BIP-68.
  -- The tip_hash at this point is the parent (prev) block because
  -- connect_block hasn't advanced the tip yet.
  -- get_block_mtp is a closure over self.storage so BIP-68 time-based
  -- sequence locks can look up any ancestor's MTP.
  local prev_block_mtp = nil
  local get_block_mtp = nil
  if self.tip_hash and height > 0 then
    local mtp_err
    prev_block_mtp, mtp_err = compute_mtp_from_storage(self.storage, self.tip_hash)
    if prev_block_mtp == nil then
      -- No verdict: the BIP-113 cutoff is not computable (fail closed).
      return nil, mtp_err
    end
    -- get_block_mtp(h) returns the MTP of the block AT height h.
    -- BIP-68 calls this for the block that confirmed each input's UTXO.
    -- We walk storage to find the block hash at height h, then compute
    -- its 11-block MTP window.
    -- Resolved along self.tip_hash's ancestry (the block's own), not the
    -- height index, which a heavier header-only fork may have re-pointed.
    get_block_mtp = M.make_get_block_mtp(self.storage, self)
  end

  -- Stage 3: contextual validation + UTXO mutations.
  -- BIP-113 IsFinalTx, BIP-30, BIP-68 sequence locks, sigop-cost cap,
  -- coinbase maturity, per-input UTXO lookup + script verification,
  -- coinbase value cap.  All run inside connect_block.
  -- A system fault (DB read/write error, allocation failure, a script check
  -- that did not complete) is NOT a verdict: drop the partial in-memory
  -- mutations so the cache mirrors disk, record it, and re-raise the tagged
  -- fault so no caller marks the block or punishes a peer.  The second
  -- system fault on the same block latches the node (Core AbortNode).
  local pc_ok, c_ok, c_err = pcall(self.connect_block, self,
    block, height, block_hash,
    prev_block_mtp, get_block_mtp,
    opts.skip_scripts, opts.use_parallel,
    opts.nosync, opts.caller_batch_fn
  )
  if not pc_ok then
    if fault.is_system_fault(c_ok) then
      self.coin_view:discard_dirty()
      fault.note_block_fault(types.hash256_hex(block_hash), c_ok)
    end
    error(c_ok, 0)
  end
  if c_ok then
    fault.clear_block_fault(types.hash256_hex(block_hash))
  end
  return c_ok, c_err
end

--------------------------------------------------------------------------------
-- Side-branch acceptance + reorg dispatch (Pattern Z fix, 2026-05-06)
--------------------------------------------------------------------------------
-- accept_side_branch_block(): handle a block whose parent is NOT the active
-- tip but IS a known header in storage.  The block is stored as a
-- side-branch (block body + header written to RocksDB; height-index NOT
-- touched while the side-branch is lighter than the active chain).  After
-- storing, we walk back from the new block to find the common ancestor
-- with the active chain and compare 256-bit chainwork:
--
--   side_work = sum( get_block_work(b.bits) ) for b in (common+1 .. new_tip)
--   active_work = sum( get_block_work(a.bits) ) for a in (common+1 .. self.tip)
--
-- If side_work > active_work we trigger a reorg: rollback_chain_to(common)
-- + connect each side-branch block in order, rewriting the height-index
-- under each connect.  Otherwise we leave the active chain alone and
-- return :stored (caller surfaces "inconclusive" per BIP-22 / Core's
-- ProcessNewBlock: side-branch stored, no tip flip).
--
-- Reference: bitcoin-core/src/validation.cpp ActivateBestChain +
-- AcceptBlock.  Core stores ALL blocks with valid headers and triggers a
-- reorg once the cumulative work crosses the active-tip work; this
-- function is the lunarblock analog scoped to the submitblock entry
-- point (so live P2P IBD on the best chain is unaffected).
--
-- Returns:
--   "connected"  → reorg fired, new tip is block_hash
--   "stored"     → block stored as side-branch, active tip unchanged
--   nil, err     → block could not be accepted (parent missing, validation
--                  failure, reorg disconnect/connect aborted)
--------------------------------------------------------------------------------
function ChainState:accept_side_branch_block(block, block_hash, opts)
  fault.check_latch("block connect")
  opts = opts or {}

  local prev_hash = block.header.prev_hash
  local prev_header = self.storage.get_header(prev_hash)
  if not prev_header then
    -- True orphan: parent header not in storage.  The submitblock caller
    -- surfaces this as Core's BIP-22 "prev-blk-not-found" (AcceptBlockHeader
    -- BLOCK_MISSING_PREV).
    return nil, "unknown-parent"
  end

  -- ── Stage 1: walk back from block.prev_hash to find the common ancestor
  -- with the active chain.  Build a list of side-branch headers as we go
  -- (newest-first) so we can compute side_work and replay in reorder.
  -- The walk terminates either at:
  --   • a hash that's on the active chain (height-index match), OR
  --   • genesis / a missing parent (treated as fatal here — submitblock
  --     should not have accepted A1+A2 if the active chain is malformed).
  --
  -- ── Reorg-depth bound (Core-parity fix, 2026-07-02).  Bitcoin Core has NO
  -- reorg-depth cap: ActivateBestChainStep (validation.cpp) walks unbounded to
  -- the fork point and follows the most-work VALID chain to ANY depth.  The
  -- 288 constant (MIN_BLOCKS_TO_KEEP) is a PRUNING artifact — the retained
  -- undo-block window — NOT a consensus rule.  Enforcing a flat 288 cap on an
  -- ARCHIVE node (pruning disabled = the default; every block's undo data is on
  -- disk) gratuitously refuses a >288 reorg to a higher-work valid chain and
  -- strands the node on the lighter minority chain: a Class-A consensus SPLIT.
  -- Earlier framing ("implementation-specific memory-safety bound") was wrong —
  -- the whole disconnect+connect is one atomic RocksDB WriteBatch, so the only
  -- real bound is undo retention, which is exactly what Core says.  So:
  --   • archive (pruning OFF, default): NO cap.  math.huge ⇒ lo=0 below ⇒ the
  --     active-chain map is built to genesis and the side-branch walk runs
  --     until it meets the common ancestor / genesis / a header gap.  Follows
  --     the most-work chain at any depth, exactly like Core.
  --   • pruned (pruning ON): the retained undo window IS the physical bound —
  --     blocks at heights ≤ pruner.prune_height have had their undo deleted and
  --     cannot be disconnected.  Bound the walk at tip - prune_height, floored
  --     at MIN_BLOCKS_TO_KEEP (Core never prunes within 288 of tip, so at least
  --     that much undo is always retained).  A fork deeper than the retained
  --     undo is physically un-appliable; we refuse it (below) rather than reorg
  --     into missing undo.  (Core halts with a FatalError in this case;
  --     lunarblock refuses-and-continues — a safe, documented deviation on the
  --     rarely-used pruned config, NOT the archive split this fix closes.)
  local MAX_REORG_DEPTH
  local pruning_on = self.pruner ~= nil and self.pruner.enabled and true or false
  if pruning_on then
    local retained = self.tip_height - (self.pruner.prune_height or 0)
    MAX_REORG_DEPTH = math.max(retained, MIN_BLOCKS_TO_KEEP)
  else
    MAX_REORG_DEPTH = math.huge
  end

  -- Pre-build the ACTIVE VALIDATED chain's hash → height and height → hash
  -- maps for the most-recent MAX_REORG_DEPTH heights.  We use these to cheaply
  -- identify the common ancestor as we walk the side-branch backwards, to sum
  -- the active-chain work above the common ancestor, and to snapshot the blocks
  -- being disconnected for the mempool refill.  Going deeper than
  -- MAX_REORG_DEPTH is treated as a fatal "reorg too deep" error rather
  -- than looping forever (implementation guard; Core has no numeric cap —
  -- see comment above).
  --
  -- CRITICAL (P2P reorg UTXO-corruption fix): we identify the active chain by
  -- walking back from the REAL active validated tip (self.tip_hash) via each
  -- ancestor's stored-header prev_hash.  We must NOT use get_hash_by_height /
  -- CF.HEIGHT_INDEX here.  On the headers-first P2P path, HeaderChain:accept_header
  -- (sync.lua:1350/1354) eagerly rewrites BOTH the in-memory height_to_hash AND
  -- the persisted CF.HEIGHT_INDEX along the heavier HEADER fork the moment the
  -- fork's headers arrive — BEFORE any fork body is validated or connected.  So
  -- the height index points at the FORK chain, not the connected active chain.
  -- Building the common-ancestor map from that polluted index made the reorg
  -- believe the fork was already active: it computed a common ancestor at the
  -- active tip height, disconnected NOTHING, connected only the single crossing
  -- block, and left the minority chain's coinbase coins (e.g. A102..A104 / cbA)
  -- in the UTXO set while never adding the fork's earlier coins (B102..B104).
  -- Counts/values cancel (equal-work coinbases) so only the MuHash diverges.
  -- The submitblock path is unaffected — it has no headers-first accept_header
  -- polluting the index ahead of block connection.  This mirrors the exact
  -- rationale in BlockDownloader:_apply_fork_aware_floor (sync.lua:2242-2246),
  -- which already refuses to trust the height index for the same reason.
  local active_hash_to_height = {}
  local active_height_to_hash = {}
  if self.header_index and self.header_index.headers then
    -- LB-4: the same maps, built LAZILY.  On an archive node lo = 0, so the
    -- eager build below read every header from the tip to GENESIS on every
    -- side-branch accept (every stale-block race, non-tip submitblock,
    -- preciousblock, FORK-DL retry).  Core's FindFork costs O(fork depth).
    -- The lazy walk still starts at the REAL active tip and follows parent
    -- links (never the polluted height index), and is snapshotted at entry
    -- so the reorg below cannot change its answers mid-flight.
    local lo = math.max(0, self.tip_height - MAX_REORG_DEPTH)
    local m = { tip = self.tip_hash and self.tip_hash.bytes, tip_h = self.tip_height,
                h2b = {}, b2h = {}, low = nil, cur = self.tip_hash,
                cur_h = self.tip_height, done = false }
    local cs = self
    local hi = self.header_index
    setmetatable(active_height_to_hash, { __index = function(_, h)
      if type(h) ~= "number" or h < lo or h > m.tip_h then return nil end
      cs:_active_extend(m, h)
      return m.h2b[h]
    end })
    setmetatable(active_hash_to_height, { __index = function(_, b)
      if type(b) ~= "string" then return nil end
      local h = m.b2h[b]
      if h then return h end
      local e = hi.headers[types.hash256_hex(types.hash256(b))]
      if e then
        if e.height < lo or e.height > m.tip_h then return nil end
        cs:_active_extend(m, e.height)
        local a = m.h2b[e.height]
        return (a and a.bytes == b) and e.height or nil
      end
      cs:_active_extend(m, lo)
      return m.b2h[b]
    end })
  else
    local lo = math.max(0, self.tip_height - MAX_REORG_DEPTH)
    local cur_hash = self.tip_hash
    local cur_height = self.tip_height
    while cur_hash and cur_height >= lo do
      active_hash_to_height[cur_hash.bytes] = cur_height
      active_height_to_hash[cur_height] = cur_hash
      if cur_height == 0 then break end
      local cur_header = self.storage.get_header(cur_hash)
      if not cur_header then break end
      cur_hash = cur_header.prev_hash
      cur_height = cur_height - 1
    end
  end

  local side_chain = {}        -- newest-first list of {hash, header}
  -- The block being submitted is the deepest member of the side-branch.
  table.insert(side_chain, { hash = block_hash, header = block.header })

  local cursor_hash = prev_hash
  local cursor_header = prev_header
  local common_height = nil
  local steps = 0
  while cursor_hash and steps < MAX_REORG_DEPTH do
    steps = steps + 1

    local maybe_active = active_hash_to_height[cursor_hash.bytes]
    if maybe_active ~= nil then
      common_height = maybe_active
      break
    end

    -- Step the side-branch cursor back one block.
    table.insert(side_chain, { hash = cursor_hash, header = cursor_header })
    local parent_hash = cursor_header.prev_hash
    -- Genesis sentinel: prev_hash all zeros.
    if parent_hash.bytes == string.rep("\0", 32) then
      return nil, "side-branch-no-common-ancestor"
    end
    cursor_hash = parent_hash
    cursor_header = self.storage.get_header(parent_hash)
    if not cursor_header then
      -- Header chain has a gap — can't compute work for this side branch.
      return nil, "side-branch-header-gap"
    end
  end

  if common_height == nil then
    -- Post-2026-07-02 this is unreachable on an archive node (MAX_REORG_DEPTH
    -- is math.huge there, so the walk always terminates at the common ancestor,
    -- genesis, or a header gap — each with its own return).  It can only fire on
    -- a PRUNED node whose fork point lies beyond the retained undo window: the
    -- undo data is physically gone, so the reorg is un-appliable and we refuse
    -- it (see the MAX_REORG_DEPTH note above).
    return nil, "reorg-depth-exceeded"
  end

  -- ── Stage 2: compute side_chain heights now that we know the common
  -- ancestor's height.  side_chain is newest-first; deepest entry is at
  -- common_height + 1.
  local side_len = #side_chain
  for i, entry in ipairs(side_chain) do
    -- side_chain[1] is the new block (newest), at common_height + side_len
    -- side_chain[side_len] is at common_height + 1
    entry.height = common_height + (side_len - i + 1)
  end

  -- ── Stage 2a: guard — reject side branches that descend from an
  -- invalidated block (Core AcceptBlockHeader: a parent with
  -- BLOCK_FAILED_VALID is BLOCK_INVALID_PREV "bad-prevblk", checked before
  -- ContextualCheckBlockHeader; FindMostWorkChain never picks a chain
  -- through a failed block).  side_chain holds this block and every
  -- ancestor above the common ancestor; everything at or below it is on the
  -- active chain and so not failed.  This used to be
  -- has_invalid_ancestor(block_hash) after Stage 2b, which starts at the NEW
  -- block's hash: a block that only arrived through submitblock is in
  -- neither the header index nor CF.HEADERS, so the walk stopped at once and
  -- a child of an invalidateblock'ed block was connected (and its failed
  -- parent reconnected with it).  Checked before storing (B2/B9).
  for i = 1, side_len do
    if self:is_block_invalid(side_chain[i].hash) then
      return nil, "invalid-ancestor"
    end
  end

  -- ── Stage 2b: FULL contextual header check for the just-submitted block, run
  -- at its REAL height — the exact set of gates Core runs in
  -- ContextualCheckBlockHeader (bitcoin-core/src/validation.cpp:4088-4118) inside
  -- AcceptBlockHeader, BEFORE a header can enter the block index.  Only the
  -- submitblock RPC arm sets opts.check_diffbits; the P2P reorg reuse (main.lua
  -- accept_side_branch_block) already ran the identical gates on the header via
  -- sync.lua:1167-1297 and must NOT re-run them here (the snapshot-base diffbits
  -- relaxation + the wall-clock future-time reference live only on that path).
  -- side_chain[1] is the newest entry = the block passed in; its real height was
  -- assigned in Stage 2 above.  All gates run BEFORE any storage write / work
  -- comparison / reorg, so an invalid side-branch header is refused without ever
  -- being persisted or reorged onto.
  --
  -- ROOT CAUSE this closes (round-3 fuzz, live-Core differential).  The
  -- submitblock side-branch STAGE-1 pre-check (rpc.lua) runs validation.check_block
  -- with a NIL height.  With nil height check_block is CONTEXT-FREE: it skips the
  -- BIP34/66/65 nVersion floor (validation.lua gates it on height~=nil) and never
  -- had any notion of the parent's median-time-past.  accept_side_branch_block then
  -- re-derived the real heights but — before this fix — only re-checked diffbits
  -- (158b9c6).  So a side-branch D1 whose timestamp was <= parent MTP, or whose
  -- nVersion was below the soft-fork floor, was STORED, and a heavier child D2 could
  -- then reorg the active tip onto that invalid block: a Class-A consensus SPLIT.
  -- Core refuses such a header in AcceptBlockHeader before it ever enters the index,
  -- so no reorg is possible.  We now run the SAME gates the tip-extend arm
  -- (rpc.lua:11299-11304 time-too-old) and the P2P path (sync.lua:1167-1297) run, at
  -- the real height.  Computing the real height BEFORE these checks (Stage 2) is the
  -- fix for the nil-height version gap.
  if opts.check_diffbits then
    local new_entry = side_chain[1]
    local h = new_entry.header
    local new_height = new_entry.height
    local net = self.network

    -- (a) time-too-old: timestamp must be strictly greater than the parent's
    -- median-time-past.  Parent = new_entry.header.prev_hash (== prev_header).
    -- Core validation.cpp:4092; tip-extend rpc.lua:11299-11304; P2P sync.lua:1173.
    local parent_mtp, parent_mtp_err = compute_mtp_from_storage(self.storage, h.prev_hash)
    if parent_mtp == nil then
      return nil, parent_mtp_err
    end
    if h.timestamp <= parent_mtp then
      return nil, "time-too-old"
    end

    -- (b) BIP94 timewarp (testnet4 only): the first block of each retarget period
    -- must not be more than MAX_TIMEWARP earlier than the previous period's last
    -- block.  Core validation.cpp:4097-4105; P2P sync.lua:1200-1206.  Gated on
    -- net.enforce_bip94 so mainnet/regtest are unaffected.
    if net.enforce_bip94
       and (new_height % consensus.DIFFICULTY_ADJUSTMENT_INTERVAL == 0)
       and prev_header then
      if h.timestamp < prev_header.timestamp - consensus.MAX_TIMEWARP then
        return nil, "time-timewarp-attack"
      end
    end

    -- (c) time-too-new: timestamp must not exceed wall-clock by
    -- MAX_FUTURE_BLOCK_TIME.  Core validation.cpp:4108; P2P sync.lua:1192.
    -- opts.current_time (when set) overrides os.time() for deterministic
    -- differential/unit testing — default-preserving: production submitblock omits
    -- it, so the live path uses os.time() byte-identically.
    local now = opts.current_time or os.time()
    if h.timestamp > now + consensus.MAX_FUTURE_BLOCK_TIME then
      return nil, "time-too-new"
    end

    -- (d) nVersion floor (BIP34/66/65) at the REAL height.  Core validation.cpp:
    -- 4113-4118; P2P sync.lua:1283-1297; tip-extend routes through
    -- validation.check_block with a non-nil height (validation.lua:1483-1499).
    -- The network table stores activation heights as DeploymentHeight, so the gate
    -- is height >= activation (deploymentstatus.h:17 DeploymentActiveAfter).
    if h.version < 2 and net.bip34_height and new_height >= net.bip34_height then
      return nil, string.format("bad-version(0x%08x)", h.version % 0x100000000)
    end
    if h.version < 3 and net.bip66_height and new_height >= net.bip66_height then
      return nil, string.format("bad-version(0x%08x)", h.version % 0x100000000)
    end
    if h.version < 4 and net.bip65_height and new_height >= net.bip65_height then
      return nil, string.format("bad-version(0x%08x)", h.version % 0x100000000)
    end

    -- (e) contextual difficulty (nBits) — the prior fix (158b9c6).
    -- Core validation.cpp:4088-4089.
    local ok_db, db_err = self:check_diffbits(h, new_height)
    if not ok_db then
      return nil, db_err
    end
  end

  -- (f) CheckBlock + ContextualCheckBlock at the REAL height (Core AcceptBlock
  -- runs both for every block, side branch included, with pindexPrev = the
  -- block's own parent).  The rpc.lua submitblock pre-check runs check_block
  -- with a nil height, which is context-free: it skips BIP34 bad-cb-height and
  -- the BIP141 witness-commitment / unexpected-witness check, so the submitblock
  -- arm sets opts.check_block and they run here.  (The P2P arm, main.lua
  -- side_branch_callback, already ran check_block at the fork height.)
  if opts.check_block then
    local ok_cb, cb_err = pcall(validation.check_block, block, self.network,
                                side_chain[1].height)
    if not ok_cb then
      return nil, "check-block: " .. tostring(cb_err)
    end
  end

  -- (Stage 3, the invalid-ancestor guard, now runs as Stage 2a above.)

  -- ── Stage 4: compute side-branch work and active-chain work above the
  -- common ancestor.  256-bit work add/compare via consensus helpers.
  local side_work = consensus.work_zero()
  for _, entry in ipairs(side_chain) do
    side_work = consensus.work_add(side_work, consensus.get_block_work(entry.header.bits))
  end

  local active_work = consensus.work_zero()
  do
    local h = common_height + 1
    while h <= self.tip_height do
      -- Use the fork-faithful active-chain map (walked from the real tip via
      -- prev_hash), NOT get_hash_by_height — CF.HEIGHT_INDEX is polluted with
      -- the heavier header fork on the P2P path (see the map-build note above).
      local h_hash = active_height_to_hash[h]
      if not h_hash then
        return nil, string.format("active-chain-gap at height %d", h)
      end
      local h_header = self.storage.get_header(h_hash)
      if not h_header then
        return nil, string.format("active-chain-header-missing at height %d", h)
      end
      active_work = consensus.work_add(active_work, consensus.get_block_work(h_header.bits))
      h = h + 1
    end
  end

  -- B9 fix: perform work_compare BEFORE put_block so that an
  -- invalid-ancestor block (already rejected above by B2 guard) or a
  -- lighter side branch does not unconditionally consume disk on every call.
  -- Storing is idempotent (overwrite OK).  Earlier side-branch blocks
  -- (e.g. B1, B2 when B3 arrives) were stored on their own submitblock calls.
  -- Tie-break threshold.  Normally a side branch must be STRICTLY heavier to
  -- win (work_compare <= 0 → store, no reorg).  When this call is driven by
  -- preciousblock (opts.precious), an EQUAL-work branch also wins: we only
  -- store-without-reorg when the branch is strictly LIGHTER (work_compare < 0).
  -- This reproduces Bitcoin Core's preciousblock tiebreak, where the precious
  -- block is given a more-favorable (decreasing) nSequenceId so the
  -- CBlockIndexWorkComparator sorts it ahead of equal-work peers that were
  -- received earlier (validation.cpp Chainstate::PreciousBlock).
  local work_cmp = consensus.work_compare(side_work, active_work)
  -- Every path below stores the body: it has now been received.
  self:note_block_received(block_hash.bytes, side_chain[1].height)
  local store_without_reorg
  if opts.precious then
    store_without_reorg = (work_cmp < 0)
  else
    store_without_reorg = (work_cmp <= 0)
  end
  if store_without_reorg then
    -- Side branch is not (strictly) heavier; store it as a side-branch and
    -- leave the active chain alone.  We DO still store it so that when a
    -- follow-up block arrives and makes this branch heavier we have the
    -- block body available for the reorg connect loop.
    -- We do NOT touch the height-index — it represents the ACTIVE chain.
    self.storage.put_block(block_hash, block)
    self.storage.put_header(block_hash, block.header)
    return "stored"
  end

  -- ── Stage 4b: every bridging body must already be on disk BEFORE anything
  -- destructive happens.  Core never starts a reorg toward a chain with a
  -- missing body: FindMostWorkChain (validation.cpp:3140-3156) drops a
  -- candidate whose ancestry lacks the have-data status bit and parks it in
  -- m_blocks_unlinked until the body arrives.  This used to be discovered
  -- only INSIDE the connect loop below — after rollback_chain_to had
  -- disconnected the active tip (undo reads, UTXO writes, and
  -- block_disconnected re-feeding every tx into the mempool) — and then
  -- abort_reorg undid it.  The P2P connect drive retries the parked fork body
  -- on every main-loop pass, so while a bridging body was missing the node
  -- ran a full disconnect/rollback of its tip in a loop and starved the RPC
  -- server (2026-10-04 mainnet, 969888: RPC unresponsive for 35+ min).
  -- Same error string as before, so callers' "missing at height" handling
  -- (sync.lua connect_pending_blocks) is unchanged.
  do
    local blocks_cf = self.storage.CF and self.storage.CF.BLOCKS
    local function have_body(h)
      if self.storage.get and blocks_cf then
        return self.storage.get(blocks_cf, h.bytes) ~= nil
      end
      return self.storage.get_block(h) ~= nil
    end
    for i = side_len, 2, -1 do  -- side_chain[1] is this block (in hand)
      local entry = side_chain[i]
      if not have_body(entry.hash) then
        if not have_body(block_hash) then
          self.storage.put_block(block_hash, block)
          self.storage.put_header(block_hash, block.header)
        end
        return nil, string.format(
          "reorg-connect-failed: side-branch block missing at height %d",
          entry.height)
      end
    end
  end

  -- ── Stage 5 (formerly Stage 3): store the new block + header as a
  -- side-branch.  We are about to reorg, so the block must be in storage
  -- before the connect loop re-loads it.  height-index is NOT written here;
  -- it is rewritten atomically under each connect_block call below.
  self.storage.put_block(block_hash, block)
  self.storage.put_header(block_hash, block.header)

  -- ── Stage 5: REORG.  Disconnect from tip down to common_height (using
  -- the existing rollback_chain_to which restores UTXOs from undo data),
  -- then connect each side-branch block in order.
  --
  -- Pattern B (mempool refill on reorg): before tearing the active
  -- chain down, snapshot the block bodies that are about to be
  -- disconnected so we can re-feed their non-coinbase transactions
  -- into the mempool after rollback completes.  Without this snapshot
  -- the txs would be silently dropped — wallets would see a
  -- "confirmed then vanished" tx, and the mempool would mis-estimate
  -- fees against a chain that no longer reflects observed traffic.
  -- Bitcoin Core does the equivalent in `Chainstate::DisconnectTip` →
  -- `MaybeUpdateMempoolForReorg` (validation.cpp); camlcoin parity at
  -- lib/sync.ml:2354-2363.  See
  -- CORE-PARITY-AUDIT/_mempool-refill-on-reorg-fleet-result-2026-05-05.md.
  --
  -- We capture blocks ONLY when a mempool reference is provided
  -- (opts.mempool); the IBD path that doesn't carry a mempool stays
  -- on the cheap "no-snapshot" code path.
  local disconnected_blocks = nil
  if opts.mempool then
    disconnected_blocks = {}
    -- Walk active-chain heights newest-first (matches the order
    -- rollback_chain_to disconnects in) so the captured block bodies
    -- mirror the disconnect sequence.  Refill order doesn't matter
    -- for correctness — accept_transaction handles parent/child
    -- relationships on its own — but keeping the order consistent
    -- with disconnect makes diagnosis easier.
    local h = self.tip_height
    while h > common_height do
      -- Fork-faithful active-chain hash (walked from the real tip), NOT
      -- get_hash_by_height — the persisted height index is polluted with the
      -- heavier header fork on the P2P path (see the map-build note above).
      local h_hash = active_height_to_hash[h]
      if h_hash then
        local h_block = self.storage.get_block(h_hash)
        if h_block then
          disconnected_blocks[#disconnected_blocks + 1] = h_block
        end
      end
      h = h - 1
    end
  end

  -- ── Pattern D (multi-block atomicity, 2026-05-05): open ONE shared
  -- RocksDB WriteBatch and thread it through every per-block disconnect
  -- and per-block connect within this reorg.  CoinView:flush(),
  -- disconnect_block, and connect_block all detect the non-nil
  -- reorg_batch arg and APPEND their UTXO/undo/txindex/header/height-
  -- index/chain_tip ops to it instead of committing.  Final commit is
  -- one batch.write(sync=true) below.  A crash anywhere between the
  -- start of the disconnect loop and the final commit leaves disk in
  -- the PRE-reorg state — chain_tip still points at the old active
  -- tip, UTXO/undo/txindex still reflect the old chain — so on
  -- restart the reorg simply hasn't happened yet (the side-branch
  -- block bodies stored above are harmless and will be re-considered
  -- next time a deeper side-branch arrives).
  --
  -- Reference (Bitcoin Core): src/validation.cpp Chainstate::DisconnectTip
  -- + Chainstate::ConnectTip use a CCoinsViewCache layer over the disk
  -- chainstate; partial mutations stay in memory until ActivateBestChain
  -- flushes once at the end via FlushStateToDisk.  This shared-batch
  -- design is the lunarblock analog.
  --
  -- IMPORTANT: every code path that returns from this point onward must
  -- either commit-and-return-success or destroy the batch and roll back
  -- the in-memory CoinView (via discard_dirty) so a follow-up
  -- accept_side_branch_block call doesn't see stale dirty entries.
  local reorg_batch = self.storage.batch()
  local function abort_reorg(err_msg)
    -- Tear down the shared batch and drop in-memory dirty mutations so
    -- the on-disk pre-reorg state is the only state visible.  No
    -- chain_tip mutation is committed (we never called batch.write).
    reorg_batch.destroy()
    -- LB-7: the queued observer events describe blocks that never reached
    -- disk.  Drop them: mempool, wallet, ZMQ, peers and the tip notifier
    -- never saw the aborted branch, so they already match the restored chain.
    self._reorg_deferred = nil
    self._reorg_chaintx = nil
    -- Drop the WHOLE coin cache, not only the dirty entries.  In Pattern D
    -- deferred mode CoinView:flush(.., reorg_batch) clears the dirty flag
    -- on every entry it queues and KEEPS it in cache (spent markers for the
    -- disconnected blocks' coins, re-added coins the disconnect restored),
    -- so after the batch is destroyed those CLEAN entries describe a state
    -- that never reached disk: discard_dirty() left the disconnected
    -- tip's coinbase reading as spent and its spent inputs reading as
    -- unspent.  Disk holds exactly the pre-reorg state (every block
    -- connect commits its own batch), so an empty cache is correct.
    self.coin_view:clear_cache()
    -- Restore in-memory tip to the on-disk truth (the pre-reorg active
    -- tip) so a later submitblock sees a consistent chain head.
    local restored_hash, restored_height = self.storage.get_chain_tip()
    if restored_hash then
      self.tip_hash = restored_hash
      self.tip_height = restored_height
    end
    return nil, err_msg
  end

  -- rollback_chain_to can RAISE (a system fault reading undo data / block
  -- bodies): restore memory from disk before re-raising, exactly as for a
  -- returned failure, so a half-disconnected in-memory tip never survives.
  self._reorg_deferred = {}
  -- height -> cumulative tx count of the side blocks connected so far in this
  -- reorg (read by connect_block in place of the not-yet-committed disk key).
  self._reorg_chaintx = {}
  local rb_ok, disconnected, dc_err = pcall(self.rollback_chain_to, self,
    common_height, reorg_batch)
  if not rb_ok then
    pcall(abort_reorg, tostring(disconnected))
    error(disconnected, 0)
  end
  if not disconnected then
    return abort_reorg("reorg-disconnect-failed: " .. tostring(dc_err))
  end

  -- NO mempool refill here.  Core (ActivateBestChainStep) accumulates the
  -- disconnected txs and runs MaybeUpdateMempoolForReorg only after the
  -- whole disconnect+connect has succeeded; refilling before the connect loop
  -- (a) validated the re-added txs against the FORK-POINT tip, so anything
  -- non-final / BIP68-locked / immature there, or spending a tx of a later
  -- disconnected block, was lost for good, and (b) was never undone when
  -- abort_reorg restored the old chain (LB-7).  See the post-commit block.

  -- side_chain is newest-first; iterate oldest → newest to connect in order.
  for i = side_len, 1, -1 do
    local entry = side_chain[i]
    -- Re-load the side-branch block body from storage (it was put_block'd
    -- on its own submitblock; for the *current* call entry.hash == block_hash
    -- so we already have `block` in memory, but a single uniform code path
    -- is simpler and the load is cheap relative to connect_block).
    local sb_block
    if types.hash256_eq(entry.hash, block_hash) then
      sb_block = block  -- already-deserialized in caller
    else
      sb_block = self.storage.get_block(entry.hash)
      if not sb_block then
        return abort_reorg(string.format(
          "reorg-connect-failed: side-branch block missing at height %d",
          entry.height))
      end
    end

    -- Build a caller_batch_fn that rewrites the height-index for this
    -- height to the side-branch hash, atomically with the connect.
    local sb_hash = entry.hash
    local sb_header_data = serialize.serialize_block_header(entry.header)
    local sb_height = entry.height
    local height_key = string.char(
      math.floor(sb_height / 16777216) % 256,
      math.floor(sb_height / 65536) % 256,
      math.floor(sb_height / 256) % 256,
      sb_height % 256
    )
    local store_batch_fn = function(batch)
      -- Block body is already in storage from the original submitblock,
      -- but rewrite header + height-index under the connect's atomic batch
      -- so the active chain's height-index is consistent on every flush.
      batch.put(storage_mod.CF.HEADERS, sb_hash.bytes, sb_header_data)
      batch.put(storage_mod.CF.HEIGHT_INDEX, height_key, sb_hash.bytes)
    end

    -- ConnectBlock of a side-branch block needs the MTP of ITS OWN ancestors:
    -- the parent's MTP is the BIP-113 IsFinalTx cutoff, and BIP-68 time-based
    -- sequence locks need the MTP of the block before each input's coin
    -- (Core validation.cpp ContextualCheckBlock + SequenceLocks, both keyed
    -- off pindex->pprev).  These were passed as nil ("the original-acceptance
    -- path already validated these"), but a side-branch block is never
    -- connected before the reorg: nil degraded the cutoff to the block's own
    -- nTime and skipped time-based BIP-68 entirely — a false-ACCEPT on the
    -- attacker-steerable reorg path.  Heights <= common_height resolve on the
    -- active chain map; above it, on the side chain (the height index for
    -- those heights is only rewritten inside the uncommitted reorg batch).
    local branch_hash_at = function(hh)
      if hh <= common_height then return active_height_to_hash[hh] end
      local idx = side_len - (hh - common_height) + 1
      local e = side_chain[idx]
      return e and e.hash or nil
    end
    local sb_prev_mtp, sb_mtp_err = compute_mtp_from_storage(self.storage, sb_block.header.prev_hash)
    if sb_prev_mtp == nil then
      return abort_reorg(string.format(
        "reorg-connect-failed at height %d: %s", entry.height, tostring(sb_mtp_err)))
    end
    local sb_get_block_mtp = function(hh)
      local hh_hash = branch_hash_at(hh)
      if not hh_hash then
        hh_hash = self.storage.get_hash_by_height and self.storage.get_hash_by_height(hh)
      end
      if not hh_hash then
        -- FAIL CLOSED (was `return 0`: every time lock satisfied).
        return nil, string.format("%s: no header at height %d",
          validation.MISSING_ANCESTOR, hh)
      end
      return compute_mtp_from_storage(self.storage, hh_hash)
    end
    -- connect_block reports some consensus failures by RAISING (assert:
    -- BIP68 sequence locks, script checks) rather than returning (nil, err).
    -- A raise used to escape this function past abort_reorg: the batch was
    -- never destroyed, the dirty cache kept the half-applied reorg and the
    -- in-memory tip stayed at the fork point -- the valid tip the node had
    -- just disconnected was never restored (p2p-invalid-block-feed
    -- after/bip68 "tip-disturbed").  Core's ActivateBestChainStep returns
    -- to the valid chain on any ConnectTip failure.
    local pc_ok, ok_conn, err_conn = pcall(self.connect_block, self,
      sb_block, entry.height, entry.hash,
      sb_prev_mtp, sb_get_block_mtp,
      opts.skip_scripts, false,
      opts.nosync, store_batch_fn,
      reorg_batch
    )
    if not pc_ok then
      ok_conn, err_conn = nil, ok_conn
    end
    if not ok_conn then
      -- The third value names the block whose ConnectBlock failed, so a
      -- caller that has no candidate chain to map the height onto (the
      -- submitblock arm) can record the verdict on it.
      local r1, r2 = abort_reorg(string.format(
        "reorg-connect-failed at height %d: %s",
        entry.height, tostring(err_conn)))
      return r1, r2, entry.hash
    end
  end

  -- ── Single atomic commit for the entire reorg.  Sync=true: even if
  -- the caller passed opts.nosync (the IBD fast-path), a reorg always
  -- crosses the chain head and is a low-frequency event, so the fsync
  -- cost is negligible and the durability guarantee is mandatory.
  -- After this returns, the tip flip is durable and crash-recoverable.
  -- A failed commit leaves disk at the pre-reorg state but the in-memory
  -- tip and the coin cache at the post-reorg state.  Restore memory from
  -- disk (abort_reorg) BEFORE surfacing the fault, retry the commit once,
  -- and otherwise latch (Core: FlushStateToDisk failure -> AbortNode).  It
  -- is a system fault, never a verdict on the side branch.
  local ok_w, err_w = pcall(reorg_batch.write, true)
  if not ok_w then
    if not fault.is_system_fault(err_w) then
      pcall(abort_reorg, tostring(err_w))
      error(err_w, 0)
    end
    print("[CHAINSTATE-WRITE] reorg commit failed, retrying once: " .. tostring(err_w))
    local ok_w2, err_w2 = pcall(reorg_batch.write, true)
    if not ok_w2 then
      fault.latch("reorg commit failed twice: " .. tostring(err_w2))
      pcall(abort_reorg, tostring(err_w2))
      fault.raise("reorg commit failed: " .. tostring(err_w2))
    end
  end
  reorg_batch.destroy()
  self._reorg_chaintx = nil
  self.coin_view:reorg_batch_committed()

  -- The reorg is durable: now publish it.  Replay the queued observer
  -- events in chain order (disconnects newest-first, then connects oldest-
  -- first), each with the in-memory tip set to the tip that event produced,
  -- exactly as they would have seen it firing inline -- the fee estimator and
  -- wallet read chain_state.tip_height.  The connect events run the mempool's
  -- removeForBlock (confirmed txs + conflicts, main.lua), as Core's ConnectTip.
  local final_hash, final_height = self.tip_hash, self.tip_height
  local events = self._reorg_deferred or {}
  self._reorg_deferred = nil
  local confirmed = {}
  for _, ev in ipairs(events) do
    if ev.connected then
      for _, tx in ipairs(ev.block.transactions or {}) do
        confirmed[types.hash256_hex(validation.compute_txid(tx))] = true
      end
    end
  end
  for _, ev in ipairs(events) do
    if ev.connected then
      self.tip_hash, self.tip_height = ev.hash, ev.height
      if self.callbacks.on_block_connected then
        local ok_cb, err_cb = pcall(self.callbacks.on_block_connected, ev.hash, ev.block)
        if not ok_cb then
          print("[REORG] on_block_connected failed (non-fatal): " .. tostring(err_cb))
        end
      end
    else
      self.tip_hash, self.tip_height = ev.tip_hash, ev.height
      if self.callbacks.on_block_disconnected then
        local ok_cb, err_cb = pcall(self.callbacks.on_block_disconnected, ev.hash)
        if not ok_cb then
          print("[REORG] on_block_disconnected failed (non-fatal): " .. tostring(err_cb))
        end
      end
    end
  end
  self.tip_hash, self.tip_height = final_hash, final_height

  -- Core MaybeUpdateMempoolForReorg, once, at the committed tip: re-admit the
  -- disconnected txs earliest-first (skipping those the new branch confirmed),
  -- removeRecursive the failures, link re-added parents to in-pool children,
  -- then removeForReorg + LimitMempoolSize.  In-memory only; never fails the
  -- reorg.
  if opts.mempool then
    local ok_rr, err_rr
    if opts.mempool.update_for_reorg then
      ok_rr, err_rr = pcall(opts.mempool.update_for_reorg, opts.mempool,
        disconnected_blocks or {}, confirmed)
    elseif opts.mempool.remove_for_reorg then
      ok_rr, err_rr = pcall(opts.mempool.remove_for_reorg, opts.mempool)
    end
    if ok_rr == false then
      print("[REORG] mempool update_for_reorg failed (non-fatal): " .. tostring(err_rr))
    end
  end

  return "connected"
end

--------------------------------------------------------------------------------
-- PreciousBlock — Bitcoin Core Chainstate::PreciousBlock (validation.cpp:3490)
--------------------------------------------------------------------------------
-- Marks a block as "precious" so it WINS chain-selection ties against
-- equal-work blocks that were received earlier, then re-activates the best
-- chain (driving a reorg onto it if it is a valid competitor with work >= the
-- active tip).
--
-- Core mechanism: preciousblock gives the block a decreasing nSequenceId
-- (nBlockReverseSequenceId) so the CBlockIndexWorkComparator sorts it ahead of
-- equal-work peers in setBlockIndexCandidates, then calls ActivateBestChain.
-- lunarblock has no persistent candidate set; its chain-selection hook is the
-- event-driven accept_side_branch_block reorg orchestrator (the analog of
-- ActivateBestChain).  We reproduce the tiebreak by re-running that
-- orchestrator for the precious block's branch with opts.precious=true, which
-- flips the reorg threshold from "strictly heavier" to "heavier-or-equal" —
-- exactly the effect of the favorable sequence id.  No precious marker is
-- persisted, so the effect is not retained across restarts (matching Core's
-- "effects of preciousblock are not retained across restarts").
--
-- Returns:
--   "connected" → a reorg fired; the precious block is now the active tip.
--   "noop"      → nothing to do (already the active tip / not at the tip /
--                 header-only / strictly-lighter branch).  Core also returns
--                 success (null) in all of these cases.
--   nil, err    → a genuine reorg execution failure (Core: ActivateBestChain
--                 returned false → RPC_DATABASE_ERROR).
--------------------------------------------------------------------------------
function ChainState:precious_block(block_hash, opts)
  opts = opts or {}

  -- Unknown block → caller raises RPC_INVALID_ADDRESS_OR_KEY (-5).
  local header = self.storage.get_header(block_hash)
  if not header then
    return nil, "Block not found"
  end

  -- Already the active tip: ActivateBestChain would find nothing better, so
  -- this is a no-op.  (An INTERIOR active-chain block has strictly less work
  -- than the tip; Core short-circuits it via pindex->nChainWork < Tip work —
  -- here that case is handled below by accept_side_branch_block returning
  -- "stored", since the active chain above the common ancestor outweighs the
  -- single block.)
  if self.tip_hash and types.hash256_eq(self.tip_hash, block_hash) then
    return "noop"
  end

  -- Header-only (no block body in storage): Core requires
  -- pindex->IsValid(BLOCK_VALID_TRANSACTIONS) && HaveNumChainTxs() before
  -- inserting into setBlockIndexCandidates, so ActivateBestChain is a no-op
  -- without the transaction data.  We have no body to drive the reorg connect
  -- loop → no-op.
  local block = self.storage.get_block(block_hash)
  if not block then
    return "noop"
  end

  -- Re-activate best chain for the precious branch with the equal-work
  -- tiebreak enabled.  accept_side_branch_block computes the branch-vs-active
  -- work over the common ancestor and (with precious=true) reorgs when the
  -- branch is heavier OR equal; it returns "stored" only when the branch is
  -- strictly lighter (Core: "this block is not at the tip" → no-op).
  local result, err = self:accept_side_branch_block(
    block, block_hash,
    { precious = true, skip_scripts = false, nosync = false, mempool = opts.mempool }
  )

  if result == "connected" then
    return "connected"
  elseif result == "stored" then
    -- Branch strictly lighter than the active chain: no tip flip.  Core
    -- returns success/null in this "block is not at the tip" case.
    return "noop"
  end

  -- accept_side_branch_block returned nil + err.  "Cannot currently become the
  -- tip" conditions (parent/ancestor unreachable, reorg too deep, descends
  -- from an invalidated block) are no-ops under Core semantics — preciousblock
  -- never fabricates a chain.  Only a genuine disconnect/connect execution
  -- failure maps to an error (Core: ActivateBestChain returned false →
  -- RPC_DATABASE_ERROR).
  if err and (err:find("^reorg%-connect%-failed") or err:find("^reorg%-disconnect%-failed")) then
    return nil, err
  end
  return "noop"
end

--------------------------------------------------------------------------------
-- Disconnect Block (for chain reorganization)
--------------------------------------------------------------------------------

--- Disconnect a block from the chain tip, restoring the UTXO set.
-- @param block The block to disconnect
-- @param height The height of the block
-- @param block_hash The hash of the block being disconnected
-- @param prev_hash The hash of the previous block (becomes new tip)
-- @param reorg_batch table|nil: optional shared write-batch (Pattern D
--        multi-block atomicity).  When set, this disconnect's UTXO/undo/
--        txindex/chain_tip ops are appended to the shared batch instead
--        of committed; the caller (accept_side_branch_block) commits
--        once at the end of the multi-block reorg.
-- @return true on success, nil and error message on failure
function ChainState:disconnect_block(block, height, block_hash, prev_hash, reorg_batch)
  -- Clear signature cache on reorg to avoid stale entries
  self.sig_cache:clear()

  -- Load undo data from storage
  local undo_data_raw = self.storage.get_undo(block_hash)
  local block_undo = nil

  -- Only non-genesis blocks with spending txs have undo data
  if undo_data_raw then
    local err
    block_undo, err = M.deserialize_block_undo(undo_data_raw)
    if not block_undo then
      return nil, "failed to deserialize undo data: " .. (err or "unknown")
    end
  end

  -- Gate 1 (Core:2190): vtxundo count consistency check.
  -- blockUndo.vtxundo.size() + 1 must equal block.vtx.size().
  -- The +1 accounts for coinbase (no undo entry).
  -- Reference: bitcoin-core/src/validation.cpp:2190-2193.
  if block_undo and (#block_undo.tx_undo + 1 ~= #block.transactions) then
    return nil, string.format(
      "DisconnectBlock: undo data tx count %d + 1 != block tx count %d",
      #block_undo.tx_undo, #block.transactions)
  end

  -- Gate 2 (Core:2201-2202): BIP-30 disconnect-time exception.
  -- The two predecessor blocks at h=91722 and h=91812 have outputs that
  -- were later overwritten by duplicate coinbases at h=91842/h=91880.
  -- When disconnecting these predecessors, the coinbase outputs no longer
  -- exist in the UTXO set (they were overwritten), so we must suppress the
  -- output-mismatch detection for coinbase txs in these blocks.
  -- Reference: bitcoin-core/src/validation.cpp:2201-2209.
  local fEnforceBIP30 = not is_bip30_unspendable(self.network.name, height, block_hash)

  -- fClean tracks whether disconnection was clean (no mismatches).
  -- DISCONNECT_UNCLEAN mismatches are logged but non-fatal (they indicate
  -- historical duplicate-coinbase situations). DISCONNECT_FAILED is fatal.
  -- Reference: bitcoin-core/src/validation.cpp:2182 + 2218-2221.
  local fClean = true

  -- Pattern C0 (REVISED 2026-06-14): Bitcoin Core's TxIndex does NOT override
  -- CustomRemove, so Core's txindex keeps entries for transactions from orphaned
  -- blocks — callers can still look them up even after a reorg.  Lunarblock
  -- previously deleted on disconnect; this was wrong.  We now match Core:
  -- connect_block writes the entry; disconnect_block leaves it intact.
  -- Reference: bitcoin-core/src/index/txindex.h (no CustomRemove override) +
  --            bitcoin-core/src/index/base.h:136 (default CustomRemove = noop).
  local block_txid_bytes = nil  -- unused; kept for local-variable hygiene

  -- BIP-157 Phase 2: when the filter index is on, look up the previous
  -- block's filter header BEFORE we open the batch.  Mirrors
  -- bitcoin-core/src/index/blockfilterindex.cpp::CustomRemove which calls
  --   m_last_header = ReadFilterHeader(block.height - 1, *block.prev_hash)
  -- after writing the rewind batch.  We read upfront because in Pattern D
  -- multi-block reorg the rewind ops are queued in a shared batch (not
  -- yet on disk) — the read sees the still-current disk state, which is
  -- exactly what we want (the active-chain filter header at height-1).
  -- Subsequent disconnects within the same reorg keep walking downward,
  -- and the in-memory _filterindex_pending_header captures each step so
  -- the eventual connect_block calls (after rollback finishes) start
  -- their header chain from the correct rewound point even though the
  -- on-disk CF.META["filterindex_last_header"] hasn't been committed.
  local filter_prev_height_key, filter_prev_header_bytes
  local filter_height_key_self
  if self.filterindex_enabled then
    -- Encode this block's height (for delete) — 4-byte BE.
    filter_height_key_self = string.char(
      math.floor(height / 16777216) % 256,
      math.floor(height / 65536) % 256,
      math.floor(height / 256) % 256,
      height % 256
    )
    if height > 0 then
      local prev_h = height - 1
      filter_prev_height_key = string.char(
        math.floor(prev_h / 16777216) % 256,
        math.floor(prev_h / 65536) % 256,
        math.floor(prev_h / 256) % 256,
        prev_h % 256
      )
      -- Look up prev block's hash via CF.BLOCK_FILTER_HEIGHT, then load
      -- its filter blob and slice out the filter_header (bytes 33..64
      -- after the 32-byte filter_hash).
      local prev_hash_bytes = self.storage.get(
        storage_mod.CF.BLOCK_FILTER_HEIGHT, filter_prev_height_key)
      if prev_hash_bytes and #prev_hash_bytes == 32 then
        local prev_blob = self.storage.get(
          storage_mod.CF.BLOCK_FILTER, prev_hash_bytes)
        if prev_blob and #prev_blob >= 64 then
          filter_prev_header_bytes = prev_blob:sub(33, 64)
        end
      end
    end
    -- Fallback: genesis (height==1 disconnect) or missing prev filter
    -- → reset to all-zero header (matches blockfilter.lua's index
    -- .disconnect_block fallback and Core's pre-genesis sentinel).
    if not filter_prev_header_bytes then
      filter_prev_header_bytes = string.rep("\0", 32)
    end
  end

  -- Process transactions in reverse order.
  -- Reference: bitcoin-core/src/validation.cpp:2204-2241.
  -- Note: block_undo.tx_undo[i] corresponds to block.transactions[i+1]
  -- because coinbase (tx index 1) has no undo data.
  for tx_idx = #block.transactions, 1, -1 do
    local tx = block.transactions[tx_idx]
    local txid = validation.compute_txid(tx)
    local is_coinbase = (tx_idx == 1)
    -- Gate 2b: is_bip30_exception applies only to the coinbase tx in the
    -- two IsBIP30Unspendable blocks.  Reference: Core:2209.
    local is_bip30_exception = (is_coinbase and not fEnforceBIP30)

    -- Gate 3 (Core:2213-2223): check that all spendable outputs exist and
    -- match the block data exactly.  SpendCoin returns the coin; compare
    -- value, script, height, and coinbase flag.  Mismatches set fClean=false
    -- (DISCONNECT_UNCLEAN) unless this is a bip30_exception.
    -- Reference: bitcoin-core/src/validation.cpp:2213-2223.
    for vout_idx = 1, #tx.outputs do
      local out = tx.outputs[vout_idx]
      if not is_unspendable(out.script_pubkey) then
        local coin, spend_err = self.coin_view:spend(txid, vout_idx - 1)
        if not coin then
          -- Output missing from UTXO set during disconnect.
          if not is_bip30_exception then
            fClean = false
          end
        else
          -- Gate 3b: verify coin matches block output (value + script + height + coinbase).
          -- Reference: Core:2218 `tx.vout[o] != coin.out || pindex->nHeight != coin.nHeight ...`
          if coin.value ~= out.value
              or coin.script_pubkey ~= out.script_pubkey
              or coin.height ~= height
              or (not not coin.is_coinbase) ~= is_coinbase then
            if not is_bip30_exception then
              fClean = false
            end
          end
        end
      end
    end

    -- Gate 4 (Core:2227-2240): restore spent inputs using undo data (all txs
    -- except coinbase).  Inputs are restored in REVERSE order to match Core's
    -- iteration (for j = tx.vin.size(); j > 0; --j).
    -- Reference: bitcoin-core/src/validation.cpp:2227-2241.
    if not is_coinbase and block_undo then
      local undo_idx = tx_idx - 1
      local tx_undo = block_undo.tx_undo[undo_idx]
      if tx_undo then
        -- Gate 5 (Core:2229): per-tx undo input count must match tx vin count.
        -- Reference: bitcoin-core/src/validation.cpp:2229-2232.
        if #tx_undo.prev_outputs ~= #tx.inputs then
          return nil, string.format(
            "DisconnectBlock: tx %s undo input count %d != vin count %d",
            types.hash256_hex(txid), #tx_undo.prev_outputs, #tx.inputs)
        end
        -- Gate 6: apply undo in reverse input order (matches Core).
        -- Reference: bitcoin-core/src/validation.cpp:2233-2238.
        for j = #tx.inputs, 1, -1 do
          local inp = tx.inputs[j]
          local undo_entry = tx_undo.prev_outputs[j]
          if undo_entry then
            -- Gate 7 (Core:2155-2165 ApplyTxInUndo): if undo entry has
            -- height == 0, the record pre-dates height storage in undo data.
            -- Fall back to AccessByTxid to recover height and coinbase flag
            -- from another unspent output of the same tx.
            -- Reference: bitcoin-core/src/validation.cpp:2155-2166.
            if undo_entry.height == 0 then
              local alt = access_by_txid(self.coin_view, inp.prev_out.hash)
              if alt then
                undo_entry = M.utxo_entry(
                  undo_entry.value, undo_entry.script_pubkey,
                  alt.height, alt.is_coinbase)
              else
                -- No alternate found: cannot safely restore; DISCONNECT_FAILED.
                return nil, string.format(
                  "DisconnectBlock: undo height==0 and AccessByTxid failed for tx %s input %d",
                  types.hash256_hex(txid), j)
              end
            end
            -- Gate 8 (Core:2172 + HaveCoin overwrite detection):
            -- If the coin already exists as unspent, it's an overwrite
            -- situation (sets fClean = false = DISCONNECT_UNCLEAN).
            -- Reference: bitcoin-core/src/validation.cpp:2153 + 2172.
            if self.coin_view:have(inp.prev_out.hash, inp.prev_out.index) then
              fClean = false
            end
            self.coin_view:add(inp.prev_out.hash, inp.prev_out.index, undo_entry)
          end
        end
      end
    end
  end

  -- coinstatsindex: pre-compute the height key for this block's snapshot
  -- (for deletion inside the batch).  The in-memory accumulator is restored
  -- from H-1's persisted snapshot AFTER the batch commits (below).
  local csi_height_key_self = nil
  if self.coinstatsindex_enabled then
    csi_height_key_self = _csi_encode_height(height)
  end

  -- txospenderindex: RE-DERIVE this block's spend keys from its OWN inputs (the
  -- exact same keys connect_block wrote) so we can delete them inside the
  -- disconnect atomic batch.  No undo data is consulted: the keys are a pure
  -- function of the disconnected block's inputs.  Mirrors Core
  -- CustomRemove(BuildSpenderPositions(block)).  Skip the coinbase (tx[1]) and
  -- genesis (height 0, which has no spends to undo).  Because disconnect_block
  -- is the SINGLE unified disconnect path — invoked by BOTH invalidate_block AND
  -- rollback_chain_to (the live submitblock/P2P reorg via Pattern D's shared
  -- reorg_batch) — wiring the erase here covers BOTH reorg paths, exactly like
  -- the txindex / coinstatsindex / filterindex rewinds above and below.
  local txospender_deletes = nil
  if self.txospenderindex_enabled and height > 0 then
    txospender_deletes = {}
    for tx_idx = 2, #block.transactions do  -- skip coinbase
      local tx = block.transactions[tx_idx]
      for _, inp in ipairs(tx.inputs) do
        local kw = serialize.buffer_writer()
        kw.write_bytes(inp.prev_out.hash.bytes)
        kw.write_u32le(inp.prev_out.index)
        txospender_deletes[#txospender_deletes + 1] = kw.result()
      end
    end
  end

  -- Flush dirty UTXO entries and update chain tip atomically.
  local new_tip_height = height - 1
  local new_tip_hash = prev_hash
  local had_undo = undo_data_raw ~= nil
  local disconnect_hash = block_hash
  self.coin_view:flush(false, function(batch)
    -- Remove undo data for this block
    if had_undo then
      batch.delete(storage_mod.CF.UNDO, disconnect_hash.bytes)
    end
    -- Remember that this block was connected once (Core: BLOCK_VALID_SCRIPTS
    -- stays set on a disconnected block index entry).  Read only by
    -- getchaintips to tell "valid-fork" from "valid-headers"; no validation
    -- or chain-selection decision reads it.
    batch.put(storage_mod.CF.META,
              chaintips_mod.WAS_CONNECTED_PREFIX .. disconnect_hash.bytes, "\1")
    -- Pattern C0 (revised): txindex entries are NOT deleted on disconnect —
    -- Core's TxIndex has no CustomRemove, so entries survive reorgs.  The
    -- former delete loop has been removed; getrawtransaction on an orphaned
    -- txid will still find the entry (pointing at the orphan block's file
    -- position), matching Core's post-reorg behaviour.
    -- BIP-157 Phase 2: filter rewind.  Atomic with chain_tip rewind so a
    -- crash mid-reorg cannot leave a filter pointing at a hash that's no
    -- longer on the active chain (or vice versa).  In Pattern D
    -- multi-block reorg, every per-block disconnect appends to the same
    -- shared batch as its UTXO/undo/txindex deletes — the entire reorg
    -- commits as ONE write.  Mirrors
    -- bitcoin-core/src/index/blockfilterindex.cpp::CustomRemove.
    if filter_height_key_self then
      batch.delete(storage_mod.CF.BLOCK_FILTER, disconnect_hash.bytes)
      batch.delete(storage_mod.CF.BLOCK_FILTER_HEIGHT, filter_height_key_self)
      -- Rewind best_height to height-1 (4B LE).
      local rewind_h = new_tip_height
      local hbuf = ffi.new("uint8_t[4]")
      hbuf[0] = band(rewind_h, 0xFF)
      hbuf[1] = band(rshift(rewind_h, 8), 0xFF)
      hbuf[2] = band(rshift(rewind_h, 16), 0xFF)
      hbuf[3] = band(rshift(rewind_h, 24), 0xFF)
      batch.put(storage_mod.CF.META, "filterindex_height",
                ffi.string(hbuf, 4))
      -- Rewind last_header to prev block's filter header (32B).
      batch.put(storage_mod.CF.META, "filterindex_last_header",
                filter_prev_header_bytes)
    end
    -- coinstatsindex: delete snapshot at this height atomically with the
    -- chain_tip rewind.  Mirrors Core's RevertBlock / BaseIndex::BlockDisconnected.
    -- The in-memory accumulator is restored from H-1 AFTER flush (below).
    if csi_height_key_self then
      batch.delete(storage_mod.CF.COIN_STATS, csi_height_key_self)
    end
    -- txospenderindex: erase this block's spend keys atomically with the
    -- chain_tip rewind.  After this commits, gettxspendingprevout for an
    -- outpoint that was spent only in this (now-orphaned) block reports it
    -- unspent again.  Mirrors Core CustomRemove + WriteBatch.  Also rewind the
    -- persisted best height to height-1 (4B LE).
    if txospender_deletes then
      for i = 1, #txospender_deletes do
        batch.delete(storage_mod.CF.TXO_SPENDER, txospender_deletes[i])
      end
      local rewind_h = new_tip_height
      local hbuf = ffi.new("uint8_t[4]")
      hbuf[0] = band(rewind_h, 0xFF)
      hbuf[1] = band(rshift(rewind_h, 8), 0xFF)
      hbuf[2] = band(rshift(rewind_h, 16), 0xFF)
      hbuf[3] = band(rshift(rewind_h, 24), 0xFF)
      batch.put(storage_mod.CF.META, "txospenderindex_height",
                ffi.string(hbuf, 4))
    end
    -- Update chain tip to the previous block
    if new_tip_hash then
      local w = serialize.buffer_writer()
      w.write_hash256(new_tip_hash)
      w.write_u32le(new_tip_height)
      batch.put(storage_mod.CF.META, "chain_tip", w.result())
    end
  end, true, reorg_batch)

  -- BIP-157 Phase 2: keep _filterindex_pending_header in lockstep with
  -- the rewound state so the next connect_block (running in the SAME
  -- Pattern D reorg shared batch — disk-committed last_header is still
  -- the old value) chains its new filter onto the correct prev_header.
  -- See the connect_block side for the cache-or-disk read.
  if self.filterindex_enabled and filter_prev_header_bytes then
    self._filterindex_pending_header = types.hash256(filter_prev_header_bytes)
  end

  -- coinstatsindex: restore in-memory accumulator from H-1's snapshot.
  -- On a multi-block reorg (Pattern D shared batch) this runs after each
  -- individual disconnect_block call, so by the time the last
  -- disconnect_block returns, _csi_mh reflects the fork-point state;
  -- subsequent connect_block calls then build forward on top of that.
  if self.coinstatsindex_enabled then
    local prev_h = height - 1
    if prev_h <= 0 then
      -- Rewinding all the way to genesis: reset to empty accumulator.
      local muhash_mod = require("lunarblock.muhash")
      self._csi_mh        = muhash_mod.new()
      self._csi_txouts    = 0
      self._csi_bogosize  = 0
      self._csi_total_amt = 0
    else
      local loaded = self:_csi_load_at_height(prev_h)
      if not loaded then
        -- Snapshot missing for H-1 (can happen if the coinstatsindex was just
        -- enabled after the chain already passed that height; bootstrap from
        -- the UTXO set at tip so subsequent connects stay correct).
        local muhash_mod = require("lunarblock.muhash")
        self._csi_mh        = muhash_mod.new()
        self._csi_txouts    = 0
        self._csi_bogosize  = 0
        self._csi_total_amt = 0
      end
    end
  end

  -- Update in-memory tip
  self.tip_height = new_tip_height
  if new_tip_hash then
    self.tip_hash = new_tip_hash
  end

  -- Invoke callback if registered (for ZMQ notifications, etc.); queued
  -- until commit inside a reorg (see connect_block, LB-7).
  local deferred = reorg_batch and self._reorg_deferred
  if deferred then
    deferred[#deferred + 1] = { connected = false, hash = block_hash,
      tip_hash = self.tip_hash, height = self.tip_height }
  elseif self.callbacks.on_block_disconnected then
    self.callbacks.on_block_disconnected(block_hash)
  end

  -- Return true + "ok"/"unclean" to mirror Core's DISCONNECT_OK / DISCONNECT_UNCLEAN.
  -- All callers treat non-nil first return as success; "unclean" is informational.
  -- Reference: bitcoin-core/src/validation.cpp:2247.
  return true, fClean and "ok" or "unclean"
end

--------------------------------------------------------------------------------
-- Temporary rollback support for dumptxoutset rollback mode.
-- Disconnects blocks from the current tip down to (but not including)
-- target_height, returning the ordered list of disconnected (hash, height)
-- pairs so callers can re-apply them in order via reapply_disconnected().
--
-- Mirrors the behavior of bitcoin-core's TemporaryRollback
-- (src/rpc/blockchain.cpp) -- it walks from tip back to target_index by
-- invalidating each block, dumps, then reconsiders to roll forward.  We
-- bypass the invalid_blocks bookkeeping because we control this rollback
-- end-to-end and only need the disconnect/reconnect dance.
--
-- Returns: list of {hash=hash256, height=int}, ordered from tip-down (so
-- index 1 was the original tip and the last entry is at target_height+1).
-- Caller can iterate in reverse to re-apply.
--------------------------------------------------------------------------------

--- Disconnect blocks from the current tip down to target_height.
-- After this call, self.tip_height == target_height and the UTXO state
-- reflects the chain at that height (assuming undo data is available).
-- The returned list captures the disconnected blocks so they can be
-- reconnected in order.
-- @param target_height number: height to roll back to (must be < tip_height)
-- @param reorg_batch table|nil: optional shared write-batch (Pattern D
--        multi-block atomicity).  Threaded through to each per-block
--        disconnect_block so the entire rollback commits as one atomic
--        write when the caller (accept_side_branch_block) finally
--        executes batch.write().
-- @return table|nil, string|nil: list of {hash, height} or nil and error
function ChainState:rollback_chain_to(target_height, reorg_batch, step)
  if type(target_height) ~= "number" then
    return nil, "rollback_chain_to: target_height must be a number"
  end
  if target_height < 0 then
    return nil, "rollback_chain_to: negative target height"
  end
  if not self.tip_height or not self.tip_hash then
    return nil, "rollback_chain_to: chain has no tip"
  end
  if target_height > self.tip_height then
    return nil, "rollback_chain_to: target above current tip"
  end

  local disconnected = {}
  while self.tip_height > target_height do
    -- step: optional cooperative yield between blocks (dumptxoutset, LB-10).
    -- It may raise to abort; the tip is consistent between disconnects.
    if step then step() end
    local tip_hash = self.tip_hash
    local tip_height = self.tip_height
    local tip_block = self.storage.get_block(tip_hash)
    if not tip_block then
      return nil, string.format(
        "rollback_chain_to: block data missing at height %d", tip_height)
    end
    local tip_header = self.storage.get_header(tip_hash)
    if not tip_header then
      return nil, string.format(
        "rollback_chain_to: header missing at height %d", tip_height)
    end

    disconnected[#disconnected + 1] = {hash = tip_hash, height = tip_height}

    local prev_hash = tip_header.prev_hash
    local ok, err = self:disconnect_block(
      tip_block, tip_height, tip_hash, prev_hash, reorg_batch)
    if not ok then
      return nil, "rollback_chain_to: disconnect failed at height "
        .. tostring(tip_height) .. ": " .. tostring(err)
    end
  end

  return disconnected
end

--- Re-apply a list of previously-disconnected blocks (LIFO).
-- @param disconnected table: list returned by rollback_chain_to()
-- @return boolean, string|nil: success flag, error message on failure
function ChainState:reapply_disconnected(disconnected, step)
  if type(disconnected) ~= "table" then
    return nil, "reapply_disconnected: expected list"
  end
  -- disconnected[#] was the deepest (lowest height) block; reapply LIFO.
  for i = #disconnected, 1, -1 do
    if step then step() end
    local entry = disconnected[i]
    local block = self.storage.get_block(entry.hash)
    if not block then
      return nil, string.format(
        "reapply_disconnected: block data missing for height %d",
        entry.height)
    end
    -- Skip BIP68 sequence-lock checks here: connect_block treats
    -- prev_block_mtp == nil as "do not enforce" which is safe for
    -- already-validated history we are simply reconnecting.
    local ok, err = self:connect_block(
      block, entry.height, entry.hash, nil, nil, true, false, false, nil)
    if not ok then
      return nil, string.format(
        "reapply_disconnected: connect failed at height %d: %s",
        entry.height, tostring(err))
    end
  end
  return true
end

--------------------------------------------------------------------------------
-- Block Invalidation (invalidateblock / reconsiderblock RPC support)
--------------------------------------------------------------------------------

--- Mark all stored descendants of block_hash as invalid.
-- B4 fix: mirrors Core's InvalidateBlock (validation.cpp:3604-3638) which
-- walks all block index entries and sets BLOCK_FAILED_VALID on every
-- descendant (including out-of-chain ones) so they cannot be promoted later.
-- @param block_hash hash256: The ancestor block whose descendants to mark
function ChainState:mark_descendant_invalid(block_hash)
  -- LB-2: this used to iterate EVERY stored header and walk up to 10,000
  -- parents from each with storage.get_header -- ~970k x 10,000 = ~9.7e9
  -- reads on mainnet, on the only event loop, never polling SIGTERM (so
  -- stop_mainnet SIGKILLed it and the invalid set, saved only after the walk,
  -- was lost).  Core walks its IN-MEMORY block index.  Here:
  --   * with the in-memory header index (the live node): one memoized pass
  --     over resident headers above the block (HeaderChain:collect_descendants);
  --     stored side headers that are not resident are caught lazily by
  --     has_invalid_ancestor when anything tries to accept them;
  --   * without it (tests / tools): the storage pass, memoized so every
  --     header is read once (O(headers), not O(headers x depth)).
  local hi = self.header_index
  if hi and hi.collect_descendants and hi.headers
      and hi.headers[types.hash256_hex(block_hash)] then
    for _, hx in ipairs(hi:collect_descendants(types.hash256_hex(block_hash))) do
      self.invalid_blocks[types.hash256_from_hex(hx).bytes] = true
    end
    return
  end
  local memo = { [block_hash.bytes] = true }
  local iter = self.storage.iterator(storage_mod.CF.HEADERS)
  iter.seek_to_first()
  while iter.valid() do
    local candidate_bytes = iter.key()
    if memo[candidate_bytes] == nil and not self.invalid_blocks[candidate_bytes] then
      local path, n = {}, 0
      local cur = types.hash256(candidate_bytes)
      local res = false
      local limit = 10000  -- prevent infinite loop on malformed storage
      while cur and limit > 0 do
        limit = limit - 1
        local m = memo[cur.bytes]
        if m ~= nil then res = m break end
        n = n + 1
        path[n] = cur.bytes
        self.header_storage_reads = (self.header_storage_reads or 0) + 1
        local h = self.storage.get_header(cur)
        if not h or h.prev_hash.bytes == ZERO32 then res = false break end
        cur = h.prev_hash
      end
      for i = 1, n do memo[path[i]] = res end
    end
    iter.next()
  end
  iter.destroy()
  for b, v in pairs(memo) do
    if v and b ~= block_hash.bytes then self.invalid_blocks[b] = true end
  end
end

--- Invalidate a block and all its descendants, triggering a reorg if needed.
-- This marks the block as invalid and disconnects it from the active chain.
-- @param block_hash hash256: The hash of the block to invalidate
-- @return boolean, string|nil: success flag, error message on failure
function ChainState:invalidate_block(block_hash, mempool)
  -- Cannot invalidate genesis block
  local header = self.storage.get_header(block_hash)
  if not header then
    return nil, "Block not found"
  end

  -- Check if this is the genesis block (prev_hash is all zeros)
  if header.prev_hash.bytes == string.rep("\0", 32) then
    return nil, "Cannot invalidate genesis block"
  end

  -- Mark this block as invalid
  self.invalid_blocks[block_hash.bytes] = true

  -- B4 fix: mark all out-of-chain descendants as invalid too.
  -- Core's InvalidateBlock (validation.cpp:3604-3638) walks all block index
  -- entries and sets BLOCK_FAILED_VALID on every descendant so that
  -- FindMostWorkChain cannot later promote them.  Without this, a side branch
  -- descending from the invalidated block could be promoted after a call to
  -- accept_side_branch_block (which now checks has_invalid_ancestor).
  self:mark_descendant_invalid(block_hash)

  -- Check if the block is in the active chain
  local block_in_chain = false
  local block_height = nil

  -- Find the height of this block by searching from tip.  With the in-memory
  -- header index this is O(tip - height) (the blocks about to be
  -- disconnected); the storage walk below is the fallback.
  local fast_h = self.header_index and self:active_height_of(block_hash, self.tip_height + 1)
  if self.tip_hash and types.hash256_eq(self.tip_hash, block_hash) then
    block_in_chain = true
    block_height = self.tip_height
  elseif self.header_index and self.header_index.headers
      and self.header_index.headers[types.hash256_hex(block_hash)] then
    if fast_h then
      block_in_chain = true
      block_height = fast_h
    end
  else
    -- Check if the block is an ancestor of the current tip
    local current_hash = self.tip_hash
    local current_height = self.tip_height
    while current_hash and current_height >= 0 do
      if types.hash256_eq(current_hash, block_hash) then
        block_in_chain = true
        block_height = current_height
        break
      end
      local h = self.storage.get_header(current_hash)
      if not h then
        break
      end
      if h.prev_hash.bytes == string.rep("\0", 32) then
        break
      end
      current_hash = h.prev_hash
      current_height = current_height - 1
    end
  end

  -- If the block is in the active chain, disconnect blocks from tip back to it
  if block_in_chain then
    while self.tip_height >= block_height do
      local tip_block = self.storage.get_block(self.tip_hash)
      if not tip_block then
        return nil, "Failed to load block for disconnection"
      end

      local tip_header = self.storage.get_header(self.tip_hash)
      if not tip_header then
        return nil, "Failed to load header for disconnection"
      end

      local prev_hash = tip_header.prev_hash
      local ok, err = self:disconnect_block(tip_block, self.tip_height, self.tip_hash, prev_hash)
      if not ok then
        return nil, "Failed to disconnect block: " .. (err or "unknown error")
      end
      -- Core InvalidateBlock: after EACH DisconnectTip,
      -- MaybeUpdateMempoolForReorg(disconnectpool, /*fAddToMempool=*/true):
      -- the block's txs go back to the pool (earliest first), failures take
      -- their in-pool children with them, then removeForReorg at the new tip.
      if mempool and mempool.update_for_reorg then
        local ok_mp, err_mp = pcall(mempool.update_for_reorg, mempool, { tip_block })
        if not ok_mp then
          print("[invalidateblock] mempool update_for_reorg failed (non-fatal): " .. tostring(err_mp))
        end
      end
    end
  end

  -- Persist the invalid blocks set
  self:save_invalid_blocks()

  return true
end

--- Remove invalidity status from a block and its ancestors/descendants.
-- This clears the invalid flag and potentially allows re-activation.
-- @param block_hash hash256: The hash of the block to reconsider
-- @return boolean, string|nil: success flag, error message on failure
function ChainState:reconsider_block(block_hash)
  -- Check if the block exists
  local header = self.storage.get_header(block_hash)
  if not header then
    return nil, "Block not found"
  end

  -- Remove invalid flag from this block
  self.invalid_blocks[block_hash.bytes] = nil

  -- Also clear invalid flags from all ancestors -- down to the first
  -- active-chain ancestor (nothing at or below it can be invalid); the walk
  -- used to read every header down to genesis.
  local current_hash = header.prev_hash
  while current_hash and current_hash.bytes ~= string.rep("\0", 32) do
    self.invalid_blocks[current_hash.bytes] = nil
    local prev, h = self:_parent_of(current_hash)
    if not prev then
      break
    end
    if h and self.header_index then
      local a = self:active_hash_at(h)
      if a and a.bytes == current_hash.bytes then break end
    end
    current_hash = prev
  end

  -- Clear invalid flags from all descendants
  -- This requires iterating through all stored headers to find descendants
  self:clear_descendant_invalid_flags(block_hash)

  -- Persist the invalid blocks set
  self:save_invalid_blocks()

  return true
end

--- Clear invalid flags from all descendants of a block.
-- Only members of the invalid set can need clearing, so walk from each of
-- THOSE (memoized) instead of from every stored header (the old shape of
-- LB-2: O(headers x depth) storage reads).
-- @param block_hash hash256: The parent block hash
function ChainState:clear_descendant_invalid_flags(block_hash)
  local memo = { [block_hash.bytes] = true }
  local descendants = {}
  for hash_bytes in pairs(self.invalid_blocks) do
    if memo[hash_bytes] == nil then
      local path, n = {}, 0
      local cur = types.hash256(hash_bytes)
      local res = false
      local limit = 1000000
      while cur and limit > 0 do
        limit = limit - 1
        local m = memo[cur.bytes]
        if m ~= nil then res = m break end
        n = n + 1
        path[n] = cur.bytes
        local prev, h = self:_parent_of(cur)
        if not prev or prev.bytes == ZERO32 then res = false break end
        -- Below an active-chain block nothing can descend from an
        -- invalidated (hence non-active) block.
        if h and self.header_index then
          local a = self:active_hash_at(h)
          if a and a.bytes == cur.bytes then res = false break end
        end
        cur = prev
      end
      for i = 1, n do memo[path[i]] = res end
    end
  end
  for hb, v in pairs(memo) do
    if v and hb ~= block_hash.bytes then descendants[hb] = true end
  end
  for hash_bytes, _ in pairs(descendants) do
    self.invalid_blocks[hash_bytes] = nil
  end
end

--- ActivateBestChain for invalidateblock and reconsiderblock (Core
--- rpc/blockchain.cpp: InvalidateBlock / ResetBlockFailureFlags, then
--- ActivateBestChain).
-- invalidate_block only disconnects and reconsider_block only clears flags;
-- the chain they leave the node on is not necessarily the best one.  Core
-- then connects the most-work candidate (setBlockIndexCandidates: every block
-- with all its data, not failed, with at least the tip's work), equal work
-- going to the lower sequence id (block_sequence_id).  Without this the node
-- stayed on the invalidated block's parent when a stored side branch had
-- more work, and a later reconsiderblock reconnected the reconsidered block
-- over a side branch Core had moved to and kept.
--
-- Candidates come from the block index (chaintips.candidates).  Each one is
-- connected through the reorg orchestrator submitblock uses
-- (accept_side_branch_block; an equal-work winner goes through its
-- preciousblock arm, which also reorgs on a tie).  A candidate that fails
-- ConnectBlock with a consensus verdict is marked invalid with its
-- descendants and the next one is tried (Core ActivateBestChainStep ->
-- InvalidChainFound); the failed attempt itself was rolled back whole by
-- abort_reorg, so a valid prefix is then picked up as a candidate of its own.
-- Anything else (no verdict, a missing body) stops here, leaving the tip as it
-- was.
-- @param opts table|nil: { mempool = <mempool>, header_chain = <HeaderChain>,
--   on_block_failed = function(hash256) for each block marked invalid }
-- @return "connected" | "noop", hash256|nil (the new tip when connected)
function ChainState:activate_best_chain(opts)
  opts = opts or {}
  local connected = false
  local ctx = { storage = self.storage, chain_state = self,
                header_chain = opts.header_chain or self.header_index }
  for _ = 1, 1000 do
    local cands = chaintips_mod.candidates(ctx)
    if #cands == 0 then break end
    -- Most work first (each side compared above its own fork: a beats b when
    -- a.side + b.active > b.side + a.active), then the lower sequence id.
    for _, c in ipairs(cands) do
      c.seq = self:block_sequence_id(c.bytes, c.height)
    end
    table.sort(cands, function(a, b)
      local c = consensus.work_compare(
        consensus.work_add(a.side_work, b.active_work),
        consensus.work_add(b.side_work, a.active_work))
      if c ~= 0 then return c > 0 end
      if a.seq ~= b.seq then return a.seq < b.seq end
      return a.bytes < b.bytes
    end)
    local best = cands[1]
    local tie = consensus.work_compare(best.side_work, best.active_work) == 0
    if tie and best.seq >= self:block_sequence_id(self.tip_hash.bytes, self.tip_height) then
      break
    end
    local h = types.hash256(best.bytes)
    local block = self.storage.get_block(h)
    if not block then break end
    local result, err = self:accept_side_branch_block(block, h,
      { precious = tie, skip_scripts = false, nosync = false, mempool = opts.mempool })
    if result == "connected" then
      connected = true
    elseif result ~= nil then
      break
    else
      local failed = self:_failed_candidate_block(best, err)
      if not failed then break end
      self.invalid_blocks[failed.bytes] = true
      self:mark_descendant_invalid(failed)
      self:save_invalid_blocks()
      if opts.on_block_failed then opts.on_block_failed(failed) end
    end
  end
  if connected then return "connected", self.tip_hash end
  return "noop"
end

--- The block a failed candidate connect condemns, or nil when the error is
--- not a consensus verdict on one block of the candidate's branch.
-- accept_side_branch_block reports a ConnectBlock failure as
-- "reorg-connect-failed at height H: <reason>".
function ChainState:_failed_candidate_block(cand, err)
  if type(err) ~= "string" then return nil end
  local h, reason = err:match("^reorg%-connect%-failed at height (%d+): (.*)$")
  if not h then return nil end
  if not require("lunarblock.sync").is_invalid_block_verdict(reason) then return nil end
  local b = cand.chain[tonumber(h) - cand.fork_height]
  return b and types.hash256(b) or nil
end

--- Mark the side-branch block whose ConnectBlock failed during a reorg
--- (Core ActivateBestChainStep -> ConnectTip fails -> InvalidBlockFound sets
--- BLOCK_FAILED_VALID, then InvalidChainFound).
-- `failed_hash` is the third value accept_side_branch_block returns with a
-- "reorg-connect-failed at height H: <reason>" error.  Only a consensus
-- verdict marks anything; a missing body, an unresolvable MTP or a system
-- fault leaves the block as it was.  activate_best_chain and the P2P path
-- record the same verdict on their own; the submitblock arm did not, so the
-- failed block stayed unmarked: getchaintips then left it out while its
-- branch had more work than the tip, and listed it "valid-headers" once the
-- active chain caught up, where Core lists it "invalid".
-- @return hash256|nil the block marked invalid
function ChainState:record_side_branch_verdict(failed_hash, err)
  if not failed_hash or type(err) ~= "string" then return nil end
  local reason = err:match("^reorg%-connect%-failed at height %d+: (.*)$")
  if not reason then return nil end
  if not require("lunarblock.sync").is_invalid_block_verdict(reason) then return nil end
  self.invalid_blocks[failed_hash.bytes] = true
  self:mark_descendant_invalid(failed_hash)
  self:save_invalid_blocks()
  return failed_hash
end

--- Get the list of currently invalidated block hashes.
-- @return table: array of hash256 objects
function ChainState:get_invalid_blocks()
  local result = {}
  for hash_bytes, _ in pairs(self.invalid_blocks) do
    result[#result + 1] = types.hash256(hash_bytes)
  end
  return result
end

--------------------------------------------------------------------------------
-- UTXO Statistics
--------------------------------------------------------------------------------

function ChainState:get_utxo_stats()
  -- Iterate over the UTXO set and compute statistics
  local count = 0
  local total_value = 0
  local iter = self.storage.iterator(storage_mod.CF.UTXO)
  iter.seek_to_first()
  while iter.valid() do
    local data = iter.value()
    local entry = M.deserialize_utxo_entry(data)
    count = count + 1
    total_value = total_value + entry.value
    iter.next()
  end
  iter.destroy()
  return {
    utxo_count = count,
    total_value = total_value,
    total_btc = total_value / consensus.COIN,
  }
end

--------------------------------------------------------------------------------
-- AssumeUTXO Snapshot Operations
--------------------------------------------------------------------------------

-- _serialize_txoutser is forward-declared above (before connect_block).
M.serialize_txoutser = _serialize_txoutser

-- Reusable scratch buffer for streaming one (outpoint, coin) TxOutSer record
-- straight into the SHA256 hasher. The record is txid(32) + vout(4) +
-- code(4) + value(8) + varint(<=9) + scriptPubKey; scriptPubKey is bounded
-- by Core's per-coin limits, but we size generously so an over-long script
-- never overruns (compute_utxo_stats asserts the fit below).
local _txoutser_hash_buf = ffi.new("uint8_t[?]", 64 + 1024 * 1024)

-- On-disk UTXO value: value(i64LE) | CompactSize(spkLen) | spk | height(u32LE) | cb(u8)
-- Returns script_len, height_pos (1-based index of the first height byte), or nil
-- for the rare 8-byte CompactSize / truncated record (caller falls back).
local function _disk_spk_and_height(v)
  if type(v) ~= "string" or #v < 9 then return nil end
  local first = v:byte(9)
  local sp_start, sp_len
  if first < 0xFD then
    sp_len = first
    sp_start = 10
  elseif first == 0xFD then
    if #v < 12 then return nil end
    sp_len = v:byte(10) + v:byte(11) * 256
    sp_start = 12
  elseif first == 0xFE then
    if #v < 14 then return nil end
    sp_len = v:byte(10) + v:byte(11) * 256 + v:byte(12) * 65536
          + v:byte(13) * 16777216
    sp_start = 14
  else
    return nil
  end
  local height_pos = sp_start + sp_len
  -- height (4) + coinbase (1) must be present.
  if #v < height_pos + 4 then return nil end
  return sp_len, height_pos
end

local function _disk_i64le(v)
  local b1, b2, b3, b4, b5, b6, b7, b8 = v:byte(1, 8)
  if not b8 then return 0 end
  local lo = b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
  local hi = b5 + b6 * 256 + b7 * 65536 + b8 * 16777216
  if hi >= 2147483648 then
    return -((4294967295 - lo) + (4294967295 - hi) * 4294967296 + 1)
  end
  return lo + hi * 4294967296
end

-- Fill buf with TxOutSer (coinstats.cpp:46-51). Bytes 0..31 already hold txid.
-- Returns rec_len, script_len, value_sats, or nil to take the table fallback.
local function _txoutser_fill_from_disk(buf, vout, v)
  local sp_len, height_pos = _disk_spk_and_height(v)
  if not sp_len then return nil end
  buf[32] = band(vout, 0xFF)
  buf[33] = band(rshift(vout, 8), 0xFF)
  buf[34] = band(rshift(vout, 16), 0xFF)
  buf[35] = band(rshift(vout, 24), 0xFF)
  local hb1, hb2, hb3, hb4 = v:byte(height_pos, height_pos + 3)
  local height = hb1 + hb2 * 256 + hb3 * 65536 + hb4 * 16777216
  local cb = v:byte(height_pos + 4) or 0
  local code = height * 2 + cb
  buf[36] = band(code, 0xFF)
  buf[37] = band(rshift(code, 8), 0xFF)
  buf[38] = band(rshift(code, 16), 0xFF)
  buf[39] = band(rshift(code, 24), 0xFF)
  -- On-disk prefix value|CompactSize|spk == TxOutSer tail after `code`.
  local tail_len = height_pos - 1
  local rec_len = 40 + tail_len
  assert(rec_len <= 64 + 1024 * 1024,
    "compute_utxo_stats: TxOutSer record exceeds scratch buffer")
  ffi.copy(buf + 40, v, tail_len)
  return rec_len, sp_len, _disk_i64le(v)
end

--- Stream the on-disk UTXO keyspace one txid group at a time.
-- STREAMING-UTXO-GROUPS: never a list of the whole coin set. Peak live
-- memory is the widest single txid, matching Core's std::map<uint32_t,Coin>
-- in kernel/coinstats.cpp:115-128 and haskoin streamUTXOSnapshotGroups.
--
-- RocksDB yields keys as txid[32] || vout_LE[4]. That is txid-major (one
-- txid's outputs are adjacent) but WITHIN a txid it is LE32 *byte* order,
-- which diverges from numeric vout order at vout >= 256 (256 = 00 01 00 00
-- sorts before 1 = 01 00 00 00). Each group is regrouped and sorted
-- numerically before the callback.
--
-- write_group(txid_bytes, sorted_vouts, outputs)
--   outputs is a map vout -> raw on-disk value bytes; valid only during
--   the callback. Malformed keys (not 36 bytes) are skipped.
--
-- opts (optional):
--   slice_groups  -- call on_slice after this many txid groups
--   slice_seconds -- if > 0, also wait until this much wall time has
--                    elapsed since the last yield (checked every
--                    slice_groups). 0 yields on the group count alone.
--   on_slice      -- cooperative yield. The iterator stays open and is a
--                    point-in-time snapshot (RocksDB sequence at creation);
--                    blocks connected from on_slice are NOT part of this
--                    walk. A throw from on_slice is swallowed so a pump
--                    fault cannot abort the hash.
--   interruption_point
--                    -- called once before the first coin, after each yield,
--                    and once after the last group. Core's RpcInterruptionPoint
--                    runs per coin; checking at the yield (between txs, ~50ms)
--                    is the same shutdown abort. One wide tx is not split — a
--                    30k-output tx walks without a yield. A throw aborts the
--                    walk and is not swallowed, unlike on_slice.
--
-- @return coins_emitted, peak_group_size
function M.stream_utxo_groups(storage, write_group, opts)
  if not storage or not storage.iterator then
    return 0, 0
  end
  opts = opts or {}
  local slice_groups = opts.slice_groups
  local slice_seconds = opts.slice_seconds or 0
  local on_slice = opts.on_slice
  local interruption_point = opts.interruption_point
  local since = 0
  local gettime, slice_t0
  if on_slice and slice_seconds > 0 then
    gettime = require("socket").gettime
    slice_t0 = gettime()
  end
  local coins = 0
  local peak = 0
  local current_txid
  local outputs = {}
  local sorted_vouts = {}
  local n_vouts = 0

  local function note_interrupt()
    if interruption_point then interruption_point() end
  end

  local function flush()
    if current_txid == nil or n_vouts == 0 then return end
    if n_vouts > peak then peak = n_vouts end
    table.sort(sorted_vouts)
    write_group(current_txid, sorted_vouts, outputs)
    coins = coins + n_vouts
    outputs = {}
    sorted_vouts = {}
    n_vouts = 0
    if on_slice and slice_groups and slice_groups >= 1 then
      since = since + 1
      if since >= slice_groups then
        local yield = true
        if slice_seconds > 0 then
          local now = gettime()
          if now - slice_t0 < slice_seconds then
            yield = false
          else
            slice_t0 = now
          end
        end
        since = 0
        if yield then
          pcall(on_slice)
          -- stop() accepted by this slice must abort before the next group.
          note_interrupt()
        end
      end
    end
  end

  local iter = storage.iterator(storage_mod.CF.UTXO)
  local ok, err = xpcall(function()
    note_interrupt()
    iter.seek_to_first()
    while iter.valid() do
      local key = iter.key()
      local data = iter.value()
      if key and #key == 36 and data then
        local txid_bytes = key:sub(1, 32)
        local vout = key:byte(33) + key:byte(34) * 256
                   + key:byte(35) * 65536 + key:byte(36) * 16777216
        if current_txid ~= txid_bytes then
          flush()
          current_txid = txid_bytes
        end
        if outputs[vout] == nil then
          n_vouts = n_vouts + 1
          sorted_vouts[n_vouts] = vout
        end
        outputs[vout] = data
      end
      iter.next()
    end
    flush()
    -- A stop that landed in the tail (no yield left) still aborts.
    note_interrupt()
  end, debug.traceback)
  iter.destroy()
  if not ok then error(err) end
  return coins, peak
end

--- One streamed ComputeUTXOStats pass (kernel/coinstats.cpp:111-146).
-- hash_type: "hash_serialized_3" (HashWriter SHA256d of TxOutSer),
--            "muhash" (MuHash3072 of the same per-coin bytes),
--            "none" (counts/amounts only).
-- Holds one txid group. ApplyStats + ApplyHash per group, then FinalizeHash.
-- opts is forwarded to stream_utxo_groups (slice yield for gettxoutsetinfo).
-- @return {hash, txouts, transactions, bogosize, total_amount, peak}
function ChainState:compute_utxo_stats(hash_type, opts)
  hash_type = hash_type or "hash_serialized_3"
  self.coin_view:flush()

  local hasher, mh
  if hash_type == "hash_serialized_3" then
    hasher = crypto.sha256_init()
  elseif hash_type == "muhash" then
    mh = require("lunarblock.muhash").new()
  end

  local buf = _txoutser_hash_buf
  local n_txs = 0
  local bogosize = 0
  local total_sats = 0

  local function apply_coin(txid_bytes, vout, v)
    -- buf[0..31] already holds this group's txid.
    local rec_len, sp_len, value = _txoutser_fill_from_disk(buf, vout, v)
    if rec_len then
      if hasher then hasher.update_ptr(buf, rec_len) end
      if mh then mh:insert(ffi.string(buf, rec_len)) end
      bogosize = bogosize + 32 + 4 + 4 + 8 + 2 + sp_len
      total_sats = total_sats + value
      return
    end
    -- Rare CompactSize-of-script >= 2^32, or truncated record.
    local entry = M.deserialize_utxo_entry(v)
    local key = M.outpoint_key(types.hash256(txid_bytes), vout)
    local ser = _serialize_txoutser(key, entry)
    if hasher then hasher.update(ser) end
    if mh then mh:insert(ser) end
    bogosize = bogosize + _csi_bogosize(#entry.script_pubkey)
    total_sats = total_sats + (entry.value or 0)
  end

  local coins, peak = M.stream_utxo_groups(self.storage, function(txid, vouts, outputs)
    n_txs = n_txs + 1
    ffi.copy(buf, txid, 32)
    for i = 1, #vouts do
      local vout = vouts[i]
      apply_coin(txid, vout, outputs[vout])
    end
  end, opts)

  local hash
  if hasher then
    -- HashWriter::GetHash() is SHA256d (hash.h:115-119; coinstats.cpp:182-184).
    hash = crypto.sha256(hasher.final())
  elseif mh then
    hash = mh:finalize()
  end

  return {
    hash = hash,
    txouts = coins,
    transactions = n_txs,
    bogosize = bogosize,
    total_amount = total_sats,
    peak = peak,
  }
end

--- HASH_SERIALIZED (SHA256d of streamed TxOutSer). Same primitive the
-- assumeutxo strict gate uses (validation.cpp:5904-5915).
-- @return string: 32 raw bytes (HashWriter::GetHash order)
-- @return number: UTXO count
function ChainState:compute_utxo_hash()
  local stats = self:compute_utxo_stats("hash_serialized_3")
  return stats.hash, stats.txouts
end

--- MuHash3072 of the same per-coin TxOutSer stream. gettxoutsetinfo
-- hash_type=muhash only — not the assumeutxo commitment.
-- @return string: 32 raw bytes
-- @return number: UTXO count
function ChainState:compute_muhash()
  local stats = self:compute_utxo_stats("muhash")
  return stats.hash, stats.txouts
end


-- libc fsync/fileno bindings, declared lazily on first use. We avoid
-- forcing the cdef at module load so embedded LuaJIT environments
-- without libc symbols (uncommon but possible in static builds) can
-- still load lunarblock.utxo.
local _fsync_initialized = false
local function _ensure_fsync_cdef()
  if _fsync_initialized then return end
  pcall(function()
    ffi.cdef[[
      int fsync(int fd);
      int fileno(void *stream);
    ]]
  end)
  _fsync_initialized = true
end

--- Best-effort fsync of a Lua FILE* before close. Returns true on
-- success, false on failure (caller can treat as advisory; the data
-- is still in the kernel page cache after file:flush()). Mirrors
-- Bitcoin Core's Fdatasync/close pair before the atomic rename in
-- rpc/blockchain.cpp::dumptxoutset.
local function _fsync_file(file)
  _ensure_fsync_cdef()
  -- `file:flush()` flushes Lua's user-space buffer into the FILE*
  -- buffer, but FILE* itself buffers too. We drive both ends down to
  -- the OS layer here.
  local ok_flush = pcall(function() file:flush() end)
  if not ok_flush then return false end
  local ok = pcall(function()
    local fd = ffi.C.fileno(file)
    if fd >= 0 then
      ffi.C.fsync(fd)
    end
  end)
  return ok
end

--- Dump the UTXO set to a snapshot file in Bitcoin Core wire format.
-- Mirrors WriteUTXOSnapshot in bitcoin-core/src/rpc/blockchain.cpp.
-- Outer body loop is grouped by txid using CompactSize counts; inner
-- coin payload uses Core VARINTs and ScriptCompression.
-- @param file_path string: path to write snapshot file
-- @return table|nil, string|nil: {coins_count, hash, base_blockhash,
--                                  base_height, path} or nil, error message
--
-- opts.yield (rpc.lua dumptxoutset, LB-10) is called every opts.every
-- (default 1024) coins while the set is read and while it is written. It may
-- pump the main loop -- so blocks can connect mid-dump -- or raise to abort;
-- on an abort the partial file is removed. The base block is captured after
-- the flush, the iterator is a point-in-time view, and the commitment hash is
-- computed from the very coins that are written, so a block that connects
-- mid-dump moves the tip without making the file, its metadata or its hash
-- disagree. Without opts.yield nothing can connect meanwhile and the hash is
-- the usual compute_utxo_hash walk.
function ChainState:dump_snapshot(file_path, opts)
  local yield = opts and opts.yield
  local every = (opts and opts.every) or 1024

  -- Ensure coin view is flushed so the iterator sees a consistent state.
  self.coin_view:flush()
  local base_hash, base_height = self.tip_hash, self.tip_height

  -- Open output file
  local file, err = io.open(file_path, "wb")
  if not file then
    return nil, "failed to open file: " .. (err or "unknown error")
  end
  local ok_dump, res_dump, err_dump = pcall(function()

  -- First pass: collect UTXOs grouped by txid.  The on-disk RocksDB key
  -- is already (txid || vout LE), so iterating the column family is
  -- naturally lex-sorted by txid then vout.  We still group in memory
  -- because lunarblock historically returns the per-txid bucket in one
  -- go to the writer.  TODO: stream this for >tens-of-millions UTXOs.
  --
  -- Genesis-coinbase exclusion: Bitcoin Core never adds the genesis
  -- block's coinbase output to the UTXO set
  -- (bitcoin-core/src/validation.cpp:2337-2343 short-circuits on the
  -- genesis hash and skips ConnectBlock for its transactions).
  -- lunarblock's connect_genesis() now matches Core (no insert), so
  -- this skip is defence-in-depth for legacy datadirs that were
  -- written before the W9 fix landed (they still carry the genesis
  -- entry in CF.UTXO and would otherwise diverge by exactly one entry).
  -- New datadirs / fresh IBDs hit the no-op path here.
  local genesis_coinbase_txid_bytes = nil
  do
    local ok, gen_block_hash = pcall(self.storage.get_hash_by_height, 0)
    if ok and gen_block_hash then
      local gok, gen_block = pcall(self.storage.get_block, gen_block_hash)
      if gok and gen_block and gen_block.transactions
          and gen_block.transactions[1] then
        local gtxid = validation.compute_txid(gen_block.transactions[1])
        if gtxid and gtxid.bytes then
          genesis_coinbase_txid_bytes = gtxid.bytes
        end
      end
    end
  end

  local utxos_by_txid = {}
  local total_count = 0

  local iter = self.storage.iterator(storage_mod.CF.UTXO)
  iter.seek_to_first()

  local since_yield = 0
  local read_ok, read_err = pcall(function()
  while iter.valid() do
    if yield then
      since_yield = since_yield + 1
      if since_yield >= every then
        since_yield = 0
        yield()
      end
    end
    local key = iter.key()
    local data = iter.value()
    if not data then
      iter.next()
      goto continue
    end

    local txid_bytes = key:sub(1, 32)
    local r = serialize.buffer_reader(key:sub(33, 36))
    local vout = r.read_u32le()

    local entry = M.deserialize_utxo_entry(data)

    -- Skip the genesis coinbase, byte-matching Core which never
    -- inserts it (validation.cpp ConnectBlock fast-path).
    if txid_bytes ~= genesis_coinbase_txid_bytes then
      if not utxos_by_txid[txid_bytes] then
        utxos_by_txid[txid_bytes] = {}
      end
      utxos_by_txid[txid_bytes][vout] = entry
      total_count = total_count + 1
    end

    iter.next()
    ::continue::
  end
  end)
  iter.destroy()
  if not read_ok then error(read_err, 0) end

  -- Write metadata (51 bytes; serialize_snapshot_metadata matches
  -- SnapshotMetadata::Serialize byte-for-byte).
  local metadata = M.snapshot_metadata(
    self.network.magic_bytes,
    base_hash,
    total_count
  )
  file:write(M.serialize_snapshot_metadata(metadata))

  -- Sort txids lexicographically (matches leveldb iteration order).
  local sorted_txids = {}
  for txid_bytes in pairs(utxos_by_txid) do
    sorted_txids[#sorted_txids + 1] = txid_bytes
  end
  table.sort(sorted_txids)

  -- With a yielding caller the commitment hash is taken over the coins as they
  -- are written (HASH_SERIALIZED: SHA256d of each coin's TxOutSer in txid,vout
  -- order -- the stream compute_utxo_stats hashes), because a fresh walk after
  -- the dump could see a later tip.
  local hasher = yield and crypto.sha256_init() or nil

  -- Body: for each txid, write txid raw + CompactSize(coins) + per-coin
  -- (CompactSize(vout) + serialize_snapshot_coin).
  for _, txid_bytes in ipairs(sorted_txids) do
    if yield then
      since_yield = since_yield + 1
      if since_yield >= every then
        since_yield = 0
        yield()
      end
    end
    local outputs = utxos_by_txid[txid_bytes]

    local sorted_vouts = {}
    for vout in pairs(outputs) do
      sorted_vouts[#sorted_vouts + 1] = vout
    end
    table.sort(sorted_vouts)

    -- Bundle the per-txid header into one writev to amortize Lua overhead.
    local w = serialize.buffer_writer()
    w.write_bytes(txid_bytes)            -- raw 32-byte txid
    w.write_varint(#sorted_vouts)        -- CompactSize, NOT Core VARINT
    file:write(w.result())

    for _, vout in ipairs(sorted_vouts) do
      local entry = outputs[vout]
      local ow = serialize.buffer_writer()
      ow.write_varint(vout)              -- CompactSize for vout index
      file:write(ow.result())
      file:write(M.serialize_snapshot_coin(entry))
      if hasher then
        hasher.update(_serialize_txoutser(
          M.outpoint_key(types.hash256(txid_bytes), vout), entry))
      end
    end
  end

  -- Durability barrier before close+rename. Mirrors Bitcoin Core's
  -- Fdatasync/close in rpc/blockchain.cpp::dumptxoutset; without this
  -- a power loss between close+rename and the OS flushing dirty pages
  -- could leave the renamed final path visible with zero-length /
  -- torn contents. Best-effort: failures fall back to close-and-pray.
  -- The atomic rename is performed by the caller (rpc.lua dumptxoutset
  -- handler) which writes us a `.incomplete` path and renames after.
  _fsync_file(file)

  file:close()
  file = nil

  -- Compute snapshot hash for verification.
  local hash
  if hasher then
    hash = crypto.sha256(hasher.final())
  else
    hash = select(1, self:compute_utxo_hash())
  end

  return {
    coins_count = total_count,
    hash = hash,
    base_blockhash = base_hash,
    base_height = base_height,
    path = file_path,
  }
  end)
  if file then file:close() end
  if not ok_dump then
    os.remove(file_path)
    error(res_dump, 0)
  end
  return res_dump, err_dump
end

--- Build a buffer_reader-shaped object backed by a Lua file handle.
-- Reads ahead in REFILL_SIZE chunks so Core VARINT/CompactSize parsing
-- stays in pure-Lua arithmetic rather than per-byte file:read(1).
-- @param file file*: open binary file handle
-- @return reader: object with read_u8, read_bytes, read_u32le, read_i64le
local function _file_reader(file)
  local REFILL = 1048576  -- 1 MiB (was 64 KiB): quarters+ the tail-copy refill
                          -- count over an 11GB snapshot, matching camlcoin's
                          -- ~1MiB low_water window.  Still streaming (RSS stays
                          -- bounded) — NOT a whole-file read.
  local buf = ""
  local pos = 1

  local function ensure(n)
    if pos + n - 1 > #buf then
      local rest = buf:sub(pos)
      local extra = file:read(math.max(REFILL, n))
      if extra then
        buf = rest .. extra
      else
        buf = rest
      end
      pos = 1
      if pos + n - 1 > #buf then
        error("file_reader: unexpected end of file (need " .. n .. " bytes)")
      end
    end
  end

  local r = {}
  function r.read_u8()
    ensure(1)
    local v = buf:byte(pos)
    pos = pos + 1
    return v
  end
  function r.read_bytes(n)
    if n == 0 then return "" end
    ensure(n)
    local s = buf:sub(pos, pos + n - 1)
    pos = pos + n
    return s
  end
  function r.read_u16le()
    ensure(2)
    local b1, b2 = buf:byte(pos, pos + 1)
    pos = pos + 2
    return b1 + b2 * 256
  end
  function r.read_u32le()
    ensure(4)
    local b1, b2, b3, b4 = buf:byte(pos, pos + 3)
    pos = pos + 4
    return b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
  end
  function r.read_u64le()
    local low = r.read_u32le()
    local high = r.read_u32le()
    return low + high * 4294967296
  end
  function r.read_i64le()
    local low = r.read_u32le()
    local high = r.read_u32le()
    if high >= 2147483648 then
      local cl = 4294967295 - low
      local ch = 4294967295 - high
      return -(cl + ch * 4294967296 + 1)
    else
      return low + high * 4294967296
    end
  end
  function r.read_varint()
    local first = r.read_u8()
    if first < 0xFD then return first
    elseif first == 0xFD then return r.read_u16le()
    elseif first == 0xFE then return r.read_u32le()
    else return r.read_u64le() end
  end
  return r
end

--------------------------------------------------------------------------------
-- Snapshot load: verify first, then a marker-guarded commit (security audit
-- 2026-11-04 H2).
--
-- load_snapshot used to write every coin into the live CF.UTXO while it
-- parsed, and only then ran the content-hash gate (and the RPC's background
-- re-validation).  A load that failed any of them left the old coins AND the
-- snapshot coins live, with the tip at the snapshot base, across a restart.
-- Core never has that window: ActivateSnapshot (validation.cpp) loads into a
-- SEPARATE snapshot chainstate and activates it only after
-- PopulateAndValidateSnapshot matched m_assumeutxo_data; on failure the
-- snapshot chainstate is discarded and the original chainstate is untouched.
--
-- lunarblock has one chainstate DB, so the equivalent is two passes over the
-- file:
--   pass 1 (verify) parses every coin and runs every per-coin gate, the
--          txid-group order check and the HASH_SERIALIZED computation (a
--          duplicate coin keeps its first copy, as in Core), writing
--          NOTHING.  The caller's gates (content hash, background replay) run
--          on that result, still before any write.
--   pass 2 (commit) runs only for a snapshot that passed all of them.  It
--          writes the in-progress marker durably, wipes the live coins (the
--          snapshot chainstate is exactly the snapshot's coins, as in Core),
--          writes the coins, then persists the base tip and clears the marker
--          in one batch.  It re-hashes the stream and requires the pass-1
--          hash, so a file that changed between the passes is not activated.
-- A failure inside pass 2 latches fault (AbortNode) and leaves the marker
-- set; a crash leaves the marker set.  ChainState:init then refuses to run on
-- that partial set (see read_snapshot_load_marker).
--------------------------------------------------------------------------------

M.SNAPSHOT_LOAD_MARKER_KEY = "snapshot_load_in_progress"

--- Read the interrupted-snapshot-load marker (CF.META), if any.
-- @return string|nil: 32-byte base blockhash of the load that was writing
function M.read_snapshot_load_marker(storage)
  if not storage or not storage.get or not storage.CF or not storage.CF.META then
    return nil
  end
  local v = storage.get(storage.CF.META, M.SNAPSHOT_LOAD_MARKER_KEY)
  if v and #v > 0 then return v end
  return nil
end

-- Delete every key of `cf` in bounded batches (a 100M+ row UTXO set must not
-- become one giant write batch).  Same shape as reindex_chainstate's wipe.
-- The iterator and batch are released on every exit, also when a write
-- raises (an open iterator aborts RocksDB's close).
local function _wipe_cf(storage, cf)
  local iter = storage.iterator(cf)
  local batch = storage.batch()
  local ok, err = pcall(function()
    iter.seek_to_first()
    local count = 0
    while iter.valid() do
      batch.delete(cf, iter.key())
      count = count + 1
      if count >= 65536 then
        batch.write(false)
        batch.clear()
        count = 0
      end
      iter.next()
    end
    if count > 0 then batch.write(false) end
  end)
  batch.destroy()
  iter.destroy()
  if not ok then error(err, 0) end
end

-- One pass over the snapshot body (after the 51-byte metadata).  Runs every
-- per-coin gate and returns the HASH_SERIALIZED of exactly those coins, in
-- the order compute_utxo_stats (and Core's ComputeUTXOStats) hashes them:
-- txid groups in key byte order, and inside a group by NUMERIC vout.
--
-- Order: txid groups must be strictly ascending (dumptxoutset writes them
-- in cursor order, and Core's 'C'||txid key prefix sorts like ours), which
-- also rules out a txid split over two groups.  Inside a group the file order
-- is NOT numeric for Core's dumps -- its key ends in VARINT(n), and VARINT
-- byte order is not numeric (255 = 80 7f < 16512 = 80 80 00 < 256 = 81 00) --
-- so a group is buffered and sorted before hashing, exactly as Core's
-- std::map<uint32_t, Coin> does (kernel/coinstats.cpp).  A vout seen twice in
-- a group keeps its FIRST copy, as Core's loader does (EmplaceCoinInternalDANGER
-- is a try_emplace); the later copy still counts toward coins_count and still
-- passes the per-coin gates, but is neither hashed nor written.
--
-- Stricter than Core, by construction of a streaming hash: Core never checks
-- the txid order (it hashes its CoinsDB afterwards), so it would also accept
-- a file with txid groups out of order or one txid split over two groups.
-- No dumptxoutset writes such a file; this refuses it before any write.
--
-- `on_coin(txid, vout, entry, n)` is called for each coin when given; pass 1
-- passes nil and so writes nothing.  Raises on any defect.
local function _scan_snapshot_body(r, coins_total, effective_base_height, on_coin)
  local hasher = crypto.sha256_init()
  local coins_loaded = 0
  local coins_left = coins_total
  local prev_txid_bytes = nil

  while coins_left > 0 do
    -- Per-txid header: raw 32-byte txid + CompactSize(coins_per_txid).
    local txid_bytes = r.read_bytes(32)
    local txid = types.hash256(txid_bytes)
    local coins_per_txid = r.read_varint()  -- CompactSize, see WriteUTXOSnapshot

    -- BUG-8 fix: coins_per_txid > coins_left overflow guard.
    -- Core validation.cpp:5804-5806: "Mismatch in coins count in snapshot
    -- metadata and actual snapshot data".
    if coins_per_txid > coins_left then
      error("Mismatch in coins count in snapshot metadata and actual snapshot data")
    end

    if prev_txid_bytes and txid_bytes <= prev_txid_bytes then
      error(string.format(
        "Bad snapshot data after deserializing %d coins - coins out of order",
        coins_loaded))
    end
    prev_txid_bytes = txid_bytes

    local group = {}
    local vouts = {}
    for _ = 1, coins_per_txid do
      -- CompactSize vout; COutPoint::n is uint32 (Core casts it the same way).
      local vout = r.read_varint() % 4294967296
      local entry = M.deserialize_snapshot_coin(r)

      -- BUG-6 fix: per-coin height > base_height guard.
      -- Core validation.cpp:5814-5819: "Bad snapshot data after deserializing
      -- N coins" when coin.nHeight > base_height.
      if entry.height > effective_base_height then
        error(string.format(
          "Bad snapshot data after deserializing %d coins", coins_loaded))
      end

      -- BUG-7 fix: per-coin MoneyRange validation.
      -- Core validation.cpp:5820-5823: "Bad snapshot data after deserializing
      -- N coins - bad tx out value".
      if entry.value < 0 or entry.value > consensus.MAX_MONEY then
        error(string.format(
          "Bad snapshot data after deserializing %d coins - bad tx out value",
          coins_loaded))
      end

      coins_loaded = coins_loaded + 1
      coins_left = coins_left - 1
      if group[vout] == nil then
        group[vout] = entry
        vouts[#vouts + 1] = vout
        if on_coin then on_coin(txid, vout, entry, coins_loaded) end
      end
    end

    -- TxOutSer per coin in numeric vout order, byte-identical to what
    -- compute_utxo_stats hashes.
    table.sort(vouts)
    for i = 1, #vouts do
      local vout = vouts[i]
      hasher.update(_serialize_txoutser(M.outpoint_key(txid, vout), group[vout]))
    end
  end

  -- BUG-9 fix: trailing-bytes EOF check.
  -- Core validation.cpp:5872-5883: after reading all expected coins,
  -- attempt to read one more byte; if it succeeds (no exception) then
  -- there is leftover data → snapshot is corrupt.  _file_reader.read_bytes
  -- throws on EOF (mirrors std::ios_base::failure), so a successful read
  -- means extra data is present.
  local trailing_ok, _ = pcall(r.read_bytes, 1)
  if trailing_ok then
    error(string.format(
      "Bad snapshot - coins left over after deserializing %d coins",
      coins_loaded))
  end
  -- EOF-throw is the expected success path; swallow it.

  -- HashWriter::GetHash() is SHA256d (hash.h:115-119; coinstats.cpp:182-184).
  return crypto.sha256(hasher.final()), coins_loaded
end

--- Load a UTXO snapshot file into this chainstate.
-- Accepts the Bitcoin Core wire format produced by dumptxoutset
-- (lunarblock's dump_snapshot is byte-compatible with this).
-- @param file_path string: path to snapshot file
-- @param expected_hash string|nil: expected HASH_SERIALIZED (SHA256d) of
--                                  the deserialized UTXO set, 32 raw bytes
--                                  in HashWriter natural-LE order. When
--                                  supplied, mirrors Core's loadtxoutset
--                                  strict gate (validation.cpp:5904-5915).
--                                  nil is refused unless opts says why.
-- @param base_height number|nil: height of the snapshot base block; used for
--                                the per-coin height guard (BUG-6 / Core:5814).
--                                When nil, self.tip_height is used as a proxy.
-- @param active_tip_height number|nil: tip height of the active (IBD) chainstate
--                                      prior to snapshot load; used for the
--                                      work-exceeds-active check (BUG-4 /
--                                      Core:5706-5708).  When nil the check is
--                                      skipped (safe for tests that call
--                                      load_snapshot directly).
-- @param mempool table|nil: mempool object with a size() method; when present
--                           and non-empty the load is refused (BUG-5 /
--                           Core:5627-5629).
-- @param opts table|nil: { pre_commit = fn(hash, coins, metadata) -> ok, err }
--                        a gate run after the file verified and before the
--                        live set is touched; a false return refuses the load
--                        with nothing written.
--                        hash_gated_by_caller / unsafe_unverified: the only
--                        ways to load with expected_hash nil (see the gate
--                        after the network-magic check); otherwise refused.
-- @return boolean, string|nil, string|nil: success flag, error message, and
--         on success the HASH_SERIALIZED of the loaded set (32 raw bytes)
--
-- Every refusal before the commit leaves this chainstate exactly as it was.
-- See "Snapshot load: verify first, then a marker-guarded commit" above.
function ChainState:load_snapshot(file_path, expected_hash, base_height, active_tip_height, mempool, snapshot_base_work, active_tip_work, opts)
  -- BUG-3 fix: duplicate-activation guard.
  -- Core validation.cpp:5600-5601: if m_from_snapshot_blockhash is already
  -- set, refuse with "Can't activate a snapshot-based chainstate more than
  -- once".
  if self.from_snapshot_blockhash then
    return false, "Can't activate a snapshot-based chainstate more than once"
  end

  -- BUG-4 fix: snapshot work must exceed active chainstate.
  -- Core validation.cpp:5706-5708: refuse if the snapshot base does not
  -- represent more work than the current active chain tip.
  -- #53 (2026-08-27): compare CUMULATIVE WORK when the caller supplies it
  -- (the header chain carries total_work; the RPC loadtxoutset path plumbs
  -- both sides through). The old code compared HEIGHT while the refusal
  -- MESSAGE claimed work — the comment-vs-code lie this campaign hunts.
  -- The height proxy survives only as a LOUD fallback when work is
  -- unavailable, with a message that tells the truth.
  -- Only apply when the active chain has progressed beyond genesis;
  -- loading into a fresh node (active_tip_height <= 0) is the normal
  -- AssumeUTXO fast-sync path and must not be rejected.
  if active_tip_height ~= nil and active_tip_height > 0 then
    if snapshot_base_work and active_tip_work then
      local consensus = require("lunarblock.consensus")
      if consensus.work_compare(snapshot_base_work, active_tip_work) <= 0 then
        return false, "work does not exceed active chainstate"
      end
    else
      local snap_height = base_height or (self.tip_height or -1)
      io.stderr:write(string.format(
        "[assumeutxo] no work basis for activation gate (snap_work=%s active_work=%s) — height proxy\n",
        tostring(snapshot_base_work ~= nil), tostring(active_tip_work ~= nil)))
      if snap_height <= active_tip_height then
        return false, "height does not exceed active chainstate (height proxy; header work unavailable)"
      end
    end
  end

  -- BUG-5 fix: mempool must be empty before activating snapshot.
  -- Core validation.cpp:5627-5629: "Can't activate a snapshot when mempool
  -- not empty".
  if mempool and type(mempool.size) == "function" and mempool:size() > 0 then
    return false, "Can't activate a snapshot when mempool not empty"
  end

  local file, err = io.open(file_path, "rb")
  if not file then
    return false, "failed to open snapshot: " .. (err or "unknown error")
  end

  -- Read 51-byte metadata header.
  local header = file:read(51)
  if not header or #header < 51 then
    file:close()
    return false, "failed to read snapshot header"
  end

  local metadata, meta_err = M.deserialize_snapshot_metadata(header)
  if not metadata then
    file:close()
    return false, meta_err
  end

  if metadata.network_magic ~= self.network.magic_bytes then
    file:close()
    return false, "snapshot network magic mismatch"
  end

  -- No commitment, no load.  Core's ActivateSnapshot refuses a base blockhash
  -- with no assumeutxo entry before any coin is read (validation.cpp,
  -- "assumeutxo block hash in snapshot metadata not recognized"), and
  -- PopulateAndValidateSnapshot always compares against that entry's
  -- hash_serialized.  A nil expected_hash used to skip the gate silently, so
  -- --import-utxo on a non-allowlisted base replaced the live set unverified.
  -- A caller may load without expected_hash only by saying why:
  --   opts.hash_gated_by_caller -- it holds an assumeutxo commitment and checks
  --     it itself (activate_snapshot_with_background: pre_commit content gate
  --     and/or the background genesis->base re-derivation);
  --   opts.unsafe_unverified -- HASHHOG_UNSAFE_SNAPSHOT_HEIGHT, no commitment
  --     exists (development only).
  if not expected_hash
      and not (opts and (opts.hash_gated_by_caller or opts.unsafe_unverified)) then
    file:close()
    return false, "no assumeutxo hash_serialized to verify the snapshot "
      .. "against - refusing to load snapshot"
  end

  -- Resolve the effective base_height for per-coin validation.
  -- Callers that know the exact snapshot height pass it; others fall back
  -- to the chainstate's current tip height (the height the snapshot was
  -- taken at, as set by the RPC layer before calling us).
  local effective_base_height = base_height or (self.tip_height or 0)

  -- ── Pass 1: verify.  Nothing below writes until every gate has passed. ──
  local r = _file_reader(file)
  local ok_scan, verified_hash, verified_coins = pcall(_scan_snapshot_body,
    r, metadata.coins_count, effective_base_height, nil)
  if not ok_scan then
    file:close()
    return false, "snapshot parse error: " .. tostring(verified_hash)
  end

  if expected_hash then
    -- bitcoin-core/src/validation.cpp:5904-5915 (loadtxoutset strict gate)
    -- calls ComputeUTXOStats(CoinStatsHashType::HASH_SERIALIZED, ...) and
    -- compares maybe_stats->hashSerialized (a SHA256d via HashWriter, see
    -- kernel/coinstats.cpp:161-163, 182-184) against au_data.hash_serialized
    -- — the values pinned in chainparams.cpp m_assumeutxo_data.
    --
    -- MuHash3072 is reserved for `gettxoutsetinfo hash_type=muhash` and is
    -- NOT what assumeutxo commitments are computed against. Reverting
    -- 25bdd7d which mistakenly switched this to compute_muhash.
    --
    -- Convention: expected_hash is 32 raw bytes in the natural
    -- (little-endian) HashWriter::GetHash() output order, matching what
    -- compute_utxo_hash returns. Callers passing a hex string from
    -- consensus.assumeutxo.hash_serialized must reverse the bytes first
    -- (uint256.ToString is big-endian display).
    --
    -- The hash is of the snapshot's coins alone (pass 1), which is what
    -- Core's snapshot chainstate holds when it runs this comparison.
    if verified_hash ~= expected_hash then
      file:close()
      return false, "snapshot hash mismatch (hash_serialized)"
    end
  end

  -- Caller gates that must also run before the live set is touched (the RPC's
  -- Core-worded content gate and the best-effort background replay).
  if opts and opts.pre_commit then
    local ok_call, ok_pre, pre_err = pcall(opts.pre_commit,
      verified_hash, verified_coins, metadata)
    if not ok_call then
      ok_pre, pre_err = false, tostring(ok_pre)
    end
    if not ok_pre then
      file:close()
      return false, pre_err or "snapshot refused before activation"
    end
  end

  -- ── Pass 2: commit, guarded by the in-progress marker. ──
  local storage = self.storage
  local CF = storage_mod.CF
  local function durable()
    if storage.checkpoint then storage.checkpoint(true) end
  end

  local ok_commit, commit_err = pcall(function()
    storage.put(CF.META, M.SNAPSHOT_LOAD_MARKER_KEY,
      metadata.base_blockhash.bytes, true)
    durable()

    -- The snapshot chainstate is exactly the snapshot's coins (Core loads
    -- into an empty CoinsDB).  Drop the cache without flushing and wipe the
    -- old coins so none of them survives next to the snapshot's.
    self.coin_view:clear_cache()
    _wipe_cf(storage, CF.UTXO)

    file:seek("set", 51)
    local r2 = _file_reader(file)
    local commit_hash = _scan_snapshot_body(r2, metadata.coins_count,
      effective_base_height, function(txid, vout, entry, n)
        self.coin_view:add(txid, vout, entry)
        -- Periodic flush to keep the cache from running away on a 100M+
        -- UTXO load.  Use a 1M window with reallocate=true so each flush
        -- takes the cheap `self.cache = {}` clear path (CoinView:flush
        -- reallocate branch) instead of the O(cache_size) pairs()-rebuild
        -- eviction branch.  Same coins, same async WriteBatch, same write
        -- ordering; no consensus surface (mirrors camlcoin flush_every=1M).
        if n % 1000000 == 0 then
          self.coin_view:flush(true)
        end
      end)
    if commit_hash ~= verified_hash then
      error("snapshot file changed while it was being loaded")
    end
    self.coin_view:flush()

    -- Base tip + marker clear in ONE batch, after the coins, then an atomic
    -- flush: the marker is never gone without the coins and the tip.  The tip
    -- is written only when the caller supplied the base height (the RPC always
    -- does; --import-utxo does when it resolved one); without it the height is
    -- unknown and the caller keeps writing the tip itself, as before.
    local batch = storage.batch()
    if base_height ~= nil then
      local w = serialize.buffer_writer()
      w.write_hash256(metadata.base_blockhash)
      w.write_u32le(base_height)
      batch.put(CF.META, "chain_tip", w.result())
    end
    batch.delete(CF.META, M.SNAPSHOT_LOAD_MARKER_KEY)
    batch.write(true)
    batch.destroy()
    durable()
  end)

  file:close()

  if not ok_commit then
    -- The live coins were already wiped: this chainstate is NOT usable.  Latch
    -- the AbortNode analogue (fault.latch) so this process connects no block,
    -- admits no transaction and stops without flushing the chainstate; the
    -- marker stays set so a restart refuses the datadir too (ChainState:init).
    self.snapshot_commit_failed = tostring(commit_err)
    self.coin_view:clear_cache()
    local msg = "snapshot activation failed while writing the coins; the UTXO "
      .. "set is incomplete and the node must stop: " .. tostring(commit_err)
    fault.latch(msg)
    return false, msg
  end

  -- Snapshot base block becomes the chainstate tip (persisted above when
  -- base_height was given; the height is otherwise filled in by the caller).
  self.tip_hash = metadata.base_blockhash
  if base_height ~= nil then self.tip_height = base_height end

  -- BUG-3 fix: record activation so a second call is refused.
  -- Mirrors Core's m_from_snapshot_blockhash (validation.cpp:1872).
  self.from_snapshot_blockhash = metadata.base_blockhash

  return true, nil, verified_hash
end

--------------------------------------------------------------------------------
-- AssumeUTXO dual-chainstate (real background validation)
--
-- Core reference: bitcoin-core/src/validation.cpp.
--   * ActivateSnapshot (5588) loads the snapshot coins into a NEW chainstate
--     which becomes the active/tip-serving chainstate.
--   * AddChainstate (6170) DEMOTES the original genesis-validated chainstate to
--     a BACKGROUND chainstate by setting its m_target_blockhash to the snapshot
--     base.  The background chainstate keeps its OWN coins DB and connects
--     blocks genesis -> base independently.
--   * MaybeValidateSnapshot (5967) runs once the background chainstate reaches
--     the base (ReachedTarget): it computes the HASH_SERIALIZED UTXO-set hash of
--     the background chainstate's OWN coins and compares it to the assumeutxo
--     hash (au_data.hash_serialized).  MATCH -> the snapshot chainstate's
--     m_assumeutxo flips to VALIDATED and the background chainstate is retired.
--     MISMATCH -> the snapshot chainstate is marked INVALID and Core does a
--     fatal AbortNode (handle_invalid_snapshot).
--
-- The load-time hash gate (load_snapshot, expected_hash) already authenticates
-- the snapshot bytes.  This background pass is the trustless re-verification by
-- INDEPENDENT re-computation: it never trusts the loaded coins, it rebuilds the
-- UTXO set from genesis in a separate store and checks that an honest replay
-- arrives at the same committed hash.
--------------------------------------------------------------------------------

-- m_assumeutxo enum analogue (validation.h Assumeutxo).  The ACTIVE (snapshot)
-- chainstate starts UNVALIDATED; the background pass flips it to VALIDATED or
-- INVALID.  A non-snapshot chainstate is implicitly VALIDATED.
M.ASSUMEUTXO = {
  VALIDATED   = "VALIDATED",
  UNVALIDATED = "UNVALIDATED",
  INVALID     = "INVALID",
}

-- SnapshotChainstate wraps the ACTIVE (snapshot-loaded) ChainState together with
-- the AssumeUTXO validation state that getchainstates surfaces.  Core analogue:
-- a Chainstate carrying m_from_snapshot_blockhash + m_assumeutxo.
local SnapshotChainstate = {}
SnapshotChainstate.__index = SnapshotChainstate

--- Create a snapshot chainstate descriptor for AssumeUTXO.
--
-- Two call forms (the second is backward-compatible with pre-dual-chainstate
-- callers / specs):
--   new_snapshot_chainstate(chain_state, height, hash)         -- preferred
--   new_snapshot_chainstate(storage, network, height, hash)    -- legacy
-- In the legacy form a fresh ChainState is built around `storage`; in the
-- preferred form the ALREADY-loaded active ChainState is wrapped directly (the
-- snapshot coins live in the live chainstate, Core ActivateSnapshot).
-- @return SnapshotChainstate
function M.new_snapshot_chainstate(first, a, b, c)
  local self = setmetatable({}, SnapshotChainstate)
  if first ~= nil and getmetatable(first) == ChainState then
    -- Preferred form: (chain_state, snapshot_height, snapshot_hash).
    self.chain_state = first
    self.snapshot_height = a
    self.snapshot_hash = b
  else
    -- Legacy form: (storage, network, snapshot_height, snapshot_hash).
    self.chain_state = M.new_chain_state(first, a)
    self.snapshot_height = b
    self.snapshot_hash = c
  end
  self.is_snapshot = true
  -- Core: m_assumeutxo == UNVALIDATED until the background pass completes.
  self.assumeutxo = M.ASSUMEUTXO.UNVALIDATED
  return self
end

--- Is the snapshot fully (trustlessly) validated yet?  getchainstates.validated.
-- @return boolean
function SnapshotChainstate:is_validated()
  return self.assumeutxo == M.ASSUMEUTXO.VALIDATED
end

--- Has the snapshot been proven INVALID by the background pass?
-- @return boolean
function SnapshotChainstate:is_invalid()
  return self.assumeutxo == M.ASSUMEUTXO.INVALID
end

--- Mark the snapshot fully validated (background pass matched the hash).
-- Core: unvalidated_cs.m_assumeutxo = Assumeutxo::VALIDATED (validation.cpp:6072).
function SnapshotChainstate:set_validated()
  self.assumeutxo = M.ASSUMEUTXO.VALIDATED
end

--- Mark the snapshot INVALID (background pass mismatched the hash).
-- Core: unvalidated_cs.m_assumeutxo = Assumeutxo::INVALID (validation.cpp:6010).
function SnapshotChainstate:set_invalid()
  self.assumeutxo = M.ASSUMEUTXO.INVALID
end

--- Get the underlying active chain state.
-- @return ChainState
function SnapshotChainstate:get_chain_state()
  return self.chain_state
end

--------------------------------------------------------------------------------
-- BackgroundValidator: the genesis -> base independent re-validation pass.
--
-- It owns a SEPARATE ChainState backed by a SEPARATE coins store (an in-memory
-- storage by default — storage_mod.new_memory_storage — so it never shares the
-- active snapshot chainstate's UTXO table).  Its ChainState is genesis-seeded
-- (Core: the background chainstate is the original genesis-validated one), then
-- :step() connects blocks 1..target into its OWN coins.  At the target it
-- recomputes the HASH_SERIALIZED UTXO hash and compares it to the assumeutxo
-- commitment.
--------------------------------------------------------------------------------
local BackgroundValidator = {}
BackgroundValidator.__index = BackgroundValidator

--- Create a background validator for AssumeUTXO.
-- @param storage table|nil: coins-DB handle for the BACKGROUND chainstate. MUST
--                           be a different object from the active chainstate's
--                           storage.  When nil, a fresh in-memory store is
--                           created (storage_mod.new_memory_storage) — the
--                           normal path, giving a genuinely independent UTXO set.
-- @param network table: network configuration
-- @param target_height number: snapshot base height to validate up to
-- @param target_hash string: 32 raw bytes — the assumeutxo HASH_SERIALIZED
--                            commitment at the base (au_data.hash_serialized,
--                            in natural compute_utxo_hash byte order).
-- @param get_block function: fn(height) -> block, block_hash. Reads canonical
--                            blocks from the node's block store (the active
--                            chainstate's storage); the bg chainstate only owns
--                            its coins, not the block bodies (Core shares
--                            BlockManager across chainstates).
-- @return BackgroundValidator
function M.new_background_validator(storage, network, target_height, target_hash, get_block)
  local self = setmetatable({}, BackgroundValidator)
  -- Own coins DB: a SEPARATE object from the active snapshot chainstate's store.
  self.owns_storage = (storage == nil)
  self.storage = storage or storage_mod.new_memory_storage()
  self.chain_state = M.new_chain_state(self.storage, network)
  -- Genesis-seed the background chainstate (Core: it is the genesis-validated
  -- chainstate).  init() connects genesis when no tip is stored, leaving the bg
  -- coins set EMPTY at height 0 (genesis coinbase is unspendable / not in the
  -- UTXO set — connect_genesis intentionally adds nothing).
  self.chain_state:init()
  self.target_height = target_height
  self.target_hash = target_hash
  self.get_block = get_block
  -- current_height = height of the bg chainstate tip (0 after genesis seed).
  self.current_height = self.chain_state.tip_height >= 0 and self.chain_state.tip_height or 0
  self.validated = false
  self.error = nil
  self.blocks_per_yield = 100  -- blocks connected per :step() resume
  -- Optional callbacks fired exactly once when the pass terminates.
  self.on_validated = nil  -- fn() -> ()   : hash matched
  self.on_invalid   = nil  -- fn(reason)   : hash mismatched (fatal/abort)
  self._finalized = false
  return self
end

-- Internal: recompute the bg coins hash at the target and apply the verdict.
function BackgroundValidator:_finalize_at_target()
  if self._finalized then return end
  -- Core MaybeValidateSnapshot: ComputeUTXOStats(HASH_SERIALIZED) over the
  -- background chainstate's OWN coins DB, compared to au_data.hash_serialized.
  local computed_hash, _ = self.chain_state:compute_utxo_hash()
  if computed_hash == self.target_hash then
    self.validated = true
    self._finalized = true
    if self.on_validated then self.on_validated() end
  else
    -- MISMATCH: Core marks the snapshot INVALID and AbortNodes.  Surface a
    -- hard error (and fire on_invalid so the caller can mark the snapshot
    -- chainstate INVALID + abort); never silently pass.
    self.error = "background validation UTXO hash mismatch (assumeutxo)"
    self._finalized = true
    if self.on_invalid then self.on_invalid(self.error) end
  end
end

--- Run one iteration of background validation.
-- Connects up to blocks_per_yield blocks (genesis+1 .. target) into the bg
-- chainstate's OWN coins, then — when the target is reached — recomputes the
-- bg UTXO hash and compares to the assumeutxo commitment.
-- @return number, number, boolean, string|nil: current_height, target_height,
--                                              complete(validated), error
function BackgroundValidator:step()
  if self.validated or self.error then
    return self.current_height, self.target_height, self.validated, self.error
  end

  -- Empty target (base == genesis): nothing to connect, validate immediately.
  if self.current_height >= self.target_height then
    self:_finalize_at_target()
    return self.current_height, self.target_height, self.validated, self.error
  end

  local blocks_processed = 0
  while self.current_height < self.target_height and blocks_processed < self.blocks_per_yield do
    local next_height = self.current_height + 1
    local block, block_hash = self.get_block(next_height)
    if not block then
      self.error = string.format("failed to get block at height %d", next_height)
      return self.current_height, self.target_height, false, self.error
    end

    -- REAL block connection into the bg chainstate's OWN coins: spends inputs,
    -- adds outputs, enforces BIP30 etc.  skip_script_validation=true (Core's
    -- background chainstate connects with the same as-validated semantics the
    -- snapshot was built under; the trust anchor is the UTXO-hash compare, not
    -- per-input script re-execution — and the active chain already script-
    -- validated post-base).  This is NOT a counter bump: connect_block mutates
    -- self.chain_state.coin_view, which flushes to the bg store.
    local ok, err = pcall(function()
      self.chain_state:connect_block(block, next_height, block_hash, nil, nil, true)
    end)

    if not ok then
      self.error = string.format("failed to connect block %d: %s", next_height, tostring(err))
      return self.current_height, self.target_height, false, self.error
    end

    self.current_height = next_height
    blocks_processed = blocks_processed + 1
  end

  if self.current_height >= self.target_height then
    self:_finalize_at_target()
  end

  return self.current_height, self.target_height, self.validated, self.error
end

--- Drive the validator to completion synchronously (connect every block to the
-- target then validate).  Returns validated, error.  Used by the in-process
-- regtest path and the functional test; the live node can instead tick :step()
-- from its maintenance loop.
-- @return boolean, string|nil
function BackgroundValidator:run_to_completion()
  while not self.validated and not self.error do
    self:step()
  end
  return self.validated, self.error
end

--- Get validation progress as percentage.
-- @return number: 0-100
function BackgroundValidator:progress()
  if self.target_height == 0 then return 100 end
  return math.floor(self.current_height / self.target_height * 100)
end

--- Check if validation is complete (hash matched).
-- @return boolean
function BackgroundValidator:is_complete()
  return self.validated
end

--- Check if validation encountered an error (including hash mismatch).
-- @return string|nil: error message or nil
function BackgroundValidator:get_error()
  return self.error
end

--- Release the background chainstate's resources.  Closes the owned in-memory
-- (or caller-supplied) store.  Called when retiring the bg chainstate after a
-- successful validation, mirroring Core's ValidatedSnapshotCleanup which
-- destructs + deletes the background chainstate's coins DB (validation.cpp:6280).
function BackgroundValidator:retire()
  if self.storage and self.storage.close then
    pcall(function() self.storage.close() end)
  end
  self.storage = nil
  self.chain_state = nil
end

--------------------------------------------------------------------------------
-- Orchestrator: activate a snapshot WITH a real background chainstate.
--
-- 1. Loads the snapshot into `active_chain_state` (the live, tip-serving
--    chainstate) — Core ActivateSnapshot: the snapshot chainstate becomes the
--    active one.  Uses the existing per-coin load_snapshot gates.
-- 2. Constructs a BACKGROUND chainstate with its OWN separate coins store,
--    genesis-seeded, targeting the snapshot base — Core AddChainstate demotion.
-- 3. Returns { snapshot = SnapshotChainstate, background = BackgroundValidator }.
--    The snapshot starts UNVALIDATED (getchainstates.validated == false); the
--    background validator's on_validated/on_invalid callbacks flip it.
--
-- The caller drives `background:step()` (or run_to_completion); on the final
-- step the snapshot flips to VALIDATED (match) or INVALID (mismatch -> abort).
--
-- @param active_chain_state ChainState: the live chainstate to load into.
-- @param snapshot_path string: path to the Core-format snapshot file.
-- @param au_data table: assumeutxo entry for the base
--                       ({hash_serialized=<hex>, ...}), from
--                       consensus.assumeutxo_for_blockhash.
-- @param base_height number: snapshot base height.
-- @param get_block function: fn(height) -> block, block_hash for genesis..base
--                            (reads from the node's block store).
-- @param opts table|nil: { active_tip_height, mempool, bg_storage }.
--                        bg_storage overrides the bg coins store (must NOT be
--                        the active chainstate's storage); default in-memory.
--                        check_content_hash = fn(hash) -> errmsg|nil, the
--                        caller's content gate; target_snapshot_hash = true
--                        makes the snapshot's own hash the background target
--                        when au_data has none; drive_background = true runs
--                        the background pass synchronously when the blocks
--                        are local.  All three act BEFORE the live set is
--                        written, so any refusal leaves it untouched.
-- @return table|nil, string|nil: { snapshot, background } or nil, error.
function M.activate_snapshot_with_background(active_chain_state, snapshot_path,
                                             au_data, base_height, get_block, opts)
  opts = opts or {}

  -- assumeutxo HASH_SERIALIZED commitment as 32 raw bytes in compute_utxo_hash
  -- order.  chainparams store it in uint256.ToString display order (big-endian
  -- hex), so reverse the bytes (compute_utxo_hash convention, utxo.lua:5553-5557).
  -- This is the hash the BACKGROUND chainstate re-derives and checks against.
  local expected_hash = nil
  if au_data and au_data.hash_serialized then
    expected_hash = types.hash256_from_hex(au_data.hash_serialized).bytes
  end

  -- Guard: the bg coins store MUST be a different object from the active store.
  if opts.bg_storage and opts.bg_storage == active_chain_state.storage then
    return nil, "background storage must be separate from the active chainstate store"
  end

  -- The snapshot chainstate descriptor is built once the load committed; the
  -- background pass may already have reached a verdict by then (driven
  -- before the commit below), so the callbacks record it and it is applied
  -- when the descriptor exists.
  local snapshot, background, verdict, invalid_reason

  -- Step 2 runs INSIDE load_snapshot, after the file verified and before any
  -- live write (security audit H2): a background pass that can already prove
  -- the snapshot wrong must refuse the load while the original chainstate is
  -- still untouched -- Core discards the snapshot chainstate and keeps the
  -- original on any activation failure.
  local function pre_commit(verified_hash, _coins, _metadata)
    if opts.check_content_hash then
      local cerr = opts.check_content_hash(verified_hash)
      if cerr then return false, cerr end
    end

    -- Without a hardcoded commitment (HASHHOG_UNSAFE_SNAPSHOT_HEIGHT), the
    -- caller may ask for the snapshot's own hash as the target, so the
    -- independent genesis->base replay still has to agree with it.
    local target = expected_hash
    if not target and opts.target_snapshot_hash then
      target = verified_hash
    end

    -- Step 2: BACKGROUND chainstate (Core AddChainstate demotion).  Separate
    -- coins store, genesis-seeded, targeting the snapshot base.
    background = M.new_background_validator(
      opts.bg_storage,            -- nil => fresh in-memory store (separate object)
      active_chain_state.network,
      base_height,
      target,
      get_block)

    -- Wire the verdict back to the snapshot chainstate's assumeutxo state.
    background.on_validated = function()
      verdict = "validated"
      if snapshot then snapshot:set_validated() end
      background:retire()
    end
    background.on_invalid = function(reason)
      -- Core handle_invalid_snapshot: mark INVALID + fatal abort.  lunarblock has
      -- no AbortNode in-process here; we mark INVALID and let the caller surface a
      -- fatal condition (the validator's error is set and on_invalid fired).
      verdict = "invalid"
      invalid_reason = reason
      if snapshot then
        snapshot:set_invalid()
        snapshot.invalid_reason = reason
      end
    end

    -- Best-effort synchronous drive when every block genesis->base is already
    -- local (a node that snapshotted its own chain, or regtest).  Otherwise
    -- the validator stays UNVALIDATED until the maintenance loop ticks it.
    if opts.drive_background
        and (base_height == 0 or get_block(base_height) ~= nil) then
      while not background.validated and not background.error do
        local prev = background.current_height
        background:step()
        if background.current_height == prev
            and not background.validated and not background.error then
          break  -- no forward progress: a block was missing, stop best-effort
        end
      end
      if background.error then
        -- Core's async MaybeValidateSnapshot fatal-aborts on this mismatch
        -- (validation.cpp:6061-6064); here it is proven before activation,
        -- so the load is simply refused.
        return false, "Bad snapshot content hash (background re-validation): "
          .. tostring(background.error)
      end
    end
    return true
  end

  -- Step 1: load the snapshot into the ACTIVE chainstate (Core ActivateSnapshot).
  --
  -- expected_hash is passed only with opts.enforce_load_hash; the RPC instead
  -- supplies opts.check_content_hash so the refusal carries Core's wording.
  -- Either way every gate runs before the commit.
  -- With no commitment at all (au_data has no hash_serialized) the load is
  -- unverified; only an explicit opts.unsafe_unverified
  -- (HASHHOG_UNSAFE_SNAPSHOT_HEIGHT) may ask for that.
  local load_expected = opts.enforce_load_hash and expected_hash or nil
  local ok, lerr = active_chain_state:load_snapshot(
    snapshot_path, load_expected, base_height, opts.active_tip_height, opts.mempool,
    opts.snapshot_base_work, opts.active_tip_work, {
      pre_commit = pre_commit,
      hash_gated_by_caller = (expected_hash ~= nil) or nil,
      unsafe_unverified = (expected_hash == nil and opts.unsafe_unverified) or nil,
    })
  if not ok then
    return nil, lerr or "snapshot load failed"
  end
  active_chain_state.tip_height = base_height

  snapshot = M.new_snapshot_chainstate(
    active_chain_state, base_height, active_chain_state.tip_hash)
  if verdict == "validated" then
    snapshot:set_validated()
  elseif verdict == "invalid" then
    snapshot:set_invalid()
    snapshot.invalid_reason = invalid_reason
  end

  return { snapshot = snapshot, background = background }, nil
end

return M
