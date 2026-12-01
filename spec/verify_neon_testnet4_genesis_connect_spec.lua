-- spec/verify_neon_testnet4_genesis_connect_spec.lua
--
-- A fresh testnet4 chainstate must start from Core's testnet4 genesis and
-- connect testnet4 block 1 (item verify-neon-lunarblock-findings, Neon
-- finding 12).
--
-- Core v31.1 CreateGenesisBlock (kernel/chainparams.cpp) builds the coinbase
-- scriptSig as CScript() << 486604799 << CScriptNum(4) << vector(pszTimestamp).
-- testnet4's timestamp is 76 bytes, so CScript's push uses OP_PUSHDATA1
-- (4c 4c <76 bytes>), and the genesis hash is
-- 00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043.
--
-- lunarblock master (076d240): ChainState:connect_genesis wrote
-- string.char(#msg) .. msg (4c <76 bytes>, no length byte), so the chainstate
-- tip and CF.HEIGHT_INDEX[0] held a different hash, and connect_block refused
-- real testnet4 block 1 with "prev_hash mismatch".  HeaderChain:add_genesis
-- (sync.lua) already used OP_PUSHDATA1.

local types = require("lunarblock.types")
local utxo = require("lunarblock.utxo")
local consensus = require("lunarblock.consensus")
local validation = require("lunarblock.validation")
local serialize = require("lunarblock.serialize")
local storage_mod = require("lunarblock.storage")

local CORE_GENESIS = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
local CORE_MERKLE = "7aa0a7ae1e223414cb807e40cd57e667b718e42aaf9306db9102fe28912b7b4e"
local CORE_BLOCK1 = "0000000012982b6d5f621229286b880e909984df669c2afabb102ce311b13f28"
-- testnet4 block 1, raw bytes from Bitcoin Core's testnet4 blk00000.dat.
local BLOCK1_HEX = "0000002043f08bdab050e35b567c864b91f47f50ae725ae2de53bcfbbaf284da000000005c78b286f0d46ba2b8b104b6f7aec904fa0e93259e5637aaaac87d59b89d9c6160d63866ffff001da680f8ad01010000000001010000000000000000000000000000000000000000000000000000000000000000ffffffff095100062f4077697a2fffffffff0200f2052a010000001976a9140a59837ccd4df25adc31cdad39be6a8d97557ed688ac0000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf90120000000000000000000000000000000000000000000000000000000000000000000000000"

local function unhex(h)
  return (h:gsub("..", function(b) return string.char(tonumber(b, 16)) end))
end

describe("testnet4 genesis in a fresh chainstate (Core CreateGenesisBlock)", function()
  local TN4 = consensus.networks.testnet4
  local path, db, cs

  before_each(function()
    path = (os.getenv("TMPDIR") or "/tmp") .. "/lunarblock_tn4_genesis_"
      .. os.time() .. "_" .. math.random(1e9)
    db = storage_mod.open(path)
    cs = utxo.new_chain_state(db, TN4)
    cs:init()
  end)

  after_each(function()
    pcall(db.close)
    os.execute("rm -rf '" .. path .. "'")
  end)

  it("the chainstate tip and height index 0 are Core's testnet4 genesis", function()
    assert.equal(0, cs.tip_height)
    assert.equal(CORE_GENESIS, types.hash256_hex(cs.tip_hash))
    assert.equal(CORE_GENESIS, types.hash256_hex(db.get_hash_by_height(0)))
  end)

  it("the stored genesis block has Core's merkle root and a PUSHDATA1 message", function()
    local blk = db.get_block(db.get_hash_by_height(0))
    assert.truthy(blk, "genesis body missing")
    assert.equal(CORE_MERKLE, types.hash256_hex(blk.header.merkle_root))
    local ss = blk.transactions[1].inputs[1].script_sig
    assert.equal("\x4c\x4c", ss:sub(8, 9))
  end)

  it("connects real testnet4 block 1 on top of it", function()
    local block = serialize.deserialize_block(unhex(BLOCK1_HEX))
    local bh = validation.compute_block_hash(block.header)
    assert.equal(CORE_BLOCK1, types.hash256_hex(bh))
    db.put_header(bh, block.header)
    db.put_block(bh, block)
    db.put_height_index(1, bh)
    local ok, res, err = pcall(cs.connect_block, cs, block, 1, bh)
    assert.is_true(ok, "connect_block raised: " .. tostring(res))
    assert.is_true(res == true, "connect_block failed: " .. tostring(err))
    assert.equal(1, cs.tip_height)
    assert.equal(CORE_BLOCK1, types.hash256_hex(cs.tip_hash))
  end)

  it("control: the network table's genesis_hash is Core's testnet4 genesis", function()
    assert.equal(CORE_GENESIS, TN4.genesis_hash)
  end)

  it("control: mainnet and regtest genesis hashes are unchanged", function()
    for _, name in ipairs({"mainnet", "regtest"}) do
      local p = path .. "_" .. name
      local d = storage_mod.open(p)
      local c = utxo.new_chain_state(d, consensus.networks[name])
      c:init()
      assert.equal(consensus.networks[name].genesis_hash, types.hash256_hex(c.tip_hash))
      pcall(d.close)
      os.execute("rm -rf '" .. p .. "'")
    end
  end)
end)
