-- spec/verify_neon_p2pkh_fastpath_stack_size_spec.lua
--
-- The P2PKH template fast path must hit MAX_STACK_SIZE exactly where Core's
-- EvalScript does (item verify-neon-lunarblock-findings, Neon finding 1).
--
-- Core v31.1 EvalScript (script/interpreter.cpp) checks
--   stack.size() + altstack.size() > MAX_STACK_SIZE   (1000)
-- after every opcode.  OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG run on
-- an initial stack of N items peaks at N + 2 (after the <20> push), so N = 999
-- fails with SCRIPT_ERR_STACK_SIZE before OP_EQUALVERIFY runs.
--
-- lunarblock master (076d240): execute_p2pkh_template refused only
-- N >= 1000 (the OP_DUP peak), so a legacy P2PKH spend whose scriptSig leaves
-- 999 items on the stack (997 x OP_0, <sig>, <pubkey>) passed.  Legacy block
-- flags have no CLEANSTACK, so the block that Core rejects was accepted.

local types = require("lunarblock.types")
local consensus = require("lunarblock.consensus")
local validation = require("lunarblock.validation")
local script = require("lunarblock.script")
local crypto = require("lunarblock.crypto")

local PRIV = string.rep("\x00", 31) .. "\x07"
local PUB = crypto.pubkey_from_privkey(PRIV, true)
local SPK = script.make_p2pkh_script(crypto.hash160(PUB))
local PREV = types.hash256(string.rep("\x33", 32))
local VALUE = 100000

local function push(b)
  assert(#b <= 75)
  return string.char(#b) .. b
end

-- scriptSig leaving `n` stack items: (n - 2) x OP_0, then <sig> <pubkey>.
local function script_sig(n, sig)
  return string.rep("\x00", n - 2) .. push(sig) .. push(PUB)
end

-- A one-in one-out tx spending SPK, signed for the scriptSig leaving `n` items.
local function signed_tx(n)
  local tx = types.transaction(1,
    {types.txin(types.outpoint(PREV, 0), "", 0xFFFFFFFF)},
    {types.txout(VALUE - 1000, "\x51")}, 0)
  local sighash = validation.signature_hash_legacy(tx, 0, SPK, 0x01)
  local sig = assert(crypto.ecdsa_sign(PRIV, sighash)) .. "\x01"
  tx.inputs[1].script_sig = script_sig(n, sig)
  return tx
end

-- Block flags at a regtest height (P2SH, WITNESS, TAPROOT, DERSIG, CLTV, CSV,
-- NULLDUMMY; no CLEANSTACK, no NULLFAIL).
local BLOCK_FLAGS = consensus.get_block_script_flags(consensus.networks.regtest, 200)

local function run(n, fast)
  local saved = script.use_p2pkh_fastpath
  script.use_p2pkh_fastpath = fast
  local checker = { check_sig = function() return true end }
  local ok, a, b = pcall(script.verify_script,
    script_sig(n, string.rep("\x30", 70) .. "\x01"), SPK, {}, checker)
  script.use_p2pkh_fastpath = saved
  if not ok then return nil, tostring(a) end
  return a, b
end

describe("P2PKH fast path MAX_STACK_SIZE (Core EvalScript peak N + 2)", function()
  it("a 999-item stack fails STACK_SIZE on the fast path", function()
    local hits = script.p2pkh_fastpath_hits
    local ok, err = run(999, true)
    assert.is_true(script.p2pkh_fastpath_hits > hits, "fast path not taken")
    assert.is_nil(ok)
    assert.equal("STACK_SIZE", err)
  end)

  it("control: the generic interpreter fails a 999-item stack with STACK_SIZE", function()
    local ok, err = run(999, false)
    assert.is_nil(ok)
    assert.equal("STACK_SIZE", err)
  end)

  it("a 1000-item stack fails STACK_SIZE on both paths", function()
    local ok, err = run(1000, true)
    assert.is_nil(ok); assert.equal("STACK_SIZE", err)
    ok, err = run(1000, false)
    assert.is_nil(ok); assert.equal("STACK_SIZE", err)
  end)

  it("control: a 998-item stack (peak exactly 1000) passes on both paths", function()
    assert.is_true(run(998, true))
    assert.is_true(run(998, false))
  end)

  it("STACK_SIZE wins over a HASH160 mismatch at 999 items, like Core", function()
    local wrong = script.make_p2pkh_script(string.rep("\x55", 20))
    for _, fast in ipairs({true, false}) do
      local saved = script.use_p2pkh_fastpath
      script.use_p2pkh_fastpath = fast
      local ok, a, b = pcall(script.verify_script,
        script_sig(999, string.rep("\x30", 70) .. "\x01"), wrong, {},
        { check_sig = function() return true end })
      script.use_p2pkh_fastpath = saved
      assert.is_true(ok, "raised: " .. tostring(a))
      assert.is_nil(a)
      assert.equal("STACK_SIZE", b)
    end
  end)
end)

describe("block-path verify_input_script on a legacy P2PKH spend", function()
  it("rejects a validly signed spend leaving 999 items (Core: STACK_SIZE)", function()
    local ok, err = validation.verify_input_script(signed_tx(999), 0, VALUE, SPK, BLOCK_FLAGS)
    assert.is_nil(ok, "accepted a spend Core rejects")
    assert.truthy(tostring(err):find("STACK_SIZE", 1, true), tostring(err))
  end)

  it("control: accepts the same spend leaving 998 items", function()
    local ok, err = validation.verify_input_script(signed_tx(998), 0, VALUE, SPK, BLOCK_FLAGS)
    assert.is_true(ok, tostring(err))
  end)

  it("control: accepts a plain 2-item P2PKH spend", function()
    local ok, err = validation.verify_input_script(signed_tx(2), 0, VALUE, SPK, BLOCK_FLAGS)
    assert.is_true(ok, tostring(err))
  end)
end)
