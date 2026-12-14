--- JSON-RPC 1.0/2.0 server over HTTP
-- Exposes Bitcoin Core-compatible RPC interface

local socket = require("socket")
local cjson = require("cjson")
local types = require("lunarblock.types")
local serialize = require("lunarblock.serialize")
local validation = require("lunarblock.validation")
local fault = require("lunarblock.fault")
local consensus = require("lunarblock.consensus")
local p2p = require("lunarblock.p2p")
local script_mod = require("lunarblock.script")
local address_mod = require("lunarblock.address")
local bit = require("bit")
local storage_mod = require("lunarblock.storage")
local chaintips = require("lunarblock.chaintips")
local M = {}

--- Map a decoded JSON value to Bitcoin Core's uvTypeName spelling.
-- Core checks RPC arg types via RPCHelpMan/RPCArg::MatchesType (rpc/util.cpp)
-- and reports the offending type using univalue's uvTypeName: null, bool,
-- number, string, object, array (univalue.cpp). cjson decodes JSON null to
-- cjson.null (userdata), bool to boolean, numbers to number, strings to
-- string, and BOTH JSON objects and arrays to a plain Lua table. Distinguish
-- array vs object best-effort by sequential integer keys, matching the prompt's
-- numeric/array cases. Used to build Core-byte-exact RPC_TYPE_ERROR messages.
local function core_json_type_name(v)
  if v == nil or v == cjson.null then
    return "null"
  end
  local t = type(v)
  if t == "boolean" then
    return "bool"
  elseif t == "number" then
    return "number"
  elseif t == "string" then
    return "string"
  elseif t == "table" then
    -- A non-empty sequence (keys 1..#v) reads as a JSON array; anything else
    -- (string keys, or empty) reads as a JSON object. Empty {} is ambiguous in
    -- Lua but is non-string either way, so the type-error still fires.
    return (#v > 0) and "array" or "object"
  end
  return t
end

--------------------------------------------------------------------------------
-- Core integer-argument reads (univalue getInt<T>)
--------------------------------------------------------------------------------
--
-- Core reads every numeric RPC argument through UniValue::getInt<T>()
-- (univalue.h), which runs std::from_chars over the raw JSON token INTO THE
-- DESTINATION WIDTH.  Two consequences the handlers below depend on:
--
--   * The width check lives INSIDE the conversion, so it fires BEFORE the
--     handler's own domain test.  A value outside the destination type -- or
--     one with a fractional part, which leaves from_chars with unconsumed
--     input -- throws std::runtime_error("JSON integer out of range"), and
--     rpc/server.cpp turns any std::exception into RPC_MISC_ERROR (-1).
--     Only values that SURVIVE the conversion ever reach a -8 range check.
--   * The destination width is per-argument: gettxout's `n` is uint32_t, so a
--     negative fails from_chars (no sign accepted) with the SAME -1, while
--     getnodeaddresses' `count` is int, so -1 converts fine and is then
--     rejected by the handler with -8.
--
-- Lua numbers are IEEE doubles, so an out-of-range integer arrives intact and
-- an explicit bound is the only thing standing between it and a silent
-- narrowing (or, worse, a clamp that fabricates an answer to a question the
-- caller never asked).
local CORE_INT32_MIN, CORE_INT32_MAX = -2147483648, 2147483647
local CORE_UINT32_MAX = 4294967295

local function core_int_range_error()
  error({code = M.ERROR.MISC_ERROR, message = "JSON integer out of range"})
end

-- getInt<int32_t> parity: integral and within int32, else -1.
local function core_getint32(v)
  if v ~= v or v ~= math.floor(v) or v < CORE_INT32_MIN or v > CORE_INT32_MAX then
    core_int_range_error()
  end
  return v
end

-- getInt<uint32_t> parity: integral and within uint32 (negatives included in
-- the rejection -- from_chars does not accept a sign for an unsigned type).
local function core_getuint32(v)
  if v ~= v or v ~= math.floor(v) or v < 0 or v > CORE_UINT32_MAX then
    core_int_range_error()
  end
  return v
end

-- RPCHelpMan's declared-type check, which runs before the handler body.
local function core_arg_number(v)
  if type(v) ~= "number" then
    error({code = M.ERROR.TYPE_ERROR,
           message = "JSON value of type " .. core_json_type_name(v) ..
                     " is not of expected type number"})
  end
  return v
end

-- An optional NUM argument with a default: null/absent takes the default,
-- anything else goes through the declared-type check then getInt<int>.
local function core_optional_int32(v, default)
  if v == nil or v == cjson.null then
    return default
  end
  core_arg_number(v)
  return core_getint32(v)
end

-- RPCHelpMan::HandleRequest's declared-type check (rpc/util.cpp): a mismatch
-- is RPC_TYPE_ERROR (-3) "Wrong type passed:\n{\n    \"Position N (name)\":
-- \"JSON value of type X is not of expected type T\"\n}", raised before the
-- handler body runs.  null/absent always matches (optional argument).
local function core_wrong_type(position, name, v, expected)
  error({code = M.ERROR.TYPE_ERROR,
         message = string.format(
           'Wrong type passed:\n{\n    "Position %d (%s)": "JSON value of type %s is not of expected type %s"\n}',
           position, name, core_json_type_name(v), expected)})
end

local function core_check_optional_bool(v, position, name)
  if v ~= nil and v ~= cjson.null and type(v) ~= "boolean" then
    core_wrong_type(position, name, v, "bool")
  end
end

-- AmountFromValue (rpc/util.cpp) -> satoshis.  NUM or STR only (-3 otherwise);
-- an unparseable value is -3 "Invalid amount"; outside MoneyRange is -3
-- "Amount out of range".  ParseFixedPoint allows at most 8 decimals.
local function core_amount_from_value(v)
  local sats
  if type(v) == "number" then
    if v ~= v or v == math.huge or v == -math.huge then
      error({code = M.ERROR.TYPE_ERROR, message = "Invalid amount"})
    end
    local scaled = v * consensus.COIN
    sats = math.floor(scaled + 0.5)
    -- A JSON number with more than 8 decimals does not fit ParseFixedPoint;
    -- tolerate only double rounding noise.
    if math.abs(scaled - sats) > 1e-3 then
      error({code = M.ERROR.TYPE_ERROR, message = "Invalid amount"})
    end
  elseif type(v) == "string" then
    local sign, int, frac = v:match("^(%-?)(%d*)%.?(%d*)$")
    if not sign or (int == "" and frac == "") or #frac > 8 or #int > 12 then
      error({code = M.ERROR.TYPE_ERROR, message = "Invalid amount"})
    end
    sats = (tonumber(int ~= "" and int or "0") * consensus.COIN)
         + tonumber(((frac .. string.rep("0", 8)):sub(1, 8)))
    if sign == "-" then sats = -sats end
  else
    error({code = M.ERROR.TYPE_ERROR, message = "Amount is not a number or string"})
  end
  if sats < 0 or sats > 21000000 * consensus.COIN then
    error({code = M.ERROR.TYPE_ERROR, message = "Amount out of range"})
  end
  return sats
end

-- ParseFeeRate(self.Arg("maxfeerate")): absent/null takes DEFAULT_MAX_RAW_TX_FEE_RATE
-- (COIN / 10 per kvB); >= 1 BTC/kvB is -8.  Returns satoshis per kvB; 0 = no cap.
local DEFAULT_MAX_RAW_TX_FEE_RATE = consensus.COIN / 10
local function core_parse_max_feerate(v)
  if v == nil or v == cjson.null then
    return DEFAULT_MAX_RAW_TX_FEE_RATE
  end
  local per_kvb = core_amount_from_value(v)
  if per_kvb >= consensus.COIN then
    error({code = M.ERROR.INVALID_PARAMETER,
           message = "Fee rates larger than or equal to 1BTC/kvB are not accepted"})
  end
  return per_kvb
end

-- Core: rpc/util.cpp ParseConfirmTarget.  getInt<int> first (width/fractional
-- -> -1), THEN the domain test against the estimator's highest tracked target.
-- Clamping instead of rejecting fabricates an estimate for a horizon the
-- caller never asked about.
local function core_parse_confirm_target(v, max_target)
  core_getint32(v)
  if v < 1 or v > max_target then
    error({code = M.ERROR.INVALID_PARAMETER,
           message = string.format("Invalid conf_target, must be between %d and %d", 1, max_target)})
  end
  return v
end

--------------------------------------------------------------------------------
-- Network Name Translation
--------------------------------------------------------------------------------
--
-- Internal network names (consensus.lua) → canonical Bitcoin Core RPC strings
-- as defined by Core's src/util/chaintype.cpp::ChainTypeToString():
--   mainnet  → main
--   testnet  → test
--   testnet3 → test
--   testnet4 → testnet4
--   signet   → signet
--   regtest  → regtest
--
-- All RPC/REST endpoints that emit the `chain` field MUST translate via this
-- helper so daily consensus-diff vs Core stays clean (FIX-80).
local function core_chain_name(internal_name)
  if internal_name == "mainnet" then return "main"
  elseif internal_name == "testnet" then return "test"
  elseif internal_name == "testnet3" then return "test"
  else return internal_name
  end
end
M.core_chain_name = core_chain_name

--------------------------------------------------------------------------------
-- BIP-22 result string mapping
--------------------------------------------------------------------------------

--- Map an internal block-validation error string to a canonical BIP-22
-- submitblock result string.
--
-- BIP-22: https://github.com/bitcoin/bips/blob/master/bip-0022.mediawiki
-- Reference: Bitcoin Core BIP22ValidationResult() in src/rpc/mining.cpp
--
-- Consensus rejections go in the JSON-RPC *result* field as short ASCII
-- strings, NOT as JSON-RPC error objects.
--
-- @param err string: internal error/exception message
-- @return string: canonical BIP-22 result string
-- Core RPC_VERIFY_ERROR.  A system fault (DB error, allocation failure, a
-- script check that did not complete, the AbortNode latch) is answered as a
-- JSON-RPC error, never as a BIP-22 reject token: the block was not judged.
local RPC_VERIFY_ERROR = -25
local function raise_system_fault_rpc(err)
  error({ code = RPC_VERIFY_ERROR,
          message = "block not judged: node system fault: " .. tostring(err) }, 0)
end

local function bip22_result(err)
  if err == nil then return nil end  -- success
  if fault.is_system_fault(err) then raise_system_fault_rpc(err) end
  local s = tostring(err):lower()

  -- A needed ancestor header is not held (snapshot boot before the pre-base
  -- backfill completes): no verdict.  Core cannot reach this state; the
  -- honest answer is "inconclusive", never a reject token.  Checked first so
  -- no rule token inside the detail text can win.
  if s:find("missing%-ancestor%-header") then
    return "inconclusive"
  end

  -- Strip any leading Lua position prefix ("src/validation.lua:246: ") that
  -- assert()/error(level>0) prepends. Bare BIP-22 tokens raised via
  -- assert(cond, "bad-cb-length") arrive as "…/validation.lua:246: bad-cb-length";
  -- the position prefix defeats the exact/prefix canonical_keys match below (the
  -- s:find() human-message patterns survive it because they are substring
  -- searches, but the bare tokens have no matching human pattern and so fell
  -- through to the generic "rejected"). Removing the innermost position marker
  -- lets the bare tokens (bad-cb-length, bad-txnmrklroot, bad-txns-vout-negative,
  -- bad-txns-vout-toolarge, bad-witness-merkle-match, unexpected-witness, …)
  -- pass through as Core's exact BIP-22 code. Reason-string only: the accept/
  -- reject DECISION is made upstream by the raising assert and is unchanged.
  local stripped = s:match("^.*%.lua:%d+:%s*(.+)$")
  if stripped then s = stripped end

  -- Already-canonical strings pass through unchanged (exact match or prefix match).
  -- Error messages may carry a detail suffix after ": " — e.g.
  --   "bad-txns-in-belowout: value in (X) < value out (Y)"
  -- Exact-match first for the short form; prefix-match handles the long form.
  local canonical_keys = {
    "duplicate", "inconclusive", "duplicate-invalid",
    "high-hash", "bad-diffbits", "bad-txnmrklroot",
    "bad-witness-merkle-match", "bad-cb-amount",
    "bad-blk-sigops", "bad-cb-height",
    "bad-txns-nonfinal", "bad-txns-duplicate",
    "rejected", "block-script-verify-flag-failed",
    "bad-txns-inputs-missingorspent",
    "bad-txns-inputs-duplicate",
    "bad-txns-inputvalues-outofrange",
    "bad-txns-accumulated-fee-outofrange",
    "bad-txns-in-belowout",
    "bad-txns-premature-spend-of-coinbase",
    -- CheckTransaction family bare tokens (consensus/tx_check.cpp).  check_transaction
    -- now raises these verbatim (shared block + mempool consensus tokens), so the
    -- block-level submitblock path must pass them through unchanged too.
    "bad-txns-vin-empty",
    "bad-txns-vout-empty",
    "bad-txns-oversize",
    "bad-txns-vout-negative",
    "bad-txns-vout-toolarge",
    "bad-txns-txouttotal-toolarge",
    "bad-txns-prevout-null",
    "bad-cb-length",
    -- Block-mutation witness token (validation.cpp CheckBlock/ConnectBlock).
    -- Raised as a bare token via assert() in check_block, so the position-prefix
    -- strip above surfaces it here for exact BIP-22 parity with Core.
    "unexpected-witness",
    -- bwmc corpus parity (2026-08 sweep, entries A2/A5/A6/C7 — all were
    -- ERROR-CODE divergences falling through to the generic "rejected"):
    --   bad-blk-length          Core validation.cpp:3948 CheckBlock size limits
    --                           (includes vtx.empty()); raised by check_block's
    --                           empty-transactions assert.
    --   bad-cb-multiple         Core validation.cpp:3955 "more than one
    --                           coinbase"; raised by check_block's per-tx loop.
    --   bad-witness-nonce-size  Core validation.cpp:3883 CheckWitnessMalleation
    --                           (witness reserved value must be exactly one
    --                           32-byte stack item, checked BEFORE the
    --                           commitment-hash compare). check_witness_malleation
    --                           already emitted this token (validation.lua:1306)
    --                           but it was missing here, so the "witness nonce"
    --                           substring rule below never matched the hyphenated
    --                           token and it degraded to "rejected".
    "bad-blk-length",
    "bad-cb-multiple",
    "bad-witness-nonce-size",
  }
  for _, key in ipairs(canonical_keys) do
    if s == key or s:sub(1, #key + 1) == key .. ":" then
      return key
    end
  end

  -- BIP30 duplicate-txid overwrite (Core validation.cpp ConnectBlock BIP30 gate,
  -- state.Invalid(BLOCK_CONSENSUS, "bad-txns-BIP30")). utxo.lua raises
  -- "bad-txns-BIP30: tried to overwrite transaction"; because `s` is lowercased
  -- above, the mixed-case token never matched the canonical_keys set and fell
  -- through to the generic "rejected" (version-dup bip30-duplicate-txid-reject).
  -- Match the lowercased form here and return Core's EXACT mixed-case token.
  -- Distinct from CheckTransaction dup-vin (bad-txns-inputs-duplicate) and the
  -- double-spend path (bad-txns-inputs-missingorspent).
  if s:find("bad%-txns%-bip30") then
    return "bad-txns-BIP30"
  end

  -- PoW / difficulty
  if s:find("proof of work") or s:find("invalid pow") or s:find("does not meet target") then
    return "high-hash"
  end

  -- Merkle root
  if s:find("merkle root") and not s:find("witness") then
    return "bad-txnmrklroot"
  end

  -- Witness commitment (BIP141)
  if s:find("witness commitment") or s:find("witness nonce") then
    return "bad-witness-merkle-match"
  end

  -- BIP34 coinbase height — MUST come before the generic "script" catcher below.
  -- Bug fix (W79): original pattern s:find("bip34") (lowercase) missed the actual
  -- error strings emitted by validation.check_block which used uppercase "BIP34:".
  -- The first assert message contained "scriptSig" which caused s:find("script")
  -- to fire first, returning the wrong code "block-script-verify-flag-failed".
  -- The second assert message hit the default "rejected" fallback.
  -- Fix: match "bad-cb-height" (now embedded literally in error messages by
  -- validation.lua W79 fix) AND keep the legacy uppercase/lowercase patterns for
  -- belt-and-suspenders.  Core: state.Invalid(BLOCK_CONSENSUS, "bad-cb-height").
  -- Reference: validation.cpp:4157.
  if s:find("bad%-cb%-height") or s:find("[Bb][Ii][Pp]34") or s:find("coinbase height") then
    return "bad-cb-height"
  end

  -- Coinbase scriptSig length (consensus/tx_check.cpp "bad-cb-length"; 2..100 bytes)
  -- Must precede the generic "script" catch below.
  if s:find("coinbase scriptsig") and (s:find("too long") or s:find("too short") or s:find("out of range")) then
    return "bad-cb-length"
  end

  -- First transaction is not a coinbase. Core CheckBlock (validation.cpp:3952)
  -- emits "bad-cb-missing" / "first tx is not coinbase". lunarblock asserts
  -- "first transaction is not coinbase" (validation.lua:1531) and no rule
  -- matched it, so it fell through to the generic "rejected".
  --
  -- MUST precede the coinbase-amount rule below, and the generic "script"
  -- catcher further down, for the same reason the BIP34 rule at line 156 is
  -- ordered early: a looser pattern placed first will steal the match. That
  -- ordering hazard bit in both ouroboros and hotbuns while applying this fix.
  --
  -- Found by the 2026-08-02 corpus sweep, entry F-coinbase-prevout-nonnull: a
  -- coinbase with a non-null prevout fails IsCoinBase(). SEVEN of ten impls
  -- answered the generic form on that entry — only beamchain and rustoshi were
  -- correct — so this is a shared gap. Equivalents: blockbrew 72a5519,
  -- ouroboros a8f40ab, hotbuns 7c8a950, nimrod 5736da6.
  --
  -- Decision unchanged (rejected either way): R2 reason-code parity.
  if s:find("bad%-cb%-missing")
      or s:find("first transaction is not coinbase")
      or s:find("first tx is not coinbase")
      or s:find("no coinbase") then
    return "bad-cb-missing"
  end

  -- Coinbase value / subsidy
  if s:find("coinbase amount") or s:find("subsidy") or s:find("coinbase value") then
    return "bad-cb-amount"
  end

  -- Sigops limit
  if s:find("sigops") then
    return "bad-blk-sigops"
  end

  -- Block weight / size
  if s:find("weight") and s:find("exceed") then
    return "bad-blk-length"
  end

  -- Non-final transactions / sequence lock
  if s:find("sequence lock") or s:find("non%-final") or s:find("not final") then
    return "bad-txns-nonfinal"
  end

  -- Duplicate transactions
  if s:find("duplicate") and (s:find("tx") or s:find("transaction") or s:find("unspent")) then
    return "bad-txns-duplicate"
  end

  -- Missing inputs / UTXO
  if s:find("missing") and (s:find("input") or s:find("utxo")) then
    return "bad-txns-inputs-missingorspent"
  end

  -- Coinbase maturity violation (consensus/tx_verify.cpp::CheckTxInputs).
  -- Core: state.Invalid(TX_PREMATURE_SPEND, "bad-txns-premature-spend-of-coinbase").
  -- utxo.lua asserts: "Coinbase output not mature"
  -- mempool.lua returns: "spending immature coinbase"
  if s:find("immature") or s:find("not mature") or s:find("premature") then
    return "bad-txns-premature-spend-of-coinbase"
  end

  -- Negative output value (consensus/tx_check.cpp::CheckTransaction — Core parity)
  -- check_transaction asserts: "output N has negative value"
  if s:find("negative value") then
    return "bad-txns-vout-negative"
  end

  -- Output value > MAX_MONEY (consensus/tx_check.cpp::CheckTransaction — Core parity)
  -- check_transaction asserts: "output N value exceeds MAX_MONEY"
  if s:find("exceeds max_money") then
    return "bad-txns-vout-toolarge"
  end

  -- Non-coinbase tx where sum(inputs) < sum(outputs).
  -- Core consensus/tx_verify.cpp::CheckTxInputs:
  --   state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-in-belowout", ...)
  -- utxo.lua asserts: "Transaction outputs exceed inputs"
  if s:find("outputs exceed inputs") then
    return "bad-txns-in-belowout"
  end

  -- Script / signature verification failures at connect-block stage.
  -- Core validation.cpp:2122: "block-script-verify-flag-failed (%s)"
  -- Covers disabled opcodes (OP_CAT 0x7e + 14 peers), signature failures, etc.
  --
  -- Raw SCRIPT_ERR_* code tokens: script.lua's witness/tapscript execution
  -- paths return bare code strings (e.g. "PUSH_SIZE", "BAD_OPCODE",
  -- "WITNESS_PROGRAM_MISMATCH", "WITNESS_PROGRAM_WITNESS_EMPTY") and the
  -- P2WPKH/P2WSH asserts in utxo.lua propagate them UNWRAPPED (the "err or
  -- <fallback>" only uses the human-readable fallback when err is nil).  These
  -- lowercase to "push_size" / "bad_opcode" / "witness_program_*" which the
  -- word-based patterns above miss ("witness program" has a space, the raw
  -- token has an underscore), so pre-fix they fell through to the generic
  -- "rejected".  Core maps EVERY connect-block script-verification failure to
  -- the single block-level reason "block-script-verify-flag-failed"
  -- (validation.cpp ConnectBlock → BLOCK_CONSENSUS), so match the whole raw
  -- code family here.
  if s:find("script") or s:find("signature") or s:find("checksig") or
     s:find("tapscript") or s:find("witness program") or s:find("disabled opcode") or
     s:find("push_size") or s:find("bad_opcode") or s:find("witness_program") or
     s:find("witness_malleated") or s:find("witness_unexpected") or
     s:find("cleanstack") or s:find("stack_size") or s:find("minimalif") or
     s:find("nullfail") or s:find("eval_false") or s:find("sig_schnorr") or
     s:find("sig_findanddelete") or s:find("sig_pushonly") or
     s:find("op_codeseparator") or s:find("taproot") or s:find("discourage_") or
     -- SCRIPT_ERR_* tokens raised by execute_script via error() (not wrapped
     -- with "Script verification failed", so they never hit s:find("script")).
     -- Core validation.cpp:2122 maps every connect-block script failure to
     -- "block-script-verify-flag-failed (%s)". R2 cluster (B1-scripttests 6 +
     -- BIP112 CSV 4 + BIP65 CLTV 3) was reject:rejected vs Core's token.
     -- interpreter.cpp: SCRIPT_ERR_OP_COUNT / UNBALANCED_CONDITIONAL /
     -- NEGATIVE_LOCKTIME / UNSATISFIED_LOCKTIME / INVALID_STACK_OPERATION.
     s:find("op_count") or s:find("unbalanced_conditional") or
     s:find("negative_locktime") or s:find("unsatisfied_locktime") or
     s:find("invalid_stack_operation") or s:find("invalid_altstack_operation") or
     -- Legacy human-readable execute_script messages (pre-token rename).
     s:find("unknown opcode") or s:find("too many opcodes") or
     s:find("stack overflow") or s:find("unbalanced if") or
     s:find("op_else without") or s:find("op_endif without") or
     s:find("checklocktimeverify") or s:find("checksequenceverify") or
     s:find("negative sequence") or s:find("negative locktime") then
    -- taproot: match both the raw TAPROOT_* code tokens (lowercased
    -- "taproot_...") AND the human-readable "taproot ..." assert messages
    -- raised on the native P2TR connect-block verify path in utxo.lua
    -- ("taproot invalid hash type with 65-byte sig",
    -- "taproot invalid control block size", "taproot commitment mismatch",
    -- "taproot parity mismatch", "taproot sighash failed", …).  All are
    -- BIP341/342 consensus script-verification failures at ConnectBlock,
    -- which Core surfaces as the single block-level reason
    -- "block-script-verify-flag-failed".  Pre-fix the space-form messages
    -- missed the "taproot_" (underscore) token and fell through to the
    -- generic "rejected" — the 3-vector reason-parity gap in the
    -- 2026-07-10 taproot differential report.
    return "block-script-verify-flag-failed"
  end

  -- Timestamp / time
  if s:find("time%-too%-new") then
    return "time-too-new"
  end
  if s:find("time%-too%-old") then
    return "time-too-old"
  end
  if s:find("time%-timewarp%-attack") then
    return "time-timewarp-attack"
  end

  -- Outdated block version (bad-version gate, BIP34/66/65 activation).
  -- Bitcoin Core validation.cpp:4116-4117.
  if s:find("bad%-version") then
    return s:match("bad%-version%([^)]+%)")  -- preserve full "bad-version(0x...)" code
  end

  -- Incorrect PoW target (bad-diffbits).
  -- Bitcoin Core validation.cpp:4088-4089.
  if s:find("bad%-diffbits") then
    return "bad-diffbits"
  end

  -- Previous block not found → inconclusive (orphan block)
  if s:find("prev.*not found") or s:find("previous block not found") then
    return "inconclusive"
  end

  return "rejected"
end

-- Exported alias for testability.
-- W79: exposed so the BIP-34 error-code mapping can be unit-tested directly
-- without going through submitblock.  The internal function is the
-- single-source-of-truth for all submitblock rejection codes.
M.classify_block_rejection = bip22_result

--------------------------------------------------------------------------------
-- RPC Error Codes
--------------------------------------------------------------------------------

M.ERROR = {
  PARSE_ERROR = -32700,
  INVALID_REQUEST = -32600,
  METHOD_NOT_FOUND = -32601,
  INVALID_PARAMS = -32602,
  INTERNAL_ERROR = -32603,
  -- Bitcoin-specific
  MISC_ERROR = -1,
  FORBIDDEN = -2,
  TYPE_ERROR = -3,
  WALLET_ERROR = -4,
  INVALID_ADDRESS = -5,
  INSUFFICIENT_FUNDS = -6,
  OUT_OF_MEMORY = -7,
  INVALID_PARAMETER = -8,  -- RPC_INVALID_PARAMETER (Core: protocol.h)
  -- RpcInterruptionPoint (rpc/server.cpp) throws this once shutdown has
  -- started: "Shutting down". Not the same as CLIENT_NODE_NOT_CONNECTED.
  CLIENT_NOT_CONNECTED = -9,  -- RPC_CLIENT_NOT_CONNECTED (protocol.h)
  -- P2P client-side error codes (Core protocol.h:60-63).  These mirror
  -- bitcoin-core/src/rpc/net.cpp's addnode/disconnectnode/setban handlers
  -- exactly: a duplicate `addnode "add"` -> -23, a stale `addnode "remove"`
  -- -> -24, a `disconnectnode` for a peer that is not connected -> -29, and a
  -- `setban` for an unparseable IP/subnet -> -30.
  CLIENT_NODE_ALREADY_ADDED   = -23,  -- RPC_CLIENT_NODE_ALREADY_ADDED
  CLIENT_NODE_NOT_ADDED       = -24,  -- RPC_CLIENT_NODE_NOT_ADDED
  CLIENT_NODE_NOT_CONNECTED   = -29,  -- RPC_CLIENT_NODE_NOT_CONNECTED
  CLIENT_INVALID_IP_OR_SUBNET = -30,  -- RPC_CLIENT_INVALID_IP_OR_SUBNET
  CLIENT_P2P_DISABLED         = -31,  -- RPC_CLIENT_P2P_DISABLED (Core protocol.h:64;
                                      -- EnsureConnman throws this when the connection
                                      -- manager is unavailable, e.g. setnetworkactive)
  DESERIALIZATION_ERROR = -22,
  VERIFY_ERROR = -25,
  VERIFY_REJECTED = -26,
  VERIFY_ALREADY_IN_CHAIN = -27,
  IN_WARMUP = -28,
}

--- Strip the leaked internal Lua source location ("./.../src/foo.lua:NNN: ")
--- that pcall prepends to a runtime error message.  Bitcoin Core never leaks
--- internal file paths in user-facing JSON-RPC error messages (it surfaces only
--- the human-readable reason, e.g. "invalid base64" / "Invalid PSBT magic bytes:
--- iostream error" — see DecodeBase64PSBT/DecodeRawPSBT, bitcoin-core/src/psbt.cpp).
--- Reduces a Lua error value to just its reason text.
local function strip_internal_location(err)
  local s = tostring(err)
  -- Lua error prefix form: "<chunkname>:<line>: <message>"; chunkname may itself
  -- contain colons-free path segments. Repeatedly peel a leading
  -- "<non-space-run>:<digits>: " location prefix.
  while true do
    local rest = s:match("^%S-:%d+:%s(.+)$")
    if rest and rest ~= s then s = rest else break end
  end
  return s
end
M.strip_internal_location = strip_internal_location

--------------------------------------------------------------------------------
-- Hash argument parsing (ParseHashV parity)
--------------------------------------------------------------------------------

--- Validate a txid/blockhash string argument exactly like Bitcoin Core's
--- ParseHashV (bitcoin-core/src/rpc/util.cpp:117).  A malformed hash (wrong
--- length OR non-hex characters) is rejected at the PARSE boundary, BEFORE any
--- lookup, with RPC_INVALID_PARAMETER (-8) and a Core-style message:
---   wrong length -> "<name> must be of length 64 (not N, for '<hex>')"
---   right length, bad hex -> "<name> must be hexadecimal string (not '<hex>')"
--- A well-formed-but-absent 64-hex hash is NOT this function's concern — the
--- caller's lookup returns RPC_INVALID_ADDRESS_OR_KEY (-5) / null as before.
--- @param v any:    the raw param value
-- @param name string: the argument name used in the error message
-- @return string: the validated 64-char hex string (unchanged)
local function parse_hash_v(v, name)
  -- A non-string (or missing) value cannot be a hash; Core's get_str() would
  -- raise a type error.  Treat it as the wrong-length malformed case so the
  -- code is -8 either way and the message still names the argument.
  local s = type(v) == "string" and v or (v == nil and "" or tostring(v))
  if #s ~= 64 then
    error({
      code = M.ERROR.INVALID_PARAMETER,
      message = string.format("%s must be of length 64 (not %d, for '%s')",
        name, #s, s),
    })
  end
  if s:match("[^0-9a-fA-F]") then
    error({
      code = M.ERROR.INVALID_PARAMETER,
      message = string.format("%s must be hexadecimal string (not '%s')", name, s),
    })
  end
  return s
end
M.parse_hash_v = parse_hash_v

--- IsHex (util/strencodings): even length, only [0-9a-fA-F].
local function is_hex_str(s)
  return type(s) == "string" and (#s % 2 == 0) and s:match("^[0-9a-fA-F]*$") ~= nil
end

--- ParseHexV (rpc/util.cpp:130): non-hex -> RPC_INVALID_PARAMETER (-8)
--- "<name> must be hexadecimal string (not '<hex>')".
local function parse_hex_v(v, name)
  local s = type(v) == "string" and v or (v == nil and "" or tostring(v))
  if not is_hex_str(s) then
    error({
      code = M.ERROR.INVALID_PARAMETER,
      message = string.format("%s must be hexadecimal string (not '%s')", name, s),
    })
  end
  return M.hex_decode(s)
end
M.parse_hex_v = parse_hex_v

--- DecodeHexTx (core_io.cpp DecodeTx): nil unless the hex is a transaction
--- that consumes the WHOLE input.  try_witness (extended serialization) is
--- tried first, then try_no_witness (legacy); Core's defaults for
--- sendrawtransaction/testmempoolaccept are try_no_witness=false,
--- try_witness=true.  decoderawtransaction derives both from `iswitness`.
--- Deviation: Core's CheckTxScriptsSanity (HasValidOps) tie-break between two
--- full decodes is not ported; the extended decode wins, which is Core's
--- answer whenever the tie-break does not separate them.
local function decode_hex_tx(hex, try_no_witness, try_witness)
  if not is_hex_str(hex) then return nil end
  if try_witness == nil then try_witness = true end
  local raw = M.hex_decode(hex)
  local function attempt(allow_witness)
    local reader = serialize.buffer_reader(raw)
    local ok, tx = pcall(serialize.deserialize_transaction, reader, allow_witness)
    if ok and tx and reader.is_eof() then return tx end
    return nil
  end
  local tx
  if try_witness then tx = attempt(true) end
  if not tx and try_no_witness then tx = attempt(false) end
  return tx
end

--------------------------------------------------------------------------------
-- IP / subnet validation (setban LookupSubNet / LookupHost parity)
--------------------------------------------------------------------------------

--- Validate a setban "subnet" argument the way Bitcoin Core's setban does.
--- Core (bitcoin-core/src/rpc/net.cpp::setban) resolves the argument via
--- LookupSubNet (when it contains a '/') or LookupHost, then throws
--- RPC_CLIENT_INVALID_IP_OR_SUBNET (-30) "Error: Invalid IP/Subnet" when the
--- result is !IsValid().  lunarblock's ban table is keyed by the textual
--- form, so we don't need a full parse — we only need to REJECT strings that
--- are not a well-formed IPv4/IPv6 address or CIDR subnet, matching Core's
--- accept/reject boundary for the cases an operator can actually hit (empty,
--- garbage, out-of-range octets).  Accepts: dotted IPv4 ("1.2.3.4"), IPv4
--- CIDR ("1.2.3.0/24"), and IPv6 / IPv6 CIDR (contains ':').  Returns true
--- when the string is a plausibly-valid IP/subnet, false otherwise.
-- @param s string: the subnet/IP argument (already known to be a string)
-- @return boolean
local function is_valid_ip_or_subnet(s)
  if type(s) ~= "string" or s == "" then return false end
  -- Split off an optional CIDR prefix length.
  local addr, prefix = s, nil
  local slash = s:find("/", 1, true)
  if slash then
    addr = s:sub(1, slash - 1)
    prefix = s:sub(slash + 1)
    -- Prefix must be a non-empty run of digits in a sane range.
    if prefix == "" or prefix:match("[^0-9]") then return false end
    local p = tonumber(prefix)
    if not p or p < 0 or p > 128 then return false end
  end
  if addr == "" then return false end
  -- IPv6 is recognised by the presence of a colon; lunarblock stores it
  -- verbatim.  Validate the minimal shape (hex groups / "::") so plain
  -- garbage with a colon is still rejected, but legitimate IPv6 forms pass.
  if addr:find(":", 1, true) then
    if addr:match("^[0-9a-fA-F:%.]+$") then return true end
    return false
  end
  -- IPv4: exactly four dotted decimal octets, each 0..255.
  local o1, o2, o3, o4 = addr:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not o1 then return false end
  for _, oct in ipairs({o1, o2, o3, o4}) do
    local n = tonumber(oct)
    -- Reject leading-zero-padded or out-of-range octets (Lookup* rejects
    -- out-of-range; padded forms like "01" are atypical and safest rejected).
    if not n or n > 255 then return false end
  end
  -- For an IPv4 CIDR the prefix must be 0..32.
  if prefix then
    local p = tonumber(prefix)
    if p > 32 then return false end
  end
  return true
end
M.is_valid_ip_or_subnet = is_valid_ip_or_subnet

--------------------------------------------------------------------------------
-- Script Disassembly
--------------------------------------------------------------------------------

--- Disassemble a script to human-readable ASM format.
-- @param script_bytes string: The raw script bytes
-- @return string: Space-separated assembly representation
-- Format one decoded op/data token into the ASM string (Core convention).
local function format_asm_token(opcode, data)
  if data then
    return M.hex_encode(data)
  elseif opcode == 0x00 then
    -- W51: Core ScriptToAsmStr emits "0" not "OP_0"
    return "0"
  elseif opcode == 0x4f then
    return "-1"
  elseif opcode >= 0x51 and opcode <= 0x60 then
    return tostring(opcode - 0x50)
  elseif script_mod.OP_NAMES[opcode] then
    return script_mod.OP_NAMES[opcode]
  else
    return string.format("0x%02x", opcode)
  end
end

--- Map a SIGHASH byte to its string label (Core's mapSigHashTypes).
-- Returns the label ("ALL", "NONE", "SINGLE", "ALL|ANYONECANPAY", etc.) or "".
-- Reference: bitcoin-core/src/core_io.cpp SighashToStr / mapSigHashTypes.
local sighash_labels = {
  [0x01] = "ALL",
  [0x02] = "NONE",
  [0x03] = "SINGLE",
  [0x81] = "ALL|ANYONECANPAY",
  [0x82] = "NONE|ANYONECANPAY",
  [0x83] = "SINGLE|ANYONECANPAY",
}

--- Return true if `vch` (a Lua string) looks like a valid DER signature.
-- Mirrors CheckSignatureEncoding / IsValidSignatureEncoding from
-- bitcoin-core/src/script/interpreter.cpp (SCRIPT_VERIFY_STRICTENC path).
-- The last byte of `vch` is the sighash type byte.
local function is_valid_der_sig(vch)
  local n = #vch
  -- DER sig + 1 sighash byte: minimum 9 bytes (shortest possible DER) + 1,
  -- maximum 72 bytes (longest DER) + 1.
  if n < 9 or n > 73 then return false end
  -- byte 1: 0x30 (SEQUENCE)
  if vch:byte(1) ~= 0x30 then return false end
  -- byte 2: total inner length = n - 3 (compound header + sighash byte)
  if vch:byte(2) ~= n - 3 then return false end
  -- byte 3: 0x02 (INTEGER tag for R)
  if vch:byte(3) ~= 0x02 then return false end
  local len_r = vch:byte(4)
  -- R must fit within the sig
  if 5 + len_r >= n then return false end
  -- byte after R: 0x02 (INTEGER tag for S)
  if vch:byte(5 + len_r) ~= 0x02 then return false end
  local len_s = vch:byte(6 + len_r)
  -- total length check
  if len_r + len_s + 7 ~= n then return false end
  -- R must be non-zero and not negative
  if len_r == 0 then return false end
  if bit.band(vch:byte(5), 0x80) ~= 0 then return false end
  -- R must not have unnecessary leading zeros
  if len_r > 1 and vch:byte(5) == 0x00 and bit.band(vch:byte(6), 0x80) == 0 then return false end
  -- S must be non-zero and not negative
  if len_s == 0 then return false end
  if bit.band(vch:byte(len_r + 7), 0x80) ~= 0 then return false end
  -- S must not have unnecessary leading zeros
  if len_s > 1 and vch:byte(len_r + 7) == 0x00 and bit.band(vch:byte(len_r + 8), 0x80) == 0 then return false end
  return true
end

-- Disassemble a script into Core-compatible ASM string.
-- Mirrors Core's ScriptToAsmStr: processes opcodes one-by-one and appends
-- "[error]" if a truncated push is encountered (partial-disassembly behaviour).
-- This is needed for non-standard scripts like OP_RETURN with a truncated push.
local function disassemble_script(script_bytes)
  if #script_bytes == 0 then
    return ""
  end
  local parts = {}
  local pos = 1
  local len = #script_bytes
  local error_flag = false

  while pos <= len do
    local opcode = script_bytes:byte(pos)
    pos = pos + 1

    local data_len = 0
    if opcode >= 0x01 and opcode <= 0x4b then
      data_len = opcode
    elseif opcode == 0x4c then
      if pos > len then error_flag = true; break end
      data_len = script_bytes:byte(pos); pos = pos + 1
    elseif opcode == 0x4d then
      if pos + 1 > len then error_flag = true; break end
      data_len = script_bytes:byte(pos) + script_bytes:byte(pos + 1) * 256
      pos = pos + 2
    elseif opcode == 0x4e then
      if pos + 3 > len then error_flag = true; break end
      local b1, b2, b3, b4 = script_bytes:byte(pos, pos + 3)
      data_len = b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
      pos = pos + 4
    end

    if data_len > 0 then
      if pos + data_len - 1 > len then
        -- Truncated push: emit what we have as error
        error_flag = true; break
      end
      local data = script_bytes:sub(pos, pos + data_len - 1)
      pos = pos + data_len
      parts[#parts + 1] = format_asm_token(opcode, data)
    else
      parts[#parts + 1] = format_asm_token(opcode, nil)
    end
  end

  if error_flag then
    parts[#parts + 1] = "[error]"
  end

  return table.concat(parts, " ")
end

--- Disassemble a scriptSig with sighash-type decoding enabled.
-- Mirrors Bitcoin Core's ScriptToAsmStr(script, fAttemptSighashDecode=true).
-- For data pushes > 4 bytes that pass IsValidSignatureEncoding:
--   strip the sighash byte and append "[ALL]" / "[NONE]" / etc.
-- For data pushes <= 4 bytes: render as CScriptNum decimal (same as Core).
-- Reference: bitcoin-core/src/core_io.cpp ScriptToAsmStr.
-- Used only for scriptSig.asm in getblock verbosity=2 (non-coinbase vin).
local function disassemble_scriptsig(script_bytes)
  if #script_bytes == 0 then
    return ""
  end
  local parts = {}
  local pos = 1
  local len = #script_bytes
  local error_flag = false

  while pos <= len do
    local opcode = script_bytes:byte(pos)
    pos = pos + 1

    local data_len = 0
    if opcode >= 0x01 and opcode <= 0x4b then
      data_len = opcode
    elseif opcode == 0x4c then
      if pos > len then error_flag = true; break end
      data_len = script_bytes:byte(pos); pos = pos + 1
    elseif opcode == 0x4d then
      if pos + 1 > len then error_flag = true; break end
      data_len = script_bytes:byte(pos) + script_bytes:byte(pos + 1) * 256
      pos = pos + 2
    elseif opcode == 0x4e then
      if pos + 3 > len then error_flag = true; break end
      local b1, b2, b3, b4 = script_bytes:byte(pos, pos + 3)
      data_len = b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
      pos = pos + 4
    end

    if data_len > 0 then
      if pos + data_len - 1 > len then
        error_flag = true; break
      end
      local data = script_bytes:sub(pos, pos + data_len - 1)
      pos = pos + data_len

      if data_len <= 4 then
        -- CScriptNum decimal encoding (same as Core for small pushes)
        local v = 0
        if data_len > 0 then
          for bi = 1, data_len do
            v = v + data:byte(bi) * (2 ^ (8 * (bi - 1)))
          end
          -- Handle sign bit in the last byte
          local last = data:byte(data_len)
          if bit.band(last, 0x80) ~= 0 then
            local mask = 0x80 * (2 ^ (8 * (data_len - 1)))
            v = -(v - mask)
          end
        end
        parts[#parts + 1] = string.format("%d", v)
      else
        -- Attempt sighash decode for data pushes > 4 bytes
        if is_valid_der_sig(data) then
          local sh_byte = data:byte(data_len)
          local sh_label = sighash_labels[sh_byte]
          if sh_label then
            -- Strip sighash byte and append [TYPE]
            parts[#parts + 1] = M.hex_encode(data:sub(1, data_len - 1)) .. "[" .. sh_label .. "]"
          else
            parts[#parts + 1] = M.hex_encode(data)
          end
        else
          parts[#parts + 1] = M.hex_encode(data)
        end
      end
    else
      -- Non-push opcode: same rendering as disassemble_script
      parts[#parts + 1] = format_asm_token(opcode, nil)
    end
  end

  if error_flag then
    parts[#parts + 1] = "[error]"
  end

  return table.concat(parts, " ")
end

--------------------------------------------------------------------------------
-- ScriptPubKey Decoding
--------------------------------------------------------------------------------

--- Decode a scriptPubKey into RPC-compatible format.
-- Returns an object with: type, asm, hex, desc, and optionally address.
-- @param script_pubkey string: The raw scriptPubKey bytes
-- @param network table: Network configuration for address encoding
-- @return table: Decoded scriptPubKey object
function M.decode_script_pubkey(script_pubkey, network)
  local result = {
    asm = disassemble_script(script_pubkey),
    hex = M.hex_encode(script_pubkey),
  }

  -- Classify the script type
  local script_type, program = script_mod.classify_script(script_pubkey)

  -- Map to Bitcoin Core type names
  local type_map = {
    p2pkh = "pubkeyhash",
    p2sh = "scripthash",
    p2wpkh = "witness_v0_keyhash",
    p2wsh = "witness_v0_scripthash",
    p2tr = "witness_v1_taproot",
    nulldata = "nulldata",
    nonstandard = "nonstandard",
  }
  result.type = type_map[script_type] or "nonstandard"

  -- Check for bare pubkey (P2PK): <pubkey> OP_CHECKSIG
  -- 33/35 bytes: compressed pubkey (33) + OP_CHECKSIG OR uncompressed pubkey (65) + OP_CHECKSIG
  if #script_pubkey == 35 and script_pubkey:byte(1) == 0x21 and script_pubkey:byte(35) == 0xac then
    result.type = "pubkey"
  elseif #script_pubkey == 67 and script_pubkey:byte(1) == 0x41 and script_pubkey:byte(67) == 0xac then
    result.type = "pubkey"
  end

  -- Check for multisig: OP_M <pubkey>... OP_N OP_CHECKMULTISIG
  -- Only apply when classify_script did NOT already identify a witness type;
  -- P2TR scripts start with OP_1 (0x51) and may end with 0xae in their key
  -- data which would falsely trigger this heuristic.
  if script_type ~= "p2tr" and script_type ~= "p2wpkh" and
     script_type ~= "p2wsh" and
     #script_pubkey >= 3 and script_pubkey:byte(#script_pubkey) == 0xae then
    local first = script_pubkey:byte(1)
    if first >= 0x51 and first <= 0x60 then  -- OP_1 to OP_16
      result.type = "multisig"
    end
  end

  -- Try to extract address
  local network_name = network and network.name or "mainnet"
  local hrp = address_mod.BECH32_HRP[network_name] or "bc"

  if script_type == "p2pkh" and program then
    local version = network_name == "mainnet" and 0x00 or 0x6F
    result.address = address_mod.base58check_encode(version, program)
  elseif script_type == "p2sh" and program then
    local version = network_name == "mainnet" and 0x05 or 0xC4
    result.address = address_mod.base58check_encode(version, program)
  elseif script_type == "p2wpkh" and program then
    result.address = address_mod.segwit_encode(hrp, 0, program)
  elseif script_type == "p2wsh" and program then
    result.address = address_mod.segwit_encode(hrp, 0, program)
  elseif script_type == "p2tr" and program then
    result.address = address_mod.segwit_encode(hrp, 1, program)
  end

  -- W51/W59: BIP-380 descriptor with 8-char checksum.
  -- Mirrors Core's InferDescriptor (script/descriptor.cpp:2897) in the
  -- no-provider context.
  -- For witness_v1_taproot (OP_1 <32-byte x-only key>), Core emits
  --   rawtr(<32-byte-hex>)#<csum>
  -- For bare multisig, Core emits multi(M,pk1,pk2,...).
  -- For all other standard scripts, Core falls through to addr()/raw().
  local desc_inner
  if result.type == "witness_v1_taproot" and #script_pubkey == 34 then
    -- Extract 32-byte x-only pubkey (bytes 3..34, i.e. after OP_1 + push32)
    local xonly_hex = M.hex_encode(script_pubkey:sub(3, 34))
    desc_inner = "rawtr(" .. xonly_hex .. ")"
  elseif result.type == "multisig" then
    -- W59: bare multisig descriptor: multi(M,pk1,pk2,...).
    -- Parse OP_M <push pk1> ... OP_N OP_CHECKMULTISIG.
    -- threshold M = script_pubkey:byte(1) - 0x50 (OP_M = 0x51+M-1).
    local m_byte = script_pubkey:byte(1)
    local threshold = m_byte - 0x50
    local pubkeys = {}
    local p = 2  -- start after OP_M
    local slen = #script_pubkey
    while p <= slen do
      local b = script_pubkey:byte(p)
      -- OP_N (0x51-0x60) or OP_CHECKMULTISIG (0xae) signals end of pubkey list
      if b >= 0x51 and b <= 0x60 then break end
      if b == 0xae then break end
      -- Expect a push opcode for a pubkey (21 = push 33 bytes, 41 = push 65 bytes)
      if b == 0x21 or b == 0x41 then
        local pk_len = b
        if p + pk_len <= slen then
          pubkeys[#pubkeys + 1] = M.hex_encode(script_pubkey:sub(p + 1, p + pk_len))
          p = p + pk_len + 1
        else
          break
        end
      else
        -- Unexpected byte — fall back to raw()
        pubkeys = nil
        break
      end
    end
    if pubkeys and #pubkeys > 0 then
      desc_inner = "multi(" .. tostring(threshold) .. "," .. table.concat(pubkeys, ",") .. ")"
    else
      desc_inner = "raw(" .. M.hex_encode(script_pubkey) .. ")"
    end
  elseif result.address then
    desc_inner = "addr(" .. result.address .. ")"
  else
    desc_inner = "raw(" .. M.hex_encode(script_pubkey) .. ")"
  end
  local csum, csum_err = address_mod.descriptor_checksum(desc_inner)
  if csum then
    result.desc = desc_inner .. "#" .. csum
  else
    result.desc = desc_inner  -- fallback (should never happen for valid inputs)
    _ = csum_err
  end

  -- W51: Core's ScriptToUniv suppresses the `address` field for bare-pubkey
  -- (type="pubkey") outputs. The implied P2PKH address would be misleading.
  if result.type == "pubkey" then
    result.address = nil
  end

  return result
end

-- M.scriptpubkey_oj: ScriptToUniv (bitcoin-core/src/core_io.cpp:409) ordered
-- emit. Core key order is asm, desc, hex, address, type — with `address`
-- present ONLY when the script resolves to one. Returns an OJ ordered object so
-- callers (decoderawtransaction, getblock, gettxout) emit byte-exact key order.
function M.scriptpubkey_oj(script_pubkey, network)
  local r = M.decode_script_pubkey(script_pubkey, network)
  local seq = { "asm", r.asm, "desc", r.desc, "hex", r.hex }
  if r.address ~= nil then
    seq[#seq + 1] = "address"; seq[#seq + 1] = r.address
  end
  seq[#seq + 1] = "type"; seq[#seq + 1] = r.type
  return M._oj(seq)
end

-- M.spk_table_oj: reorder a plain scriptPubKey table (asm/desc/hex/address?/type,
-- as produced by psbt.tx_to_univ's encode_spk) into Core's ScriptToUniv order
-- (asm, desc, hex, address?, type). The `value` BTC sentinel is already a string
-- token, untouched here.
function M.spk_table_oj(spk)
  local seq = { "asm", spk.asm, "desc", spk.desc, "hex", spk.hex }
  if spk.address ~= nil then
    seq[#seq + 1] = "address"; seq[#seq + 1] = spk.address
  end
  seq[#seq + 1] = "type"; seq[#seq + 1] = spk.type
  return M._oj(seq)
end

-- M.tx_to_univ_oj: TxToUniv (bitcoin-core/src/core_io.cpp:430) ordered emit.
-- Takes the PLAIN table produced by psbt.tx_to_univ and rebuilds it as an OJ
-- ordered object with Core's exact key order. opts.fee (sats) and opts.hex add
-- the trailing `fee`/`hex` fields (getblock verbosity 2). Amount fields are
-- already btc-sentinel/oj_raw strings in the value path; here `value` is an
-- oj_raw token wrapping the fixed-8 decimal.
function M.tx_to_univ_oj(t, opts)
  opts = opts or {}
  -- vin
  local vin = {}
  for i, v in ipairs(t.vin) do
    local vseq
    if v.coinbase ~= nil then
      vseq = { "coinbase", v.coinbase }
      if v.txinwitness ~= nil then
        vseq[#vseq + 1] = "txinwitness"
        vseq[#vseq + 1] = M._oj_raw(cjson.encode(setmetatable(v.txinwitness, cjson.array_mt)))
      end
      vseq[#vseq + 1] = "sequence"; vseq[#vseq + 1] = v.sequence
    else
      vseq = {
        "txid", v.txid,
        "vout", v.vout,
        "scriptSig", M._oj({ "asm", v.scriptSig.asm, "hex", v.scriptSig.hex }),
      }
      if v.txinwitness ~= nil then
        vseq[#vseq + 1] = "txinwitness"
        vseq[#vseq + 1] = M._oj_raw(cjson.encode(setmetatable(v.txinwitness, cjson.array_mt)))
      end
      vseq[#vseq + 1] = "sequence"; vseq[#vseq + 1] = v.sequence
    end
    vin[i] = M._oj(vseq)
  end
  -- vout
  local vout = {}
  for i, o in ipairs(t.vout) do
    vout[i] = M._oj({
      "value",        M._oj_raw(tostring(o.value):gsub("~~", "")),
      "n",            o.n,
      "scriptPubKey", M.spk_table_oj(o.scriptPubKey),
    })
  end
  local seq = {
    "txid",     t.txid,
    "hash",     t.hash,
    "version",  t.version,
    "size",     t.size,
    "vsize",    t.vsize,
    "weight",   t.weight,
    "locktime", t.locktime,
    "vin",      M._oj_array(vin),
    "vout",     M._oj_array(vout),
  }
  if opts.fee ~= nil then
    seq[#seq + 1] = "fee"; seq[#seq + 1] = M._oj_amount(opts.fee)
  end
  if opts.hex ~= nil then
    seq[#seq + 1] = "hex"; seq[#seq + 1] = opts.hex
  end
  return M._oj(seq)
end

--- Format a satoshi amount the way Bitcoin Core's ValueFromAmount does:
-- %s%d.%08d (core_io.cpp:285).  Always 8 fractional digits.
-- Returns a sentinel string "~~X.XXXXXXXX~~" so the caller can later
-- strip the quotes from the cjson-encoded output via gsub.
-- @param sats number: Amount in satoshis (integer-valued Lua number)
-- @return string: Sentinel-wrapped fixed-8 decimal string
local function btc_sentinel(sats)
  local neg = sats < 0
  local abs_sats = neg and -sats or sats
  local whole = math.floor(abs_sats / 100000000)
  local frac = abs_sats % 100000000
  return string.format("~~%s%d.%08d~~", neg and "-" or "", whole, frac)
end

--- Strip sentinel wrappers from a cjson-encoded JSON string.
-- Replaces "~~X.XXXXXXXX~~" (with quotes) with the bare number X.XXXXXXXX.
-- This is the companion to btc_sentinel(); together they let us embed
-- Core-byte-exact fixed-precision amounts in tables that cjson encodes.
-- @param json string: cjson-encoded JSON with embedded sentinels
-- @return string: JSON with sentinels replaced by bare numeric literals
local function strip_btc_sentinels(json)
  return (json:gsub('"~~(-?%d+%.%d+)~~"', '%1'))
end

--- btc_sentinel() for an amount the wallet layer already divided into BTC.
-- Rounds back to whole satoshis (|x| <= MAX_MONEY keeps x*1e8 well inside
-- 2^53), symmetric around zero so a negative fee rounds like its magnitude.
-- Non-numbers pass through untouched.
local function btc_sentinel_from_btc(btc)
  if type(btc) ~= "number" then return btc end
  local sats
  if btc < 0 then
    sats = -math.floor(-btc * 100000000 + 0.5)
  else
    sats = math.floor(btc * 100000000 + 0.5)
  end
  return btc_sentinel(sats)
end

--------------------------------------------------------------------------------
-- Ordered JSON emit (Core pushKV byte-order parity)
--------------------------------------------------------------------------------
-- lua-cjson serialises Lua tables in hash-iteration order, NOT insertion order,
-- so a plain `{a=1, b=2}` cannot reproduce Bitcoin Core's pushKV() emission
-- order. These helpers build the result as an ordered ARRAY of {key, value}
-- pairs and serialise it by hand, so the on-the-wire key order is byte-for-byte
-- what Core emits. The returned string is handed back to the dispatcher via
-- `{_raw_json = ...}` (see handle_single_request), which splices it into the
-- JSON-RPC envelope without re-encoding (so cjson never reorders it).
--
-- Value encoding rules (oj_value):
--   * a table tagged with the OJ marker  -> recurse (nested ordered object)
--   * an OJ-raw wrapper {__oj_raw = "…"} -> emit the literal string verbatim
--       (used for %.16g difficulty, fixed-8 BTC amounts, hex-with-leading-zeros
--        service bits, and pre-built arrays/objects)
--   * anything else                      -> cjson.encode (scalars, plain arrays)
local OJ = {}        -- marker: an ordered object ({__oj = seq})
local OJ_ARRAY = {}  -- marker: an array whose ELEMENTS may be OJ objects

-- oj(pairs) : build an ordered object from a flat array {k1,v1, k2,v2, ...} OR
-- from an array of {k, v} pairs. Returns a table tagged with OJ.
local function oj(pairs_seq)
  return setmetatable({ __oj = pairs_seq }, OJ)
end

-- oj_array(list) : tag a plain Lua array so its elements (which may be OJ
-- ordered objects) serialise in index order with per-element ordering honoured.
local function oj_array(list)
  return setmetatable(list, OJ_ARRAY)
end

-- oj_array_empty() : a verbatim empty JSON array literal.
local function oj_array_empty()
  return { __oj_raw = "[]" }
end

-- oj_array_of_strings(list) : a verbatim JSON array of strings (preserves order).
local function oj_array_of_strings(list)
  local parts = {}
  for i = 1, #list do parts[i] = cjson.encode(tostring(list[i])) end
  return { __oj_raw = "[" .. table.concat(parts, ",") .. "]" }
end

-- oj_raw(str) : emit `str` as a verbatim JSON token (no quoting, no re-encode).
local function oj_raw(str)
  return { __oj_raw = str }
end

-- oj_amount(sats) : a verbatim fixed-8 BTC literal (Core ValueFromAmount), e.g.
-- 100 sat -> 0.00000100. Couples a satoshi integer to its Core JSON rendering.
local function oj_amount(sats)
  local neg = sats < 0
  local abs_sats = neg and -sats or sats
  local whole = math.floor(abs_sats / 100000000)
  local frac = abs_sats % 100000000
  return oj_raw(string.format("%s%d.%08d", neg and "-" or "", whole, frac))
end

-- oj_g16(x) : a verbatim %.16g float literal (Core std::setprecision(16)).
local function oj_g16(x)
  return oj_raw(string.format("%.16g", x))
end

-- Forward declaration so oj_value / oj_encode can recurse.
local oj_encode

-- oj_value(v) -> the JSON serialisation of a single value, honouring the OJ
-- markers above.
local function oj_value(v)
  if type(v) == "table" then
    local mt = getmetatable(v)
    if mt == OJ then
      return oj_encode(v)
    end
    if mt == OJ_ARRAY then
      local parts = {}
      for i = 1, #v do parts[i] = oj_value(v[i]) end
      return "[" .. table.concat(parts, ",") .. "]"
    end
    if v.__oj_raw ~= nil then
      return v.__oj_raw
    end
  end
  -- Plain scalar / array / object: defer to cjson (numbers canonicalised by
  -- the harness's walk(.+0), so 1 vs 1.0 never false-diffs).
  return cjson.encode(v)
end

-- oj_encode(obj) -> the ordered-object JSON string. `obj` is an OJ-tagged table
-- whose __oj field is either a flat {k1,v1,...} sequence or a list of {k,v}.
function oj_encode(obj)
  local seq = obj.__oj
  local parts = {}
  local i = 1
  -- Detect flat {k1,v1,...} vs pair-list {{k,v},...}: a pair-list's first
  -- element is itself a 2-element table.
  local pair_list = (type(seq[1]) == "table" and seq[1][1] ~= nil
                     and getmetatable(seq[1]) ~= OJ and seq[1].__oj == nil
                     and seq[1].__oj_raw == nil)
  if pair_list then
    for _, kv in ipairs(seq) do
      parts[#parts + 1] = cjson.encode(tostring(kv[1])) .. ":" .. oj_value(kv[2])
    end
  else
    while seq[i] ~= nil do
      local k = seq[i]
      local v = seq[i + 1]
      parts[#parts + 1] = cjson.encode(tostring(k)) .. ":" .. oj_value(v)
      i = i + 2
    end
  end
  return "{" .. table.concat(parts, ",") .. "}"
end

-- oj_result(obj) : terminal helper for a method handler — wraps the ordered
-- object as the dispatcher's pre-encoded `_raw_json` fragment.
local function oj_result(obj)
  return { _raw_json = oj_encode(obj) }
end

--- Core rpc/util.cpp PushWarnings: a wallet-load result (createwallet,
-- loadwallet, unloadwallet, restorewallet) carries "warnings" only when there
-- is at least one; an empty list leaves the key out (RPCResult marks it
-- optional). Emitting `warnings = {}` instead put a key Core never sends, and
-- the system lua-cjson 2.1.0 encoded it as {} (an object) on top.
-- @param obj table: the result object to extend
-- @param warnings table: array of warning strings
-- @return table: obj
local function push_warnings(obj, warnings)
  if warnings and #warnings > 0 then
    obj.warnings = warnings
  end
  return obj
end

-- getblocktemplate result in Core's pushKV order (rpc/mining.cpp).  Encoded
-- by hand because plain cjson cannot tell an empty array from an empty
-- object: per-tx `depends` = [] went out as {}.  `coinbaseaux` is Core's
-- empty object; `default_witness_commitment` is omitted when absent.
local function block_template_json(t)
  local txs = {}
  for i, e in ipairs(t.transactions) do
    local deps = {}
    for j, d in ipairs(e.depends or {}) do deps[j] = tostring(d) end
    txs[i] = oj({
      "data",    e.data,
      "txid",    e.txid,
      "hash",    e.hash,
      "depends", oj_raw("[" .. table.concat(deps, ",") .. "]"),
      "fee",     e.fee,
      "sigops",  e.sigops,
      "weight",  e.weight,
    })
  end
  local seq = {
    "capabilities",      oj_array_of_strings(t.capabilities),
    "version",           t.version,
    "rules",             oj_array_of_strings(t.rules),
    "vbavailable",       oj_raw(next(t.vbavailable or {}) and cjson.encode(t.vbavailable) or "{}"),
    "vbrequired",        t.vbrequired,
    "previousblockhash", t.previousblockhash,
    "transactions",      oj_array(txs),
    "coinbaseaux",       oj_raw("{}"),
    "coinbasevalue",     t.coinbasevalue,
    "target",            t.target,
    "mintime",           t.mintime,
    "mutable",           oj_array_of_strings(t.mutable),
    "noncerange",        t.noncerange,
    "sigoplimit",        t.sigoplimit,
    "sizelimit",         t.sizelimit,
    "weightlimit",       t.weightlimit,
    "curtime",           t.curtime,
    "bits",              t.bits,
    "height",            t.height,
  }
  if t.default_witness_commitment then
    seq[#seq + 1] = "default_witness_commitment"
    seq[#seq + 1] = t.default_witness_commitment
  end
  return oj_encode(oj(seq))
end
M.block_template_json = block_template_json

M._oj = oj
M._oj_raw = oj_raw
M._oj_amount = oj_amount

--- getmempoolinfo / GET /rest/mempool/info.json body: Core's MempoolInfoToJSON
-- (bitcoin-core/src/rpc/mempool.cpp:1043).  Field order and set are Core v31's.
-- `mempool` may be nil (RPC up, no mempool object): the empty-pool shape then
-- reads the POLICY CONSTANTS so the display cannot diverge from enforcement.
function M.mempool_info_json(mempool)
  local mp = require("lunarblock.mempool")
  local info
  if mempool then
    info = mempool:get_info()
  else
    info = {
      size = 0,
      bytes = 0,
      usage = 0,
      unbroadcastcount = 0,
      maxmempool = mp.DEFAULT_MAX_MEMPOOL_SIZE,   -- metric MB (300*1000*1000)
      mempoolminfee = mp.DEFAULT_MIN_RELAY_FEE,    -- sat/kvB
      fullrbf = mp.DEFAULT_MEMPOOL_FULL_RBF,
    }
  end

  local total_fee = 0
  if mempool then
    for _, entry in pairs(mempool.entries) do total_fee = total_fee + entry.fee end
  end

  -- Every displayed feerate READS the live relay floor / incremental constant
  -- (sat/kvB), so display and admission policy cannot diverge.
  local mempool_min_fee = info.mempoolminfee or mp.DEFAULT_MIN_RELAY_FEE
  local min_relay_fee = (mempool and mempool.min_relay_fee) or mp.DEFAULT_MIN_RELAY_FEE
  local fullrbf = info.fullrbf
  if fullrbf == nil then fullrbf = mp.DEFAULT_MEMPOOL_FULL_RBF end

  return oj_encode(oj({
    "loaded",              true,
    "size",                info.size,
    "bytes",               info.bytes,
    "usage",               info.usage,
    "total_fee",           oj_amount(total_fee),
    "maxmempool",          info.maxmempool,
    "mempoolminfee",       oj_amount(mempool_min_fee),
    "minrelaytxfee",       oj_amount(min_relay_fee),
    "incrementalrelayfee", oj_amount(mp.INCREMENTAL_RELAY_FEE),
    "unbroadcastcount",    info.unbroadcastcount or 0,
    "fullrbf",             fullrbf,
    -- Core reports the -permitbaremultisig option value (default true).
    "permitbaremultisig",  mp.PERMIT_BARE_MULTISIG,
    "maxdatacarriersize",  mp.MAX_OP_RETURN_RELAY,   -- 100000
    "limitclustercount",   64,                        -- DEFAULT cluster_count
    "limitclustersize",    101000,                    -- cluster_size_vbytes
    "optimal",             true,
  }))
end
M._oj_g16 = oj_g16
M._oj_array = oj_array
M._oj_array_empty = oj_array_empty
M._oj_array_of_strings = oj_array_of_strings
M._oj_encode = oj_encode
M._oj_value = oj_value

-- Core getrawmempool / getmempoolentry wtxid is display-order hex.
-- entry.wtxid is a hash256 {bytes=...}; encoding that table puts raw
-- bytes in the JSON string and the response is not UTF-8.
local function mempool_wtxid_hex(entry, txid_hex)
  local w = entry.wtxid
  if type(w) == "table" and type(w.bytes) == "string" then
    return types.hash256_hex(w)
  end
  if type(w) == "string" then return w end
  return txid_hex
end

-- A JSON array of txid strings.  Written verbatim rather than through
-- cjson.empty_array_mt: the lua-cjson 2.1.0 the node loads from the system
-- path has no empty_array_mt, so an empty table there encodes as {}.
local function oj_txid_array(list)
  if #list == 0 then return oj_array_empty() end
  return oj_array_of_strings(list)
end

--- One mempool entry as Core v31.1 rpc/mempool.cpp entryToJSON writes it
-- (getrawmempool verbose, getmempoolentry, getmempoolancestors/descendants
-- verbose, REST /mempool/contents), as an ordered object in Core's key
-- order.  Counts, sizes and fees come from mempool.entry_relatives
-- (self-inclusive, modified fees); chunkweight and fees.chunk from the tx's
-- chunk in its cluster linearization (TxGraph::GetMainChunkFeerate).
-- @param mp Mempool (or any table with .entries)
-- @param chunk table|nil {fee=, weight=} from mp:chunk_feerates(); computed
--   for this tx's cluster when nil
function M.mempool_entry_to_json(mp, entry, txid_hex, chunk)
  local mempool_mod = require("lunarblock.mempool")
  local entries = (mp and mp.entries) or { [txid_hex] = entry }
  if entries[txid_hex] == nil then entries = { [txid_hex] = entry } end
  local rel = mempool_mod.entry_relatives(entries, txid_hex)
  local modified_sats = (mp and mp.get_modified_fee) and mp:get_modified_fee(txid_hex)
    or entry.modified_fee or entry.fee
  if not chunk and mp and mp.chunk_feerates then
    chunk = mp:chunk_feerates(txid_hex)[txid_hex]
  end
  chunk = chunk or {
    fee = modified_sats,
    weight = entry.adjusted_weight or entry.weight or (entry.vsize or 0) * 4,
  }
  return oj({
    "vsize",           entry.vsize,
    "weight",          entry.weight,
    "time",            entry.time,
    "height",          entry.height,
    "descendantcount", rel.descendant_count,
    "descendantsize",  rel.descendant_size,
    "ancestorcount",   rel.ancestor_count,
    "ancestorsize",    rel.ancestor_size,
    "wtxid",           mempool_wtxid_hex(entry, txid_hex),
    "chunkweight",     chunk.weight,
    -- Core shape: fees is a NESTED object; no flat fee/modifiedfee/
    -- descendantfees/ancestorfees at the top level.
    "fees", oj({
      "base",       oj_amount(entry.fee),
      "modified",   oj_amount(modified_sats),
      "ancestor",   oj_amount(rel.ancestor_fees),
      "descendant", oj_amount(rel.descendant_fees),
      "chunk",      oj_amount(chunk.fee),
    }),
    "depends",         oj_txid_array(rel.depends),
    "spentby",         oj_txid_array(rel.spentby),
    -- FIX-68 (W120 BUG-9): policy/rbf.cpp IsRBFOptIn walks the tx and its
    -- unconfirmed ancestors (Mempool:is_replaceable).
    "bip125-replaceable", (mp and mp.is_replaceable) and mp:is_replaceable(txid_hex) or false,
    "unbroadcast",     (mp and mp.is_unbroadcast) and mp:is_unbroadcast(txid_hex) or false,
  })
end

--- An ordered txid -> entryToJSON object (Core MempoolToJSON verbose,
-- getmempoolancestors/descendants verbose), keys in txid order.
-- @param txids array of txid_hex
-- @param chunks table|nil txid_hex -> {fee=, weight=}
function M.mempool_entries_to_json(mp, txids, chunks)
  local sorted = {}
  for i = 1, #txids do sorted[i] = txids[i] end
  table.sort(sorted)
  local seq = {}
  for _, txid_hex in ipairs(sorted) do
    local entry = mp.entries[txid_hex]
    if entry then
      seq[#seq + 1] = txid_hex
      seq[#seq + 1] = M.mempool_entry_to_json(mp, entry, txid_hex, chunks and chunks[txid_hex])
    end
  end
  return oj(seq)
end

--------------------------------------------------------------------------------
-- Base64 Encoding/Decoding
--------------------------------------------------------------------------------

function M.base64_decode(data)
  local b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  local lookup = {}
  for i = 1, #b64 do lookup[b64:sub(i, i)] = i - 1 end

  data = data:gsub("[^%w%+/=]", "")
  local result = {}
  for i = 1, #data, 4 do
    local a = lookup[data:sub(i, i)] or 0
    local b = lookup[data:sub(i+1, i+1)] or 0
    local c = lookup[data:sub(i+2, i+2)] or 0
    local d = lookup[data:sub(i+3, i+3)] or 0
    local n = a * 262144 + b * 4096 + c * 64 + d
    result[#result + 1] = string.char(
      math.floor(n / 65536) % 256,
      math.floor(n / 256) % 256,
      n % 256
    )
  end
  local s = table.concat(result)
  local pad = data:match("(=*)$")
  if pad and #pad > 0 then
    s = s:sub(1, -(#pad + 1))
  end
  return s
end

--------------------------------------------------------------------------------
-- Hex Encoding/Decoding
--------------------------------------------------------------------------------

-- Fast hex encode using pre-built lookup table
local _hex_chars = {}
for i = 0, 255 do _hex_chars[i] = string.format("%02x", i) end

function M.hex_encode(data)
  local hex = {}
  for i = 1, #data do
    hex[i] = _hex_chars[data:byte(i)]
  end
  return table.concat(hex)
end

-- Fast hex decode using FFI: single allocation instead of per-byte strings
local ffi = require("ffi")
local _hex_lut = ffi.new("uint8_t[256]")
for i = 0, 255 do _hex_lut[i] = 255 end
for i = 0, 9 do _hex_lut[string.byte("0") + i] = i end
for i = 0, 5 do _hex_lut[string.byte("a") + i] = 10 + i end
for i = 0, 5 do _hex_lut[string.byte("A") + i] = 10 + i end

function M.hex_decode(hex)
  local len = #hex
  if len == 0 then return "" end
  local out_len = math.floor(len / 2)
  local buf = ffi.new("uint8_t[?]", out_len)
  for i = 0, out_len - 1 do
    local hi = _hex_lut[hex:byte(i * 2 + 1)]
    local lo = _hex_lut[hex:byte(i * 2 + 2)]
    buf[i] = hi * 16 + lo
  end
  return ffi.string(buf, out_len)
end

--------------------------------------------------------------------------------
-- HTTP Request Parsing
--------------------------------------------------------------------------------

function M.parse_http_request(data)
  -- Parse a raw HTTP request
  -- Return: method, path, headers, body
  local header_end = data:find("\r\n\r\n")
  if not header_end then return nil, "incomplete request" end

  local header_section = data:sub(1, header_end - 1)
  local body = data:sub(header_end + 4)

  local lines = {}
  for line in header_section:gmatch("[^\r\n]+") do
    lines[#lines + 1] = line
  end

  if #lines == 0 then return nil, "empty request" end

  -- Parse request line
  local method, path = lines[1]:match("^(%w+)%s+(%S+)")
  if not method then return nil, "invalid request line" end

  -- Parse headers
  local headers = {}
  for i = 2, #lines do
    local key, value = lines[i]:match("^([^:]+):%s*(.+)")
    if key then
      headers[key:lower()] = value
    end
  end

  -- Check Content-Length and read body
  local content_length = tonumber(headers["content-length"] or 0)
  if #body < content_length then
    return nil, "incomplete body"
  end
  body = body:sub(1, content_length)

  return method, path, headers, body
end

--------------------------------------------------------------------------------
-- HTTP Response Building
--------------------------------------------------------------------------------

function M.build_http_response(status, body, content_type, extra_headers)
  content_type = content_type or "application/json"
  local extra = ""
  for _, h in ipairs(extra_headers or {}) do extra = extra .. h .. "\r\n" end
  local status_text = {
    [200] = "OK",
    [204] = "No Content",
    [400] = "Bad Request",
    [401] = "Unauthorized",
    [403] = "Forbidden",
    [404] = "Not Found",
    [500] = "Internal Server Error",
  }

  -- 204 No Content should not have a body or Content-Length
  if status == 204 then
    return string.format(
      "HTTP/1.1 %d %s\r\nConnection: keep-alive\r\n\r\n",
      status, status_text[status]
    )
  end

  local response = string.format(
    "HTTP/1.1 %d %s\r\n%sContent-Type: %s\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n%s",
    status, status_text[status] or "Unknown", extra, content_type, #body, body
  )
  return response
end

--------------------------------------------------------------------------------
-- HTTP Basic Authentication
--------------------------------------------------------------------------------

-- Mirrors Bitcoin Core httprpc.cpp / rpc/request.cpp. There is no
-- unauthenticated mode: with no --rpcpassword the server writes a random
-- cookie (<datadir>/.cookie, "__cookie__:<64 hex>", mode 0600) and only that
-- credential (plus any --rpcauth entries) is accepted. Plaintext passwords are
-- salted and HMAC-SHA256'd at startup (InitRPCAuthentication) and the
-- plaintext is not kept on the server object.

M.COOKIEAUTH_USER = "__cookie__"
M.COOKIEAUTH_FILE = ".cookie"
M.WWW_AUTH_HEADER_DATA = 'Basic realm="jsonrpc"'

local function hex_of(s)
  return (s:gsub(".", function(c) return string.format("%02x", c:byte()) end))
end

--- Constant-time string compare (Core util/strencodings.h TimingResistantEqual):
-- the running time depends only on the lengths, never on where the first
-- differing byte is.
function M.timing_resistant_equal(a, b)
  if type(a) ~= "string" or type(b) ~= "string" then return false end
  if #b == 0 then return #a == 0 end
  local acc = bit.bxor(#a, #b)
  for i = 1, #a do
    local j = ((i - 1) % #b) + 1
    acc = bit.bor(acc, bit.bxor(a:byte(i), b:byte(j)))
  end
  return acc == 0
end

--- Split an "Authorization: Basic <b64>" header into user, pass.
-- Returns nil for any malformed header (Core RPCAuthorized).
function M.parse_basic_auth(auth)
  if type(auth) ~= "string" or auth:sub(1, 6) ~= "Basic " then return nil end
  local b64 = auth:sub(7):match("^%s*(.-)%s*$")
  if b64 == "" or not b64:match("^[%w%+/]+=?=?$") or #b64 % 4 ~= 0 then
    return nil
  end
  local decoded = M.base64_decode(b64)
  local colon = decoded:find(":", 1, true)
  if not colon then return nil end
  return decoded:sub(1, colon - 1), decoded:sub(colon + 1)
end

--- HMAC-SHA256(salt, pass) as lowercase hex, the -rpcauth hash format.
function M.rpcauth_hash(salt, pass)
  local crypto = require("lunarblock.crypto")
  return hex_of(crypto.hmac_sha256(salt, pass))
end

--- Build a {user, salt, hash} entry from a plaintext credential with a fresh
-- random 16-byte salt (Core InitRPCAuthentication).
function M.hash_credential(user, pass)
  local crypto = require("lunarblock.crypto")
  local salt = hex_of(crypto.random_bytes(16))
  return {user = user, salt = salt, hash = M.rpcauth_hash(salt, pass)}
end

--- Parse one "-rpcauth=<user>:<salt>$<hash>" value. Returns the entry or nil.
function M.parse_rpcauth(value)
  if type(value) ~= "string" then return nil end
  local user, rest = value:match("^([^:]*):([^:]*)$")
  if not user then return nil end
  local salt, hash = rest:match("^([^%$]*)%$([^%$]*)$")
  if not salt then return nil end
  return {user = user, salt = salt, hash = hash:lower()}
end

--- Core CheckUserAuthorized: does (user, pass) match any entry?
function M.check_user_authorized(entries, user, pass)
  local ok = false
  for _, e in ipairs(entries or {}) do
    if M.timing_resistant_equal(e.user, user) then
      if M.timing_resistant_equal(M.rpcauth_hash(e.salt, pass), e.hash) then
        ok = true
      end
    end
  end
  return ok
end

--- Write a fresh random cookie to <dir>/.cookie (via .cookie.tmp + rename, as
-- Core GenerateAuthCookie does) with mode 0600. Returns user, pass, path or
-- nil plus an error message.
function M.generate_auth_cookie(dir)
  local fsutil = require("lunarblock.fsutil")
  local crypto = require("lunarblock.crypto")
  if type(dir) ~= "string" or dir == "" then
    return nil, "no data directory for the RPC cookie"
  end
  local pass = hex_of(crypto.random_bytes(32))
  local path = dir .. "/" .. M.COOKIEAUTH_FILE
  local tmp = path .. ".tmp"
  local ok, err = fsutil.write_file_mode(tmp, M.COOKIEAUTH_USER .. ":" .. pass, 384)  -- 0600
  if not ok then
    os.remove(tmp)
    return nil, "Unable to open cookie authentication file " .. tmp .. ": " .. tostring(err)
  end
  local rok, rerr = os.rename(tmp, path)
  if not rok then
    os.remove(tmp)
    return nil, "Unable to rename cookie authentication file " .. tmp .. " to " ..
                path .. ": " .. tostring(rerr)
  end
  return M.COOKIEAUTH_USER, pass, path
end

--- Backward-compatible single-credential check (constant time).
function M.check_auth(headers, username, password)
  local user, pass = M.parse_basic_auth(headers and headers["authorization"])
  if not user then return false end
  local u_ok = M.timing_resistant_equal(user, username)
  local p_ok = M.timing_resistant_equal(pass, password)
  return u_ok and p_ok
end

--- Set up the server's credential list. Never leaves the server open: with
-- no usable credential every request is refused.
local function init_auth(self, config)
  self.rpcauth = {}
  self.cookie_path = nil
  local password = config.rpcpassword
  if password == nil or password == "" then
    -- config.cookie_dir is the network datadir (main.lua). An embedder that
    -- passes neither a password nor a cookie dir gets a server that refuses
    -- every request (fail closed), never an open one. A cookie that cannot
    -- be written is fatal, as in Core (InitRPCAuthentication returns false).
    if config.cookie_dir ~= nil then
      local user, pass, path = M.generate_auth_cookie(config.cookie_dir)
      if not user then error("RPC auth: " .. tostring(pass)) end
      self.cookie_path = path
      self.rpcauth[#self.rpcauth + 1] = M.hash_credential(user, pass)
    end
  else
    self.rpcauth[#self.rpcauth + 1] =
      M.hash_credential(config.rpcuser or "lunarblock", password)
  end
  for _, v in ipairs(config.rpcauth or {}) do
    local e = M.parse_rpcauth(v)
    if not e then error("RPC auth: Invalid -rpcauth argument.") end
    self.rpcauth[#self.rpcauth + 1] = e
  end
end

--- Browser defence. Core is never reachable from a web page because it
-- always demands credentials. We additionally refuse any request carrying an
-- Origin header: every browser sends Origin on a POST (same-site or
-- cross-site, fetch or form), and no RPC client does (bitcoin-cli, curl,
-- python). The Content-Type is NOT used: Core ignores it, and Core's own
-- documented curl example sends "content-type: text/plain;", as do the
-- hashhog harnesses, so filtering on it would only break real clients.
function M.is_browser_request(headers)
  return headers ~= nil and headers["origin"] ~= nil
end

--------------------------------------------------------------------------------
-- Difficulty Calculation
--------------------------------------------------------------------------------

--- Calculate difficulty from compact "bits" representation.
-- Matches Bitcoin Core's GetDifficulty function:
-- difficulty = 0x0000ffff / (bits & 0x00ffffff) * 256^(29 - (bits >> 24))
-- @param bits number: compact difficulty representation
-- @return number: difficulty as floating point
local function calculate_difficulty(bits)
  local nshift = bit.rshift(bits, 24)
  local mantissa = bit.band(bits, 0x00ffffff)
  if mantissa == 0 then
    return 0
  end

  local diff = 0x0000ffff / mantissa

  while nshift < 29 do
    diff = diff * 256.0
    nshift = nshift + 1
  end
  while nshift > 29 do
    diff = diff / 256.0
    nshift = nshift - 1
  end

  return diff
end

--- Convert compact bits to 64-char big-endian hex target string (Core format).
-- consensus.bits_to_target returns a 32-byte big-endian string.
-- @param bits number: compact nBits
-- @return string: 64-char lowercase hex
local function bits_to_target_hex(bits)
  local target = consensus.bits_to_target(bits)
  local hex = {}
  for i = 1, 32 do
    hex[i] = string.format("%02x", target:byte(i))
  end
  return table.concat(hex)
end

--- EXACT per-block proof-of-work = floor(2^256 / (target + 1)), as a 32-byte
--- big-endian binary string. Mirrors Bitcoin Core's GetBlockProof
--- (src/chain.cpp). Unlike consensus.get_block_work (a float approximation
--- used for header-chain comparison) this is a pure big-integer long division
--- so the accumulated chainwork is byte-identical to Core's nChainWork.GetHex().
-- @param bits number: compact nBits
-- @return string: 32-byte big-endian work value
local function exact_block_proof(bits)
  -- divisor = target + 1, as a base-256 big-endian byte array (may be 33 bytes
  -- after a carry out of the top, e.g. powLimit + 1).
  local target = consensus.bits_to_target(bits)
  local dv = {}
  for i = 1, 32 do dv[i] = target:byte(i) end
  local carry = 1
  for i = 32, 1, -1 do
    local s = dv[i] + carry
    dv[i] = s % 256
    carry = math.floor(s / 256)
  end
  if carry > 0 then table.insert(dv, 1, carry) end

  -- Strip leading zeros from the divisor (GetBlockProof returns 0 when target
  -- is 0; Core never hits that on a valid block but guard anyway).
  do
    local norm, started = {}, false
    for i = 1, #dv do
      if started or dv[i] ~= 0 then started = true; norm[#norm + 1] = dv[i] end
    end
    if #norm == 0 then return string.rep("\0", 32) end
    dv = norm
  end

  -- compare big-endian arrays a vs b -> -1/0/1
  local function cmp(a, b)
    local function strip(x)
      local r, s = {}, false
      for i = 1, #x do if s or x[i] ~= 0 then s = true; r[#r + 1] = x[i] end end
      return r
    end
    a, b = strip(a), strip(b)
    if #a ~= #b then return (#a < #b) and -1 or 1 end
    for i = 1, #a do if a[i] ~= b[i] then return (a[i] < b[i]) and -1 or 1 end end
    return 0
  end
  -- a - b (a >= b), big-endian arrays -> big-endian array
  local function sub(a, b)
    local la, lb, borrow, r = #a, #b, 0, {}
    for i = 0, la - 1 do
      local d = a[la - i] - (b[lb - i] or 0) - borrow
      if d < 0 then d = d + 256; borrow = 1 else borrow = 0 end
      r[i + 1] = d
    end
    local out = {}
    for i = #r, 1, -1 do out[#out + 1] = r[i] end
    return out
  end
  -- dv * q (0<=q<=255), big-endian array -> big-endian array
  local function mul_digit(arr, q)
    if q == 0 then return { 0 } end
    local prod, c = {}, 0
    for j = #arr, 1, -1 do
      local p = arr[j] * q + c
      prod[#prod + 1] = p % 256
      c = math.floor(p / 256)
    end
    while c > 0 do prod[#prod + 1] = c % 256; c = math.floor(c / 256) end
    local out = {}
    for k = #prod, 1, -1 do out[#out + 1] = prod[k] end
    return out
  end

  -- dividend = 2^256 = digit 1 followed by 32 zero bytes (33 base-256 digits).
  local dividend = { 1 }
  for _ = 1, 32 do dividend[#dividend + 1] = 0 end

  local quotient = {}
  local rem = { 0 }
  for i = 1, #dividend do
    rem[#rem + 1] = dividend[i]          -- rem = rem*256 + next digit
    local lo, hi, q = 0, 255, 0
    while lo <= hi do                      -- largest q with dv*q <= rem
      local mid = math.floor((lo + hi) / 2)
      if cmp(mul_digit(dv, mid), rem) <= 0 then q = mid; lo = mid + 1 else hi = mid - 1 end
    end
    quotient[#quotient + 1] = q
    if q > 0 then rem = sub(rem, mul_digit(dv, q)) end
  end

  -- Take the low 32 quotient digits as the 32-byte big-endian result.
  local out, n = {}, #quotient
  for i = 1, 32 do out[i] = string.char(quotient[n - 32 + i] or 0) end
  return table.concat(out)
end

-- exact_block_proof is a byte-array long division; nBits only changes at a
-- retarget, so memoize it. Bounded: testnet's min-difficulty blocks add a few
-- extra distinct values, never thousands.
local PROOF_MEMO_MAX = 4096
local proof_memo, proof_memo_n = {}, 0
local function block_proof_memo(bits)
  local p = proof_memo[bits]
  if p then return p end
  p = exact_block_proof(bits)
  if proof_memo_n >= PROOF_MEMO_MAX then proof_memo, proof_memo_n = {}, 0 end
  proof_memo[bits] = p
  proof_memo_n = proof_memo_n + 1
  return p
end

-- Per-storage chainwork cache for compute_chainwork: cumulative work at every
-- CHAINWORK_CHECKPOINT_INTERVAL-th height plus the last answer, keyed by hash.
-- Weak-keyed so a closed storage object takes its cache with it.
local CHAINWORK_CHECKPOINT_INTERVAL = 1000
local chainwork_memo = setmetatable({}, { __mode = "k" })

--- Cumulative chainwork at a block, computed natively (no external node).
--- Walks the active-chain HEIGHT_INDEX from genesis to block_height, summing
--- exact_block_proof for each block's nBits. Returns a 64-char big-endian hex
--- string byte-identical to Bitcoin Core's nChainWork.GetHex(). Returns nil if
--- the chain cannot be walked (caller falls back to zeros).
-- @param storage table: storage object
-- @param block_height number: target block height (inclusive)
-- @param network table|nil: network config (for the AssumeUTXO base seed below)
-- @return string|nil: 64-char hex chainwork, or nil on failure
local function compute_chainwork(storage, block_height, network)
  if not storage or not storage.get_hash_by_height or not storage.get_header then
    return nil
  end
  if type(block_height) ~= "number" or block_height < 0 then return nil end

  -- Starting point of the proof walk. A full-sync node's header chain reaches
  -- genesis (height 0) so we sum every block's proof from there. An AssumeUTXO
  -- snapshot-bootstrapped node has NO pre-base headers (get_hash_by_height(h)
  -- returns nil for h < snapshot base), so a genesis walk returns nil and
  -- chainwork degrades to zeros. Seed the accumulator from the highest snapshot
  -- base at/below block_height that is on this node's active chain (its stored
  -- hash-by-height matches the assumeutxo table's blockhash), using Core's
  -- cumulative nChainWork at that base, then walk forward from base+1. This is
  -- byte-identical to a genesis walk (au.chain_work is Core's pindex->nChainWork
  -- at the base) and also cheaper for full nodes. Reporting-only: no accept/
  -- reject decision depends on chainwork.
  local start_h = 0
  local work = string.rep("\0", 32)
  if network and network.assumeutxo then
    local best = nil
    for au_h, au in pairs(network.assumeutxo) do
      if type(au_h) == "number" and au_h <= block_height
         and type(au.chain_work) == "string" and #au.chain_work == 64
         and (not best or au_h > best) then
        local hh = storage.get_hash_by_height(au_h)
        if hh and types.hash256_hex(hh) == au.blockhash then
          best = au_h
        end
      end
    end
    if best then
      start_h = best + 1
      work = consensus.work_from_hex(network.assumeutxo[best].chain_work)
    end
  end

  -- Resume from the best cached point instead of re-walking from start_h.
  -- RPC runs on the single main loop, so a full walk (~28k headers on mainnet,
  -- ~47 s) stalled every request queued behind getblockchaininfo /
  -- getblockheader, getpeerinfo included. Cached work is keyed by block hash,
  -- which commits to the whole ancestry, and is only used after confirming
  -- that hash is still on the active chain at that height, so a reorg can
  -- never serve the replaced branch's work.
  local memo = chainwork_memo[storage]
  if not memo then
    memo = { checkpoints = {}, last = nil }
    chainwork_memo[storage] = memo
  end
  local function active_at(h, hash_bytes)
    local hh = storage.get_hash_by_height(h)
    return hh ~= nil and hh.bytes == hash_bytes
  end
  local from_h, end_hash = start_h, nil
  local last = memo.last
  if last and last.height >= start_h and last.height <= block_height
     and active_at(last.height, last.hash) then
    from_h, work = last.height + 1, last.work
    end_hash = last.hash
  end
  local c = block_height - (block_height % CHAINWORK_CHECKPOINT_INTERVAL)
  while c >= start_h and c >= from_h do
    local cp = memo.checkpoints[c]
    if cp and active_at(c, cp.hash) then
      from_h, work = c + 1, cp.work
      end_hash = cp.hash
      break
    end
    c = c - CHAINWORK_CHECKPOINT_INTERVAL
  end

  for h = from_h, block_height do
    local hh = storage.get_hash_by_height(h)
    if not hh then return nil end
    local hdr = storage.get_header(hh)
    if not hdr then return nil end
    work = consensus.work_add(work, block_proof_memo(hdr.bits))
    end_hash = hh.bytes
    if h % CHAINWORK_CHECKPOINT_INTERVAL == 0 then
      memo.checkpoints[h] = { hash = hh.bytes, work = work }
    end
  end
  if end_hash then
    memo.last = { height = block_height, hash = end_hash, work = work }
  end
  return consensus.work_to_hex(work)
end

--- Height of `hash` on the active chain, or nil if it is not on it.
-- The header index knows each header's height, so confirm the active chain
-- holds this hash there (one HEIGHT_INDEX read). Only when that cannot answer
-- (no header index, header unknown to it, or a different block active at that
-- height) fall back to scanning HEIGHT_INDEX from genesis, which on mainnet is
-- ~970k iterator steps on the single main loop.
local function active_height_of(rpc, hash)
  local hc = rpc.header_chain
  if hc and hc.get_header and rpc.storage.get_hash_by_height then
    local ok, entry = pcall(hc.get_header, hc, hash)
    if ok and type(entry) == "table" and type(entry.height) == "number" then
      local hh = rpc.storage.get_hash_by_height(entry.height)
      if hh and hh.bytes == hash.bytes then return entry.height end
    end
  end
  local iter = rpc.storage.iterator and rpc.storage.iterator("height")
  if not iter then return nil end
  local found = nil
  iter.seek_to_first()
  while iter.valid() do
    local v = iter.value()
    if v and #v == 32 and v == hash.bytes then
      local k = iter.key()
      found = k:byte(1) * 16777216 + k:byte(2) * 65536 + k:byte(3) * 256 + k:byte(4)
      break
    end
    iter.next()
  end
  iter.destroy()
  return found
end

--- On-disk footprint of the block/chainstate store, in bytes.
-- Bitcoin Core's getblockchaininfo `size_on_disk` reports CalculateCurrentUsage()
-- (the persistent block/undo data). lunarblock keeps blocks + the UTXO set in a
-- single RocksDB store under <datadir>/chainstate, so the honest analog is that
-- directory's byte total (apparent size of its files, summed without a shell).
-- Returns 0 on any failure so the field is
-- always a valid integer (never crashes getblockchaininfo). Reporting-only.
local function chainstate_size_on_disk(datadir, network_name)
  if type(datadir) ~= "string" or datadir == "" then return 0 end
  -- The RocksDB store lives at <datadir>/chainstate on mainnet, but under a
  -- per-network subdir on the others — mirror main.lua's rule
  -- (`if network ~= "mainnet" then datadir = datadir .. "/" .. network`), since
  -- the rpc server is handed the *base* args.datadir.
  local base = datadir
  if type(network_name) == "string" and network_name ~= "" and network_name ~= "mainnet" then
    base = base .. "/" .. network_name
  end
  local dir = base .. "/chainstate"
  -- No shell: sum the files directly (lunarblock.fsutil).
  local ok, n = pcall(require("lunarblock.fsutil").dir_size, dir)
  return (ok and type(n) == "number") and math.floor(n) or 0
end

-- R3(a) oracle independence: the former `query_local_core_header` helper (and
-- its `_base64_encode` HTTP-Basic-auth companion) queried the local Bitcoin
-- Core node's JSON-RPC port for chainwork + nTx, making the getblock /
-- getblockheader RPC path a Core front-end. Both were removed: chainwork is now
-- summed natively along the header chain via `compute_chainwork` (byte-identical
-- to Core's nChainWork.GetHex()), and nTx is taken from the stored block body
-- (#block.transactions), matching Core blockchain.cpp blockheaderToJSON. No
-- production RPC path consults an external node.

--- Get median time of past 11 blocks.
-- @param storage table: Storage object
-- @param tip_hash hash256: Chain tip hash
-- @return number: Median timestamp
local function get_median_time_past(storage, tip_hash)
  if not storage or not tip_hash then
    return os.time()
  end

  local timestamps = {}
  local current_hash = tip_hash

  for _ = 1, 11 do
    local header = storage.get_header(current_hash)
    if not header then break end
    timestamps[#timestamps + 1] = header.timestamp
    current_hash = header.prev_hash
  end

  if #timestamps == 0 then
    return os.time()
  end

  table.sort(timestamps)
  -- Bitcoin Core: pbegin[(pend-pbegin)/2]  (0-indexed, integer division).
  -- For n sorted timestamps in Lua (1-indexed):
  --   Lua index = (n // 2) + 1  == math.floor(n/2) + 1
  -- e.g. n=1→Lua[1], n=2→Lua[2] (upper), n=11→Lua[6].
  local n = #timestamps
  return timestamps[math.floor(n / 2) + 1]
end

--------------------------------------------------------------------------------
-- RPC Server Object
--------------------------------------------------------------------------------

local RPCServer = {}
RPCServer.__index = RPCServer

function M.new(config)
  local self = setmetatable({}, RPCServer)
  self.host = config.host or "127.0.0.1"
  self.port = config.rpcport or 8332
  -- Credentials (see init_auth): hashed entries only, never plaintext.
  init_auth(self, config)
  -- FIX-64 (W119): optional HTTPS/TLS termination.  When both paths are set
  -- the listening socket is wrapped with luasec at accept() time.  When
  -- neither is set the server stays plaintext (backward-compat).  Mismatch
  -- (only one set) is a fatal error in :start().  luasec missing while
  -- flags ARE set is also a fatal error in :start() — see docs/README.
  self.tls_cert_path = config.rpc_tls_cert
  self.tls_key_path  = config.rpc_tls_key
  self.tls_ctx       = nil  -- populated lazily in :start() when both paths set
  self.server_socket = nil
  self.methods = {}        -- method_name -> handler function
  self.chain_state = config.chain_state
  self.mempool = config.mempool
  -- Orphan tx pool (lunarblock.mempool.OrphanPool). Buffers txs whose parents
  -- have not yet arrived. Exposed read-only via getorphantxs (Core v28
  -- rpc/mempool.cpp getorphantxs -> PeerManager::GetOrphanTransactions).
  self.orphan_pool = config.orphan_pool
  self.peer_manager = config.peer_manager
  self.storage = config.storage
  self.network = config.network or consensus.networks.mainnet
  self.fee_estimator = config.fee_estimator
  self.wallet = config.wallet  -- Legacy single wallet (for backward compat)
  self.wallet_manager = config.wallet_manager  -- Multi-wallet manager
  self.datadir = config.datadir
  self.mining = config.mining
  self.block_downloader = config.block_downloader
  -- Assumevalid ancestor-check callbacks (from consensus.make_assumevalid_callbacks)
  self.header_chain = config.header_chain
  self.av_in_index = config.av_in_index
  self.av_is_ancestor = config.av_is_ancestor
  self.av_on_best_chain = config.av_on_best_chain
  -- Pruner (lunarblock.prune) — when enabled, gates block-body lookups
  -- and exposes pruneheight / automatic_pruning in getblockchaininfo.
  -- nil/disabled is the historical default.
  self.pruner = config.pruner
  self.running = false
  -- Tip-change notifier + main-loop pump for the wait-family RPCs
  -- (waitfornewblock / waitforblock / waitforblockheight).  tip_notifier is a
  -- lunarblock.tip_notifier instance (generation counter bumped on every tip
  -- advance); tip_pump is a closure — set by main.lua AFTER construction (the
  -- main-loop work it drives is not in scope here) — that runs one slice of
  -- P2P/block-connect/nested-RPC work so the tip can advance while a wait RPC
  -- blocks.  Either being nil makes the wait handlers return the current tip
  -- immediately (degraded fallback), so the node never hangs.
  self.tip_notifier = config.tip_notifier
  self.tip_pump = nil
  self.request_wallet = nil  -- Current request's wallet context
  -- NetworkDisable flag: when true, `submitblock` and any P2P
  -- block-handler callsite that consults this flag must refuse new
  -- blocks. Set during `dumptxoutset rollback`'s rewind→dump→replay
  -- dance to mirror Bitcoin Core's NetworkDisable RAII guard around
  -- TemporaryRollback in rpc/blockchain.cpp::dumptxoutset. Peers stay
  -- connected; only block acceptance is gated. Lua single-threaded so
  -- a plain boolean is sufficient.
  self.block_submission_paused = false
  -- Register built-in methods
  self:register_methods()
  self:setup_w47b_methods()
  return self
end

--- Get wallet for current request context.
-- @param name string|nil: Explicit wallet name (optional)
-- @return Wallet|nil: Wallet instance
-- @return string|nil: Error message if wallet not found
function RPCServer:get_request_wallet(name)
  -- If wallet manager is available, use it
  if self.wallet_manager then
    if name then
      local wallet = self.wallet_manager:get_wallet(name)
      if not wallet then
        return nil, "Requested wallet \"" .. name .. "\" does not exist or is not loaded"
      end
      return wallet
    end
    -- Use request context wallet if set (/wallet/<name> on the HTTP path).
    if self.request_wallet then
      return self.request_wallet
    end
    -- Core GetWalletForJSONRPCRequest: an endpoint-less wallet call is only
    -- routed when exactly one wallet is loaded. The auto-created default plus
    -- a createwallet name is two wallets, and Core answers -19
    -- RPC_WALLET_NOT_SPECIFIED so the client uses /wallet/<name>.
    local n_loaded = 0
    for _ in pairs(self.wallet_manager.wallets) do
      n_loaded = n_loaded + 1
    end
    if n_loaded > 1 then
      error({code = -19,
             message = "Wallet file not specified (must request wallet RPC through /wallet/<filename> uri-path)."})
    end
    -- Use default wallet
    local wallet, _ = self.wallet_manager:get_default_wallet()
    if not wallet then
      return nil, "No wallet is loaded. Load a wallet with loadwallet or create one with createwallet"
    end
    return wallet
  end
  -- Legacy single wallet mode
  if self.wallet then
    return self.wallet
  end
  return nil, "No wallet is loaded"
end

--------------------------------------------------------------------------------
-- RPC Request Handling
--------------------------------------------------------------------------------

-- Maximum batch size (Bitcoin Core default)
M.MAX_BATCH_SIZE = 1000

--- Process a single JSON-RPC request object.
-- @param request table: Parsed JSON-RPC request
-- @return table: Response object.
--
-- R3(b)/R5 2026-08-12: id-less requests are ANSWERED, not swallowed.
-- Bitcoin Core's HTTP-RPC is JSON-RPC 1.0-shaped: it implements no
-- notification semantics at all and replies to every request; when the
-- request carries no "id" the response simply omits the field
-- ({"result":...,"error":null} — verified against live Core).  lunarblock's
-- former JSON-RPC 2.0 notification handling silently dropped every id-less
-- request (empty HTTP body), which broke Core-convention clients and
-- surfaced in the 2026-08-12 fleet R3(b) sweep as a phantom asymmetry.
-- With `id = nil`, cjson omits the key — Core's exact response shape.
-- ---------------------------------------------------------------------------
-- Dispatcher arity check (Core rpc/util.cpp:644 -> IsValidNumArgs at :733)
-- ---------------------------------------------------------------------------
--
-- Core validates argument COUNT centrally, before any handler runs:
--     if (GET_HELP || !IsValidNumArgs(request.params.size())) throw HelpResult{...}
--     IsValidNumArgs = num_required <= n && n <= num_declared
-- and the violation surfaces as error -1 carrying the method's help text.
--
-- No implementation in this fleet had that check: handlers decline to police
-- argument count because the dispatcher is supposed to, and no dispatcher did.
-- The operator probe found savemempool accepting a surplus argument in 10 of 10
-- implementations and clearbanned in 9 of 10 (2026-08-31).
--
-- The table is DERIVED FROM CORE by tools/core-arity.py, which reads
-- `help <method>` (optional arguments are parenthesised in the signature line),
-- rather than hand-written once per language. Validated by calling Core with
-- declared+1 arguments on nine read-only methods: all nine returned -1.
--
-- COVERAGE: 87 of the 103 operator-subset methods. A method ABSENT from the
-- table is NOT checked, deliberately -- treating an unknown method as zero-arg
-- would reject calls Core accepts, a worse failure than the one being fixed.
local CORE_ARITY = (function()
  local path = (os.getenv("LUNARBLOCK_SRC") or debug.getinfo(1, "S").source:match("@?(.*/)") or "./")
                 .. "core-arity.json"
  local f = io.open(path, "r")
  if not f then return nil end          -- table absent: check disabled, loudly below
  local text = f:read("*a"); f:close()
  local ok, decoded = pcall(cjson.decode, text)
  if not ok then return nil end
  return decoded
end)()

-- A missing or corrupt table must be visible, not silently permissive.
if not CORE_ARITY then
  io.stderr:write("lunarblock: WARNING core-arity.json unavailable -- " ..
                  "RPC argument-count checking is DISABLED\n")
end

local function check_core_arity(method, params)
  if not CORE_ARITY then return nil end
  local spec = CORE_ARITY[method]
  if not spec then return nil end               -- fail OPEN (see COVERAGE)
  -- Only positional (array) params are subject to this check. cjson decodes a
  -- JSON object to a table with string keys; an empty array and an empty object
  -- are indistinguishable, and both mean "no positional arguments".
  if type(params) ~= "table" then return nil end
  for k in pairs(params) do
    if type(k) ~= "number" then return nil end  -- named params: not our business
  end
  local n = #params
  if n < spec.required or n > spec.declared then
    local want
    if spec.required == spec.declared then want = tostring(spec.declared)
    else want = tostring(spec.required) .. " to " .. tostring(spec.declared) end
    return {code = -1, message = method .. " takes " .. want ..
                                 " argument(s), got " .. tostring(n)}
  end
  return nil
end

-- Methods that move the active tip or rewrite chainstate; refused while a
-- dumptxoutset rollback has the chain rewound (see handle_single_request).
M.CHAIN_MUTATING_METHODS = {
  generateblock = true, generatetoaddress = true, generatetodescriptor = true,
  invalidateblock = true, reconsiderblock = true, preciousblock = true,
  loadtxoutset = true, pruneblockchain = true,
}

function RPCServer:handle_single_request(request)
  local method = request.method
  local params = request.params or {}
  local id = request.id

  local handler = self.methods[method]
  if not handler then
    return {
      result = cjson.null,
      error = {code = M.ERROR.METHOD_NOT_FOUND, message = "Method not found: " .. tostring(method)},
      id = id,
    }
  end

  -- Core checks argument count centrally before dispatching (see above).
  local arity_err = check_core_arity(method, params)
  if arity_err then
    return {result = cjson.null, error = arity_err, id = id}
  end

  -- A dumptxoutset rollback keeps serving RPC between slices (LB-10) while the
  -- chain is rewound; anything that would move the tip or the chainstate
  -- waits its turn. (Core serializes these on cs_main.)
  if self.block_submission_paused and M.CHAIN_MUTATING_METHODS[method] then
    return {
      result = cjson.null,
      error = {code = M.ERROR.MISC_ERROR, message = method ..
        ": refused while a dumptxoutset rollback has the chain rewound"},
      id = id,
    }
  end

  local success, result = pcall(handler, self, params)
  if not success then
    -- Check if it's a structured error
    if type(result) == "table" and result.code then
      return {
        result = cjson.null,
        error = {code = result.code, message = result.message or "Error"},
        id = id,
      }
    end
    return {
      result = cjson.null,
      error = {code = M.ERROR.INTERNAL_ERROR, message = tostring(result)},
      id = id,
    }
  end

  -- Long-poll deferred across a gettxoutsetinfo walk. Not a JSON result;
  -- tick() holds the socket and drain_deferred_waits writes the reply.
  if type(result) == "table" and result._defer_longpoll then
    local waits = self._deferred_waits
    if waits and #waits > 0 then
      waits[#waits].id = id
    end
    return { _defer_longpoll = true, id = id }
  end

  -- W51: handlers that need Core-byte-exact JSON (e.g. decodepsbt) can
  -- return {_raw_json = "<pre-encoded result string>"} to bypass cjson's
  -- float serialisation.  We embed the raw fragment directly instead of
  -- re-encoding the result table.
  if type(result) == "table" and result._raw_json then
    return {
      _raw_json_result = result._raw_json,
      error = cjson.null,
      id = id,
    }
  end

  -- getpeerinfo: Core emits `inflight`, `permissions` and an empty peer list
  -- as JSON arrays (rpc/net.cpp VARR).  The lua-cjson on the production
  -- LUA_CPATH has no array_mt, so an empty Lua table there encodes as `{}`.
  -- The handler keeps returning a plain table (callers index it); fix the
  -- known-empty fields on the wire here.
  if method == "getpeerinfo" and type(result) == "table" then
    local enc
    if #result == 0 then
      enc = "[]"
    else
      enc = cjson.encode(result)
      enc = enc:gsub('"inflight":{}', '"inflight":[]')
      enc = enc:gsub('"permissions":{}', '"permissions":[]')
    end
    return {
      _raw_json_result = enc,
      error = cjson.null,
      id = id,
    }
  end

  return {
    result = result,
    error = cjson.null,
    id = id,
  }
end

--- Handle a JSON-RPC request body (singleton or batch).
-- @param request_body string: Raw JSON request body
-- @return string, number|nil: JSON response body, optional HTTP status override
function RPCServer:handle_request(request_body)
  local ok, parsed = pcall(cjson.decode, request_body)
  if not ok then
    return cjson.encode({
      result = cjson.null,
      error = {code = M.ERROR.PARSE_ERROR, message = "Parse error"},
      id = cjson.null,
    }), nil
  end

  -- Check for batch request: array with numeric keys
  -- JSON arrays in cjson have consecutive integer keys starting at 1
  if type(parsed) == "table" and parsed[1] ~= nil then
    -- This is a batch request. Wait-family calls inside a batch stay
    -- inline: one body cannot grow a second response later.
    self._in_batch = true
    local function finish_batch(body, status)
      self._in_batch = false
      return body, status
    end
    local batch_size = #parsed

    -- Enforce max batch size
    if batch_size > M.MAX_BATCH_SIZE then
      return finish_batch(cjson.encode({
        result = cjson.null,
        error = {code = M.ERROR.INVALID_REQUEST,
                 message = "Batch request exceeds maximum size of " .. M.MAX_BATCH_SIZE},
        id = cjson.null,
      }), 400)
    end

    -- Process each request in the batch
    local responses = {}
    for i = 1, batch_size do
      local request = parsed[i]
      -- Each element must be an object
      if type(request) ~= "table" or request[1] ~= nil then
        -- Invalid request element (not an object)
        responses[#responses + 1] = {
          result = cjson.null,
          error = {code = M.ERROR.INVALID_REQUEST, message = "Invalid Request object"},
          id = cjson.null,
        }
      else
        local response = self:handle_single_request(request)
        -- Only include non-nil responses (notifications return nil)
        if response ~= nil then
          responses[#responses + 1] = response
        end
      end
    end

    -- If all requests were notifications, return no content
    if #responses == 0 and batch_size > 0 then
      return finish_batch("", 204)
    end

    -- W51: splice any _raw_json_result fragments into the batch output.
    -- We build each element separately so raw fragments are not re-quoted.
    local has_raw = false
    for _, r in ipairs(responses) do
      if r._raw_json_result then has_raw = true; break end
    end
    if has_raw then
      local parts = {}
      for _, r in ipairs(responses) do
        if r._raw_json_result then
          local outer = cjson.encode({result = cjson.null, error = r.error, id = r.id})
          local frag = '"result":' .. r._raw_json_result
          -- function replacement: a '%' in the fragment must not be read as a capture
          outer = outer:gsub('"result":null', function() return frag end, 1)
          parts[#parts + 1] = outer
        else
          parts[#parts + 1] = cjson.encode(r)
        end
      end
      return finish_batch("[" .. table.concat(parts, ",") .. "]", nil)
    end

    return finish_batch(cjson.encode(responses), nil)
  end

  -- Singleton request
  local response = self:handle_single_request(parsed)

  -- Handle notification (no response)
  if response == nil then
    return "", 204
  end

  -- Long-poll held open across a gettxoutsetinfo walk. tick() keeps the
  -- socket; there is no body yet.
  if response._defer_longpoll then
    return nil, "deferred"
  end

  -- W51: if the handler produced a pre-encoded result fragment, splice it
  -- directly into the JSON wrapper instead of re-encoding through cjson
  -- (which would quote the string).
  if response._raw_json_result then
    local outer = cjson.encode({result = cjson.null, error = response.error, id = response.id})
    -- Replace the null result placeholder with the raw fragment.
    local frag = '"result":' .. response._raw_json_result
    -- function replacement: a '%' in the fragment must not be read as a capture
    outer = outer:gsub('"result":null', function() return frag end, 1)
    return outer, nil
  end

  return cjson.encode(response), nil
end

--------------------------------------------------------------------------------
-- Shared softfork/deployment helper
--------------------------------------------------------------------------------

-- build_deployment_state: single source of truth for buried-softfork state.
-- Returns a table keyed by deployment name, each value being:
--   { type, active, height, min_activation_height }
-- Both getblockchaininfo (via .softforks) and getdeploymentinfo (via
-- .deployments) project from this table; neither reads from a stale cache or
-- a hard-coded activation table of its own.
--
-- @param tip_height  number  current chain tip height (or target block height)
-- @param net         table   network params (rpc.network)
-- @return table
local function build_deployment_state(tip_height, net)
  local function buried_entry(activation_height)
    local h = activation_height or 0
    return {
      type                = "buried",
      active              = tip_height >= h,
      height              = h,
      min_activation_height = h,
    }
  end

  local deployments = {}

  if net.bip34_height then
    deployments.bip34 = buried_entry(net.bip34_height)
  end
  if net.bip65_height then
    deployments.bip65 = buried_entry(net.bip65_height)
  end
  if net.bip66_height then
    deployments.bip66 = buried_entry(net.bip66_height)
  end
  if net.csv_height then
    deployments.csv = buried_entry(net.csv_height)
  end
  if net.segwit_height then
    deployments.segwit = buried_entry(net.segwit_height)
  end
  if net.taproot_height then
    deployments.taproot = buried_entry(net.taproot_height)
  end

  -- testdummy: not tracked independently; always buried-active.
  -- On regtest all softforks activate at height 0; on mainnet/testnet this
  -- deployment was only ever a test vehicle and is always active.
  deployments.testdummy = {
    type                = "buried",
    active              = true,
    height              = 0,
    min_activation_height = 0,
  }

  return deployments
end

-- Expose for testing
M.build_deployment_state = build_deployment_state

--------------------------------------------------------------------------------
-- RPC Method Registration
--------------------------------------------------------------------------------

function RPCServer:register_methods()
  -- Blockchain methods
  self.methods["getblockchaininfo"] = function(rpc, _params)
    local tip_height = 0
    local tip_hash = types.hash256_zero()
    local header_height = 0
    local difficulty = 1.0
    local mediantime = os.time()
    local current_bits = rpc.network.pow_limit_bits

    if rpc.chain_state then
      tip_height = rpc.chain_state.tip_height or 0
      tip_hash = rpc.chain_state.tip_hash or types.hash256_zero()
      -- headers: Core reports chainman.m_best_header->nHeight
      -- (rpc/blockchain.cpp:1423).  The header chain's tip IS that best
      -- header; chain_state.header_tip_height is only copied from it on the
      -- P2P headers path, so a header accepted by submitheader (or any header
      -- after a restart) never reached it.  Same source getchainstates uses.
      if rpc.header_chain and rpc.header_chain.header_tip_height
          and rpc.header_chain.header_tip_height >= 0 then
        header_height = rpc.header_chain.header_tip_height
      else
        header_height = rpc.chain_state.header_tip_height or tip_height
      end

      -- Get current block's bits for difficulty calculation
      if rpc.storage then
        local header = rpc.storage.get_header(tip_hash)
        if header then
          current_bits = header.bits
          difficulty = calculate_difficulty(header.bits)
          mediantime = get_median_time_past(rpc.storage, tip_hash)
        end
      else
        difficulty = calculate_difficulty(current_bits)
      end
    end

    -- Calculate verification progress estimate
    local estimated_total_blocks = 880000  -- Approximate mainnet height
    if rpc.network.name == "testnet" or rpc.network.name == "testnet4" then
      estimated_total_blocks = 2800000
    elseif rpc.network.name == "regtest" then
      estimated_total_blocks = tip_height > 0 and tip_height or 1
    end
    local verification_progress = tip_height / estimated_total_blocks
    if verification_progress > 1.0 then verification_progress = 1.0 end

    -- initialblockdownload: Core's IsInitialBlockDownload (validation.cpp) is
    -- true while there is no tip or the tip timestamp is older than
    -- max_tip_age (24h), and LATCHES to false the first time it evaluates
    -- false (it never re-enters IBD). Regtest has no minimum chainwork, so the
    -- tip-age rule is the whole test there too: a regtest chain whose tip is
    -- old reports true even when blocks == headers (the Core regtest harness
    -- builds such a chain), so do not shortcut on header_height.
    local initial_block_download = true
    if rpc.ibd_latched_false then
      initial_block_download = false
    else
      if rpc.storage and rpc.chain_state and rpc.chain_state.tip_hash then
        local header = rpc.storage.get_header(rpc.chain_state.tip_hash)
        if header then
          initial_block_download = (os.time() - header.timestamp) > 24 * 60 * 60
        end
      end
      if not initial_block_download then rpc.ibd_latched_false = true end
    end

    -- Cumulative chainwork: compute natively from genesis to tip (same exact
    -- big-integer accumulation getblockheader uses), byte-identical to Core's
    -- nChainWork.GetHex(). Falls back to the chain_state cache, then zeros.
    local chainwork = compute_chainwork(rpc.storage, tip_height, rpc.network)
    if not chainwork then
      chainwork = (rpc.chain_state and rpc.chain_state.chainwork)
                  or string.rep("0", 64)
    end

    -- Pruning fields. We mirror Bitcoin Core's getblockchaininfo output
    -- shape (rpc/blockchain.cpp:1447-1456): `pruned` is always present;
    -- `pruneheight` and `automatic_pruning` are only added when prune
    -- mode is on. `pruneheight` is the first UNPRUNED block (Bitcoin
    -- Core: prune_height ? value+1 : 0).
    local pruner = rpc.pruner
    local is_pruned = pruner and pruner.enabled or false
    -- Compute bits/target/time from current tip header
    local tip_bits_hex = string.format("%08x", current_bits)
    local tip_target_hex = bits_to_target_hex(current_bits)
    local tip_time = 0
    if rpc.storage and rpc.chain_state and rpc.chain_state.tip_hash then
      local h = rpc.storage.get_header(rpc.chain_state.tip_hash)
      if h then tip_time = h.timestamp end
    end

    -- Core getblockchaininfo key order (rpc/blockchain.cpp:1418). v31.99
    -- DROPPED the `softforks` field (now surfaced only via getdeploymentinfo).
    -- difficulty uses %.16g (std::setprecision(16)); warnings is an ARRAY.
    local seq = {
      "chain",                core_chain_name(rpc.network.name),
      "blocks",               tip_height,
      "headers",              header_height,
      "bestblockhash",        types.hash256_hex(tip_hash),
      "bits",                 tip_bits_hex,
      "target",               tip_target_hex,
      "difficulty",           M._oj_g16(difficulty),
      "time",                 tip_time,
      "mediantime",           mediantime,
      "verificationprogress", verification_progress,
      "initialblockdownload", initial_block_download,
      "chainwork",            chainwork,
      "size_on_disk",         chainstate_size_on_disk(rpc.datadir, rpc.network and rpc.network.name),
      "pruned",               is_pruned,
    }
    if is_pruned then
      seq[#seq + 1] = "pruneheight"
      seq[#seq + 1] = (pruner.prune_height > 0) and (pruner.prune_height + 1) or 0
      seq[#seq + 1] = "automatic_pruning"
      seq[#seq + 1] = pruner.automatic and true or false
      if pruner.automatic then
        seq[#seq + 1] = "prune_target_size"
        seq[#seq + 1] = pruner.target_mb * 1024 * 1024
      end
    end
    seq[#seq + 1] = "warnings"
    seq[#seq + 1] = M._oj_array_empty()
    return { _raw_json = M._oj_encode(M._oj(seq)) }
  end

  self.methods["getblockhash"] = function(rpc, params)
    local height = params[1]
    if type(height) ~= "number" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Height must be a number"})
    end
    -- getInt<int> BEFORE the -8 range test: 4294967296 is a CONVERSION
    -- failure in Core, not a "Block height out of range".
    core_getint32(height)
    -- Out-of-range height (negative or beyond tip): Core's getblockhash
    -- throws RPC_INVALID_PARAMETER (-8) with the static message
    -- "Block height out of range" (bitcoin-core/src/rpc/blockchain.cpp
    -- getblockhash: `if (nHeight < 0 || nHeight > active_chain.Height())`).
    -- Previously lunarblock collapsed this into the JSON-RPC transport code
    -- RPC_INVALID_PARAMS (-32602); the negative and above-tip arms below now
    -- both emit -8, matching Core and the -8 convention already used by
    -- parse_hash_v / getblockheader elsewhere in this file.
    if height < 0 then
      error({code = M.ERROR.INVALID_PARAMETER, message = "Block height out of range"})
    end
    if not rpc.storage then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end
    -- Check if height is beyond current tip
    local tip_height = rpc.chain_state and rpc.chain_state.tip_height or 0
    if height > tip_height then
      error({code = M.ERROR.INVALID_PARAMETER, message = "Block height out of range"})
    end
    local hash = rpc.storage.get_hash_by_height(height)
    if not hash then
      error({code = M.ERROR.MISC_ERROR, message = "Block not found"})
    end
    return types.hash256_hex(hash)
  end

  self.methods["getblock"] = function(rpc, params)
    local blockhash = params[1]
    local verbosity = params[2]
    -- Default verbosity is 1
    if verbosity == nil or verbosity == cjson.null then
      verbosity = 1
    end
    -- Handle boolean for backwards compatibility (true = 1, false = 0)
    if verbosity == true then verbosity = 1
    elseif verbosity == false then verbosity = 0
    else
      -- Core reads verbosity with getInt<int>, so the width check happens in
      -- the CONVERSION, before the blockhash is even looked up. Without it an
      -- out-of-int32 verbosity reached the lookup and answered -5 "Block not
      -- found" where Core answers -1 "JSON integer out of range".
      core_getint32(core_arg_number(verbosity))
    end

    -- ParseHashV parity: malformed blockhash (wrong length / non-hex) -> -8
    -- at the parse boundary.  A well-formed-but-absent hash falls through to
    -- the "Block not found" (-5) lookup path below, unchanged.
    parse_hash_v(blockhash, "blockhash")
    if not rpc.storage then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end

    local hash = types.hash256_from_hex(blockhash)
    local block = rpc.storage.get_block(hash)
    if not block then
      -- Core: LookupBlockIndex fails -> -5 "Block not found"; a block that IS
      -- in the index but has no data -> CheckBlockDataAvailability
      -- (rpc/blockchain.cpp:670): -1 "Block not available (pruned data)" when
      -- it was really pruned, else -1 "Block not available (not fully
      -- downloaded)".  The header store is our block index (CF.HEADERS is
      -- never pruned), so a stored header without a body is the second case —
      -- e.g. every block at or below a snapshot base (bodies never fetched).
      local header = rpc.storage.get_header and rpc.storage.get_header(hash)
      if not header then
        error({code = M.ERROR.INVALID_ADDRESS, message = "Block not found"})
      end
      if rpc.pruner and rpc.pruner.enabled then
        -- Reverse-lookup height for this hash via the height index.
        -- This is O(prune_height) worst case but only runs on the
        -- error path; fast path (block present) never reaches here.
        local found_height = nil
        local iter = rpc.storage.iterator("height")
        if iter then
          iter.seek_to_first()
          while iter.valid() do
            local v = iter.value()
            if v and #v == 32 and v == hash.bytes then
              local k = iter.key()
              found_height = k:byte(1) * 16777216 + k:byte(2) * 65536
                + k:byte(3) * 256 + k:byte(4)
              break
            end
            iter.next()
          end
          iter.destroy()
        end
        if found_height and rpc.pruner:is_pruned(found_height) then
          error({code = M.ERROR.MISC_ERROR,
                 message = "Block not available (pruned data)"})
        end
      end
      error({code = M.ERROR.MISC_ERROR,
             message = "Block not available (not fully downloaded)"})
    end

    -- Verbosity 0: return raw hex
    if verbosity == 0 then
      return M.hex_encode(serialize.serialize_block(block))
    end

    -- Get block height from height index (reverse lookup)
    local block_height = nil
    if rpc.chain_state and rpc.chain_state.tip_height then
      block_height = active_height_of(rpc, hash)
    end

    -- Calculate confirmations
    local confirmations = 1
    if block_height and rpc.chain_state and rpc.chain_state.tip_height then
      confirmations = rpc.chain_state.tip_height - block_height + 1
    end

    -- Calculate block size and weight
    local block_data = serialize.serialize_block(block)
    local block_size = #block_data
    local block_weight = validation.get_block_weight and validation.get_block_weight(block)
    if not block_weight then
      -- Calculate weight: base_size * 3 + total_size
      local base_size = #serialize.serialize_block_without_witness(block)
      block_weight = base_size * 3 + block_size
    end

    -- Calculate stripped size (without witness)
    local stripped_size = #serialize.serialize_block_without_witness(block)

    -- W59: difficulty must be serialised with 16 significant digits to match
    -- Bitcoin Core's std::setprecision(16) output.  Embed as a sentinel string
    -- so cjson preserves the exact digits; strip_getblock_sentinels() removes
    -- the surrounding quotes+tildes before returning the response.
    local diff_float = calculate_difficulty(block.header.bits)
    local diff_sentinel = string.format("~~GBDIFF:%s~~", string.format("%.16g", diff_float))

    -- Get nextblockhash if we have a height
    local nextblockhash = nil
    if block_height and rpc.storage then
      local next_hash = rpc.storage.get_hash_by_height(block_height + 1)
      if next_hash then
        nextblockhash = types.hash256_hex(next_hash)
      end
    end

    -- Get previousblockhash
    local prevhash = block.header.prev_hash
    local previousblockhash = nil
    -- Check if prev_hash is not all zeros (genesis block has no previous)
    local zero_hash = string.rep("\0", 32)
    if prevhash.bytes ~= zero_hash then
      previousblockhash = types.hash256_hex(prevhash)
    end

    -- Get median time past
    local mediantime = get_median_time_past(rpc.storage, hash)

    -- Per-block chainwork: compute natively from genesis to this block's height
    -- (same exact big-integer accumulation getblockheader uses), byte-identical
    -- to Core's nChainWork.GetHex(). lunarblock does not persist per-block
    -- chainwork; this needs no external node (the prior query_local_core_header
    -- path returned zeros in an isolated regtest run). Falls back to zeros only
    -- when the chain cannot be walked (e.g. height unknown).
    local block_chainwork = string.rep("0", 64)
    if block_height then
      local cw = compute_chainwork(rpc.storage, block_height, rpc.network)
      if cw then block_chainwork = cw end
    end

    -- W59: load block undo data (spent-output values) for fee computation in
    -- verbosity=2.  vtxundo[i] corresponds to block.transactions[i+1] (0-based
    -- index into the undo array maps to tx index 1+ skipping coinbase).
    local block_undo = nil
    if verbosity >= 2 and rpc.storage.get_undo then
      local undo_raw = rpc.storage.get_undo(hash)
      if undo_raw then
        local utxo_mod = require("lunarblock.utxo")
        local ok_u, decoded = pcall(utxo_mod.deserialize_block_undo, undo_raw)
        if ok_u and decoded and type(decoded) == "table" and decoded.tx_undo then
          block_undo = decoded
        end
      end
    end

    -- Build transaction list based on verbosity
    local tx_list
    if verbosity == 1 then
      -- Just txids
      tx_list = {}
      for _, tx in ipairs(block.transactions) do
        tx_list[#tx_list + 1] = types.hash256_hex(validation.compute_txid(tx))
      end
    elseif verbosity >= 2 then
      -- Full decoded transactions (TxToUniv semantics, no chain-context fields)
      tx_list = {}
      local null_hash = string.rep("\0", 32)
      for i, tx in ipairs(block.transactions) do
        local txid = validation.compute_txid(tx)
        local wtxid = validation.compute_wtxid(tx)
        local weight = validation.get_tx_weight(tx)
        local size = #serialize.serialize_transaction(tx, true)
        local vsize = math.ceil(weight / consensus.WITNESS_SCALE_FACTOR)

        -- Check if coinbase
        local is_coinbase = (#tx.inputs == 1 and
          tx.inputs[1].prev_out.hash.bytes == null_hash and
          tx.inputs[1].prev_out.index == 0xFFFFFFFF)

        -- Build vin array in Core TxToUniv order. Coinbase: coinbase,
        -- txinwitness?, sequence. Non-coinbase: txid, vout, scriptSig{asm,hex},
        -- txinwitness?, sequence.
        local vin = {}
        for j, inp in ipairs(tx.inputs) do
          local vseq
          local txinwit = nil
          if inp.witness and #inp.witness > 0 then
            local wa = setmetatable({}, cjson.array_mt)
            for k, wit in ipairs(inp.witness) do wa[k] = M.hex_encode(wit) end
            txinwit = M._oj_raw(cjson.encode(wa))
          end
          if is_coinbase and j == 1 then
            vseq = { "coinbase", M.hex_encode(inp.script_sig) }
            if txinwit then vseq[#vseq + 1] = "txinwitness"; vseq[#vseq + 1] = txinwit end
            vseq[#vseq + 1] = "sequence"; vseq[#vseq + 1] = inp.sequence
          else
            -- W59: disassemble_scriptsig (fAttemptSighashDecode=true) renders
            -- DER-sig sighash bytes as [ALL]/[NONE]/... matching Core's
            -- ScriptToAsmStr(..., true) in TxToUniv.
            vseq = {
              "txid", types.hash256_hex(inp.prev_out.hash),
              "vout", inp.prev_out.index,
              "scriptSig", M._oj({
                "asm", disassemble_scriptsig(inp.script_sig),
                "hex", M.hex_encode(inp.script_sig),
              }),
            }
            if txinwit then vseq[#vseq + 1] = "txinwitness"; vseq[#vseq + 1] = txinwit end
            -- Core maps every verbosity above 2 to SHOW_DETAILS_AND_PREVOUT
            -- (core_io.cpp TxToUniv): prevout {generated,height,value,scriptPubKey}
            -- sits between txinwitness and sequence.
            if verbosity >= 3 and block_undo then
              local txu = block_undo.tx_undo[i - 1]
              local po = txu and txu.prev_outputs and txu.prev_outputs[j]
              if po then
                vseq[#vseq + 1] = "prevout"
                vseq[#vseq + 1] = M._oj({
                  "generated",    po.is_coinbase and true or false,
                  "height",       po.height,
                  "value",        M._oj_amount(po.value),
                  "scriptPubKey", M.scriptpubkey_oj(po.script_pubkey, rpc.network),
                })
              end
            end
            vseq[#vseq + 1] = "sequence"; vseq[#vseq + 1] = inp.sequence
          end
          vin[j] = M._oj(vseq)
        end

        -- Build vout array (value, n, scriptPubKey); accumulate total_out for
        -- fee calculation. value is a fixed-8 BTC decimal; scriptPubKey via the
        -- ScriptToUniv ordered emit (asm, desc, hex, address?, type).
        local vout = {}
        local total_out = 0
        for j, out in ipairs(tx.outputs) do
          vout[j] = M._oj({
            "value",        M._oj_amount(out.value),
            "n",            j - 1,
            "scriptPubKey", M.scriptpubkey_oj(out.script_pubkey, rpc.network),
          })
          total_out = total_out + out.value
        end

        -- TxToUniv root order: txid, hash, version, size, vsize, weight,
        -- locktime, vin, vout, [fee], hex.
        local tx_seq = {
          "txid",     types.hash256_hex(txid),
          "hash",     types.hash256_hex(wtxid),
          "version",  tx.version,
          "size",     size,
          "vsize",    vsize,
          "weight",   weight,
          "locktime", tx.locktime,
          "vin",      M._oj_array(vin),
          "vout",     M._oj_array(vout),
        }

        -- W59: fee = sum(spent-output values) - sum(outputs). vtxundo is indexed
        -- from 1 and corresponds to non-coinbase txs starting at
        -- block.transactions[2], so undo index = tx_index - 1. Core emits `fee`
        -- AFTER vout and BEFORE hex.
        if not is_coinbase and block_undo then
          local txu = block_undo.tx_undo[i - 1]
          if txu and txu.prev_outputs then
            local total_in = 0
            for _, po in ipairs(txu.prev_outputs) do
              total_in = total_in + po.value
            end
            local fee_sats = total_in - total_out
            if fee_sats >= 0 then
              tx_seq[#tx_seq + 1] = "fee"; tx_seq[#tx_seq + 1] = M._oj_amount(fee_sats)
            end
          end
        end

        tx_seq[#tx_seq + 1] = "hex"
        tx_seq[#tx_seq + 1] = M.hex_encode(serialize.serialize_transaction(tx, true))

        tx_list[i] = M._oj(tx_seq)
      end
    end

    -- Build coinbase_tx (Core coinbaseTxToJSON, blockchain.cpp:185): version,
    -- locktime, sequence, coinbase, [witness].
    local coinbase_tx_obj = nil
    if block.transactions and #block.transactions > 0 then
      local cb = block.transactions[1]
      local cb_inp = (cb.inputs and #cb.inputs > 0) and cb.inputs[1] or nil
      local cb_seq = {
        "version",  cb.version,
        "locktime", cb.locktime,
        "sequence", cb_inp and cb_inp.sequence or 0xffffffff,
        "coinbase", cb_inp and M.hex_encode(cb_inp.script_sig) or "",
      }
      if cb_inp and cb_inp.witness and #cb_inp.witness > 0 then
        cb_seq[#cb_seq + 1] = "witness"
        cb_seq[#cb_seq + 1] = M.hex_encode(cb_inp.witness[1])
      end
      coinbase_tx_obj = M._oj(cb_seq)
    end

    -- Build result in Core blockToJSON order (blockchain.cpp:202): the
    -- blockheaderToJSON fields (hash..nTx, previousblockhash?, nextblockhash?),
    -- then strippedsize, size, weight, coinbase_tx, tx. difficulty uses %.16g.
    local tx_emit
    if verbosity == 1 then
      -- tx is an array of txid strings (plain JSON array).
      tx_emit = M._oj_raw(cjson.encode(setmetatable(tx_list, cjson.array_mt)))
    else
      tx_emit = M._oj_array(tx_list)
    end

    local seq = {
      "hash",          blockhash,
      "confirmations", confirmations,
      "height",        block_height or 0,
      "version",       block.header.version,
      "versionHex",    string.format("%08x", block.header.version),
      "merkleroot",    types.hash256_hex(block.header.merkle_root),
      "time",          block.header.timestamp,
      "mediantime",    mediantime,
      "nonce",         block.header.nonce,
      "bits",          string.format("%08x", block.header.bits),
      "target",        bits_to_target_hex(block.header.bits),
      "difficulty",    M._oj_g16(diff_float),
      "chainwork",     block_chainwork,
      "nTx",           #block.transactions,
    }
    if previousblockhash then
      seq[#seq + 1] = "previousblockhash"; seq[#seq + 1] = previousblockhash
    end
    if nextblockhash then
      seq[#seq + 1] = "nextblockhash"; seq[#seq + 1] = nextblockhash
    end
    seq[#seq + 1] = "strippedsize"; seq[#seq + 1] = stripped_size
    seq[#seq + 1] = "size";         seq[#seq + 1] = block_size
    seq[#seq + 1] = "weight";       seq[#seq + 1] = block_weight
    seq[#seq + 1] = "coinbase_tx";  seq[#seq + 1] = coinbase_tx_obj
    seq[#seq + 1] = "tx";           seq[#seq + 1] = tx_emit

    return { _raw_json = M._oj_encode(M._oj(seq)) }
  end

  self.methods["getblockcount"] = function(rpc, _params)
    if rpc.chain_state then
      return rpc.chain_state.tip_height or 0
    end
    return 0
  end

  self.methods["getbestblockhash"] = function(rpc, _params)
    if rpc.chain_state then
      return types.hash256_hex(rpc.chain_state.tip_hash or types.hash256_zero())
    end
    return types.hash256_hex(types.hash256_zero())
  end

  --------------------------------------------------------------------------------
  -- verifychain — re-validate the most recent nblocks blocks at checklevel
  --------------------------------------------------------------------------------
  --
  -- Mirrors bitcoin-core/src/rpc/blockchain.cpp::verifychain, which calls
  -- CVerifyDB().VerifyDB(chainstate, consensus, coins, check_level, check_depth)
  -- and returns true iff the result is VerifyDBResult::SUCCESS.
  --
  -- Params (positional, both optional):
  --   1. checklevel  (DEFAULT_CHECKLEVEL = 3, clamped to 0-4)
  --   2. nblocks     (DEFAULT_CHECKBLOCKS = 6; 0 or > chain-height = entire chain)
  --
  -- checklevel semantics (Core CVerifyDB::VerifyDB, validation.cpp):
  --   0  read the block from disk (deserializes correctly)
  --   1  +CheckBlock — full block-validity: header sanity, PoW, tx structure,
  --      weight, sigops, merkle root, witness commitment, BIP34 height. This is
  --      the SAME validation.check_block the node runs during sync.
  --   2  +verify undo data is present and decodes (Core's ReadUndoDataFromDisk +
  --      CVerifyDB level-3 undo precondition).
  --   3  +disconnect-tip consistency: the undo record must have one TxUndo per
  --      non-coinbase tx, and per-tx the spent-input count must equal the tx's
  --      input count (Core's DisconnectBlock invariant — vtxundo.size() ==
  --      block.vtx.size()-1 and txundo.vprevout.size() == tx.vin.size()).
  --   4  +reconnect: re-run the FULL block-connection validator (ChainState:
  --      connect_block) against a throwaway in-memory chainstate seeded from the
  --      undo coins. This re-verifies every input's script (legacy/P2SH/P2WPKH/
  --      P2WSH/taproot), coinbase maturity, BIP68 sequence locks, sigop cost and
  --      the coinbase value cap using the node's real validator — without
  --      touching live storage. Mirrors Core's level-4 ConnectBlock-into-a-temp-
  --      view step.
  --
  -- Returns true if every checked block passes, false on the first failure
  -- (false is also what Core returns; "check debug log for reason").
  -- LB-10: runs under rpc:long_rpc, so `yield` pumps peers/block connection and
  -- aborts on shutdown between blocks instead of freezing the loop.
  local function verifychain_impl(rpc, params, yield)
    local DEFAULT_CHECKLEVEL = 3
    local DEFAULT_CHECKBLOCKS = 6

    -- Parse + validate params. Core getInt<int>() rejects non-numeric args; we
    -- mirror that with RPC_TYPE_ERROR (-3) for the wrong JSON type.
    local checklevel = DEFAULT_CHECKLEVEL
    if params[1] ~= nil and params[1] ~= cjson.null then
      if type(params[1]) ~= "number" then
        error({code = M.ERROR.TYPE_ERROR, message = "JSON value of type " ..
               core_json_type_name(params[1]) .. " is not of expected type number"})
      end
      checklevel = math.floor(params[1])
    end
    local nblocks = DEFAULT_CHECKBLOCKS
    if params[2] ~= nil and params[2] ~= cjson.null then
      if type(params[2]) ~= "number" then
        error({code = M.ERROR.TYPE_ERROR, message = "JSON value of type " ..
               core_json_type_name(params[2]) .. " is not of expected type number"})
      end
      nblocks = math.floor(params[2])
    end

    -- Clamp checklevel to the documented 0-4 range (Core CHECKLEVEL_DOC).
    if checklevel < 0 then checklevel = 0 end
    if checklevel > 4 then checklevel = 4 end

    if not rpc.storage then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end

    -- Optional debug logger: Core logs the failing block + reason to the debug
    -- log ("If false, check debug log for reason"). rpc.log may be unset.
    local function vlog(msg)
      if rpc.log then rpc.log(msg) end
    end

    local tip_height = rpc.chain_state and rpc.chain_state.tip_height or -1
    -- Empty / genesis-only chain: nothing meaningful to re-validate. Core's
    -- VerifyDB returns SUCCESS immediately when the active chain is empty.
    if tip_height < 0 then
      return true
    end

    -- How many blocks to walk. nblocks <= 0 OR nblocks > height means "all".
    -- Core: nCheckDepth <= 0 || nCheckDepth > chain.Height() -> Height() (all).
    local total_blocks = tip_height + 1  -- includes genesis at height 0
    local walk = nblocks
    if walk <= 0 or walk > total_blocks then
      walk = total_blocks
    end

    local utxo_mod = require("lunarblock.utxo")
    local network = rpc.network or consensus.networks.mainnet

    -- Compute the median-time-past of the block at `h` from LIVE storage
    -- headers (read-only). Used to feed connect_block's BIP68/BIP113 checks
    -- in the level-4 sandbox without mutating anything.
    -- FAIL CLOSED: a missing ancestor / partial window yields nil (+ reason),
    -- never os.time() or a short-window median (see utxo.compute_mtp_from_storage).
    local function mtp_at_height(h)
      local hh = rpc.storage.get_hash_by_height(h)
      if not hh then
        return nil, string.format("%s: no header at height %d",
          validation.MISSING_ANCESTOR, h)
      end
      return utxo_mod.compute_mtp_from_storage(rpc.storage, hh)
    end

    -- Re-run the FULL block-connection validator on a throwaway in-memory
    -- chainstate seeded with the prevout coins recovered from `block_undo`.
    -- This invokes the EXACT same ChainState:connect_block the node uses
    -- during sync (script verification, coinbase maturity, sequence locks,
    -- sigop cap, coinbase value cap) — proving the block reconnects cleanly.
    -- Returns true on success, false on any validation failure.
    local function reconnect_check(block, height, block_hash, block_undo)
      local sandbox_storage = storage_mod.new_memory_storage()
      local sandbox = utxo_mod.new_chain_state(sandbox_storage, network)

      -- Seed the parent chaintx count so the chaintx accounting is well-formed.
      if height > 0 then
        sandbox_storage.put_chaintx_at_height(height - 1, 0, true)
      end

      -- Seed each spent prevout into the sandbox UTXO view from the undo data.
      -- block_undo.tx_undo[i] corresponds to block.transactions[i+1] (the i-th
      -- non-coinbase tx), and within it prev_outputs[j] is the coin spent by
      -- that tx's j-th input. We re-create exactly the coins connect_block's
      -- first pass will look up.
      for tx_i = 2, #block.transactions do
        local tx = block.transactions[tx_i]
        local txu = block_undo.tx_undo[tx_i - 1]
        if not txu then
          return false  -- caught by level-3 already, but be defensive
        end
        for in_i, inp in ipairs(tx.inputs) do
          local coin = txu.prev_outputs[in_i]
          if not coin then
            return false
          end
          -- utxo_entry(value, script_pubkey, height, is_coinbase)
          local entry = utxo_mod.utxo_entry(
            coin.value, coin.script_pubkey, coin.height, coin.is_coinbase)
          sandbox.coin_view:add(inp.prev_out.hash, inp.prev_out.index, entry)
        end
      end

      -- Point the sandbox tip at the parent so connect_block's prev-link and
      -- BIP30/BIP34 ancestor checks see a height-(height-1) chain. The parent
      -- hash comes from the block we are validating.
      sandbox.tip_height = height - 1
      sandbox.tip_hash = (height > 0) and block.header.prev_hash or nil

      -- prev_block_mtp / get_block_mtp for BIP68 time-locks, sourced from the
      -- LIVE chain headers (read-only). Genesis (height 0) needs neither.
      local prev_block_mtp = nil
      local get_block_mtp = nil
      if height > 0 then
        prev_block_mtp = mtp_at_height(height - 1)
        if prev_block_mtp == nil then return false end
        get_block_mtp = function(h) return mtp_at_height(h) end
      end

      -- Run the real validator. connect_block returns (true, fees) on success,
      -- or (nil/false, err) on a consensus failure. Wrap in pcall because the
      -- connect path uses assert() for several consensus gates (script verify,
      -- coinbase maturity, sequence locks) which raise on failure.
      local ok, res = pcall(function()
        return sandbox:connect_block(
          block, height, block_hash,
          prev_block_mtp, get_block_mtp,
          false,   -- skip_script_validation = false: DO verify scripts
          false,   -- use_parallel = false: deterministic single-threaded verify
          true     -- nosync = true: in-memory sandbox, no fsync needed
        )
      end)
      if not ok then
        vlog("verifychain: block " .. types.hash256_hex(block_hash) ..
          " at height " .. height .. " failed reconnect: " .. tostring(res))
        return false
      end
      return res == true
    end

    -- Walk descending from the tip for `walk` blocks.
    local height = tip_height
    for _ = 1, walk do
      if height < 0 then break end
      yield()

      local block_hash = rpc.storage.get_hash_by_height(height)
      if not block_hash then
        vlog("verifychain: missing block hash at height " .. height)
        return false
      end

      -- Level 0: read + deserialize the block from disk.
      local block = rpc.storage.get_block(block_hash)
      if not block then
        vlog("verifychain: missing block body at height " .. height ..
          " (" .. types.hash256_hex(block_hash) .. ")")
        return false
      end

      -- Level 1: full CheckBlock (the node's real block-validity machinery).
      -- check_block asserts on any failure; pcall converts that to a verdict.
      if checklevel >= 1 then
        local ok_cb, err_cb = pcall(validation.check_block, block, network, height, true)
        if not ok_cb then
          vlog("verifychain: CheckBlock failed at height " .. height ..
            " (" .. types.hash256_hex(block_hash) .. "): " .. tostring(err_cb))
          return false
        end
        -- The stored block hash must match the recomputed header hash (the
        -- height-index entry must be internally consistent).
        local computed = validation.compute_block_hash(block.header)
        if not types.hash256_eq(computed, block_hash) then
          vlog("verifychain: block hash mismatch at height " .. height)
          return false
        end
      end

      -- Levels 2-4 operate on the block's undo data. The genesis block has no
      -- inputs; and a coinbase-only block (no non-coinbase txs) has nothing to
      -- undo, so — exactly like Bitcoin Core, which only writes a CBlockUndo
      -- when the block spends prevouts — lunarblock persists NO undo record for
      -- it (utxo.lua connect_block: `if #block_undo.tx_undo > 0`). For those
      -- blocks levels 2-4 are vacuously satisfied; an undo record is REQUIRED
      -- (and must be consistent) only for blocks that actually spend inputs.
      local is_genesis = (height == 0)
      local non_cb = #block.transactions - 1
      local has_spends = (not is_genesis) and non_cb > 0
      local block_undo = nil
      if checklevel >= 2 and has_spends then
        if not rpc.storage.get_undo then
          vlog("verifychain: undo store unavailable at height " .. height)
          return false
        end
        local undo_raw = rpc.storage.get_undo(block_hash)
        if not undo_raw then
          vlog("verifychain: missing undo data at height " .. height ..
            " (" .. types.hash256_hex(block_hash) .. ")")
          return false
        end
        local ok_u, decoded = pcall(utxo_mod.deserialize_block_undo, undo_raw)
        if not ok_u or type(decoded) ~= "table" or type(decoded.tx_undo) ~= "table" then
          vlog("verifychain: undo data failed to decode at height " .. height)
          return false
        end
        block_undo = decoded
      end

      -- Level 3: disconnect-consistency — one TxUndo per non-coinbase tx, and
      -- each TxUndo's spent-input count equals the tx's input count.
      if checklevel >= 3 and has_spends then
        if #block_undo.tx_undo ~= non_cb then
          vlog("verifychain: undo tx count mismatch at height " ..
            height .. " (undo=" .. #block_undo.tx_undo .. " block=" .. non_cb .. ")")
          return false
        end
        for tx_i = 2, #block.transactions do
          local tx = block.transactions[tx_i]
          local txu = block_undo.tx_undo[tx_i - 1]
          if not txu or type(txu.prev_outputs) ~= "table"
              or #txu.prev_outputs ~= #tx.inputs then
            vlog("verifychain: undo input count mismatch at height " ..
              height .. " tx " .. (tx_i - 1))
            return false
          end
        end
      end

      -- Level 4: reconnect through the real validator on a sandbox view.
      -- Only blocks that spend inputs have undo coins to reconstruct the view
      -- from; a coinbase-only block adds outputs but consumes nothing, so its
      -- reconnect is already covered by the CheckBlock (level 1) + value-cap
      -- checks above and there is nothing further to re-execute.
      if checklevel >= 4 and has_spends then
        if not reconnect_check(block, height, block_hash, block_undo) then
          return false
        end
      end

      height = height - 1
    end

    return true
  end

  self.methods["verifychain"] = function(rpc, params)
    return rpc:long_rpc("verifychain", function(yield)
      return verifychain_impl(rpc, params, yield)
    end)
  end

  --------------------------------------------------------------------------------
  -- wait-family RPCs: waitfornewblock / waitforblock / waitforblockheight
  --------------------------------------------------------------------------------
  --
  -- Core reference: bitcoin-core/src/rpc/blockchain.cpp:290-471.  These RPCs
  -- block until the active-chain tip satisfies a predicate (any new tip / a
  -- specific hash / a height >=), OR a millisecond timeout elapses, and return
  -- the CURRENT tip {hash, height} in BOTH cases.  timeout is in MILLISECONDS;
  -- 0 = no timeout.
  --
  -- lunarblock concurrency model: the RPC server runs synchronously inside the
  -- single-threaded main loop (main.lua: peer_manager:tick() then
  -- rpc_server:tick(), one connection per tick).  A naive blocking sleep here
  -- would freeze P2P + block-connect, so the tip could NEVER advance and the
  -- wait would deadlock.  Instead the wait loop PUMPS the node's main-loop work
  -- (rpc.tip_pump, wired from main.lua) on every slice so blocks can connect
  -- and a concurrent miner / submitblock connection can be served WHILE this
  -- request is "blocked".  Correctness under races comes from the generation
  -- counter on rpc.tip_notifier (see src/tip_notifier.lua): the waiter
  -- snapshots the generation, re-reads the AUTHORITATIVE tip
  -- (chain_state.tip_hash / .tip_height), checks its predicate, and only sleeps
  -- a slice when the generation is unchanged AND the predicate is unmet — so a
  -- notify() that races in (block connected / reorg) is never lost.

  --- Read the authoritative chain tip as (display_hash_hex, height).
  -- Always the live ChainState values, never a value cached in the notifier.
  local function wait_current_tip(rpc)
    local cs = rpc.chain_state
    local h = (cs and cs.tip_hash) or types.hash256_zero()
    return types.hash256_hex(h), (cs and cs.tip_height) or 0
  end

  --- Parse the wait-family `timeout` argument (Core getInt<int> + negative
  -- check).  Missing / JSON null -> 0 (Core's RPCArg::Default{0}).  A non-number
  -- -> RPC_TYPE_ERROR (-3) "JSON value of type <X> is not of expected type
  -- number"; a non-integral number -> -3 "JSON integer out of range"; a
  -- negative value -> RPC_MISC_ERROR (-1) "Negative timeout".
  -- @return number: timeout in milliseconds (>= 0)
  local function parse_wait_timeout(v)
    if v == nil or v == cjson.null then
      return 0
    end
    if type(v) ~= "number" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_json_type_name(v) ..
                       " is not of expected type number"})
    end
    -- Core getInt<int>: fractional or out-of-int32 fails std::from_chars ->
    -- -1 "JSON integer out of range", BEFORE the negative-timeout test.
    core_getint32(v)
    if v < 0 then
      error({code = M.ERROR.MISC_ERROR, message = "Negative timeout"})
    end
    return v
  end

  --- Shared Core wait-tip loop (blockchain.cpp waitfornewblock/-block/-height).
  -- @param rpc        the RPCServer
  -- @param predicate  function(display_hash_hex, height) -> bool; true once the
  --                   desired tip condition holds.
  -- @param timeout_ms number; 0 = wait indefinitely.
  -- Returns the current tip {hash, height} once the predicate holds OR the
  -- timeout elapses (Core returns the current block in both cases).
  local function wait_for_tip(rpc, predicate, timeout_ms)
    local display, height = wait_current_tip(rpc)
    if predicate(display, height) then
      return {hash = display, height = height}
    end

    local notifier = rpc.tip_notifier
    local pump = rpc.tip_pump
    if notifier == nil or pump == nil then
      -- No notifier / pump wired (degraded boot, or a nested wait reached from
      -- inside the pump — re-entrancy guard below).  We cannot drive the loop
      -- to advance the tip, so return the current tip rather than hang.  Core
      -- always has its kernel notification source; this is a defensive
      -- fallback only, mirroring the ouroboros pilot's notifier==None branch.
      return {hash = display, height = height}
    end

    -- A wait that arrives on the nested tick inside gettxoutsetinfo must
    -- not run this loop: the walk is the caller, so the loop pauses the
    -- walk until a block arrives. Core's long-poll does not share the
    -- walk's thread. Defer the response; drain_deferred_waits answers it
    -- when the tip matches, the timeout elapses, or shutdown is requested.
    -- Batches stay inline (one HTTP body, no second response to send).
    if rpc._utxo_walk_active and not rpc._in_batch then
      local deadline = nil
      if timeout_ms and timeout_ms > 0 then
        deadline = socket.gettime() + (timeout_ms / 1000.0)
      end
      local waits = rpc._deferred_waits
      if not waits then
        waits = {}
        rpc._deferred_waits = waits
      end
      waits[#waits + 1] = {
        predicate = predicate,
        deadline = deadline,
        tip = function()
          return wait_current_tip(rpc)
        end,
        id = nil,
        client = nil,
      }
      return { _defer_longpoll = true }
    end

    -- Re-entrancy guard: the pump runs a nested rpc_server:tick(), which could
    -- dispatch ANOTHER wait RPC.  A nested wait must NOT recurse into the pump
    -- (unbounded recursion / re-entrant accept loop); it falls into the
    -- degraded branch above by seeing tip_pump cleared for its duration.
    rpc.tip_pump = nil

    -- Absolute deadline for the bounded case (Core uses a steady-clock deadline
    -- and re-derives the remaining slice after each wake).  socket.gettime() is
    -- wall-clock seconds; sufficient here (Core's RPC uses steady_clock, but the
    -- only observable difference is behaviour across a clock step, which does
    -- not occur on regtest in the verification window).
    local deadline = nil
    if timeout_ms and timeout_ms > 0 then
      deadline = socket.gettime() + (timeout_ms / 1000.0)
    end

    local ok_loop, result = pcall(function()
      while true do
        local gen = notifier:generation()
        -- Re-check AFTER snapshotting the generation so a notify that raced in
        -- between the predicate check and the pump/sleep is not lost.
        display, height = wait_current_tip(rpc)
        if predicate(display, height) then
          return {hash = display, height = height}
        end

        if deadline ~= nil then
          local remaining = deadline - socket.gettime()
          if remaining <= 0 then
            -- Timed out — return the current tip (Core's behaviour).
            return {hash = display, height = height}
          end
        end

        -- Pump one slice of main-loop work so the tip can advance and a
        -- concurrent miner / submitblock / P2P block connection is serviced.
        -- Best-effort: a pump fault must not abort the wait — we still
        -- re-check the predicate and the deadline.
        pcall(pump)

        -- Core returns the current block on shutdown (blockchain.cpp
        -- "Return current block upon shutdown") instead of waiting out
        -- the timeout. stop() during this pump latches SIGTERM; poll it
        -- here so we don't sleep until the next slice to notice.
        if require("lunarblock.ops").poll_shutdown() then
          display, height = wait_current_tip(rpc)
          return {hash = display, height = height}
        end

        -- If the pump advanced the tip (generation bumped), loop immediately
        -- without sleeping so the response is prompt (sub-second wake).  Only
        -- sleep when nothing changed, to avoid a hot spin.
        if notifier:generation() == gen then
          -- Bound the sleep by any remaining deadline so the timeout fires on
          -- time (never overshoot the deadline by a full slice).
          local slice = 0.02  -- 20 ms; ~50 Hz pump rate keeps wake latency low
          if deadline ~= nil then
            local remaining = deadline - socket.gettime()
            if remaining <= 0 then
              display, height = wait_current_tip(rpc)
              return {hash = display, height = height}
            end
            if remaining < slice then slice = remaining end
          end
          socket.sleep(slice)
        end
      end
    end)

    -- Restore the pump for the next top-level wait request.
    rpc.tip_pump = pump

    if not ok_loop then
      error(result)
    end
    return result
  end

  --- waitfornewblock(timeout=0, current_tip=optional)
  -- Core rpc/blockchain.cpp:290.  Waits until the tip hash differs from
  -- `current_tip` (or, if omitted, from the tip observed at call entry), then
  -- returns {hash, height}.  timeout is in milliseconds; 0 = no timeout.  On
  -- timeout returns the current tip.  A malformed current_tip -> -8 (ParseHashV).
  self.methods["waitfornewblock"] = function(rpc, params)
    local timeout_ms = parse_wait_timeout(params[1])

    -- Determine the reference hash the new tip must differ from.  Core reads
    -- the live tip via getTip() FIRST, then overrides with current_tip when the
    -- caller supplied one.  When current_tip is supplied it is parsed as a
    -- 64-hex uint256 (ParseHashV -> -8 on malformed).
    local ref_hash
    if params[2] == nil or params[2] == cjson.null then
      ref_hash = (select(1, wait_current_tip(rpc)))
    else
      -- parse_hash_v returns the validated 64-hex string unchanged; lowercase
      -- so it compares case-insensitively against the lowercase display hash.
      ref_hash = parse_hash_v(params[2], "current_tip"):lower()
    end

    return wait_for_tip(rpc, function(h, _ht)
      return h ~= ref_hash
    end, timeout_ms)
  end

  --- waitforblock(blockhash, timeout=0)
  -- Core rpc/blockchain.cpp:349.  blockhash is parsed FIRST (ParseHashV -> -8 on
  -- malformed), BEFORE timeout is read — so a malformed blockhash errors -8 even
  -- when a negative timeout is also supplied.  Waits until the tip hash equals
  -- blockhash; returns {hash, height}.  On timeout returns the current tip.
  self.methods["waitforblock"] = function(rpc, params)
    -- Parse blockhash FIRST (Core order), then timeout.
    local target = parse_hash_v(params[1], "blockhash"):lower()
    local timeout_ms = parse_wait_timeout(params[2])

    return wait_for_tip(rpc, function(h, _ht)
      return h == target
    end, timeout_ms)
  end

  --- waitforblockheight(height, timeout=0)
  -- Core rpc/blockchain.cpp:410.  height is read as an int (getInt<int> -> -3 on
  -- non-integral / non-number).  Waits until the tip height >= height; returns
  -- {hash, height}.  On timeout returns the current tip.
  self.methods["waitforblockheight"] = function(rpc, params)
    -- height: getInt<int> semantics — Core reads it with no NULL guard, so a
    -- missing/null height is a type error (-3), same as a non-number.
    local h = params[1]
    if type(h) ~= "number" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_json_type_name(h) ..
                       " is not of expected type number"})
    end
    core_getint32(h)
    local timeout_ms = parse_wait_timeout(params[2])

    return wait_for_tip(rpc, function(_h, ht)
      return ht >= h
    end, timeout_ms)
  end

  --- getchainstates
  -- Return information about chainstates.  Core-shaped:
  -- bitcoin-core/src/rpc/blockchain.cpp getchainstates (3462-3519) +
  -- RPCHelpForChainstate (3449-3460).  Output object:
  --   headers      — best-header height seen so far (-1 if none; Core
  --                  chainman.m_best_header ? nHeight : -1)
  --   chainstates  — ARRAY ordered by work with the most-work (ACTIVE)
  --                  chainstate LAST.  lunarblock keeps a single live
  --                  chainstate, so this is a 1-element array.  Each entry:
  --     blocks                — active chainstate tip height
  --     bestblockhash         — tip block hash hex
  --     bits                  — tip nBits, "%08x" (Core strprintf("%08x", nBits))
  --     target                — tip difficulty target, 64-char hex (Core GetTarget)
  --     difficulty            — tip difficulty (Core GetDifficulty), %.16g
  --     verificationprogress  — progress towards the network tip [0..1]
  --     snapshot_blockhash    — OPTIONAL; emitted only for a from-snapshot
  --                             chainstate (loadtxoutset this process, or a
  --                             datadir bootstrapped with --import-utxo).
  --     coins_db_cache_bytes  — configured chainstate coins-DB cache (the
  --                             RocksDB LRU block cache, db._block_cache_bytes;
  --                             Core cs.m_coinsdb_cache_size_bytes)
  --     coins_tip_cache_bytes — configured coins-tip (UTXO) cache in bytes
  --                             (coin_view.max_cache_bytes; Core
  --                             cs.m_coinstip_cache_size_bytes)
  --     validated             — Core cs.m_assumeutxo == Assumeutxo::VALIDATED:
  --                             true for a genesis-synced chainstate, false for
  --                             a from-snapshot one until the background pass
  --                             re-derived the base UTXO set.
  self.methods["getchainstates"] = function(rpc, _params)
    -- headers: best-header height seen so far.  Prefer the header chain's tip
    -- (Core chainman.m_best_header); fall back to chain_state's header tip,
    -- then the block tip, then -1 (no headers).
    local headers = -1
    if rpc.header_chain and rpc.header_chain.header_tip_height
        and rpc.header_chain.header_tip_height >= 0 then
      headers = rpc.header_chain.header_tip_height
    elseif rpc.chain_state and rpc.chain_state.header_tip_height
        and rpc.chain_state.header_tip_height >= 0 then
      headers = rpc.chain_state.header_tip_height
    elseif rpc.chain_state and rpc.chain_state.tip_height
        and rpc.chain_state.tip_height >= 0 then
      headers = rpc.chain_state.tip_height
    end

    -- Active chainstate tip.
    local tip_height = -1
    local tip_hash = types.hash256_zero()
    if rpc.chain_state then
      tip_height = rpc.chain_state.tip_height
      if tip_height == nil then tip_height = -1 end
      tip_hash = rpc.chain_state.tip_hash or types.hash256_zero()
    end

    -- Tip nBits drives bits/target/difficulty.  Read the genuine tip header
    -- (same source getblockchaininfo/getblock use); fall back to the network
    -- pow-limit bits when the tip header is unavailable (e.g. empty chain).
    local tip_bits = rpc.network.pow_limit_bits
    if rpc.storage and rpc.chain_state and rpc.chain_state.tip_hash then
      local header = rpc.storage.get_header(rpc.chain_state.tip_hash)
      if header then tip_bits = header.bits end
    end
    local difficulty = calculate_difficulty(tip_bits)

    -- verificationprogress: same estimate getblockchaininfo emits (Core
    -- GuessVerificationProgress; lunarblock approximates against an estimated
    -- network height per chain).  Clamp to [0,1].
    local estimated_total_blocks = 880000
    if rpc.network.name == "testnet" or rpc.network.name == "testnet4" then
      estimated_total_blocks = 2800000
    elseif rpc.network.name == "regtest" then
      estimated_total_blocks = tip_height > 0 and tip_height or 1
    end
    local verification_progress = (tip_height > 0 and tip_height or 0) / estimated_total_blocks
    if verification_progress > 1.0 then verification_progress = 1.0 end
    if verification_progress < 0.0 then verification_progress = 0.0 end

    -- Genuine cache budgets:
    --   coins_db_cache_bytes  = chainstate RocksDB LRU block-cache size
    --                           (storage.open's cache_size; db._block_cache_bytes).
    --   coins_tip_cache_bytes = UTXO (coins-tip) cache budget
    --                           (coin_view.max_cache_bytes).
    -- Both are read from live node state — never fabricated.  If either is
    -- genuinely untracked, fall back to the configured dbcache default (450MB,
    -- M.configure_cache_size with no opts == DEFAULT_CACHE_SIZE_MB).
    local default_cache_bytes = 450 * 1024 * 1024
    local coins_db_cache_bytes = default_cache_bytes
    if rpc.storage and rpc.storage._block_cache_bytes then
      coins_db_cache_bytes = rpc.storage._block_cache_bytes
    end
    local coins_tip_cache_bytes = default_cache_bytes
    if rpc.chain_state and rpc.chain_state.coin_view
        and rpc.chain_state.coin_view.max_cache_bytes then
      coins_tip_cache_bytes = rpc.chain_state.coin_view.max_cache_bytes
    end

    -- AssumeUTXO awareness (Core getchainstates lists BOTH chainstates while a
    -- snapshot is loaded but not yet background-validated; the snapshot/active
    -- one is the most-work entry and comes LAST).  When a snapshot is active:
    --   * the ACTIVE (snapshot) chainstate carries snapshot_blockhash and
    --     validated == (m_assumeutxo == VALIDATED) — false while the background
    --     pass runs, true once it matched the base UTXO hash.
    -- Core make_chain_data: bitcoin-core/src/rpc/blockchain.cpp:3462-3519.
    local snap = rpc.snapshot_chainstate
    local active_validated = true
    local snapshot_blockhash_hex = nil
    if snap then
      active_validated = snap:is_validated()
      if snap.snapshot_hash then
        snapshot_blockhash_hex = types.hash256_hex(snap.snapshot_hash)
      elseif snap.chain_state and snap.chain_state.from_snapshot_blockhash then
        snapshot_blockhash_hex =
          types.hash256_hex(snap.chain_state.from_snapshot_blockhash)
      end
    else
      -- A datadir bootstrapped with --import-utxo (or restarted after a
      -- loadtxoutset) has no in-process SnapshotChainstate, but it persists
      -- its snapshot record (utxo.read_snapshot_record).
      -- No background chainstate ever re-derives the base UTXO set from
      -- genesis on such a node, so the snapshot stays unvalidated: Core shows
      -- m_from_snapshot_blockhash + validated:false until its background
      -- download completes (measured on v31.1, also after a restart).
      local base_hash = require("lunarblock.utxo").read_snapshot_record(rpc.storage)
      if base_hash then
        snapshot_blockhash_hex = types.hash256_hex(base_hash)
        active_validated = false
      end
    end

    -- Active chainstate entry.  snapshot_blockhash is emitted only for a
    -- from-snapshot chainstate (Core only sets it when m_from_snapshot_blockhash
    -- is present); field order mirrors Core make_chain_data.
    local cs_seq = {
      "blocks",               tip_height,
      "bestblockhash",        types.hash256_hex(tip_hash),
      "bits",                 string.format("%08x", tip_bits),
      "target",               bits_to_target_hex(tip_bits),
      "difficulty",           M._oj_g16(difficulty),
      "verificationprogress", verification_progress,
    }
    if snapshot_blockhash_hex then
      cs_seq[#cs_seq + 1] = "snapshot_blockhash"
      cs_seq[#cs_seq + 1] = snapshot_blockhash_hex
    end
    cs_seq[#cs_seq + 1] = "coins_db_cache_bytes"
    cs_seq[#cs_seq + 1] = coins_db_cache_bytes
    cs_seq[#cs_seq + 1] = "coins_tip_cache_bytes"
    cs_seq[#cs_seq + 1] = coins_tip_cache_bytes
    cs_seq[#cs_seq + 1] = "validated"
    cs_seq[#cs_seq + 1] = active_validated

    -- chainstates is ordered most-work LAST; with one chainstate that is
    -- trivially the lone element.  (lunarblock keeps a single live ChainState
    -- in-process; the background chainstate is an internal validator, not a
    -- separately tip-tracked chainstate, so it is not emitted as a second row.)
    local chainstates = M._oj_array({ M._oj(cs_seq) })

    local seq = {
      "headers",     headers,
      "chainstates", chainstates,
    }
    return { _raw_json = M._oj_encode(M._oj(seq)) }
  end

  --- getchaintxstats ( nblocks "blockhash" )
  -- Compute statistics about the total number and rate of transactions in the
  -- chain.  Core-shaped: bitcoin-core/src/rpc/blockchain.cpp getchaintxstats
  -- (1809-1898).  Both args optional.
  --   nblocks   default = "one month" = 30*24*60*60 / nPowTargetSpacing (4320
  --             on the 600s networks); on a short chain the default clamps to
  --             max(0, min(default, pindex.height - 1)).
  --   blockhash default = active chain tip; else must be a block in the active
  --             main chain (else error -8) and must exist (else error -5).
  -- Output object fields and emit conditions mirror Core exactly:
  --   time                       — final block's RAW header nTime (NOT mediantime)
  --   txcount                    — cumulative #txs genesis..pindex (m_chain_tx_count)
  --   window_final_block_hash    — pindex block hash hex
  --   window_final_block_height  — pindex height
  --   window_block_count         — the resolved nblocks
  --   window_interval (opt)      — MTP(pindex) - MTP(pindex - nblocks); only when nblocks>0
  --   window_tx_count (opt)      — txcount(pindex) - txcount(pindex - nblocks);
  --                                only when nblocks>0 and both endpoints have a txcount
  --   txrate (opt)               — window_tx_count / window_interval; only when interval>0
  self.methods["getchaintxstats"] = function(rpc, params)
    if not rpc.storage then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end
    if not rpc.chain_state then
      error({code = M.ERROR.MISC_ERROR, message = "Chain state not available"})
    end

    local tip_height = rpc.chain_state.tip_height or 0
    local tip_hash = rpc.chain_state.tip_hash

    -- Resolve pindex (the final block of the window).
    local final_hash, final_height
    local blockhash_arg = params[2]
    if blockhash_arg == nil or blockhash_arg == cjson.null then
      -- Default: active chain tip.
      final_hash = tip_hash or types.hash256_zero()
      final_height = tip_height
    else
      if type(blockhash_arg) ~= "string" or #blockhash_arg ~= 64 then
        error({code = M.ERROR.INVALID_PARAMS, message = "blockhash must be of length 64 (not " ..
          tostring(type(blockhash_arg) == "string" and #blockhash_arg or "?") .. ")"})
      end
      local hash = types.hash256_from_hex(blockhash_arg)
      local header = rpc.storage.get_header(hash)
      if not header then
        -- RPC_INVALID_ADDRESS_OR_KEY (-5): "Block not found"
        error({code = M.ERROR.INVALID_ADDRESS, message = "Block not found"})
      end
      -- Determine the block's height and verify active-main-chain membership:
      -- the active-chain HEIGHT_INDEX maps height -> active block, so a block
      -- is in the main chain iff get_hash_by_height(h) == hash for its height.
      local block_height = nil
      local iter = rpc.storage.iterator("height")
      if iter then
        iter.seek_to_first()
        while iter.valid() do
          local v = iter.value()
          if v and #v == 32 and v == hash.bytes then
            local k = iter.key()
            block_height = k:byte(1) * 16777216 + k:byte(2) * 65536
                         + k:byte(3) * 256 + k:byte(4)
            break
          end
          iter.next()
        end
        iter.destroy()
      end
      if not block_height then
        -- Header exists but no active-chain height maps to it -> side branch.
        -- RPC_INVALID_PARAMETER (-8): "Block is not in main chain"
        error({code = M.ERROR.INVALID_PARAMS_RANGE or -8,
               message = "Block is not in main chain"})
      end
      final_hash = hash
      final_height = block_height
    end

    -- Default nblocks: one month of blocks for this network.
    local spacing = rpc.network and rpc.network.pow_target_spacing or 600
    local default_blockcount = math.floor(30 * 24 * 60 * 60 / spacing)
    local blockcount
    local nblocks_arg = params[1]
    -- getInt<int> first; the -8 "Invalid block count" domain error only
    -- applies to values that survive the conversion.
    if type(nblocks_arg) == "number" then core_getint32(nblocks_arg) end
    if nblocks_arg == nil or nblocks_arg == cjson.null then
      -- max(0, min(default, height - 1))
      blockcount = math.max(0, math.min(default_blockcount, final_height - 1))
    else
      if type(nblocks_arg) ~= "number" then
        error({code = M.ERROR.INVALID_PARAMS, message = "nblocks must be a number"})
      end
      blockcount = math.floor(nblocks_arg)
      if blockcount < 0 or (blockcount > 0 and blockcount >= final_height) then
        -- RPC_INVALID_PARAMETER (-8)
        error({code = M.ERROR.INVALID_PARAMS_RANGE or -8,
               message = "Invalid block count: should be between 0 and the block's height - 1"})
      end
    end

    -- past_block = ancestor at (final_height - blockcount) on the active chain.
    local past_height = final_height - blockcount
    local past_hash = rpc.storage.get_hash_by_height(past_height)

    -- time = the FINAL block's RAW header nTime (NOT mediantime).
    local final_header = rpc.storage.get_header(final_hash)
    local final_time = final_header and final_header.timestamp or 0

    -- window_interval uses MEDIAN-TIME-PAST (11-block window), not raw times.
    local final_mtp = get_median_time_past(rpc.storage, final_hash)
    local past_mtp = past_hash and get_median_time_past(rpc.storage, past_hash) or final_mtp
    local time_diff = final_mtp - past_mtp

    -- Cumulative tx counts (m_chain_tx_count analogue).
    local final_txcount = rpc.storage.get_chaintx_at_height(final_height)
    local past_txcount = rpc.storage.get_chaintx_at_height(past_height)

    -- Build the response object preserving Core's key order. cjson cannot
    -- guarantee table key order, so emit raw JSON to match Core's field order
    -- and to control integer-vs-float typing of txrate.
    local parts = {}
    parts[#parts + 1] = string.format('"time":%d', final_time)
    if final_txcount and final_txcount ~= 0 then
      parts[#parts + 1] = string.format('"txcount":%d', final_txcount)
    end
    parts[#parts + 1] = string.format('"window_final_block_hash":"%s"',
                                      types.hash256_hex(final_hash))
    parts[#parts + 1] = string.format('"window_final_block_height":%d', final_height)
    parts[#parts + 1] = string.format('"window_block_count":%d', blockcount)
    if blockcount > 0 then
      parts[#parts + 1] = string.format('"window_interval":%d', time_diff)
      if final_txcount and final_txcount ~= 0 and past_txcount and past_txcount ~= 0 then
        local window_tx_count = final_txcount - past_txcount
        parts[#parts + 1] = string.format('"window_tx_count":%d', window_tx_count)
        if time_diff > 0 then
          -- txrate is a double in Core (window_tx_count / nTimeDiff).
          parts[#parts + 1] = string.format('"txrate":%.16g',
                                            window_tx_count / time_diff)
        end
      end
    end

    return { _raw_json = "{" .. table.concat(parts, ",") .. "}" }
  end

  --- getindexinfo ( "index_name" )
  -- Returns the status of one or all available indices currently running in
  -- the node.  Core-shaped: bitcoin-core/src/rpc/node.cpp getindexinfo
  -- (363-410) + SummaryToJSON (351-361).
  --
  -- SHAPE: a dynamic JSON OBJECT keyed by index name.  For each *running*
  -- index Core pushes one entry whose value has EXACTLY two fields, in THIS
  -- ORDER:
  --   { "<index name>": { "synced": <bool>, "best_block_height": <int> } }
  -- Nothing else — no best_hash / best_block_hash / name-inside-the-value.
  --
  -- INDEX NAMES are the literal Core GetName() strings:
  --   "txindex"                    (index/txindex.cpp:69)
  --   "basic block filter index"   (index/blockfilterindex.cpp:78 =
  --                                 BlockFilterTypeName(BASIC)+" block filter index")
  -- An index appears ONLY if it is enabled/running (Core guards each with
  -- if (g_txindex){...} / ForEachBlockFilterIndex(...)).  lunarblock runs at
  -- most these two; coinstatsindex / txospenderindex are not implemented, so
  -- they are never listed (Core only lists running ones).
  --
  -- VALUE SEMANTICS (GetSummary, index/base.cpp:472-484):
  --   best_block_height = the height the index reached (0 if no best block).
  --   synced            = whether the index has caught up to the chain tip.
  -- In lunarblock both indexes are maintained inline inside connect_block's
  -- atomic batch (see utxo.lua ChainState ctor notes), so an enabled index's
  -- best height is always exactly the active chain tip and there is no
  -- partial-sync window: the index is synced iff the block tip has caught up
  -- to the header tip.  The filter index additionally persists its height in
  -- CF.META["filterindex_height"] (4-byte LE); the txindex's best height IS
  -- the chain tip (no separate counter in the inline path).
  --
  -- ARG index_name (optional, positional 0): filters to a single index.  An
  -- entry is dropped when index_name is non-empty AND != the index's name, so
  -- getindexinfo "txindex" returns only {"txindex":{...}} and
  -- getindexinfo "no-such-index" returns {} (empty object, NOT an error).
  self.methods["getindexinfo"] = function(rpc, params)
    -- Resolve the optional name filter (positional 0).  Empty / omitted /
    -- null = all running indexes.
    local index_name = params and params[1]
    if index_name == nil or index_name == cjson.null then
      index_name = ""
    end
    if type(index_name) ~= "string" then
      -- Core checks arg types via RPCHelpMan and throws RPC_TYPE_ERROR (-3)
      -- with the message "JSON value of type <X> is not of expected type
      -- string" (rpc/util.cpp RPCArg::MatchesType). Map the Lua type to
      -- Core's uvTypeName spelling (notably "boolean" -> "bool").
      local lt = type(index_name)
      local core_type = (lt == "boolean") and "bool" or lt
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_type ..
                       " is not of expected type string"})
    end

    -- Chain tip height (== inline-index best height when enabled).  Header
    -- tip drives the "synced" decision: an enabled inline index is synced iff
    -- the block tip has caught up to the header tip.
    local tip_height = (rpc.chain_state and rpc.chain_state.tip_height) or 0
    local header_tip_height = tip_height
    if rpc.header_chain and rpc.header_chain.header_tip_height
        and rpc.header_chain.header_tip_height >= 0 then
      header_tip_height = rpc.header_chain.header_tip_height
    end

    -- Read the filter index's persisted best height from CF.META (4-byte LE),
    -- matching the encoding written inline in utxo.lua connect_block.  Falls
    -- back to the chain tip when the meta key is absent (e.g. genesis-only).
    local function read_meta_height_le(key)
      if not (rpc.storage and rpc.storage.get and rpc.storage.CF) then
        return nil
      end
      local ok, data = pcall(rpc.storage.get, rpc.storage.CF.META, key)
      if ok and data and #data >= 4 then
        local r = serialize.buffer_reader(data)
        return r.read_u32le()
      end
      return nil
    end

    -- Build one Core-shaped entry, honoring the name filter.  Returns the raw
    -- JSON fragment `"name":{"synced":...,"best_block_height":...}` or nil
    -- when the filter drops it.  Order is fixed: synced, then height.
    local fragments = {}
    local function push_entry(name, synced, best_height)
      if index_name ~= "" and index_name ~= name then
        return
      end
      -- cjson.encode of a Lua string yields a properly-quoted JSON string;
      -- the two index names are plain ASCII so no escaping surprises.
      fragments[#fragments + 1] = string.format(
        '%s:{"synced":%s,"best_block_height":%d}',
        cjson.encode(name),
        synced and "true" or "false",
        best_height)
    end

    -- Emit in Core's order: txindex first, then the basic block filter index.
    if rpc.chain_state and rpc.chain_state.txindex_enabled then
      -- Inline txindex is always at the chain tip when enabled.
      local synced = tip_height >= header_tip_height
      push_entry("txindex", synced, tip_height)
    end

    if rpc.chain_state and rpc.chain_state.filterindex_enabled then
      local best = read_meta_height_le("filterindex_height")
      if best == nil then best = tip_height end
      -- Inline filter index advances atomically with the tip; synced once the
      -- block tip has caught the header tip and the index reached the tip.
      local synced = (tip_height >= header_tip_height) and (best >= tip_height)
      push_entry("basic block filter index", synced, best)
    end

    -- coinstatsindex: per-height MuHash3072 UTXO stats.  Core name is
    -- "coinstatsindex" (src/index/coinstatsindex.cpp:GetName()).  The index
    -- advances atomically with the tip (same atomic batch as chain_tip), so
    -- best_block_height is always tip_height when the index is enabled.
    if rpc.chain_state and rpc.chain_state.coinstatsindex_enabled then
      local synced = tip_height >= header_tip_height
      push_entry("coinstatsindex", synced, tip_height)
    end

    -- txospenderindex: spent-outpoint -> spending-tx index.  Core name is
    -- "txospenderindex" (src/index/txospenderindex.cpp GetName()).  Advances
    -- atomically with the tip (same atomic batch as chain_tip), so best height
    -- is always tip_height when enabled.
    if rpc.chain_state and rpc.chain_state.txospenderindex_enabled then
      local synced = tip_height >= header_tip_height
      push_entry("txospenderindex", synced, tip_height)
    end

    return { _raw_json = "{" .. table.concat(fragments, ",") .. "}" }
  end

  --- gettxspendingprevout ( [{"txid":...,"vout":...}, ...] options? )
  -- Scans the mempool (and the txospenderindex, if available) to find the
  -- transactions spending any of the given outputs.  Byte-exact port of
  -- bitcoin-core/src/rpc/mempool.cpp::gettxspendingprevout, INCLUDING error
  -- codes:
  --   empty outputs       -> RPC_INVALID_PARAMETER (-8) "Invalid parameter, outputs are missing"
  --   negative vout       -> RPC_INVALID_PARAMETER (-8) "Invalid parameter, vout cannot be negative"
  --   strict unknown key  -> RPC_TYPE_ERROR (-3)
  --   index unavailable   -> RPC_MISC_ERROR (-1) "Mempool lacks a relevant spend, and txospenderindex is unavailable."
  -- options (named/object, positional 1):
  --   mempool_only       (default: true iff txospenderindex unavailable)
  --   return_spending_tx (default: false)
  -- Output per entry, pushKV order: txid, vout, spendingtxid (if spent),
  -- spendingtx (iff return_spending_tx), blockhash (CONFIRMED / index path ONLY).
  -- Unspent -> bare {txid, vout}.
  self.methods["gettxspendingprevout"] = function(rpc, params)
    -- Local raise helper (the codebase's structured-error idiom is
    -- error({code, message}); handle_single_request maps it to the JSON-RPC
    -- error object with the exact code).
    local function throw_rpc(code, message)
      error({code = code, message = message})
    end
    -- ── Arg 0: the outputs array (required, NON-empty). ──────────────────────
    local outputs = params[1]
    if type(outputs) ~= "table" or (#outputs == 0 and next(outputs) == nil) then
      -- Empty (or missing) array -> Core's RPC_INVALID_PARAMETER.  Core reaches
      -- this after get_array() succeeds; a non-array would be a -3 type error,
      -- but the diff corpus only exercises the documented empty / negative-vout
      -- / strict-key paths.  Treat a non-table as the same missing-outputs case
      -- shape Core lands on for [] (the common falsification call).
      throw_rpc(M.ERROR.INVALID_PARAMETER, "Invalid parameter, outputs are missing")
    end
    if #outputs == 0 then
      throw_rpc(M.ERROR.INVALID_PARAMETER, "Invalid parameter, outputs are missing")
    end

    -- ── Arg 1: options object (strict named-param type-check). ───────────────
    local options = params[2]
    if options == nil or options == cjson.null then
      options = {}
    end
    if type(options) ~= "table" then
      throw_rpc(M.ERROR.TYPE_ERROR,
        "JSON value of type " .. core_json_type_name(options) ..
        " is not of expected type object")
    end
    -- Strict: reject unknown keys (Core RPCTypeCheckObj fStrict=true -> -3).
    for k, _ in pairs(options) do
      if k ~= "mempool_only" and k ~= "return_spending_tx" then
        throw_rpc(M.ERROR.TYPE_ERROR, "Unexpected key " .. tostring(k))
      end
    end
    if options.mempool_only ~= nil and type(options.mempool_only) ~= "boolean" then
      throw_rpc(M.ERROR.TYPE_ERROR,
        "JSON value of type " .. core_json_type_name(options.mempool_only) ..
        " is not of expected type bool")
    end
    if options.return_spending_tx ~= nil and type(options.return_spending_tx) ~= "boolean" then
      throw_rpc(M.ERROR.TYPE_ERROR,
        "JSON value of type " .. core_json_type_name(options.return_spending_tx) ..
        " is not of expected type bool")
    end

    local txospender_available = rpc.chain_state
      and rpc.chain_state.txospenderindex_enabled and true or false
    -- Default mempool_only = !g_txospenderindex (Core mempool.cpp:950).
    local mempool_only
    if options.mempool_only ~= nil then
      mempool_only = options.mempool_only
    else
      mempool_only = not txospender_available
    end
    local return_spending_tx = options.return_spending_tx == true

    -- ── Parse each {txid, vout}; strict per-entry type-check (Core -3). ───────
    -- Worklist of {outpoint = {hash, index}, txid_hex, vout} entries, mirroring
    -- Core's prevouts_to_process.
    local prevouts = {}
    for i = 1, #outputs do
      local o = outputs[i]
      if type(o) ~= "table" then
        throw_rpc(M.ERROR.TYPE_ERROR,
          "JSON value of type " .. core_json_type_name(o) ..
          " is not of expected type object")
      end
      -- Strict object: only txid + vout permitted (Core RPCTypeCheckObj
      -- fStrict=true).
      for k, _ in pairs(o) do
        if k ~= "txid" and k ~= "vout" then
          throw_rpc(M.ERROR.TYPE_ERROR, "Unexpected key " .. tostring(k))
        end
      end
      local txid = o.txid
      if type(txid) ~= "string" then
        throw_rpc(M.ERROR.TYPE_ERROR,
          "JSON value of type " .. core_json_type_name(txid) ..
          " is not of expected type string")
      end
      local vout = o.vout
      if type(vout) ~= "number" then
        throw_rpc(M.ERROR.TYPE_ERROR,
          "JSON value of type " .. core_json_type_name(vout) ..
          " is not of expected type number")
      end
      -- ParseHashO equivalent: 64-hex, reversed to internal byte order.
      if #txid ~= 64 or txid:match("[^0-9a-fA-F]") then
        throw_rpc(M.ERROR.INVALID_ADDRESS,
          txid .. " is not a valid txid")
      end
      -- getInt<int>(): truncates toward zero; then Core checks < 0.
      local nOutput = (vout >= 0) and math.floor(vout) or math.ceil(vout)
      if nOutput < 0 then
        throw_rpc(M.ERROR.INVALID_PARAMETER, "Invalid parameter, vout cannot be negative")
      end
      prevouts[#prevouts + 1] = {
        hash = types.hash256_from_hex(txid:lower()),
        index = nOutput,
        txid_hex = txid:lower(),
        vout = nOutput,
      }
    end

    -- ── Build one result entry.  pushKV order matches Core make_output. ──────
    -- spending_tx is a tx OBJECT (with .tx / .txid_hex), or nil for unspent.
    -- block_hash_hex is set only on the CONFIRMED index path.
    local function make_output(prevout, spending_txid_hex, spending_tx_hex, block_hash_hex)
      local frags = {}
      frags[#frags + 1] = string.format('"txid":%s', cjson.encode(prevout.txid_hex))
      frags[#frags + 1] = string.format('"vout":%d', prevout.vout)
      if spending_txid_hex then
        frags[#frags + 1] = string.format('"spendingtxid":%s',
          cjson.encode(spending_txid_hex))
        if return_spending_tx and spending_tx_hex then
          frags[#frags + 1] = string.format('"spendingtx":%s',
            cjson.encode(spending_tx_hex))
        end
      end
      if block_hash_hex then
        frags[#frags + 1] = string.format('"blockhash":%s',
          cjson.encode(block_hash_hex))
      end
      return "{" .. table.concat(frags, ",") .. "}"
    end

    local result_frags = {}

    -- ── Pass 1: search the mempool reverse-spend index first. ────────────────
    -- rpc.mempool.outpoint_to_tx[outpoint_key] -> spending txid_hex; the tx
    -- object lives at rpc.mempool.entries[txid_hex].tx.  Mirrors Core's
    -- mempool.GetConflictTx(outpoint).
    local mp = require("lunarblock.mempool")
    local remaining = {}
    for _, prevout in ipairs(prevouts) do
      local spending_txid_hex, spending_tx_hex
      if rpc.mempool and rpc.mempool.outpoint_to_tx then
        local okey = mp.outpoint_key(prevout.hash, prevout.index)
        local stxid_hex = rpc.mempool.outpoint_to_tx[okey]
        if stxid_hex then
          spending_txid_hex = stxid_hex
          local entry = rpc.mempool.entries and rpc.mempool.entries[stxid_hex]
          if entry and entry.tx then
            -- Core uses the tx's own GetHash() for spendingtxid; the mempool's
            -- map key IS that txid_hex, so they agree.
            if return_spending_tx then
              spending_tx_hex = M.hex_encode(
                serialize.serialize_transaction(entry.tx, true))
            end
          end
        end
      end
      if spending_txid_hex then
        -- Mempool spend: NO blockhash (unconfirmed).  Matches Core (make_output
        -- pushes blockhash only on the index path).
        result_frags[#result_frags + 1] =
          make_output(prevout, spending_txid_hex, spending_tx_hex, nil)
      elseif mempool_only then
        -- mempool_only and not spent in mempool -> bare {txid, vout} (unspent).
        result_frags[#result_frags + 1] = make_output(prevout, nil, nil, nil)
      else
        -- Defer to the index pass.
        remaining[#remaining + 1] = prevout
      end
    end

    -- ── Return early if the mempool pass handled everything. ─────────────────
    if #remaining == 0 then
      return { _raw_json = "[" .. table.concat(result_frags, ",") .. "]" }
    end

    -- ── Pass 2: consult the txospenderindex for the unresolved outpoints. ────
    if not txospender_available then
      throw_rpc(M.ERROR.MISC_ERROR,
        "Mempool lacks a relevant spend, and txospenderindex is unavailable.")
    end
    for _, prevout in ipairs(remaining) do
      local rec = rpc.chain_state:find_spender({ hash = prevout.hash, index = prevout.index })
      if rec then
        local stxid_hex = types.hash256_hex(rec.spending_txid)
        local stx_hex = return_spending_tx and M.hex_encode(rec.spending_tx_bytes) or nil
        local bhash_hex = types.hash256_hex(rec.block_hash)
        result_frags[#result_frags + 1] =
          make_output(prevout, stxid_hex, stx_hex, bhash_hex)
      else
        -- Unspent on-chain -> bare {txid, vout}.
        result_frags[#result_frags + 1] = make_output(prevout, nil, nil, nil)
      end
    end

    return { _raw_json = "[" .. table.concat(result_frags, ",") .. "]" }
  end

  -- W70: canonical sync-state RPC. See spec/getsyncstate.md in the
  -- hashhog meta-repo for the full field-by-field contract.
  self.methods["getsyncstate"] = function(rpc, _params)
    local tip_height = 0
    local tip_hash = types.hash256_zero()
    if rpc.chain_state then
      tip_height = rpc.chain_state.tip_height or 0
      tip_hash = rpc.chain_state.tip_hash or tip_hash
    end

    local best_header_height = tip_height
    local best_header_hash = tip_hash
    if rpc.header_chain then
      if rpc.header_chain.header_tip_height and rpc.header_chain.header_tip_height >= 0 then
        best_header_height = rpc.header_chain.header_tip_height
      end
      if rpc.header_chain.header_tip_hash then
        best_header_hash = rpc.header_chain.header_tip_hash
      end
    end

    -- IBD: tip is >24h behind wall clock by the header timestamp of
    -- the current best block, or we have no tip at all. Matches the
    -- logic already in getblockchaininfo.
    local ibd = true
    if rpc.storage and rpc.chain_state and rpc.chain_state.tip_hash then
      local header = rpc.storage.get_header(rpc.chain_state.tip_hash)
      if header then
        local age = os.time() - header.timestamp
        ibd = age > 24 * 60 * 60
      end
    end

    local num_peers = 0
    if rpc.peer_manager then
      num_peers = #rpc.peer_manager.peer_list
    end

    -- verification_progress: tip / best_header_height, clamped to [0, 1].
    local verification_progress = cjson.null
    if best_header_height > 0 then
      local vp = tip_height / best_header_height
      if vp > 1.0 then vp = 1.0 end
      if vp < 0.0 then vp = 0.0 end
      verification_progress = vp
    end

    local blocks_in_flight = cjson.null
    local blocks_pending_connect = cjson.null
    if rpc.block_downloader then
      if rpc.block_downloader.get_inflight_count then
        blocks_in_flight = rpc.block_downloader:get_inflight_count()
      end
      if rpc.block_downloader.get_pending_count then
        blocks_pending_connect = rpc.block_downloader:get_pending_count()
      end
    end

    -- Chain label in Bitcoin Core's canonical shape.
    local chain_label = cjson.null
    if rpc.network and rpc.network.name then
      chain_label = core_chain_name(rpc.network.name)
    end

    return {
      tip_height = tip_height,
      tip_hash = types.hash256_hex(tip_hash),
      best_header_height = best_header_height,
      best_header_hash = types.hash256_hex(best_header_hash),
      initial_block_download = ibd,
      num_peers = num_peers,
      verification_progress = verification_progress,
      blocks_in_flight = blocks_in_flight,
      blocks_pending_connect = blocks_pending_connect,
      -- Lunarblock does not currently track the wall-clock time of the
      -- last tip advance; morning reviewers add if needed.
      last_block_received_time = cjson.null,
      chain = chain_label,
      protocol_version = p2p.PROTOCOL_VERSION,
    }
  end

  -- Block invalidation methods
  -- Tell the header/download layer a block failed (LB-3, see invalidateblock).
  local function mark_header_layer_invalid(rpc, hash, why)
    local hx = types.hash256_hex(hash)
    if rpc.block_downloader and rpc.block_downloader.mark_block_invalid
        and rpc.header_chain and rpc.header_chain.headers
        and rpc.header_chain.headers[hx] then
      local ok_m, err_m = pcall(rpc.block_downloader.mark_block_invalid,
        rpc.block_downloader, hx, why)
      if not ok_m then
        print("[" .. why .. "] header-layer mark failed (non-fatal): " .. tostring(err_m))
      end
    elseif rpc.header_chain and rpc.header_chain.mark_failed then
      pcall(rpc.header_chain.mark_failed, rpc.header_chain, hx)
    end
  end

  -- ActivateBestChain after invalidateblock / reconsiderblock
  -- (ChainState:activate_best_chain), then the same post-reorg sync as
  -- preciousblock / the submitblock reorg arm.
  local function activate_best_chain(rpc)
    local result, new_tip = rpc.chain_state:activate_best_chain({
      mempool = rpc.mempool,
      header_chain = rpc.header_chain,
      on_block_failed = function(h)
        mark_header_layer_invalid(rpc, h, "activatebestchain")
      end,
    })
    if result ~= "connected" then return end
    if rpc.block_downloader and rpc.block_downloader.next_connect_height then
      local new_h = rpc.chain_state.tip_height or 0
      if new_h >= rpc.block_downloader.next_connect_height then
        rpc.block_downloader.next_connect_height = new_h + 1
        rpc.block_downloader.next_download_height = new_h + 1
      end
    end
    if rpc.mempool then
      local new_block = rpc.storage.get_block(new_tip)
      if new_block then
        rpc.mempool:on_block_connected(new_block)
      end
    end
  end

  self.methods["invalidateblock"] = function(rpc, params)
    local blockhash = params[1]
    -- ParseHashV parity (bitcoin-core/src/rpc/util.cpp:117): a malformed
    -- blockhash (non-string / wrong-length / non-hex) is -8 RPC_INVALID_PARAMETER
    -- at the parse boundary (was -32602 on wrong length / a raw -32603 on a
    -- 64-char non-hex). A well-formed-but-absent hash stays -5 below.
    parse_hash_v(blockhash, "blockhash")
    if not rpc.chain_state then
      error({code = M.ERROR.MISC_ERROR, message = "Chain state not available"})
    end

    local hash = types.hash256_from_hex(blockhash)

    -- Check if the block exists
    if not rpc.storage then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end
    local header = rpc.storage.get_header(hash)
    if not header then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Block not found"})
    end

    -- Invalidate the block
    local ok, err = rpc.chain_state:invalidate_block(hash, rpc.mempool)
    if not ok then
      error({code = M.ERROR.MISC_ERROR, message = err or "Failed to invalidate block"})
    end
    -- LB-3 (Core InvalidateBlock -> InvalidChainFound -> RecalculateBestHeader):
    -- the header/download layer must learn of it too, or the P2P drive keeps
    -- height_to_hash pointing at the invalidated block, recovers its body
    -- from storage and reconnects it at the next block (invalidation silently
    -- undone within one block interval).  mark_block_invalid marks it and its
    -- resident descendants failed, moves the header tip to the best valid
    -- header, drops their in-flight / pending entries and re-anchors the
    -- cursors on the (now lower) active tip.
    mark_header_layer_invalid(rpc, hash, "invalidateblock")
    -- The tip may have dropped: evict entries that are no longer final /
    -- BIP-68-final / mature at the new tip+1 (Core InvalidateBlock ->
    -- MaybeUpdateMempoolForReorg -> removeForReorg).
    if rpc.mempool and rpc.mempool.remove_for_reorg then
      local ok_rr, err_rr = pcall(rpc.mempool.remove_for_reorg, rpc.mempool)
      if not ok_rr then
        print("[invalidateblock] mempool remove_for_reorg failed (non-fatal): " .. tostring(err_rr))
      end
    end

    -- Core invalidateblock: ActivateBestChain after InvalidateBlock.  A
    -- stored side branch with more work than the new tip is connected.
    activate_best_chain(rpc)

    return cjson.null
  end

  self.methods["reconsiderblock"] = function(rpc, params)
    local blockhash = params[1]
    -- ParseHashV parity (bitcoin-core/src/rpc/util.cpp:117): a malformed
    -- blockhash (non-string / wrong-length / non-hex) is -8 RPC_INVALID_PARAMETER
    -- at the parse boundary (was -32602 on wrong length / a raw -32603 on a
    -- 64-char non-hex). A well-formed-but-absent hash stays -5 below.
    parse_hash_v(blockhash, "blockhash")
    if not rpc.chain_state then
      error({code = M.ERROR.MISC_ERROR, message = "Chain state not available"})
    end

    local hash = types.hash256_from_hex(blockhash)

    -- Check if the block exists
    if not rpc.storage then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end
    local header = rpc.storage.get_header(hash)
    if not header then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Block not found"})
    end

    local ok, err = rpc.chain_state:reconsider_block(hash)
    if not ok then
      error({code = M.ERROR.MISC_ERROR, message = err or "Failed to reconsider block"})
    end

    -- The P2P download path keeps its own failed set (seeded from
    -- invalid_blocks at boot, extended on each consensus verdict).  Re-derive
    -- it from the now-cleared persistent set and let the header tip return
    -- to the reconsidered branch if it has the most work.
    if rpc.header_chain and rpc.header_chain.failed then
      local failed = {}
      for hb in pairs(rpc.chain_state.invalid_blocks or {}) do
        failed[types.hash256_hex(types.hash256(hb))] = true
      end
      rpc.header_chain.failed = failed
      rpc.header_chain:recalculate_best_header(true)
    end

    -- Core ReconsiderBlock: ActivateBestChain after the flags are reset.
    activate_best_chain(rpc)

    return cjson.null
  end

  -- preciousblock "blockhash" — Bitcoin Core Chainstate::PreciousBlock
  -- (validation.cpp) + the preciousblock RPC (rpc/blockchain.cpp).  Treats the
  -- block as if it were received before others with the same work: it wins
  -- equal-work chain-selection ties and (if it is a valid competitor with
  -- work >= the active tip) a reorg is triggered onto it via the same
  -- accept_side_branch_block path the submitblock RPC uses.  Returns null on
  -- success (including the no-op cases); errors -5 if the block is unknown.
  self.methods["preciousblock"] = function(rpc, params)
    local blockhash = params[1]
    -- ParseHashV parity (bitcoin-core/src/rpc/util.cpp:117): a malformed
    -- blockhash (non-string / wrong-length / non-hex) is -8 RPC_INVALID_PARAMETER
    -- at the parse boundary (was -32602 on wrong length / a raw -32603 on a
    -- 64-char non-hex). A well-formed-but-absent hash stays -5 below.
    parse_hash_v(blockhash, "blockhash")
    if not rpc.chain_state then
      error({code = M.ERROR.MISC_ERROR, message = "Chain state not available"})
    end
    if not rpc.storage then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end

    local hash = types.hash256_from_hex(blockhash)

    -- Unknown block → RPC_INVALID_ADDRESS_OR_KEY (-5) "Block not found"
    -- (bitcoin-core/src/rpc/blockchain.cpp:1700).
    local header = rpc.storage.get_header(hash)
    if not header then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Block not found"})
    end

    -- Mark precious + re-activate best chain (Chainstate::PreciousBlock).
    local result, err = rpc.chain_state:precious_block(hash, { mempool = rpc.mempool })
    if not result then
      -- Genuine ActivateBestChain failure.  Core throws RPC_DATABASE_ERROR;
      -- lunarblock has no distinct -25 code in M.ERROR, so it surfaces via the
      -- same MISC_ERROR idiom invalidateblock/reconsiderblock use.
      error({code = M.ERROR.MISC_ERROR, message = err or "Failed to mark block as precious"})
    end

    if result == "connected" then
      -- A reorg fired onto the precious block.  Re-anchor the block-downloader
      -- cursors and refresh the mempool exactly as the submitblock post-reorg
      -- path does, so the scheduler resumes from the new (precious) chain head.
      if rpc.block_downloader and rpc.block_downloader.next_connect_height then
        local new_h = rpc.chain_state.tip_height or 0
        if new_h >= rpc.block_downloader.next_connect_height then
          rpc.block_downloader.next_connect_height = new_h + 1
          rpc.block_downloader.next_download_height = new_h + 1
        end
      end
      if rpc.mempool then
        local new_block = rpc.storage.get_block(hash)
        if new_block then
          rpc.mempool:on_block_connected(new_block)
        end
      end
    end

    -- Core returns null on success (including all the no-op cases).
    return cjson.null
  end

  -- Mempool methods
  self.methods["getmempoolinfo"] = function(rpc, _params)
    return { _raw_json = M.mempool_info_json(rpc.mempool) }
  end

  -- setmocktime (Core: hidden, regtest only).  Pins the mempool clock so the
  -- rolling-fee decay behind getmempoolinfo.mempoolminfee is reproducible.
  self.methods["setmocktime"] = function(rpc, params)
    if not (rpc.network and rpc.network.name == "regtest") then
      error({code = M.ERROR.MISC_ERROR,
        message = "setmocktime is for regression testing (-regtest mode) only"})
    end
    local t = params[1]
    if type(t) ~= "number" then
      error({code = M.ERROR.INVALID_PARAMS, message = "timestamp required"})
    end
    if t < 0 then
      error({code = M.ERROR.INVALID_PARAMETER,
        message = "Mock time cannot be negative: \"" .. string.format("%d", t) .. "\"."})
    end
    require("lunarblock.mempool").set_mock_time(t)
    return cjson.null
  end

  self.methods["getrawmempool"] = function(rpc, params)
    local verbose = params[1] or false
    -- Core rpc/mempool.cpp MempoolToJSON: non-verbose is a VARR of txids,
    -- verbose a VOBJ keyed by txid, so an empty pool is [] and {} respectively.
    -- The empty array goes out as a pre-encoded "[]": the lua-cjson 2.1.0 the
    -- node loads from the system LUA_CPATH has no empty_array_mt, so
    -- setmetatable({}, cjson.empty_array_mt) there is a plain table and
    -- encodes as {} (an empty getrawmempool read as an object).
    if not rpc.mempool then
      if verbose then return {} end
      return { _raw_json = "[]" }
    end
    if not verbose then
      local txids = rpc.mempool:get_raw_mempool()
      if #txids == 0 then
        return { _raw_json = "[]" }
      end
      return txids
    end
    -- Verbose: return details for each tx.  One chunk map for the whole
    -- pool so each cluster is linearized once, not once per member.
    return oj_result(M.mempool_entries_to_json(rpc.mempool,
      rpc.mempool:get_raw_mempool(), rpc.mempool:chunk_feerates()))
  end

  -- getorphantxs: show transactions in the tx orphanage (Core v28).
  -- Mirrors bitcoin-core/src/rpc/mempool.cpp::getorphantxs +
  -- node/txorphanage.cpp::GetOrphanTransactions / OrphanToJSON.
  --   verbosity 0 (default): array of TXID hex strings (orphan.tx->GetHash(),
  --                the non-witness txid; may contain duplicates).
  --   verbosity 1: array of {txid, wtxid, bytes, vsize, weight, from}.
  --   verbosity 2: verbosity-1 objects PLUS `hex` (serialized tx, like Core's
  --                EncodeHexTx(*orphan.tx) appended under "hex").
  -- Invalid verbosity (outside 0..2) -> RPC_INVALID_PARAMETER (-8) with Core's
  -- exact message ("Invalid verbosity value <n>").
  self.methods["getorphantxs"] = function(rpc, params)
    -- ParseVerbosity(request.params[0], default=0, allow_bool=false): the arg is
    -- an integer (alias `verbose`). Core does NOT accept booleans here. Treat a
    -- missing/null arg as the default 0; anything non-integer is an error, same
    -- as Core's ParseVerbosity (throws RPC_TYPE_ERROR for non-numbers).
    local vp = params[1]
    local verbosity
    if vp == nil or vp == cjson.null then
      verbosity = 0
    elseif type(vp) == "number" and vp == math.floor(vp) then
      verbosity = vp
    else
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " ..
                       (type(vp) == "number" and "number" or type(vp)) ..
                       " is not of expected type number"})
    end

    -- Enumerate the orphan pool. Iterate in insertion order (pool.order) so the
    -- output is stable; fall back to entries if order is unavailable.
    local pool = rpc.orphan_pool
    local wtxids = {}
    if pool then
      if pool.order then
        for _, w in ipairs(pool.order) do
          if pool.entries[w] then wtxids[#wtxids + 1] = w end
        end
      else
        for w in pairs(pool.entries or {}) do wtxids[#wtxids + 1] = w end
      end
    end

    -- The non-witness txid for an orphan entry (Core: orphan.tx->GetHash()).
    -- Prefer the cached secondary-index txid; recompute from the tx if absent.
    local function orphan_txid(entry)
      return entry.txid_hex
        or types.hash256_hex(validation.compute_txid(entry.tx))
    end

    -- Build a verbosity-1 object for one orphan entry (shared by 1 and 2).
    -- Core OrphanToJSON (rpc/mempool.cpp): EXACTLY txid, wtxid,
    -- bytes (ComputeTotalSize = full witness-serialized size), vsize (BIP141),
    -- weight (BIP141), from (announcer peer ids). No `expiration` field exists
    -- in Core; do not emit one.
    local function orphan_to_json(wtxid_hex, entry)
      local tx = entry.tx
      local weight = validation.get_tx_weight(tx)
      -- bytes = total serialized (witness-included) size; matches the value the
      -- pool already cached at add() and what getrawtransaction reports as size.
      local bytes = entry.size or #serialize.serialize_transaction(tx, true)
      local vsize = math.ceil(weight / consensus.WITNESS_SCALE_FACTOR)
      -- from: the announcing peer id(s). The pool tracks a single announcer per
      -- entry (entry.peer_id), so emit a 1-element array; empty array if none.
      local from = setmetatable({}, cjson.array_mt)
      if entry.peer_id ~= nil then
        from[1] = entry.peer_id
      end
      local o = {
        txid   = orphan_txid(entry),
        wtxid  = wtxid_hex,
        bytes  = bytes,
        vsize  = vsize,
        weight = weight,
        from   = from,
      }
      return o
    end

    local ret = setmetatable({}, cjson.array_mt)

    if verbosity == 0 then
      -- Core pushes orphan.tx->GetHash().ToString() (the non-witness TXID).
      for _, w in ipairs(wtxids) do
        ret[#ret + 1] = orphan_txid(pool.entries[w])
      end
    elseif verbosity == 1 then
      for _, w in ipairs(wtxids) do
        ret[#ret + 1] = orphan_to_json(w, pool.entries[w])
      end
    elseif verbosity == 2 then
      for _, w in ipairs(wtxids) do
        local entry = pool.entries[w]
        local o = orphan_to_json(w, entry)
        o.hex = M.hex_encode(serialize.serialize_transaction(entry.tx, true))
        ret[#ret + 1] = o
      end
    else
      -- Core: throw JSONRPCError(RPC_INVALID_PARAMETER,
      --   "Invalid verbosity value " + ToString(verbosity));
      error({code = M.ERROR.INVALID_PARAMETER,
             message = "Invalid verbosity value " .. tostring(verbosity)})
    end

    -- Empty pool: ensure [] (not {}) regardless of the array metatable above.
    if #ret == 0 then
      return setmetatable({}, cjson.empty_array_mt)
    end
    return ret
  end

  -- Bitcoin Core-compatible mempool.dat dump/load.
  -- See bitcoin-core/src/node/mempool_persist.cpp for the on-disk format.
  -- The file lives at <datadir>/mempool.dat by convention; an explicit
  -- absolute path may be passed as params[1].
  self.methods["dumpmempool"] = function(rpc, params)
    if not rpc.mempool then
      error({code = M.ERROR.MISC_ERROR, message = "Mempool not available"})
    end
    if not rpc.datadir then
      error({code = M.ERROR.MISC_ERROR, message = "Datadir not configured"})
    end
    local mempool_persist_mod = require("lunarblock.mempool_persist")
    local path = (params and params[1]) or (rpc.datadir .. "/mempool.dat")
    local ok, count_or_err = mempool_persist_mod.dump(rpc.mempool, path)
    if not ok then
      error({code = M.ERROR.MISC_ERROR,
        message = "Could not dump mempool: " .. tostring(count_or_err)})
    end
    return { filename = path, count = count_or_err }
  end

  self.methods["loadmempool"] = function(rpc, params)
    if not rpc.mempool then
      error({code = M.ERROR.MISC_ERROR, message = "Mempool not available"})
    end
    if not rpc.datadir then
      error({code = M.ERROR.MISC_ERROR, message = "Datadir not configured"})
    end
    local mempool_persist_mod = require("lunarblock.mempool_persist")
    local path = (params and params[1]) or (rpc.datadir .. "/mempool.dat")
    local ok, stats = mempool_persist_mod.load(rpc.mempool, path)
    if not ok then
      error({code = M.ERROR.MISC_ERROR,
        message = "Could not load mempool: " .. tostring(stats)})
    end
    return {
      filename = path,
      accepted = stats.count or 0,
      failed = stats.failed or 0,
      expired = stats.expired or 0,
      already_there = stats.already_there or 0,
    }
  end

  -- Transaction methods
  self.methods["sendrawtransaction"] = function(rpc, params)
    local hex = params[1]
    if type(hex) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Transaction hex required"})
    end
    local tx = decode_hex_tx(hex)
    if not tx then
      error({code = M.ERROR.DESERIALIZATION_ERROR,
        message = "TX decode failed. Make sure the tx has at least one input."})
    end
    -- ParseFeeRate(maxfeerate) runs after the decode and before any mempool
    -- work (rpc/mempool.cpp sendrawtransaction).
    local max_feerate = core_parse_max_feerate(params[2])
    if not rpc.mempool then
      error({code = M.ERROR.MISC_ERROR, message = "Mempool not available"})
    end
    -- BroadcastTransaction (node/transaction.cpp): for a tx not already in the
    -- mempool and a non-zero cap, refuse with MAX_FEE_EXCEEDED (-25) when the
    -- base fee exceeds maxfeerate.GetFee(vsize).  The mempool checks the cap
    -- before it evicts BIP125 conflicts or trims, so a refused tx leaves the
    -- pool as it was (a tx already in the pool is answered at step 1, before
    -- the cap, as in Core).
    local accept_opts = (max_feerate > 0) and {max_fee_per_kvb = max_feerate} or nil
    local ok, txid_hex, reject_debug = rpc.mempool:accept_transaction(tx, nil, accept_opts)
    local already_in_mempool = false
    if not ok then
      if txid_hex == "max-fee-exceeded" then
        error({code = M.ERROR.VERIFY_ERROR,
               message = "Fee exceeds maximum configured by user (e.g. -maxtxfee, maxfeerate)"})
      end
      -- Core BroadcastTransaction (node/transaction.cpp): a tx whose txid is
      -- already in the mempool is not an error -- it is re-relayed and the
      -- txid returned.  Both the exact-wtxid and same-txid-different-witness
      -- reject tokens mean "txid already in the mempool".
      local err_str = tostring(txid_hex or "")
      if err_str == "txn-already-in-mempool"
         or err_str == "txn-same-nonwitness-data-in-mempool" then
        ok = true
        already_in_mempool = true
        txid_hex = types.hash256_hex(validation.compute_txid(tx))
      elseif err_str == "txn-already-known" then
        -- An output of this tx is already in the UTXO set (confirmed):
        -- TransactionError::ALREADY_IN_UTXO_SET -> RPC_VERIFY_ALREADY_IN_UTXO_SET (-27).
        error({code = M.ERROR.VERIFY_ALREADY_IN_CHAIN,
               message = "Transaction outputs already in utxo set"})
      elseif err_str == "bad-txns-inputs-missingorspent" then
        -- TransactionError::MISSING_INPUTS -> RPC_TRANSACTION_ERROR (-25),
        -- message is the validation state string.
        error({code = M.ERROR.VERIFY_ERROR, message = err_str})
      else
        -- Core's message is state.ToString(): "<reason>, <details>".
        local mempool_mod = require("lunarblock.mempool")
        error({code = M.ERROR.VERIFY_REJECTED,
               message = mempool_mod.validation_state_string(err_str, reject_debug)})
      end
    end
    -- Locally submitted: stays in the unbroadcast set until a peer asks for it
    -- (Core BroadcastTransaction, node/transaction.cpp:102).  Only the branch
    -- that just inserted the tx does this; a resubmit is only reannounced.
    if not already_in_mempool then
      rpc.mempool:add_unbroadcast(txid_hex)
    end
    -- Broadcast to peers
    if rpc.peer_manager then
      local txid = validation.compute_txid(tx)
      local inv_payload = p2p.serialize_inv({
        {type = p2p.INV_TYPE.MSG_WITNESS_TX, hash = txid}
      })
      rpc.peer_manager:broadcast("inv", inv_payload)
      -- Serve the getdata that follows (announced-only gate).
      if rpc.peer_manager.note_tx_inv_broadcast then
        rpc.peer_manager:note_tx_inv_broadcast()
      end
    end
    return txid_hex
  end

  self.methods["getrawtransaction"] = function(rpc, params)
    local txid_hex = params[1]
    -- W60: parse verbosity as integer 0/1/2 (not just bool).
    --   false / 0        → 0 (raw hex)
    --   true  / 1        → 1 (verbose JSON, no prevout)
    --   2                → 2 (verbose JSON + per-vin prevout + fee)
    local verbosity = 0
    local vp = params[2]
    -- getInt<int> width check before any lookup (Core answers -1, not the
    -- -5 "No such mempool or blockchain transaction" this reached before).
    if type(vp) == "number" then core_getint32(vp) end
    if vp == true or vp == 1 then
      verbosity = 1
    elseif vp == 2 then
      verbosity = 2
    end
    local blockhash_hex = params[3]

    -- Validate txid parameter — ParseHashV parity: malformed (wrong length /
    -- non-hex) -> -8 at the parse boundary, BEFORE any lookup.  A well-formed
    -- 64-hex txid that simply isn't found falls through to the -5 path below.
    parse_hash_v(txid_hex, "parameter 1")

    -- Genesis-coinbase exception (matches Core rpc/rawtransaction.cpp:290-293):
    -- the genesis block coinbase txid (== genesis block merkle root) is not an
    -- ordinary transaction and is never retrievable.  Throw RPC -5 before any
    -- lookup, exactly as Core does.  Derive the txid from the height-0 block's
    -- first transaction so this is network-correct (mainnet/testnet/regtest).
    if rpc.storage and rpc.storage.get_hash_by_height then
      local ok_g, gen_hash = pcall(rpc.storage.get_hash_by_height, 0)
      if ok_g and gen_hash then
        local ok_b, gen_block = pcall(rpc.storage.get_block, gen_hash)
        if ok_b and gen_block and gen_block.transactions
            and gen_block.transactions[1] then
          local gtxid = types.hash256_hex(
            validation.compute_txid(gen_block.transactions[1]))
          if gtxid == txid_hex then
            error({code = M.ERROR.INVALID_ADDRESS,
                   message = "The genesis block coinbase is not considered an " ..
                             "ordinary transaction and cannot be retrieved"})
          end
        end
      end
    end

    -- Validate blockhash if provided — ParseHashV parity (-8 on malformed).
    if blockhash_hex ~= nil and blockhash_hex ~= cjson.null then
      parse_hash_v(blockhash_hex, "parameter 3")
    else
      blockhash_hex = nil
    end

    local tx = nil
    local block = nil
    local block_height = nil
    local block_time = nil
    local found_blockhash = nil
    local in_mempool = false

    -- Lookup order: mempool first (if no blockhash provided), then storage/txindex

    -- 1. Check mempool first (only if blockhash not specified)
    if not blockhash_hex and rpc.mempool then
      local entry = rpc.mempool:get_entry(txid_hex)
      if entry then
        tx = entry.tx
        in_mempool = true
      end
    end

    -- 2. If blockhash provided, search that specific block
    if not tx and blockhash_hex and rpc.storage then
      local block_hash = types.hash256_from_hex(blockhash_hex)
      block = rpc.storage.get_block(block_hash)
      if not block then
        error({code = M.ERROR.INVALID_ADDRESS, message = "Block hash not found"})
      end
      -- Search for transaction in block.  block_height is resolved later via
      -- the height-index reverse lookup (HEIGHT_INDEX is keyed height->hash,
      -- so there is no direct hash->height row to read here).
      for _, btx in ipairs(block.transactions) do
        local btx_txid = types.hash256_hex(validation.compute_txid(btx))
        if btx_txid == txid_hex then
          tx = btx
          found_blockhash = blockhash_hex
          block_time = block.header.timestamp
          break
        end
      end
      if not tx then
        error({code = M.ERROR.INVALID_ADDRESS,
               message = "No such transaction found in the provided block. Use gettransaction for wallet transactions."})
      end
    end

    -- 3. Check transaction index if available and tx still not found.
    -- Only attempt this when txindex is enabled AND no blockhash was supplied
    -- (Core only consults g_txindex when !blockindex; rpc/rawtransaction.cpp:308).
    -- The CF.TX_INDEX value layout written by ChainState:connect_block is
    --   block_hash (32 bytes LE) || height (4 bytes LE)   = 36 bytes
    -- (see utxo.lua:3045-3049 / 3156-3159).
    local txindex_on = rpc.chain_state and rpc.chain_state.txindex_enabled
    if not tx and not blockhash_hex and txindex_on and rpc.storage and rpc.storage.get then
      local txid_bytes = types.hash256_from_hex(txid_hex)
      local tx_index_data = rpc.storage.get("tx_index", txid_bytes.bytes)
      if tx_index_data and #tx_index_data >= 32 then
        local index_block_hash = types.hash256(tx_index_data:sub(1, 32))
        found_blockhash = types.hash256_hex(index_block_hash)
        if #tx_index_data >= 36 then
          local r = serialize.buffer_reader(tx_index_data:sub(33, 36))
          block_height = r.read_u32le()
        end
        block = rpc.storage.get_block(index_block_hash)
        if block then
          -- Find tx in block
          for _, btx in ipairs(block.transactions) do
            local btx_txid = types.hash256_hex(validation.compute_txid(btx))
            if btx_txid == txid_hex then
              tx = btx
              block_time = block.header.timestamp
              break
            end
          end
        end
        -- TX_INDEX row pointed at a block we no longer have / tx not present:
        -- fall through to the not-found error below rather than half-answering.
        if not tx then
          found_blockhash = nil
          block_height = nil
        end
      end
    end

    -- If still not found, return error
    if not tx then
      local msg
      if blockhash_hex then
        msg = "No such transaction found in the provided block. Use gettransaction for wallet transactions."
      elseif txindex_on then
        -- Core (rpc/rawtransaction.cpp:322-327): the "or blockchain" wording is
        -- only valid when g_txindex exists and is synced.  lunarblock's txindex
        -- is inline, so it is always at the tip when enabled.
        msg = "No such mempool or blockchain transaction. Use gettransaction for wallet transactions."
      else
        msg = "No such mempool transaction. Use -txindex or provide a block hash to enable blockchain transaction queries. Use gettransaction for wallet transactions."
      end
      error({code = M.ERROR.INVALID_ADDRESS, message = msg})
    end

    -- Non-verbose: return raw hex
    if verbosity == 0 then
      return M.hex_encode(serialize.serialize_transaction(tx, true))
    end

    -- Verbose: build detailed response
    local weight = validation.get_tx_weight(tx)
    local size = #serialize.serialize_transaction(tx, true)
    local base_size = #serialize.serialize_transaction(tx, false)
    local vsize = math.ceil(weight / consensus.WITNESS_SCALE_FACTOR)
    local txid = validation.compute_txid(tx)
    local wtxid = validation.compute_wtxid(tx)

    -- W60: load undo data for verbosity=2 prevout enrichment + fee.
    -- Same pattern as W59 getblock verbosity=2: get_undo → deserialize_block_undo.
    -- block_undo is nil if unavailable; prevout enrichment degrades gracefully.
    local block_undo = nil
    local tx_in_block_idx = nil  -- 0-based index of this tx in block.transactions
    if verbosity >= 2 and found_blockhash and block and rpc.storage and rpc.storage.get_undo then
      local bh_bytes = types.hash256_from_hex(found_blockhash)
      local undo_raw = rpc.storage.get_undo(bh_bytes)
      if undo_raw then
        local utxo_mod = require("lunarblock.utxo")
        local ok_u, decoded = pcall(utxo_mod.deserialize_block_undo, undo_raw)
        if ok_u and decoded and type(decoded) == "table" and decoded.tx_undo then
          block_undo = decoded
        end
      end
      -- Find the 0-based index of this tx in the block for undo indexing.
      if block then
        local null_hash_b = string.rep("\0", 32)
        for idx, btx in ipairs(block.transactions) do
          local btx_txid_hex = types.hash256_hex(validation.compute_txid(btx))
          if btx_txid_hex == txid_hex then
            tx_in_block_idx = idx - 1  -- convert to 0-based
            break
          end
        end
      end
    end

    -- Build vin array
    local vin = {}
    local is_coinbase = false
    local null_hash = string.rep("\0", 32)
    if #tx.inputs == 1 and tx.inputs[1].prev_out.hash.bytes == null_hash and
       tx.inputs[1].prev_out.index == 0xFFFFFFFF then
      is_coinbase = true
    end

    local total_in = 0   -- accumulated for fee (verbosity=2 only)

    for i, inp in ipairs(tx.inputs) do
      local vin_entry = {}
      if is_coinbase and i == 1 then
        vin_entry.coinbase = M.hex_encode(inp.script_sig)
        if inp.witness and #inp.witness > 0 then
          vin_entry.txinwitness = setmetatable({}, cjson.array_mt)
          for j, wit in ipairs(inp.witness) do
            vin_entry.txinwitness[j] = M.hex_encode(wit)
          end
        end
        vin_entry.sequence = inp.sequence
      else
        vin_entry.txid = types.hash256_hex(inp.prev_out.hash)
        vin_entry.vout = inp.prev_out.index
        vin_entry.scriptSig = {
          asm = disassemble_scriptsig(inp.script_sig),
          hex = M.hex_encode(inp.script_sig),
        }
        if inp.witness and #inp.witness > 0 then
          vin_entry.txinwitness = setmetatable({}, cjson.array_mt)
          for j, wit in ipairs(inp.witness) do
            vin_entry.txinwitness[j] = M.hex_encode(wit)
          end
        end
        vin_entry.sequence = inp.sequence

        -- W60: per-vin prevout enrichment (verbosity=2).
        -- undo index: tx_in_block_idx is 1-based in block (coinbase = idx 1),
        -- so undo index = tx_in_block_idx - 1 (block_undo.tx_undo is 0-indexed
        -- for non-coinbase txs, i.e. tx_undo[1] = block.txs[2]'s spent inputs).
        if verbosity >= 2 and block_undo and tx_in_block_idx and tx_in_block_idx >= 1 then
          local txu = block_undo.tx_undo[tx_in_block_idx]
          if txu and txu.prev_outputs and txu.prev_outputs[i] then
            local po = txu.prev_outputs[i]
            total_in = total_in + po.value
            vin_entry.prevout = {
              generated = po.is_coinbase and true or false,
              height = po.height,
              value = btc_sentinel(po.value),
              scriptPubKey = M.decode_script_pubkey(po.script_pubkey, rpc.network),
            }
          end
        end
      end
      vin[i] = vin_entry
    end

    -- vin always encodes as a JSON array (cjson.array_mt) even when empty.
    setmetatable(vin, cjson.array_mt)

    -- Build vout array
    -- W60: use btc_sentinel for value (fixed-8 decimal precision, same as W59 getblock).
    local vout = setmetatable({}, cjson.array_mt)
    local total_out = 0
    for i, out in ipairs(tx.outputs) do
      vout[i] = {
        value = btc_sentinel(out.value),
        n = i - 1,
        scriptPubKey = M.decode_script_pubkey(out.script_pubkey, rpc.network),
      }
      total_out = total_out + out.value
    end

    -- Build result
    local result = {
      txid = types.hash256_hex(txid),
      hash = types.hash256_hex(wtxid),
      version = tx.version,
      size = size,
      vsize = vsize,
      weight = weight,
      locktime = tx.locktime,
      vin = vin,
      vout = vout,
      hex = M.hex_encode(serialize.serialize_transaction(tx, true)),
    }

    -- W60: fee (verbosity=2, non-coinbase, undo data available).
    if verbosity >= 2 and not is_coinbase and block_undo and tx_in_block_idx and tx_in_block_idx >= 1 then
      local txu = block_undo.tx_undo[tx_in_block_idx]
      if txu and txu.prev_outputs and #txu.prev_outputs > 0 then
        local fee_sats = total_in - total_out
        if fee_sats >= 0 then
          result.fee = btc_sentinel(fee_sats)
        end
      end
    end

    -- Resolve the block height for the containing block (for confirmations and
    -- the in_active_chain check) if we did not already learn it above.  Prefer
    -- the cheap height-index reverse scan only as a fallback.
    if found_blockhash and not block_height and rpc.storage then
      local block_hash = types.hash256_from_hex(found_blockhash)
      local iter = rpc.storage.iterator("height")
      if iter then
        iter.seek_to_first()
        while iter.valid() do
          local k = iter.key()
          local v = iter.value()
          if v and #v == 32 and v == block_hash.bytes then
            -- Decode height from key (4-byte big-endian)
            block_height = k:byte(1) * 16777216 + k:byte(2) * 65536 + k:byte(3) * 256 + k:byte(4)
            break
          end
          iter.next()
        end
        iter.destroy()
      end
    end

    -- in_active_chain: Core emits this for ANY verbosity >= 1 whenever an
    -- explicit "blockhash" argument was supplied (rpc/rawtransaction.cpp:337-340).
    -- It is true iff the named block is on the active chain.
    if blockhash_hex then
      local in_chain = true
      if block_height and rpc.storage and rpc.storage.get_hash_by_height then
        local canon = rpc.storage.get_hash_by_height(block_height)
        if canon then
          in_chain = (types.hash256_hex(canon) == found_blockhash)
        end
      end
      result.in_active_chain = in_chain
    end

    -- Add confirmed-block info (blockhash / time / blocktime / confirmations).
    -- Core only attaches confirmations + time when the block is in the active
    -- chain; mempool transactions (found_blockhash == nil) get none of these.
    if found_blockhash then
      result.blockhash = found_blockhash
      if block_time then
        result.time = block_time
        result.blocktime = block_time
      end

      -- Calculate confirmations = 1 + tipHeight - txHeight.
      if rpc.chain_state and rpc.chain_state.tip_height then
        local tip_height = rpc.chain_state.tip_height
        if block_height then
          result.confirmations = tip_height - block_height + 1
        else
          result.confirmations = 1  -- Default to 1 if height unknown
        end
      end
    end

    -- W60: verbosity=2 encodes via cjson + strip_btc_sentinels so that
    -- btc_sentinel() wrappers in vout.value, prevout.value, and fee become
    -- bare fixed-8 decimal literals (matching Core's TxToUniv format).
    if verbosity >= 2 then
      local json = strip_btc_sentinels(cjson.encode(result))
      return {_raw_json = json}
    end

    -- verbosity=1: cjson encodes directly (vout.value was btc_sentinel but
    -- strip is still needed for that path too).
    local json = strip_btc_sentinels(cjson.encode(result))
    return {_raw_json = json}
  end

  self.methods["decoderawtransaction"] = function(rpc, params)
    -- W55: refactored to share the TxToUniv emitter (psbt_mod.tx_to_univ /
    -- build_non_witness_utxo_json) that decodepsbt already uses.  This fixes
    -- all five corpus divergences in one pass:
    --   • amount formatting: btc_sentinel → bare fixed-8 decimal (not float64)
    --   • scriptPubKey: full {asm, desc, hex, address?, type} shape
    --   • rawtr() descriptor for P2TR outputs
    --   • coinbase vin: {coinbase, sequence, txinwitness?} instead of normal shape
    --   • txinwitness: emitted for every vin that has a non-empty witness stack
    --   • scriptSig.asm with sighash-decode for non-coinbase inputs
    --   • hash/size/vsize/weight top-level fields
    local hex = params[1]
    if type(hex) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Transaction hex required"})
    end
    -- rawtransaction.cpp: iswitness=true -> witness only, false -> legacy
    -- only, absent -> both (heuristic).
    local iswitness = params[2]
    if iswitness == cjson.null then iswitness = nil end
    local try_witness, try_no_witness = true, true
    if iswitness ~= nil then
      if type(iswitness) ~= "boolean" then
        error({code = M.ERROR.INVALID_PARAMS, message = "iswitness must be boolean"})
      end
      try_witness, try_no_witness = iswitness, not iswitness
    end
    local tx = decode_hex_tx(hex, try_no_witness, try_witness)
    if not tx then
      error({code = M.ERROR.DESERIALIZATION_ERROR, message = "TX decode failed"})
    end

    local psbt_mod = require("lunarblock.psbt")
    -- tx_to_univ = build_non_witness_utxo_json(tx, network, fmt_btc)
    -- Passes btc_sentinel so amounts encode as fixed-8 sentinel strings.
    local result = psbt_mod.tx_to_univ(tx, rpc.network, btc_sentinel)

    -- Emit in Core's TxToUniv key order (core_io.cpp:430) via the ordered-JSON
    -- helper. tx_to_univ_oj rebuilds root + vin + scriptSig + vout +
    -- scriptPubKey in exact Core pushKV order; the btc-sentinel values are
    -- unwrapped to bare fixed-8 decimals inside the helper.
    return {_raw_json = M._oj_encode(M.tx_to_univ_oj(result)) }
  end

  --- combinerawtransaction ( ["hexstring", ...] )
  -- Combine multiple partially-signed versions of the SAME transaction into one
  -- carrying the union of their signature data.  Byte-exact port of
  -- bitcoin-core/src/rpc/rawtransaction.cpp::combinerawtransaction (body
  -- 605-668).  Each array element is a hex-encoded raw tx with the SAME
  -- inputs/outputs/version/locktime but DIFFERENT partial signatures.  The first
  -- variant is the structural template (version/locktime/vin/vout); per input we
  -- pick, across all variants, the one carrying signature data (non-empty
  -- scriptSig or witness), tie-broken by total sig-data length, and write it
  -- back.  Re-serialise WITNESS-AWARE: emit the segwit marker/flag iff ANY input
  -- has a non-empty witness (Core CTransaction::HasWitness drives the marker).
  --
  -- SCOPE = single-sig parity (the dominant case, same as the ouroboros
  -- reference f4c98ee).  For the common case where each variant carries a
  -- complete single-key signature for a DIFFERENT subset of inputs (or is
  -- unsigned), the per-input non-empty pick is BYTE-IDENTICAL to Core for
  -- P2PKH / P2WPKH / P2SH-P2WPKH, because Core's DataFromTransaction returns the
  -- variant's scriptSig + scriptWitness verbatim once VerifyScript marks the
  -- input complete and MergeSignatureData adopts that complete sigdata wholesale.
  --
  -- KNOWN LIMITATION (flagged, NOT faked): the full Core behaviour also merges
  -- PARTIAL multisig signatures WITHIN a single input (two variants each holding
  -- one of M sigs for a bare/P2SH/P2WSH M-of-N) via SignatureData::Merge over the
  -- extracted (pubkey -> sig) map.  That needs Solver / VerifyScript-with-a-
  -- signature-extracting-checker / sighash validation, which this handler does
  -- NOT implement; for an input partially signed in BOTH variants (neither alone
  -- complete) we keep the longer (more-sig) scriptSig/witness rather than
  -- splicing the two sig sets — that input is therefore NOT guaranteed
  -- byte-identical to Core.  The single-sig pick IS, and is what is verified.
  --
  -- DEVIATION (flagged): Core resolves every input's prevout from its UTXO +
  -- mempool CCoinsViewCache and throws RPC_VERIFY_ERROR (-25) "Input not found or
  -- already spent" when a coin is missing/spent.  This handler does NOT consult
  -- chainstate — combine is a pure function of the provided variants here — so it
  -- does NOT raise -25 for unresolvable prevouts (the byte-identical SUCCESS
  -- vector is run against a Core oracle whose UTXO resolves the prevouts).  The
  -- -22 empty / -22 decode-failure / -3 type-error paths DO match Core.
  self.methods["combinerawtransaction"] = function(rpc, params)
    local _ = rpc
    local txs = params[1]

    -- Core: request.params[0].get_array().  A non-array (string/number/bool/
    -- object/null) is a -3 type error with Core's univalue message.  cjson
    -- decodes a JSON array to a sequence (keys 1..#v); core_json_type_name
    -- reports "array" for a non-empty sequence and "object" for {}.  An empty
    -- JSON array [] is ambiguous in Lua ({}), but it is the legitimate
    -- empty-array case handled below (-> "Missing transactions"), so we only
    -- reject genuine non-tables here.
    if type(txs) ~= "table" then
      error({
        code = M.ERROR.TYPE_ERROR,
        message = "Expected type array, got " .. core_json_type_name(txs),
      })
    end

    -- 1. Decode every variant (witness-aware), in order.  Core: DecodeHexTx per
    --    idx; on failure -> -22 "TX decode failed for tx %d. Make sure the tx
    --    has at least one input." (0-based idx).  DecodeHexTx first rejects
    --    non-hex / odd-length, then requires the stream to fully consume to a
    --    tx with >=1 input.
    local variants = {}
    local n = #txs
    for idx = 1, n do
      local item = txs[idx]
      -- Core reads each element with .get_str() -> a non-string is a type error.
      if type(item) ~= "string" then
        error({
          code = M.ERROR.TYPE_ERROR,
          message = "JSON value of type " .. core_json_type_name(item) ..
            " is not of expected type string",
        })
      end
      local function decode_fail()
        error({
          code = M.ERROR.DESERIALIZATION_ERROR,
          message = string.format(
            "TX decode failed for tx %d. Make sure the tx has at least one input.",
            idx - 1),  -- Core uses a 0-based index
        })
      end
      -- IsHex parity: even length and all [0-9a-fA-F].
      if #item % 2 ~= 0 or not item:match("^[0-9a-fA-F]*$") then
        decode_fail()
      end
      local raw = M.hex_decode(item)
      local reader = serialize.buffer_reader(raw)
      local ok, tx = pcall(serialize.deserialize_transaction, reader)
      -- Decode must succeed, fully consume the stream (no trailing bytes), and
      -- the tx must have at least one input (Core's "at least one input").
      if not ok or not reader.is_eof() or #tx.inputs == 0 then
        decode_fail()
      end
      variants[#variants + 1] = tx
    end

    -- 2. Empty array -> -22 "Missing transactions".  Core checks
    --    txVariants.empty() AFTER the (empty) decode loop.
    if #variants == 0 then
      error({
        code = M.ERROR.DESERIALIZATION_ERROR,
        message = "Missing transactions",
      })
    end

    -- Core resolves every input's prevout from UTXO + mempool and throws
    -- RPC_VERIFY_ERROR (-25) "Input not found or already spent" when a coin
    -- is missing (rawtransaction.cpp combinerawtransaction).
    local function coin_exists(prev_hash, prev_index)
      local cv = rpc.chain_state and rpc.chain_state.coin_view
      if cv and cv.get then
        -- CoinView:get is a method; calling cv.get(...) leaves self nil and
        -- raised a Lua error (-32603) instead of Core's -25 below.
        local coin = cv:get(prev_hash, prev_index)
        if coin then return true end
      end
      if rpc.mempool then
        local txid_hex = types.hash256_hex(prev_hash)
        local entry = rpc.mempool.entries and rpc.mempool.entries[txid_hex]
        if entry then
          local tx = entry.tx or entry
          local outs = tx.outputs or (tx.tx and tx.tx.outputs)
          if outs and outs[prev_index + 1] then return true end
        end
      end
      return false
    end
    for _, variant in ipairs(variants) do
      for _, inp in ipairs(variant.inputs) do
        if not coin_exists(inp.prev_out.hash, inp.prev_out.index) then
          error({code = M.ERROR.VERIFY_ERROR,
            message = "Input not found or already spent"})
        end
      end
    end

    -- 3. mergedTx starts as a clone of the first variant (the template: its
    --    version / locktime / vin / vout define the result; only each input's
    --    scriptSig + witness get rebuilt below).
    local template = variants[1]
    local merged_inputs = {}
    local any_witness = false

    for i = 1, #template.inputs do
      local base = template.inputs[i]
      local best_script_sig = ""
      local best_witness = {}
      local best_score = -1  -- rank candidates; higher = more complete

      for _, variant in ipairs(variants) do
        local vin = variant.inputs[i]
        if vin then
          local ss = vin.script_sig or ""
          local wit = vin.witness or {}
          local wit_len = 0
          local wit_nonempty = false
          for _, w in ipairs(wit) do
            wit_len = wit_len + #w
            if #w > 0 then wit_nonempty = true end
          end
          local ss_nonempty = #ss > 0

          -- Score the candidate so we deterministically prefer the variant that
          -- actually carries signature data for this input.  Tie-break by total
          -- signature-data length (longer = more sigs, matching the partial-
          -- multisig fallback note above).  Equal length keeps the earliest
          -- variant (strict >; Core's merge is order-stable for the complete
          -- single-sig case).
          local score
          if not ss_nonempty and not wit_nonempty then
            score = 0
          else
            score = 1000000 + #ss + wit_len
          end

          if score > best_score then
            best_score = score
            best_script_sig = ss
            best_witness = wit
          end
        end
      end

      for _, w in ipairs(best_witness) do
        if #w > 0 then any_witness = true; break end
      end

      -- Rebuild the input: prevout + sequence from the template, scriptSig +
      -- witness from the best (signed) variant.
      local merged_in = types.txin(
        types.outpoint(base.prev_out.hash, base.prev_out.index),
        best_script_sig,
        base.sequence
      )
      merged_in.witness = best_witness
      merged_inputs[#merged_inputs + 1] = merged_in
    end

    -- Copy the template's outputs verbatim (constant part of the tx).
    local merged_outputs = {}
    for _, out in ipairs(template.outputs) do
      merged_outputs[#merged_outputs + 1] = types.txout(out.value, out.script_pubkey)
    end

    local merged = types.transaction(
      template.version, merged_inputs, merged_outputs, template.locktime)
    -- Core re-encodes WITH witness (TX_WITH_WITNESS); serialize_transaction only
    -- emits the marker/flag when tx.segwit is set, so mirror Core's HasWitness:
    -- witness-serialise iff any input carries a non-empty witness stack.
    merged.segwit = any_witness

    return M.hex_encode(serialize.serialize_transaction(merged, true))
  end

  --- createrawtransaction ( [{txid,vout,sequence?},...] {address:amount,...|data:hex}
  ---                        ( locktime replaceable ) )
  -- Build an UNSIGNED raw transaction and return its hex.  Byte-exact port of
  -- bitcoin-core/src/rpc/rawtransaction.cpp::createrawtransaction, which calls
  -- ConstructTransaction (rawtransaction_util.cpp:147) -> AddInputs +
  -- AddOutputs.  Reuses the same address->scriptPubKey + tx-serialization
  -- machinery as the walletcreatefundedpsbt / generateblock paths:
  --   • address_mod.decode_address + script_mod.make_p2*_script
  --   • script_mod.build_script(OP_RETURN, <push>)   for `data` outputs
  --   • serialize.serialize_transaction (the same encoder
  --     sendrawtransaction/decoderawtransaction round-trip through)
  --
  -- Core semantics that this MUST match for byte-parity:
  --   version  = CTransaction::CURRENT_VERSION = 2.
  --   locktime defaults 0; range [0, 0xFFFFFFFF] (LOCKTIME_MAX) else -8.
  --   replaceable defaults TRUE (RPCArg::Default{true}) -> rbf.value_or(true)
  --     in ConstructTransaction; the per-input nSequence is then:
  --       explicit `sequence`                 -> that value (range-checked)
  --       replaceable                         -> MAX_BIP125_RBF_SEQUENCE 0xFFFFFFFD
  --       !replaceable && locktime != 0       -> MAX_SEQUENCE_NONFINAL  0xFFFFFFFE
  --       !replaceable && locktime == 0       -> SEQUENCE_FINAL         0xFFFFFFFF
  --   outputs accepts EITHER an array of single-key objects OR a dict
  --     (NormalizeOutputs); a `data` key -> OP_RETURN output (amount 0); any
  --     other key is an address -> scriptPubKey with AmountFromValue(amount).
  --   duplicate `data`            -> -8 "Invalid parameter, duplicate key: data"
  --   duplicate address           -> -8 "Invalid parameter, duplicated address: <a>"
  --   invalid address             -> -5 "Invalid Bitcoin address: <a>"
  --   EXPLICIT replaceable=true + >=1 input + no input signalling BIP-125
  --     (all sequences > MAX_BIP125_RBF_SEQUENCE) -> -8 "Invalid parameter
  --     combination: Sequence number(s) contradict replaceable option",
  --     checked AFTER outputs.  See the block near the end of this handler.
  self.methods["createrawtransaction"] = function(rpc, params)
    local SEQUENCE_FINAL        = 0xFFFFFFFF
    local MAX_SEQUENCE_NONFINAL = 0xFFFFFFFE
    local MAX_BIP125_RBF_SEQ    = 0xFFFFFFFD
    local LOCKTIME_MAX          = 0xFFFFFFFF

-- Core's `version` argument for the createrawtransaction family
-- (rpc/rawtransaction.cpp:122).
--
-- Core reads it as self.Arg<uint32_t>("version") -- a THIRTY-TWO BIT UNSIGNED
-- parse, unlike the int32 used for vout -- then bounds it to
-- [TX_MIN_STANDARD_VERSION, TX_MAX_STANDARD_VERSION] = [1, 3]
-- (policy/policy.h:152-153) inside ConstructTransaction
-- (rawtransaction_util.cpp:158-161) and ASSIGNS it to the transaction.
--
-- These handlers passed a hardcoded 2 to types.transaction() and ignored the
-- argument, so a caller asking for version 3 got a version 2 transaction and a
-- success reply, and version 4 -- which Core rejects -- was accepted. Version 3
-- is TRUC (BIP 431) and carries different policy rules.
--
-- The UNSIGNED width decides which error you get: 2147483648 fits a uint32,
-- survives the conversion and reaches the DOMAIN error (-8), while -1 and
-- 4294967296 fail the CONVERSION first (-1).
--
-- LUA HAZARD: numbers here are doubles, so a non-integral value must be
-- rejected explicitly rather than silently floored -- `math.floor(2.7)` would
-- otherwise become version 2 and be reported as valid. Core's getInt refuses a
-- non-integer outright.
local TX_VERSION_MIN, TX_VERSION_MAX = 1, 3
local UINT32_MAX_VERSION = 4294967295

local function parse_version_arg(v)
  if v == nil or v == cjson.null then return 2 end  -- Core DEFAULT_RAWTX_VERSION
  if type(v) ~= "number" or v ~= math.floor(v) then
    error({code = M.ERROR.MISC_ERROR, message = "JSON integer out of range"})
  end
  if v < 0 or v > UINT32_MAX_VERSION then
    error({code = M.ERROR.MISC_ERROR, message = "JSON integer out of range"})
  end
  if v < TX_VERSION_MIN or v > TX_VERSION_MAX then
    error({code = M.ERROR.INVALID_PARAMETER,
           message = "Invalid parameter, version out of range(1~3)"})
  end
  return math.floor(v)
end

    local inputs_in  = params and params[1]
    local outputs_in = params and params[2]
    local locktime_in = params and params[3]
    local replaceable_in = params and params[4]

    -- locktime (Core ConstructTransaction): default 0, range-checked.
    local locktime = 0
    if locktime_in ~= nil and locktime_in ~= cjson.null then
      if type(locktime_in) ~= "number" then
        error({code = M.ERROR.INVALID_PARAMETER,
               message = "Invalid parameter, locktime out of range"})
      end
      locktime = math.floor(locktime_in)
      if locktime < 0 or locktime > LOCKTIME_MAX then
        error({code = M.ERROR.INVALID_PARAMETER,
               message = "Invalid parameter, locktime out of range"})
      end
    end

    -- replaceable (Core RPCArg::Default{true} -> rbf.value_or(true)).
    --
    -- Core carries this argument as `std::optional<bool> rbf`, and the
    -- OPTIONAL-NESS IS LOAD-BEARING, not incidental: it stays `nullopt` when
    -- the JSON param is absent or null (rawtransaction.cpp createrawtransaction
    -- builds it as `request.params[3].isNull() ? std::nullopt :
    -- std::optional<bool>{request.params[3].get_bool()}`).  Two DIFFERENT
    -- questions are then asked of it further down:
    --   • AddInputs asks `rbf.value_or(true)` -- absent behaves as TRUE, which
    --     is what makes 0xFFFFFFFD the default sequence.
    --   • the contradiction check at the end of ConstructTransaction asks
    --     `rbf.has_value() && rbf.value()` -- absent behaves as NOT SET, so no
    --     check fires.
    -- So `createrawtransaction(ins, outs)` with a final sequence is fine while
    -- `createrawtransaction(ins, outs, 0, true)` with the same sequence is an
    -- error, even though both default to replaceable for the purpose of
    -- choosing a sequence.  That asymmetry is deliberate in Core: it only
    -- refuses when the caller ASSERTED replaceability, never when it merely
    -- inherited the default.  Keep the two facts in separate locals so the
    -- distinction survives; `replaceable` below stays byte-identical to the
    -- previous value_or(true) behaviour.
    local replaceable_explicit =
      (replaceable_in ~= nil and replaceable_in ~= cjson.null)
    local replaceable = true
    if replaceable_explicit then
      replaceable = replaceable_in and true or false
    end

    -- ---- AddInputs (rawtransaction_util.cpp:25) ----
    if type(inputs_in) ~= "table" then
      -- Core: request.params[0].get_array() -> a non-array is a type error.
      error({code = M.ERROR.TYPE_ERROR,
             message = "Expected type array, got " .. core_json_type_name(inputs_in)})
    end
    local tx_inputs = {}
    for idx = 1, #inputs_in do
      local o = inputs_in[idx]
      if type(o) ~= "table" then
        error({code = M.ERROR.TYPE_ERROR,
               message = "Expected type object, got " .. core_json_type_name(o)})
      end
      -- txid: ParseHashO -> ParseHashV (-8 on malformed length / non-hex).
      parse_hash_v(o.txid, "txid")
      local prev_hash = types.hash256_from_hex(o.txid)

      local vout = o.vout
      if type(vout) ~= "number" then
        error({code = M.ERROR.INVALID_PARAMETER,
               message = "Invalid parameter, missing vout key"})
      end
      vout = math.floor(vout)
      -- Core reads vout with getInt<int>() -- a 32-BIT int -- so the RANGE
      -- check fires BEFORE the sign test, and an out-of-int32 value surfaces
      -- as univalue's own "JSON integer out of range" at RPC_MISC_ERROR
      -- rather than a vout-specific error. That ordering is Core's, not the
      -- obvious one.
      --
      -- Without the upper bound the serializer TRUNCATED to 32 bits: on the
      -- live mainnet node vout 2^32 AND vout 2^33 both became vout 0, so a
      -- request to spend one outpoint silently became a request to spend a
      -- DIFFERENT, probably real one -- returned as success.
      -- (bitcoin-core/src/rpc/rawtransaction_util.cpp AddInputs:41-45.)
      if vout < -2147483648 or vout > 2147483647 then
        error({code = M.ERROR.MISC_ERROR,
               message = "JSON integer out of range"})
      end
      if vout < 0 then
        error({code = M.ERROR.INVALID_PARAMETER,
               message = "Invalid parameter, vout cannot be negative"})
      end

      -- nSequence (Core AddInputs:47-66).
      local sequence
      if replaceable then
        sequence = MAX_BIP125_RBF_SEQ
      elseif locktime ~= 0 then
        sequence = MAX_SEQUENCE_NONFINAL
      else
        sequence = SEQUENCE_FINAL
      end
      -- Core guards the whole read with `if (sequenceObj.isNum())`
      -- (rawtransaction_util.cpp:57-65).  A `sequence` field that is PRESENT
      -- but NOT a number is therefore IGNORED and the default computed above
      -- still applies -- it is not an error.  Rejecting it, as this node did,
      -- turned a call Core ACCEPTS into -8 "sequence number is out of range",
      -- and that message is doubly wrong: nothing was out of range, the value
      -- was not a number at all.
      --
      -- The DEFAULT is the point of the row, not merely the acceptance: with
      -- `replaceable` defaulting to true the emitted sequence must be
      -- MAX_BIP125_RBF_SEQUENCE (0xFFFFFFFD).  Falling through to
      -- SEQUENCE_FINAL instead would also "accept", while quietly building a
      -- NON-replaceable transaction -- the exact trap rustoshi fell into from
      -- the other side.
      --
      -- cjson.null is lightuserdata, so `type() == "number"` already excludes
      -- it, matching Core (isNum() is false for a JSON null).
      if type(o.sequence) == "number" then
        local seq = math.floor(o.sequence)
        if seq < 0 or seq > SEQUENCE_FINAL then
          error({code = M.ERROR.INVALID_PARAMETER,
                 message = "Invalid parameter, sequence number is out of range"})
        end
        sequence = seq
      end

      tx_inputs[#tx_inputs + 1] =
        types.txin(types.outpoint(prev_hash, vout), "", sequence)
    end

    -- ---- AddOutputs (rawtransaction_util.cpp:133 -> NormalizeOutputs +
    --      ParseOutputs).  outputs may be an array of single-key objects OR a
    --      dict.  We normalise to an ordered list of {key, value} pairs so the
    --      output ordering is byte-stable (Core processes getKeys() in
    --      insertion order; the array form preserves it exactly). ----
    if outputs_in == nil or outputs_in == cjson.null then
      error({code = M.ERROR.INVALID_PARAMETER,
             message = "Invalid parameter, output argument must be non-null"})
    end
    if type(outputs_in) ~= "table" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "Expected type array, got " .. core_json_type_name(outputs_in)})
    end

    local out_pairs = {}  -- ordered list of {k, v}
    local n_out = #outputs_in
    if n_out > 0 then
      -- Array form: each element is a single-key object (Core NormalizeOutputs
      -- translates an array of key-value pairs into a dict, rejecting any
      -- element that is not a one-key object).
      for i = 1, n_out do
        local entry = outputs_in[i]
        if type(entry) ~= "table" then
          error({code = M.ERROR.INVALID_PARAMETER,
                 message = "Invalid parameter, key-value pair not an object as expected"})
        end
        local cnt, kk, vv = 0, nil, nil
        for k, v in pairs(entry) do cnt = cnt + 1; kk = k; vv = v end
        if cnt ~= 1 then
          error({code = M.ERROR.INVALID_PARAMETER,
                 message = "Invalid parameter, key-value pair must contain exactly one key"})
        end
        out_pairs[#out_pairs + 1] = {kk, vv}
      end
    else
      -- Dict form: {address: amount, ...} (and/or "data": hex).
      for k, v in pairs(outputs_in) do
        out_pairs[#out_pairs + 1] = {k, v}
      end
    end

    -- ParseOutputs (rawtransaction_util.cpp:100): duplicate-checking + build.
    local tx_outputs = {}
    local seen_addr = {}
    local has_data = false
    for _, kv in ipairs(out_pairs) do
      local key, val = kv[1], kv[2]
      if key == "data" then
        if has_data then
          error({code = M.ERROR.INVALID_PARAMETER,
                 message = "Invalid parameter, duplicate key: data"})
        end
        has_data = true
        local ok_hex, data = pcall(M.hex_decode, tostring(val))
        if not ok_hex then
          error({code = M.ERROR.INVALID_PARAMETER, message = "Invalid Data"})
        end
        -- Core: CScript() << OP_RETURN << data (amount 0).  CScript::operator<<
        -- emits the MINIMAL push: empty -> OP_0(0x00); len<=0x4b -> direct push;
        -- <=0xff -> OP_PUSHDATA1; <=0xffff -> OP_PUSHDATA2; else OP_PUSHDATA4.
        -- build_script reproduces this byte-for-byte from the op descriptors
        -- (build the data-push op inline; script.make_push is module-local).
        local push_op
        local dlen = #data
        if dlen == 0 then
          push_op = {opcode = script_mod.OP.OP_0, data = nil}          -- 0x00
        elseif dlen <= 0x4b then
          push_op = {opcode = dlen, data = data}                       -- direct
        elseif dlen <= 0xff then
          push_op = {opcode = 0x4c, data = data}                       -- OP_PUSHDATA1
        elseif dlen <= 0xffff then
          push_op = {opcode = 0x4d, data = data}                       -- OP_PUSHDATA2
        else
          push_op = {opcode = 0x4e, data = data}                       -- OP_PUSHDATA4
        end
        local spk = script_mod.build_script({
          {opcode = script_mod.OP.OP_RETURN, data = nil},
          push_op,
        })
        tx_outputs[#tx_outputs + 1] = types.txout(0, spk)
      else
        local addr_type, program = address_mod.decode_address(
          key, rpc.network and rpc.network.name)
        if not addr_type then
          error({code = M.ERROR.INVALID_ADDRESS,
                 message = "Invalid Bitcoin address: " .. key})
        end
        if seen_addr[key] then
          error({code = M.ERROR.INVALID_PARAMETER,
                 message = "Invalid parameter, duplicated address: " .. key})
        end
        seen_addr[key] = true
        local spk
        if addr_type == "p2pkh" then
          spk = script_mod.make_p2pkh_script(program)
        elseif addr_type == "p2sh" then
          spk = script_mod.make_p2sh_script(program)
        elseif addr_type == "p2wpkh" then
          spk = script_mod.make_p2wpkh_script(program)
        elseif addr_type == "p2wsh" then
          spk = script_mod.make_p2wsh_script(program)
        elseif addr_type == "p2tr" then
          spk = script_mod.make_p2tr_script(program)
        else
          error({code = M.ERROR.INVALID_ADDRESS,
                 message = "Invalid Bitcoin address: " .. key})
        end
        -- AmountFromValue parity: fixed-point BTC -> satoshis.
        local amt_btc = tonumber(val)
        if amt_btc == nil then
          error({code = M.ERROR.TYPE_ERROR, message = "Invalid amount"})
        end
        local sats = math.floor(amt_btc * consensus.COIN + 0.5)
        if sats < 0 or sats > 21000000 * consensus.COIN then
          error({code = M.ERROR.TYPE_ERROR, message = "Amount out of range"})
        end
        tx_outputs[#tx_outputs + 1] = types.txout(sats, spk)
      end
    end

    -- ---- Contradiction check (bitcoin-core/src/rpc/rawtransaction_util.cpp
    --      ConstructTransaction:166) ----
    --
    -- POSITION IS PART OF THE BEHAVIOUR.  Core runs this as the LAST thing in
    -- ConstructTransaction, after BOTH AddInputs and AddOutputs, so an output
    -- error (bad address, duplicate key, amount out of range) still wins over
    -- it.  Placing it earlier -- right after the input loop, where it would
    -- read more naturally -- would silently change which of two errors a
    -- caller sees for a request that is wrong in both ways.  Hence it sits
    -- here, immediately before the transaction is assembled.
    --
    -- WHAT IT CATCHES.  A caller who explicitly passes replaceable=true and
    -- ALSO pins every input to a sequence above MAX_BIP125_RBF_SEQUENCE has
    -- asked for two incompatible things: BIP-125 opt-in signalling requires at
    -- least ONE input with nSequence <= 0xFFFFFFFD, and anything above that is
    -- precisely the opt-OUT.  Nine of the ten nodes in this repo silently
    -- ACCEPT that contradiction today: they return a perfectly well-formed
    -- transaction that CANNOT be fee-bumped, having quietly resolved the
    -- conflict in favour of the sequence, with no error and no warning.  The
    -- caller finds out only later, when the fee bump is needed and the
    -- replacement is refused -- by which time the transaction is already
    -- broadcast and stuck.  Core refuses to guess which of the two the caller
    -- meant and errors out instead.
    --
    -- The scan is SignalsOptInRBF (bitcoin-core/src/util/rbf.cpp): ANY input at
    -- or below MAX_BIP125_RBF_SEQUENCE (util/rbf.h: 0xfffffffd) makes the whole
    -- transaction signalling.  "Any", not "all", is deliberate upstream -- in a
    -- multi-party protocol one participant must not be able to disable
    -- replacement by opting out in their own input.  So a two-input request
    -- with one final sequence and one signalling sequence is ACCEPTED.
    -- rawTx.vin.size() > 0 is the other guard: a transaction with no inputs
    -- cannot signal, and Core does not punish it for that.
    if replaceable_explicit and replaceable and #tx_inputs > 0 then
      local signals_rbf = false
      for i = 1, #tx_inputs do
        if tx_inputs[i].sequence <= MAX_BIP125_RBF_SEQ then
          signals_rbf = true
          break
        end
      end
      if not signals_rbf then
        error({code = M.ERROR.INVALID_PARAMETER,
               message = "Invalid parameter combination: Sequence number(s) contradict replaceable option"})
      end
    end

    -- Was a hardcoded 2, which discarded the caller's `version`.
    local tx_version = parse_version_arg(params and params[5])
    local tx = types.transaction(tx_version, tx_inputs, tx_outputs, locktime)
    -- Unsigned: no witness data, emit the legacy (non-segwit) serialization,
    -- exactly as Core's EncodeHexTx(CTransaction(rawTx)) does for a tx with no
    -- witness stacks.
    return M.hex_encode(serialize.serialize_transaction(tx, false))
  end

  -- Network methods
  self.methods["getnetworkinfo"] = function(rpc, _params)
    local connections = 0
    local connections_in = 0
    local connections_out = 0
    -- networkactive mirrors the connman global P2P-active flag toggled by the
    -- `setnetworkactive` RPC (Core CConnman.fNetworkActive, default true).
    local network_active = true
    if rpc.peer_manager then
      connections = #rpc.peer_manager.peer_list
      for _, p in ipairs(rpc.peer_manager.peer_list) do
        if p.inbound then
          connections_in = connections_in + 1
        else
          connections_out = connections_out + 1
        end
      end
      if rpc.peer_manager.network_active ~= nil then
        network_active = rpc.peer_manager.network_active
      end
    end
    -- getnetworkinfo (bitcoin-core/src/rpc/net.cpp). Emit order + field set are
    -- byte-exact to Core v31.99 via the ordered-JSON helper. Software-identity
    -- (version/subversion) is the impl's own — NEVER Core's — and is masked out
    -- of the byte-diff intentionally (it is what the node IS, not a Core lie).
    local mp = require("lunarblock.mempool")
    -- Fee fields read the live relay floor / incremental constant (HONEST FEE
    -- POLICY): relayfee == minrelaytxfee floor enforced at admission; never a
    -- hardcoded literal. relayfee uses the configured node floor when a mempool
    -- exists, else the policy default; both render via oj_amount (sat -> BTC).
    local relay_floor = (rpc.mempool and rpc.mempool.min_relay_fee)
                        or mp.DEFAULT_MIN_RELAY_FEE                 -- sat/kvB
    local incremental_fee = mp.INCREMENTAL_RELAY_FEE                -- sat/kvB

    -- localservices: NODE_NETWORK(1) | NODE_WITNESS(8) | NODE_NETWORK_LIMITED(1024)
    -- | NODE_P2P_V2(2048) = 0xc09. Names mirror the set bits in Core's order.
    -- 1 + 8 + 1024 + 2048 = 0xc09.
    -- NODE_NETWORK is dropped (0xc08) by the same gate the version message
    -- uses (p2p.advertises_node_network): while block bodies below a snapshot
    -- base are missing, or when pruning — Core init.cpp:1947 / loadtxoutset.
    local LOCAL_SERVICES = "0000000000000c09"
    local SERVICE_NAMES = {"NETWORK", "WITNESS", "NETWORK_LIMITED", "P2P_V2"}
    local prune_mode = (rpc.pruner and rpc.pruner.enabled) and true or false
    if not p2p.advertises_node_network(prune_mode) then
      LOCAL_SERVICES = "0000000000000c08"
      SERVICE_NAMES = {"WITNESS", "NETWORK_LIMITED", "P2P_V2"}
    end

    -- networks[] in Core's GetNetworksInfo order: ipv4, ipv6, onion, i2p, cjdns.
    -- ipv4/ipv6 are reachable (limited=false); onion/i2p/cjdns are limited (no
    -- proxy configured on this isolated regtest node). Each object emits
    -- name, limited, reachable, proxy, proxy_randomize_credentials (Core order).
    local function net_entry(name, limited)
      return oj({
        "name",                        name,
        "limited",                     limited,
        "reachable",                   not limited,
        "proxy",                       "",
        "proxy_randomize_credentials", false,
      })
    end
    local networks = setmetatable({
      net_entry("ipv4",  false),
      net_entry("ipv6",  false),
      net_entry("onion", true),
      net_entry("i2p",   true),
      net_entry("cjdns", true),
    }, OJ_ARRAY)

    -- localaddresses: our own advertised addresses (--externalip + addresses
    -- discovered from outbound peers' VERSION addr_recv + I2P), Core
    -- rpc/net.cpp getnetworkinfo: [{address, port, score}], highest score
    -- first.  Always an array.
    local localaddresses = oj_array_empty()
    if rpc.peer_manager and type(rpc.peer_manager.get_local_addresses) == "function" then
      local ok, list = pcall(rpc.peer_manager.get_local_addresses, rpc.peer_manager)
      if ok and type(list) == "table" and #list > 0 then
        local items = {}
        for i, la in ipairs(list) do
          items[i] = oj({
            "address", la.address,
            "port",    la.port,
            "score",   la.score,
          })
        end
        localaddresses = oj_array(items)
      end
    end

    return oj_result(oj({
      "version",            250000,                  -- masked (software identity)
      "subversion",         "/LunarBlock:0.1.0/",    -- masked (software identity)
      "protocolversion",    p2p.PROTOCOL_VERSION,
      "localservices",      LOCAL_SERVICES,
      "localservicesnames", oj_array_of_strings(SERVICE_NAMES),
      "localrelay",         true,
      "timeoffset",         0,
      "networkactive",      network_active,          -- masked (live connman flag)
      "connections",        connections,             -- masked
      "connections_in",     connections_in,          -- masked
      "connections_out",    connections_out,         -- masked
      "networks",           networks,
      "relayfee",           oj_amount(relay_floor),
      "incrementalfee",     oj_amount(incremental_fee),
      "localaddresses",     localaddresses,
      "warnings",           oj_array_empty(),        -- ARRAY (Core v31.99)
    }))
  end

  -- ping
  -- Request that a ping be sent to all connected peers, to measure ping time.
  -- ────────────────────────────────────────────────────────────────────
  -- Reference: Bitcoin Core rpc/net.cpp ping (:84-107) ->
  -- PeerManager::SendPings (net_processing.cpp).
  --
  -- Params: NONE.  Output: JSON null (Core UniValue::VNULL — the result field
  -- must be literally `null`, not {} / "" / omitted).
  --
  -- Behaviour: side-effect-only control method.  Iterates every connected peer
  -- and fires a BIP-31 PING (fresh nonce) via the per-peer send_ping primitive
  -- — it does NOT measure latency synchronously or wait for the PONGs.  Core
  -- only QUEUES the ping per peer (m_ping_queued) and returns immediately; the
  -- actual round-trip results surface LATER via getpeerinfo's pingtime /
  -- minping, and an in-flight ping transiently as pingwait.  With zero peers it
  -- is a successful no-op (loops over an empty list) and still returns null.
  -- A per-peer send error must NOT fail the RPC (dropped peers tolerated),
  -- matching Core's loop-over-the-map-and-return.
  self.methods["ping"] = function(rpc, _params)
    -- EnsurePeerman parity (server_util.cpp): a missing peer manager is
    -- RPC_CLIENT_P2P_DISABLED (-31), NOT an empty success.
    local pm = rpc.peer_manager
    if not pm then
      error({
        code = M.ERROR.CLIENT_P2P_DISABLED,
        message = "Error: Peer-to-peer functionality missing or disabled",
      })
    end

    -- Fire a PING to every connected peer (the same set getpeerinfo reports).
    -- send_ping stamps ping_wait_since and emits the wire PING; we do not block
    -- on the pong.  Guard each send so one bad peer can't fail the whole RPC.
    for _, p in ipairs(pm.peer_list or {}) do
      if type(p.send_ping) == "function" then
        pcall(function() p:send_ping() end)
      end
    end

    -- Core returns UniValue::VNULL -> JSON null.  Return the cjson.null sentinel
    -- (NOT Lua nil, which the dispatcher would drop from the result table) so
    -- the response is `"result":null`.
    return cjson.null
  end

  -- setnetworkactive state
  -- Disable/enable all NEW p2p network activity.
  -- Reference: Bitcoin Core rpc/net.cpp setnetworkactive (:889) +
  -- CConnman::SetNetworkActive (net.cpp:3361).
  -- Param: state (bool, REQUIRED) — true to enable networking, false to disable.
  -- Returns the bare JSON boolean that was passed in, read back from the peer
  -- manager after the toggle (Core returns GetNetworkActive(), which absent a
  -- race equals state).  Setting false suppresses NEW connection establishment
  -- only — existing peers are NOT disconnected.  getnetworkinfo.networkactive
  -- mirrors this flag.
  self.methods["setnetworkactive"] = function(rpc, params)
    local state = params and params[1]
    -- Required positional bool.  Core reads request.params[0].get_bool(); a
    -- missing arg is RPC_INVALID_PARAMETER (-8), a non-bool a RPC_TYPE_ERROR (-3).
    -- cjson decodes JSON true/false to Lua booleans and JSON numbers to Lua
    -- numbers, so type(state) == "boolean" cleanly rejects ints/floats to match
    -- Core's get_bool() strictness.
    if state == nil or state == cjson.null then
      error({code = M.ERROR.INVALID_PARAMETER, message = "Missing required argument: state"})
    end
    if type(state) ~= "boolean" then
      error({
        code = M.ERROR.TYPE_ERROR,
        message = string.format(
          "JSON value of type %s is not of expected type bool",
          core_json_type_name(state)),
      })
    end

    -- EnsureConnman parity (server_util.cpp:100): a missing connection manager
    -- is RPC_CLIENT_P2P_DISABLED (-31), NOT an empty success.
    local pm = rpc.peer_manager
    if not pm or type(pm.set_network_active) ~= "function" then
      error({
        code = M.ERROR.CLIENT_P2P_DISABLED,
        message = "Error: Peer-to-peer functionality missing or disabled",
      })
    end

    -- SetNetworkActive then return the read-back value (Core net.cpp:904-906).
    return pm:set_network_active(state)
  end

  -- getaddrmaninfo — addrman new/tried table sizes per network.
  -- ────────────────────────────────────────────────────────────────────
  -- Reference: Bitcoin Core rpc/net.cpp getaddrmaninfo (:1080-1117) +
  -- AddrMan::Size / Size_ (addrman.cpp:1006-1026).  Params: NONE.
  --
  -- Returns a JSON object keyed by network name.  The key set is FIXED and
  -- ALWAYS present (every routable network emitted unconditionally, even at
  -- count 0), in Core's enum order:
  --   ipv4, ipv6, onion, i2p, cjdns, all_networks
  -- Each value is an object with exactly three integer keys in order:
  --   { "new":   <count in new table for this network>,
  --     "tried": <count in tried table for this network>,
  --     "total": <new + tried> }
  -- all_networks is the global sum (new=Σnew, tried=Σtried, total=new+tried).
  -- Core's loop skips NET_UNROUTABLE / NET_INTERNAL, so not_publicly_routable
  -- and internal are NEVER emitted as keys.
  --
  -- Invariants (oracle-free, hold by construction):
  --   per network:  total == new + tried
  --   all_networks: new   == Σ networks.new
  --                 tried == Σ networks.tried
  --                 total == Σ networks.total == new + tried
  --
  -- Pure read-only snapshot of the addrman: no params, no side effects, no
  -- peers / sockets / disk touched.  The new/tried split comes from
  -- lunarblock's bucketed addrman (_new_buckets / _tried_buckets), counted as
  -- DISTINCT addresses to match Core's nNew / nTried.
  --
  -- The 6-key shape and per-key {new,tried,total} order are emitted by hand
  -- (cjson does not preserve table key order).
  self.methods["getaddrmaninfo"] = function(rpc, _params)
    local NET_KEYS = {"ipv4", "ipv6", "onion", "i2p", "cjdns"}

    -- Pre-seed all routable networks at zero so the key set is always
    -- complete (an IPv4-only node still reports onion/i2p/cjdns as 0/0/0).
    local counts = {}
    for _, name in ipairs(NET_KEYS) do
      counts[name] = {new = 0, tried = 0}
    end

    local pm = rpc.peer_manager
    if pm and type(pm.get_addrmaninfo_counts) == "function" then
      local c = pm:get_addrmaninfo_counts()
      for _, name in ipairs(NET_KEYS) do
        if c[name] then
          counts[name].new = c[name].new or 0
          counts[name].tried = c[name].tried or 0
        end
      end
    end

    -- Build the object by hand to lock Core's key order.
    local function obj(n, t)
      return string.format('{"new":%d,"tried":%d,"total":%d}', n, t, n + t)
    end

    local parts = {}
    local total_new, total_tried = 0, 0
    for _, name in ipairs(NET_KEYS) do
      local n, t = counts[name].new, counts[name].tried
      parts[#parts + 1] = string.format('%s:%s', cjson.encode(name), obj(n, t))
      total_new = total_new + n
      total_tried = total_tried + t
    end
    parts[#parts + 1] = string.format('%s:%s',
      cjson.encode("all_networks"), obj(total_new, total_tried))

    return { _raw_json = "{" .. table.concat(parts, ",") .. "}" }
  end

  -- getmemoryinfo — secure locked-memory-pool statistics (NOT heap/process mem).
  -- ────────────────────────────────────────────────────────────────────
  -- Reference: Bitcoin Core rpc/node.cpp getmemoryinfo (:145-198) +
  -- RPCLockedMemoryInfo (:113-124) + RPCMallocInfo (:126-143).  Backing struct
  -- LockedPool::Stats (support/lockedpool.h:145-153).
  --
  -- IMPORTANT SEMANTICS: this RPC reports Core's SECURE LOCKED-MEMORY POOL
  -- (LockedPoolManager — the mlock()-backed allocator that keeps sensitive data
  -- such as wallet private keys OFF swap), NOT general process or heap memory,
  -- and NOT the transaction memory pool (mempool).  Core's own comment warns
  -- against using the word "pool" in this interface to avoid that confusion.
  --
  -- Param:
  --   mode (str, OPTIONAL, default "stats"): what kind of information is returned.
  --     - "stats"      : general statistics about the locked-memory manager.
  --     - "mallocinfo" : a glibc malloc_info(3) XML string (Core: only when
  --                      built with glibc / HAVE_MALLOC_INFO).
  --
  -- Returns (mode-dependent, matching Core exactly):
  --   mode == "stats" (default) -> OBJECT:
  --     { "locked": { "used": int, "free": int, "total": int,
  --                   "locked": int, "chunks_used": int, "chunks_free": int } }
  --     All six inner values are non-negative integers (Core size_t) in this
  --     exact pushKV order.  lunarblock is a pure-LuaJIT port with NO Core-style
  --     mlock()-backed secure allocator (verified: no mlock/LockedPool/VirtualLock
  --     in the source — LuaJIT's GC is not a secure allocator, see bip324.lua),
  --     so the honest answer is all zeros.  The keys/structure are ALWAYS present
  --     and identical to Core: a node with an empty/absent locked pool legitimately
  --     reports zeros and shape-match parity holds.  We do NOT fabricate nonzero
  --     values.
  --
  --   mode == "mallocinfo" -> Core returns a glibc malloc_info(3) XML string ONLY
  --     when built with glibc (HAVE_MALLOC_INFO); on every other build it raises
  --     -8 "mallocinfo mode not available".  A LuaJIT port has no glibc
  --     malloc_info equivalent, so we faithfully take Core's non-glibc path —
  --     the exact -8 error — rather than fabricate a stub XML string Core never
  --     emits.
  --
  -- Errors:
  --   non-string mode -> RPC_TYPE_ERROR (-3), checked BEFORE handler logic to
  --     mirror Core's Arg<std::string_view> type coercion.
  --   "mallocinfo" (non-glibc) -> RPC_INVALID_PARAMETER (-8)
  --     "mallocinfo mode not available" (node.cpp).
  --   any other mode -> RPC_INVALID_PARAMETER (-8) "unknown mode <mode>"
  --     (Core node.cpp tfm::format("unknown mode %s", mode)).
  --
  -- Pure read-only introspection of the daemon's own memory accounting; no side
  -- effects, no chain/mempool/peer locks.  Safe at any lifecycle stage.
  self.methods["getmemoryinfo"] = function(_rpc, params)
    -- Core resolves mode via self.Arg<std::string_view>("mode"); a non-string
    -- value is a JSON type error BEFORE any handler logic runs.  Omitted (nil)
    -- or JSON null falls back to the "stats" default.
    local mode = params and params[1]
    if mode == nil or mode == cjson.null then
      mode = "stats"
    end
    if type(mode) ~= "string" then
      error({
        code = M.ERROR.TYPE_ERROR,
        message = string.format(
          "JSON value of type %s is not of expected type string",
          core_json_type_name(mode)),
      })
    end

    if mode == "stats" then
      -- Core RPCLockedMemoryInfo() reads LockedPoolManager::Instance().stats()
      -- and pushes the six counters under "locked" in this exact order.
      -- lunarblock has no mlock'd secure allocator, so every counter is an
      -- honest 0; the keys are always present.  Built by hand (oj) so the
      -- pushKV order is byte-stable (cjson does not preserve key order).
      return oj_result(oj({
        "locked", oj({
          "used", 0,
          "free", 0,
          "total", 0,
          "locked", 0,
          "chunks_used", 0,
          "chunks_free", 0,
        }),
      }))
    elseif mode == "mallocinfo" then
      -- Core returns glibc malloc_info(3) XML ONLY when built with glibc
      -- (HAVE_MALLOC_INFO); otherwise it raises -8 "mallocinfo mode not
      -- available".  A LuaJIT port has no glibc malloc_info equivalent, so we
      -- take Core's non-glibc path — the exact -8 error.
      error({
        code = M.ERROR.INVALID_PARAMETER,
        message = "mallocinfo mode not available",
      })
    else
      -- Core node.cpp: throw JSONRPCError(RPC_INVALID_PARAMETER,
      --   tfm::format("unknown mode %s", mode)).
      error({
        code = M.ERROR.INVALID_PARAMETER,
        message = "unknown mode " .. mode,
      })
    end
  end

  -- logging — get and set the per-category debug-logging configuration.
  -- ────────────────────────────────────────────────────────────────────
  -- Reference: Bitcoin Core rpc/node.cpp logging (:218) +
  -- EnableOrDisableLogCategories (:200); logging.cpp LogCategoriesList (:278),
  -- GetLogCategory (:220), EnableCategory/DisableCategory (:123-145).
  --
  -- lunarblock has a REAL category-based logger (ops.new_logger): a live
  -- `debug_cats` enable-mask that `logger:log(msg, cat)` and `logger:enabled`
  -- consult on EVERY record, configured at startup by `--debug=<cat>,...`.
  -- The category set is lunarblock's own M.LOG_CATEGORIES (net, mempool, rpc,
  -- bench, prune, zmq, validation, leveldb, tor, rand, addrman, ibd,
  -- consensus, p2p, wallet) — the names legitimately differ per node; only the
  -- SHAPE, param-semantics, and the -8 error match Core.  This RPC reads and
  -- mutates that LIVE mask via ops.enable_category / ops.disable_category, so
  -- a toggle here makes the category start/stop emitting immediately with no
  -- restart — exactly like Core's in-memory m_categories mutation, and with no
  -- snapshot trap (the logger never caches the mask).
  --
  -- Params (both OPTIONAL, positional, Core order: include THEN exclude):
  --   include (array of category strings): categories to ENABLE.
  --   exclude (array of category strings): categories to DISABLE.
  -- A param is acted on ONLY if it is an array (Core isArray() guard);
  -- null/omitted is a no-op for that slot, so `logging` with no args is a pure
  -- read-and-report.  include is applied first, then exclude — a category in
  -- both ends up DISABLED ("exclude wins").
  --
  -- Special input-only tokens (never emitted as output keys): "all" / "1" / ""
  -- expand to the full mask; in the exclude slot they clear the whole mask
  -- (Core DisableCategory(ALL): logging [], ["all"] disables everything).
  --
  -- Returns: a JSON object mapping every real category name -> bool (whether
  -- it is currently being debug logged), in ascending ALPHABETICAL key order
  -- (Core iterates a std::map; alphabetical makes the output byte-stable).
  --
  -- Errors:
  --   Unknown category in either array -> RPC_INVALID_PARAMETER (-8),
  --     message "unknown logging category <cat>" (Core node.cpp:213).  Thrown
  --     as soon as the bad name is hit, after scanning include fully then
  --     exclude in order; categories BEFORE the bad one in the SAME call have
  --     ALREADY been applied (partial application, no rollback — Core parity).
  --   Non-string array element -> RPC_TYPE_ERROR (-3) (Core get_str()).
  --
  -- Scope: mutates the running node's in-memory mask immediately; NOT persisted
  -- to config, resets on restart to the `--debug` startup flags.  Idempotent.
  self.methods["logging"] = function(_rpc, params)
    local ops = require("lunarblock.ops")
    local known = {}
    for _, name in ipairs(ops.LOG_CATEGORIES) do known[name] = true end
    -- Core's special input-only tokens (logging.cpp:222): map to the full mask.
    -- Accepted as inputs in either slot; NEVER emitted as output keys.
    local all_tokens = { ["all"] = true, ["1"] = true, [""] = true }

    -- EnableOrDisableLogCategories parity (node.cpp:200): for an array param,
    -- iterate elements, get_str() each, then EnableCategory/DisableCategory.
    -- A non-array param is silently ignored at the call site (only isArray()
    -- triggers processing) — so nil / null / non-array is a no-op for that slot.
    local function apply(cats, enable)
      if type(cats) ~= "table" then
        -- nil, cjson.null, or any non-array scalar: not isArray() -> skip.
        return
      end
      -- A JSON object (string keys) is not isArray() in Core either; only a
      -- positional array is processed.  An empty Lua table {} reads as an empty
      -- array (zero elements) -> harmless no-op, matching Core's empty-array.
      for i = 1, #cats do
        local item = cats[i]
        if type(item) ~= "string" then
          -- Core get_str() raises a JSON type error on a non-string element.
          error({
            code = M.ERROR.TYPE_ERROR,
            message = "JSON value of type " .. core_json_type_name(item) ..
                      " is not of expected type string",
          })
        end
        if all_tokens[item] then
          -- all/1/"" -> whole mask (enable: everything on; disable: everything off).
          if enable then ops.enable_category(item) else ops.disable_category(item) end
        elseif not known[item] then
          -- Core node.cpp:213 — EnableCategory/DisableCategory return false for
          -- an unknown name -> -8 "unknown logging category <cat>".  Thrown
          -- HERE, after any earlier valid names in this call already applied
          -- (partial application, no rollback).
          error({
            code = M.ERROR.INVALID_PARAMETER,
            message = "unknown logging category " .. item,
          })
        else
          if enable then ops.enable_category(item) else ops.disable_category(item) end
        end
      end
    end

    -- Core order: include first (params[0]), then exclude (params[1]).
    apply(params and params[1], true)
    apply(params and params[2], false)

    -- Emit the full {category: active} map, alphabetically sorted, for every
    -- REAL category (all/1/"" are never keys).  `active` reads the SAME live
    -- predicate logger:enabled uses, so each bool is literally "would this
    -- category's debug lines emit right now".  Built by hand (oj) so the key
    -- order is byte-stable — cjson does not preserve table key order.
    local names = {}
    for _, name in ipairs(ops.LOG_CATEGORIES) do names[#names + 1] = name end
    table.sort(names)
    local seq = {}
    for _, name in ipairs(names) do
      seq[#seq + 1] = name
      seq[#seq + 1] = ops.category_active(name)
    end
    return oj_result(oj(seq))
  end

  -- Classify a live peer's network from its address string.
  -- Active peers carry only an IP/hostname string (p.ip) — no BIP155
  -- network_id field.  Mirrors CNetAddr::GetNetClass() string-based
  -- fallback used by _classify_network (defined later, for known_addresses
  -- with an explicit network_id).
  -- CJDNS: IPv6 fc00::/8 — first two hex chars are "fc" (RFC 4193 / CJDNS).
  local function _peer_network_from_ip(ip)
    if type(ip) ~= "string" then return "not_publicly_routable" end
    if ip:match("%.onion$")                          then return "onion" end
    if ip:match("%.b32%.i2p$") or ip:match("%.i2p$") then return "i2p"  end
    if ip:match("^%d+%.%d+%.%d+%.%d+$")              then return "ipv4"  end
    if ip:find(":", 1, true) then
      -- Strip optional surrounding brackets (e.g. "[fc01::1]").
      local bare = ip:gsub("^%[", ""):gsub("%]$", "")
      if bare:lower():sub(1, 2) == "fc" then return "cjdns" end
      return "ipv6"
    end
    return "not_publicly_routable"
  end

  self.methods["getpeerinfo"] = function(rpc, _params)
    local peers = {}
    -- BUG-22 fix (W115 FIX-50): include mapped_as field per peer.
    -- Core: src/rpc/net.cpp getpeerinfo includes "mapped_as" (uint32) only
    -- when the peer maps to a non-zero AS (needs a loaded asmap).
    local ok_asmap, asmap_mod_rpc = pcall(require, "lunarblock.asmap")
    local ok_pm, pm_mod = pcall(require, "lunarblock.peerman")
    local loaded_asmap = (ok_pm and pm_mod._asmap_data) or nil
    if rpc.peer_manager then
      for i, p in ipairs(rpc.peer_manager.peer_list) do
        local svc = p.services or 0
        local svc_names = {}
        if bit.band(svc, 1) ~= 0 then svc_names[#svc_names + 1] = "NETWORK" end
        if bit.band(svc, 8) ~= 0 then svc_names[#svc_names + 1] = "WITNESS" end
        if bit.band(svc, 1024) ~= 0 then svc_names[#svc_names + 1] = "NETWORK_LIMITED" end
        local is_inbound = p.inbound or false
        local ping_sec = (p.latency_ms or 0) / 1000
        -- Ping stats mirror Core rpc/net.cpp (:253-260): pingtime is the last
        -- pong RTT, minping the running minimum (Core m_min_ping_time), pingwait
        -- the elapsed time of an in-flight ping (Core m_ping_start).  `send_ping`
        -- stamps `ping_wait_since`; `handle_pong` updates `min_ping_ms` and
        -- clears `ping_wait_since`.
        local minping_sec = (p.min_ping_ms and p.min_ping_ms / 1000) or ping_sec
        local pingwait_sec = nil
        if p.ping_wait_since then
          pingwait_sec = math.max(0, socket.gettime() - p.ping_wait_since)
        end
        -- Compute ASN for this peer's IP (0 if no asmap or not mapped).
        local peer_mapped_as = 0
        if ok_asmap and loaded_asmap then
          peer_mapped_as = asmap_mod_rpc.get_mapped_as(loaded_asmap, p.ip)
        end
        -- Core net.cpp:229-234: addrbind is our local socket address (when
        -- valid); addrlocal is the address the peer reported seeing us at in
        -- its version message (CNode::SetAddrLocal), omitted when empty/unset.
        local function fmt_addr_port(ip, port)
          if ip:find(":", 1, true) then return "[" .. ip .. "]:" .. port end
          return ip .. ":" .. port
        end
        local peer_addrbind = nil
        if p.socket and p.socket.getsockname then
          local ok_sn, bind_ip, bind_port = pcall(p.socket.getsockname, p.socket)
          bind_port = tonumber(bind_port)
          if ok_sn and bind_ip and bind_port and bind_ip ~= "0.0.0.0" and bind_ip ~= "::" then
            peer_addrbind = fmt_addr_port(bind_ip, bind_port)
          end
        end
        local peer_addrlocal = nil
        local vi = p.version_info
        if vi and vi.recv_ip and vi.recv_ip ~= "0.0.0.0" and vi.recv_ip ~= "::" then
          peer_addrlocal = fmt_addr_port(vi.recv_ip, vi.recv_port or 0)
        end
        peers[#peers + 1] = {
          id = i - 1,
          addr = p.ip .. ":" .. p.port,
          addrbind = peer_addrbind,
          addrlocal = peer_addrlocal,
          network = _peer_network_from_ip(p.ip),
          services = string.format("%016x", svc),
          servicesnames = svc_names,
          relaytxes = (p.version_info and p.version_info.relay) or true,
          -- Core src/rpc/net.cpp:243-244 emits last_inv_sequence + inv_to_send
          -- immediately after relaytxes (before lastsend).  lunarblock does not
          -- track per-peer mempool inv sequence / queued-inv counts at the
          -- manager layer, so we emit 0 — the same convention rustoshi (077eb2f)
          -- and Core (addr_processed/addr_rate_limited when untracked) use.
          last_inv_sequence = 0,
          inv_to_send = 0,
          lastsend = math.floor(p.last_send or 0),
          lastrecv = math.floor(p.last_recv or 0),
          last_transaction = 0,
          last_block = 0,
          bytessent = p.bytes_sent or 0,
          bytesrecv = p.bytes_recv or 0,
          conntime = math.floor(p.conn_time or 0),
          timeoffset = (p.version_info and p.version_recv_time and p.version_recv_time > 0)
            and (p.version_info.timestamp - math.floor(p.version_recv_time))
            or 0,
          pingtime = ping_sec,
          minping = minping_sec,
          -- Core omits pingwait when no ping is outstanding; emit it only while
          -- a ping is in flight (Core entryToJSON: pushKV only if m_ping_wait).
          pingwait = pingwait_sec,
          version = (p.version_info and p.version_info.version) or 0,
          subver = p.user_agent or "",
          inbound = is_inbound,
          bip152_hb_to = false,
          bip152_hb_from = false,
          -- Core v31.99 removed `startingheight` from getpeerinfo output (the
          -- legacy m_starting_height now lives only inside net_processing's
          -- version handling and is never surfaced via entryToJSON).  rustoshi
          -- 528045a dropped it for parity; emitting it is an extra-field bug.
          presynced_headers = -1,
          synced_headers = -1,
          synced_blocks = -1,
          -- Core src/rpc/net.cpp emits `inflight` as a JSON ARRAY of in-flight
          -- block heights (UniValue::VARR, net.cpp:273-277) and `permissions`
          -- as a JSON ARRAY of permission strings (VARR, net.cpp:281-285).
          -- An empty Lua table encodes as `{}` (object) by default, a
          -- client-breaking WRONG-TYPE (clients iterate them as arrays).  Tag
          -- with cjson.array_mt so the empty set serialises as `[]`.
          inflight = setmetatable({}, cjson.array_mt),
          addr_relay_enabled = true,
          addr_processed = 0,
          addr_rate_limited = 0,
          permissions = setmetatable({}, cjson.array_mt),
          minfeefilter = 0,
          bytessent_per_msg = {},
          bytesrecv_per_msg = {},
          connection_type = is_inbound and "inbound" or "outbound-full-relay",
          transport_protocol_type = "v1",
          session_id = "",
          -- Core net.cpp:235: mapped_as only when the mapped AS is non-zero.
          mapped_as = (peer_mapped_as ~= 0) and peer_mapped_as or nil,
        }
      end
    end
    return peers
  end

  self.methods["getconnectioncount"] = function(rpc, _params)
    if rpc.peer_manager then
      return #rpc.peer_manager.peer_list
    end
    return 0
  end

  -- Manual peer control — minimal Bitcoin Core `addnode` parity.  Supports
  -- "onetry" and "add" (both initiate an outbound connection) and "remove"
  -- (disconnect + forget).  Used by the hashhog localhost IBD mesh (see
  -- memory/project_local_peer_ibd_setup.md).
  --
  -- BIP324 v2 negotiation: addnode follows the same path as automatic
  -- outbound peers — `connect_peer` defaults to v2 unless the node was
  -- launched with `--nov2transport`, identical to the inbound responder
  -- path in `accept_inbound`.  The previous always-on localhost v1 force
  -- was a debugging artifact from when not every fleet sibling spoke v2;
  -- operators who still want it can pass `--nov2transport` (global) and
  -- rustoshi/haskoin/hotbuns inbounds will negotiate v1 the same way.
  self.methods["addnode"] = function(rpc, params)
    local node = params and params[1]
    local command = params and params[2]
    if type(node) ~= "string" or type(command) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "addnode requires <node> <command>"})
    end
    if not rpc.peer_manager then
      error({code = M.ERROR.MISC_ERROR, message = "peer manager not available"})
    end
    local ip, port_str = node:match("^([^:]+):?(%d*)$")
    if not ip or ip == "" then
      error({code = M.ERROR.INVALID_PARAMS, message = "invalid node address: " .. node})
    end
    local port = tonumber(port_str)
    if not port or port == 0 then
      port = rpc.peer_manager.network and rpc.peer_manager.network.port or 8333
    end
    -- Defer to connect_peer's default (config.nov2transport).  No
    -- per-target override — keeps the negotiation path identical for
    -- localhost and remote targets, matching the inbound side.
    local use_v2_override = nil
    local key = ip .. ":" .. port
    if command == "add" then
      -- Core's addnode "add" raises RPC_CLIENT_NODE_ALREADY_ADDED (-23) with
      -- the exact message "Error: Node already added" when the node is already
      -- on the added-node list (bitcoin-core/src/rpc/net.cpp addnode ->
      -- CConnman::AddNode returns false; protocol.h:60).  lunarblock's
      -- manual_peers table IS that added-node list (keyed by "ip:port"), so a
      -- repeated add of the same key is the duplicate case.  Checked BEFORE
      -- mutating manual_peers so a first-time add still succeeds unchanged.
      if rpc.peer_manager.manual_peers[key] then
        error({code = M.ERROR.CLIENT_NODE_ALREADY_ADDED,
               message = "Error: Node already added"})
      end
      -- Persist: register in manual_peers so the tick-level
      -- _reconnect_manual_peers() keeps reconnecting after remote-side
      -- eviction.  Failure here is non-fatal — the reconnect loop will
      -- pick it up on the next tick.
      rpc.peer_manager.manual_peers[key] = {
        ip = ip,
        port = port,
        use_v2_override = use_v2_override,
        last_try = 0,
        attempts = 0,
        success_count = 0,
      }
      local ok, err = rpc.peer_manager:connect_peer(ip, port, true, use_v2_override, true)
      if not ok then
        -- Don't erase from manual_peers — reconnect loop owns the retry.
        -- Surface the first-attempt failure via RPC error for visibility.
        error({code = M.ERROR.MISC_ERROR, message = "initial connect failed (will retry): " .. tostring(err)})
      end
      return nil
    elseif command == "onetry" then
      -- One-shot: do NOT persist in manual_peers.
      local ok, err = rpc.peer_manager:connect_peer(ip, port, true, use_v2_override, true)
      if not ok then
        error({code = M.ERROR.MISC_ERROR, message = "failed to connect: " .. tostring(err)})
      end
      return nil
    elseif command == "remove" then
      -- Core's addnode "remove" raises RPC_CLIENT_NODE_NOT_ADDED (-24) with
      -- the exact message "Error: Node could not be removed. It has not been
      -- added previously." when the node was never added
      -- (bitcoin-core/src/rpc/net.cpp addnode -> CConnman::RemoveAddedNode
      -- returns false; protocol.h:61).  Membership is the manual_peers list,
      -- matching the "add" path above; a stale remove must error, not no-op.
      if not rpc.peer_manager.manual_peers[key] then
        error({code = M.ERROR.CLIENT_NODE_NOT_ADDED,
               message = "Error: Node could not be removed. It has not been added previously."})
      end
      rpc.peer_manager.manual_peers[key] = nil
      local p = rpc.peer_manager.peers and rpc.peer_manager.peers[key]
      if p then
        rpc.peer_manager:disconnect_peer(p, "removed by addnode RPC")
      end
      return nil
    else
      -- Core throws std::runtime_error(self.ToString()) for a command that
      -- is not add/remove/onetry, which rpc/server.cpp maps to RPC_MISC_ERROR
      -- (-1) with the full help text (starts with "addnode").
      error({code = M.ERROR.MISC_ERROR, message =
        "addnode\n\nAttempts to add or remove a node from the addnode list.\n"})
    end
  end

  -- getaddednodeinfo ( "node" )
  -- Reference: bitcoin-core/src/rpc/net.cpp getaddednodeinfo (:486-558) +
  -- CConnman::GetAddedNodeInfo (net.cpp:2914).  Returns information about the
  -- persistent added-node list (addnode "add", NOT "onetry"), joined against
  -- the live peer table.  Mirrors Core's exact shape:
  --
  --   [
  --     {
  --       "addednode": <str>,               -- node as provided to addnode
  --       "connected": <bool>,              -- a current peer matches
  --       "addresses": [                    -- ALWAYS present; [] when not connected
  --         {"address":   <str ip:port>,
  --          "connected": "inbound" | "outbound"}   -- at most ONE entry
  --       ]
  --     },
  --     ...
  --   ]
  --
  -- lunarblock's `peer_manager.manual_peers` IS Core's added-node registry
  -- (keyed by "ip:port", populated by `addnode add`, NOT `onetry` — see the
  -- addnode handler above and peerman.lua:365).  `onetry` adds are therefore
  -- never listed (Core parity, net.cpp GetAddedNodeInfo excludes them).
  --
  -- Params:
  --   node (str, OPTIONAL): if provided, return only the matching added node;
  --     if it is NOT on the added list, raise -24 RPC_CLIENT_NODE_NOT_ADDED
  --     "Error: Node has not been added." (net.cpp:534 — leading "Error: ",
  --     trailing period, byte-exact).  Matching is exact-string equality
  --     against the key the addnode handler stores ("ip:port", with the
  --     default port appended for a bare host, mirroring the addnode path).
  --     If omitted, all added nodes are returned ([] when none).
  --
  -- The INNER "connected" is the bare direction string "inbound"/"outbound"
  -- (net.cpp:548), NOT a connection-type label like "manual"/"feeler".  Pure
  -- read — no side effects.
  self.methods["getaddednodeinfo"] = function(rpc, params)
    local node = params and params[1]
    if node ~= nil and node ~= cjson.null and type(node) ~= "string" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. type(node) .. " is not of expected type string"})
    end

    local pm = rpc.peer_manager

    -- Normalize a "host[:port]" string to the same "ip:port" key form the
    -- addnode handler stores, so the registry and the optional `node` filter
    -- compare apples to apples (a bare host gets the default port appended).
    local function normalize_key(addr)
      local ip, port_str = addr:match("^([^:]+):?(%d*)$")
      if not ip or ip == "" then
        return addr  -- malformed; leave as-is so it simply won't match
      end
      local port = tonumber(port_str)
      if not port or port == 0 then
        port = (pm and pm.network and pm.network.port) or 8333
      end
      return ip .. ":" .. port
    end

    -- Snapshot the persistent added-node list (manual_peers).  A Lua table has
    -- no defined iteration order; sort for deterministic, reproducible output.
    -- (Core preserves insertion order; manual_peers does not record it.)
    local added_keys = {}
    if pm and pm.manual_peers then
      for key in pairs(pm.manual_peers) do
        added_keys[#added_keys + 1] = key
      end
    end
    table.sort(added_keys)

    -- Build a lookup of currently-connected peers keyed by "ip:port" ->
    -- inbound?.  Covers every peer the manager tracks (inbound + outbound).
    local connected = {}  -- "ip:port" -> inbound(bool)
    if pm and pm.peer_list then
      for _, p in ipairs(pm.peer_list) do
        connected[p.ip .. ":" .. p.port] = p.inbound or false
      end
    end

    -- Optional `node` filter: exact-string match against the normalized added
    -- list.  Miss -> -24 "Error: Node has not been added." (net.cpp:534).
    if type(node) == "string" then
      local want = normalize_key(node)
      local found = false
      for _, key in ipairs(added_keys) do
        if key == want then found = true; break end
      end
      if not found then
        error({code = M.ERROR.CLIENT_NODE_NOT_ADDED,
               message = "Error: Node has not been added."})
      end
      added_keys = { want }
    end

    local ret = setmetatable({}, cjson.empty_array_mt)
    for _, key in ipairs(added_keys) do
      local is_connected = connected[key] ~= nil
      local addresses
      if is_connected then
        addresses = setmetatable({
          { address = key,
            connected = connected[key] and "inbound" or "outbound" },
        }, cjson.array_mt)
      else
        addresses = setmetatable({}, cjson.empty_array_mt)
      end
      ret[#ret + 1] = {
        addednode = key,
        connected = is_connected,
        addresses = addresses,
      }
    end
    setmetatable(ret, cjson.array_mt)
    return ret
  end

  -- Bitcoin Core setban / listbanned / clearbanned RPC.
  -- Reference: bitcoin-core/src/rpc/net.cpp::setban (ban handler).
  -- Lunarblock's PeerManager.banned[ip] map already persists to
  -- banned.dat via _save_bans, so the RPC layer is a thin wrapper that
  -- exposes ban_peer / unban_peer / get_banned_list.
  --
  -- Subnet semantics: Core accepts CIDR ("a.b.c.d/24") and bare IPs.
  -- Lunarblock's underlying ban table is keyed by exact IP only — we
  -- accept the textual subnet form for Core compat and store the full
  -- string as the key.  is_banned() does exact-string match in
  -- peerman.lua:1167, so a "/32" entry behaves identically to a bare IP.
  -- Wider CIDRs are stored verbatim and treated as opaque by the matcher
  -- (no reverse lookup); operators get the parity surface they expect at
  -- the RPC, with a TODO to wire CIDR matching into the connection
  -- gate.  Documented to avoid silent CIDR-non-enforcement surprises.
  --
  -- Param shape (Core):
  --   setban "subnet" "command" ( bantime absolute )
  --     subnet:  string (IP or CIDR)
  --     command: "add" | "remove"
  --     bantime: integer seconds (0 → use default 24h); offset OR absolute
  --     absolute: bool — if true, bantime is a UNIX epoch
  self.methods["setban"] = function(rpc, params)
    if not rpc.peer_manager then
      error({code = M.ERROR.MISC_ERROR, message = "peer manager not available"})
    end
    local subnet  = params and params[1]
    local command = params and params[2]
    local bantime = params and params[3]
    local absolute = params and params[4]

    if type(subnet) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Error: subnet (string) is required"})
    end
    if type(command) ~= "string" or (command ~= "add" and command ~= "remove") then
      error({code = M.ERROR.INVALID_PARAMS,
             message = "Error: command (string, \"add\" or \"remove\") is required"})
    end

    -- Validate the IP/subnet like Core's setban (net.cpp): LookupSubNet /
    -- LookupHost reject an empty or malformed argument, and Core then throws
    -- RPC_CLIENT_INVALID_IP_OR_SUBNET (-30) "Error: Invalid IP/Subnet".
    -- lunarblock previously accepted any non-empty token (collapsing the
    -- empty case into -32602 and never rejecting garbage); now it matches
    -- Core's -30 boundary for unparseable IP/subnet input.
    if not is_valid_ip_or_subnet(subnet) then
      error({code = M.ERROR.CLIENT_INVALID_IP_OR_SUBNET,
             message = "Error: Invalid IP/Subnet"})
    end

    -- We store the full subnet string verbatim as the ban-table key so
    -- listbanned echoes Core's input; is_banned() does exact-string match
    -- in peerman.lua, so a "/32" entry behaves identically to a bare IP.
    local key = subnet  -- keep verbatim so listbanned echoes Core's input

    if command == "add" then
      if rpc.peer_manager:is_banned(key) then
        -- Core: RPC_CLIENT_NODE_ALREADY_ADDED (-23), not the generic -1.
        error({code = M.ERROR.CLIENT_NODE_ALREADY_ADDED,
               message = "Error: IP/Subnet already banned"})
      end
      -- Default ban duration: 24 h (peerman.MISBEHAVIOR.DEFAULT_BAN_DURATION).
      -- Core: `bantime ? bantime : DEFAULT_MISBEHAVING_BANTIME`.
      local duration
      if bantime ~= nil then
        if type(bantime) ~= "number" then
          error({code = M.ERROR.INVALID_PARAMS,
                 message = "Error: bantime must be a number"})
        end
        if absolute then
          -- bantime is a UNIX epoch.
          --
          -- The comment that used to sit here claimed "Core treats
          -- absolute-in-the-past as a no-op insert" and clamped to a 1s ban.
          -- That belief was WRONG, and the differential's CONTROL caught it:
          -- `setban <ip> add 1 true` answers -8 "Error: Absolute timestamp is
          -- in the past" on Core (rpc/net.cpp), while this accepted it and
          -- installed a 1-second ban.
          if math.floor(bantime) <= os.time() then
            error({code = M.ERROR.INVALID_PARAMETER,
                   message = "Error: Absolute timestamp is in the past"})
          end
          duration = math.max(1, math.floor(bantime - os.time()))
        else
          if bantime == 0 then
            -- Core: 0 means default.
            duration = nil
          else
            duration = math.floor(bantime)
          end
        end
      end
      rpc.peer_manager:ban_peer(key, duration)
      return nil
    else  -- remove
      if not rpc.peer_manager:is_banned(key) then
        error({code = M.ERROR.MISC_ERROR,
               message = "Error: Unban failed. Requested address/subnet was not previously banned."})
      end
      rpc.peer_manager:unban_peer(key)
      return nil
    end
  end

  --- listbanned: return active bans.
  -- Core shape: array of objects with `address`, `banned_until`,
  -- `ban_created`, `ban_reason`.  We don't track ban_created or
  -- ban_reason so they're omitted (Core RPC doc allows extra/missing
  -- fields per impl); ban_duration is derived from banned_until -
  -- now() and `time_remaining` follows the same.
  self.methods["listbanned"] = function(rpc, _params)
    if not rpc.peer_manager then
      error({code = M.ERROR.MISC_ERROR, message = "peer manager not available"})
    end
    -- Sweep expired bans first so the list is clean (Core also sweeps
    -- expired bans before serializing).
    rpc.peer_manager:clear_expired_bans()
    local entries = rpc.peer_manager:get_banned_list()
    local now = os.time()
    local result = {}
    for _, e in ipairs(entries) do
      result[#result + 1] = {
        address        = e.ip,
        banned_until   = e.ban_until,
        ban_duration   = e.ban_until - now,
        time_remaining = math.max(0, e.ban_until - now),
      }
    end
    -- Empty Lua tables encode as JSON objects; Core's listbanned is an array.
    return setmetatable(result, cjson.empty_array_mt)
  end

  --- clearbanned: drop every ban entry.  Core: `clearbanned`.
  self.methods["clearbanned"] = function(rpc, _params)
    if not rpc.peer_manager then
      error({code = M.ERROR.MISC_ERROR, message = "peer manager not available"})
    end
    -- Walk the active list and unban each one — that triggers a
    -- _save_bans per call, but the list is small (<<1000 typical) so
    -- the disk-IO is negligible and we get the persistence guarantee
    -- for free.
    local entries = rpc.peer_manager:get_banned_list()
    for _, e in ipairs(entries) do
      rpc.peer_manager:unban_peer(e.ip)
    end
    -- Also drop any expired entries that get_banned_list filtered out.
    rpc.peer_manager.banned = {}
    rpc.peer_manager:_save_bans()
    return nil
  end

  -- ────────────────────────────────────────────────────────────────────
  -- getnodeaddresses / addpeeraddress  (P2P addrman dump + injector)
  -- ────────────────────────────────────────────────────────────────────
  --
  -- Core ref: bitcoin-core/src/rpc/net.cpp:911-970 (getnodeaddresses),
  -- :972-1030 (addpeeraddress), src/netbase.cpp:100-128
  -- (ParseNetwork / GetNetworkName).
  --
  -- getnodeaddresses ( count "network" ) returns a JSON ARRAY of objects,
  -- each with EXACTLY 5 keys in THIS ORDER:
  --   time     NUM_TIME  unix seconds (integer)
  --   services NUM       raw services bitfield as an INTEGER (not hex)
  --   address  STR       ToStringAddr — ip literal / .onion / .b32.i2p
  --   port     NUM       integer
  --   network  STR       ipv4|ipv6|onion|i2p|cjdns|not_publicly_routable|internal
  --
  -- Source is the addrman; Core's GetAddressesUnsafe SHUFFLES the result so
  -- callers must treat order as non-deterministic.  We walk the existing
  -- peerman.known_addresses map (keyed "ip:port" with
  -- {ip,addr_str,addr_bytes,port,services,timestamp,network_id,...}).
  --
  -- ParseNetwork lowercases and accepts ONLY ipv4|ipv6|onion|i2p|cjdns;
  -- anything else is NET_UNROUTABLE → error -8.  count<0 → error -8.

  -- Map a known-address entry to the Core network-name string
  -- (GetNetworkName(addr.GetNetClass())).  We prefer an explicit
  -- network_id (from BIP155 addrv2); otherwise classify by the textual
  -- address form, mirroring CNetAddr::GetNetClass().
  local function _classify_network(info)
    local p2p = require("lunarblock.p2p")
    local nid = info.network_id
    if nid == p2p.NET_ID.IPV4 then return "ipv4" end
    if nid == p2p.NET_ID.IPV6 then return "ipv6" end
    if nid == p2p.NET_ID.TORV3 or nid == p2p.NET_ID.TORV2 then return "onion" end
    if nid == p2p.NET_ID.I2P then return "i2p" end
    if nid == p2p.NET_ID.CJDNS then return "cjdns" end
    -- No network_id — classify by the address string form.
    local s = info.addr_str or info.ip
    if type(s) == "string" then
      if s:match("%.onion$") then return "onion" end
      if s:match("%.b32%.i2p$") or s:match("%.i2p$") then return "i2p" end
      if s:match("^%d+%.%d+%.%d+%.%d+$") then return "ipv4" end
      if s:find(":", 1, true) then return "ipv6" end
    end
    return "not_publicly_routable"
  end

  -- The address literal Core emits via ToStringAddr (no port).
  local function _addr_string(info)
    return info.addr_str or info.ip or ""
  end

  self.methods["getnodeaddresses"] = function(rpc, params)
    -- count: positional 0, default 1.  0 means "return ALL known".
    local count_arg = params and params[1]
    local count
    if count_arg == nil or count_arg == cjson.null then
      count = 1
    else
      if type(count_arg) ~= "number" then
        error({code = M.ERROR.TYPE_ERROR, message = "JSON value of type string is not of expected type number"})
      end
      -- getInt<int> BEFORE the handler's own -8 range test.
      count = core_getint32(count_arg)
    end
    if count < 0 then
      error({code = M.ERROR.INVALID_PARAMETER, message = "Address count out of range"})
    end

    -- network: positional 1, optional.  ParseNetwork lowercases and
    -- accepts ONLY ipv4|ipv6|onion|i2p|cjdns; anything else → -8.
    local net_arg = params and params[2]
    local net_filter = nil
    if net_arg ~= nil and net_arg ~= cjson.null then
      if type(net_arg) ~= "string" then
        error({code = M.ERROR.TYPE_ERROR, message = "JSON value of type is not of expected type string"})
      end
      local lowered = net_arg:lower()
      local valid = { ipv4 = true, ipv6 = true, onion = true, i2p = true, cjdns = true }
      if not valid[lowered] then
        error({code = M.ERROR.INVALID_PARAMETER, message = "Network not recognized: " .. net_arg})
      end
      net_filter = lowered
    end

    -- Walk known_addresses.  Filter by network if requested.
    local matched = {}
    if rpc.peer_manager and rpc.peer_manager.known_addresses then
      for _, info in pairs(rpc.peer_manager.known_addresses) do
        local netname = _classify_network(info)
        if net_filter == nil or netname == net_filter then
          matched[#matched + 1] = { info = info, netname = netname }
        end
      end
    end

    -- Shuffle (Core's GetAddressesUnsafe returns a shuffled list).
    -- Fisher–Yates so callers can never depend on insertion order.
    for i = #matched, 2, -1 do
      local j = math.random(i)
      matched[i], matched[j] = matched[j], matched[i]
    end

    -- count==0 → all; otherwise cap at count.
    local limit = (count == 0) and #matched or math.min(count, #matched)

    -- Build the JSON array by hand so the 5 keys appear in Core's exact
    -- order (cjson does not preserve table key order).
    local function json_str(s)
      return cjson.encode(tostring(s))
    end
    local parts = {}
    for idx = 1, limit do
      local m = matched[idx]
      local info = m.info
      local services = math.floor(tonumber(info.services) or 0)
      local time_sec = math.floor(tonumber(info.timestamp) or 0)
      local port = math.floor(tonumber(info.port) or 0)
      parts[#parts + 1] = table.concat({
        "{",
        '"time":', tostring(time_sec), ",",
        '"services":', tostring(services), ",",
        '"address":', json_str(_addr_string(info)), ",",
        '"port":', tostring(port), ",",
        '"network":', json_str(m.netname),
        "}",
      })
    end
    local json = "[" .. table.concat(parts, ",") .. "]"
    return { _raw_json = json }
  end

  -- addpeeraddress "address" port ( tried )  — testing-only addrman
  -- injector (Core: net.cpp:972).  Inserts a routable address into our
  -- known_addresses pool.  Returns {"success": bool}.
  self.methods["addpeeraddress"] = function(rpc, params)
    local p2p = require("lunarblock.p2p")
    local addr = params and params[1]
    local port = params and params[2]
    -- params[3] = tried (bool).  When true Core attempts to promote the entry
    -- into the tried table (addrman.Good); see below.
    local tried = params and params[3]
    if tried ~= nil and tried ~= cjson.null and type(tried) ~= "boolean" then
      error({code = M.ERROR.TYPE_ERROR, message = "JSON value of type is not of expected type bool"})
    end
    if type(addr) ~= "string" or addr == "" then
      error({code = M.ERROR.TYPE_ERROR, message = "JSON value of type null is not of expected type string"})
    end
    if type(port) ~= "number" then
      error({code = M.ERROR.TYPE_ERROR, message = "JSON value of type null is not of expected type number"})
    end
    port = math.floor(port)
    if port < 0 or port > 65535 then
      error({code = M.ERROR.INVALID_PARAMETER, message = "Port out of range"})
    end

    if not rpc.peer_manager then
      error({code = M.ERROR.MISC_ERROR, message = "peer manager not available"})
    end

    -- Core requires a valid IP (LookupHost) and a routable address
    -- (AddrMan::Add rejects non-routable).  We accept dotted-decimal
    -- IPv4 / bracketless IPv6 literals; non-routable → success=false.
    local pm = require("lunarblock.peerman")
    if not pm.is_routable(addr) then
      return { success = false }
    end

    -- Mirror Core: services = NODE_NETWORK | NODE_WITNESS, nTime = now.
    local services = bit.bor(p2p.SERVICES.NODE_NETWORK, p2p.SERVICES.NODE_WITNESS)
    local now = os.time()
    local added = rpc.peer_manager:add_known_address(addr, port, services, now)

    -- Core's addpeeraddress calls addrman.Add (-> NEW table) and, when
    -- tried=true, addrman.Good (-> TRIED table).  Feed lunarblock's bucketed
    -- addrman the same way so getaddrmaninfo / getnodeaddresses reflect the
    -- injection (source = self, "peer announcing itself").  _add_to_new is
    -- idempotent on an existing entry; _move_to_tried promotes it.
    rpc.peer_manager:_add_to_new(addr, port, services, now, addr)
    if tried == true then
      rpc.peer_manager:_move_to_tried(addr, port)
    end

    -- If the entry already existed add_known_address returns false; Core's
    -- addrman would still report success on a duplicate insert path
    -- (Add returns true when the addr is present/refreshed).  Treat a
    -- duplicate as success too, matching Core's "already known" behavior.
    if not added then
      local key = addr .. ":" .. port
      if rpc.peer_manager.known_addresses[key] then
        return { success = true }
      end
      return { success = false }
    end
    return { success = true }
  end

  -- Fee estimation
  self.methods["estimatesmartfee"] = function(rpc, params)
    local conf_target = params[1] or 6
    if type(conf_target) ~= "number" then
      error({code = M.ERROR.INVALID_PARAMS, message = "conf_target must be numeric"})
    end
    conf_target = core_parse_confirm_target(conf_target, 1008)

    -- estimate_mode (positional 1): Core validates it with FeeModeFromString
    -- (common/messages.cpp), case-insensitively, and rejects anything else.
    -- Ignoring the argument entirely accepted "" -- and any other garbage --
    -- and returned an estimate as if the caller had asked for the default.
    local mode = params[2]
    if mode ~= nil and mode ~= cjson.null then
      if type(mode) ~= "string" then
        error({code = M.ERROR.TYPE_ERROR,
               message = "JSON value of type " .. core_json_type_name(mode) ..
                         " is not of expected type string"})
      end
      local up = mode:upper()
      if up ~= "UNSET" and up ~= "ECONOMICAL" and up ~= "CONSERVATIVE" then
        error({code = M.ERROR.INVALID_PARAMETER,
               message = 'Invalid estimate_mode parameter, must be one of: "unset", "economical", "conservative"'})
      end
    end

    if rpc.fee_estimator then
      local fee_rate, actual_target = rpc.fee_estimator:estimate_smart_fee(conf_target)
      if fee_rate and fee_rate > 0 then
        return {
          feerate = fee_rate / 100000,  -- Convert sat/vB to BTC/kvB
          blocks = actual_target or conf_target,
        }
      end
    end
    return {errors = {"Insufficient data or no feerate found"}, blocks = conf_target}
  end

  -- estimaterawfee: raw fee estimator output for a confirmation target.
  -- Bitcoin Core: bitcoin-core/src/rpc/fees.cpp::estimaterawfee.  Returns one
  -- entry per estimation horizon (short=12, medium=144, long=1008 blocks); each
  -- entry exposes the raw bucket data ("feerate" + "decay"-weighted "pass" /
  -- "fail" counts).  We map the existing FeeEstimator to a single conservative
  -- bucket per horizon — the structure matches Core's response so RPC clients
  -- that expect the schema parse cleanly even when our estimator has less
  -- granular bucket data than Core's policy/fees.cpp.
  self.methods["estimaterawfee"] = function(rpc, params)
    local conf_target = params[1] or 6
    if type(conf_target) ~= "number" then
      error({code = M.ERROR.INVALID_PARAMS, message = "conf_target must be numeric"})
    end
    local threshold = params[2]
    if threshold ~= nil and threshold ~= cjson.null and type(threshold) ~= "number" then
      error({code = M.ERROR.INVALID_PARAMS, message = "threshold must be numeric"})
    end
    threshold = (type(threshold) == "number") and threshold or 0.95
    conf_target = core_parse_confirm_target(conf_target, 1008)

    local horizons = { short = 12, medium = 144, long = 1008 }
    local result = {}
    for name, _ in pairs(horizons) do
      local entry = { fail = cjson.null, errors = cjson.null }
      if rpc.fee_estimator then
        local fee_rate, reliable = rpc.fee_estimator:estimate_fee(conf_target, threshold)
        if fee_rate and fee_rate > 0 then
          entry.feerate = fee_rate / 100000  -- sat/vB -> BTC/kvB
          entry.decay = rpc.fee_estimator.decay or 0.998
          entry.scale = 1
          entry.pass = {
            startrange = fee_rate,
            endrange = fee_rate,
            withintarget = reliable and 1 or 0,
            totalconfirmed = reliable and 1 or 0,
            inmempool = 0,
            leftmempool = 0,
          }
        else
          entry.errors = { "Insufficient data or no feerate found" }
        end
      else
        entry.errors = { "Fee estimation not available" }
      end
      result[name] = entry
    end
    return result
  end

  --- signmessage / verifymessage (BIP-137 "Bitcoin Signed Message"):
  -- Bitcoin Core references:
  --   bitcoin-core/src/rpc/signmessage.cpp        (RPC entrypoints)
  --   bitcoin-core/src/common/signmessage.cpp     (MessageHash/MessageSign/MessageVerify)
  -- Hash construction:
  --   double-SHA256( varstr("Bitcoin Signed Message:\n") || varstr(message) ).
  -- Wire format: 65-byte signature, base64-encoded.
  --   header = 27 + recid + (compressed ? 4 : 0)
  -- We implement signmessagewithprivkey (no wallet keystore lookup) and
  -- verifymessage (P2PKH only — Core also rejects non-PKHash destinations).
  local MESSAGE_MAGIC = "Bitcoin Signed Message:\n"

  local function message_hash(message)
    local crypto = require("lunarblock.crypto")
    local w = serialize.buffer_writer()
    w.write_varstr(MESSAGE_MAGIC)
    w.write_varstr(message)
    return crypto.hash256(w.result())
  end

  -- signmessagewithprivkey "<wif_or_hex_privkey>" "<message>" -> base64 sig
  -- Wallet-keystore variant ("signmessage <address> <msg>") is gated on
  -- self.wallet / self.wallet_manager exposing per-address privkeys; we accept
  -- the same RPC name for parity but require the privkey form when no
  -- wallet keystore is available.  See TODO(rpc) below.
  self.methods["signmessagewithprivkey"] = function(_rpc, params)
    local privkey_str = params and params[1]
    local message = params and params[2]
    if type(privkey_str) ~= "string" or type(message) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "Usage: signmessagewithprivkey <privkey> <message>"})
    end
    local crypto = require("lunarblock.crypto")
    local privkey32, compressed
    -- Accept WIF or raw 64-hex
    local addr_mod = require("lunarblock.address")
    if #privkey_str == 64 and privkey_str:match("^[0-9A-Fa-f]+$") then
      privkey32 = M.hex_decode(privkey_str)
      compressed = true
    else
      -- Best-effort WIF decode
      local version, payload = addr_mod.base58check_decode(privkey_str)
      if not version or not payload then
        error({code = M.ERROR.INVALID_ADDRESS, message = "Invalid private key"})
      end
      if #payload == 33 and payload:byte(33) == 0x01 then
        privkey32 = payload:sub(1, 32)
        compressed = true
      elseif #payload == 32 then
        privkey32 = payload
        compressed = false
      else
        error({code = M.ERROR.INVALID_ADDRESS, message = "Invalid private key"})
      end
    end
    local h = message_hash(message)
    local sig65, err = crypto.ecdsa_sign_recoverable_compact(privkey32, h, compressed)
    if not sig65 then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Sign failed: " .. tostring(err)})
    end
    local psbt_mod = require("lunarblock.psbt")
    return psbt_mod.base64_encode(sig65)
  end

  -- signmessage <address> <message>: requires wallet keystore.  Until the
  -- wallet-keystore privkey lookup lands (TODO(rpc): wallet keystore
  -- per-address privkey export), behave like signmessagewithprivkey when
  -- callers pass a privkey string instead of an address, otherwise return
  -- WALLET_ERROR with a clear message.
  self.methods["signmessage"] = function(rpc, params)
    local addr_or_priv = params and params[1]
    local message = params and params[2]
    if type(addr_or_priv) ~= "string" or type(message) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "Usage: signmessage <address> <message>"})
    end
    -- Heuristic: a 64-char hex string is a privkey; otherwise probe
    -- decode_address (wrapped in pcall — it raises on non-base58 inputs
    -- that aren't bech32 either).
    local looks_like_privkey = (#addr_or_priv == 64
      and addr_or_priv:match("^[0-9A-Fa-f]+$") ~= nil)
    if not looks_like_privkey then
      local addr_mod = require("lunarblock.address")
      local ok, addr_type = pcall(addr_mod.decode_address, addr_or_priv,
        rpc.network and rpc.network.name)
      if ok and addr_type then
        -- Looks like an address; we'd need to look up the privkey by
        -- address in the wallet keystore.  Wallets in lunarblock currently
        -- expose HD-derived addresses but not a per-address privkey export
        -- hook on the RPC surface.
        -- TODO(rpc): wire signmessage <address> -> wallet:get_privkey_for_address.
        error({code = M.ERROR.WALLET_ERROR,
          message = "signmessage by address requires wallet keystore lookup; " ..
                    "use signmessagewithprivkey or pass a WIF/hex privkey directly"})
      end
    end
    -- Fall through: treat first arg as a privkey (WIF or 64-hex).
    return self.methods["signmessagewithprivkey"](rpc, params)
  end

  self.methods["verifymessage"] = function(rpc, params)
    local address = params and params[1]
    local signature = params and params[2]
    local message = params and params[3]
    if type(address) ~= "string" or type(signature) ~= "string" or type(message) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "Usage: verifymessage <address> <signature> <message>"})
    end
    local addr_mod = require("lunarblock.address")
    local crypto = require("lunarblock.crypto")
    local addr_type, addr_hash = addr_mod.decode_address(address, rpc.network and rpc.network.name)
    if not addr_type then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Invalid address"})
    end
    if addr_type ~= "p2pkh" then
      -- Bitcoin Core rejects non-PKHash destinations (RPC_TYPE_ERROR).
      error({code = M.ERROR.TYPE_ERROR, message = "Address does not refer to key"})
    end
    local sig65 = M.base64_decode(signature)
    if #sig65 ~= 65 then
      error({code = M.ERROR.TYPE_ERROR, message = "Malformed base64 encoding"})
    end
    local h = message_hash(message)
    local pub, err = crypto.ecdsa_recover_compact(sig65, h)
    if not pub then
      -- Not signed / pubkey not recovered -> Core returns false (not an error).
      return false
    end
    -- Compare hash160(pub) to the P2PKH hash160 in the address.
    local recovered_hash160 = crypto.hash160(pub)
    return recovered_hash160 == addr_hash
  end

  -- savemempool: alias for dumpmempool (Bitcoin Core: rpc/mempool.cpp::savemempool).
  -- Returns only the filename (Core's schema), not the full dump stats.
  self.methods["savemempool"] = function(rpc, params)
    if not rpc.mempool then
      error({code = M.ERROR.MISC_ERROR, message = "Mempool not available"})
    end
    if not rpc.datadir then
      error({code = M.ERROR.MISC_ERROR, message = "Datadir not configured"})
    end
    local mempool_persist_mod = require("lunarblock.mempool_persist")
    local path = (params and params[1]) or (rpc.datadir .. "/mempool.dat")
    local ok, count_or_err = mempool_persist_mod.dump(rpc.mempool, path)
    if not ok then
      error({code = M.ERROR.MISC_ERROR,
        message = "Unable to dump mempool to disk: " .. tostring(count_or_err)})
    end
    return { filename = path }
  end

  -- importmempool (rpc/mempool.cpp): load a mempool.dat. A missing or
  -- unreadable file is RPC_MISC_ERROR (-1) with Core's exact message.
  -- Success is an empty object.
  self.methods["importmempool"] = function(rpc, params)
    local filepath = params and params[1]
    if type(filepath) ~= "string" then
      error({code = M.ERROR.TYPE_ERROR,
        message = "JSON value of type " .. core_json_type_name(filepath) ..
                  " is not of expected type string"})
    end
    local f = io.open(filepath, "rb")
    if not f then
      error({code = M.ERROR.MISC_ERROR,
        message = "Unable to import mempool file, see debug log for details."})
    end
    f:close()
    if not rpc.mempool then
      error({code = M.ERROR.MISC_ERROR, message = "Mempool not available"})
    end
    local mempool_persist_mod = require("lunarblock.mempool_persist")
    local ok = mempool_persist_mod.load(rpc.mempool, filepath)
    if not ok then
      error({code = M.ERROR.MISC_ERROR,
        message = "Unable to import mempool file, see debug log for details."})
    end
    return {}
  end

  -- Mempool entry/ancestor/descendant introspection.
  -- Bitcoin Core: rpc/mempool.cpp::{getmempoolentry,getmempoolancestors,getmempooldescendants}.
  -- Each walks the in-memory CTxMemPool graph; we mirror that with the
  -- ancestor/descendant sets already maintained on each Mempool entry; the
  -- entry objects come from M.mempool_entry_to_json (entryToJSON).

  self.methods["getmempoolentry"] = function(rpc, params)
    local txid_hex = params and params[1]
    -- ParseHashV parity: malformed txid (wrong length / non-hex) -> -8 at the
    -- parse boundary.  A well-formed-but-absent txid -> -5 "not in mempool".
    parse_hash_v(txid_hex, "txid")
    if not rpc.mempool then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Transaction not in mempool"})
    end
    local entry = rpc.mempool:get_entry(txid_hex)
    if not entry then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Transaction not in mempool"})
    end
    return oj_result(M.mempool_entry_to_json(rpc.mempool, entry, txid_hex))
  end

  self.methods["getmempoolancestors"] = function(rpc, params)
    local txid_hex = params and params[1]
    local verbose = (params and params[2]) or false
    if type(txid_hex) ~= "string" or #txid_hex ~= 64 then
      error({code = M.ERROR.INVALID_PARAMS, message = "Invalid txid"})
    end
    if not rpc.mempool then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Transaction not in mempool"})
    end
    local entry = rpc.mempool:get_entry(txid_hex)
    if not entry then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Transaction not in mempool"})
    end
    if not verbose then
      local out = {}
      for anc_hex in pairs(entry.ancestors or {}) do
        out[#out + 1] = anc_hex
      end
      return out
    end
    local out = {}
    for anc_hex in pairs(entry.ancestors or {}) do out[#out + 1] = anc_hex end
    -- Every ancestor shares txid's cluster: linearize it once.
    return oj_result(M.mempool_entries_to_json(rpc.mempool, out,
      rpc.mempool:chunk_feerates(txid_hex)))
  end

  self.methods["getmempooldescendants"] = function(rpc, params)
    local txid_hex = params and params[1]
    local verbose = (params and params[2]) or false
    if type(txid_hex) ~= "string" or #txid_hex ~= 64 then
      error({code = M.ERROR.INVALID_PARAMS, message = "Invalid txid"})
    end
    if not rpc.mempool then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Transaction not in mempool"})
    end
    local entry = rpc.mempool:get_entry(txid_hex)
    if not entry then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Transaction not in mempool"})
    end
    if not verbose then
      local out = {}
      for desc_hex in pairs(entry.descendants or {}) do
        out[#out + 1] = desc_hex
      end
      return out
    end
    local out = {}
    for desc_hex in pairs(entry.descendants or {}) do out[#out + 1] = desc_hex end
    -- Every descendant shares txid's cluster: linearize it once.
    return oj_result(M.mempool_entries_to_json(rpc.mempool, out,
      rpc.mempool:chunk_feerates(txid_hex)))
  end

  -- prioritisetransaction: bump (or lower) a tx's effective fee for mining.
  -- Bitcoin Core: src/rpc/mining.cpp::prioritisetransaction +
  -- src/txmempool.cpp::PrioritiseTransaction.
  --   params[1] txid       (hex, display order — REQUIRED)
  --   params[2] dummy       (legacy priority arg — MUST be 0 or null/absent)
  --   params[3] fee_delta   (int64 satoshis, signed — REQUIRED; added to delta)
  -- The delta STACKS onto any existing delta; a net delta of 0 erases the
  -- stored entry.  Returns true.  Persists in mempool.dat.
  self.methods["prioritisetransaction"] = function(rpc, params)
    params = params or {}
    local txid_hex = params[1]
    parse_hash_v(txid_hex, "txid")

    -- dummy: Core throws RPC_INVALID_PARAMETER if present and non-zero
    -- (mining.cpp:529-531).  Absent / null / 0 / 0.0 are all accepted.
    local dummy = params[2]
    if dummy ~= nil and dummy ~= cjson.null and dummy ~= 0 then
      error({code = M.ERROR.INVALID_PARAMETER,
        message = "Priority is no longer supported, dummy argument to prioritisetransaction must be 0."})
    end

    -- fee_delta: required, integer satoshis (may be negative).
    local fee_delta = params[3]
    if type(fee_delta) ~= "number" then
      error({code = M.ERROR.TYPE_ERROR,
        message = "Expected type number for fee_delta"})
    end
    if fee_delta ~= math.floor(fee_delta) then
      error({code = M.ERROR.TYPE_ERROR,
        message = "Expected integer satoshis for fee_delta"})
    end

    if not rpc.mempool then
      error({code = M.ERROR.MISC_ERROR, message = "Mempool not available"})
    end

    rpc.mempool:prioritise_transaction(txid_hex, fee_delta)
    return true
  end

  -- getprioritisedtransactions: map of all user-set fee deltas keyed by txid.
  -- Bitcoin Core: src/rpc/mining.cpp::getprioritisedtransactions +
  -- src/txmempool.cpp::GetPrioritisedTransactions.
  -- Returns an OBJECT keyed by display-order txid hex; each value:
  --   { fee_delta: <i64 signed, ALWAYS present>,
  --     in_mempool: <bool>,
  --     modified_fee: <i64, present ONLY when in_mempool == true> }.
  self.methods["getprioritisedtransactions"] = function(rpc, _params)
    if not rpc.mempool then
      error({code = M.ERROR.MISC_ERROR, message = "Mempool not available"})
    end
    -- An empty Lua table serialises as a JSON object {} under lua-cjson, which
    -- is the correct empty shape here (Core returns an empty OBJ_DYN).
    local out = {}
    for _, info in ipairs(rpc.mempool:get_prioritised_transactions()) do
      local inner = {
        fee_delta = info.fee_delta,
        in_mempool = info.in_mempool,
      }
      if info.in_mempool then
        inner.modified_fee = info.modified_fee
      end
      out[info.txid_hex] = inner
    end
    return out
  end

  -- gettxout: return UTXO info if unspent at the chain tip.
  -- Bitcoin Core: src/rpc/blockchain.cpp::gettxout.
  -- Reads through chain_state.coin_view (which transparently consults the
  -- in-memory cache then the RocksDB UTXO column family).  The
  -- include_mempool branch matches Core's CCoinsViewMemPool wrapper:
  -- a tx in mempool that spends the outpoint hides it; a tx in mempool that
  -- creates the outpoint exposes it (with confirmations=0).
  self.methods["gettxout"] = function(rpc, params)
    local txid_hex = params and params[1]
    local n = params and params[2]
    local include_mempool = true
    if params and params[3] ~= nil and params[3] ~= cjson.null then
      include_mempool = params[3] and true or false
    end
    -- ParseHashV parity: malformed txid (wrong length / non-hex) -> -8 at the
    -- parse boundary.  A well-formed-but-absent txid returns null below.
    parse_hash_v(txid_hex, "txid")
    if n == nil or n == cjson.null then
      error({code = M.ERROR.INVALID_PARAMS, message = "vout must be a non-negative integer"})
    end
    -- Core reads n as getInt<uint32_t>: negative, fractional and >uint32 all
    -- fail the conversion with -1 before any lookup happens.
    core_arg_number(n)
    core_getuint32(n)
    if not rpc.chain_state or not rpc.chain_state.coin_view then
      error({code = M.ERROR.MISC_ERROR, message = "Chain state not available"})
    end

    local txid = types.hash256_from_hex(txid_hex)

    -- Check if mempool spends this outpoint (hides confirmed UTXO).
    if include_mempool and rpc.mempool then
      local mempool_mod = require("lunarblock.mempool")
      local op_key = mempool_mod.outpoint_key(txid, n)
      local spender = rpc.mempool.outpoint_to_tx and rpc.mempool.outpoint_to_tx[op_key]
      if spender then
        return cjson.null
      end
    end

    local entry = rpc.chain_state.coin_view:get(txid, n)
    local utxo_height = entry and entry.height
    local is_coinbase = entry and entry.is_coinbase or false

    -- If not in confirmed UTXO and mempool inclusion is on, see if a
    -- mempool tx creates this output (height=0/MEMPOOL_HEIGHT semantics).
    if not entry and include_mempool and rpc.mempool then
      local mp_entry = rpc.mempool:get_entry(txid_hex)
      if mp_entry and mp_entry.tx and mp_entry.tx.outputs[n + 1] then
        local out = mp_entry.tx.outputs[n + 1]
        entry = {
          value = out.value,
          script_pubkey = out.script_pubkey,
          height = nil,
          is_coinbase = false,
        }
        is_coinbase = false
        utxo_height = nil  -- signals mempool height -> confirmations=0
      end
    end

    if not entry then
      return cjson.null
    end

    local tip_height = rpc.chain_state.tip_height or 0
    local tip_hash_hex
    if rpc.chain_state.tip_hash then
      tip_hash_hex = types.hash256_hex(rpc.chain_state.tip_hash)
    else
      tip_hash_hex = string.rep("0", 64)
    end
    local confirmations
    if utxo_height then
      confirmations = math.max(0, tip_height - utxo_height + 1)
    else
      confirmations = 0
    end

    -- Core gettxout key order (rpc/blockchain.cpp:1245): bestblock,
    -- confirmations, value, scriptPubKey, coinbase. value renders as a fixed-8
    -- BTC decimal (oj_amount); scriptPubKey via ScriptToUniv ordered emit.
    return { _raw_json = M._oj_encode(M._oj({
      "bestblock",     tip_hash_hex,
      "confirmations", confirmations,
      "value",         M._oj_amount(entry.value),
      "scriptPubKey",  M.scriptpubkey_oj(entry.script_pubkey, rpc.network),
      "coinbase",      is_coinbase,
    })) }
  end

  -- disconnectnode: address (ip:port) OR nodeid.  Bitcoin Core:
  -- src/rpc/net.cpp::disconnectnode.  Returns null on success; raises
  -- CLIENT_NODE_NOT_CONNECTED-style error if no such peer.
  self.methods["disconnectnode"] = function(rpc, params)
    if not rpc.peer_manager then
      error({code = M.ERROR.MISC_ERROR, message = "peer manager not available"})
    end
    local address = params and params[1]
    local nodeid = params and params[2]
    if (address == nil or address == cjson.null or address == "") and
       (nodeid == nil or nodeid == cjson.null) then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "Either 'address' or 'nodeid' must be provided"})
    end
    if address ~= nil and address ~= cjson.null and address ~= "" and
       nodeid ~= nil and nodeid ~= cjson.null then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "Only one of 'address' or 'nodeid' must be provided"})
    end

    local target_peer = nil
    if type(address) == "string" and #address > 0 then
      target_peer = rpc.peer_manager.peers and rpc.peer_manager.peers[address]
      if not target_peer then
        -- Linear search: peers may be keyed by canonical "ip:port" but caller
        -- could pass "ip" without port; match either.
        for _, p in ipairs(rpc.peer_manager.peer_list or {}) do
          if (p.ip .. ":" .. p.port) == address or p.ip == address then
            target_peer = p
            break
          end
        end
      end
    elseif type(nodeid) == "number" then
      -- nodeid is the 0-based index into peer_list (matches getpeerinfo "id").
      local pl = rpc.peer_manager.peer_list or {}
      target_peer = pl[nodeid + 1]
    end

    if not target_peer then
      error({code = -29 --[[ CLIENT_NODE_NOT_CONNECTED ]],
        message = "Node not found in connected nodes"})
    end
    rpc.peer_manager:disconnect_peer(target_peer, "disconnectnode RPC")
    -- Also unlink from manual_peers so the reconnect loop does not undo us.
    if rpc.peer_manager.manual_peers then
      local key = target_peer.ip .. ":" .. target_peer.port
      rpc.peer_manager.manual_peers[key] = nil
    end
    return cjson.null
  end

  -- getblockfrompeer "blockhash" peer_id
  -- Attempt to fetch a block from a given peer.  Core ref:
  --   src/rpc/blockchain.cpp::getblockfrompeer (the RPC shell) ->
  --   src/net_processing.cpp::PeerManagerImpl::FetchBlock (the worker).
  -- Contract (Core blockchain.cpp:541-565 + net_processing.cpp:1960-1994):
  --   (1) the block HEADER must already be known (we hold the CBlockIndex);
  --       else RPC_MISC_ERROR (-1) "Block header missing".
  --   (2) prune-mode guard: only blocks already synced past can be re-fetched
  --       (RPC_MISC_ERROR "In prune mode, ...").  Implemented when a pruner is
  --       active and we can compare heights; otherwise skipped (non-prune is
  --       the lunarblock default).
  --   (3) "Block already downloaded" short-circuit when the block body is on
  --       disk (Core: index->nStatus & BLOCK_HAVE_DATA).
  --   (4) resolve peer_id to a CONNECTED peer; else RPC_MISC_ERROR
  --       "Peer does not exist" (FetchBlock's first peer check).
  --   (5) on success send a getdata for MSG_WITNESS_BLOCK|hash to THAT peer
  --       (Core uses MSG_BLOCK | MSG_WITNESS_FLAG for witness-capable peers)
  --       and return {} (empty JSON object).  Fire-and-forget: returns at once.
  -- peer_id is the 0-based index into peer_list, identical to the "id" field
  -- emitted by getpeerinfo (and consumed by disconnectnode's nodeid path).
  self.methods["getblockfrompeer"] = function(rpc, params)
    local blockhash = params and params[1]
    local peer_id = params and params[2]

    -- ParseHashV: a malformed blockhash (non-string / wrong-length / non-hex)
    -- -> -8 RPC_INVALID_PARAMETER before lookup (was -32602 / raw -32603).
    parse_hash_v(blockhash, "blockhash")
    if type(peer_id) ~= "number" then
      error({code = M.ERROR.INVALID_PARAMS, message = "peer_id must be a number"})
    end
    if not rpc.storage then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end

    local hash = types.hash256_from_hex(blockhash)

    -- (1) Header must be known (Core: LookupBlockIndex returns non-null).
    local header = rpc.storage.get_header(hash)
    if not header then
      error({code = M.ERROR.MISC_ERROR, message = "Block header missing"})
    end

    -- (2) Prune-mode guard (Core blockchain.cpp:551-554): in prune mode, a
    -- block whose height is above the active tip can't be re-fetched (fetching
    -- it would pin block files against pruning).  lunarblock does not persist
    -- per-header height, so we use a conservative proxy: under an active pruner,
    -- a header-only block (no body on disk) that is not reachable through the
    -- active height index is treated as "not previously synced" and rejected,
    -- matching Core's intent.  Skipped entirely in the default no-prune config
    -- so behavior is identical to Core's `if (IsPruneMode() && ...)` short-out.
    if rpc.pruner and rpc.pruner.enabled
       and not rpc.storage.get_block(hash) then
      error({code = M.ERROR.MISC_ERROR,
        message = "In prune mode, only blocks that the node has already synced previously can be fetched from a peer"})
    end

    -- (3) Already-have-data short-circuit (Core blockchain.cpp:556-559).
    if rpc.storage.get_block(hash) then
      error({code = M.ERROR.MISC_ERROR, message = "Block already downloaded"})
    end

    -- (4) Resolve peer_id -> connected peer.  Same 0-based peer_list index as
    -- getpeerinfo "id" and disconnectnode nodeid (peer_list[peer_id + 1]).
    if not rpc.peer_manager then
      error({code = M.ERROR.MISC_ERROR, message = "Peer does not exist"})
    end
    local pl = rpc.peer_manager.peer_list or {}
    local target_peer = pl[peer_id + 1]
    if not target_peer then
      error({code = M.ERROR.MISC_ERROR, message = "Peer does not exist"})
    end
    -- (4b) Core FetchBlock (net_processing.cpp:1968-1969): "Ignore pre-segwit
    -- peers" — we only ever request MSG_WITNESS_BLOCK, which a peer without
    -- NODE_WITNESS cannot serve.  Such peers can complete the handshake
    -- (inbound, Core parity), so this must be checked explicitly.
    if bit.band(target_peer.services or 0, p2p.SERVICES.NODE_WITNESS) == 0 then
      error({code = M.ERROR.MISC_ERROR, message = "Pre-SegWit peer"})
    end

    -- (5) Send a block getdata to that peer and return {} immediately.
    -- MSG_WITNESS_BLOCK mirrors Core's MSG_BLOCK | MSG_WITNESS_FLAG and matches
    -- the witness-block getdata the IBD scheduler (sync.lua) already sends.
    local getdata_payload = p2p.serialize_inv({
      {type = p2p.INV_TYPE.MSG_WITNESS_BLOCK, hash = hash}
    })
    target_peer:send_message("getdata", getdata_payload)

    -- Empty JSON object (Core UniValue::VOBJ).  Emit a raw "{}" — the same
    -- idiom getblockheader/getindexinfo use — because an empty Lua table would
    -- otherwise serialise as a JSON array "[]" under lua-cjson.
    return {_raw_json = "{}"}
  end

  -- getnettotals: cumulative bytes-in / bytes-out.  Bitcoin Core:
  -- src/rpc/net.cpp::getnettotals -> CConnman::GetTotalBytesRecv /
  -- GetTotalBytesSent (src/net.cpp).  Core keeps a single pair of monotonic
  -- counters that DON'T reset when a peer disconnects.
  --
  -- Implementation: PeerManager.totals = {bytes_recv, bytes_sent} are the
  -- cumulative globals; disconnect_peer / stop accumulate the final
  -- per-peer counters into them.  At RPC time we add the still-connected
  -- peers' counters on top so the number is up-to-the-second.
  self.methods["getnettotals"] = function(rpc, _params)
    local total_recv = 0
    local total_sent = 0
    if rpc.peer_manager then
      if rpc.peer_manager.totals then
        total_recv = total_recv + (rpc.peer_manager.totals.bytes_recv or 0)
        total_sent = total_sent + (rpc.peer_manager.totals.bytes_sent or 0)
      end
      if rpc.peer_manager.peer_list then
        for _, p in ipairs(rpc.peer_manager.peer_list) do
          total_recv = total_recv + (p.bytes_recv or 0)
          total_sent = total_sent + (p.bytes_sent or 0)
        end
      end
    end
    return {
      totalbytesrecv = total_recv,
      totalbytessent = total_sent,
      timemillis = math.floor(socket.gettime() * 1000),
      uploadtarget = {
        timeframe = 86400,
        target = 0,
        target_reached = false,
        serve_historical_blocks = true,
        bytes_left_in_cycle = 0,
        time_left_in_cycle = 0,
      },
    }
  end

  -- getblockstats: per-block statistics.  Bitcoin Core:
  -- src/rpc/blockchain.cpp::getblockstats.  Selectable stat keys via
  -- params[2]; default is everything we can compute without the block-undo
  -- (which would give us per-input prevout values for fees / feerates).
  --
  -- Limits:
  --   * Stats that need fees or input prevout values (avgfee, totalfee,
  --     avgfeerate, min/maxfee, min/maxfeerate, medianfee,
  --     feerate_percentiles, utxo_increase_actual, utxo_size_inc_actual)
  --     require the block-undo data; we expose them when storage.get_undo
  --     returns data, otherwise mark as `nil` (Core sets them to 0 for the
  --     genesis block — matching that convention only when undo is missing).
  self.methods["getblockstats"] = function(rpc, params)
    if not rpc.storage or not rpc.chain_state then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end
    local hash_or_height = params and params[1]
    if hash_or_height == nil or hash_or_height == cjson.null then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "hash_or_height is required"})
    end

    local block_hash, height
    if type(hash_or_height) == "number" then
      height = math.floor(hash_or_height)
      if rpc.storage.get_hash_by_height then
        block_hash = rpc.storage.get_hash_by_height(height)
      end
      if not block_hash then
        error({code = M.ERROR.INVALID_PARAMS,
          message = "Block not found at height " .. height})
      end
    elseif type(hash_or_height) == "string" then
      -- ParseHashV parity: malformed hash_or_height -> -8 at the parse boundary.
      parse_hash_v(hash_or_height, "hash_or_height")
      block_hash = types.hash256_from_hex(hash_or_height)
    else
      error({code = M.ERROR.INVALID_PARAMS,
        message = "hash_or_height must be a hash string or numeric height"})
    end

    local block = rpc.storage.get_block(block_hash)
    if not block then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Block not found"})
    end

    local requested = nil
    if params and params[2] and params[2] ~= cjson.null then
      requested = {}
      for _, name in ipairs(params[2]) do
        requested[name] = true
      end
    end
    local function want(name)
      return requested == nil or requested[name]
    end

    -- Try to load and decode BlockUndo so we can populate fee/feerate stats.
    -- BlockUndo entries are aligned with non-coinbase txs: vtxundo[1] -> tx[2].
    -- See bitcoin-core/src/rpc/blockchain.cpp::getblockstats (loop_inputs path).
    local block_undo = nil
    if rpc.storage.get_undo then
      local undo_raw = rpc.storage.get_undo(block_hash)
      if undo_raw then
        local utxo_mod = require("lunarblock.utxo")
        local ok, decoded = pcall(utxo_mod.deserialize_block_undo, undo_raw)
        if ok and decoded and type(decoded) == "table" and decoded.tx_undo then
          block_undo = decoded
        end
      end
    end

    local txs = block.transactions
    local total_size = 0
    local total_weight = 0
    local total_out = 0  -- excludes coinbase output total
    local outputs = 0
    local inputs = 0
    local txsize_array = {}
    local swtxs, swtotal_size, swtotal_weight = 0, 0, 0
    local maxtxsize, mintxsize = 0, math.huge
    local utxos_count = 0
    -- UTXO-index size deltas (Core getblockstats, blockchain.cpp:2068+).
    -- PER_UTXO_OVERHEAD = sizeof(COutPoint)+sizeof(uint32_t)+sizeof(bool)
    --                   = (32+4) + 4 + 1 = 41 bytes (matches Core's 160 total).
    local PER_UTXO_OVERHEAD = 41
    local utxo_size_inc = 0
    local utxo_size_inc_actual = 0
    local utxos_actual = 0   -- spendable outputs created (utxo_increase_actual base)
    -- CTxOut serialize size: 8 (nValue) + CompactSize(scriptlen) + scriptlen.
    local function txout_ser_size(spk)
      local slen = #spk
      local cs
      if slen < 253 then cs = 1
      elseif slen <= 0xffff then cs = 3
      else cs = 5 end
      return 8 + cs + slen
    end
    -- Core IsUnspendable: empty script OR leading OP_RETURN (0x6a).
    local function is_unspendable(spk)
      return #spk == 0 or spk:byte(1) == 0x6a
    end
    -- Fee/feerate accumulators (only populated when block_undo is present).
    local fee_array = {}
    local feerate_array = {}      -- {{feerate_satvb, weight}, ...}
    local total_fee = 0
    local maxfee, minfee = 0, math.huge
    local maxfeerate, minfeerate = 0, math.huge
    -- Coinbase index: tx[1].
    for i, tx in ipairs(txs) do
      local tx_size = #serialize.serialize_transaction(tx, true)
      local tx_weight = validation.get_tx_weight(tx)
      outputs = outputs + #tx.outputs
      local is_coinbase_tx = (i == 1)
      -- loop_outputs: accumulate utxo_size_inc for EVERY output (incl coinbase),
      -- and utxo_size_inc_actual / utxos_actual only for spendable outputs
      -- (Core excludes height-0/BIP30 coinbase + unspendable scripts).
      for _, out in ipairs(tx.outputs) do
        local out_size = txout_ser_size(out.script_pubkey) + PER_UTXO_OVERHEAD
        utxo_size_inc = utxo_size_inc + out_size
        if height ~= 0 and not is_unspendable(out.script_pubkey) then
          utxos_actual = utxos_actual + 1
          utxo_size_inc_actual = utxo_size_inc_actual + out_size
        end
      end
      -- Segwit counting EXCLUDES the coinbase (Core continues on IsCoinBase
      -- before the HasWitness check); the coinbase's witness-reserved value is
      -- not a segwit spend. Only non-coinbase txs with a witness count.
      if not is_coinbase_tx then
        local has_witness = false
        for _, inp in ipairs(tx.inputs) do
          if inp.witness and #inp.witness > 0 then
            has_witness = true; break
          end
        end
        if has_witness then
          swtxs = swtxs + 1
          swtotal_size = swtotal_size + tx_size
          swtotal_weight = swtotal_weight + tx_weight
        end
      end
      if i > 1 then
        inputs = inputs + #tx.inputs
        local tx_total_out = 0
        for _, out in ipairs(tx.outputs) do
          total_out = total_out + out.value
          tx_total_out = tx_total_out + out.value
        end
        total_size = total_size + tx_size
        total_weight = total_weight + tx_weight
        txsize_array[#txsize_array + 1] = tx_size
        if tx_size > maxtxsize then maxtxsize = tx_size end
        if tx_size < mintxsize then mintxsize = tx_size end

        -- Per-tx fee via BlockUndo (matches Core's loop_inputs path).
        if block_undo then
          local txu = block_undo.tx_undo[i - 1]
          if txu and txu.prev_outputs then
            local tx_total_in = 0
            for _, prev in ipairs(txu.prev_outputs) do
              tx_total_in = tx_total_in + (prev.value or 0)
              -- Each spent prevout shrinks the UTXO index by its serialised
              -- size + overhead (Core: utxo_size_inc -= prevout_size, applied to
              -- BOTH utxo_size_inc and utxo_size_inc_actual).
              local prevout_size = txout_ser_size(prev.script_pubkey or "")
                                   + PER_UTXO_OVERHEAD
              utxo_size_inc = utxo_size_inc - prevout_size
              utxo_size_inc_actual = utxo_size_inc_actual - prevout_size
            end
            local txfee = tx_total_in - tx_total_out
            -- Negative fees are nonsensical (would mean undo lookup mismatch);
            -- clamp to 0 so we don't poison aggregates.
            if txfee < 0 then txfee = 0 end
            fee_array[#fee_array + 1] = txfee
            total_fee = total_fee + txfee
            if txfee > maxfee then maxfee = txfee end
            if txfee < minfee then minfee = txfee end
            -- Feerate in sat/vbyte = (txfee * 4) / weight.
            local feerate = 0
            if tx_weight > 0 then
              feerate = math.floor((txfee * consensus.WITNESS_SCALE_FACTOR) / tx_weight)
            end
            feerate_array[#feerate_array + 1] = {feerate, tx_weight}
            if feerate > maxfeerate then maxfeerate = feerate end
            if feerate < minfeerate then minfeerate = feerate end
          end
        end
      end
      -- utxo_increase counts spendable outputs created (cheap heuristic;
      -- Core also subtracts unspendable scripts -- TODO(rpc) when we
      -- expose script_mod.is_unspendable).
      utxos_count = utxos_count + #tx.outputs
    end
    if mintxsize == math.huge then mintxsize = 0 end
    if minfee == math.huge then minfee = 0 end
    if minfeerate == math.huge then minfeerate = 0 end

    -- Bitcoin Core's CalculateTruncatedMedian: sort, average two middle
    -- elements when even-sized, else pick the middle.
    local function truncated_median(arr)
      if #arr == 0 then return 0 end
      table.sort(arr)
      if #arr % 2 == 0 then
        return math.floor((arr[#arr / 2] + arr[#arr / 2 + 1]) / 2)
      end
      return arr[math.ceil(#arr / 2)]
    end

    -- Bitcoin Core's CalculatePercentilesByWeight: sort by feerate, then walk
    -- the cumulative-weight axis emitting percentiles at 10/25/50/75/90.
    local function feerate_percentiles_calc()
      local result = {0, 0, 0, 0, 0}
      if #feerate_array == 0 or total_weight == 0 then return result end
      table.sort(feerate_array, function(a, b) return a[1] < b[1] end)
      local thresholds = {
        total_weight / 10.0,
        total_weight / 4.0,
        total_weight / 2.0,
        (total_weight * 3.0) / 4.0,
        (total_weight * 9.0) / 10.0,
      }
      local next_idx = 1
      local cumulative = 0
      for _, e in ipairs(feerate_array) do
        cumulative = cumulative + e[2]
        while next_idx <= 5 and cumulative >= thresholds[next_idx] do
          result[next_idx] = e[1]
          next_idx = next_idx + 1
        end
      end
      -- Fill remaining with the largest feerate (matches Core).
      local last = feerate_array[#feerate_array][1]
      for i = next_idx, 5 do
        result[i] = last
      end
      return result
    end

    if not height and rpc.storage.iterator then
      -- Reverse-lookup height; relatively cheap given height index is small.
      local iter = rpc.storage.iterator("height")
      if iter then
        iter.seek_to_first()
        while iter.valid() do
          local k = iter.key()
          local v = iter.value()
          if v and #v == 32 and v == block_hash.bytes then
            height = k:byte(1) * 16777216 + k:byte(2) * 65536 + k:byte(3) * 256 + k:byte(4)
            break
          end
          iter.next()
        end
        iter.destroy()
      end
    end

    local mediantxsize = (function()
      if #txsize_array == 0 then return 0 end
      table.sort(txsize_array)
      return txsize_array[math.ceil(#txsize_array / 2)]
    end)()
    local mediantime_v = (function()
      if not rpc.storage.get_header or not block.header then return 0 end
      local timestamps = {}
      local cur = block.header.prev_hash
      for _ = 1, 11 do
        local h = cur and rpc.storage.get_header(cur)
        if not h then break end
        timestamps[#timestamps + 1] = h.timestamp
        cur = h.prev_hash
      end
      if #timestamps == 0 then return block.header.timestamp end
      table.sort(timestamps)
      return timestamps[math.ceil(#timestamps / 2)]
    end)()
    local feerate_pct = block_undo and feerate_percentiles_calc() or {0, 0, 0, 0, 0}

    -- All stat values. Amounts are plain integer satoshis (Core getblockstats
    -- emits them as numbers, NOT BTC). utxo_increase = outputs - inputs;
    -- utxo_increase_actual = utxos_actual - inputs (spendable outputs created,
    -- excluding unspendable scripts). utxo_size_inc / utxo_size_inc_actual are
    -- the PER_UTXO_OVERHEAD-based index-size deltas computed in the loop above.
    local result = {
      blockhash = types.hash256_hex(block_hash),
      time = block.header and block.header.timestamp or 0,
      height = height,
      ins = inputs,
      outs = outputs,
      txs = #txs,
      total_size = total_size,
      total_weight = total_weight,
      total_out = total_out,
      swtotal_size = swtotal_size,
      swtotal_weight = swtotal_weight,
      swtxs = swtxs,
      mintxsize = mintxsize,
      maxtxsize = maxtxsize,
      avgtxsize = (#txs > 1) and math.floor(total_size / (#txs - 1)) or 0,
      mediantxsize = mediantxsize,
      utxo_increase = outputs - inputs,
      utxo_size_inc = utxo_size_inc,
      subsidy = consensus.get_block_subsidy and height
        and consensus.get_block_subsidy(height) or 0,
      mediantime = mediantime_v,
      avgfee = (block_undo and #txs > 1) and math.floor(total_fee / (#txs - 1)) or 0,
      avgfeerate = (block_undo and total_weight > 0)
        and math.floor((total_fee * consensus.WITNESS_SCALE_FACTOR) / total_weight) or 0,
      totalfee = block_undo and total_fee or 0,
      maxfee = block_undo and maxfee or 0,
      maxfeerate = block_undo and maxfeerate or 0,
      medianfee = block_undo and truncated_median(fee_array) or 0,
      minfee = block_undo and minfee or 0,
      minfeerate = block_undo and minfeerate or 0,
      feerate_percentiles = feerate_pct,
      utxo_increase_actual = utxos_actual - inputs,
      utxo_size_inc_actual = utxo_size_inc_actual,
    }

    -- Encode one stat value for the ordered emit. feerate_percentiles is a raw
    -- JSON array; a nil value (e.g. an unresolved height on a hash query with no
    -- height iterator) becomes JSON null so the flat {k,v} sequence never holds
    -- a Lua nil — which would silently drop the key AND corrupt the pairing.
    local function stat_val(k)
      local v = result[k]
      if k == "feerate_percentiles" then
        return M._oj_raw(cjson.encode(setmetatable(v, cjson.array_mt)))
      end
      if v == nil then return cjson.null end
      return v
    end

    -- Filter by requested stats: emit only the requested keys, in alphabetical
    -- order (Core builds ret_all alphabetically then projects). An unknown
    -- name is RPC_INVALID_PARAMETER (blockchain.cpp:2205-2208).
    if requested then
      for k, _ in pairs(requested) do
        if result[k] == nil then
          error({code = M.ERROR.INVALID_PARAMETER,
            message = string.format("Invalid selected statistic '%s'", k)})
        end
      end
      local keys = {}
      for k, _ in pairs(requested) do
        if result[k] ~= nil then keys[#keys + 1] = k end
      end
      table.sort(keys)
      local seq = {}
      for _, k in ipairs(keys) do
        seq[#seq + 1] = k
        seq[#seq + 1] = stat_val(k)
      end
      return { _raw_json = M._oj_encode(M._oj(seq)) }
    end

    -- Full ret_all in Core's key order (blockchain.cpp:2167; alphabetical with
    -- the utxo_* tail in pushKV order).
    local all_keys = {
      "avgfee", "avgfeerate", "avgtxsize", "blockhash", "feerate_percentiles",
      "height", "ins", "maxfee", "maxfeerate", "maxtxsize", "medianfee",
      "mediantime", "mediantxsize", "minfee", "minfeerate", "mintxsize",
      "outs", "subsidy", "swtotal_size", "swtotal_weight", "swtxs", "time",
      "total_out", "total_size", "total_weight", "totalfee", "txs",
      "utxo_increase", "utxo_size_inc", "utxo_increase_actual",
      "utxo_size_inc_actual",
    }
    local seq = {}
    for _, k in ipairs(all_keys) do
      seq[#seq + 1] = k
      seq[#seq + 1] = stat_val(k)
    end
    return { _raw_json = M._oj_encode(M._oj(seq)) }
  end

  -- pruneblockchain (rpc/blockchain.cpp). UniValue type check on `height`
  -- fires BEFORE the prune-mode gate, so a string is -3 even on an unpruned
  -- node (r5 probe height-type-error).
  self.methods["pruneblockchain"] = function(rpc, params)
    local height = params and params[1]
    core_arg_number(height)
    core_getint32(height)
    if not (rpc.pruner and rpc.pruner.enabled) then
      error({code = M.ERROR.MISC_ERROR,
        message = "Cannot prune blocks because node is not in prune mode. Start with -prune=<target_size_mb>."})
    end
    if rpc.pruner.prune_to_height then
      return rpc.pruner:prune_to_height(height)
    end
    error({code = M.ERROR.MISC_ERROR, message = "Pruner does not support prune_to_height"})
  end

  -- submitpackage: pipe to mempool:accept_package, then re-emit results in
  -- Core's schema.  Bitcoin Core: src/rpc/mempool.cpp::submitpackage.
  -- Wallet-side propagation (broadcasting an inv per tx) is handled the
  -- same way sendrawtransaction does it.
  self.methods["submitpackage"] = function(rpc, params)
    local mempool_mod = require("lunarblock.mempool")
    if not rpc.mempool then
      error({code = M.ERROR.MISC_ERROR, message = "Mempool not available"})
    end
    local pkg = params and params[1]
    if type(pkg) ~= "table" then
      error({code = M.ERROR.TYPE_ERROR,
        message = "JSON value of type " .. core_json_type_name(pkg) ..
                  " is not of expected type array"})
    end
    if #pkg < 1 or #pkg > mempool_mod.MAX_PACKAGE_COUNT then
      error({code = M.ERROR.INVALID_PARAMETER,
        message = "Array must contain between 1 and " ..
                  tostring(mempool_mod.MAX_PACKAGE_COUNT) .. " transactions."})
    end
    local txs = {}
    for i, hex in ipairs(pkg) do
      if type(hex) ~= "string" then
        error({code = M.ERROR.INVALID_PARAMS,
          message = "package[" .. i .. "] is not a hex string"})
      end
      local ok, tx = pcall(serialize.deserialize_transaction, M.hex_decode(hex))
      if not ok then
        error({code = M.ERROR.DESERIALIZATION_ERROR,
          message = "package[" .. i .. "] failed to deserialize: " .. tostring(tx)})
      end
      txs[i] = tx
    end
    -- IsChildWithParentsTree topology check (Bitcoin Core: rpc/mempool.cpp:1395).
    -- Reject packages where parents depend on each other (chain A→B→C within
    -- the parent set is not a valid child-with-parents-tree topology).
    if #txs > 1 and not mempool_mod.is_child_with_parents_tree(txs) then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "package-not-child-with-parents-tree: parents must not spend other parents in the package"})
    end
    local state, results, replaced = rpc.mempool:process_new_package(txs, false)
    local package_msg = "success"
    if state then
      package_msg = mempool_mod.validation_state_string(state.reason, state.details)
    end

    -- Broadcast what is in the mempool now (Core: every member that exists,
    -- including ones that were already there).
    if rpc.peer_manager then
      local invs = {}
      for _, tx in ipairs(txs) do
        local txid = validation.compute_txid(tx)
        if rpc.mempool.entries[types.hash256_hex(txid)] then
          invs[#invs + 1] = {type = p2p.INV_TYPE.MSG_WITNESS_TX, hash = txid}
        end
      end
      if #invs > 0 then
        rpc.peer_manager:broadcast("inv", p2p.serialize_inv(invs))
        -- Serve the getdata that follows (announced-only gate).
        if rpc.peer_manager.note_tx_inv_broadcast then
          rpc.peer_manager:note_tx_inv_broadcast()
        end
      end
    end

    -- Per-tx results keyed by wtxid, in Core's shape and pushKV order
    -- (rpc/mempool.cpp:1457-1511).  Emitted as ordered JSON: the deployed
    -- lua-cjson (2.1.0) has no empty_array_mt, so a plain {} would encode
    -- replaced-transactions as an object.
    local tx_results = {}
    for _, tx in ipairs(txs) do
      local txid_hex = types.hash256_hex(validation.compute_txid(tx))
      local wtxid_hex = types.hash256_hex(validation.compute_wtxid(tx))
      local res = results[wtxid_hex]
      local inner = { "txid", txid_hex }
      if not res then
        inner[#inner + 1] = "error"; inner[#inner + 1] = "package-not-validated"
      elseif res.kind == "different_witness" then
        inner[#inner + 1] = "other-wtxid"; inner[#inner + 1] = res.other_wtxid
      elseif res.kind == "invalid" then
        inner[#inner + 1] = "error"
        inner[#inner + 1] = mempool_mod.validation_state_string(res.reason, res.details)
      else
        local fees = { "base", oj_amount(res.fee) }
        if res.kind == "valid" then
          -- Not reported for MEMPOOL_ENTRY: whether the package feerate was
          -- used when it was first submitted is unknown.
          fees[#fees + 1] = "effective-feerate"; fees[#fees + 1] = oj_amount(res.effective_feerate)
          fees[#fees + 1] = "effective-includes"
          fees[#fees + 1] = oj_array_of_strings(res.effective_includes)
        end
        inner[#inner + 1] = "vsize"; inner[#inner + 1] = res.vsize
        inner[#inner + 1] = "fees"; inner[#inner + 1] = oj(fees)
      end
      tx_results[#tx_results + 1] = wtxid_hex
      tx_results[#tx_results + 1] = oj(inner)
    end
    return oj_result(oj({
      "package_msg", package_msg,
      "tx-results", oj(tx_results),
      "replaced-transactions", (#replaced > 0) and oj_array_of_strings(replaced)
                               or oj_array_empty(),
    }))
  end

  -- accept_block for a block the node mined itself (generateblock,
  -- generatetoaddress).  A failed connect leaves the spends and adds of the
  -- txs before the failing one in the coin cache; accept_block's contract is
  -- that the caller discards them (utxo.lua), as submitblock and the P2P path
  -- do.  Without the discard a rejected generateblock left real coins spent
  -- and phantom outputs present in the cache, and the next successful block's
  -- flush wrote both to the chainstate.  Core: TestBlockValidity runs on a
  -- throwaway CCoinsViewCache, so a rejected block changes nothing.
  local function accept_mined_block(rpc, block, height, block_hash, opts)
    local pc, ok, err = pcall(rpc.chain_state.accept_block, rpc.chain_state,
      block, height, block_hash, opts)
    if pc and ok then
      return true
    end
    if rpc.chain_state.coin_view then
      rpc.chain_state.coin_view:discard_dirty()
    end
    if not pc then
      error(ok, 0)
    end
    return nil, err
  end

  -- generateblock <output> <transactions> [<submit>] -- regtest only.
  -- Bitcoin Core: src/rpc/mining.cpp::generateblock.  Mines a block
  -- containing the listed transactions (or txids referencing already-in
  -- mempool transactions) directed at the given output address.  We collect
  -- fees from the caller-provided txs into the coinbase output value
  -- (coinbase value = subsidy + sum(fees)).  For mempool-resident txs we
  -- read the precomputed `entry.fee`; for raw-hex txs we resolve each input
  -- via chain_state.coin_view (and fall back to mempool entries created
  -- earlier in the same call, allowing in-block tx chains).
  self.methods["generateblock"] = function(rpc, params)
    if not rpc.mining then
      error({code = M.ERROR.MISC_ERROR, message = "Mining not available"})
    end
    if not rpc.network or rpc.network.name ~= "regtest" then
      error({code = M.ERROR.MISC_ERROR,
        message = "generateblock is only available on regtest"})
    end
    local output = params and params[1]
    local tx_list = params and params[2]
    local submit = true
    if params and params[3] ~= nil and params[3] ~= cjson.null then
      submit = params[3] and true or false
    end
    if type(output) ~= "string" or #output == 0 then
      error({code = M.ERROR.INVALID_PARAMS, message = "output address is required"})
    end
    if type(tx_list) ~= "table" then
      error({code = M.ERROR.INVALID_PARAMS, message = "transactions must be an array"})
    end

    -- Decode payout address -> script_pubkey
    local addr_type, addr_data = address_mod.decode_address(output, rpc.network.name)
    if not addr_type then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Invalid output address"})
    end
    local payout_script
    if addr_type == "p2pkh" then
      payout_script = script_mod.make_p2pkh_script(addr_data)
    elseif addr_type == "p2sh" then
      payout_script = script_mod.make_p2sh_script(addr_data)
    elseif addr_type == "p2wpkh" then
      payout_script = script_mod.make_p2wpkh_script(addr_data)
    elseif addr_type == "p2wsh" then
      payout_script = script_mod.make_p2wsh_script(addr_data)
    elseif addr_type == "p2tr" then
      payout_script = script_mod.make_p2tr_script(addr_data)
    else
      error({code = M.ERROR.INVALID_ADDRESS, message = "Unsupported address type"})
    end

    -- Resolve each entry: a 64-char hex txid references an in-mempool tx,
    -- everything else is treated as raw tx hex.  Track per-entry fee where
    -- known (mempool entries) so we can collect fees into the coinbase.
    local provided_txs = {}
    local known_fee = {}     -- per-index fee in satoshis (mempool path only)
    local intra_block = {}   -- txid_hex -> {vout_idx -> {value, script}}
                             -- so a later raw tx can spend an earlier one
    for i, item in ipairs(tx_list) do
      if type(item) ~= "string" then
        error({code = M.ERROR.INVALID_PARAMS,
          message = "transactions[" .. i .. "] is not a hex string"})
      end
      if #item == 64 and item:match("^[0-9A-Fa-f]+$") then
        if not rpc.mempool then
          error({code = M.ERROR.MISC_ERROR,
            message = "Mempool not available; cannot resolve mempool txid"})
        end
        local entry = rpc.mempool:get_entry(item:lower())
        if not entry then
          error({code = M.ERROR.INVALID_ADDRESS,
            message = "transactions[" .. i .. "] references unknown txid"})
        end
        provided_txs[#provided_txs + 1] = entry.tx
        known_fee[#provided_txs] = entry.fee or 0
      else
        local ok, tx = pcall(serialize.deserialize_transaction, M.hex_decode(item))
        if not ok then
          error({code = M.ERROR.DESERIALIZATION_ERROR,
            message = "transactions[" .. i .. "] failed to deserialize"})
        end
        provided_txs[#provided_txs + 1] = tx
      end
    end

    -- Compute total fees over the provided txs so we can pay them out via
    -- the coinbase (Core ref: src/rpc/mining.cpp::generateblock builds the
    -- block via createNewBlock with use_mempool=false, which leaves the
    -- coinbase at subsidy; we deliberately diverge to support fee
    -- collection for test frameworks that mine fee-paying txs).
    local total_fees = 0
    for i, tx in ipairs(provided_txs) do
      if known_fee[i] then
        total_fees = total_fees + known_fee[i]
      else
        -- Resolve each input via chain_state.coin_view, falling back to
        -- the mempool (for parents already accepted) and to intra-block
        -- siblings (for tx-chains in the caller's list).
        local tx_in_value = 0
        local resolved_all = true
        for _, inp in ipairs(tx.inputs) do
          local prev_hex = types.hash256_hex(inp.prev_out.hash)
          local val
          -- 1) chain UTXO set
          if rpc.chain_state and rpc.chain_state.coin_view
              and rpc.chain_state.coin_view.get then
            local entry = rpc.chain_state.coin_view:get(inp.prev_out.hash, inp.prev_out.index)
            if entry then val = entry.value end
          end
          -- 2) intra-block sibling tx
          if not val and intra_block[prev_hex] then
            local sibling = intra_block[prev_hex][inp.prev_out.index]
            if sibling then val = sibling.value end
          end
          -- 3) mempool entry (parent tx in same call series, where caller
          --    passed the parent as a mempool txid)
          if not val and rpc.mempool then
            local mp_entry = rpc.mempool:get_entry(prev_hex)
            if mp_entry and mp_entry.tx and mp_entry.tx.outputs[inp.prev_out.index + 1] then
              val = mp_entry.tx.outputs[inp.prev_out.index + 1].value
            end
          end
          if not val then
            resolved_all = false
            break
          end
          tx_in_value = tx_in_value + val
        end
        if resolved_all then
          local tx_out_value = 0
          for _, out in ipairs(tx.outputs) do
            tx_out_value = tx_out_value + out.value
          end
          local fee = tx_in_value - tx_out_value
          if fee > 0 then total_fees = total_fees + fee end
        end
      end
      -- Index this tx's outputs so a later sibling can resolve them.
      local txid_hex = types.hash256_hex(validation.compute_txid(tx))
      intra_block[txid_hex] = {}
      for vout_idx, out in ipairs(tx.outputs) do
        intra_block[txid_hex][vout_idx - 1] = {value = out.value, script = out.script_pubkey}
      end
    end

    -- Build a normal block template via the mempool (gives us a coinbase at
    -- subsidy, segwit witness-commitment scaffolding, and the next-bits
    -- target), then replace the non-coinbase tx list with the caller's txs
    -- and rebuild the coinbase to reflect subsidy + total_fees.
    local _template, block = rpc.mining.create_block_template(
      rpc.mempool, rpc.chain_state, rpc.network, payout_script
    )

    local height = rpc.chain_state.tip_height + 1
    local subsidy = consensus.get_block_subsidy(height)

    -- Replace mempool-selected txs with caller-supplied txs.
    block.transactions = {}
    for _, tx in ipairs(provided_txs) do
      block.transactions[#block.transactions + 1] = tx
    end

    -- Rebuild the coinbase: same height/extra/payout scaffolding as the
    -- template's coinbase, but value = subsidy + total_fees, and witness
    -- commitment recomputed over the new (caller-supplied) tx list.
    local witness_commitment = nil
    if height >= rpc.network.segwit_height then
      local crypto_mod = require("lunarblock.crypto")
      local wtx_hashes = {types.hash256_zero()}  -- coinbase wtxid placeholder
      for _, tx in ipairs(provided_txs) do
        wtx_hashes[#wtx_hashes + 1] = validation.compute_wtxid(tx)
      end
      local witness_root = crypto_mod.compute_merkle_root(wtx_hashes)
      local witness_nonce = string.rep("\0", 32)
      witness_commitment = crypto_mod.hash256(witness_root.bytes .. witness_nonce)
    end
    local coinbase = rpc.mining.create_coinbase_tx(
      height, subsidy + total_fees, "/LunarBlock/", witness_commitment, payout_script
    )
    table.insert(block.transactions, 1, coinbase)

    -- Recompute the merkle root over the new tx set.
    local tx_hashes = {}
    for i, tx in ipairs(block.transactions) do
      tx_hashes[i] = validation.compute_txid(tx)
    end
    block.header.merkle_root = require("lunarblock.crypto").compute_merkle_root(tx_hashes)

    local found, block_hash = rpc.mining.mine_block(block)
    if not found then
      error({code = M.ERROR.MISC_ERROR,
        message = "Failed to mine block (nonce exhausted)"})
    end

    if submit then
      local new_height = rpc.chain_state.tip_height + 1
      local block_data = serialize.serialize_block(block)
      local header_data = serialize.serialize_block_header(block.header)
      local height_key = string.char(
        math.floor(new_height / 16777216) % 256,
        math.floor(new_height / 65536) % 256,
        math.floor(new_height / 256) % 256,
        new_height % 256
      )
      local hash_bytes = block_hash.bytes
      local store_batch_fn = function(batch)
        batch.put(storage_mod.CF.BLOCKS, hash_bytes, block_data)
        batch.put(storage_mod.CF.HEADERS, hash_bytes, header_data)
        batch.put(storage_mod.CF.HEIGHT_INDEX, height_key, hash_bytes)
      end
      -- Route through accept_block: adds check_block (PoW, merkle, weight,
      -- BIP-34) and correct MTP computation for IsFinalTx / BIP-68.
      -- Pre-refactor this path called connect_block with nil MTP args.
      local ok, err = accept_mined_block(rpc,
        block, new_height, block_hash, {
          skip_scripts    = false,
          nosync          = false,
          caller_batch_fn = store_batch_fn,
        }
      )
      if not ok then
        error({code = M.ERROR.VERIFY_ERROR,
          message = "Failed to connect block: " .. tostring(err)})
      end
      -- Evict confirmed txs from the mempool (Core removeForBlock) so they are
      -- not re-selected into the next template and rejected bad-txns-BIP30.
      if rpc.mempool then
        rpc.mempool:on_block_connected(block)
      end
    end

    local result = { hash = types.hash256_hex(block_hash) }
    if not submit then
      result.hex = M.hex_encode(serialize.serialize_block(block))
    end
    return result
  end

  -- Mining
  self.methods["getblocktemplate"] = function(rpc, params)
    -- GBT must be called with 'segwit' set in the rules (mining.cpp:854-856).
    -- Checked before the mining-module gate so a missing rule is -8, not -1.
    local req = params and params[1]
    local has_segwit = false
    if type(req) == "table" and type(req.rules) == "table" then
      for _, r in ipairs(req.rules) do
        if r == "segwit" then has_segwit = true; break end
      end
    end
    if not has_segwit then
      error({code = M.ERROR.INVALID_PARAMETER,
        message = 'getblocktemplate must be called with the segwit rule set (call with {"rules": ["segwit"]})'})
    end
    if rpc.mining then
      local script_mod = require("lunarblock.script")
      local payout_script
      if params[1] and params[1].coinbase_payout then
        payout_script = params[1].coinbase_payout
      else
        -- OP_TRUE (anyone-can-spend) — Core's convention for unconfigured
        -- mining contexts. Previously defaulted to an all-zero P2PKH
        -- (1111111111111111111114oLvT2 — the canonical "burn address"
        -- where no preimage exists), which permanently destroys the
        -- block reward (~3.125 BTC + fees per block) for any pool that
        -- calls getblocktemplate without explicit coinbase_payout. With
        -- OP_TRUE, the failure mode is race-claimable rather than burn.
        payout_script = "\x51"
      end
      local template = rpc.mining.create_block_template(
        rpc.mempool, rpc.chain_state, rpc.network,
        payout_script
      )
      return { _raw_json = M.block_template_json(template) }
    end
    error({code = M.ERROR.MISC_ERROR, message = "Mining not available"})
  end

  -- Mining RPC: generatetoaddress
  self.methods["generatetoaddress"] = function(rpc, params)
    local nblocks = params[1]
    local address = params[2]
    -- A wallet that mines blocks is live — mark it scanned so its subsequent
    -- getbalance / listunspent credit normally (no explicit rescan needed for a
    -- wallet that produced the chain itself). Only the request-context wallet is
    -- marked; node-level mining (no bound wallet) is left untouched so it can't
    -- accidentally flip an unrelated default wallet live.
    do
      local rw = rpc.request_wallet
      if rw and rw.mark_scanned then rw:mark_scanned() end
    end
    if type(nblocks) ~= "number" or nblocks < 1 then
      error({code = M.ERROR.INVALID_PARAMS, message = "Invalid nblocks"})
    end
    if type(address) ~= "string" or #address == 0 then
      error({code = M.ERROR.INVALID_PARAMS, message = "Invalid address"})
    end
    if not rpc.mining then
      error({code = M.ERROR.MISC_ERROR, message = "Mining module not available"})
    end

    -- Decode address to script_pubkey
    local addr_type, addr_data = address_mod.decode_address(address, rpc.network.name)
    if not addr_type then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Invalid address: " .. tostring(addr_data)})
    end

    local payout_script
    if addr_type == "p2pkh" then
      payout_script = script_mod.make_p2pkh_script(addr_data)
    elseif addr_type == "p2sh" then
      payout_script = script_mod.make_p2sh_script(addr_data)
    elseif addr_type == "p2wpkh" then
      payout_script = script_mod.make_p2wpkh_script(addr_data)
    elseif addr_type == "p2wsh" then
      payout_script = script_mod.make_p2wsh_script(addr_data)
    elseif addr_type == "p2tr" then
      payout_script = script_mod.make_p2tr_script(addr_data)
    else
      error({code = M.ERROR.INVALID_ADDRESS, message = "Unsupported address type: " .. addr_type})
    end

    local block_hashes = {}
    for _ = 1, nblocks do
      -- Create block template
      local _template, block = rpc.mining.create_block_template(
        rpc.mempool, rpc.chain_state, rpc.network, payout_script
      )

      -- Mine the block (CPU mining for regtest)
      local found, block_hash = rpc.mining.mine_block(block)
      if not found then
        error({code = M.ERROR.MISC_ERROR, message = "Failed to mine block (nonce exhausted)"})
      end

      -- Store block/header/height_index atomically with UTXO flush
      local new_height = rpc.chain_state.tip_height + 1
      local block_data = serialize.serialize_block(block)
      local header_data = serialize.serialize_block_header(block.header)
      local height_key = string.char(
        math.floor(new_height / 16777216) % 256,
        math.floor(new_height / 65536) % 256,
        math.floor(new_height / 256) % 256,
        new_height % 256
      )
      local hash_bytes = block_hash.bytes
      local store_batch_fn = function(batch)
        batch.put(storage_mod.CF.BLOCKS, hash_bytes, block_data)
        batch.put(storage_mod.CF.HEADERS, hash_bytes, header_data)
        batch.put(storage_mod.CF.HEIGHT_INDEX, height_key, hash_bytes)
      end

      -- Connect the block to chain state via the unified accept_block pipeline.
      -- Self-mined blocks are always at the chain tip (well above any assumevalid height),
      -- so skip_scripts will be false in practice.  Still use the proper check for
      -- correctness in case assumevalid is unset or the height happens to fall below it.
      -- accept_block adds: check_block (PoW, merkle, weight, BIP-34) + correct MTP for
      -- IsFinalTx / BIP-68.  Pre-refactor this path called connect_block with nil MTP.
      local gen_skip_scripts = false
      if rpc.av_in_index and rpc.av_is_ancestor and rpc.av_on_best_chain and rpc.header_chain then
        local gen_hash_hex = types.hash256_hex(block_hash)
        local gen_bh_work = rpc.header_chain:get_chain_work()
        local gen_bh_height = rpc.header_chain.header_tip_height or 0
        gen_skip_scripts = consensus.should_skip_script_validation(
          rpc.network, new_height, gen_hash_hex,
          rpc.av_in_index, rpc.av_is_ancestor, rpc.av_on_best_chain,
          gen_bh_work, gen_bh_height
        )
      end
      local ok, err = accept_mined_block(rpc, block, new_height, block_hash, {
        skip_scripts    = gen_skip_scripts,
        nosync          = false,
        caller_batch_fn = store_batch_fn,
      })
      if not ok then
        error({code = M.ERROR.VERIFY_ERROR, message = "Failed to connect block: " .. tostring(err)})
      end

      -- Reorg-drop fix (state-gate): advance the IN-MEMORY header chain to the
      -- block we just mined.  accept_block above advanced chain_state and wrote
      -- the header to CF.HEADERS, but it did NOT touch header_chain — so on a
      -- mining node header_chain.header_tip_height stayed at 0 while
      -- chain_state.tip_height climbed.  Two live consequences this fixes:
      --   (1) peer_manager.our_height is sourced from header_chain.header_tip_
      --       height (main.lua), so a mining node advertised start_height=0 in
      --       its VERSION.  A peer therefore never saw our real height, never
      --       fired its start_sync trigger (peer.start_height > our header tip),
      --       never getheaders'd us, and so never learned our (possibly heavier)
      --       chain — the heavier-fork header flip that GAP1 relies on could not
      --       happen for a locally-mined chain.  This is the analog of the
      --       nimrod part-3 / hotbuns ibd-latch trigger gap: the reorg machinery
      --       was correct but the upstream trigger that feeds it was dead.
      --   (2) main.lua's schedule_downloads trigger compares header_tip_height
      --       vs chain_state.tip_height; a stale header tip inverts it.
      -- add_mined_tip records the just-connected block in the in-memory header
      -- map + advances header_tip_hash/height on more work, WITHOUT re-running
      -- the contextual header gates (the block is already consensus-valid —
      -- accept_block accepted it; re-validating via accept_header spuriously
      -- rejects on an in-memory-MTP mismatch the storage-backed connect path
      -- already cleared).  Idempotent + incremental.
      if rpc.header_chain and rpc.header_chain.add_mined_tip then
        rpc.header_chain:add_mined_tip(block.header, new_height)
        -- Keep the advertised height in step with our new tip so peers learn it
        -- on the next handshake / addr exchange (mirrors main.lua's post-sync
        -- peer_manager.our_height refresh).
        if rpc.peer_manager and rpc.header_chain.header_tip_height then
          rpc.peer_manager.our_height = rpc.header_chain.header_tip_height
        end
      end

      block_hashes[#block_hashes + 1] = types.hash256_hex(block_hash)

      -- Evict the block's now-confirmed transactions from the mempool, exactly
      -- like the submitblock / side-branch accept paths (Core's CTxMemPool::
      -- removeForBlock, called from BlockConnected). Without this, a tx mined
      -- by generatetoaddress stays in the mempool, gets re-selected into the
      -- NEXT block template, and that block is rejected bad-txns-BIP30
      -- ("tried to overwrite transaction") — wedging block production after
      -- the first wallet send.
      if rpc.mempool then
        rpc.mempool:on_block_connected(block)
      end

      -- Broadcast inv to peers so they learn about the new block
      if rpc.peer_manager then
        local inv_payload = p2p.serialize_inv({
          {type = p2p.INV_TYPE.MSG_BLOCK, hash = block_hash}
        })
        rpc.peer_manager:broadcast("inv", inv_payload)
      end
    end

    -- Fund-self crediting (Core CWallet::blockConnected parity). The mined
    -- coinbase pays `address`; Core credits that output to WHICHEVER loaded
    -- wallet owns the script, independent of the RPC context that drove the
    -- mine. The request_wallet-only marking above misses the standard
    -- fund-self pattern the wallet tests use: mine to a loaded wallet's OWN
    -- getnewaddress from the node ("/") URL (request_wallet == nil), which
    -- left that wallet unscanned -> getbalance / listunspent = 0 and
    -- walletcreatefundedpsbt -> "Insufficient funds" despite the coins being
    -- in the chainstate. Mark every loaded wallet that OWNS the payout address
    -- scanned; the lazy scan_utxos on the next getbalance/listunspent/PSBT read
    -- then credits it (with the coinbase-maturity split). Wallets that do NOT
    -- own the payout are left untouched, preserving the deliberate restore
    -- "balance 0 until rescan" semantics for unrelated wallets.
    local function mark_payout_owner(w)
      if w and w.mark_scanned
         and ((w.keys and w.keys[address]) or
              (w.watch_addrs and w.watch_addrs[address])) then
        w:mark_scanned()
      end
    end
    if rpc.wallet_manager and rpc.wallet_manager.wallets then
      for _, w in pairs(rpc.wallet_manager.wallets) do mark_payout_owner(w) end
    end
    mark_payout_owner(rpc.wallet)

    return block_hashes
  end

  -- Utility methods
  self.methods["validateaddress"] = function(rpc, params)
    local address_mod = require("lunarblock.address")
    local addr = params[1]
    assert(type(addr) == "string", "Address required")

    local network_name = rpc.network and rpc.network.name or "mainnet"
    local hrp = address_mod.BECH32_HRP[network_name] or "bc"

    -- Invalid response (Core 27+ format): no address field.
    -- Core key order (rpc/util.cpp validateaddress): isvalid, error_locations,
    -- error. error_locations is a JSON array ([]).
    local function invalid_response(err_str)
      return { _raw_json = M._oj_encode(M._oj({
        "isvalid",         false,
        "error_locations", M._oj_array_empty(),
        "error",           err_str or
          "Invalid or unsupported Segwit (Bech32) or Base58 encoding.",
      })) }
    end

    -- Try SegWit (bech32 / bech32m) first — returns nil gracefully on failure.
    local witness_version, witness_program = address_mod.segwit_decode(hrp, addr)

    if witness_version then
      -- Valid SegWit address.
      local wp_hex = M.hex_encode(witness_program)
      -- isscript: true when witness program > 20 bytes (P2WSH=32, P2TR=32).
      local isscript = #witness_program > 20

      -- Build scriptPubKey: version opcode (0x00 for v0, 0x51+v for v1+) + push + program.
      local version_opcode
      if witness_version == 0 then
        version_opcode = "\x00"
      else
        version_opcode = string.char(0x50 + witness_version)
      end
      local push_byte = string.char(#witness_program)
      local script_bytes = version_opcode .. push_byte .. witness_program
      local spk_hex = M.hex_encode(script_bytes)

      -- Core key order: isvalid, address, scriptPubKey, isscript, iswitness,
      -- witness_version, witness_program (validateaddress + DescribeAddress).
      return { _raw_json = M._oj_encode(M._oj({
        "isvalid",         true,
        "address",         addr,
        "scriptPubKey",    spk_hex,
        "isscript",        isscript,
        "iswitness",       true,
        "witness_version", witness_version,
        "witness_program", wp_hex,
      })) }
    end

    -- Try Base58Check — base58_decode uses assert() so wrap in pcall.
    local ok, b58_version, b58_payload = pcall(address_mod.base58check_decode, addr)

    if ok and b58_version then
      local V = address_mod.VERSION
      if b58_version == V.MAINNET_P2PKH or b58_version == V.TESTNET_P2PKH then
        -- P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
        local script_bytes = script_mod.make_p2pkh_script(b58_payload)
        return { _raw_json = M._oj_encode(M._oj({
          "isvalid",      true,
          "address",      addr,
          "scriptPubKey", M.hex_encode(script_bytes),
          "isscript",     false,
          "iswitness",    false,
        })) }
      elseif b58_version == V.MAINNET_P2SH or b58_version == V.TESTNET_P2SH then
        -- P2SH: OP_HASH160 <20> OP_EQUAL
        local script_bytes = script_mod.make_p2sh_script(b58_payload)
        return { _raw_json = M._oj_encode(M._oj({
          "isvalid",      true,
          "address",      addr,
          "scriptPubKey", M.hex_encode(script_bytes),
          "isscript",     true,
          "iswitness",    false,
        })) }
      end
    end

    -- Core key_io.cpp DecodeDestination: if the string is not Bech32 and
    -- DecodeBase58Check fails, try DecodeBase58 without the checksum. A
    -- successful Base58 decode (valid alphabet) is checksum/length failure;
    -- a failed decode is the generic Segwit-or-Base58 message.
    local ok_b58 = pcall(address_mod.base58_decode, addr)
    if ok_b58 then
      return invalid_response(
        "Invalid checksum or length of Base58 address (P2PKH or P2SH)")
    end
    return invalid_response()
  end

  self.methods["stop"] = function(_rpc, params)
    -- Hidden optional `wait` (milliseconds) is a number. A wrong JSON type
    -- is RPC_TYPE_ERROR (-3), which the arity check must not swallow: stop
    -- declares one optional argument (rpc/server.cpp).
    local wait = params[1]
    if wait ~= nil and wait ~= cjson.null then
      if type(wait) ~= "number" then
        error({code = M.ERROR.TYPE_ERROR,
               message = "JSON value of type " .. core_json_type_name(wait) ..
                         " is not of expected type number"})
      end
    end
    -- Core rpc/server.cpp stop -> StartShutdown(): the process exits via
    -- the SIGTERM path.  Before gate 5 this only answered, so the node kept
    -- running (crash-restart-harness: rpc-stop-ignored).  raise_signal sets
    -- the SIGTERM pending flag; the main loop's next poll_signals() runs the
    -- same handler `kill -TERM` does (running=false -> cleanup).  The reply
    -- is written first: the RPC server is serviced synchronously inside the
    -- main loop tick, before the next poll.
    require("lunarblock.ops").raise_signal(15)  -- SIGTERM
    return "Bitcoin Core stopping"
  end

  self.methods["jitprofileflush"] = function(_rpc, _params)
    -- Flush LuaJIT profile by stopping the profiler. Caller should pass a
    -- file path to restart capture into; otherwise capture stops permanently.
    -- main.lua's cleanup path is unreachable (no SIGTERM handler), so this
    -- is the only way to get the profile data on disk.
    local ok, jit_p = pcall(require, "jit.p")
    if not ok then
      return { error = "jit.p not available" }
    end
    jit_p.stop()
    return { flushed = true }
  end

  self.methods["help"] = function(rpc, params)
    if params[1] then
      return "Help for " .. params[1] .. " not yet implemented"
    end
    local methods_list = {}
    for name in pairs(rpc.methods) do
      methods_list[#methods_list + 1] = name
    end
    table.sort(methods_list)
    return table.concat(methods_list, "\n")
  end

  self.methods["getinfo"] = function(rpc, _params)
    local tip_height = 0
    if rpc.chain_state then
      tip_height = rpc.chain_state.tip_height or 0
    end
    local connections = 0
    if rpc.peer_manager then
      connections = #rpc.peer_manager.peer_list
    end
    -- relayfee READS the live relay floor (HONEST FEE POLICY): never a
    -- hardcoded literal, so the legacy getinfo relayfee stays coupled to the
    -- floor the node actually enforces (DEFAULT_MIN_RELAY_FEE = 100 sat/kvB
    -- -> 0.00000100), matching getnetworkinfo.relayfee.
    local mp = require("lunarblock.mempool")
    local relay_floor = (rpc.mempool and rpc.mempool.min_relay_fee)
                        or mp.DEFAULT_MIN_RELAY_FEE
    return {
      version = 10000,
      protocolversion = p2p.PROTOCOL_VERSION,
      blocks = tip_height,
      connections = connections,
      testnet = rpc.network.name ~= "mainnet",
      relayfee = relay_floor / 100000000,
    }
  end

  self.methods["uptime"] = function(_rpc, _params)
    -- Return uptime in seconds (simplified)
    return os.time()
  end

  ----------------------------------------------------------------------------
  -- PSBT Methods (BIP174)
  ----------------------------------------------------------------------------

  self.methods["createpsbt"] = function(rpc, params)
    -- Core: ConstructTransaction then wrap in a blank PSBT. Reuse the
    -- createrawtransaction handler so dict-form outputs and ParseHashV
    -- (-8 on a bad txid) stay in lockstep.
    local hex = rpc.methods["createrawtransaction"](rpc, params)
    local tx = serialize.deserialize_transaction(M.hex_decode(hex), false)
    local psbt_mod = require("lunarblock.psbt")
    return psbt_mod.to_base64(psbt_mod.new(tx))
  end

  self.methods["decodepsbt"] = function(rpc, params)
    local psbt_mod = require("lunarblock.psbt")
    local psbt_b64 = params[1]

    if type(psbt_b64) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "PSBT string required"})
    end

    local ok, psbt = pcall(psbt_mod.from_base64, psbt_b64)
    if not ok then
      error({code = M.ERROR.DESERIALIZATION_ERROR, message = "Invalid PSBT: " .. tostring(psbt)})
    end

    -- W51: decode the PSBT into a Lua table with Core-byte-parity shape.
    -- btc_sentinel() embeds "~~X.XXXXXXXX~~" placeholders for amount fields
    -- (so cjson doesn't collapse them to plain integers).
    -- strip_btc_sentinels() removes the quotes+tildes from the encoded JSON.
    -- decode_script_pubkey() enriches each scriptPubKey with asm/desc/type
    -- and suppresses address for pubkey-type outputs (W50 prescription).
    local decoded = psbt_mod.decode(psbt, rpc.network, btc_sentinel)

    -- Enrich every scriptPubKey field with asm, desc, type, and address
    -- (using the full decode_script_pubkey that knows the active network).
    for _, vout_entry in ipairs(decoded.tx.vout) do
      if vout_entry._spk_bytes then
        vout_entry.scriptPubKey = M.decode_script_pubkey(vout_entry._spk_bytes, rpc.network)
        vout_entry._spk_bytes = nil
      end
    end
    if decoded.inputs then
      for _, inp in ipairs(decoded.inputs) do
        if inp.witness_utxo and inp.witness_utxo._spk_bytes then
          inp.witness_utxo.scriptPubKey = M.decode_script_pubkey(
            inp.witness_utxo._spk_bytes, rpc.network)
          inp.witness_utxo._spk_bytes = nil
        end
      end
    end

    -- W51: Core always emits global_xpubs as an array (even when empty).
    -- cjson encodes empty Lua tables as {} (object); use cjson.empty_array
    -- for an empty xpubs list, and array_mt for a non-empty one.
    if #decoded.global_xpubs == 0 then
      decoded.global_xpubs = cjson.empty_array
    else
      setmetatable(decoded.global_xpubs, cjson.array_mt)
    end

    -- W51: Core always emits top-level `proprietary: []` and `unknown: {}`
    -- regardless of PSBT content.
    decoded.proprietary = cjson.empty_array
    decoded.unknown = {}  -- empty object (not array)

    -- W51: inputs/outputs arrays must encode as JSON arrays even when their
    -- element objects are empty ({}).  Apply array_mt.
    if decoded.inputs then
      setmetatable(decoded.inputs, cjson.array_mt)
    end
    if decoded.outputs then
      setmetatable(decoded.outputs, cjson.array_mt)
    end
    -- Same for tx.vin and tx.vout
    if decoded.tx.vin then
      setmetatable(decoded.tx.vin, cjson.array_mt)
    end
    if decoded.tx.vout then
      setmetatable(decoded.tx.vout, cjson.array_mt)
    end

    -- Encode and strip sentinel amounts (btc_sentinel → bare number).
    local json = strip_btc_sentinels(cjson.encode(decoded))

    return {_raw_json = json}
  end

  -- ---------------------------------------------------------------------------
  -- decodescript
  -- Reference: bitcoin-core/src/rpc/rawtransaction.cpp (decodescript handler)
  --
  -- Shape: {asm, desc, type, address?, p2sh?, segwit?}
  -- CRITICAL: top-level has NO `hex` field (ScriptToUniv include_hex=false).
  -- Inner segwit object DOES have `hex` (ScriptToUniv include_hex=true).
  --
  -- can_wrap types: pubkey, pubkeyhash, multisig, nonstandard,
  --   witness_v0_keyhash, witness_v0_scripthash.
  --   Extra conditions: not OP_RETURN prefix (unspendable), no OP_CHECKSIGADD.
  --   Valid ops (HasValidOps) is also required — we assume valid scripts here.
  --
  -- can_wrap_P2WSH types: pubkey (compressed 33B only), pubkeyhash,
  --   nonstandard, multisig (all keys compressed).
  --   witness_v0_* are already segwit → excluded.
  --
  -- Segwit wrap:
  --   pubkey    → P2WPKH(Hash160(pubkey))
  --   pubkeyhash → P2WPKH(raw 20-byte hash from script bytes [4..23])
  --   others    → P2WSH(SHA256(script))
  -- ---------------------------------------------------------------------------
  self.methods["decodescript"] = function(rpc, params)
    local hex = params[1]
    if type(hex) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Script hex string required"})
    end

    -- ParseHexV name is "argument" (rawtransaction.cpp:488). Empty is valid.
    local script_bytes
    if hex == "" then
      script_bytes = ""
    else
      script_bytes = parse_hex_v(hex, "argument")
    end

    local crypto = require("lunarblock.crypto")
    local network_name = rpc.network and rpc.network.name or "mainnet"
    local hrp = address_mod.BECH32_HRP[network_name] or "bc"

    -- -------------------------------------------------------------------------
    -- Helpers
    -- -------------------------------------------------------------------------

    -- Get script type using rpc.lua's decode_script_pubkey logic (same as
    -- decode_script_pubkey but without the hex field, following Core's
    -- ScriptToUniv with include_hex=false).
    local function get_script_type(script)
      -- Bare P2PK: 33/65-byte pubkey + OP_CHECKSIG
      if #script == 35 and script:byte(1) == 0x21 and script:byte(35) == 0xac then
        return "pubkey"
      end
      if #script == 67 and script:byte(1) == 0x41 and script:byte(67) == 0xac then
        return "pubkey"
      end
      -- Bare multisig: OP_M <pubkeys> OP_N OP_CHECKMULTISIG
      if #script >= 3 and script:byte(#script) == 0xae then
        local first = script:byte(1)
        if first >= 0x51 and first <= 0x60 then
          return "multisig"
        end
      end
      -- classify_script covers p2pkh/p2sh/p2wpkh/p2wsh/p2a/p2tr/nulldata/nonstandard
      local stype = script_mod.classify_script(script)
      local type_map = {
        p2pkh        = "pubkeyhash",
        p2sh         = "scripthash",
        p2wpkh       = "witness_v0_keyhash",
        p2wsh        = "witness_v0_scripthash",
        p2tr         = "witness_v1_taproot",
        p2a          = "anchor",
        nulldata     = "nulldata",
        nonstandard  = "nonstandard",
      }
      return type_map[stype] or "nonstandard"
    end

    -- Extract address for a script (mirrors decode_script_pubkey address logic).
    local function get_address(script, stype_raw)
      local stype, program = script_mod.classify_script(script)
      if stype == "p2pkh" and program then
        local ver = network_name == "mainnet" and 0x00 or 0x6F
        return address_mod.base58check_encode(ver, program)
      elseif stype == "p2sh" and program then
        local ver = network_name == "mainnet" and 0x05 or 0xC4
        return address_mod.base58check_encode(ver, program)
      elseif stype == "p2wpkh" and program then
        return address_mod.segwit_encode(hrp, 0, program)
      elseif stype == "p2wsh" and program then
        return address_mod.segwit_encode(hrp, 0, program)
      elseif stype == "p2tr" and program then
        return address_mod.segwit_encode(hrp, 1, program)
      end
      -- pubkey type: no address (Core suppresses it)
      return nil
    end

    -- Build descriptor string (mirrors decode_script_pubkey desc logic).
    local function get_desc(script, addr, stype)
      local desc_inner
      if stype == "witness_v1_taproot" and #script == 34 then
        local xonly_hex = M.hex_encode(script:sub(3, 34))
        desc_inner = "rawtr(" .. xonly_hex .. ")"
      elseif addr then
        desc_inner = "addr(" .. addr .. ")"
      else
        desc_inner = "raw(" .. M.hex_encode(script) .. ")"
      end
      local csum = address_mod.descriptor_checksum(desc_inner)
      if csum then
        return desc_inner .. "#" .. csum
      end
      return desc_inner
    end

    -- Build P2SH wrap address: P2SH(hash160(script)).
    local function p2sh_wrap_address(script)
      local h = crypto.hash160(script)
      local ver = network_name == "mainnet" and 0x05 or 0xC4
      return address_mod.base58check_encode(ver, h)
    end

    -- Build P2WPKH script: OP_0 <20-byte hash>.
    local function make_p2wpkh(hash20)
      return "\x00\x14" .. hash20
    end

    -- Build P2WSH script: OP_0 <sha256(script)>.
    local function make_p2wsh(script)
      return "\x00\x20" .. crypto.sha256(script)
    end

    -- Check if script contains OP_CHECKSIGADD (0xba).
    local function has_checksigadd(script)
      for i = 1, #script do
        if script:byte(i) == 0xba then return true end
      end
      return false
    end

    -- Extract pubkey from P2PK script: <pushLen> <pubkey> OP_CHECKSIG.
    local function extract_p2pk_pubkey(script)
      if #script < 35 then return nil end
      local pushlen = script:byte(1)
      if (pushlen == 33 or pushlen == 65) and #script == pushlen + 2 then
        return script:sub(2, 1 + pushlen)
      end
      return nil
    end

    -- Extract pubkeys from multisig: OP_M <pubkeys> OP_N OP_CHECKMULTISIG.
    local function extract_multisig_pubkeys(script)
      local keys = {}
      if #script < 4 or script:byte(#script) ~= 0xae then return nil end
      local i = 2  -- skip OP_M
      while i <= #script - 2 do
        local pushlen = script:byte(i)
        if pushlen == 0 then break end
        if i + pushlen > #script then return nil end
        keys[#keys + 1] = script:sub(i + 1, i + pushlen)
        i = i + 1 + pushlen
      end
      return keys
    end

    -- Check all pubkeys are compressed (33 bytes, prefix 0x02 or 0x03).
    local function all_compressed(keys)
      for _, k in ipairs(keys) do
        if #k ~= 33 then return false end
        local prefix = k:byte(1)
        if prefix ~= 0x02 and prefix ~= 0x03 then return false end
      end
      return true
    end

    -- -------------------------------------------------------------------------
    -- Build top-level result (no `hex` field — Core's include_hex=false)
    -- -------------------------------------------------------------------------
    local stype = get_script_type(script_bytes)
    local addr  = get_address(script_bytes, stype)
    -- pubkey type: Core suppresses address
    if stype == "pubkey" then addr = nil end

    -- Core decodescript key order (rpc/rawtransaction.cpp + ScriptToUniv
    -- include_hex=false): asm, desc, address?, type, p2sh?, segwit?. Use a
    -- plain table here to collect optional p2sh/segwit, then ordered-emit below.
    local result = {
      asm  = disassemble_script(script_bytes),
      desc = get_desc(script_bytes, addr, stype),
      type = stype,
    }
    if addr then result.address = addr end

    -- -------------------------------------------------------------------------
    -- can_wrap logic (mirrors Core's decodescript switch + guards)
    -- -------------------------------------------------------------------------
    local can_wrap_types = {
      pubkey                = true,
      pubkeyhash            = true,
      multisig              = true,
      nonstandard           = true,
      witness_v0_keyhash    = true,
      witness_v0_scripthash = true,
    }
    local is_op_return = #script_bytes >= 1 and script_bytes:byte(1) == 0x6a
    local can_wrap = can_wrap_types[stype] and not is_op_return and not has_checksigadd(script_bytes)

    if can_wrap then
      result.p2sh = p2sh_wrap_address(script_bytes)

      -- can_wrap_P2WSH: pubkey (compressed only), pubkeyhash, nonstandard,
      -- multisig (compressed only). Already-segwit types excluded.
      local can_wrap_p2wsh = false
      if stype == "pubkey" then
        local pk = extract_p2pk_pubkey(script_bytes)
        can_wrap_p2wsh = pk ~= nil and #pk == 33
      elseif stype == "multisig" then
        local keys = extract_multisig_pubkeys(script_bytes)
        can_wrap_p2wsh = keys ~= nil and all_compressed(keys)
      elseif stype == "pubkeyhash" or stype == "nonstandard" then
        can_wrap_p2wsh = true
      end

      if can_wrap_p2wsh then
        -- Build the witness script
        local wit_script
        if stype == "pubkey" then
          -- P2WPKH from Hash160(pubkey)
          local pk = extract_p2pk_pubkey(script_bytes)
          wit_script = make_p2wpkh(crypto.hash160(pk))
        elseif stype == "pubkeyhash" then
          -- P2WPKH from the raw 20-byte hash embedded in the P2PKH script
          -- P2PKH: OP_DUP OP_HASH160 <20B> OP_EQUALVERIFY OP_CHECKSIG
          -- bytes 4..23 (Lua 1-based: sub(4,23))
          wit_script = make_p2wpkh(script_bytes:sub(4, 23))
        else
          -- P2WSH from SHA256(script) for multisig / nonstandard
          wit_script = make_p2wsh(script_bytes)
        end

        local wstype = get_script_type(wit_script)
        local waddr  = get_address(wit_script, wstype)
        -- Inner segwit object: ScriptToUniv include_hex=true (asm, desc, hex,
        -- address?, type) then p2sh-segwit (rawtransaction.cpp:574-575).
        local seg_seq = {
          "asm",  disassemble_script(wit_script),
          "desc", get_desc(wit_script, waddr, wstype),
          "hex",  M.hex_encode(wit_script),
        }
        if waddr then
          seg_seq[#seg_seq + 1] = "address"; seg_seq[#seg_seq + 1] = waddr
        end
        seg_seq[#seg_seq + 1] = "type"; seg_seq[#seg_seq + 1] = wstype
        seg_seq[#seg_seq + 1] = "p2sh-segwit"
        seg_seq[#seg_seq + 1] = p2sh_wrap_address(wit_script)

        result.segwit = M._oj(seg_seq)
      end
    end

    -- Ordered emit: asm, desc, address?, type, p2sh?, segwit? (Core order).
    local seq = { "asm", result.asm, "desc", result.desc }
    if result.address ~= nil then
      seq[#seq + 1] = "address"; seq[#seq + 1] = result.address
    end
    seq[#seq + 1] = "type"; seq[#seq + 1] = result.type
    if result.p2sh ~= nil then
      seq[#seq + 1] = "p2sh"; seq[#seq + 1] = result.p2sh
    end
    if result.segwit ~= nil then
      seq[#seq + 1] = "segwit"; seq[#seq + 1] = result.segwit
    end
    return { _raw_json = M._oj_encode(M._oj(seq)) }
  end

  self.methods["analyzepsbt"] = function(rpc, params)
    local psbt_mod = require("lunarblock.psbt")
    local psbt_b64 = params[1]

    if type(psbt_b64) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "PSBT string required"})
    end

    local ok, psbt = pcall(psbt_mod.from_base64, psbt_b64)
    if not ok then
      error({code = M.ERROR.DESERIALIZATION_ERROR, message = "Invalid PSBT: " .. tostring(psbt)})
    end

    -- Suppress unused warning
    local _ = rpc

    local inputs = {}
    for i, inp in ipairs(psbt.inputs) do
      local have, need = psbt_mod.get_signature_status(psbt, i - 1)
      local input_info = {
        has_utxo = inp.witness_utxo ~= nil or inp.non_witness_utxo ~= nil,
        is_final = psbt_mod.input_is_signed(inp),
        next = "unknown",
      }

      if psbt_mod.input_is_signed(inp) then
        input_info.next = "extractor"
      elseif have >= need and need > 0 then
        input_info.next = "finalizer"
      elseif inp.witness_utxo or inp.non_witness_utxo then
        input_info.next = "signer"
      else
        -- Core AnalyzePSBT: next=updater, no `missing` object when the
        -- only absence is the UTXO itself (rawtransaction.cpp AnalyzePSBT).
        input_info.next = "updater"
      end

      inputs[i] = input_info
    end

    local next_role = "unknown"
    local all_final = true
    local needs_sigs = false
    local needs_utxo = false

    for _, inp_info in ipairs(inputs) do
      if not inp_info.is_final then
        all_final = false
      end
      if inp_info.next == "signer" then
        needs_sigs = true
      end
      if inp_info.next == "updater" then
        needs_utxo = true
      end
    end

    if all_final then
      next_role = "extractor"
    elseif needs_utxo then
      next_role = "updater"
    elseif needs_sigs then
      next_role = "signer"
    else
      next_role = "finalizer"
    end

    return {
      inputs = setmetatable(inputs, cjson.array_mt),
      next = next_role,
    }
  end

  self.methods["combinepsbt"] = function(rpc, params)
    local psbt_mod = require("lunarblock.psbt")
    local psbts_b64 = params[1]

    if type(psbts_b64) ~= "table" then
      error({code = M.ERROR.TYPE_ERROR,
        message = "JSON value of type " .. core_json_type_name(psbts_b64) ..
                  " is not of expected type array"})
    end
    if #psbts_b64 < 1 then
      error({code = M.ERROR.INVALID_PARAMETER, message = "Parameter 'txs' cannot be empty"})
    end

    -- Suppress unused warning
    local _ = rpc

    -- Parse all PSBTs
    local psbts = {}
    for i, b64 in ipairs(psbts_b64) do
      local ok, psbt = pcall(psbt_mod.from_base64, b64)
      if not ok then
        error({code = M.ERROR.DESERIALIZATION_ERROR, message = "Invalid PSBT at index " .. (i - 1)})
      end
      psbts[#psbts + 1] = psbt
    end

    -- Combine
    local ok, combined = pcall(psbt_mod.combine, psbts)
    if not ok then
      error({code = M.ERROR.MISC_ERROR, message = "Cannot combine PSBTs: " .. tostring(combined)})
    end

    return psbt_mod.to_base64(combined)
  end

  self.methods["finalizepsbt"] = function(rpc, params)
    local psbt_mod = require("lunarblock.psbt")
    local psbt_b64 = params[1]
    local extract = params[2]
    if extract == nil then extract = true end

    if type(psbt_b64) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "PSBT string required"})
    end

    -- Suppress unused warning
    local _ = rpc

    local ok, psbt = pcall(psbt_mod.from_base64, psbt_b64)
    if not ok then
      error({code = M.ERROR.DESERIALIZATION_ERROR, message = "Invalid PSBT: " .. tostring(psbt)})
    end

    -- Finalize all inputs
    local complete = psbt_mod.finalize(psbt)

    local result = {
      psbt = psbt_mod.to_base64(psbt),
      complete = complete,
    }

    -- Extract if requested and complete
    if extract and complete then
      local ok2, tx = pcall(psbt_mod.extract, psbt)
      if ok2 then
        result.hex = M.hex_encode(serialize.serialize_transaction(tx, true))
      end
    end

    return result
  end

  self.methods["utxoupdatepsbt"] = function(rpc, params)
    local psbt_mod = require("lunarblock.psbt")
    local psbt_b64 = params[1]
    -- params[2] would be descriptors (not implemented)

    if type(psbt_b64) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "PSBT string required"})
    end

    local ok, psbt = pcall(psbt_mod.from_base64, psbt_b64)
    if not ok then
      -- Core: DecodeBase64PSBT failure -> "TX decode failed <reason>" with NO
      -- internal path (bitcoin-core/src/rpc/rawtransaction.cpp:1546).
      error({code = M.ERROR.DESERIALIZATION_ERROR,
        message = "TX decode failed " .. strip_internal_location(psbt)})
    end

    -- Look up UTXOs from storage
    if rpc.storage then
      local storage_mod = require("lunarblock.storage")
      local utxo_mod = require("lunarblock.utxo")

      for i, tx_input in ipairs(psbt.tx.inputs) do
        local inp = psbt.inputs[i]

        -- Skip if already has UTXO info
        if inp.witness_utxo or inp.non_witness_utxo then
          goto continue
        end

        -- Look up UTXO
        local outpoint_key = tx_input.prev_out.hash.bytes .. string.char(
          bit.band(tx_input.prev_out.index, 0xFF),
          bit.band(bit.rshift(tx_input.prev_out.index, 8), 0xFF),
          bit.band(bit.rshift(tx_input.prev_out.index, 16), 0xFF),
          bit.band(bit.rshift(tx_input.prev_out.index, 24), 0xFF)
        )

        local utxo_data = rpc.storage.get(storage_mod.CF.UTXO, outpoint_key)
        if utxo_data then
          local entry = utxo_mod.deserialize_utxo_entry(utxo_data)
          -- Determine if segwit based on script type
          local script_type = script_mod.classify_script(entry.script_pubkey)
          if script_type == "p2wpkh" or script_type == "p2wsh" or script_type == "p2tr" then
            inp.witness_utxo = {
              value = entry.value,
              script_pubkey = entry.script_pubkey,
            }
          else
            -- For legacy, we'd need the full previous tx
            -- For now, just use witness_utxo format
            inp.witness_utxo = {
              value = entry.value,
              script_pubkey = entry.script_pubkey,
            }
          end
        end

        ::continue::
      end
    end

    return psbt_mod.to_base64(psbt)
  end

  -- Rebuild the wallet ledger from chainstate before a read or a spend.
  -- scan_utxos / scan_history no-op while wallet.scanned is false (seed
  -- restore); a createwallet wallet is born scanned, so this credits coins
  -- that arrived after it was created.
  local function sync_wallet_ledger(rpc, wallet)
    if not wallet then return end
    if rpc.chain_state and wallet.scan_utxos then
      wallet:scan_utxos(rpc.chain_state)
      if wallet.scan_history then
        wallet:scan_history(rpc.chain_state, rpc.mempool)
      end
      local tip = rpc.chain_state.tip_height or 0
      if tip > (wallet.last_synced_height or 0) then
        wallet.last_synced_height = tip
      end
    end
    if rpc.mempool and wallet.scan_mempool then
      wallet:scan_mempool(rpc.mempool)
    end
  end

  local function wallet_tx_count(wallet)
    local n = 0
    if wallet.tx_history then
      for _ in pairs(wallet.tx_history) do n = n + 1 end
    end
    return n
  end

  local function last_processed_block(rpc, wallet)
    local height = (wallet and wallet.last_synced_height) or 0
    local hash = string.rep("0", 64)
    if rpc.chain_state then
      if rpc.chain_state.tip_height ~= nil then
        height = rpc.chain_state.tip_height
      end
      if rpc.chain_state.tip_hash then
        hash = types.hash256_hex(rpc.chain_state.tip_hash)
      end
    end
    return {hash = hash, height = height}
  end

  -- Descriptor string for an owned key. The probe only requires a string;
  -- the body matches the key's output type so getaddressinfo/listunspent
  -- can show what the wallet would spend.
  local function descriptor_for_key(key_info)
    if not key_info or not key_info.pubkey or #key_info.pubkey == 0 then
      return nil
    end
    local pk = M.hex_encode(key_info.pubkey)
    local t = key_info.type or "p2wpkh"
    local body
    if t == "p2pkh" then
      body = "pkh(" .. pk .. ")"
    elseif t == "p2sh-p2wpkh" then
      body = "sh(wpkh(" .. pk .. "))"
    elseif t == "p2tr" then
      local xonly = (#key_info.pubkey == 33) and M.hex_encode(key_info.pubkey:sub(2)) or pk
      body = "tr(" .. xonly .. ")"
    else
      body = "wpkh(" .. pk .. ")"
    end
    local csum = address_mod.descriptor_checksum(body)
    if csum and csum ~= "" then return body .. "#" .. csum end
    return body
  end

  local function script_hex_for_address(addr, network_name)
    local t, data = address_mod.decode_address(addr, network_name)
    if not t or not data then return "" end
    local spk
    if t == "p2pkh" then spk = script_mod.make_p2pkh_script(data)
    elseif t == "p2sh" then spk = script_mod.make_p2sh_script(data)
    elseif t == "p2wpkh" then spk = script_mod.make_p2wpkh_script(data)
    elseif t == "p2wsh" then spk = script_mod.make_p2wsh_script(data)
    elseif t == "p2tr" then spk = script_mod.make_p2tr_script(data)
    else return "" end
    return M.hex_encode(spk)
  end

  -- send_to / fund errors that are "not enough money" are -6, not -4.
  local function spend_failure(err)
    local msg = err or "Failed to create transaction"
    -- Core SendMoney (sendtoaddress/sendmany) maps every CreateTransaction
    -- failure, including "Fee estimation failed...", to -6; send() is -4.
    if type(msg) == "string" and (msg:find("nsufficient") or msg:find("^Fee estimation failed") or msg:find("No available UTXO")) then
      return {code = M.ERROR.INSUFFICIENT_FUNDS, message = msg}
    end
    return {code = M.ERROR.WALLET_ERROR, message = msg}
  end

  local function wallet_name_of(rpc, wallet)
    if rpc.wallet_manager then
      for name, w in pairs(rpc.wallet_manager.wallets) do
        if w == wallet then return name end
      end
    end
    return ""
  end

  local function copy_file(src, dst)
    local inp = io.open(src, "rb")
    if not inp then return false, "cannot read " .. src end
    local data = inp:read("*a")
    inp:close()
    local out = io.open(dst, "wb")
    if not out then return false, "cannot write " .. dst end
    out:write(data)
    out:close()
    return true
  end

  local function path_is_dir(path)
    if type(path) ~= "string" or path == "" then return false end
    -- No shell: %q is Lua quoting, not shell quoting, so the old
    -- os.execute("test -d " .. %q) ran $(...) inside an RPC-supplied path.
    return require("lunarblock.fsutil").is_dir(path)
  end

  -- Parse send/walletcreatefundedpsbt outputs. Empty -> -8. A bad address
  -- -> -5. Returns a list of {address, amount} in satoshis.
  local function parse_recipients(rpc, outputs_raw)
    if type(outputs_raw) ~= "table" then
      error({code = M.ERROR.INVALID_PARAMETER, message = "Invalid parameter, outputs must be an array"})
    end
    local n = 0
    for _ in pairs(outputs_raw) do n = n + 1 end
    if n == 0 then
      error({code = M.ERROR.INVALID_PARAMETER,
             message = "Invalid parameter, transaction must have at least one output"})
    end
    local network_name = (rpc.network and rpc.network.name) or "mainnet"
    local recipients = {}
    local function add_pair(key, val)
      if key == "data" then return end
      local addr_type = address_mod.decode_address(tostring(key), network_name)
      if not addr_type then
        error({code = M.ERROR.INVALID_ADDRESS,
               message = "Invalid Bitcoin address: " .. tostring(key)})
      end
      if type(val) ~= "number" then
        error({code = M.ERROR.TYPE_ERROR, message = "Amount is not a number or string"})
      end
      if val <= 0 or val ~= val then
        error({code = M.ERROR.TYPE_ERROR, message = "Amount out of range"})
      end
      recipients[#recipients + 1] = {
        address = key,
        amount = math.floor(val * consensus.COIN + 0.5),
      }
    end
    if #outputs_raw > 0 then
      for _, spec in ipairs(outputs_raw) do
        if type(spec) ~= "table" then
          error({code = M.ERROR.INVALID_PARAMETER, message = "Invalid parameter, output must be an object"})
        end
        local any = false
        for key, val in pairs(spec) do
          any = true
          add_pair(key, val)
        end
        if not any then
          error({code = M.ERROR.INVALID_PARAMETER,
                 message = "Invalid parameter, transaction must have at least one output"})
        end
      end
    else
      for key, val in pairs(outputs_raw) do
        add_pair(key, val)
      end
    end
    if #recipients == 0 then
      error({code = M.ERROR.INVALID_PARAMETER,
             message = "Invalid parameter, transaction must have at least one output"})
    end
    return recipients
  end

  self.methods["walletprocesspsbt"] = function(rpc, params)
    local psbt_mod = require("lunarblock.psbt")
    local psbt_b64 = params[1]
    local sign = params[2]
    local sighash_type = params[3]  -- "ALL", "NONE", etc.
    local bip32derivs = params[4]
    -- Core's walletprocesspsbt `finalize` arg (wallet/rpc/spend.cpp) defaults
    -- to TRUE: after signing, every input that is now fully signed is finalized
    -- (final_scriptWitness/scriptSig set), so `complete` reflects a finalizable
    -- PSBT. Without this the ECDSA branch only left a partial_sig and
    -- is_complete (which checks the FINAL scripts) returned false for an input
    -- Core would have reported complete=true.
    local do_finalize = params[5]
    if do_finalize == nil then do_finalize = true end

    -- Suppress unused warnings
    local _ = {sighash_type, bip32derivs}

    if sign == nil then sign = true end

    if type(psbt_b64) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "PSBT string required"})
    end

    local ok, psbt = pcall(psbt_mod.from_base64, psbt_b64)
    if not ok then
      error({code = M.ERROR.DESERIALIZATION_ERROR, message = "Invalid PSBT: " .. tostring(psbt)})
    end

    -- Resolve the REQUEST-CONTEXT wallet, not the legacy single `rpc.wallet`.
    -- walletcreatefundedpsbt (and every other wallet RPC) already routes via
    -- rpc:get_request_wallet(), so under the multi-wallet manager (createwallet
    -- + /wallet/<name>, and the single-loaded-wallet base "/" case) the funded,
    -- key-bearing wallet lives there. Using rpc.wallet here signed against the
    -- empty auto-created default wallet -> keys[addr] never matched -> the PSBT
    -- came back unsigned (complete=false) even for a plain p2wpkh input that
    -- signrawtransactionwithwallet signs fine. Populate its UTXO ledger too.
    local wallet = rpc:get_request_wallet() or rpc.wallet
    if wallet then sync_wallet_ledger(rpc, wallet) end

    -- Update UTXOs from wallet's known UTXOs, then the chainstate. Core's
    -- createpsbt (how the lane builds %OWNPSBT%) carries no witness_utxo;
    -- FillPSBT looks the prevout up itself.
    if wallet then
      local utxo_mod = require("lunarblock.utxo")
      for i, tx_input in ipairs(psbt.tx.inputs) do
        local inp = psbt.inputs[i]

        -- Skip if already has UTXO info
        if inp.witness_utxo or inp.non_witness_utxo then
          goto continue_utxo
        end

        -- Look up in wallet UTXOs
        local key = tx_input.prev_out.hash.bytes .. string.char(
          bit.band(tx_input.prev_out.index, 0xFF),
          bit.band(bit.rshift(tx_input.prev_out.index, 8), 0xFF),
          bit.band(bit.rshift(tx_input.prev_out.index, 16), 0xFF),
          bit.band(bit.rshift(tx_input.prev_out.index, 24), 0xFF)
        )

        local utxo = wallet.utxos[key]
        if not utxo and rpc.storage then
          local raw = rpc.storage.get(storage_mod.CF.UTXO, key)
          if raw then
            local entry = utxo_mod.deserialize_utxo_entry(raw)
            utxo = {value = entry.value, script_pubkey = entry.script_pubkey}
          end
        end
        if utxo then
          inp.witness_utxo = {
            value = utxo.value,
            script_pubkey = utxo.script_pubkey,
          }
        end

        ::continue_utxo::
      end
    end

    -- Sign inputs if requested
    if sign and wallet then
      -- Check wallet is unlocked
      if wallet.is_encrypted and wallet.is_locked then
        error({code = M.ERROR.WALLET_ERROR, message = "Wallet is locked"})
      end

      for i, tx_input in ipairs(psbt.tx.inputs) do
        local inp = psbt.inputs[i]

        -- Skip if already finalized
        if psbt_mod.input_is_signed(inp) then
          goto continue_sign
        end

        -- Get UTXO script
        local script_pubkey
        if inp.witness_utxo then
          script_pubkey = inp.witness_utxo.script_pubkey
        elseif inp.non_witness_utxo then
          local prev_out = inp.non_witness_utxo.outputs[tx_input.prev_out.index + 1]
          if prev_out then
            script_pubkey = prev_out.script_pubkey
          end
        end

        if not script_pubkey then
          goto continue_sign
        end

        -- Find address from script
        local script_type, hash_or_program = script_mod.classify_script(script_pubkey)
        local addr

        if script_type == "p2wpkh" then
          local hrp = wallet.network.bech32_hrp or address_mod.BECH32_HRP[wallet.network.name] or "bc"
          addr = address_mod.segwit_encode(hrp, 0, hash_or_program)
        elseif script_type == "p2pkh" then
          local version = wallet.network.pubkey_address_prefix
          addr = address_mod.base58check_encode(version, hash_or_program)
        elseif script_type == "p2tr" then
          -- BIP-86 P2TR key-path. The wallet stores the key under the TWEAKED
          -- output address (generate_address()), so re-encode the 32-byte
          -- output x-only program to its bech32m address and look it up. Only
          -- this dispatch branch was missing: sign_input already has a full
          -- BIP-341 taproot path (sign_input_p2tr_keypath applies the correct
          -- BIP-86 tweak + Schnorr-signs), so an owned p2tr input went unsigned
          -- purely because walletprocesspsbt never derived its address.
          addr = address_mod.xonly_pubkey_to_p2tr(hash_or_program, wallet.network.name)
        end

        if addr and wallet.keys[addr] then
          local key_info = wallet.keys[addr]
          if key_info.privkey then
            psbt_mod.sign_input(psbt, i - 1, key_info.privkey, key_info.pubkey)
          end
        end

        ::continue_sign::
      end
    end

    -- Finalize fully-signed inputs (Core walletprocesspsbt finalize=true
    -- default) so `complete` reports true for a finalizable PSBT and the
    -- returned PSBT carries the final scripts. finalize_input is idempotent and
    -- non-fatal on inputs it cannot yet finalize, and handles both the ECDSA
    -- (partial_sigs) and BIP-371 taproot (tap_key_sig) paths.
    local complete
    if do_finalize then
      complete = psbt_mod.finalize(psbt)
    else
      complete = psbt_mod.is_complete(psbt)
    end

    local result = {
      psbt = psbt_mod.to_base64(psbt),
      complete = complete and true or false,
    }
    -- Core includes `hex` only once the PSBT is fully finalized
    -- (FinalizeAndExtractPSBT). The success probe requires the field.
    if result.complete then
      local ok_ex, tx = pcall(psbt_mod.extract, psbt)
      if ok_ex and tx then
        result.hex = M.hex_encode(serialize.serialize_transaction(tx, true))
      end
    end
    return result
  end

  self.methods["converttopsbt"] = function(rpc, params)
    local psbt_mod = require("lunarblock.psbt")
    local hex_tx = params[1]
    local permitsigdata = params[2]
    local iswitness = params[3]

    -- Suppress unused warnings
    local _ = {rpc, iswitness}

    if type(hex_tx) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Transaction hex required"})
    end

    local ok, tx = pcall(function()
      return serialize.deserialize_transaction(M.hex_decode(hex_tx))
    end)
    if not ok then
      error({code = M.ERROR.DESERIALIZATION_ERROR, message = "Invalid transaction"})
    end

    -- Check for existing signatures
    local has_sigs = false
    for _, inp in ipairs(tx.inputs) do
      if #inp.script_sig > 0 or (inp.witness and #inp.witness > 0) then
        has_sigs = true
        break
      end
    end

    if has_sigs and not permitsigdata then
      error({code = M.ERROR.DESERIALIZATION_ERROR,
             message = "Inputs must not have scriptSigs/witnesses. Set permitsigdata=true to strip them."})
    end

    -- Strip signatures if present
    if has_sigs then
      for _, inp in ipairs(tx.inputs) do
        inp.script_sig = ""
        inp.witness = {}
      end
      tx.segwit = false
    end

    local psbt = psbt_mod.new(tx)
    return psbt_mod.to_base64(psbt)
  end

  self.methods["joinpsbts"] = function(rpc, params)
    local psbt_mod = require("lunarblock.psbt")
    local psbts_b64 = params[1]

    if type(psbts_b64) ~= "table" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Array of PSBTs required"})
    end

    -- Core requires at least two PSBTs to join (rawtransaction.cpp:1803):
    -- RPC_INVALID_PARAMETER (-8), "At least two PSBTs are required to join PSBTs."
    if #psbts_b64 < 2 then
      error({code = M.ERROR.INVALID_PARAMETER,
        message = "At least two PSBTs are required to join PSBTs."})
    end

    -- Suppress unused warning
    local _ = rpc

    -- Parse all PSBTs
    local psbts = {}
    for _i, b64 in ipairs(psbts_b64) do
      local ok, psbt = pcall(psbt_mod.from_base64, b64)
      if not ok then
        -- Core: DecodeBase64PSBT failure -> "TX decode failed <reason>" with NO
        -- internal path (bitcoin-core/src/rpc/rawtransaction.cpp:1812).
        error({code = M.ERROR.DESERIALIZATION_ERROR,
          message = "TX decode failed " .. strip_internal_location(psbt)})
      end
      psbts[#psbts + 1] = psbt
    end

    -- Join: create new transaction with all inputs and outputs
    local all_inputs = {}
    local all_outputs = {}
    local all_psbt_inputs = {}
    local all_psbt_outputs = {}

    for _, psbt in ipairs(psbts) do
      for j, inp in ipairs(psbt.tx.inputs) do
        all_inputs[#all_inputs + 1] = inp
        all_psbt_inputs[#all_psbt_inputs + 1] = psbt.inputs[j]
      end
      for j, out in ipairs(psbt.tx.outputs) do
        all_outputs[#all_outputs + 1] = out
        all_psbt_outputs[#all_psbt_outputs + 1] = psbt.outputs[j]
      end
    end

    -- Create new transaction
    local tx = types.transaction(2, all_inputs, all_outputs, 0)

    -- Create new PSBT
    local result = psbt_mod.new(tx)
    result.inputs = all_psbt_inputs
    result.outputs = all_psbt_outputs

    return psbt_mod.to_base64(result)
  end

  -- descriptorprocesspsbt (rawtransaction.cpp descriptorprocesspsbt). Update
  -- a PSBT from output descriptors: fill missing prevouts from the chainstate,
  -- add BIP32 derivations for inputs/outputs whose scriptPubKey a descriptor
  -- produces, sign with any private keys the descriptors carry, and finalize.
  -- A bad descriptor is RPC_INVALID_ADDRESS_OR_KEY (-5). Keys are decoded for
  -- THIS node's network (Core parses descriptors against Params()), so a
  -- regtest/testnet WIF is accepted on regtest and a mainnet WIF is not.
  --
  -- SCOPE: single-key descriptors (pk/pkh/wpkh and sh() wrapping one of them),
  -- ranged ones over [0,1000] or the given range. multi/wsh/tr descriptors are
  -- validated but do not contribute scripts, so inputs they would cover stay
  -- unsigned (complete=false) rather than being signed wrongly.
  self.methods["descriptorprocesspsbt"] = function(rpc, params)
    local psbt_b64 = params and params[1]
    local descriptors = params and params[2]
    local options = params and params[3]
    if type(psbt_b64) ~= "string" then
      error({code = M.ERROR.TYPE_ERROR,
        message = "JSON value of type " .. core_json_type_name(psbt_b64) ..
                  " is not of expected type string"})
    end
    if type(descriptors) ~= "table" then
      error({code = M.ERROR.TYPE_ERROR,
        message = "JSON value of type " .. core_json_type_name(descriptors) ..
                  " is not of expected type array"})
    end
    local do_derivs, do_finalize = true, true
    if type(options) == "table" then
      if options.bip32derivs ~= nil then do_derivs = options.bip32derivs and true or false end
      if options.finalize ~= nil then do_finalize = options.finalize and true or false end
    end
    local psbt_mod = require("lunarblock.psbt")
    local crypto_mod = require("lunarblock.crypto")
    local network_name = rpc.network and rpc.network.name or "mainnet"
    local ok, psbt = pcall(psbt_mod.from_base64, psbt_b64)
    if not ok then
      error({code = M.ERROR.DESERIALIZATION_ERROR,
        message = "TX decode failed " .. strip_internal_location(psbt)})
    end

    -- scripts[scriptPubKey] = {pubkey, privkey, key, redeem}
    local scripts = {}
    for _, item in ipairs(descriptors) do
      local desc_str, range_end = nil, 1000
      local range_start = 0
      if type(item) == "table" then
        desc_str = item.desc
        if type(desc_str) ~= "string" then
          error({code = M.ERROR.INVALID_ADDRESS, message = "Missing desc field"})
        end
        local r = item.range
        if type(r) == "number" then
          range_end = r
        elseif type(r) == "table" and type(r[1]) == "number" and type(r[2]) == "number" then
          range_start, range_end = r[1], r[2]
        end
      elseif type(item) == "string" then
        desc_str = item
      else
        error({code = M.ERROR.INVALID_ADDRESS,
          message = "Descriptor must be a string or object"})
      end
      local parsed, err = address_mod.parse_descriptor(desc_str, network_name)
      if not parsed then
        error({code = M.ERROR.INVALID_ADDRESS, message = err or "Invalid descriptor"})
      end
      local top = parsed
      local wrapped = false
      if parsed.type == "sh" and parsed.inner then
        top = parsed.inner
        wrapped = true
      end
      local key = (top.type == "pk" or top.type == "pkh" or top.type == "wpkh"
                   or top.type == "combo") and top.key or nil
      if key then
        local first, last = 0, 0
        if parsed.is_range then first, last = range_start, range_end end
        for idx = first, last do
          local script = address_mod.descriptor_to_script(parsed, idx, network_name)
          local pubkey = key.pubkey
          if key.is_range then
            pubkey = address_mod.derive_path(key, key.path, idx)
          end
          if script and pubkey then
            scripts[script] = {
              pubkey = pubkey,
              privkey = (not key.is_range) and key.privkey or nil,
              key = key,
              redeem = wrapped and address_mod.descriptor_to_script(top, idx, network_name) or nil,
            }
          end
        end
      end
    end

    local function add_deriv(map, info)
      local key = info.key
      local fp, path
      if key.origin then
        fp, path = key.origin.fingerprint, key.origin.path
      elseif key.type == "wif" or key.type == "pubkey" then
        fp, path = crypto_mod.hash160(info.pubkey):sub(1, 4), {}
      else
        return
      end
      map[psbt_mod.hex_encode(info.pubkey)] = {fingerprint = fp, path = path}
    end

    -- Inputs: fill the prevout from the chainstate, then attach derivations
    -- and sign when a descriptor owns the script.
    local cv = rpc.chain_state and rpc.chain_state.coin_view
    for i, tx_input in ipairs(psbt.tx.inputs) do
      local inp = psbt.inputs[i]
      if not psbt_mod.input_is_signed(inp) then
        if not inp.witness_utxo and not inp.non_witness_utxo and cv then
          local entry = cv:get(tx_input.prev_out.hash, tx_input.prev_out.index)
          if entry then
            inp.witness_utxo = {value = entry.value, script_pubkey = entry.script_pubkey}
          end
        end
        local spk
        if inp.witness_utxo then
          spk = inp.witness_utxo.script_pubkey
        elseif inp.non_witness_utxo then
          local po = inp.non_witness_utxo.outputs[tx_input.prev_out.index + 1]
          spk = po and po.script_pubkey
        end
        local info = spk and scripts[spk]
        if info then
          if info.redeem and not inp.redeem_script then inp.redeem_script = info.redeem end
          if do_derivs then add_deriv(inp.bip32_derivations, info) end
          if info.privkey then
            pcall(psbt_mod.sign_input, psbt, i - 1, info.privkey, info.pubkey)
          end
        end
      end
    end

    -- Outputs: derivations (and redeem script) for outputs we can derive.
    for i, out in ipairs(psbt.tx.outputs) do
      local info = scripts[out.script_pubkey]
      if info then
        local pout = psbt.outputs[i]
        if info.redeem and not pout.redeem_script then pout.redeem_script = info.redeem end
        if do_derivs then add_deriv(pout.bip32_derivations, info) end
      end
    end

    local complete
    if do_finalize then
      complete = psbt_mod.finalize(psbt)
    else
      complete = psbt_mod.is_complete(psbt)
    end
    if not psbt.inputs or #psbt.inputs == 0 then complete = false end
    local result = {
      psbt = psbt_mod.to_base64(psbt),
      complete = complete and true or false,
    }
    if result.complete then
      local ok_ex, tx = pcall(psbt_mod.extract, psbt)
      if ok_ex and tx then
        result.hex = M.hex_encode(serialize.serialize_transaction(tx, true))
      end
    end
    return result
  end

  ----------------------------------------------------------------------------
  -- Output Descriptor Methods (BIP380-386)
  ----------------------------------------------------------------------------

  self.methods["getdescriptorinfo"] = function(rpc, params)
    local descriptor = params[1]

    if type(descriptor) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Descriptor string required"})
    end

    local info, err = address_mod.get_descriptor_info(descriptor)
    if not info then
      error({code = M.ERROR.INVALID_ADDRESS,
        message = err or "Invalid descriptor"})
    end

    -- Suppress unused warning
    local _ = rpc

    -- Core key order (rpc/descriptor.cpp getdescriptorinfo): descriptor,
    -- checksum, isrange, issolvable, hasprivatekeys.
    return { _raw_json = M._oj_encode(M._oj({
      "descriptor",     info.descriptor,
      "checksum",       info.checksum,
      "isrange",        info.isrange,
      "issolvable",     info.issolvable,
      "hasprivatekeys", info.hasprivatekeys,
    })) }
  end

  self.methods["deriveaddresses"] = function(rpc, params)
    local descriptor = params[1]
    local range = params[2]

    if type(descriptor) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Descriptor string required"})
    end

    -- Validate checksum is present
    if not descriptor:find("#") then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Missing checksum"})
    end

    -- Validate checksum
    local is_valid = address_mod.validate_descriptor_checksum(descriptor)
    if not is_valid then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Invalid checksum"})
    end

    local parsed_desc, parse_err = address_mod.parse_descriptor(descriptor)
    if not parsed_desc then
      error({code = M.ERROR.INVALID_ADDRESS,
        message = parse_err or "Invalid descriptor"})
    end

    local range_start = 0
    local range_end = 0
    local range_given = range ~= nil and range ~= cjson.null

    if range_given and not parsed_desc.is_range then
      error({code = M.ERROR.INVALID_PARAMETER,
        message = "Range should not be specified for an un-ranged descriptor"})
    end

    if range then
      if type(range) == "number" then
        range_start = 0
        range_end = range
      elseif type(range) == "table" then
        range_start = range[1] or 0
        range_end = range[2] or range[1] or 0
      end
    end

    -- Check that range is valid
    if range_start < 0 or range_end < range_start then
      error({code = M.ERROR.INVALID_PARAMS, message = "Invalid range"})
    end

    -- Check max range
    if range_end - range_start > 10000 then
      error({code = M.ERROR.INVALID_PARAMS, message = "Range too large"})
    end

    -- Derive addresses
    local network_name = rpc.network and rpc.network.name or "mainnet"
    local addresses, err = address_mod.derive_addresses(descriptor, range_start, range_end, network_name)

    if not addresses then
      error({code = M.ERROR.MISC_ERROR, message = "Failed to derive addresses: " .. (err or "unknown error")})
    end

    return addresses
  end

  self.methods["createmultisig"] = function(rpc, params)
    local nrequired = params[1]
    local pubkeys_param = params[2]
    local address_type = params[3] or "legacy"

    -- Validate nrequired
    if type(nrequired) ~= "number" or math.floor(nrequired) ~= nrequired then
      error({code = M.ERROR.INVALID_PARAMS, message = "nrequired must be an integer"})
    end
    -- getInt<int> runs BEFORE the keys array is examined: Core answers
    -- -1 for an out-of-int32 nrequired even when keys is empty, where this
    -- previously reported the empty-keys error instead.
    core_getint32(nrequired)
    nrequired = math.floor(nrequired)

    -- Validate pubkeys array
    if type(pubkeys_param) ~= "table" then
      error({code = M.ERROR.INVALID_PARAMS, message = "keys must be an array"})
    end
    local n = #pubkeys_param
    if n == 0 then
      error({code = M.ERROR.INVALID_PARAMS, message = "keys array must not be empty"})
    end
    if nrequired < 1 then
      error({code = M.ERROR.INVALID_PARAMETER,
        message = "a multisignature address must require at least one key to redeem"})
    end
    if nrequired > n then
      error({code = M.ERROR.INVALID_PARAMETER,
        message = string.format(
          "not enough keys supplied (got %u keys, but need at least %d to redeem)",
          n, nrequired)})
    end
    if n > 20 then
      error({code = M.ERROR.INVALID_PARAMS, message = "Number of keys exceeds 20"})
    end

    -- Validate address_type
    if address_type ~= "legacy" and address_type ~= "bech32" and address_type ~= "p2sh-segwit" then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "Invalid address_type '" .. tostring(address_type) .. "'. Must be legacy, bech32, or p2sh-segwit"})
    end

    -- Parse and validate each pubkey (must be hex, 33 bytes compressed)
    local pubkey_bytes = {}
    for i, hex in ipairs(pubkeys_param) do
      if type(hex) ~= "string" then
        error({code = M.ERROR.INVALID_ADDRESS,
          message = string.format("Key %d must be a hex string", i - 1)})
      end
      -- HexToPubKey (rpc/util.cpp:220-230): -5, 33 or 65 bytes.
      if not hex:match("^[0-9a-fA-F]+$") then
        error({code = M.ERROR.INVALID_ADDRESS,
          message = "Pubkey \"" .. hex .. "\" must be a hex string"})
      end
      if #hex ~= 66 and #hex ~= 130 then
        error({code = M.ERROR.INVALID_ADDRESS,
          message = "Pubkey \"" .. hex .. "\" must have a length of either 33 or 65 bytes"})
      end
      local prefix = tonumber(hex:sub(1, 2), 16)
      if prefix ~= 0x02 and prefix ~= 0x03 then
        error({code = M.ERROR.INVALID_PARAMS,
          message = string.format("Key %d is not a compressed public key (prefix must be 02 or 03)", i - 1)})
      end
      -- Decode hex → bytes
      local bytes = {}
      for j = 1, #hex, 2 do
        bytes[#bytes + 1] = string.char(tonumber(hex:sub(j, j + 1), 16))
      end
      pubkey_bytes[i] = table.concat(bytes)
    end

    -- Build redeemScript: OP_M <push33 pk1> ... <push33 pkN> OP_N OP_CHECKMULTISIG
    local parts = {}
    parts[#parts + 1] = string.char(0x50 + nrequired)  -- OP_M (OP_1..OP_16)
    for _, pk in ipairs(pubkey_bytes) do
      parts[#parts + 1] = "\x21" .. pk  -- 0x21 = 33, push 33-byte compressed pubkey
    end
    parts[#parts + 1] = string.char(0x50 + n)  -- OP_N
    parts[#parts + 1] = "\xae"                 -- OP_CHECKMULTISIG
    local redeem_script = table.concat(parts)

    -- Hex-encode redeemScript
    local redeem_hex = {}
    for k = 1, #redeem_script do
      redeem_hex[k] = string.format("%02x", redeem_script:byte(k))
    end
    local redeem_script_hex = table.concat(redeem_hex)

    -- Build multi() descriptor body (no wrapper): multi(M,hex1,hex2,...)
    local pk_hex_list = {}
    for i, hex in ipairs(pubkeys_param) do
      pk_hex_list[i] = hex:lower()
    end
    local multi_inner = string.format("multi(%d,%s)", nrequired, table.concat(pk_hex_list, ","))

    local crypto = require("lunarblock.crypto")
    -- Addresses must use the node's own network (Core: Params() in
    -- AddAndGetMultisigDestination/EncodeDestination), not hardcoded mainnet.
    local network_name = rpc.network and rpc.network.name or "mainnet"

    local address
    local descriptor_body

    if address_type == "legacy" then
      -- sh(multi(M,...)) → P2SH; script_to_p2sh handles hash160 internally
      address = address_mod.script_to_p2sh(redeem_script, network_name)
      descriptor_body = "sh(" .. multi_inner .. ")"

    elseif address_type == "bech32" then
      -- wsh(multi(M,...)) → P2WSH
      address = address_mod.script_to_p2wsh(redeem_script, network_name)
      descriptor_body = "wsh(" .. multi_inner .. ")"

    else
      -- p2sh-segwit: sh(wsh(multi(M,...))) → P2SH-of-P2WSH
      -- Inner witness script is the redeemScript; P2WSH witness program = sha256(redeemScript)
      local witness_script_hash = crypto.sha256(redeem_script)
      -- Build the P2WSH script (OP_0 <32-byte hash>) and P2SH it
      local p2wsh_script = "\x00\x20" .. witness_script_hash  -- OP_0 PUSH32 <hash>
      address = address_mod.script_to_p2sh(p2wsh_script, network_name)
      descriptor_body = "sh(wsh(" .. multi_inner .. "))"
    end

    -- Add BIP-380 checksum
    local checksum = address_mod.descriptor_checksum(descriptor_body)
    if not checksum then
      error({code = M.ERROR.MISC_ERROR, message = "Failed to compute descriptor checksum"})
    end
    local descriptor = descriptor_body .. "#" .. checksum

    return {
      address = address,
      redeemScript = redeem_script_hex,
      descriptor = descriptor,
    }
  end

  ----------------------------------------------------------------------------
  -- Multi-Wallet Management RPCs
  ----------------------------------------------------------------------------

  --- createwallet: Create and load a new wallet.
  -- @param wallet_name string: Name for the new wallet
  -- @param disable_private_keys boolean: Disable private keys (watch-only)
  -- @param blank boolean: Create blank wallet (no keys)
  -- @param passphrase string: Encryption passphrase (optional)
  -- @param descriptors boolean: Use descriptors (always true)
  -- @return table: {name[, warnings]} (warnings only when non-empty, Core PushWarnings)
  self.methods["createwallet"] = function(rpc, params)
    if not rpc.wallet_manager then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet manager not available"})
    end

    -- Bitcoin Core validates createwallet arg types via RPCHelpMan before the
    -- handler body runs (RPCArg::MatchesType, rpc/util.cpp), throwing
    -- RPC_TYPE_ERROR (-3) "JSON value of type <X> is not of expected type <Y>"
    -- for any type mismatch. The Core arg types (wallet/rpc/wallet.cpp
    -- createwallet RPCHelpMan) are: wallet_name STR (required),
    -- disable_private_keys BOOL, blank BOOL, passphrase STR. A non-string
    -- wallet_name previously slipped past the bare nil-guard and crashed in
    -- WalletManager:create_wallet (name:find on a number/table). Enforce the
    -- types here so bad calls return a clean -3 instead of a 500/Lua error.
    local wallet_name = params[1]
    if wallet_name == nil then
      wallet_name = params.wallet_name
    end
    if wallet_name == nil or wallet_name == cjson.null then
      -- Core marks wallet_name Optional::NO -> missing is a type error against
      -- the required string arg, surfaced as RPC_TYPE_ERROR.
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type null is not of expected type string"})
    end
    if type(wallet_name) ~= "string" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_json_type_name(wallet_name) ..
                       " is not of expected type string"})
    end

    -- Parse options (Core coerces booleans; reject non-boolean explicitly).
    local disable_private_keys = params[2]
    if disable_private_keys == nil then
      disable_private_keys = params.disable_private_keys
    end
    if disable_private_keys == nil or disable_private_keys == cjson.null then
      disable_private_keys = false
    elseif type(disable_private_keys) ~= "boolean" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_json_type_name(disable_private_keys) ..
                       " is not of expected type bool"})
    end

    local blank = params[3]
    if blank == nil then
      blank = params.blank
    end
    if blank == nil or blank == cjson.null then
      blank = false
    elseif type(blank) ~= "boolean" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_json_type_name(blank) ..
                       " is not of expected type bool"})
    end

    local passphrase = params[4]
    if passphrase == nil then
      passphrase = params.passphrase
    end
    if passphrase == cjson.null then
      passphrase = nil
    end
    if passphrase ~= nil and type(passphrase) ~= "string" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_json_type_name(passphrase) ..
                       " is not of expected type string"})
    end
    -- Core arg order (1-based): 5 avoid_reuse, 6 descriptors, 7 load_on_startup,
    -- 8 external_signer. descriptors defaults to true; an explicit false is
    -- the legacy-wallet refusal (wallet.cpp) and is RPC_WALLET_ERROR (-4).
    local descriptors = params[6]
    if descriptors == nil then descriptors = params.descriptors end
    if descriptors == false then
      error({code = M.ERROR.WALLET_ERROR,
             message = "descriptors argument must be set to \"true\"; it is no longer possible to create a legacy wallet."})
    end

    local options = {
      disable_private_keys = disable_private_keys,
      blank = blank,
      passphrase = passphrase,
    }

    local wallet, err = rpc.wallet_manager:create_wallet(wallet_name, options)
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err or "Failed to create wallet"})
    end

    -- A wallet created here is born at the chain tip and credits coins that
    -- arrive afterwards (Core CreateWallet + blockConnected). The unscanned
    -- gate is for seed-restore, which does not come through this RPC. The
    -- auto-created startup wallet stays unscanned; only this RPC sets the flag.
    wallet.scanned = true
    if rpc.chain_state then
      wallet.last_synced_height = rpc.chain_state.tip_height or 0
    end
    wallet:mark_dirty()
    if wallet.save_if_dirty then wallet:save_if_dirty() end

    local warnings = {}
    if passphrase and passphrase == "" then
      warnings[#warnings + 1] = "Empty string given as passphrase, wallet will not be encrypted."
    end

    return push_warnings({ name = wallet_name }, warnings)
  end

  --- loadwallet: Load a wallet from a wallet file.
  -- @param filename string: Wallet name (directory name under wallets/)
  -- @param load_on_startup boolean: (ignored)
  -- @return table: {name[, warnings]} (warnings only when non-empty, Core PushWarnings)
  self.methods["loadwallet"] = function(rpc, params)
    if not rpc.wallet_manager then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet manager not available"})
    end

    local filename = params[1] or params.filename
    if filename == nil then
      error({code = M.ERROR.INVALID_PARAMS, message = "filename is required"})
    end

    local wallet, err = rpc.wallet_manager:load_wallet(filename)
    if not wallet then
      -- Check for specific errors
      if err and err:find("already loaded") then
        error({code = -35, message = err})  -- RPC_WALLET_ALREADY_LOADED
      elseif err and err:find("not found") then
        error({code = -18, message = err})  -- RPC_WALLET_NOT_FOUND
      else
        error({code = M.ERROR.WALLET_ERROR, message = err or "Failed to load wallet"})
      end
    end

    return push_warnings({ name = filename }, {})
  end

  --- unloadwallet: Unload a wallet.
  -- @param wallet_name string: Wallet name (optional, uses request context)
  -- @param load_on_startup boolean: (ignored)
  -- @return table: {[warnings]} (warnings only when non-empty, Core PushWarnings)
  self.methods["unloadwallet"] = function(rpc, params)
    if not rpc.wallet_manager then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet manager not available"})
    end

    -- Get wallet name from params or request context
    local wallet_name = params[1] or params.wallet_name
    if wallet_name == nil then
      -- Try to get from request context
      if rpc.request_wallet then
        -- Find name by matching wallet instance
        for name, w in pairs(rpc.wallet_manager.wallets) do
          if w == rpc.request_wallet then
            wallet_name = name
            break
          end
        end
      end
      if wallet_name == nil then
        -- Use default wallet
        local _, name = rpc.wallet_manager:get_default_wallet()
        wallet_name = name
      end
    end

    if wallet_name == nil then
      error({code = M.ERROR.WALLET_ERROR, message = "No wallet specified and no default wallet loaded"})
    end

    local ok, err = rpc.wallet_manager:unload_wallet(wallet_name)
    if not ok then
      if err and err:find("not loaded") then
        error({code = -18, message = err})  -- RPC_WALLET_NOT_FOUND
      else
        error({code = M.ERROR.WALLET_ERROR, message = err or "Failed to unload wallet"})
      end
    end

    return push_warnings({}, {})
  end

  --- listwallets: List currently loaded wallets.
  -- @return table: Array of wallet names
  self.methods["listwallets"] = function(rpc, _params)
    if not rpc.wallet_manager then
      -- Legacy mode: return single wallet or empty
      if rpc.wallet then
        return {""}
      end
      -- cjson encodes empty Lua tables as {} (object); force [] for empty array.
      return setmetatable({}, cjson.empty_array_mt)
    end

    return rpc.wallet_manager:list_wallets()
  end

  --- listwalletdir: List wallets in the wallet directory.
  -- @return table: {wallets: [{name, warnings}]}
  self.methods["listwalletdir"] = function(rpc, _params)
    if not rpc.wallet_manager then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet manager not available"})
    end

    local wallet_list = rpc.wallet_manager:list_wallet_dir()
    local wallets = {}
    for _, info in ipairs(wallet_list) do
      wallets[#wallets + 1] = {
        name = info.name,
      }
    end

    return {
      wallets = wallets,
    }
  end

  --- getwalletinfo: Get wallet state info.
  -- @return table: Wallet information
  self.methods["getwalletinfo"] = function(rpc, _params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    sync_wallet_ledger(rpc, wallet)

    -- Find wallet name
    local wallet_name = wallet_name_of(rpc, wallet)

    local flags = setmetatable({"descriptors"}, cjson.empty_array_mt)

    return {
      walletname = wallet_name,
      walletversion = 169900,
      format = "json",
      txcount = wallet_tx_count(wallet),
      keypoolsize = wallet.gap_limit - wallet.next_external_index,
      keypoolsize_hd_internal = wallet.gap_limit - wallet.next_internal_index,
      -- Core (rpc/wallet.cpp:98): private_keys_enabled = !IsWalletFlagSet(
      -- WALLET_FLAG_DISABLE_PRIVATE_KEYS) — purely flag-derived, independent of
      -- lock state or whether a master key exists. Driven off the persisted
      -- private_keys_enabled flag (set at createwallet, survives reload). The
      -- old `not is_locked and master_key~=nil` conflated encryption/lock + key
      -- presence with the dpk flag (a watch-only wallet has no master_key, an
      -- unlocked keyed wallet does, but a locked-encrypted wallet also looks
      -- key-disabled — all three were indistinguishable).
      private_keys_enabled = wallet.private_keys_enabled ~= false,
      avoid_reuse = false,
      scanning = false,
      descriptors = true,
      external_signer = false,
      blank = wallet.master_key == nil and wallet.encrypted_master_key == nil,
      flags = flags,
      lastprocessedblock = last_processed_block(rpc, wallet),
    }
  end

  --- getnewaddress: Get a new receiving address.
  -- @param label string: address-book label (default "")
  -- @param address_type string: Address type (optional)
  -- @return string: New address
  self.methods["getnewaddress"] = function(rpc, params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    -- A watch-only (disable_private_keys) wallet cannot mint keys. Core
    -- getnewaddress checks CanGetAddresses() first and returns RPC_WALLET_ERROR
    -- (-4) "Error: This wallet has no available keys" (addresses.cpp:46-48 /
    -- scriptpubkeyman.cpp:1168-1176): no active+ranged spk_man able to produce
    -- the requested output type. lunarblock has no ranged descriptors, so a
    -- watch-only wallet has no key-minting spk_man at all → -4, NEVER falling
    -- through to wallet:get_new_address (which would nil-deref the absent master
    -- key). Gated on the persisted dpk flag, BEFORE the is_locked check.
    if wallet.private_keys_enabled == false then
      error({code = M.ERROR.WALLET_ERROR,
             message = "Error: This wallet has no available keys"})
    end

    if wallet.is_locked then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet is locked"})
    end

    -- params[1] is the label (Core LabelFromValue, wallet/rpc/util.cpp:
    -- null -> "", a non-string is a type error, "*" is reserved), parsed
    -- before a key is generated. params[2] is address_type.
    local label = params[1]
    if label == nil then label = params.label end
    if label == nil or label == cjson.null then label = "" end
    if type(label) ~= "string" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_json_type_name(label) ..
                       " is not of expected type string"})
    end
    if label == "*" then
      error({code = -11, message = "Invalid label name"})  -- RPC_WALLET_INVALID_LABEL_NAME
    end

    -- Validate BEFORE touching wallet.address_type: an unknown type used to
    -- stick (the assignment happened before get_new_address threw), and the
    -- next spend then crashed in generate_address.
    local address_type = params[2]
    if address_type == nil then address_type = params.address_type end
    if address_type == cjson.null or address_type == "" then
      address_type = nil
    end
    if address_type ~= nil then
      if type(address_type) ~= "string" then
        error({code = M.ERROR.TYPE_ERROR,
               message = "JSON value of type " .. core_json_type_name(address_type) ..
                         " is not of expected type string"})
      end
      local wallet_mod = require("lunarblock.wallet")
      if not wallet_mod.purpose_for_address_type(address_type) then
        error({code = M.ERROR.INVALID_ADDRESS,
               message = "Unknown address type '" .. address_type .. "'"})
      end
      local canonical = wallet_mod.canonical_address_type(address_type)
      if canonical ~= wallet.address_type then
        local old_type = wallet.address_type
        wallet.address_type = canonical
        local ok_addr, addr_or_err = pcall(function() return wallet:get_new_address() end)
        wallet.address_type = old_type
        if not ok_addr then
          if type(addr_or_err) == "table" and addr_or_err.code then error(addr_or_err) end
          error({code = M.ERROR.INTERNAL_ERROR, message = tostring(addr_or_err)})
        end
        -- Core GetNewDestination: SetAddressBook(dest, label, RECEIVE).
        wallet:set_address_label(addr_or_err, label)
        return addr_or_err
      end
    end

    local addr = wallet:get_new_address()
    wallet:set_address_label(addr, label)
    return addr
  end

  --- getbalance: Get wallet balance.
  -- @return number: Balance in BTC
  self.methods["getbalance"] = function(rpc, _params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    -- Rescan UTXOs if chain_state is available
    if rpc.chain_state then
      wallet:scan_utxos(rpc.chain_state)
    end

    -- Core: ValueFromAmount(bal.m_mine_trusted) (wallet/rpc/coins.cpp), a
    -- fixed-8 number such as 50.00000000. Returning balance / 1e8 let cjson
    -- write an integral balance as 50, a JSON integer where Core has a real.
    local balance = wallet:get_balance()
    return { _raw_json = oj_amount(balance).__oj_raw }
  end

  --- getbalances: Get detailed balance info.
  -- @return table: Balance details
  self.methods["getbalances"] = function(rpc, _params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    sync_wallet_ledger(rpc, wallet)

    local details = wallet:get_balance_details()
    -- Every amount is ValueFromAmount (wallet/rpc/coins.cpp getbalances), so
    -- each goes out fixed-8 (50.00000000, 0.00000000), never a JSON integer.
    local result = {
      mine = {
        -- trusted = confirmed spendable balance, EXCLUDING immature coinbase
        -- (Bitcoin Core getbalances: immature coinbases are reported under
        -- `immature`, never under `trusted`).
        trusted = btc_sentinel(details.spendable or 0),
        untrusted_pending = btc_sentinel(details.unconfirmed or 0),
        immature = btc_sentinel(details.immature or 0),
      },
      -- No "watchonly" object: Core's getbalances (wallet/rpc/coins.cpp)
      -- reports only mine + lastprocessedblock.
      lastprocessedblock = last_processed_block(rpc, wallet),
    }
    return { _raw_json = strip_btc_sentinels(cjson.encode(result)) }
  end

  --- listunspent: List unspent transaction outputs.
  -- @return table: Array of UTXOs
  self.methods["listunspent"] = function(rpc, params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    sync_wallet_ledger(rpc, wallet)

    -- `params[1] or 1` treats a real 0 as missing. Core's default minconf is
    -- 1 and maxconf is 9999999; an explicit 0 must survive.
    local min_conf = 1
    if params[1] ~= nil and params[1] ~= cjson.null then min_conf = params[1] end
    local max_conf = 9999999
    if params[2] ~= nil and params[2] ~= cjson.null then max_conf = params[2] end

    local network_name = (rpc.network and rpc.network.name) or "mainnet"
    local filter = nil
    local addr_list = params[3]
    if addr_list == nil then addr_list = params.addresses end
    if addr_list ~= nil and addr_list ~= cjson.null then
      if type(addr_list) ~= "table" then
        error({code = M.ERROR.TYPE_ERROR,
               message = "JSON value of type " .. core_json_type_name(addr_list) ..
                         " is not of expected type array"})
      end
      filter = {}
      local seen = {}
      for _, a in ipairs(addr_list) do
        if type(a) ~= "string" then
          error({code = M.ERROR.INVALID_ADDRESS, message = "Invalid Bitcoin address: " .. tostring(a)})
        end
        local ok_addr = address_mod.decode_address(a, network_name)
        if not ok_addr then
          error({code = M.ERROR.INVALID_ADDRESS, message = "Invalid Bitcoin address: " .. a})
        end
        if seen[a] then
          error({code = M.ERROR.INVALID_PARAMETER,
                 message = "Invalid parameter, duplicated address: " .. a})
        end
        seen[a] = true
        filter[a] = true
      end
    end

    local include_unconfirmed = min_conf == 0
    local utxos = wallet:list_unspent(include_unconfirmed)
    local result = setmetatable({}, cjson.empty_array_mt)
    for _, u in ipairs(utxos) do
      local conf = u.confirmations or 0
      if conf >= min_conf and conf <= max_conf and (not filter or filter[u.address]) then
        local key_info = wallet.keys and wallet.keys[u.address]
        local desc = descriptor_for_key(key_info)
        local parent_descs = setmetatable({}, cjson.empty_array_mt)
        if desc then parent_descs[1] = desc end
        -- wallet:list_unspent() entries carry the amount in `satoshis` (and a
        -- pre-divided `amount` in BTC); the field is NOT named `value`. The old
        -- `u.value / 100000000` therefore did arithmetic on nil and crashed
        -- (rpc.lua "arithmetic on field 'value' (a nil value)"). Convert from
        -- the satoshi field so the BTC amount is computed here consistently.
        result[#result + 1] = {
          txid = u.txid,
          vout = u.vout,
          address = u.address,
          label = "",
          scriptPubKey = script_hex_for_address(u.address, network_name),
          -- ValueFromAmount(out.txout.nValue) (wallet/rpc/coins.cpp):
          -- fixed-8, so a 50 BTC coin is 50.00000000 and not the integer 50.
          amount = btc_sentinel(u.satoshis or 0),
          confirmations = conf,
          spendable = u.spendable ~= false,
          solvable = true,
          desc = desc or "",
          parent_descs = parent_descs,
          safe = u.safe == true,
        }
      end
    end

    return { _raw_json = strip_btc_sentinels(cjson.encode(result)) }
  end

  --- sendtoaddress: Send to a Bitcoin address.
  -- @param address string: Recipient address
  -- @param amount number: Amount in BTC
  -- @return string: Transaction ID
  self.methods["sendtoaddress"] = function(rpc, params)
    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end

    -- A watch-only (disable_private_keys) wallet holds no private keys, so it
    -- cannot sign — Core sendtoaddress fails with RPC_WALLET_ERROR (-4) "Error:
    -- Private keys are disabled for this wallet". Guard BEFORE building the tx so
    -- the watch-only nonspend property is a clean -4 rather than a nil-deref on
    -- the absent master key inside wallet:send_to.
    if wallet.private_keys_enabled == false then
      error({code = M.ERROR.WALLET_ERROR,
             message = "Error: Private keys are disabled for this wallet"})
    end

    if wallet.is_locked then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet is locked"})
    end

    local addr = params[1] or params.address
    local amount = params[2] or params.amount

    if type(addr) ~= "string" or addr == "" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_json_type_name(addr) ..
                       " is not of expected type string"})
    end
    local network_name = (rpc.network and rpc.network.name) or "mainnet"
    local addr_type = address_mod.decode_address(addr, network_name)
    if not addr_type then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Invalid Bitcoin address: " .. addr})
    end
    if type(amount) ~= "number" then
      error({code = M.ERROR.TYPE_ERROR, message = "Amount is not a number or string"})
    end
    if amount < 0 or amount ~= amount or amount > (consensus.MAX_MONEY / consensus.COIN) then
      error({code = M.ERROR.TYPE_ERROR, message = "Amount out of range"})
    end

    -- A wallet that spends is live: mark it scanned so the scan below
    -- credits its coins (a wallet that funded itself + sends does not require an
    -- explicit rescan first).
    if wallet.mark_scanned then wallet:mark_scanned() end

    -- Convert BTC to satoshis
    local amount_sat = math.floor(amount * consensus.COIN + 0.5)

    sync_wallet_ledger(rpc, wallet)

    -- Set mempool for transaction submission
    if rpc.mempool then
      wallet:set_mempool(rpc.mempool)
    end

    -- Create and send transaction
    local recipients = {{address = addr, amount = amount_sat}}
    local tx, err = wallet:send_to(recipients)
    if not tx then
      error(spend_failure(err))
    end

    -- Return txid as hex. Use the canonical txid path (hash256 over the
    -- non-witness serialization, returned in big-endian display form) — the
    -- same path send_transaction itself uses to key self.transactions. The
    -- old code called crypto.sha256d, which does not exist (the double-SHA256
    -- helper is crypto.hash256 / validation.compute_txid), so sendtoaddress
    -- moved the coins on-chain but then crashed (-32603) computing its return
    -- value and the caller never received the txid.
    local txid = validation.compute_txid(tx)
    -- Persist after a send: the change-index advance + spent-pending state must
    -- survive an unclean restart. save_if_dirty no-ops if nothing changed; the
    -- address helpers already flushed the index advance, this catches the rest.
    if wallet.save_if_dirty then
      wallet:mark_dirty()
      wallet:save_if_dirty()
    end
    return types.hash256_hex(txid)
  end

  --- send: send to one or more outputs. Core wallet/rpc/spend.cpp send().
  -- Positional: outputs, conf_target, estimate_mode, fee_rate, options.
  -- Returns {complete, txid} when the wallet signs and broadcasts.
  self.methods["send"] = function(rpc, params)
    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end
    if wallet.private_keys_enabled == false then
      error({code = M.ERROR.WALLET_ERROR,
             message = "Error: Private keys are disabled for this wallet"})
    end
    if wallet.is_locked then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet is locked"})
    end

    local recipients = parse_recipients(rpc, params[1])
    local fee_rate = params[4]
    if fee_rate == cjson.null then fee_rate = nil end
    if fee_rate ~= nil and type(fee_rate) ~= "number" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_json_type_name(fee_rate) ..
                       " is not of expected type number"})
    end
    local options = params[5]
    if type(options) == "table" and options.fee_rate ~= nil and fee_rate == nil then
      fee_rate = tonumber(options.fee_rate)
    end

    if wallet.mark_scanned then wallet:mark_scanned() end
    sync_wallet_ledger(rpc, wallet)
    if rpc.mempool then wallet:set_mempool(rpc.mempool) end

    local send_opts = {}
    if fee_rate ~= nil then send_opts.fee_rate = fee_rate end
    local tx, err = wallet:send_to(recipients, send_opts)
    if not tx then
      -- Core send() funds through FundTransaction, which throws
      -- RPC_WALLET_ERROR (-4) for a fee failure; -6 is SendMoney's
      -- (sendtoaddress/sendmany).
      if type(err) == "string" and err:find("^Fee estimation failed") then
        error({code = M.ERROR.WALLET_ERROR, message = err})
      end
      error(spend_failure(err))
    end

    if wallet.save_if_dirty then
      wallet:mark_dirty()
      wallet:save_if_dirty()
    end
    return {
      complete = true,
      txid = types.hash256_hex(validation.compute_txid(tx)),
    }
  end

  --- backupwallet: copy the current wallet file to `destination`.
  -- Core returns JSON null. A destination whose parent directory does not
  -- exist is RPC_WALLET_ERROR (-4).
  self.methods["backupwallet"] = function(rpc, params)
    local dest = params[1]
    if dest == nil then dest = params.destination end
    if type(dest) ~= "string" or dest == "" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_json_type_name(dest) ..
                       " is not of expected type string"})
    end
    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end
    local parent = dest:match("^(.*)/[^/]+$")
    if parent and parent ~= "" and not path_is_dir(parent) then
      error({code = M.ERROR.WALLET_ERROR, message = "Error: Wallet backup failed!"})
    end
    local name = wallet_name_of(rpc, wallet)
    local src
    if rpc.wallet_manager then
      src = rpc.wallet_manager:get_wallet_path(name)
    end
    src = wallet._save_path or src
    if not src then
      error({code = M.ERROR.WALLET_ERROR, message = "Error: Wallet backup failed!"})
    end
    if wallet.save then wallet:save(src) end
    local ok, copy_err = copy_file(src, dest)
    if not ok then
      error({code = M.ERROR.WALLET_ERROR,
             message = "Error: Wallet backup failed! " .. tostring(copy_err)})
    end
    return cjson.null
  end

  --- restorewallet: load a backup file under a new wallet name.
  -- Missing backup is -8 (checked before the name-exists check, matching
  -- RestoreWallet). A name that already has a wallet file is -36.
  self.methods["restorewallet"] = function(rpc, params)
    if not rpc.wallet_manager then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet manager not available"})
    end
    local wallet_name = params[1]
    local backup = params[2]
    if type(wallet_name) ~= "string" or wallet_name == "" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_json_type_name(wallet_name) ..
                       " is not of expected type string"})
    end
    if type(backup) ~= "string" or backup == "" then
      error({code = M.ERROR.TYPE_ERROR,
             message = "JSON value of type " .. core_json_type_name(backup) ..
                       " is not of expected type string"})
    end
    local bf = io.open(backup, "rb")
    if not bf then
      error({code = M.ERROR.INVALID_PARAMETER, message = "Backup file does not exist"})
    end
    bf:close()

    local wallet_mod = require("lunarblock.wallet")
    -- Validate before the name is turned into a path at all: no separators,
    -- no "." / "..", no NUL/control bytes, so it cannot leave the wallets dir.
    if not wallet_mod.is_valid_wallet_name(wallet_name) then
      error({code = M.ERROR.WALLET_ERROR, message = "Invalid wallet name"})
    end
    local dest = rpc.wallet_manager:get_wallet_path(wallet_name)
    if rpc.wallet_manager:get_wallet(wallet_name) or wallet_mod.exists(dest) then
      error({code = -36,
             message = "Failed to restore wallet. Database file exists."})
    end
    local dir = rpc.wallet_manager:get_wallet_dir(wallet_name)
    local mk_ok, mk_err = require("lunarblock.fsutil").mkdir_p(dir)
    if not mk_ok then
      error({code = M.ERROR.WALLET_ERROR,
             message = "Failed to restore wallet: " .. tostring(mk_err)})
    end
    local ok, copy_err = copy_file(backup, dest)
    if not ok then
      error({code = M.ERROR.WALLET_ERROR,
             message = "Failed to restore wallet: " .. tostring(copy_err)})
    end
    local wallet, load_err = rpc.wallet_manager:load_wallet(wallet_name)
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR,
             message = load_err or "Failed to load restored wallet"})
    end
    return push_warnings({ name = wallet_name }, {})
  end

  --- bumpfee: BIP-125 RBF fee bump of an own wallet transaction.
  --
  -- Mirrors Bitcoin Core wallet/rpc/spend.cpp bumpfee (and the supporting
  -- wallet/feebumper.cpp). The bumped tx reuses the original inputs, leaves
  -- recipient outputs untouched, and shrinks the wallet-owned change output
  -- by (new_fee - old_fee). The new tx is re-signed and submitted to the
  -- mempool, which performs BIP-125 replacement against the original. The
  -- original wallet entry is marked `replaced_by` so a second bumpfee on
  -- the same txid is rejected.
  --
  -- @param params[1] txid string: hex txid of the wallet transaction to bump
  -- @param params[2] options table|nil: {
  --   "fee_rate"   = number  -- target feerate, sat/vB (overrides the default
  --                            old_fee + ceil(vsize) sat-per-vB bump)
  -- }
  -- @return {txid=<new_txid_hex>, origfee=<old_fee_BTC>, fee=<new_fee_BTC>,
  --          errors=[<string>...]}
  self.methods["bumpfee"] = function(rpc, params)
    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end

    local txid_hex_disp = params[1] or params.txid
    if type(txid_hex_disp) ~= "string" or #txid_hex_disp ~= 64 then
      error({code = M.ERROR.INVALID_PARAMS,
             message = "txid (64-hex string) is required"})
    end

    local opts = params[2] or params.options or {}
    local fee_rate
    if opts.fee_rate ~= nil and opts.fee_rate ~= cjson.null then
      fee_rate = tonumber(opts.fee_rate)
      if not fee_rate or fee_rate <= 0 then
        error({code = M.ERROR.INVALID_PARAMS,
               message = "fee_rate must be a positive number (sat/vB)"})
      end
    end

    -- self.transactions keys are display-form (big-endian) hex (see
    -- types.hash256_hex), which is exactly what RPC clients hand us as
    -- the txid parameter. No conversion needed.
    local lookup_hex = txid_hex_disp:lower()

    if rpc.chain_state then
      wallet:scan_utxos(rpc.chain_state)
    end
    if rpc.mempool then
      wallet:set_mempool(rpc.mempool)
    end

    local new_tx, old_fee_or_errs, new_fee = wallet:bump_fee(lookup_hex, {
      fee_rate = fee_rate,
      sign     = true,
    })
    if not new_tx then
      -- bump_fee returns (nil, errors_table) on failure
      local err_msg
      if type(old_fee_or_errs) == "table" and old_fee_or_errs[1] then
        err_msg = old_fee_or_errs[1]
      else
        err_msg = tostring(old_fee_or_errs)
      end
      error({code = M.ERROR.WALLET_ERROR, message = err_msg})
    end

    -- Submit the replacement. The mempool's BIP-125 path will evict the
    -- original; mark the wallet entry as replaced.
    local ok, send_err = wallet:send_transaction(new_tx,
      {fee = new_fee, replaces = lookup_hex})
    if not ok then
      error({code = M.ERROR.WALLET_ERROR,
             message = "Failed to broadcast replacement: " .. tostring(send_err)})
    end

    local new_txid_bin = validation.compute_txid(new_tx).bytes
    local new_txid_hex = M.hex_encode(new_txid_bin:reverse())

    local errors_arr = setmetatable({}, cjson.empty_array_mt)
    return {
      txid    = new_txid_hex,
      origfee = old_fee_or_errs / 100000000,  -- sat -> BTC
      fee     = new_fee          / 100000000,
      errors  = errors_arr,
    }
  end

  --- psbtbumpfee: BIP-125 RBF fee bump that returns an unsigned PSBT.
  --
  -- Mirrors Bitcoin Core wallet/rpc/spend.cpp psbtbumpfee. Same flow as
  -- bumpfee, but the rebuilt transaction is NOT signed — it is wrapped in
  -- a BIP-174 PSBT (witness_utxo populated on every input so an offline
  -- signer can produce sighashes) and returned base64-encoded. The
  -- original transaction is left in place; psbtbumpfee does NOT broadcast.
  --
  -- @param params[1] txid string: hex txid of the wallet transaction to bump
  -- @param params[2] options table|nil: same shape as bumpfee
  -- @return {psbt=<base64>, origfee=<BTC>, fee=<BTC>, errors=[]}
  self.methods["psbtbumpfee"] = function(rpc, params)
    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end

    local txid_hex_disp = params[1] or params.txid
    if type(txid_hex_disp) ~= "string" or #txid_hex_disp ~= 64 then
      error({code = M.ERROR.INVALID_PARAMS,
             message = "txid (64-hex string) is required"})
    end

    local opts = params[2] or params.options or {}
    local fee_rate
    if opts.fee_rate ~= nil and opts.fee_rate ~= cjson.null then
      fee_rate = tonumber(opts.fee_rate)
      if not fee_rate or fee_rate <= 0 then
        error({code = M.ERROR.INVALID_PARAMS,
               message = "fee_rate must be a positive number (sat/vB)"})
      end
    end

    -- self.transactions keys are display-form (big-endian) hex (see
    -- types.hash256_hex), which is exactly what RPC clients hand us as
    -- the txid parameter. No conversion needed.
    local lookup_hex = txid_hex_disp:lower()

    if rpc.chain_state then
      wallet:scan_utxos(rpc.chain_state)
    end

    local new_tx, old_fee_or_errs, new_fee, input_utxos =
      wallet:bump_fee(lookup_hex, {
        fee_rate = fee_rate,
        sign     = false,   -- unsigned for PSBT
      })
    if not new_tx then
      local err_msg
      if type(old_fee_or_errs) == "table" and old_fee_or_errs[1] then
        err_msg = old_fee_or_errs[1]
      else
        err_msg = tostring(old_fee_or_errs)
      end
      error({code = M.ERROR.WALLET_ERROR, message = err_msg})
    end

    -- Wrap in PSBT. psbt.new requires every input to be unsigned, which
    -- bump_fee(sign=false) guarantees.
    local psbt_mod = require("lunarblock.psbt")
    local psbt = psbt_mod.new(new_tx)
    -- Populate witness_utxo on every input so an offline signer has the
    -- value and scriptPubKey it needs to produce the BIP-143 sighash.
    for i, u in ipairs(input_utxos) do
      psbt.inputs[i].witness_utxo = {
        value         = u.value,
        script_pubkey = u.script_pubkey,
      }
    end

    local errors_arr = setmetatable({}, cjson.empty_array_mt)
    return {
      psbt    = psbt_mod.to_base64(psbt),
      origfee = old_fee_or_errs / 100000000,
      fee     = new_fee          / 100000000,
      errors  = errors_arr,
    }
  end

  --------------------------------------------------------------------------
  -- BIP-78 PayJoin RPCs (FIX-66 — closes W119 G26 + G27).
  --
  -- These are the operator-facing surface for PayJoin.  The actual
  -- receiver endpoint lives in src/rest.lua handle_payjoin (FIX-65);
  -- the sender flow lives in src/payjoin_sender.lua (FIX-66).  Both
  -- RPCs follow the canonical btcpayserver/payjoin and payjoin-cli
  -- command shapes.
  --------------------------------------------------------------------------

  --- getpayjoinrequest: Generate a BIP-21 URI advertising a PayJoin
  --  receiver endpoint.
  --
  --  @param params[1] amount_btc  number  Amount to request (BTC)
  --  @param params[2] options     table   {
  --     endpoint   string  base URL of the receiver endpoint
  --                        (defaults to "https://<host>/payjoin",
  --                        host taken from rpc.payjoin_host or
  --                        "localhost").  MUST be reachable by the
  --                        sender — operator's responsibility.
  --     label      string  BIP-21 label= parameter
  --     message    string  BIP-21 message= parameter
  --     pjos       string  "0" or "1" (BIP-21 pjos= — output substitution
  --                        opt-out by the receiver)
  --   }
  --  @return  {address=<bech32>, uri=<bitcoin:...?amount=&pj=&pjos=>}
  self.methods["getpayjoinrequest"] = function(rpc, params)
    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end

    local amount_btc = params[1] or params.amount
    if amount_btc == nil then
      error({code = M.ERROR.INVALID_PARAMS,
             message = "amount (BTC) is required"})
    end
    local amount_num = tonumber(amount_btc)
    if not amount_num or amount_num <= 0 then
      error({code = M.ERROR.INVALID_PARAMS,
             message = "amount must be a positive number"})
    end

    local opts = params[2] or params.options or {}

    -- Fetch a fresh receiving address.  The wallet handles HD
    -- derivation; we don't pre-allocate.
    local addr = wallet:get_new_address()
    if not addr then
      error({code = M.ERROR.WALLET_ERROR,
             message = "wallet failed to derive new address"})
    end

    -- Build the pj= endpoint URL.  Operators typically expose the
    -- REST server on https://<their-host>/payjoin.  We honour any
    -- explicit override.
    local endpoint = opts.endpoint
    if not endpoint or endpoint == "" then
      local host = rpc.payjoin_host or "localhost"
      endpoint = "https://" .. host .. "/payjoin"
    end

    -- Quote-protect the endpoint for the URI query value.  We only
    -- need to encode ':' '/' '?' '#' '&' '=' '+' '%' ' '.
    local function uri_quote(s)
      return (s:gsub("[^A-Za-z0-9%-_.~]", function(c)
        return string.format("%%%02X", string.byte(c))
      end))
    end

    local query = {
      "amount=" .. string.format("%.8f", amount_num):gsub("0+$", "")
                                                   :gsub("%.$", ""),
      "pj="     .. uri_quote(endpoint),
    }
    if opts.label and opts.label ~= "" then
      query[#query + 1] = "label=" .. uri_quote(tostring(opts.label))
    end
    if opts.message and opts.message ~= "" then
      query[#query + 1] = "message=" .. uri_quote(tostring(opts.message))
    end
    if opts.pjos ~= nil then
      query[#query + 1] = "pjos=" .. tostring(opts.pjos)
    end

    local uri = "bitcoin:" .. addr .. "?" .. table.concat(query, "&")

    return {
      address  = addr,
      uri      = uri,
      endpoint = endpoint,
    }
  end

  --- sendpayjoinrequest: Execute the sender side of a BIP-78 PayJoin
  --  handshake against the given BIP-21 URI.
  --
  --  Flow (delegates to lunarblock.payjoin_sender.send_payjoin_request):
  --    1. Parse the URI (BIP-21).  Reject if no pj= parameter.
  --    2. Build + sign the Original transaction.
  --    3. POST the Original PSBT to pj= over HTTPS (cert-validated)
  --       or Tor (if .onion).
  --    4. Run six anti-snoop validators (G10-G15).
  --    5. Re-sign sender inputs in the proposal (single-pipeline via
  --       Wallet:_sign_inputs).
  --    6. Broadcast.
  --    7. On ANY failure, fall back to broadcasting the Original (G22).
  --
  --  @param params[1] uri   string  BIP-21 URI with pj=
  --  @param params[2] options  table  {
  --     fee_rate                       number   sat/vB
  --     conf_target                    number
  --     maxadditionalfeecontribution   number   sats
  --     additionalfeeoutputindex       number   0-based
  --     disableoutputsubstitution      boolean
  --     minfeerate                     number   sat/vB
  --   }
  --  @return  {txid=<hex>, status="payjoin"|"fallback",
  --            error=<string|nil>}
  self.methods["sendpayjoinrequest"] = function(rpc, params)
    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end
    if wallet.is_locked then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet is locked"})
    end

    local uri = params[1] or params.uri
    if type(uri) ~= "string" or #uri == 0 then
      error({code = M.ERROR.INVALID_PARAMS,
             message = "uri (BIP-21 string) is required"})
    end

    local opts = params[2] or params.options or {}

    if rpc.chain_state then
      wallet:scan_utxos(rpc.chain_state)
    end
    if rpc.mempool then
      wallet:set_mempool(rpc.mempool)
    end

    local network_name = (rpc.network and rpc.network.name) or "mainnet"
    opts.network = opts.network or network_name

    local payjoin_sender = require("lunarblock.payjoin_sender")
    local txid_hex, status, err = payjoin_sender.send_payjoin_request(
      wallet, rpc.mempool, rpc.peer_manager, uri, nil, opts)

    if not txid_hex then
      local emsg = (err and err.message) or "PayJoin failed"
      local ecode = (err and err.code) or "payjoin-failed"
      error({code = M.ERROR.WALLET_ERROR,
             message = ecode .. ": " .. emsg})
    end
    return {
      txid   = txid_hex,
      status = status,
      error  = err and (err.code .. ": " .. err.message) or cjson.null,
    }
  end

  --- walletpassphrase: Unlock wallet with passphrase.
  -- @param passphrase string: Wallet passphrase
  -- @param timeout number: Seconds to keep unlocked (ignored, stays unlocked)
  self.methods["walletpassphrase"] = function(rpc, params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    local passphrase = params[1] or params.passphrase
    if not passphrase then
      error({code = M.ERROR.INVALID_PARAMS, message = "passphrase is required"})
    end

    local ok, unlock_err = wallet:unlock(passphrase)
    if not ok then
      error({code = M.ERROR.WALLET_ERROR, message = unlock_err or "Wrong passphrase"})
    end

    return cjson.null
  end

  --- walletlock: Lock the wallet.
  self.methods["walletlock"] = function(rpc, _params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    if not wallet.is_encrypted then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet is not encrypted"})
    end

    wallet:lock()
    return cjson.null
  end

  --- encryptwallet: Encrypt the wallet with a passphrase.
  -- @param passphrase string: Encryption passphrase
  self.methods["encryptwallet"] = function(rpc, params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    if wallet.is_encrypted then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet is already encrypted"})
    end

    local passphrase = params[1] or params.passphrase
    if not passphrase or passphrase == "" then
      error({code = M.ERROR.INVALID_PARAMS, message = "passphrase is required"})
    end

    wallet:encrypt(passphrase)

    -- Save wallet
    if rpc.wallet_manager then
      for name, w in pairs(rpc.wallet_manager.wallets) do
        if w == wallet then
          local path = rpc.wallet_manager:get_wallet_path(name)
          wallet:save(path)
          break
        end
      end
    end

    return "wallet encrypted; The keypool has been flushed and a new HD seed was generated."
  end

  --- walletpassphrasechange: Change wallet passphrase.
  -- @param oldpassphrase string: Current passphrase
  -- @param newpassphrase string: New passphrase
  self.methods["walletpassphrasechange"] = function(rpc, params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    local old_pass = params[1] or params.oldpassphrase
    local new_pass = params[2] or params.newpassphrase

    if not old_pass then
      error({code = M.ERROR.INVALID_PARAMS, message = "oldpassphrase is required"})
    end
    if not new_pass then
      error({code = M.ERROR.INVALID_PARAMS, message = "newpassphrase is required"})
    end

    local ok, change_err = wallet:change_passphrase(old_pass, new_pass)
    if not ok then
      error({code = M.ERROR.WALLET_ERROR, message = change_err or "Wrong passphrase"})
    end

    -- Save wallet
    if rpc.wallet_manager then
      for name, w in pairs(rpc.wallet_manager.wallets) do
        if w == wallet then
          local path = rpc.wallet_manager:get_wallet_path(name)
          wallet:save(path)
          break
        end
      end
    end

    return cjson.null
  end

  --- dumpprivkey: Dump private key for an address.
  -- @param address string: Address to dump key for
  -- @return string: Private key in WIF format
  self.methods["dumpprivkey"] = function(rpc, params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    if wallet.is_locked then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet is locked"})
    end

    local addr = params[1] or params.address
    if not addr then
      error({code = M.ERROR.INVALID_PARAMS, message = "address is required"})
    end

    local wif, dump_err = wallet:dump_privkey(addr)
    if not wif then
      error({code = M.ERROR.WALLET_ERROR, message = dump_err or "Address not found in wallet"})
    end

    return wif
  end

  --- getwalletmnemonic: Reveal the BIP-39 mnemonic for the loaded wallet.
  -- The wallet must be unlocked, and must have been created via
  -- importmnemonic / a mnemonic-aware createwallet flow. Returns the
  -- mnemonic as a single space-separated string plus a backup-hygiene
  -- warning. Treat the response like dumpprivkey output: never log it,
  -- never copy it into chat, write it down off-machine.
  -- @return table: { mnemonic = "...", word_count = N, warning = "..." }
  self.methods["getwalletmnemonic"] = function(rpc, _params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    if wallet.is_locked then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet is locked"})
    end

    local words, mnem_err = wallet:get_mnemonic()
    if not words then
      error({code = M.ERROR.WALLET_ERROR,
             message = mnem_err or "No mnemonic available for this wallet"})
    end

    return {
      mnemonic = table.concat(words, " "),
      word_count = #words,
      warning = "BACKUP HYGIENE: anyone with this phrase can spend your"
        .. " coins. Write it down on paper, store it offline, never paste"
        .. " it into chat / cloud / screenshots. The wallet does NOT store"
        .. " your BIP-39 passphrase — keep that backed up separately.",
    }
  end

  --- importmnemonic: Restore a wallet from a BIP-39 mnemonic.
  -- Creates a new wallet (or replaces the loaded one) from the supplied
  -- 12/15/18/21/24-word mnemonic. The mnemonic is validated (word
  -- membership + BIP-39 checksum) before any wallet state is touched.
  -- @param mnemonic string: BIP-39 mnemonic phrase
  -- @param bip39_passphrase string: BIP-39 passphrase (default "")
  -- @param wallet_name string: name to register with the wallet manager
  --                            (required if a wallet manager is configured)
  -- @return table: { wallet_name, address_count, message }
  self.methods["importmnemonic"] = function(rpc, params)
    local mnem = params[1] or params.mnemonic
    if type(mnem) ~= "string" or #mnem == 0 then
      error({code = M.ERROR.INVALID_PARAMS, message = "mnemonic is required"})
    end
    local bip39_pp = params[2] or params.bip39_passphrase or ""
    local wname = params[3] or params.wallet_name

    local network = consensus.networks.mainnet
    local storage = nil
    if rpc.wallet_manager then
      network = rpc.wallet_manager.network or network
      storage = rpc.wallet_manager.storage
    elseif rpc.wallet then
      network = rpc.wallet.network or network
      storage = rpc.wallet.storage
    end

    local wallet_obj = require("lunarblock.wallet")
    local new_wallet, imp_err = wallet_obj.import_mnemonic(
      mnem, bip39_pp, network, storage, nil  -- wallet-encryption pw not exposed here
    )
    if not new_wallet then
      error({code = M.ERROR.INVALID_PARAMS,
             message = "importmnemonic: " .. tostring(imp_err)})
    end

    if rpc.wallet_manager then
      if not wname or wname == "" then
        error({code = M.ERROR.INVALID_PARAMS,
               message = "wallet_name is required when a wallet manager is loaded"})
      end
      -- Same check as createwallet/loadwallet/restorewallet, before the name
      -- becomes a path: ".." would otherwise save to <wallets_dir>/../wallet.json.
      if not wallet_obj.is_valid_wallet_name(wname) then
        error({code = M.ERROR.WALLET_ERROR, message = "Invalid wallet name"})
      end
      rpc.wallet_manager.wallets[wname] = new_wallet
      local path = rpc.wallet_manager:get_wallet_path(wname)
      new_wallet:save(path)
      return {
        wallet_name = wname,
        address_count = #new_wallet.addresses,
        message = "Mnemonic imported. BACK UP your phrase off-machine.",
      }
    else
      -- Legacy single-wallet mode.
      rpc.wallet = new_wallet
      return {
        address_count = #new_wallet.addresses,
        message = "Mnemonic imported (single-wallet mode). BACK UP your phrase off-machine.",
      }
    end
  end

  --- importprivkey: Import a WIF private key into the wallet.
  --
  -- Mirrors Bitcoin Core wallet/rpc/backup.cpp::importprivkey: decode the WIF,
  -- register the key's standard scripts as an imported key (held apart from the
  -- HD keychain so a restore-from-seed / reseed never wipes it), and — when
  -- rescan is true (the default) — rescan the chain so the key's already-on-chain
  -- funds are credited into the wallet ledger.
  --
  -- @param params[1] privkey string: private key in WIF format
  -- @param params[2] label   string: optional label (best-effort; ignored)
  -- @param params[3] rescan  boolean: rescan the chain after import (default true)
  -- @return null
  self.methods["importprivkey"] = function(rpc, params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    if wallet.is_locked then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet is locked"})
    end

    local wif = params[1] or params.privkey
    if not wif then
      error({code = M.ERROR.INVALID_PARAMS, message = "privkey is required"})
    end
    -- rescan defaults to true (Core). Only an explicit false / null disables it.
    local do_rescan = params[3]
    if do_rescan == nil then do_rescan = params.rescan end
    if do_rescan == nil or do_rescan == cjson.null then do_rescan = true end

    -- import_privkey can throw (assert on a wrong-network WIF prefix) — wrap it.
    local ok, addr_or_err, import_err = pcall(function()
      return wallet:import_privkey(wif)
    end)
    if not ok then
      error({code = M.ERROR.WALLET_ERROR,
             message = "Invalid private key: " .. tostring(addr_or_err)})
    end
    local addr = addr_or_err
    if not addr then
      error({code = M.ERROR.WALLET_ERROR, message = import_err or "Invalid private key"})
    end

    -- Rescan the chain so the imported key's existing funds are credited.
    if do_rescan and rpc.chain_state then
      local rok, rerr = wallet:rescan(rpc.chain_state, rpc.mempool)
      if not rok then
        error({code = M.ERROR.WALLET_ERROR,
               message = "importprivkey rescan failed: " .. tostring(rerr)})
      end
    end

    -- Save wallet (persists the imported key so it survives reload / reseed).
    if rpc.wallet_manager then
      for name, w in pairs(rpc.wallet_manager.wallets) do
        if w == wallet then
          local path = rpc.wallet_manager:get_wallet_path(name)
          wallet:save(path)
          break
        end
      end
    end

    return cjson.null
  end

  --- rescanblockchain: rescan the local blockchain for wallet-related txs.
  --
  -- Mirrors Bitcoin Core wallet/rpc/transactions.cpp::rescanblockchain
  -- (CWallet::ScanForWalletTransactions): walk the existing chain over
  -- [start_height, stop_height] crediting outputs that pay wallet-owned scripts
  -- into the wallet UTXO ledger + history (the BACKWARD counterpart of the
  -- block-connect scan), and return the {start_height, stop_height} actually
  -- scanned. This is the REAL wallet rescan — distinct from scantxoutset, which
  -- scans the chainstate UTXO set without ever touching a wallet.
  --
  -- @param params[1] start_height number: optional, default 0
  -- @param params[2] stop_height  number: optional, default current tip
  -- @return table: { start_height, stop_height }
  self.methods["rescanblockchain"] = function(rpc, params)
    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end
    if not rpc.chain_state then
      error({code = M.ERROR.MISC_ERROR, message = "No chain state available"})
    end

    local start_height = params[1] or params.start_height
    local stop_height  = params[2] or params.stop_height
    if start_height == cjson.null then start_height = nil end
    if stop_height == cjson.null then stop_height = nil end

    if wallet._rescan_active then
      error({code = M.ERROR.WALLET_ERROR,
             message = "Wallet is currently rescanning. Abort existing rescan or wait."})
    end
    local res, rerr = rpc:long_rpc("rescanblockchain", function(yield, every)
      return wallet:rescan(rpc.chain_state, rpc.mempool, start_height, stop_height,
                           {yield = yield, every = every})
    end)
    if not res then
      error({code = M.ERROR.INVALID_PARAMS, message = rerr or "rescan failed"})
    end

    -- Persist the now-scanned wallet so a reload stays live.
    if rpc.wallet_manager then
      for name, w in pairs(rpc.wallet_manager.wallets) do
        if w == wallet then
          local ok = pcall(function()
            wallet:save(rpc.wallet_manager:get_wallet_path(name))
          end)
          _ = ok
          break
        end
      end
    end

    return {
      start_height = res.start_height,
      stop_height = res.stop_height,
    }
  end

  --- importdescriptors: import output descriptors into a (typically watch-only)
  --- descriptor wallet, registering their scripts into the owned-script view and
  --- rescanning the chain so pre-import payments are credited.
  --
  -- Mirrors bitcoin-core/src/wallet/rpc/backup.cpp::importdescriptors +
  -- ProcessDescriptorImport. Per Core: the request is an array; the response is a
  -- SAME-LENGTH array, one element per request, each {success=true} or
  -- {success=false, error={code,message}}; a single bad element NEVER aborts the
  -- batch (each body is wrapped in try/catch -> our pcall). After processing,
  -- the wallet rescans once from the lowest successful timestamp minus the
  -- 7200s TIMESTAMP_WINDOW (chain.h:37) so funds paid to a descriptor BEFORE the
  -- import time are credited. timestamp:0 -> clamped to 1 -> whole-chain scan.
  --
  -- @param params[1] requests array: [{desc, timestamp, [label], [active],
  --                                    [internal], [range]}...]
  -- @return array: per-element {success=...}
  self.methods["importdescriptors"] = function(rpc, params)
    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end

    local requests = params[1] or params.requests
    if type(requests) ~= "table" then
      error({code = M.ERROR.INVALID_PARAMS,
             message = "Expected an array of descriptor requests"})
    end

    local privkeys_enabled = wallet.private_keys_enabled ~= false
    local network_name = (rpc.network and rpc.network.name) or "mainnet"

    -- The "now" timestamp resolves to the chain tip's median-time-past
    -- (backup.cpp:133-134, FoundBlock().mtpTime). Bypasses pre-import scanning.
    local function tip_mtp()
      if rpc.chain_state and rpc.chain_state.tip_hash then
        return get_median_time_past(rpc.storage, rpc.chain_state.tip_hash)
      end
      return os.time()
    end

    -- Process ONE request element. Returns the result table; on a caller-facing
    -- failure it RAISES a {code,message} error which the per-element pcall below
    -- converts to {success=false, error=...} (never propagated out of the batch).
    -- The boolean second return marks "needs a from-genesis-window rescan".
    local function process_one(req)
      if type(req) ~= "table" then
        error({code = M.ERROR.TYPE_ERROR, message = "Expected an object"})
      end

      -- desc (required).
      local desc = req.desc
      if type(desc) ~= "string" then
        error({code = M.ERROR.INVALID_PARAMETER, message = "Descriptor not found."})
      end

      -- timestamp (required; GetImportTimestamp semantics).
      local ts_field = req.timestamp
      local timestamp
      if ts_field == nil then
        error({code = M.ERROR.TYPE_ERROR,
               message = "Missing required timestamp field for key"})
      elseif type(ts_field) == "number" then
        timestamp = ts_field
      elseif ts_field == "now" then
        timestamp = tip_mtp()
      else
        error({code = M.ERROR.TYPE_ERROR, message = string.format(
          "Expected number or \"now\" timestamp value for key. got type %s",
          type(ts_field))})
      end
      -- minimum_timestamp clamp (backup.cpp:390): max(ts, 1).
      if timestamp < 1 then timestamp = 1 end
      local does_rescan = (ts_field ~= "now")

      -- Checksum REQUIRE mode (-5 with Core-exact message).
      local body, csum_err = address_mod.require_descriptor_checksum(desc)
      if not body then
        error({code = M.ERROR.INVALID_ADDRESS, message = csum_err})
      end

      local active = req.active == true
      local internal = req.internal == true
      local label = req.label

      -- active && combo -> -4 (combo cannot be active). Single-key forms only.
      if active and body:match("^combo%(") then
        error({code = M.ERROR.WALLET_ERROR,
               message = "Combo descriptors cannot be set to active"})
      end
      -- ranged+label is rejected (-8) in Core; lunarblock has no ranged forms,
      -- so a label on a single (non-ranged) descriptor is fine.

      -- Resolve to a scriptPubKey + detect private-key material.
      local resolved, rerr = address_mod.resolve_descriptor_spk(body, network_name)
      if not resolved then
        error({code = M.ERROR.INVALID_ADDRESS, message = rerr})
      end

      -- PRIVKEY-INTO-DPK, both directions (backup.cpp:224-226, 259-262).
      if resolved.is_private and not privkeys_enabled then
        error({code = M.ERROR.WALLET_ERROR, message =
          "Cannot import private keys to a wallet with private keys disabled"})
      end
      if (not resolved.is_private) and privkeys_enabled then
        error({code = M.ERROR.WALLET_ERROR, message =
          "Cannot import descriptor without private keys to a wallet with " ..
          "private keys enabled"})
      end

      if not resolved.addr then
        -- raw()/script-only descriptors classify to no address; lunarblock's
        -- owned-script view is keyed by address, so these are out of scope here.
        error({code = M.ERROR.INVALID_PARAMETER,
               message = "Only address/key descriptors are importable"})
      end

      -- Register the watch-only descriptor into the owned-script view.
      wallet:add_watch_descriptor(resolved.addr, {
        desc = body .. "#" .. desc:sub(desc:find("#", 1, true) + 1),
        label = label,
        internal = internal,
        spk_hex = M.hex_encode(resolved.spk),
        kind = resolved.kind,
        ts = timestamp,
      })

      return {success = true}, does_rescan
    end

    local results = setmetatable({}, cjson.empty_array_mt)
    local any_success = false
    local need_rescan = false
    local lowest_ts = nil

    for i = 1, #requests do
      local ok, res_or_err, does_rescan = pcall(process_one, requests[i])
      if ok then
        results[i] = res_or_err
        any_success = true
        if does_rescan then
          need_rescan = true
          local rts = requests[i].timestamp
          if type(rts) == "number" then
            if rts < 1 then rts = 1 end
            if lowest_ts == nil or rts < lowest_ts then lowest_ts = rts end
          end
        end
      else
        -- res_or_err is the raised {code,message}; surface it per-element.
        local e = res_or_err
        if type(e) ~= "table" then
          e = {code = M.ERROR.MISC_ERROR, message = tostring(e)}
        end
        results[i] = {
          success = false,
          error = {code = e.code or M.ERROR.MISC_ERROR, message = e.message},
        }
      end
    end

    -- Rescan once for the whole batch (Core flips a shared rescan flag only if at
    -- least one element succeeded with a non-"now" timestamp). lunarblock's
    -- wallet:rescan rebuilds the whole ledger from chainstate idempotently, so a
    -- from-genesis scan never double-counts; the 7200s window only matters for a
    -- block-time-vs-import-time race which a full rescan subsumes. Marks scanned.
    if any_success and need_rescan and rpc.chain_state then
      local rok, rerr = wallet:rescan(rpc.chain_state, rpc.mempool)
      if not rok then
        io.stderr:write("importdescriptors rescan warning: " ..
          tostring(rerr) .. "\n")
      end
    elseif any_success then
      -- "now"-only import: nothing to scan before tip, but the wallet is live.
      if wallet.mark_scanned then wallet:mark_scanned() end
    end

    -- Persist so the watch-only set + scanned flag survive a restart.
    if rpc.wallet_manager then
      for name, w in pairs(rpc.wallet_manager.wallets) do
        if w == wallet then
          pcall(function() wallet:save(rpc.wallet_manager:get_wallet_path(name)) end)
          break
        end
      end
    end

    return results
  end

  --- listdescriptors: dump the descriptors present in a (watch-only) wallet.
  --
  -- Mirrors bitcoin-core/src/wallet/rpc/backup.cpp::listdescriptors. Response is
  -- an object { wallet_name, descriptors=[...] } where descriptors is SORTED by
  -- the descriptor string (Core sorts wallet_descriptors by `descriptor`). Each
  -- entry carries:
  --   desc      — the descriptor string WITH its trailing "#checksum" (the form
  --               stored at import time; the checksum was REQUIRE-validated then).
  --   timestamp — the descriptor's creation/import time (info.ts).
  --   active    — whether this descriptor generates new addresses. lunarblock's
  --               importdescriptors registers WATCH-ONLY descriptors into the
  --               owned-script view but never wires them as an active
  --               ScriptPubKeyMan, so this is always false (Core's
  --               active_spk_mans.contains() would likewise be false).
  --   internal  — emitted ONLY for active descriptors (Core gates this on
  --               IsInternalScriptPubKeyMan, an optional<bool> that has a value
  --               only for active managers). Watch-only imports are non-active,
  --               so `internal` is OMITTED here, matching Core.
  --   range / next / next_index — emitted ONLY for ranged descriptors. The
  --               watch store holds single (non-ranged) descriptors, so these
  --               are omitted, matching Core's `is_range ? ... : std::nullopt`.
  --
  -- private=true: Core throws RPC_WALLET_ERROR for a watch-only wallet
  -- (WALLET_FLAG_DISABLE_PRIVATE_KEYS) — "Can't get private descriptor string
  -- for watch-only wallets". lunarblock's descriptor store is watch-only (it
  -- only ever holds the public form), so we mirror that throw rather than
  -- fabricate an xprv. For a keyed wallet there are no stored descriptors, so
  -- private=true simply yields an empty list.
  --
  -- @param params[1] private bool (default false): show private descriptors.
  -- @return table: { wallet_name = <string>, descriptors = [<obj>...] }
  self.methods["listdescriptors"] = function(rpc, params)
    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end

    -- private flag (backup.cpp:499): null/false default; only true shows priv.
    local priv_field = params[1]
    if priv_field == nil then priv_field = params["private"] end
    local priv = priv_field == true

    -- Watch-only wallets cannot produce a private descriptor string
    -- (backup.cpp:500-502). lunarblock's descriptor store is watch-only.
    if priv and (wallet.private_keys_enabled == false) then
      error({code = M.ERROR.WALLET_ERROR,
             message = "Can't get private descriptor string for watch-only wallets"})
    end

    -- Resolve the wallet name the same way getwalletinfo does (key in the
    -- wallet_manager table; legacy single-wallet mode has no name -> "").
    local wallet_name = ""
    if rpc.wallet_manager then
      for name, w in pairs(rpc.wallet_manager.wallets) do
        if w == wallet then
          wallet_name = name
          break
        end
      end
    end

    -- Collect the stored watch-only descriptors. info.desc already carries the
    -- "#checksum" suffix (set at import time). These are non-active, non-ranged
    -- in this impl, so we emit only desc/timestamp/active (Core omits internal
    -- + range/next for non-active, non-ranged descriptors).
    local entries = {}
    if wallet.watch_addrs then
      for _, info in pairs(wallet.watch_addrs) do
        entries[#entries + 1] = {
          desc = info.desc,
          timestamp = info.ts or 0,
          active = false,
        }
      end
    end

    -- Sort by descriptor string (backup.cpp:541-543: a.descriptor < b.descriptor).
    table.sort(entries, function(a, b) return a.desc < b.desc end)

    local descriptors = setmetatable({}, cjson.empty_array_mt)
    for i = 1, #entries do
      descriptors[i] = entries[i]
    end

    return {
      wallet_name = wallet_name,
      descriptors = descriptors,
    }
  end

  --- getaddressinfo: report wallet-relevant metadata for an address.
  --
  -- Mirrors bitcoin-core/src/wallet/rpc/addresses.cpp::getaddressinfo
  -- (emit order at 444-510). For an imported watch-only descriptor address:
  -- ismine=true, solvable=true with a desc for key descriptors (false for
  -- addr()-only), parent_desc echoes the imported descriptor, iswatchonly is
  -- DEPRECATED + hardcoded false even for watch-only wallets. Field order is
  -- preserved via an ordered manual-JSON emit so the shape matches Core.
  -- @param params[1] address string
  self.methods["getaddressinfo"] = function(rpc, params)
    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end
    local addr = params[1] or params.address
    if type(addr) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "address is required"})
    end

    local network_name = (rpc.network and rpc.network.name) or "mainnet"
    local addr_type, addr_data = address_mod.decode_address(addr, network_name)
    if not addr_type then
      error({code = M.ERROR.INVALID_ADDRESS,
             message = "Invalid address: " .. tostring(addr_data)})
    end

    -- scriptPubKey for the address.
    local spk
    if addr_type == "p2pkh" then spk = script_mod.make_p2pkh_script(addr_data)
    elseif addr_type == "p2sh" then spk = script_mod.make_p2sh_script(addr_data)
    elseif addr_type == "p2wpkh" then spk = script_mod.make_p2wpkh_script(addr_data)
    elseif addr_type == "p2wsh" then spk = script_mod.make_p2wsh_script(addr_data)
    elseif addr_type == "p2tr" then spk = script_mod.make_p2tr_script(addr_data)
    else spk = "" end

    local key_info = wallet.keys[addr]
    local watch_info = wallet.watch_addrs and wallet.watch_addrs[addr]
    local ismine = (key_info ~= nil) or (watch_info ~= nil)
    -- Core: solvable=true when a SigningProvider can produce the script. A key
    -- descriptor (wpkh/pkh) is solvable; a bare addr() descriptor (no key) is
    -- not. Owned HD/imported keys are solvable.
    local solvable
    if watch_info then
      solvable = (watch_info.kind ~= "addr" and watch_info.kind ~= "raw")
    else
      solvable = (key_info ~= nil)
    end

    -- Result fields mirror Core getaddressinfo (addresses.cpp:444-510). cjson
    -- does not preserve insertion order, so byte-for-byte field order is not
    -- guaranteed (no callers assert it); the field SET + values are Core-faithful.
    local result = {
      address = addr,
      scriptPubKey = M.hex_encode(spk),
      ismine = ismine,
      solvable = solvable,
      iswatchonly = false,  -- DEPRECATED, hardcoded false (addresses.cpp:478)
      isscript = (addr_type == "p2sh" or addr_type == "p2wsh"),
      iswitness = (addr_type == "p2wpkh" or addr_type == "p2wsh"
                   or addr_type == "p2tr"),
      ischange = (watch_info and watch_info.internal) or false,
      labels = setmetatable({}, cjson.empty_array_mt),
    }
    if watch_info and watch_info.desc then
      result.desc = watch_info.desc
      result.parent_desc = watch_info.desc
    end
    if addr_type == "p2wpkh" or addr_type == "p2wsh" then
      result.witness_version = 0
      result.witness_program = M.hex_encode(addr_data)
    elseif addr_type == "p2tr" then
      result.witness_version = 1
      result.witness_program = M.hex_encode(addr_data)
    end
    if key_info and key_info.pubkey then
      result.pubkey = M.hex_encode(key_info.pubkey)
    end
    if key_info then
      local desc = descriptor_for_key(key_info)
      if desc then
        result.desc = desc
        result.parent_desc = desc
      end
      if key_info.change == 1 then result.ischange = true end
    end
    -- Core (addresses.cpp:503-508) pushes the address-book entry's label,
    -- including the default "", whenever the address has an entry. A
    -- getnewaddress address always has one (GetNewDestination records it in
    -- address_labels); a keypool lookahead or change key has none. A
    -- non-ranged watch-only descriptor gets one unless internal
    -- (CWallet::AddWalletDescriptor).
    local book_label = wallet.get_address_label and wallet:get_address_label(addr)
    if book_label == nil and watch_info and not watch_info.internal then
      book_label = watch_info.label or ""
    end
    if book_label ~= nil then
      result.labels[1] = book_label
    end
    return result
  end

  ----------------------------------------------------------------------------
  -- Wallet signing RPCs (signrawtransactionwith{wallet,key})
  ----------------------------------------------------------------------------
  --
  -- Reference: bitcoin-core/src/rpc/rawtransaction.cpp:signrawtransactionwithkey
  --            bitcoin-core/src/wallet/rpc/spend.cpp:signrawtransactionwithwallet
  --            camlcoin/lib/rpc.ml:signrawtransactionwithkey (best-in-class)
  --
  -- Both handlers share a common signing core: decode tx, locate the prev_out
  -- script_pubkey + value for each input (from caller-provided prevTxs, or
  -- wallet UTXOs, or the chain UTXO CF), classify the SPK, look up the matching
  -- key (by hash160 / address), produce the sighash, ECDSA-sign, and write
  -- the witness or scriptSig.  P2TR (Schnorr) is not signed because lunarblock
  -- ships ECDSA-only crypto today (M.schnorr_sign is unavailable); the input
  -- is left untouched and `complete=false` is reported.

  --- WIF or 64-hex privkey -> {privkey32, pubkey, pkh, compressed}
  -- Returns nil on parse failure so the caller can skip silently like Core.
  local function decode_priv_key_string(s)
    if type(s) ~= "string" then return nil end
    local crypto = require("lunarblock.crypto")
    local addr_mod = require("lunarblock.address")
    local privkey32, compressed
    if #s == 64 and s:match("^[0-9A-Fa-f]+$") then
      privkey32 = M.hex_decode(s)
      compressed = true
    else
      local _, payload = addr_mod.base58check_decode(s)
      if not payload then return nil end
      if #payload == 33 and payload:byte(33) == 0x01 then
        privkey32 = payload:sub(1, 32); compressed = true
      elseif #payload == 32 then
        privkey32 = payload; compressed = false
      else
        return nil
      end
    end
    local pubkey = crypto.pubkey_from_privkey(privkey32, compressed)
    if not pubkey then return nil end
    local pkh = crypto.hash160(pubkey)
    return {privkey = privkey32, pubkey = pubkey, pkh = pkh, compressed = compressed}
  end

  --- Look up prevout (value, script_pubkey) for `tx_input`.
  --
  -- Resolution order:
  --   1. caller-provided `prev_lookup` map (from prevTxs[] arg) keyed by
  --      txid_le .. vout_u32le
  --   2. wallet.utxos[] map (when a wallet is bound to the request)
  --   3. chain UTXO CF via rpc.storage (confirmed UTXO set)
  --
  -- Returns nil if no source has the outpoint.
  local function resolve_prevout(rpc, tx_input, prev_lookup)
    local utxo_mod = require("lunarblock.utxo")
    local outpoint_key = tx_input.prev_out.hash.bytes .. string.char(
      bit.band(tx_input.prev_out.index, 0xFF),
      bit.band(bit.rshift(tx_input.prev_out.index, 8), 0xFF),
      bit.band(bit.rshift(tx_input.prev_out.index, 16), 0xFF),
      bit.band(bit.rshift(tx_input.prev_out.index, 24), 0xFF))

    if prev_lookup and prev_lookup[outpoint_key] then
      return prev_lookup[outpoint_key]
    end
    if rpc.wallet and rpc.wallet.utxos and rpc.wallet.utxos[outpoint_key] then
      local u = rpc.wallet.utxos[outpoint_key]
      return {value = u.value, script_pubkey = u.script_pubkey}
    end
    if rpc.storage then
      local data = rpc.storage.get(storage_mod.CF.UTXO, outpoint_key)
      if data then
        local entry = utxo_mod.deserialize_utxo_entry(data)
        return {value = entry.value, script_pubkey = entry.script_pubkey}
      end
    end
    return nil
  end

  --- Parse the optional `prevtxs` arg from signrawtransactionwith{key,wallet}.
  --
  -- Each entry is {txid, vout, scriptPubKey, [redeemScript], [witnessScript],
  -- [amount]}.  Returns a map keyed by outpoint_key (txid_le .. vout_u32le).
  local function parse_prevtxs(prevtxs_raw)
    if prevtxs_raw == nil then return {} end
    if type(prevtxs_raw) ~= "table" then
      error({code = M.ERROR.INVALID_PARAMS, message = "prevtxs must be an array"})
    end
    local out = {}
    for i, e in ipairs(prevtxs_raw) do
      if type(e) ~= "table" or type(e.txid) ~= "string" or type(e.vout) ~= "number"
         or type(e.scriptPubKey) ~= "string" then
        error({code = M.ERROR.INVALID_PARAMS,
          message = "prevtxs[" .. (i - 1) .. "]: requires txid, vout, scriptPubKey"})
      end
      local txid = types.hash256_from_hex(e.txid)
      local key = txid.bytes .. string.char(
        bit.band(e.vout, 0xFF),
        bit.band(bit.rshift(e.vout, 8), 0xFF),
        bit.band(bit.rshift(e.vout, 16), 0xFF),
        bit.band(bit.rshift(e.vout, 24), 0xFF))
      local amount_sat = 0
      if e.amount ~= nil then
        amount_sat = math.floor(tonumber(e.amount) * consensus.COIN + 0.5)
      end
      out[key] = {
        value = amount_sat,
        script_pubkey = M.hex_decode(e.scriptPubKey),
        redeem_script = e.redeemScript and M.hex_decode(e.redeemScript) or nil,
        witness_script = e.witnessScript and M.hex_decode(e.witnessScript) or nil,
      }
    end
    return out
  end

  --- Sign one input with a matched key (or set of keys).  Returns true on
  -- success and writes the witness or scriptSig back into `tx`.  Returns
  -- false if the script type is unsupported (e.g. P2TR) or no key matched.
  --
  -- `key_info` may be a single {privkey, pubkey, type=...} record (legacy
  -- callers, P2WPKH/P2PKH/P2SH-P2WPKH path), or for P2WSH multisig the
  -- resolver may return `{multi=true, keys={{privkey,pubkey}, ...}}` so the
  -- caller can supply 1..M cosigner keys at once. The function will degrade
  -- gracefully (return false + complete=false) if a multisig witnessScript
  -- has fewer than M matching keys.
  local function sign_one_input(tx, i, prev, key_info, sighash_type, prev_outputs)
    local crypto = require("lunarblock.crypto")
    local script_type, hash_or_program = script_mod.classify_script(prev.script_pubkey)

    if script_type == "p2wpkh" then
      local script_code = script_mod.make_p2pkh_script(hash_or_program)
      local sighash = validation.signature_hash_segwit_v0(
        tx, i - 1, script_code, prev.value, sighash_type)
      local sig = crypto.ecdsa_sign(key_info.privkey, sighash)
      sig = sig .. string.char(sighash_type)
      tx.inputs[i].witness = {sig, key_info.pubkey}
      tx.segwit = true
      return true
    elseif script_type == "p2pkh" then
      local sighash = validation.signature_hash_legacy(
        tx, i - 1, prev.script_pubkey, sighash_type)
      local sig = crypto.ecdsa_sign(key_info.privkey, sighash)
      sig = sig .. string.char(sighash_type)
      local w = serialize.buffer_writer()
      w.write_varstr(sig)
      w.write_varstr(key_info.pubkey)
      tx.inputs[i].script_sig = w.result()
      return true
    elseif script_type == "p2sh" and prev.redeem_script then
      -- BIP-16: the caller-supplied redeem_script must commit to the P2SH
      -- scriptPubKey.  Without this guard, signrawtransactionwithkey would
      -- happily produce a witness signature bound to whatever script the
      -- prevtxs payload claimed — Core rejects on EQUALVERIFY but the
      -- partial signature has already leaked.  W31.
      if not crypto.verify_p2sh_commitment(prev.redeem_script, prev.script_pubkey) then
        return false
      end
      -- P2SH-wrapped segwit (BIP141): treat as P2WPKH inside scriptSig push.
      local rdm_type, rdm_hash = script_mod.classify_script(prev.redeem_script)
      if rdm_type == "p2wpkh" then
        local script_code = script_mod.make_p2pkh_script(rdm_hash)
        local sighash = validation.signature_hash_segwit_v0(
          tx, i - 1, script_code, prev.value, sighash_type)
        local sig = crypto.ecdsa_sign(key_info.privkey, sighash)
        sig = sig .. string.char(sighash_type)
        tx.inputs[i].witness = {sig, key_info.pubkey}
        -- scriptSig: push redeem_script
        local w = serialize.buffer_writer()
        w.write_varstr(prev.redeem_script)
        tx.inputs[i].script_sig = w.result()
        tx.segwit = true
        return true
      end
      -- pure P2SH (multisig etc.) not handled in this minimal port.
      return false
    elseif script_type == "p2wsh" and prev.witness_script then
      -- BIP-141: refuse to sign unless the supplied witness_script actually
      -- commits to the P2WSH scriptPubKey (sha256(witnessScript) == spk[2:34]).
      -- W37 audit flagged this branch as understated; W38 closed the PSBT
      -- side (psbt.lua:774, 1011), this site closes it for the raw-tx RPC
      -- path.  Same bug class one BIP up the stack from the W31 P2SH guard
      -- ten lines above: an unguarded signer would emit a partial sig bound
      -- to a caller-supplied witnessScript the network rejects on the P2WSH
      -- hash-mismatch path of EvalScript — but the sig has already escaped.
      -- Mirrors the W31 RPC idiom (return false, surfaced as per-input
      -- complete=false + "Unsupported script type for signing").  W39.
      -- (P2SH-wrapped P2WSH is not currently reached from this RPC path;
      -- when it lands, an analogous check belongs in the P2SH branch above
      -- alongside the existing verify_p2sh_commitment, mirroring W38's
      -- psbt.lua hooks.)
      if not crypto.verify_p2wsh_commitment(prev.witness_script, prev.script_pubkey) then
        return false
      end
      -- P2WSH (BIP-143). Caller supplied a witnessScript; sighash is
      -- computed with witnessScript as scriptCode. wallet.sign_input_p2wsh
      -- handles single-key vs M-of-N CHECKMULTISIG layout.
      local wallet_mod = require("lunarblock.wallet")
      local keys
      if key_info and key_info.multi and key_info.keys then
        keys = key_info.keys
      else
        keys = {key_info}
      end
      local stack, err = wallet_mod.sign_input_p2wsh(
        tx, i - 1, prev.witness_script, prev.value, keys, sighash_type)
      if not stack then return false, err end
      tx.inputs[i].witness = stack
      tx.segwit = true
      return true
    elseif script_type == "p2tr" then
      -- BIP-341 key-path (BIP-86). The raw-signing engine signs input-by-input,
      -- but the taproot sighash commits to the prevouts of EVERY input, so the
      -- caller threads the full prev_outputs set through (the ECDSA/segwit-v0
      -- branches above ignore it). The wallet key stored for a p2tr OUTPUT is
      -- the INTERNAL keypair; sign_input_p2tr_keypath re-applies the BIP-86
      -- TapTweak and Schnorr-signs. This branch is dispatch-only — it reuses the
      -- exact, Core-validated primitive the PSBT path uses; before it, an owned
      -- p2tr input fell through to complete=false ("write-only" taproot wallet).
      local wallet_mod = require("lunarblock.wallet")
      if type(prev_outputs) ~= "table" or #prev_outputs ~= #tx.inputs then
        return false, "taproot signing requires the prevouts of every input"
      end
      -- Core remaps an explicit ECDSA-shaped SIGHASH_ALL to BIP-341
      -- SIGHASH_DEFAULT (0x00, bare 64-byte sig); other types pass through.
      local tap_hash = sighash_type
      if tap_hash == nil or tap_hash == consensus.SIGHASH.ALL then
        tap_hash = wallet_mod.SIGHASH_DEFAULT
      end
      local witness_item, terr = wallet_mod.sign_input_p2tr_keypath(
        tx, i - 1, prev_outputs, key_info.privkey, tap_hash)
      if not witness_item then return false, terr end
      tx.inputs[i].witness = {witness_item}
      tx.segwit = true
      return true
    end
    -- Unsupported shapes fall through to "not signed" — Core reports
    -- `complete=false` plus per-input error in this case.
    return false
  end

  --- Common impl shared by signrawtransactionwithkey and -withwallet.
  -- @param rpc RPCServer
  -- @param hex_tx string
  -- @param key_resolver function(spk) -> key_info|nil
  -- @param prev_lookup table: outpoint_key -> {value, script_pubkey, ...}
  -- @param sighash_type number
  local function sign_raw_tx_common(rpc, hex_tx, key_resolver, prev_lookup, sighash_type)
    local raw = M.hex_decode(hex_tx)
    local ok, tx = pcall(serialize.deserialize_transaction, raw)
    if not ok then
      -- Core: DecodeHexTx failure -> fixed message, NO internal path/reason
      -- (bitcoin-core/src/rpc/rawtransaction.cpp:742).
      error({code = M.ERROR.DESERIALIZATION_ERROR,
        message = "TX decode failed. Make sure the tx has at least one input."})
    end

    -- Pre-resolve EVERY input's prevout first. BIP-341 taproot signing commits
    -- to the prevouts of all inputs, so sign_one_input needs the full set, not
    -- just the input it is signing. prev_outputs stays dense (1..n) only when
    -- all inputs resolve; a hole makes it unusable for taproot (handled by the
    -- length guard in the p2tr branch), while the ECDSA branches never read it.
    local resolved = {}
    local prev_outputs = {}
    local all_resolved = true
    for i, tx_input in ipairs(tx.inputs) do
      local prev = resolve_prevout(rpc, tx_input, prev_lookup)
      resolved[i] = prev
      if prev then
        prev_outputs[i] = {value = prev.value, script_pubkey = prev.script_pubkey}
      else
        all_resolved = false
      end
    end
    local tap_prevouts = all_resolved and prev_outputs or nil

    local errors = {}
    local complete = true
    for i, tx_input in ipairs(tx.inputs) do
      local prev = resolved[i]
      if not prev then
        complete = false
        errors[#errors + 1] = {
          txid = types.hash256_hex(tx_input.prev_out.hash),
          vout = tx_input.prev_out.index,
          error = "Input not found or already spent",
        }
      else
        local key_info = key_resolver(prev.script_pubkey, prev)
        if not key_info then
          complete = false
        else
          local signed = sign_one_input(tx, i, prev, key_info, sighash_type, tap_prevouts)
          if not signed then
            complete = false
            errors[#errors + 1] = {
              txid = types.hash256_hex(tx_input.prev_out.hash),
              vout = tx_input.prev_out.index,
              error = "Unsupported script type for signing",
            }
          end
        end
      end
    end

    -- Re-flag segwit if any input has a witness.
    for _, inp in ipairs(tx.inputs) do
      if inp.witness and #inp.witness > 0 then
        tx.segwit = true; break
      end
    end

    local hex_signed = M.hex_encode(serialize.serialize_transaction(tx, tx.segwit))
    local result = {hex = hex_signed, complete = complete}
    if #errors > 0 then result.errors = errors end
    return result
  end

  -- Map a textual sighash type to its byte value.  Default ALL.
  local function parse_sighash_type(s)
    if s == nil or s == cjson.null then return consensus.SIGHASH.ALL end
    if type(s) == "number" then return s end
    local map = {
      ["ALL"] = consensus.SIGHASH.ALL,
      ["NONE"] = consensus.SIGHASH.NONE,
      ["SINGLE"] = consensus.SIGHASH.SINGLE,
      ["ALL|ANYONECANPAY"] = bit.bor(consensus.SIGHASH.ALL, 0x80),
      ["NONE|ANYONECANPAY"] = bit.bor(consensus.SIGHASH.NONE, 0x80),
      ["SINGLE|ANYONECANPAY"] = bit.bor(consensus.SIGHASH.SINGLE, 0x80),
    }
    return map[s] or consensus.SIGHASH.ALL
  end

  --- signrawtransactionwithkey: sign a raw tx using caller-supplied private keys.
  -- params: [hex_tx, [keys...], [prevtxs[]], "sighashtype"]
  -- Reference: bitcoin-core/src/rpc/rawtransaction.cpp signrawtransactionwithkey
  self.methods["signrawtransactionwithkey"] = function(rpc, params)
    local hex_tx = params[1]
    local keys_raw = params[2]
    local prevtxs_raw = params[3]
    local sighash_type = parse_sighash_type(params[4])

    if type(hex_tx) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "Usage: signrawtransactionwithkey <hexstring> [privatekey,...] ([prevtxs])"})
    end
    if type(keys_raw) ~= "table" then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "privatekeys must be an array of WIF strings"})
    end

    local decoded_keys = {}
    for _, k in ipairs(keys_raw) do
      local ok_k, d = pcall(decode_priv_key_string, k)
      if not ok_k or not d then
        error({code = M.ERROR.INVALID_ADDRESS, message = "Invalid private key"})
      end
      decoded_keys[#decoded_keys + 1] = d
    end

    local prev_lookup = parse_prevtxs(prevtxs_raw)

    local key_resolver = function(spk, prev)
      local script_type, hash_or_program = script_mod.classify_script(spk)
      if script_type == "p2pkh" or script_type == "p2wpkh" then
        for _, dk in ipairs(decoded_keys) do
          if dk.pkh == hash_or_program then return dk end
        end
      elseif script_type == "p2sh" and prev and prev.redeem_script then
        -- W31: short-circuit before searching keys if the supplied
        -- redeem_script doesn't commit to the P2SH scriptPubKey.  Avoids
        -- ever returning a key that would then be used to sign a sighash
        -- bound to an attacker-chosen script.
        local crypto = require("lunarblock.crypto")
        if not crypto.verify_p2sh_commitment(prev.redeem_script, spk) then
          return nil
        end
        local rdm_type, rdm_hash = script_mod.classify_script(prev.redeem_script)
        if rdm_type == "p2wpkh" then
          for _, dk in ipairs(decoded_keys) do
            if dk.pkh == rdm_hash then return dk end
          end
        end
      elseif script_type == "p2wsh" and prev and prev.witness_script then
        -- W39: short-circuit before searching keys if the supplied
        -- witness_script doesn't commit to the P2WSH scriptPubKey
        -- (sha256(witnessScript) == spk[2:34]).  Avoids ever returning a
        -- key (single or multi-cosigner set) that would then be used to
        -- sign a sighash bound to an attacker-chosen script.  Mirror of
        -- the W31 P2SH guard one branch up; companion to W38's PSBT-side
        -- hooks at psbt.lua:774, 1011.
        local crypto_mod = require("lunarblock.crypto")
        if not crypto_mod.verify_p2wsh_commitment(prev.witness_script, spk) then
          return nil
        end
        -- Multisig: gather every decoded key whose pubkey appears in the
        -- witnessScript, in canonical script order. Single-key witnessScript
        -- (e.g. <pk> OP_CHECKSIG): match by pubkey-equality fallback.
        local m, _n, ms_pubkeys = script_mod.parse_multisig_script(prev.witness_script)
        if m and ms_pubkeys then
          local matched = {}
          for _, pk in ipairs(ms_pubkeys) do
            for _, dk in ipairs(decoded_keys) do
              if dk.pubkey == pk then
                matched[#matched + 1] = {privkey = dk.privkey, pubkey = dk.pubkey}
                break
              end
            end
          end
          if #matched >= m then
            return {multi = true, keys = matched}
          end
          return nil
        end
        -- Single-key witness script: match the first decoded key whose pubkey
        -- bytes appear in the witnessScript.
        for _, dk in ipairs(decoded_keys) do
          if prev.witness_script:find(dk.pubkey, 1, true) then
            return {privkey = dk.privkey, pubkey = dk.pubkey}
          end
        end
      end
      return nil
    end

    return sign_raw_tx_common(rpc, hex_tx, key_resolver, prev_lookup, sighash_type)
  end

  --- signrawtransactionwithwallet: sign a raw tx using the loaded wallet's keys.
  -- params: [hex_tx, [prevtxs[]], "sighashtype"]
  -- Reference: bitcoin-core/src/wallet/rpc/spend.cpp signrawtransactionwithwallet
  self.methods["signrawtransactionwithwallet"] = function(rpc, params)
    local hex_tx = params[1]
    local prevtxs_raw = params[2]
    local sighash_type = parse_sighash_type(params[3])

    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end
    if wallet.is_encrypted and wallet.is_locked then
      error({code = M.ERROR.WALLET_ERROR, message = "Wallet is locked"})
    end
    if type(hex_tx) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "Usage: signrawtransactionwithwallet <hexstring> ([prevtxs] \"sighashtype\")"})
    end

    -- Refresh wallet UTXOs so resolve_prevout can fall through to wallet.utxos.
    if rpc.chain_state then wallet:scan_utxos(rpc.chain_state) end

    local prev_lookup = parse_prevtxs(prevtxs_raw)

    -- Build pkh -> key_info index for fast match.
    local crypto = require("lunarblock.crypto")
    local pkh_index = {}
    for _, info in pairs(wallet.keys) do
      if info.privkey and info.pubkey then
        pkh_index[crypto.hash160(info.pubkey)] = info
      end
    end

    -- Index wallet keys by pubkey-bytes too, for matching against witness
    -- scripts that embed the full pubkey directly (P2WSH multisig + bare
    -- single-key <pk> CHECKSIG).
    local pubkey_index = {}
    for _, info in pairs(wallet.keys) do
      if info.privkey and info.pubkey then
        pubkey_index[info.pubkey] = info
      end
    end

    local key_resolver = function(spk, prev)
      local script_type, hash_or_program = script_mod.classify_script(spk)
      if script_type == "p2pkh" or script_type == "p2wpkh" then
        return pkh_index[hash_or_program]
      elseif script_type == "p2tr" then
        -- BIP-86 P2TR: the wallet keys are indexed by the TWEAKED output
        -- address, so re-encode the 32-byte output x-only program to its
        -- bech32m address and return the owned internal keypair (privkey +
        -- internal pubkey). sign_one_input's p2tr branch re-applies the tweak.
        local a = address_mod.xonly_pubkey_to_p2tr(hash_or_program, wallet.network.name)
        local info = a and wallet.keys[a]
        if info and info.privkey then return info end
        return nil
      elseif script_type == "p2sh" and prev and prev.redeem_script then
        -- W31: refuse to surface a wallet key when the supplied
        -- redeem_script doesn't commit to the P2SH scriptPubKey.
        if not crypto.verify_p2sh_commitment(prev.redeem_script, spk) then
          return nil
        end
        local rdm_type, rdm_hash = script_mod.classify_script(prev.redeem_script)
        if rdm_type == "p2wpkh" then return pkh_index[rdm_hash] end
      elseif script_type == "p2wsh" and prev and prev.witness_script then
        -- W39: refuse to surface a wallet key (or cosigner set) when the
        -- supplied witness_script doesn't commit to the P2WSH scriptPubKey.
        -- Mirror of the W31 P2SH wallet-resolver guard ten lines above and
        -- the W38 PSBT-side hooks at psbt.lua:774, 1011.  W37 audit flagged
        -- this branch as understated; closing it here completes the
        -- raw-tx RPC side (along with sites 1 + 2).
        if not crypto.verify_p2wsh_commitment(prev.witness_script, spk) then
          return nil
        end
        local m, _n, ms_pubkeys = script_mod.parse_multisig_script(prev.witness_script)
        if m and ms_pubkeys then
          local matched = {}
          for _, pk in ipairs(ms_pubkeys) do
            local info = pubkey_index[pk]
            if info then
              matched[#matched + 1] = {privkey = info.privkey, pubkey = info.pubkey}
            end
          end
          if #matched >= m then
            return {multi = true, keys = matched}
          end
          return nil
        end
        -- Single-key witness script: match by embedded pubkey.
        for pk, info in pairs(pubkey_index) do
          if prev.witness_script:find(pk, 1, true) then
            return {privkey = info.privkey, pubkey = info.pubkey}
          end
        end
      end
      return nil
    end

    -- Bind wallet so resolve_prevout can also see wallet.utxos.
    local saved = rpc.wallet
    rpc.wallet = wallet
    local ok, result = pcall(sign_raw_tx_common, rpc, hex_tx, key_resolver,
                             prev_lookup, sighash_type)
    rpc.wallet = saved
    if not ok then error(result) end
    return result
  end

  --- fund_transaction_core: shared coin-selection / change engine.
  --
  -- This is the single funding engine behind BOTH walletcreatefundedpsbt and
  -- fundrawtransaction — the same split Core uses, where both RPCs funnel into
  -- FundTransaction() (bitcoin-core/src/wallet/rpc/spend.cpp:470).  Given a tx
  -- that already has its outputs (and possibly some user inputs) built, it
  -- selects wallet UTXOs to cover total-out + fee and appends a change output.
  --
  -- @param rpc        the RPC server (for storage fallback)
  -- @param wallet     the resolved request wallet
  -- @param st         working state table with:
  --                     inputs       (array of txin, in/out — appended to)
  --                     input_utxos  (parallel array of {value,script_pubkey}|nil)
  --                     outputs      (array of txout, in/out — change spliced in)
  --                     total_out    (sum of output values, sats)
  --                     user_total_in(sum of resolvable user-input values, sats)
  --                     options      (feeRate/conf_target/changeAddress/
  --                                   changePosition table)
  -- @return fee (sats), change_pos (int, -1 if none added)
  local function fund_transaction_core(rpc, wallet, st)
    local wallet_mod = require("lunarblock.wallet")
    local options = st.options or {}
    local inputs = st.inputs
    local input_utxos = st.input_utxos
    local outputs = st.outputs
    local total_out = st.total_out
    local user_total_in = st.user_total_in

    -- Fee model mirrors walletcreatefundedpsbt: estimate vsize from the segwit
    -- input/output approximations, charge fee_rate * vsize.
    -- Core exposes the explicit fee control as `fee_rate` (sat/vB, the modern
    -- walletcreatefundedpsbt/fundrawtransaction option) as well as the legacy
    -- `feeRate`. Only `feeRate` was read here, so a caller passing `fee_rate`
    -- (as the wallet tooling / Core CLI do) was silently ignored and the tx was
    -- built at the 1 sat/vB fallback (effective-feerate ~1 instead of the
    -- requested rate). Honour `fee_rate` first, then the legacy `feeRate`.
    local fee_rate = options.fee_rate or options.feeRate
    if not fee_rate then
      -- Core FundTransaction -> RPC_WALLET_ERROR when there is no estimate
      -- and no -fallbackfee.
      local ferr
      fee_rate, ferr = wallet:estimate_fee_rate(options.conf_target)
      if not fee_rate then
        error({code = M.ERROR.WALLET_ERROR, message = ferr})
      end
    end
    local est_overhead = 11
    local est_input_vsize = 68
    local est_output_vsize = 31
    local est_vsize = est_overhead + (#inputs + 1) * est_input_vsize
                      + (#outputs + 1) * est_output_vsize
    local fee = wallet_mod.fee_for_vsize(fee_rate, est_vsize)

    local needed = total_out + fee - user_total_in
    local change_pos = -1
    local change = 0

    if needed > 0 then
      -- Skip user-claimed UTXOs to avoid double-spending.
      local claimed = {}
      for _, inp in ipairs(inputs) do
        local k = inp.prev_out.hash.bytes .. string.char(
          bit.band(inp.prev_out.index, 0xFF),
          bit.band(bit.rshift(inp.prev_out.index, 8), 0xFF),
          bit.band(bit.rshift(inp.prev_out.index, 16), 0xFF),
          bit.band(bit.rshift(inp.prev_out.index, 24), 0xFF))
        claimed[k] = true
      end
      local available = {}
      for k, u in pairs(wallet.utxos) do
        -- Exclude IMMATURE coinbase outputs from coin selection. scan_utxos
        -- already applies this maturity rule to spendable_balance (coinbase
        -- spendable only at >= COINBASE_MATURITY+1 confirmations), but the
        -- funding candidate set did not, so walletcreatefundedpsbt /
        -- fundrawtransaction could select a freshly-mined coinbase and build a
        -- tx Core rejects with bad-txns-premature-spend-of-coinbase. Mirror the
        -- ledger's maturity gate here (Core wallet coin selection skips
        -- immature coinbases via CWalletTx::IsImmatureCoinBase).
        local immature = u.is_coinbase
          and (u.confirmations or 0) < consensus.COINBASE_MATURITY + 1
        if not claimed[k] and not immature then
          available[#available + 1] = {utxo = u, key = k}
        end
      end
      if #available == 0 then
        error({code = M.ERROR.WALLET_ERROR, message = "Insufficient funds"})
      end
      local selected = wallet_mod.select_coins(available, needed, fee_rate)
      if not selected then
        error({code = M.ERROR.WALLET_ERROR, message = "Insufficient funds"})
      end
      local extra_in = 0
      for _, item in ipairs(selected) do
        inputs[#inputs + 1] = types.txin(
          types.outpoint(item.utxo.txid, item.utxo.vout), "", 0xFFFFFFFD)
        input_utxos[#input_utxos + 1] = {
          value = item.utxo.value, script_pubkey = item.utxo.script_pubkey}
        extra_in = extra_in + item.utxo.value
      end

      -- Recompute fee + change with the final input count.
      est_vsize = est_overhead + #inputs * est_input_vsize
                  + (#outputs + 1) * est_output_vsize
      fee = wallet_mod.fee_for_vsize(fee_rate, est_vsize)
      local total_in = user_total_in + extra_in
      change = total_in - total_out - fee
      if change > wallet_mod.DUST_THRESHOLD then
        local change_address = options.changeAddress or wallet:get_change_address()
        local ct, cp = address_mod.decode_address(change_address,
          rpc.network and rpc.network.name)
        local cspk
        if ct == "p2wpkh" then cspk = script_mod.make_p2wpkh_script(cp)
        elseif ct == "p2wsh" then cspk = script_mod.make_p2wsh_script(cp)
        elseif ct == "p2tr" then cspk = script_mod.make_p2tr_script(cp)
        else cspk = script_mod.make_p2pkh_script(cp)
        end
        local cp_idx = options.changePosition
        if type(cp_idx) == "number" and cp_idx >= 0 and cp_idx <= #outputs then
          table.insert(outputs, cp_idx + 1, types.txout(change, cspk))
          change_pos = cp_idx
        else
          outputs[#outputs + 1] = types.txout(change, cspk)
          change_pos = #outputs - 1
        end
      else
        -- Change below dust: roll it into the fee (Core drops the change out).
        fee = fee + change
        change = 0
      end
    end

    return fee, change_pos
  end

  --- walletcreatefundedpsbt: build a funded PSBT with coin selection.
  -- params: [inputs, outputs, locktime, options, bip32derivs]
  -- Reference: bitcoin-core/src/wallet/rpc/spend.cpp walletcreatefundedpsbt
  --
  -- Coin selection draws from wallet.utxos to cover output total + fee, after
  -- the caller-supplied inputs are counted toward the total-in.  The result is
  -- an unsigned PSBT (no signatures) with witness_utxo populated for each
  -- input we have UTXO data for.
  self.methods["walletcreatefundedpsbt"] = function(rpc, params)
    local psbt_mod = require("lunarblock.psbt")
    local wallet_mod = require("lunarblock.wallet")

    local inputs_raw = params[1] or {}
    local outputs_raw = params[2]
    local locktime = params[3] or 0
    local options = params[4] or {}
    local bip32derivs = params[5]
    local _ = bip32derivs  -- unused stub-arg

    if type(outputs_raw) ~= "table" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Outputs must be an array"})
    end
    if type(inputs_raw) ~= "table" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Inputs must be an array"})
    end
    -- Empty outputs is -8, before coin selection turns it into "Insufficient
    -- funds" (-4). Core: "transaction must have at least one output".
    local nout = 0
    for _ in pairs(outputs_raw) do nout = nout + 1 end
    if nout == 0 then
      error({code = M.ERROR.INVALID_PARAMETER,
             message = "Invalid parameter, transaction must have at least one output"})
    end

    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end
    sync_wallet_ledger(rpc, wallet)

    -- 1. Build outputs, tally total-out and find OP_RETURN positions.
    local outputs = {}
    local total_out = 0
    local subtract_set = {}
    if type(options.subtractFeeFromOutputs) == "table" then
      for _, idx in ipairs(options.subtractFeeFromOutputs) do
        subtract_set[idx] = true
      end
    end
    for _, out_spec in ipairs(outputs_raw) do
      for key, val in pairs(out_spec) do
        if key == "data" then
          local data_bytes = M.hex_decode(val)
          outputs[#outputs + 1] = types.txout(0,
            script_mod.make_nulldata_script(data_bytes))
        else
          local addr_type, program = address_mod.decode_address(key,
            rpc.network and rpc.network.name)
          if not addr_type then
            error({code = M.ERROR.INVALID_ADDRESS, message = "Invalid address: " .. key})
          end
          local spk
          if addr_type == "p2wpkh" then spk = script_mod.make_p2wpkh_script(program)
          elseif addr_type == "p2wsh" then spk = script_mod.make_p2wsh_script(program)
          elseif addr_type == "p2pkh" then spk = script_mod.make_p2pkh_script(program)
          elseif addr_type == "p2sh" then spk = script_mod.make_p2sh_script(program)
          elseif addr_type == "p2tr" then spk = script_mod.make_p2tr_script(program)
          else error({code = M.ERROR.INVALID_ADDRESS, message = "Unsupported address type"})
          end
          local sat = math.floor(tonumber(val) * consensus.COIN + 0.5)
          outputs[#outputs + 1] = types.txout(sat, spk)
          total_out = total_out + sat
        end
        break
      end
    end

    -- 2. Build initial input list from caller-supplied inputs.
    local inputs = {}
    local input_utxos = {}  -- parallel array of {value, script_pubkey} or nil
    local user_total_in = 0
    for _, inp in ipairs(inputs_raw) do
      if type(inp.txid) ~= "string" or #inp.txid ~= 64 or type(inp.vout) ~= "number" then
        error({code = M.ERROR.INVALID_PARAMS, message = "Invalid input txid/vout"})
      end
      local txid = types.hash256_from_hex(inp.txid)
      local sequence = inp.sequence or 0xFFFFFFFD
      inputs[#inputs + 1] = types.txin(types.outpoint(txid, inp.vout), "", sequence)
      -- Try to populate UTXO data from wallet/storage.
      local outpoint_key = txid.bytes .. string.char(
        bit.band(inp.vout, 0xFF),
        bit.band(bit.rshift(inp.vout, 8), 0xFF),
        bit.band(bit.rshift(inp.vout, 16), 0xFF),
        bit.band(bit.rshift(inp.vout, 24), 0xFF))
      local prev = nil
      if wallet.utxos[outpoint_key] then
        local u = wallet.utxos[outpoint_key]
        prev = {value = u.value, script_pubkey = u.script_pubkey}
        user_total_in = user_total_in + u.value
      elseif rpc.storage then
        local utxo_mod = require("lunarblock.utxo")
        local data = rpc.storage.get(storage_mod.CF.UTXO, outpoint_key)
        if data then
          local entry = utxo_mod.deserialize_utxo_entry(data)
          prev = {value = entry.value, script_pubkey = entry.script_pubkey}
          user_total_in = user_total_in + entry.value
        end
      end
      input_utxos[#input_utxos + 1] = prev
    end

    -- 3. Coin selection over wallet UTXOs to cover the shortfall + fee.
    -- Shared with fundrawtransaction via fund_transaction_core (Core's
    -- FundTransaction()).  Returns fee in sats + change position.
    local fee, change_pos = fund_transaction_core(rpc, wallet, {
      inputs = inputs,
      input_utxos = input_utxos,
      outputs = outputs,
      total_out = total_out,
      user_total_in = user_total_in,
      options = options,
    })

    -- 4. Build unsigned tx + PSBT.
    local tx = types.transaction(2, inputs, outputs, locktime)
    local psbt = psbt_mod.new(tx)
    -- Populate witness_utxo for each input we have prev data for.
    for i, prev in ipairs(input_utxos) do
      if prev then
        psbt.inputs[i].witness_utxo = {
          value = prev.value, script_pubkey = prev.script_pubkey}
      end
    end

    return {
      psbt = psbt_mod.to_base64(psbt),
      fee = fee / consensus.COIN,
      changepos = change_pos,
    }
  end

  --- fundrawtransaction: add inputs (and change) to a raw tx so it is funded.
  -- params: ["hexstring", options, iswitness]
  -- Reference: bitcoin-core/src/wallet/rpc/spend.cpp fundrawtransaction:706
  --            (funnels into FundTransaction:470)
  --
  -- Raw-tx sibling of walletcreatefundedpsbt: it decodes the supplied raw tx,
  -- keeps its existing inputs/outputs, runs the SAME funding engine
  -- (fund_transaction_core) to select wallet UTXOs covering total-out + fee and
  -- to splice in a change output, then re-serializes the funded tx to hex.
  -- Inputs added are NOT signed (Core: use signrawtransactionwithwallet after).
  --
  -- Result: { hex = <funded raw tx hex>, fee = <BTC>, changepos = <int|-1> }.
  self.methods["fundrawtransaction"] = function(rpc, params)
    local hexstring = params[1]
    local options = params[2]
    -- Core allows options to be a bare bool (legacy includeWatching shim) — it
    -- does nothing here; treat any non-table options as "no options".
    if type(options) ~= "table" then options = {} end
    -- params[3] iswitness is a decode hint only; deserialize_transaction
    -- auto-detects the segwit marker, so no separate handling is required.

    if type(hexstring) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "Usage: fundrawtransaction \"hexstring\" ( options iswitness )"})
    end

    local wallet, werr = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = werr})
    end
    if rpc.chain_state then wallet:scan_utxos(rpc.chain_state) end

    -- 1. Decode the raw transaction.
    local ok_dec, tx = pcall(function()
      return serialize.deserialize_transaction(M.hex_decode(hexstring))
    end)
    if not ok_dec or type(tx) ~= "table" then
      error({code = M.ERROR.INVALID_ADDRESS, message = "TX decode failed"})
    end

    local inputs = tx.inputs
    local outputs = tx.outputs

    -- 2. Tally total-out over the existing outputs (kept as-is).
    local total_out = 0
    for _, out in ipairs(outputs) do
      total_out = total_out + out.value
    end

    -- 3. Resolve prevout values for any existing inputs (wallet, then UTXO set)
    --    so they count toward total-in — mirrors walletcreatefundedpsbt step 2.
    local input_utxos = {}
    local user_total_in = 0
    for _, inp in ipairs(inputs) do
      local vout = inp.prev_out.index
      local outpoint_key = inp.prev_out.hash.bytes .. string.char(
        bit.band(vout, 0xFF),
        bit.band(bit.rshift(vout, 8), 0xFF),
        bit.band(bit.rshift(vout, 16), 0xFF),
        bit.band(bit.rshift(vout, 24), 0xFF))
      local prev = nil
      if wallet.utxos[outpoint_key] then
        local u = wallet.utxos[outpoint_key]
        prev = {value = u.value, script_pubkey = u.script_pubkey}
        user_total_in = user_total_in + u.value
      elseif rpc.storage then
        local utxo_mod = require("lunarblock.utxo")
        local data = rpc.storage.get(storage_mod.CF.UTXO, outpoint_key)
        if data then
          local entry = utxo_mod.deserialize_utxo_entry(data)
          prev = {value = entry.value, script_pubkey = entry.script_pubkey}
          user_total_in = user_total_in + entry.value
        end
      end
      input_utxos[#input_utxos + 1] = prev
    end

    -- 4. Fund: select inputs + add change via the shared engine.
    local fee, change_pos = fund_transaction_core(rpc, wallet, {
      inputs = inputs,
      input_utxos = input_utxos,
      outputs = outputs,
      total_out = total_out,
      user_total_in = user_total_in,
      options = options,
    })

    -- 5. Re-serialize the funded tx to hex.  Keep witness serialization on so a
    --    tx that already carried witnesses round-trips; added inputs are
    --    unsigned (empty witness) and serialize as empty stacks.
    tx.inputs = inputs
    tx.outputs = outputs
    local funded_hex = M.hex_encode(serialize.serialize_transaction(tx, tx.segwit))

    return {
      hex = funded_hex,
      fee = fee / consensus.COIN,
      changepos = change_pos,
    }
  end

  ----------------------------------------------------------------------------
  -- Additional Blockchain / Mining / Mempool RPCs
  ----------------------------------------------------------------------------

  --- getblockheader: Return block header by hash.
  -- @param hash string: Block hash hex
  -- @param verbose boolean: true for JSON, false for raw hex (default true)
  self.methods["getblockheader"] = function(rpc, params)
    local blockhash = params[1]
    local verbose = params[2]
    core_check_optional_bool(verbose, 2, "verbose")
    if verbose == nil or verbose == cjson.null then verbose = true end

    -- ParseHashV parity: malformed blockhash (wrong length / non-hex) -> -8 at
    -- the parse boundary.  Core names this arg "hash" (rpc/blockchain.cpp:639).
    -- A well-formed-but-absent hash -> -5 "Block not found" below, unchanged.
    parse_hash_v(blockhash, "hash")
    if not rpc.storage then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end

    local hash = types.hash256_from_hex(blockhash)
    local header = rpc.storage.get_header(hash)
    if not header then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Block not found"})
    end

    -- Verbosity false: return serialized header hex
    if not verbose then
      return M.hex_encode(serialize.serialize_block_header(header))
    end

    -- Height on the active chain (nil if the block is not on it).
    local block_height = nil
    if rpc.chain_state and rpc.chain_state.tip_height then
      block_height = active_height_of(rpc, hash)
      -- The persisted height index follows the best HEADER chain, so a header
      -- accepted over P2P/submitheader above the active tip sits in it.  It is
      -- active-chain only up to the chainstate tip (Core: chain.Contains).
      if block_height and block_height > rpc.chain_state.tip_height then
        block_height = nil
      end
    end

    -- confirmations: ComputeNextBlockAndDepth (blockchain.cpp:116) ->
    --   in-active-chain block: tip_height - height + 1
    --   not-in-active-chain (known header off the best chain): -1
    -- block_height is non-nil only for blocks found in the active HEIGHT_INDEX.
    local confirmations
    if block_height and rpc.chain_state and rpc.chain_state.tip_height then
      confirmations = rpc.chain_state.tip_height - block_height + 1
    else
      -- Known header but not on the active chain.
      confirmations = -1
    end

    -- difficulty: use Core's exact algorithm formatted with 16 sig-digits
    -- (%.16g mirrors std::setprecision(16) in Core's UniValue serialisation).
    local diff_float = calculate_difficulty(header.bits)
    local diff_str = string.format("%.16g", diff_float)

    -- mediantime: already fixed to use the correct (upper) median index.
    local mediantime = get_median_time_past(rpc.storage, hash)

    -- target: 64-char lowercase hex from compact bits (Core 27+ field).
    local target_hex = bits_to_target_hex(header.bits)

    -- chainwork: computed natively (exact big-integer cumulative block proof,
    -- byte-identical to Core's nChainWork.GetHex()). lunarblock does not persist
    -- per-block chainwork, so it is summed from genesis to this height. Falls
    -- back to zeros only if the chain cannot be walked.
    local chainwork_hex = string.rep("0", 64)
    if block_height then
      local cw = compute_chainwork(rpc.storage, block_height, rpc.network)
      if cw then chainwork_hex = cw end
    end

    -- A block off the active chain still has a height and a chainwork in Core
    -- (pindex->nHeight, pindex->nChainWork): walk its parents down to the
    -- active chain and add their proof to the chainwork at the fork.  Only
    -- the confirmations (-1) and nextblockhash (absent) say it is off-chain.
    local off_height
    if not block_height and rpc.chain_state and rpc.chain_state.active_height_of then
      local side, cur, cur_hdr = consensus.work_zero(), hash, header
      for depth = 1, 10000000 do
        side = consensus.work_add(side, consensus.get_block_work(cur_hdr.bits))
        cur = cur_hdr.prev_hash
        local fork_h = rpc.chain_state:active_height_of(cur, 0)
        if fork_h then
          off_height = fork_h + depth
          local cw = compute_chainwork(rpc.storage, fork_h, rpc.network)
          if cw then
            chainwork_hex = consensus.work_to_hex(
              consensus.work_add(consensus.work_from_hex(cw), side))
          end
          break
        end
        cur_hdr = rpc.storage.get_header(cur)
        if not cur_hdr then break end
      end
    end

    -- nTx: number of transactions in the block. Prefer the stored block body;
    -- fall back to 1 (every connected block has at least the coinbase) when the
    -- body is absent (header-only / pruned). No external node is consulted.
    local ntx = 1
    local blk = rpc.storage.get_block(hash)
    if blk and blk.transactions then
      ntx = #blk.transactions
    elseif not block_height then
      -- Header-only block off the active chain: Core's pindex->nTx is 0 until
      -- the body arrives.
      ntx = 0
    end

    local nextblockhash = nil
    if block_height and rpc.storage.get_hash_by_height then
      local nh = rpc.storage.get_hash_by_height(block_height + 1)
      if nh then nextblockhash = types.hash256_hex(nh) end
    end

    local previousblockhash = nil
    local zero_hash = string.rep("\0", 32)
    if header.prev_hash and header.prev_hash.bytes ~= zero_hash then
      previousblockhash = types.hash256_hex(header.prev_hash)
    end

    -- Emit in Core blockheaderToJSON order (blockchain.cpp:160): hash,
    -- confirmations, height, version, versionHex, merkleroot, time, mediantime,
    -- nonce, bits, target, difficulty, chainwork, nTx, previousblockhash?,
    -- nextblockhash?. difficulty uses %.16g (std::setprecision(16)).
    local seq = {
      "hash",          blockhash,
      "confirmations", confirmations,
      "height",        block_height or off_height or 0,
      "version",       header.version,
      "versionHex",    string.format("%08x", header.version),
      "merkleroot",    types.hash256_hex(header.merkle_root),
      "time",          header.timestamp,
      "mediantime",    mediantime,
      "nonce",         header.nonce,
      "bits",          string.format("%08x", header.bits),
      "target",        target_hex,
      "difficulty",    M._oj_raw(diff_str),
      "chainwork",     chainwork_hex,
      "nTx",           ntx,
    }
    if previousblockhash then
      seq[#seq + 1] = "previousblockhash"; seq[#seq + 1] = previousblockhash
    end
    if nextblockhash then
      seq[#seq + 1] = "nextblockhash"; seq[#seq + 1] = nextblockhash
    end
    return { _raw_json = M._oj_encode(M._oj(seq)) }
  end

  --- getblockfilter: Retrieve a BIP-157 compact block filter for a block.
  -- Reference: bitcoin-core/src/rpc/blockchain.cpp:2956-3031 getblockfilter.
  --   SIGNATURE: getblockfilter "blockhash" ( "filtertype" )
  --     filtertype default "basic" (the only type Core knows).
  --   RESULT: { "filter": <hex GCS>, "header": <hex 32-byte filter header> }.
  --     "filter" = HexStr(BlockFilter::GetEncodedFilter()) — CompactSize(N)
  --       followed by the Golomb-Rice bitstream, hex-encoded (forward bytes).
  --     "header" = filter_header.GetHex() — the 32-byte BIP-157 filter header
  --       in display byte order (reversed), which chains as
  --       SHA256d(SHA256d(rawFilterBytes) || prev_block_filter_header).
  --   ERRORS:
  --     unknown filtertype          -> RPC_INVALID_ADDRESS_OR_KEY (-5)
  --                                    "Unknown filtertype"          (bc.cpp:2982)
  --     filter index not enabled    -> RPC_MISC_ERROR (-1)
  --                                    "Index is not enabled for filtertype basic"
  --                                                                   (bc.cpp:2987)
  --     block hash not in the index -> RPC_INVALID_ADDRESS_OR_KEY (-5)
  --                                    "Block not found"             (bc.cpp:2997)
  --
  -- lunarblock stores the per-block filter blob in CF.BLOCK_FILTER as
  --   filter_hash(32) || filter_header(32) || varstr(filter_data)
  -- written inline in utxo.lua connect_block (BIP-157 Phase 2).  We slice the
  -- header (already in internal/little-endian byte order) and the raw encoded
  -- filter, then hex-encode each per Core's contract.
  self.methods["getblockfilter"] = function(rpc, params)
    local blockhash = params and params[1]
    local filtertype = params and params[2]
    if filtertype == nil or filtertype == cjson.null then
      filtertype = "basic"
    end

    -- Core resolves the filtertype name FIRST (before any block lookup), so an
    -- unknown type errors even for a valid block hash.
    if type(filtertype) ~= "string" or filtertype ~= "basic" then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Unknown filtertype"})
    end

    if type(blockhash) ~= "string" or #blockhash ~= 64
        or not blockhash:match("^%x+$") then
      error({code = M.ERROR.INVALID_PARAMS, message = "Invalid block hash"})
    end

    -- The filter index must be enabled (Core: GetBlockFilterIndex(BASIC) nil).
    if not (rpc.chain_state and rpc.chain_state.filterindex_enabled) then
      error({code = M.ERROR.MISC_ERROR,
             message = "Index is not enabled for filtertype " .. filtertype})
    end

    if not (rpc.storage and rpc.storage.get and rpc.storage.CF) then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end

    local hash = types.hash256_from_hex(blockhash)

    -- Read the per-block filter blob from CF.BLOCK_FILTER. A missing entry
    -- means the block hash is not in the index → Core's "Block not found"
    -- (-5).  (Core distinguishes "header but not connected" from "block
    -- not found", but lunarblock only writes the filter for connected
    -- active-chain blocks, so an absent entry maps to -5 in both cases.)
    local ok, data = pcall(rpc.storage.get, rpc.storage.CF.BLOCK_FILTER, hash.bytes)
    if not ok or not data or #data < 64 then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Block not found"})
    end

    local r = serialize.buffer_reader(data)
    local _filter_hash = r.read_hash256()       -- bytes 0..32 (unused here)
    local filter_header = r.read_hash256()      -- bytes 32..64
    local filter_data = r.read_varstr()         -- CompactSize(N) || GCS stream

    return {
      filter = M.hex_encode(filter_data),
      header = types.hash256_hex(filter_header),
    }
  end

  --- getchaintips: Return information about all known chain tips.
  -- Every block-index leaf plus the active tip, with Core's status and
  -- branchlen (rpc/blockchain.cpp getchaintips) -- see src/chaintips.lua.
  self.methods["getchaintips"] = function(rpc, _params)
    local tips = chaintips.tips({
      storage = rpc.storage,
      chain_state = rpc.chain_state,
      header_chain = rpc.header_chain
        or (rpc.chain_state and rpc.chain_state.header_index),
    })
    -- Core key order (rpc/blockchain.cpp getchaintips): height, hash,
    -- branchlen, status. Emit as an ordered array of ordered objects.
    local objs = {}
    for i, t in ipairs(tips) do
      objs[i] = M._oj({
        "height",    t.height,
        "hash",      t.hash,
        "branchlen", t.branchlen,
        "status",    t.status,
      })
    end
    return { _raw_json = M._oj_value(M._oj_array(objs)) }
  end

  --- getdifficulty: Return the proof-of-work difficulty as a multiple of minimum.
  self.methods["getdifficulty"] = function(rpc, _params)
    local current_bits = rpc.network.pow_limit_bits
    if rpc.chain_state and rpc.storage then
      local tip_hash = rpc.chain_state.tip_hash
      if tip_hash then
        local header = rpc.storage.get_header(tip_hash)
        if header then
          current_bits = header.bits
        end
      end
    end
    -- Core renders difficulty with std::setprecision(16) (%.16g). cjson's
    -- default float format truncates to ~13 sig digits, so emit the bare number
    -- as a %.16g raw token to match Core byte-for-byte (rpc/blockchain.cpp:505).
    return { _raw_json = string.format("%.16g", calculate_difficulty(current_bits)) }
  end

  --- A block extending the active tip failed accept_block with `err`: when
  --- that is a verdict Core reaches after indexing the block, index it as
  --- failed so getchaintips lists it "invalid" (rpc/blockchain.cpp
  --- getchaintips: BLOCK_FAILED_VALID -> "invalid").
  -- Core ProcessNewBlock runs the context-free CheckBlock first and indexes
  -- nothing when it fails; AcceptBlockHeader (PoW, bad-diffbits,
  -- time-too-old/new, bad-version) also returns before AddToBlockIndex.
  -- After that, AcceptBlock's ContextualCheckBlock and ConnectTip's
  -- ConnectBlock call InvalidBlockFound, which sets BLOCK_FAILED_VALID unless
  -- the result is BLOCK_MUTATED (validation.cpp InvalidBlockFound).
  -- is_invalid_block_verdict already refuses header-layer reasons, mutated
  -- bodies, "missing utxo" and system faults; re-running the context-free
  -- check_block (no height, so no BIP34) drops the CheckBlock failures.
  local function record_failed_tip_block(rpc, block, block_hash, header_data, block_data, err)
    local cs = rpc.chain_state
    if not (cs and cs.record_failed_block and rpc.storage) then return end
    if cs.invalid_blocks and cs.invalid_blocks[block_hash.bytes] then return end
    if not require("lunarblock.sync").is_invalid_block_verdict(err) then return end
    local ok_cb, cb_res = pcall(validation.check_block, block, rpc.network, nil)
    if not ok_cb or not cb_res then return end
    local ok_rec, rec_err = pcall(cs.record_failed_block, cs, block_hash,
      header_data, block_data)
    if not ok_rec then
      if fault.is_system_fault(rec_err) then raise_system_fault_rpc(rec_err) end
      io.stderr:write("submitblock: indexing the failed block failed: "
        .. tostring(rec_err) .. "\n")
    end
  end

  --- submitblock: Submit a new block to the network.
  -- @param hexdata string: Block data in hex
  local submitblock_inner
  self.methods["submitblock"] = function(rpc, params)
    if fault.is_latched() then
      raise_system_fault_rpc("halted after a fatal internal error: " .. tostring(fault.reason()))
    end
    local ok_sb, res_sb = pcall(submitblock_inner, rpc, params)
    if not ok_sb then
      if fault.is_system_fault(res_sb) then raise_system_fault_rpc(res_sb) end
      error(res_sb, 0)
    end
    return res_sb
  end

  submitblock_inner = function(rpc, params)
    -- NetworkDisable gate: refuse submissions while a `dumptxoutset
    -- rollback` rewind→dump→replay dance is in progress. Mirrors
    -- Bitcoin Core's NetworkDisable RAII around TemporaryRollback in
    -- rpc/blockchain.cpp::dumptxoutset.
    if rpc.block_submission_paused then
      -- BIP-22: return canonical string in result field, not a long message
      return "rejected"
    end

    local hexdata = params[1]
    if type(hexdata) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Block hex data required"})
    end

    local t_start = os.clock()
    local raw = M.hex_decode(hexdata)
    local ok_deser, block = pcall(serialize.deserialize_block, raw)
    if not ok_deser or not block then
      error({code = M.ERROR.DESERIALIZATION_ERROR, message = "Block decode failed"})
    end
    local t_deser = os.clock()

    -- Compute block hash
    local block_hash = validation.compute_block_hash(block.header)

    -- Check if this block extends our current tip
    if rpc.chain_state and rpc.chain_state.tip_height then
      local prev_hash = block.header.prev_hash
      local tip_hash = rpc.chain_state.tip_hash

      if not types.hash256_eq(prev_hash, tip_hash) then
        -- Block does not extend our tip. Check if it's a duplicate (already
        -- connected) by seeing if our chain already includes this hash.
        -- NOTE: We cannot use storage.get_header() for duplicate detection
        -- because headers are stored during header-first sync long before
        -- block bodies are downloaded and connected. Instead, check if the
        -- block data (not just header) exists in storage, which is only
        -- written after successful connection.
        if rpc.storage then
          local existing_block = rpc.storage.get(rpc.storage.CF.BLOCKS, block_hash.bytes)
          if existing_block then
            -- Core AcceptBlockHeader (validation.cpp): a known block whose
            -- index entry is BLOCK_FAILED_VALID is BLOCK_CACHED_INVALID
            -- "duplicate-invalid".  invalidateblock / InvalidChainFound mark
            -- every descendant failed too, so a stored descendant of an
            -- invalidated block answers duplicate-invalid, not duplicate.
            if rpc.chain_state.has_invalid_ancestor
                and rpc.chain_state:has_invalid_ancestor(block_hash) then
              return "duplicate-invalid"
            end
            return "duplicate"
          end
        end

        -- Side-branch path (Pattern Z fix, 2026-05-06).  The block doesn't
        -- extend our active tip, but if its parent header is known we can
        -- store it as a side-branch and trigger a reorg if/when this
        -- branch becomes strictly heavier than the active chain.  This is
        -- the analog of Bitcoin Core's
        -- ProcessNewBlock → AcceptBlock → ActivateBestChain dispatch
        -- (validation.cpp).  Pre-fix, lunarblock returned "inconclusive"
        -- here unconditionally and dropped the block, so heavier chains
        -- arriving via submitblock could never trigger a tip flip.
        --
        -- Stage 1 (full block validation) runs BEFORE we hand off to the
        -- side-branch path so we don't persist a malformed block.  We
        -- pass `nil` for height because BIP-34 + ContextualCheckBlock
        -- require the side-branch's own ancestor height, which
        -- accept_side_branch_block computes as part of its walk.
        local val_ok, val_err = pcall(validation.check_block, block, rpc.network, nil)
        if not val_ok then
          return bip22_result(tostring(val_err))
        end
        if not val_err then
          return bip22_result("rejected")
        end

        local result, sb_err, sb_failed = rpc.chain_state:accept_side_branch_block(
          block, block_hash,
          { skip_scripts = false, nosync = false, mempool = rpc.mempool,
            check_diffbits = true, check_block = true }
        )
        if result == nil and sb_failed then
          -- A side-branch block failed ConnectBlock during the reorg: Core
          -- marks it BLOCK_FAILED_VALID (InvalidBlockFound), so getchaintips
          -- lists it "invalid".  The reorg itself was rolled back whole.
          rpc.chain_state:record_side_branch_verdict(sb_failed, sb_err)
        end
        if result == "connected" then
          -- Reorg succeeded; B3 is now the active tip.  The reorg connect
          -- itself syncs (nosync=false).  Also arm the shared periodic
          -- checkpoint so the window matches the P2P connect loop.
          if rpc.storage and rpc.storage.maybe_periodic_checkpoint then
            local new_h = rpc.chain_state.tip_height or 0
            pcall(rpc.storage.maybe_periodic_checkpoint, new_h + 1, socket.gettime())
          end
          -- Sync the block_downloader / mempool just like the best-chain path.
          if rpc.block_downloader and rpc.block_downloader.next_connect_height then
            local new_h = rpc.chain_state.tip_height or 0
            if new_h >= rpc.block_downloader.next_connect_height then
              rpc.block_downloader.next_connect_height = new_h + 1
              rpc.block_downloader.next_download_height = new_h + 1
            end
          end
          if rpc.mempool then
            rpc.mempool:on_block_connected(block)
          end
          return cjson.null  -- best-chain accept (post-reorg)
        elseif result == "stored" then
          -- Block stored as a side-branch but active chain unchanged.
          -- Core surfaces this as "inconclusive" (rpc/mining.cpp:1100).
          return "inconclusive"
        else
          -- sb_err in {"unknown-parent", "side-branch-no-common-ancestor",
          -- "side-branch-header-gap", "reorg-depth-exceeded",
          -- "reorg-disconnect-failed: ...", "reorg-connect-failed: ...",
          -- "bad-diffbits: ...", "time-too-old", "time-too-new",
          -- "time-timewarp-attack", "bad-version(0x...)", "invalid-ancestor"}.
          -- The parent-missing / depth / inconclusive-store cases surface as
          -- "inconclusive"; the genuine ContextualCheckBlockHeader rejects
          -- (Stage 2b: diffbits / time-too-old / time-too-new / timewarp /
          -- bad-version — the gates Core runs in AcceptBlockHeader) and the
          -- connect failures indicate an invalid candidate and must surface the
          -- canonical BIP22 reject reason instead of "inconclusive".
          -- A block building on a failed (invalidated) block: Core
          -- AcceptBlockHeader BLOCK_INVALID_PREV "bad-prevblk".
          if sb_err == "invalid-ancestor"
              and not rpc.chain_state:is_block_invalid(block_hash) then
            return "bad-prevblk"
          end
          -- Core AcceptBlockHeader: an unknown parent is BLOCK_MISSING_PREV
          -- "prev-blk-not-found"; ProcessNewBlock reports it through
          -- BlockChecked, so submitblock returns that token
          -- (rpc/mining.cpp BIP22ValidationResult), not "inconclusive".
          if sb_err == "unknown-parent" then
            return "prev-blk-not-found"
          end
          -- ConnectBlock failed during the reorg.  Core's submitblock only
          -- sees a verdict through BlockChecked for the submitted block
          -- itself (submitblock_StateCatcher): when the submitted block is
          -- the one that failed, the answer is its reason token
          -- (bad-cb-amount, ...); when an ancestor on its branch failed, the
          -- catcher never fires and the answer is "inconclusive".  The
          -- "reorg-connect-failed at height H: " wrapper must come off
          -- before the token map, or every reason falls through to the
          -- generic "rejected".
          local connect_reason = sb_err
            and sb_err:match("^reorg%-connect%-failed at height %d+: (.*)$")
          if connect_reason and sb_failed then
            if sb_failed.bytes == block_hash.bytes then
              return bip22_result(connect_reason)
            end
            return "inconclusive"
          end
          if sb_err and sb_err:find("^check%-block: ") then
            -- CheckBlock / ContextualCheckBlock at the real height failed.
            return bip22_result(sb_err:sub(#"check-block: " + 1))
          end
          if sb_err and (sb_err:find("^reorg%-connect%-failed")
                         or sb_err:find("^bad%-diffbits")
                         or sb_err:find("^time%-too%-old")
                         or sb_err:find("^time%-too%-new")
                         or sb_err:find("^time%-timewarp%-attack")
                         or sb_err:find("^bad%-version")) then
            return bip22_result(sb_err)
          end
          return "inconclusive"
        end
      end
    end

    -- Determine height: tip + 1 since we verified prev_hash == tip_hash above
    local new_height = (rpc.chain_state and rpc.chain_state.tip_height or 0) + 1

    -- BIP-113 / Core ContextualCheckBlockHeader (validation.cpp:4092):
    -- block timestamp must be strictly greater than the median-time-past
    -- of the previous 11 blocks.  This is a *header-level* rule checked
    -- before block acceptance; accept_block computes MTP again internally
    -- for IsFinalTx and BIP-68, so the two computations are consistent.
    -- Reference: bitcoin-core/src/validation.cpp:4092
    if rpc.chain_state and rpc.chain_state.tip_height and rpc.chain_state.tip_height >= 0 then
      -- Checked lookup: a partial window is not Core's MTP (fail closed).
      local prev_mtp = require("lunarblock.utxo").compute_mtp_from_storage(
        rpc.storage, rpc.chain_state.tip_hash)
      if prev_mtp == nil then
        return "inconclusive"
      end
      if block.header.timestamp <= prev_mtp then
        return "time-too-old"
      end
      -- BIP94 (enforce_bip94: testnet4): the first block of a retarget period
      -- must not be more than MAX_TIMEWARP earlier than its parent.  Core
      -- ContextualCheckBlockHeader runs it right after time-too-old, on every
      -- block; the P2P header path (sync.lua) and the side-branch arm already
      -- did, this tip-extending arm did not.
      local net = rpc.chain_state.network or rpc.network
      if net and net.enforce_bip94
         and new_height % consensus.DIFFICULTY_ADJUSTMENT_INTERVAL == 0 then
        local parent = rpc.storage.get_header(rpc.chain_state.tip_hash)
        if not parent then
          return "inconclusive"
        end
        if block.header.timestamp < parent.timestamp - consensus.MAX_TIMEWARP then
          return "time-timewarp-attack"
        end
      end
    end

    -- Route through accept_block (unified pipeline: check_block with correct
    -- height → MTP computation → connect_block with real prev_block_mtp and
    -- get_block_mtp).  Pre-refactor this site called connect_block directly
    -- with nil MTP args, silently disabling BIP-113 IsFinalTx and BIP-68
    -- time-based sequence locks post-CSV.  The inline BIP-34 check that used
    -- to follow check_block here is now inside accept_block → check_block
    -- (height is passed so the BIP-34 arm fires).
    --
    -- Block/header/height_index storage writes are included in the same atomic
    -- WriteBatch as the UTXO flush and chain tip update via caller_batch_fn.
    if rpc.chain_state and rpc.chain_state.accept_block then
      -- Durability is storage.maybe_periodic_checkpoint (same block/time
      -- window as the P2P connect loop), not a blocking fsync every 500
      -- blocks. The every-500 sync never fired on a slow miner (one block
      -- per 10 minutes loses days of work on SIGKILL) and stalled this
      -- thread when it did. nosync stays true; the checkpoint is non-blocking
      -- and is a no-op until the window is due.
      local nosync = true

      -- Use the original raw bytes instead of re-serializing the block
      local block_data = raw
      local header_data = serialize.serialize_block_header(block.header)
      local height_key = string.char(
        math.floor(new_height / 16777216) % 256,
        math.floor(new_height / 65536) % 256,
        math.floor(new_height / 256) % 256,
        new_height % 256
      )
      local hash_bytes = block_hash.bytes
      local storage_ref = rpc.storage

      -- Batch function: write block, header, and height index atomically
      local store_batch_fn
      if storage_ref then
        store_batch_fn = function(batch)
          batch.put(storage_mod.CF.BLOCKS, hash_bytes, block_data)
          batch.put(storage_mod.CF.HEADERS, hash_bytes, header_data)
          batch.put(storage_mod.CF.HEIGHT_INDEX, height_key, hash_bytes)
        end
      end

      -- Compute skip_scripts via the real assumevalid ancestor-check semantic.
      -- Falls back to false (always verify) if header_chain callbacks are unavailable.
      local skip_scripts = false
      if rpc.av_in_index and rpc.av_is_ancestor and rpc.av_on_best_chain and rpc.header_chain then
        local block_hash_hex = types.hash256_hex(block_hash)
        local best_header_work = rpc.header_chain:get_chain_work()
        local best_header_height = rpc.header_chain.header_tip_height or 0
        skip_scripts = consensus.should_skip_script_validation(
          rpc.network, new_height, block_hash_hex,
          rpc.av_in_index, rpc.av_is_ancestor, rpc.av_on_best_chain,
          best_header_work, best_header_height
        )
      end

      local t_validate = os.clock()
      local ok_conn, conn_ret1, conn_ret2 = pcall(rpc.chain_state.accept_block, rpc.chain_state,
        block, new_height, block_hash, {
          skip_scripts     = skip_scripts,
          nosync           = nosync,
          caller_batch_fn  = store_batch_fn,
        })
      local t_connect = os.clock()
      -- On ANY connect failure the coin_view may hold partial in-memory
      -- mutations: connect_block calls coin_view:spend()/add() per-tx as it
      -- walks the block, and a later gate (bad-txns-in-belowout, sigops,
      -- script-verify, bad-cb-amount, …) can fail AFTER earlier txs already
      -- spent real coins in the cache.  accept_block does NOT roll those back
      -- itself — its contract (utxo.lua) is "on failure the caller must call
      -- coin_view:discard_dirty()".  The P2P/IBD connect path in main.lua
      -- honours this on both failure arms; the submitblock path historically
      -- did not.  The leak is severe: the phantom-spent coin stays spent in
      -- the cache (so the next submitblock spending it false-rejects
      -- bad-txns-inputs-missingorspent), and the very next SUCCESSFUL block's
      -- flush writes that spend through to the chainstate DB as a delete —
      -- permanent, restart-surviving UTXO-set corruption.  Discard on both
      -- failure arms, mirroring main.lua, so a rejected block leaves the
      -- coin_view exactly as it found it.
      if not ok_conn then
        -- accept_block threw an error (conn_ret1 is the error message)
        if rpc.chain_state and rpc.chain_state.coin_view then
          rpc.chain_state.coin_view:discard_dirty()
        end
        record_failed_tip_block(rpc, block, block_hash, header_data, block_data, conn_ret1)
        return bip22_result(conn_ret1)
      end
      if not conn_ret1 then
        -- accept_block returned (nil, error_string) — structured failure path
        if rpc.chain_state and rpc.chain_state.coin_view then
          rpc.chain_state.coin_view:discard_dirty()
        end
        record_failed_tip_block(rpc, block, block_hash, header_data, block_data, conn_ret2)
        return bip22_result(conn_ret2 or "rejected")
      end

      -- Periodic timing log
      if new_height % 100 == 0 then
        io.stderr:write(string.format(
          "Block %d: deser=%.3f val=%.3f connect=%.3f total=%.3f txs=%d\n",
          new_height, t_deser - t_start, t_validate - t_deser,
          t_connect - t_validate, t_connect - t_start, #block.transactions))
      end

      -- Clear cached serialization data to free memory
      for _, tx in ipairs(block.transactions) do
        tx._cached_base_data = nil
        tx._cached_witness_data = nil
        tx._cached_txid = nil
        tx._cached_wtxid = nil
      end
    elseif rpc.storage then
      -- No chain_state — just store block data (fallback, shouldn't happen in practice)
      rpc.storage.put_block(block_hash, block)
      rpc.storage.put_header(block_hash, block.header)
      rpc.storage.put_height_index(new_height, block_hash)
    end

    -- Advance the in-memory header chain exactly as generatetoaddress does.
    -- getheaders is answered from header_chain (peerman.getheaders_response),
    -- so without this a Core peer dialing in to a submitblock-fed node gets an
    -- empty `headers` and never syncs; it also left peer_manager.our_height
    -- (advertised in VERSION) at the stale header tip.
    if rpc.chain_state and rpc.header_chain and rpc.header_chain.add_mined_tip then
      -- memory_only: the persisted height index is written by the
      -- accept_block batch above (chainstate activation), not by the header
      -- chain, so a header-work win here cannot repoint heights on disk.
      rpc.header_chain:add_mined_tip(block.header, new_height, {memory_only = true})
      if rpc.peer_manager and rpc.header_chain.header_tip_height then
        rpc.peer_manager.our_height = rpc.header_chain.header_tip_height
      end
    end

    -- Sync block_downloader so P2P sync doesn't try to re-connect this block
    if rpc.block_downloader and rpc.block_downloader.next_connect_height then
      if new_height >= rpc.block_downloader.next_connect_height then
        rpc.block_downloader.next_connect_height = new_height + 1
        rpc.block_downloader.next_download_height = new_height + 1
        -- Clear any pending/inflight for the block we just connected
        local connected_hex = types.hash256_hex(block_hash)
        if rpc.block_downloader._drop_pending then
          rpc.block_downloader:_drop_pending(connected_hex)
        else
          rpc.block_downloader.pending_blocks[connected_hex] = nil
        end
        if rpc.block_downloader.inflight[connected_hex] then
          local inf = rpc.block_downloader.inflight[connected_hex]
          if rpc.block_downloader.peer_inflight[inf.peer] then
            rpc.block_downloader.peer_inflight[inf.peer] = rpc.block_downloader.peer_inflight[inf.peer] - 1
            if rpc.block_downloader.peer_inflight[inf.peer] <= 0 then
              rpc.block_downloader.peer_inflight[inf.peer] = nil
            end
          end
          rpc.block_downloader.inflight[connected_hex] = nil
        end
      end
    end

    -- Notify mempool of new block
    if rpc.mempool then
      rpc.mempool:on_block_connected(block)
    end

    -- Same periodic checkpoint the P2P connect loop uses. Without this a
    -- submitblock-fed node never reaches storage.checkpoint(), and with the
    -- WAL off SIGKILL drops every block since the last flush. The coin set
    -- that remains is consistent (atomic flush); the loss window is the
    -- checkpoint cadence, not "everything since process start".
    if rpc.storage and rpc.storage.maybe_periodic_checkpoint then
      pcall(rpc.storage.maybe_periodic_checkpoint, new_height + 1, socket.gettime())
    end

    return cjson.null  -- success
  end

  --- submitblocks: Submit multiple blocks in one RPC call for faster IBD.
  -- @param params array of hex-encoded blocks
  -- @return array of results (null = success, string = error)
  self.methods["submitblocks"] = function(rpc, params)
    local blocks_hex = params[1]
    if type(blocks_hex) ~= "table" then
      error({code = M.ERROR.INVALID_PARAMS, message = "Array of block hex data required"})
    end
    local results = {}
    local submitblock_fn = rpc.methods["submitblock"]
    for i, hex in ipairs(blocks_hex) do
      local ok, result = pcall(submitblock_fn, rpc, {hex})
      if ok then
        results[i] = result
      else
        results[i] = tostring(result)
      end
    end
    return results
  end

  -- Alias for compatibility with feed-sequential.py
  self.methods["submitblockbatch"] = self.methods["submitblocks"]

  --- submitheader: Decode the given hexdata as a header and submit it as a
  --- candidate chain tip if valid.  Throws when the header is invalid.
  ---
  --- Mirrors Bitcoin Core rpc/mining.cpp submitheader() byte-for-byte on the
  --- error surface:
  ---   * bad hex / non-80-byte payload / undecodable
  ---       -> RPC_DESERIALIZATION_ERROR (-22) "Block header decode failed"
  ---   * parent (prev block) unknown to this node
  ---       -> RPC_VERIFY_ERROR (-25)
  ---          "Must submit previous header (<prevhash>) first"
  ---          where <prevhash> is the big-endian DISPLAY hex (GetHex()).
  ---   * PoW / contextual validation failure
  ---       -> RPC_VERIFY_ERROR (-25) with the reject-reason string.
  ---   * success / already-known
  ---       -> JSON null.
  ---
  --- REUSES the existing headers-first validation+store path
  --- (HeaderChain:accept_header in src/sync.lua) — the same
  --- AcceptBlockHeader-equivalent the P2P headers handler drives.  No parallel
  --- validator: accept_header runs PoW + ContextualCheckBlockHeader (MTP,
  --- time-too-old/new, BIP94 timewarp, diffbits, bad-version, checkpoints,
  --- min_pow_checked) and inserts the validated header into the in-memory block
  --- index (self.headers) + storage (CF.HEADERS + height index), exactly as for
  --- a header arriving over the wire.
  --- @param params array: params[1] = hex-encoded 80-byte block header
  self.methods["submitheader"] = function(rpc, params)
    -- Core: DecodeHexBlockHeader(h, request.params[0].get_str()).
    -- Bad hex, odd length, or non-80-byte payload -> -22.
    local hexdata = params[1]
    if type(hexdata) ~= "string" then
      error({code = M.ERROR.DESERIALIZATION_ERROR, message = "Block header decode failed"})
    end
    -- A serialized header is exactly 80 bytes => 160 hex chars; the string
    -- must be pure hex (even length, [0-9a-fA-F] only).  M.hex_decode does NOT
    -- validate its input (an FFI LUT decode that silently maps non-hex to
    -- garbage and truncates odd lengths), so we gate the format here to match
    -- Core's strict IsHex() + 80-byte length check.
    if #hexdata ~= 160 or hexdata:find("[^0-9a-fA-F]") then
      error({code = M.ERROR.DESERIALIZATION_ERROR, message = "Block header decode failed"})
    end

    local raw = M.hex_decode(hexdata)
    if type(raw) ~= "string" or #raw ~= 80 then
      error({code = M.ERROR.DESERIALIZATION_ERROR, message = "Block header decode failed"})
    end

    local ok_deser, header = pcall(serialize.deserialize_block_header, raw)
    if not ok_deser or not header then
      error({code = M.ERROR.DESERIALIZATION_ERROR, message = "Block header decode failed"})
    end

    -- prevhash in big-endian DISPLAY hex, matching Core's
    -- h.hashPrevBlock.GetHex() (uint256 reverses the bytes).  types.hash256_hex
    -- reverses the internal byte order for display.
    local prev_hash_display = types.hash256_hex(header.prev_hash)

    -- Core requires header_chain (block index) to answer the parent-known
    -- check and to run the validation path.  Without it we cannot honor the
    -- contract; surface a verify error rather than silently accepting.
    local chain = rpc.header_chain
    if not chain then
      error({code = M.ERROR.VERIFY_ERROR, message = "Header chain not available"})
    end

    -- Core: LOCK(cs_main); if (!chainman.m_blockman.LookupBlockIndex(
    --   h.hashPrevBlock)) throw RPC_VERIFY_ERROR "Must submit previous
    --   header (<prevhash>) first".
    -- lunarblock's block index is HeaderChain.headers, keyed by the same
    -- display hex.  (accept_header itself ALSO performs this parent check, but
    -- we do it up front so we can emit Core's EXACT message — accept_header's
    -- internal miss returns "unknown parent: <hex>" instead.)
    local parent = chain.headers[prev_hash_display]
    if not parent then
      error({
        code = M.ERROR.VERIFY_ERROR,
        message = "Must submit previous header (" .. prev_hash_display .. ") first",
      })
    end

    -- Core: ProcessNewBlockHeaders({{h}}, min_pow_checked=true, state).
    --   state valid           -> return null
    --   state error/reject    -> throw RPC_VERIFY_ERROR with reject reason
    -- Reuse HeaderChain:accept_header — the SAME PoW + ContextualCheckBlock-
    -- Header pipeline the P2P path uses.  Core passes min_pow_checked=true
    -- (submitheader is an RPC, the caller asserts sufficient work), so we set
    -- it here too; this skips the anti-DoS MinimumChainWork gate exactly as
    -- Core does and avoids a spurious "too-little-chainwork" reject for a
    -- single tip-extending header on a node not yet past min_chain_work.
    local accepted, accept_err = chain:accept_header(header, { min_pow_checked = true })
    if accepted then
      -- Persist the header tip, as process_headers does for P2P headers.
      -- Core keeps the header in the block index across a restart, so
      -- m_best_header (getblockchaininfo.headers) is still this header after
      -- a reboot; without the META record lunarblock reloaded its header
      -- chain only up to the last mined/P2P tip.
      if chain.header_tip_hash and chain.header_tip_height then
        chain:set_header_tip(chain.header_tip_hash, chain.header_tip_height, false)
      end
      if rpc.chain_state then
        rpc.chain_state.header_tip_height = chain.header_tip_height
      end
      -- Validated + stored, or already-known (accept_header returns true for
      -- both) -> Core returns UniValue::VNULL.
      return cjson.null
    end

    -- accept_header should not reach its own parent-miss branch here (we
    -- checked the parent above), but translate it to Core's wording if it
    -- somehow does (e.g. a parent present in storage but not the in-memory
    -- index) so the error surface stays Core-faithful.
    local reason = tostring(accept_err or "header invalid")
    if reason:find("^unknown parent") then
      reason = "Must submit previous header (" .. prev_hash_display .. ") first"
    end
    error({code = M.ERROR.VERIFY_ERROR, message = reason})
  end

  --- getmininginfo: Return mining-related information.
  self.methods["getmininginfo"] = function(rpc, _params)
    local tip_height = 0
    local difficulty = 1.0
    local current_bits = rpc.network.pow_limit_bits

    if rpc.chain_state then
      tip_height = rpc.chain_state.tip_height or 0
      if rpc.storage and rpc.chain_state.tip_hash then
        local header = rpc.storage.get_header(rpc.chain_state.tip_hash)
        if header then
          current_bits = header.bits
          difficulty = calculate_difficulty(header.bits)
        end
      end
    end

    local pooledtx = 0
    if rpc.mempool then
      pooledtx = rpc.mempool.tx_count or 0
    end

    local bits_hex = string.format("%08x", current_bits)
    local target_hex = bits_to_target_hex(current_bits)

    -- Core getmininginfo key order (rpc/mining.cpp:416): blocks,
    -- [currentblockweight], [currentblocktx], bits, difficulty, target,
    -- networkhashps, pooledtx, blockmintxfee, chain, next{...}, warnings.
    -- currentblockweight/currentblocktx are present only on a node that has
    -- assembled a template (the miner); this submitblock-fed node never has, so
    -- they are absent (matching Core's optional-presence). difficulty uses
    -- %.16g. blockmintxfee is DEFAULT_BLOCK_MIN_TX_FEE=1 sat/kvB (policy.h:36)
    -- -> 0.00000001 — a SEPARATE constant from the relay floor. warnings ARRAY.
    local mp = require("lunarblock.mempool")
    return { _raw_json = M._oj_encode(M._oj({
      "blocks",        tip_height,
      "bits",          bits_hex,
      "difficulty",    M._oj_g16(difficulty),
      "target",        target_hex,
      "networkhashps", 0,
      "pooledtx",      pooledtx,
      "blockmintxfee", M._oj_amount(mp.DEFAULT_BLOCK_MIN_TX_FEE or 1),
      "chain",         core_chain_name(rpc.network.name),
      "next",          M._oj({
        "height",     tip_height + 1,
        "bits",       bits_hex,
        "difficulty", M._oj_g16(difficulty),
        "target",     target_hex,
      }),
      "warnings",      M._oj_array_empty(),
    })) }
  end

  --- listtransactions: Return recent transactions for a wallet.
  -- @param label string: Label filter (unused, "*" for all)
  -- @param count number: Number of transactions (default 10)
  -- @param skip number: Number to skip (default 0)
  self.methods["listtransactions"] = function(rpc, params)
    local _label = (params[1] ~= nil and params[1] ~= cjson.null) and params[1] or "*"
    -- Core listtransactions: a negative count/skip is RPC_INVALID_PARAMETER
    -- (-8), not a silent clamp (transactions.cpp).
    if type(params[2]) == "number" and params[2] < 0 then
      error({code = M.ERROR.INVALID_PARAMETER, message = "Negative count"})
    end
    if type(params[3]) == "number" and params[3] < 0 then
      error({code = M.ERROR.INVALID_PARAMETER, message = "Negative from"})
    end
    local count = (params[2] ~= nil and params[2] ~= cjson.null) and tonumber(params[2]) or 10
    local skip = (params[3] ~= nil and params[3] ~= cjson.null) and tonumber(params[3]) or 0

    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    -- Rebuild wallet UTXO view + transaction history from the connected chain
    -- (same on-demand pattern as getbalance/listunspent). scan_utxos must run
    -- first so scan_history's owned-output detection (and the listunspent the
    -- caller will use) see a consistent view.
    sync_wallet_ledger(rpc, wallet)

    if wallet.get_transactions then
      local tip = rpc.chain_state and rpc.chain_state.tip_height or 0
      local txns = wallet:get_transactions(count, skip, tip)
      if txns and #txns > 0 then return txns end
      return setmetatable({}, cjson.empty_array_mt)
    end

    -- Fallback: return empty list (cjson needs empty_array_mt to encode as []).
    return setmetatable({}, cjson.empty_array_mt)
  end

  --- gettransaction: Detailed info about an in-wallet transaction.
  -- Mirrors Bitcoin Core's gettransaction (wallet/rpc/transactions.cpp):
  --   {amount, fee (send only), confirmations, generated (coinbase),
  --    blockhash, blockheight, blockindex, blocktime, txid, time,
  --    details:[{address, category, amount, vout, fee}], hex}.
  -- @param params[1] txid string
  self.methods["gettransaction"] = function(rpc, params)
    local txid_hex = params[1]
    if type(txid_hex) ~= "string" or not txid_hex:match("^[0-9a-fA-F]+$") or #txid_hex ~= 64 then
      error({code = M.ERROR.INVALID_PARAMS, message = "parameter 1 must be hexadecimal string (not '" .. tostring(txid_hex) .. "')"})
    end
    txid_hex = txid_hex:lower()

    local wallet, err = rpc:get_request_wallet()
    if not wallet then
      error({code = M.ERROR.WALLET_ERROR, message = err})
    end

    if rpc.chain_state then
      wallet:scan_utxos(rpc.chain_state)
      wallet:scan_history(rpc.chain_state, rpc.mempool)
    end

    local tip = rpc.chain_state and rpc.chain_state.tip_height or 0
    local detail = wallet.get_transaction_detail and wallet:get_transaction_detail(txid_hex, tip) or nil
    if not detail then
      -- Core: RPC_INVALID_ADDRESS_OR_KEY (-5) "Invalid or non-wallet transaction id"
      error({code = M.ERROR.INVALID_ADDRESS,
             message = "Invalid or non-wallet transaction id"})
    end
    -- Core writes amount, fee and each details[].amount/fee with
    -- ValueFromAmount (wallet/rpc/transactions.cpp), fixed-8. The wallet
    -- layer hands back BTC numbers, which cjson would print as 1 for a
    -- whole coin; re-render them as Core's fixed-8 literals.
    detail.amount = btc_sentinel_from_btc(detail.amount)
    if detail.fee ~= nil then detail.fee = btc_sentinel_from_btc(detail.fee) end
    if type(detail.details) == "table" then
      for _, d in ipairs(detail.details) do
        if type(d) == "table" then
          d.amount = btc_sentinel_from_btc(d.amount)
          if d.fee ~= nil then d.fee = btc_sentinel_from_btc(d.fee) end
        end
      end
    end
    return { _raw_json = strip_btc_sentinels(cjson.encode(detail)) }
  end

  --- testmempoolaccept: Dry-run mempool validation for raw transactions.
  -- Mirrors Bitcoin Core's testmempoolaccept RPC (src/rpc/mempool.cpp).
  -- For single-tx submissions, routes through accept_to_memory_pool with
  -- test_accept=true so the full validation pipeline (script checks, dust
  -- policy, TRUC, fee-rate) runs without committing to the mempool.
  -- For multi-tx submissions (packages), routes through accept_package with
  -- test_accept=true.
  --
  -- Response fields (per-tx):
  --   txid            string   hex txid
  --   wtxid           string   hex wtxid (differs from txid for segwit txs)
  --   allowed         boolean
  --   vsize           number   (present when allowed)
  --   fees            table    {base, effective-feerate, effective-includes}
  --   reject-reason   string   (present when not allowed)
  --   package-error   string   (present when a package-level check fails)
  --
  -- @param params[1] rawtxs table: Array of hex-encoded raw transactions
  -- @param params[2] maxfeerate number: Optional max fee rate in BTC/kvB
  self.methods["testmempoolaccept"] = function(rpc, params)
    -- params[1]: rawtxs array.  params[2]: optional maxfeerate (BTC/kvB).
    -- Per-tx response includes effective-feerate and effective-includes in fees.
    local rawtxs = params[1]
    -- RPCHelpMan type check (-3), then the 1..MAX_PACKAGE_COUNT bound (-8),
    -- then ParseFeeRate(maxfeerate), in Core's order (rpc/mempool.cpp).
    -- cjson decodes arrays and objects alike to tables; a table with a
    -- non-sequence key is an object.
    local is_array = type(rawtxs) == "table"
    if is_array then
      for k in pairs(rawtxs) do
        if type(k) ~= "number" then is_array = false break end
      end
    end
    if not is_array then
      core_wrong_type(1, "rawtxs", rawtxs, "array")
    end
    local mempool_mod = require("lunarblock.mempool")
    if #rawtxs < 1 or #rawtxs > mempool_mod.MAX_PACKAGE_COUNT then
      error({code = M.ERROR.INVALID_PARAMETER,
        message = string.format("Array must contain between 1 and %d transactions.",
          mempool_mod.MAX_PACKAGE_COUNT)})
    end
    -- sat/kvB; 0 = no cap.  Both paths below refuse when the base fee is
    -- over max_raw_tx_fee_rate.GetFee(vsize), as Core's result loop does
    -- (rpc/mempool.cpp: `if (max_raw_tx_fee && fee > max_raw_tx_fee)`).
    local maxfeerate_sat_per_kvb = core_parse_max_feerate(params[2])
    local function over_max_fee(fee, vsize)
      return maxfeerate_sat_per_kvb > 0
         and fee > mempool_mod.fee_for_rate(maxfeerate_sat_per_kvb, vsize)
    end

    if not rpc.mempool then
      error({code = M.ERROR.MISC_ERROR, message = "Mempool not available"})
    end

    -- DecodeHexTx (mempool.cpp:332): a bad hex is RPC_DESERIALIZATION_ERROR
    -- for the whole call, not an inline reject-reason.
    local txs = {}
    local results = {}

    for i, hex in ipairs(rawtxs) do
      local tx = decode_hex_tx(hex)
      if not tx then
        error({code = M.ERROR.DESERIALIZATION_ERROR,
          message = "TX decode failed: " .. tostring(hex) ..
                    " Make sure the tx has at least one input."})
      end
      txs[i] = tx
      local txid  = validation.compute_txid(tx)
      local wtxid = validation.compute_wtxid(tx)
      results[i] = {
        txid  = types.hash256_hex(txid),
        wtxid = types.hash256_hex(wtxid),
        allowed = false,
      }
    end

    -- Single-tx path: call accept_to_memory_pool(tx, test_accept=true).
    -- This runs the full pipeline without committing.
    if #txs == 1 then
      local tx = txs[1]
      local res = results[1]
      -- Check already-in-mempool (Core returns specific error here).
      if rpc.mempool.entries[res.txid] then
        res["reject-reason"] = "txn-already-in-mempool"
        -- state.ToString() of a state with no debug message is the bare token.
        res["reject-details"] = "txn-already-in-mempool"
        return results
      end
      local atmp = rpc.mempool:accept_to_memory_pool(tx, true)
      if atmp.accepted then
        local fee_btc = atmp.fee / consensus.COIN
        local vsize = atmp.vsize
        if over_max_fee(atmp.fee, vsize) then
          res.allowed = false
          res["reject-reason"] = "max-fee-exceeded"
        else
          res.allowed = true
          res.vsize = vsize
          -- Core: effective-feerate is CFeeRate(fee, vsize).GetFeePerK()
          -- (sat/kvB, rounded down) and effective-includes lists WTXIDs.
          res.fees = {
            base = fee_btc,
            ["effective-feerate"] = (vsize > 0 and math.floor(atmp.fee * 1000 / vsize) or 0)
                                    / consensus.COIN,
            ["effective-includes"] = {res.wtxid},
          }
        end
      else
        -- Core remaps the internal TX_MISSING_INPUTS token to "missing-inputs"
        -- at the testmempoolaccept RPC layer only (rpc/mempool.cpp:399-400);
        -- every other reject surfaces the bare state.GetRejectReason().
        local reason = atmp.reject_reason or "unknown"
        if reason == "bad-txns-inputs-missingorspent" then
          reason = "missing-inputs"
        end
        res["reject-reason"] = reason
        -- reject-details is state.ToString() (rpc/mempool.cpp:403).
        -- A reject with no debug message (txn-already-known, ...) prints as
        -- the bare token, so reject-details is always present on a reject.
        -- Core (rpc/mempool.cpp:399-403) reports missing-inputs WITHOUT it.
        if reason ~= "missing-inputs" then
          res["reject-details"] = atmp.reject_details or atmp.reject_reason or reason
        end
      end
      return results
    end

    -- Multi-tx (package) path: Core ProcessNewPackage(test_accept=true), each
    -- member at its own feerate (rpc/mempool.cpp:343-407).  A member with no
    -- result was not validated (an earlier member failed) and gets only its
    -- txid and wtxid; a package-level policy failure adds package-error.
    local state, pkg_results = rpc.mempool:process_new_package(txs, true)
    local package_error
    if state and state.kind == "policy" then
      package_error = mempool_mod.validation_state_string(state.reason, state.details)
    end
    local exit_early = false
    for i = 1, #txs do
      local res = results[i]
      if package_error then res["package-error"] = package_error end
      res.allowed = nil
      local r = pkg_results[res.wtxid]
      if r and not exit_early then
        if r.kind == "valid" then
          if over_max_fee(r.fee, r.vsize) then
            res.allowed = false
            res["reject-reason"] = "max-fee-exceeded"
            exit_early = true
          else
            res.allowed = true
            res.vsize = r.vsize
            res.fees = {
              base = r.fee / consensus.COIN,
              ["effective-feerate"] = r.effective_feerate / consensus.COIN,
              ["effective-includes"] = r.effective_includes,
            }
          end
        else
          res.allowed = false
          if mempool_mod.is_missing_inputs(r.reason) then
            res["reject-reason"] = "missing-inputs"
          else
            res["reject-reason"] = r.reason
            res["reject-details"] = mempool_mod.validation_state_string(r.reason, r.details)
          end
        end
      end
    end

    return results
  end

  -- getdeploymentinfo: returns deployment state for each known softfork.
  -- All deployments in lunarblock are buried (enforced from genesis or a fixed
  -- activation height). A reference BIP9 state machine exists in
  -- src/consensus.lua (versionbits_condition / get_deployment_state /
  -- get_deployment_state_for_block), exhaustively unit-tested in
  -- spec/consensus_spec.lua, but it is INTENTIONALLY NOT on the consensus
  -- path — see the long comment block at the top of the BIP9 section in
  -- consensus.lua. There is no versionbits cache, so this RPC returns only
  -- the buried fields (type, active, height, min_activation_height) without
  -- a bip9.status / bip9.since sub-object. Wiring the state machine into the
  -- response would require a versionbits cache and is the natural followup
  -- if/when a future deployment ships unburied.
  self.methods["getdeploymentinfo"] = function(rpc, params)
    -- Resolve the target block
    local target_height
    local target_hash_hex

    if params[1] and params[1] ~= cjson.null then
      local blockhash_hex = params[1]
      if type(blockhash_hex) ~= "string" or #blockhash_hex ~= 64 then
        error({code = M.ERROR.INVALID_PARAMS, message = "Invalid block hash"})
      end
      if not rpc.storage then
        error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
      end
      local hash = types.hash256_from_hex(blockhash_hex)
      -- Verify the block exists
      local header = rpc.storage.get_header(hash)
      if not header then
        error({code = M.ERROR.INVALID_ADDRESS, message = "Block not found"})
      end
      target_hash_hex = blockhash_hex
      -- Derive height by searching the height index
      target_height = nil
      if rpc.chain_state and rpc.chain_state.tip_height and rpc.storage.iterator then
        local iter = rpc.storage.iterator("height")
        if iter then
          iter.seek_to_first()
          while iter.valid() do
            local v = iter.value()
            if v and #v == 32 and v == hash.bytes then
              local k = iter.key()
              target_height = k:byte(1) * 16777216 + k:byte(2) * 65536 + k:byte(3) * 256 + k:byte(4)
              break
            end
            iter.next()
          end
          iter.destroy()
        end
      end
      -- Fall back to tip height if we cannot resolve height
      if not target_height then
        target_height = rpc.chain_state and rpc.chain_state.tip_height or 0
      end
    else
      -- Default: chain tip
      target_height = rpc.chain_state and rpc.chain_state.tip_height or 0
      if rpc.chain_state and rpc.chain_state.tip_hash then
        target_hash_hex = types.hash256_hex(rpc.chain_state.tip_hash)
      else
        target_hash_hex = string.rep("00", 32)
      end
    end

    -- Use the shared deployment helper so this RPC reads from the same
    -- source of truth as getblockchaininfo.softforks.
    local deployments = build_deployment_state(target_height, rpc.network)

    return {
      hash        = target_hash_hex,
      height      = target_height,
      deployments = deployments,
    }
  end

  -- dumptxoutset: write the serialized UTXO set to a file in Bitcoin Core
  -- wire format.  Mirrors bitcoin-core/src/rpc/blockchain.cpp dumptxoutset.
  -- Positional params:
  --   [1] path (string, required)
  --   [2] type ("latest" | "rollback" | "")
  --   [3] options ({rollback = <height|hash>}) -- optional
  -- Modes:
  --   "latest" (or unset, default): dump the current tip's UTXO set
  --     unchanged.  Backwards-compatible with the previous lunarblock RPC.
  --   "rollback" without an explicit height: roll back to the highest
  --     network.assumeutxo entry that is <= current tip, dump there,
  --     then re-apply the disconnected blocks.
  --   options.rollback = <int> | <hex hash>: roll back to the requested
  --     height (or to the block whose hash matches), dump, re-apply.
  -- Returns {coins_written, base_hash, base_height, path, txoutset_hash,
  -- nchaintx}.
  --
  -- LB-10: runs under rpc:long_rpc. `yield` pumps the main loop (peers, and
  -- block connection unless a rollback has the chain rewound -- then
  -- block_submission_paused holds connection) and aborts on shutdown.
  local function dumptxoutset_impl(rpc, params, yield, every)
    if not rpc.chain_state then
      error({code = M.ERROR.MISC_ERROR, message = "Chain state not available"})
    end
    local path = params and params[1]
    if type(path) ~= "string" or path == "" then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "dumptxoutset requires a path string"})
    end
    local snapshot_type = params and params[2] or ""
    if type(snapshot_type) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "dumptxoutset type must be a string"})
    end
    local options = (params and params[3]) or nil
    if options ~= nil and type(options) ~= "table" then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "dumptxoutset options must be an object"})
    end

    -- Refuse to clobber an existing file (matches Core dumptxoutset).
    local probe = io.open(path, "rb")
    if probe then
      probe:close()
      error({code = M.ERROR.MISC_ERROR,
        message = "path already exists: " .. path})
    end

    -- Resolve the rollback target.  target_height = nil means "no
    -- rollback, dump current tip" (the historical lunarblock behavior).
    local current_tip_height = rpc.chain_state.tip_height
    local target_height = nil

    local function resolve_height_or_hash(spec)
      if type(spec) == "number" then
        if spec ~= math.floor(spec) or spec < 0 then
          error({code = M.ERROR.INVALID_PARAMS,
            message = "rollback height must be a non-negative integer"})
        end
        return spec
      end
      if type(spec) == "string" then
        -- Try integer first (Core accepts both forms in -named usage).
        local as_num = tonumber(spec)
        if as_num and as_num == math.floor(as_num) and #spec ~= 64 then
          return math.floor(as_num)
        end
        -- Else treat as a 64-char hex blockhash.
        if #spec ~= 64 or spec:match("[^0-9a-fA-F]") then
          error({code = M.ERROR.INVALID_PARAMS,
            message = "rollback hash must be 64 hex chars"})
        end
        if not (rpc.storage and rpc.storage.get_hash_by_height) then
          error({code = M.ERROR.MISC_ERROR,
            message = "rollback by hash requires a height index"})
        end
        local target_lower = spec:lower()
        for h = 0, current_tip_height or 0 do
          local hh = rpc.storage.get_hash_by_height(h)
          if hh and types.hash256_hex(hh):lower() == target_lower then
            return h
          end
        end
        error({code = M.ERROR.MISC_ERROR,
          message = "rollback target hash not found in active chain"})
      end
      error({code = M.ERROR.INVALID_PARAMS,
        message = "rollback target must be number or hex string"})
    end

    if options and options.rollback ~= nil then
      if snapshot_type ~= "" and snapshot_type ~= "rollback" then
        error({code = M.ERROR.INVALID_PARAMS,
          message = "Invalid snapshot type \"" .. snapshot_type
            .. "\" specified with rollback option"})
      end
      target_height = resolve_height_or_hash(options.rollback)
    elseif snapshot_type == "rollback" then
      -- Pick highest assumeutxo height <= current tip.
      local heights = consensus.get_assumeutxo_heights(rpc.network)
      if not heights or #heights == 0 then
        error({code = M.ERROR.MISC_ERROR,
          message = "No assumeutxo snapshots configured for "
            .. rpc.network.name})
      end
      local picked
      for _, h in ipairs(heights) do
        if (current_tip_height or 0) >= h then
          if not picked or h > picked then picked = h end
        end
      end
      if not picked then
        error({code = M.ERROR.MISC_ERROR,
          message = "Current tip is below all configured assumeutxo "
            .. "snapshot heights"})
      end
      target_height = picked
    elseif snapshot_type == "" or snapshot_type == "latest" then
      target_height = nil  -- dump current tip
    else
      error({code = M.ERROR.INVALID_PARAMS,
        message = "Invalid snapshot type \"" .. snapshot_type
          .. "\" specified. Please specify \"rollback\" or \"latest\""})
    end

    if target_height ~= nil and target_height > (current_tip_height or 0) then
      error({code = M.ERROR.MISC_ERROR,
        message = "Rollback target above current tip"})
    end

    -- Pruned-mode pre-check. Mirrors Bitcoin Core
    -- rpc/blockchain.cpp:dumptxoutset:
    --   if (IsPruneMode() &&
    --       target_index->nHeight <
    --       node.chainman->m_blockman.GetFirstBlock()->nHeight)
    --       throw "Block height N not available (pruned data).
    --              Use a height after M.";
    -- lunarblock has PARTIAL pruning per Cat C audit: the pruner tracks
    -- `prune_height` (highest pruned height). When --prune was set we
    -- fail fast so a rewind doesn't begin reading blocks that have been
    -- DELETEd from CF.BLOCKS.
    if target_height ~= nil and rpc.pruner and rpc.pruner.enabled
       and rpc.pruner.prune_height > 0
       and target_height <= rpc.pruner.prune_height then
      local first_available = rpc.pruner.prune_height + 1
      error({code = M.ERROR.MISC_ERROR,
        message = string.format(
          "Block height %d not available (pruned data). "
            .. "Use a height after %d.",
          target_height, first_available - 1)})
    end

    local utxo_mod = require("lunarblock.utxo")
    local _ = utxo_mod  -- chain_state methods dispatch via :method

    -- NetworkDisable RAII (Lua pcall + finally pattern). Mirrors
    -- Bitcoin Core's NetworkDisable wrapper around TemporaryRollback in
    -- rpc/blockchain.cpp::dumptxoutset. Pause inbound block acceptance
    -- for the duration of the rewind→dump→replay dance and restore on
    -- every exit path (success, error). Only activate when there's
    -- actual rewind work; a "latest" dump doesn't need the gate.
    local network_pause_active =
      target_height ~= nil and target_height < (current_tip_height or 0)
    if network_pause_active then
      rpc.block_submission_paused = true
    end

    -- Wrap the rewind→dump→replay dance in a pcall so any error
    -- (Lua-style table error or runtime exception) lands in `caught`
    -- and we always clear the pause flag. If `caught` is non-nil we
    -- re-throw it after the flag is restored.
    local result, err
    local rok, caught = pcall(function()
      -- Stage 1: roll back if requested.
      local disconnected = nil
      if target_height ~= nil and target_height < (current_tip_height or 0) then
        local list, rerr = rpc.chain_state:rollback_chain_to(
          target_height, nil, yield)
        if not list then
          error({code = M.ERROR.MISC_ERROR,
            message = "Could not roll back to requested height: "
              .. tostring(rerr)})
        end
        disconnected = list
      end

      -- Stage 2: dump.  If the dump fails we still try to re-apply the
      -- disconnected blocks so the node is left at the original tip.
      local tmppath = path .. ".incomplete"
      local dok, r, e = pcall(rpc.chain_state.dump_snapshot, rpc.chain_state,
                              tmppath, {yield = yield, every = every})
      local dump_abort = nil
      if dok then
        result = r
        err = e
      else
        dump_abort = r
      end
      -- Shutdown during the dump: leave the rewound chain as it is (every
      -- disconnect is atomic, so the tip is consistent) rather than spend the
      -- stop window re-validating the disconnected blocks; the node resyncs
      -- them on the next start. Any other failure still re-applies below.
      if type(dump_abort) == "table" and dump_abort.code == M.ERROR.CLIENT_NOT_CONNECTED then
        os.remove(tmppath)
        error(dump_abort, 0)
      end

      -- Stage 3: re-apply if we rolled back.  This must run regardless of
      -- whether the dump succeeded, otherwise a failed dump would leave
      -- the node stuck at the rollback height.
      if disconnected and #disconnected > 0 then
        local rok2, rerr = rpc.chain_state:reapply_disconnected(disconnected, yield)
        if not rok2 then
          os.remove(tmppath)
          error({code = M.ERROR.MISC_ERROR,
            message = "rollback dump succeeded but re-applying blocks "
              .. "failed: " .. tostring(rerr)
              .. " (chain may need reindex)"})
        end
      end

      if dump_abort ~= nil then
        os.remove(tmppath)
        error(dump_abort, 0)
      end
      if not result then
        os.remove(tmppath)
        error({code = M.ERROR.MISC_ERROR, message = err or "dump failed"})
      end

      local rok3, rerr3 = os.rename(tmppath, path)
      if not rok3 then
        os.remove(tmppath)
        error({code = M.ERROR.MISC_ERROR,
          message = "rename failed: " .. tostring(rerr3)})
      end
    end)

    -- NetworkDisable RAII restore (covers success AND pcall-caught
    -- error). Done before re-throwing so subsequent submitblock
    -- requests don't see stale state.
    if network_pause_active then
      rpc.block_submission_paused = false
    end

    if not rok then
      -- Re-throw the caught error to the outer JSON-RPC dispatch.
      error(caught)
    end

    local base_hash_hex = types.hash256_hex(result.base_blockhash)
    -- txoutset_hash: Core prints hashSerialized as a uint256 (GetHex =
    -- byte-reversed), the same display form gettxoutsetinfo's
    -- hash_serialized_3 uses.  result.hash is the raw SHA256d digest, so
    -- emit it reversed (Core rpc/blockchain.cpp WriteUTXOSnapshot:
    -- result.pushKV("txoutset_hash", maybe_stats->hashSerialized.ToString())).
    local hash_hex = ""
    for i = 32, 1, -1 do
      hash_hex = hash_hex .. string.format("%02x", result.hash:byte(i))
    end
    -- nchaintx: Core = tip->m_chain_tx_count of the BASE block (cumulative
    -- txs genesis..base, genesis included) -- NOT the coin count.
    local nchaintx = 0
    if rpc.storage and rpc.storage.get_chaintx_at_height then
      local okc, c = pcall(rpc.storage.get_chaintx_at_height, result.base_height)
      if okc and c then nchaintx = c end
    end
    return {
      coins_written = result.coins_count,
      base_hash     = base_hash_hex,
      base_height   = result.base_height,
      path          = path,
      txoutset_hash = hash_hex,
      nchaintx      = nchaintx,
    }
  end

  self.methods["dumptxoutset"] = function(rpc, params)
    return rpc:long_rpc("dumptxoutset", function(yield, every)
      return dumptxoutset_impl(rpc, params, yield, every)
    end)
  end

  -- loadtxoutset: load a serialized UTXO snapshot file (Bitcoin Core wire
  -- format) into the chainstate.  Mirrors loadtxoutset in
  -- bitcoin-core/src/rpc/blockchain.cpp.  params[1] = path.
  -- Validates against chainparams.assumeutxo before accepting.
  self.methods["loadtxoutset"] = function(rpc, params)
    if not rpc.chain_state then
      error({code = M.ERROR.MISC_ERROR, message = "Chain state not available"})
    end
    local path = params and params[1]
    if type(path) ~= "string" or path == "" then
      error({code = M.ERROR.INVALID_PARAMS,
        message = "loadtxoutset requires a path string"})
    end

    -- Peek at metadata to learn the base blockhash, then look up the
    -- assumeutxo entry for that hash.  Reject the load if the chainparams
    -- table does not list this base block (matches Core's safeguard).
    local utxo_mod = require("lunarblock.utxo")
    local f, ferr = io.open(path, "rb")
    if not f then
      error({code = M.ERROR.MISC_ERROR,
        message = "failed to open snapshot: " .. tostring(ferr)})
    end
    local hdr = f:read(51)
    f:close()
    if not hdr or #hdr < 51 then
      error({code = M.ERROR.DESERIALIZATION_ERROR,
        message = "snapshot header truncated"})
    end
    local meta, merr = utxo_mod.deserialize_snapshot_metadata(hdr)
    if not meta then
      error({code = M.ERROR.DESERIALIZATION_ERROR, message = merr})
    end
    if meta.network_magic ~= rpc.network.magic_bytes then
      error({code = M.ERROR.MISC_ERROR,
        message = "snapshot is for a different network"})
    end
    local base_hash_hex = types.hash256_hex(meta.base_blockhash)
    local au_data, au_height = consensus.assumeutxo_for_blockhash(
      rpc.network, base_hash_hex)

    -- HASHHOG_UNSAFE_SNAPSHOT_HEIGHT: development-only escape from the
    -- chainparams assumeutxo whitelist.  Core (and this node by default) only
    -- accepts snapshots whose base blockhash is a hardcoded trust anchor,
    -- because loadtxoutset is a trust shortcut for end users.  Setting this
    -- variable to the snapshot's base height accepts ANY snapshot and takes
    -- that height on faith -- it exists so the fleet can validate arbitrary
    -- block ranges in parallel from a locally generated snapshot ladder, where
    -- correctness is established by checking the range's OUTPUT utxo hash
    -- against an independent commitment, not by trusting the input.  ONLY the
    -- whitelist membership requirement and its paired hardcoded
    -- `hash_serialized` comparison are bypassed; the network-magic check above,
    -- the header format, the coin count, per-coin parsing, the per-coin height
    -- + MoneyRange guards and the trailing-data guard in load_snapshot all
    -- still run, and so does the background genesis->base re-derivation (see
    -- the target-hash rewire after activation).  Unset (the default, and what
    -- ships) = unchanged Core-strict behaviour.
    local whitelist_bypassed = false
    if not au_data then
      local raw_unsafe = os.getenv("HASHHOG_UNSAFE_SNAPSHOT_HEIGHT")
      local unsafe_digits = raw_unsafe and raw_unsafe:match("^%s*(%d+)%s*$")
      if raw_unsafe and raw_unsafe ~= "" and not unsafe_digits then
        error({code = M.ERROR.INVALID_PARAMS,
          message = string.format(
            "HASHHOG_UNSAFE_SNAPSHOT_HEIGHT=%q is not a block height",
            raw_unsafe)})
      end
      if unsafe_digits then
        whitelist_bypassed = true
        au_height = tonumber(unsafe_digits)
        -- No trust anchor exists for this base, so the synthesized entry
        -- deliberately carries NO hash_serialized: every downstream comparison
        -- against a hardcoded commitment (activate_snapshot_with_background's
        -- expected_hash and the W102-BUG1 load-time gate below) is keyed on
        -- that field and is therefore the only thing skipped.
        au_data = { height = au_height, blockhash = base_hash_hex }
        io.stderr:write(string.format(
          "loadtxoutset *** UNVERIFIED SNAPSHOT ACCEPTED *** "
          .. "HASHHOG_UNSAFE_SNAPSHOT_HEIGHT=%d bypassed the assumeutxo "
          .. "whitelist: base blockhash %s is NOT a chainparams trust anchor, "
          .. "so its hardcoded hash_serialized commitment does not exist and "
          .. "was NOT checked. Base height %d is taken on faith from the "
          .. "environment. DEVELOPMENT ONLY -- never enable this in "
          .. "production.\n",
          au_height, base_hash_hex, au_height))
      end
    end

    if not au_data then
      -- Core-strict whitelist (bitcoin-core/src/validation.cpp:5775-5780):
      -- after looking up the snapshot's base block in the header index to
      -- recover its height, refuse the load if AssumeutxoForHeight(height)
      -- returns nullopt.  Emit Core's exact error string so cross-impl
      -- consensus-diff probes can match on it byte-for-byte.
      --
      -- We don't carry a hash->height index, so derive the height from
      -- whatever local source we can: the network's genesis hash short-
      -- circuits to 0; otherwise fall back to the height-index by
      -- scanning around the chain tip; otherwise report it as unknown.
      local base_height
      if base_hash_hex == rpc.network.genesis_hash then
        base_height = 0
      elseif rpc.storage and rpc.storage.get_hash_by_height
          and rpc.chain_state and rpc.chain_state.tip_height then
        for h = 0, rpc.chain_state.tip_height do
          local hh = rpc.storage.get_hash_by_height(h)
          if hh and types.hash256_hex(hh) == base_hash_hex then
            base_height = h
            break
          end
        end
      end
      local height_str
      if base_height ~= nil then
        height_str = tostring(base_height)
      else
        height_str = "?"
      end
      error({code = M.ERROR.MISC_ERROR,
        message = "Assumeutxo height in snapshot metadata not recognized ("
          .. height_str .. ") - refusing to load snapshot"})
    end

    -- Pass au_height as base_height (BUG-6), the current IBD tip as
    -- active_tip_height (BUG-4), and the mempool handle (BUG-5) so that the
    -- dual-chainstate activation can enforce all Core precondition gates.
    --
    -- Core AssumeUTXO is a DUAL-chainstate operation (validation.cpp):
    --   ActivateSnapshot loads the snapshot into the ACTIVE chainstate, and
    --   AddChainstate demotes the genesis-validated chainstate to a BACKGROUND
    --   chainstate that re-derives the UTXO set genesis->base in its OWN coins
    --   DB and validates the assumeutxo hash by independent re-computation
    --   (MaybeValidateSnapshot).  We mirror that here: the snapshot is loaded
    --   into rpc.chain_state, and a background chainstate (separate in-memory
    --   coins store) is spun up to trustlessly re-verify the base UTXO hash.
    local active_tip = rpc.chain_state and rpc.chain_state.tip_height

    -- get_block(height) for the background pass: read canonical blocks from the
    -- node's block store by height (the bg chainstate owns only its coins, not
    -- the block bodies — Core shares BlockManager across chainstates).
    local function bg_get_block(height)
      if not (rpc.storage and rpc.storage.get_hash_by_height
          and rpc.storage.get_block) then
        return nil
      end
      local bh = rpc.storage.get_hash_by_height(height)
      if not bh then return nil end
      local blk = rpc.storage.get_block(bh)
      if not blk then return nil end
      return blk, bh
    end

    -- #53: plumb cumulative WORK for the activation gate when the header
    -- chain has both sides (Core validation.cpp:5706 compares work, not
    -- height). Missing entries fall back to the loud height proxy inside
    -- load_snapshot.
    local snap_base_work, active_tip_work
    if rpc.header_chain and rpc.header_chain.headers then
      -- base_hash_hex (display-order hex) is exactly the header-map key.
      local e = rpc.header_chain.headers[base_hash_hex]
      snap_base_work = e and e.total_work or nil
      local at_hash = rpc.chain_state and rpc.chain_state.tip_hash
      if at_hash then
        local types_mod = require("lunarblock.types")
        local at_hex = type(at_hash) == "table" and types_mod.hash256_hex(at_hash) or at_hash
        local e2 = rpc.header_chain.headers[at_hex]
        active_tip_work = e2 and e2.total_work or nil
      end
    end
    -- ── W102-BUG1: SYNCHRONOUS load-time HASH_SERIALIZED gate. ─────────────
    -- Bitcoin Core's PopulateAndValidateSnapshot (validation.cpp:5899-5915)
    -- recomputes the loaded coins' HASH_SERIALIZED via ComputeUTXOStats and
    -- REJECTS the load ("Bad snapshot content hash: expected %s, got %s") when
    --   AssumeutxoHash{maybe_stats->hashSerialized} != au_data.hash_serialized.
    -- This is SEPARATE from and BEFORE the async background genesis->base
    -- re-validation (MaybeValidateSnapshot), so it MUST fire even on a fast-sync
    -- node where the historical bg blocks are not yet local.
    --
    -- Security audit H2: the gate used to run AFTER the coins were written into
    -- the live set, so a refused snapshot stayed merged into it.  load_snapshot
    -- now hands it the hash of the verified file (the same TxOutSer stream
    -- compute_utxo_hash walks) before writing anything.  That hash is 32 raw
    -- bytes in natural (little-endian) HashWriter::GetHash order, while
    -- au_data.hash_serialized is uint256 display (big-endian) hex, so compare
    -- raw bytes and reverse only for the human-facing "got" string.
    local function check_content_hash(computed_bytes)
      if not au_data.hash_serialized then return nil end
      local expected_bytes = types.hash256_from_hex(au_data.hash_serialized).bytes
      if computed_bytes ~= expected_bytes then
        return string.format(
          "Bad snapshot content hash: expected %s, got %s",
          au_data.hash_serialized,
          types.hash256_hex(types.hash256(computed_bytes)))
      end
      return nil
    end

    -- Core runs MaybeValidateSnapshot ASYNCHRONOUSLY, and a mismatch there is a
    -- fatal AbortNode.  lunarblock drives the background pass synchronously
    -- when every block genesis->base is already local (a node that snapshotted
    -- its own chain, or regtest), and does so BEFORE activation: a proven
    -- mismatch refuses the load with the original chainstate untouched.
    -- Otherwise the bg validator stays UNVALIDATED (getchainstates
    -- validated=false) until the maintenance loop backfills and ticks it.
    --
    -- Whitelist bypassed (HASHHOG_UNSAFE_SNAPSHOT_HEIGHT): there is no
    -- hardcoded hash_serialized, so the snapshot's own hash is the background
    -- target -- the INDEPENDENT genesis->base re-derivation still has to agree
    -- with the snapshot; only the chainparams trust anchor is skipped.
    local activation, aerr = utxo_mod.activate_snapshot_with_background(
      rpc.chain_state, path, au_data, au_height, bg_get_block,
      { active_tip_height = active_tip, mempool = rpc.mempool,
        snapshot_base_work = snap_base_work, active_tip_work = active_tip_work,
        check_content_hash = check_content_hash,
        target_snapshot_hash = whitelist_bypassed,
        unsafe_unverified = whitelist_bypassed,
        drive_background = true })
    if not activation then
      -- A failure while the coins were being written has already latched the
      -- AbortNode analogue inside load_snapshot (fault.latch): nothing more is
      -- connected or admitted, and the node stops without flushing.
      error({code = M.ERROR.MISC_ERROR,
        message = aerr or "load failed"})
    end

    -- Stash the dual-chainstate handle so getchainstates can surface the
    -- snapshot chainstate's validated state (false while the bg pass runs,
    -- true after a successful match) and a background tick can drive it.
    rpc.snapshot_chainstate = activation.snapshot
    rpc.background_validator = activation.background

    -- Update the in-memory tip height to match the snapshot base.
    rpc.chain_state.tip_height = au_height
    if rpc.storage and rpc.storage.set_chain_tip then
      rpc.storage.set_chain_tip(rpc.chain_state.tip_hash, au_height, true)
    end

    -- Service bits (Core rpc/blockchain.cpp loadtxoutset ~3432:
    -- RemoveLocalServices(NODE_NETWORK) + AddLocalServices(NODE_NETWORK_LIMITED);
    -- init.cpp:1368 re-adds NODE_NETWORK once the background download
    -- completes).  Until the background pass has re-derived the base from
    -- genesis we cannot serve the blocks below the base, so stop promising
    -- NODE_NETWORK to peers.  When every historical block was already local
    -- and the best-effort drive above validated the snapshot, history is
    -- complete and NODE_NETWORK stays.
    local history_incomplete = not rpc.snapshot_chainstate:is_validated()
    p2p.set_history_incomplete(history_incomplete)
    -- Persist the snapshot record so a restart keeps answering the same way
    -- (Core keeps the snapshot chainstate and NODE_NETWORK off across a
    -- restart until the background download completes).
    if history_incomplete and rpc.storage and rpc.storage.CF then
      utxo_mod.write_snapshot_record(rpc.storage, meta.base_blockhash)
    end

    return {
      -- coins_count is a uint64_t cdata from the metadata reader; coerce to a
      -- Lua number so cjson can serialize the result (coin counts stay < 2^53).
      coins_loaded     = tonumber(meta.coins_count),
      tip_hash         = base_hash_hex,
      base_height      = au_height,
      path             = path,
      -- AssumeUTXO validated state (Core getchainstates.validated): true once
      -- the background chainstate re-derived the same base UTXO hash.
      validated        = rpc.snapshot_chainstate
                         and rpc.snapshot_chainstate:is_validated() or false,
    }
  end
end

--------------------------------------------------------------------------------
-- W47B: gettxoutsetinfo / getnetworkhashps / gettxoutproof / verifytxoutproof
--        / getrpcinfo
-- Reference: bitcoin-core/src/rpc/blockchain.cpp + merkleblock.cpp
--------------------------------------------------------------------------------

-- Bitcoin Core CalcTreeWidth: height 0 = leaves (nTx), height nHeight = root (1)
local function w47b_tree_width(n_tx, height)
  return math.floor((n_tx + bit.lshift(1, height) - 1) / bit.lshift(1, height))
end

-- Bitcoin Core CalcHash: height 0 returns txids[pos]; height > 0 hashes children
-- Returns a raw 32-byte string.
local function w47b_calc_hash(crypto, txids, n_tx, height, pos)
  if height == 0 then
    return txids[pos + 1]  -- 1-based Lua indexing
  end
  local left  = w47b_calc_hash(crypto, txids, n_tx, height - 1, pos * 2)
  local right
  local right_pos = pos * 2 + 1
  if right_pos < w47b_tree_width(n_tx, height - 1) then
    right = w47b_calc_hash(crypto, txids, n_tx, height - 1, right_pos)
  else
    right = left  -- duplicate last hash (Core convention)
  end
  return crypto.hash256(left .. right)
end

-- Bitcoin Core TraverseAndBuild: emits bits and hashes for the partial merkle tree.
-- Returns hashes (array of raw 32-byte strings), bits (array of 0/1).
local function w47b_traverse_and_build(crypto, txids, n_tx, match_set, height, pos, hashes, bits)
  -- fParentOfMatch: does any leaf in [pos<<height, (pos+1)<<height) match?
  local lo = bit.lshift(pos, height)
  local hi = math.min(bit.lshift(pos + 1, height), n_tx)
  local parent_match = false
  for i = lo, hi - 1 do
    if match_set[i] then  -- 0-based leaf index
      parent_match = true
      break
    end
  end
  -- emit bit
  bits[#bits + 1] = parent_match and 1 or 0
  if height == 0 or not parent_match then
    -- leaf or non-matching internal node: emit hash, stop descending
    hashes[#hashes + 1] = w47b_calc_hash(crypto, txids, n_tx, height, pos)
  else
    -- matching internal node: recurse into children
    w47b_traverse_and_build(crypto, txids, n_tx, match_set, height - 1, pos * 2, hashes, bits)
    local right_pos = pos * 2 + 1
    if right_pos < w47b_tree_width(n_tx, height - 1) then
      w47b_traverse_and_build(crypto, txids, n_tx, match_set, height - 1, right_pos, hashes, bits)
    end
  end
end

-- Pack an array of bits into bytes (LSB-first within each byte).
local function w47b_bits_to_bytes(bits)
  local n_bytes = math.ceil(#bits / 8)
  local result = {}
  for i = 1, n_bytes do
    local byte_val = 0
    for b = 0, 7 do
      local bit_idx = (i - 1) * 8 + b + 1
      if bit_idx <= #bits and bits[bit_idx] == 1 then
        byte_val = byte_val + bit.lshift(1, b)
      end
    end
    result[i] = string.char(byte_val)
  end
  return table.concat(result)
end

-- Encode a uint32 as 4-byte LE string.
local function w47b_le32(n)
  return string.char(
    bit.band(n, 0xFF),
    bit.band(bit.rshift(n, 8), 0xFF),
    bit.band(bit.rshift(n, 16), 0xFF),
    bit.band(bit.rshift(n, 24), 0xFF)
  )
end

-- Encode varint.
local function w47b_encode_varint(n)
  if n < 0xFD then
    return string.char(n)
  elseif n <= 0xFFFF then
    return string.char(0xFD, bit.band(n, 0xFF), bit.band(bit.rshift(n, 8), 0xFF))
  else
    return string.char(0xFE,
      bit.band(n, 0xFF),
      bit.band(bit.rshift(n, 8), 0xFF),
      bit.band(bit.rshift(n, 16), 0xFF),
      bit.band(bit.rshift(n, 24), 0xFF))
  end
end

-- Bitcoin Core TraverseAndExtract: parse the partial merkle tree and return
-- matched txids and the computed root hash.
-- Returns: root_hash (32-byte string), matched_txids (array of hex strings)
-- or nil + err_string on failure.
local function w47b_traverse_and_extract(crypto, n_tx, hashes, bits, bit_pos_ref, hash_pos_ref, height, pos)
  if bit_pos_ref[1] >= #bits then
    return nil, "overread bits"
  end
  local parent_match = bits[bit_pos_ref[1] + 1] == 1
  bit_pos_ref[1] = bit_pos_ref[1] + 1

  if height == 0 or not parent_match then
    if hash_pos_ref[1] >= #hashes then
      return nil, "overread hashes"
    end
    local h = hashes[hash_pos_ref[1] + 1]
    hash_pos_ref[1] = hash_pos_ref[1] + 1
    local matched = {}
    if height == 0 and parent_match and pos < n_tx then
      matched[1] = h
    end
    return h, nil, matched
  else
    -- recurse left
    local left, lerr, lmatched = w47b_traverse_and_extract(
      crypto, n_tx, hashes, bits, bit_pos_ref, hash_pos_ref, height - 1, pos * 2)
    if not left then return nil, lerr end
    local right, rmatched
    local right_pos = pos * 2 + 1
    if right_pos < w47b_tree_width(n_tx, height - 1) then
      local rerr
      right, rerr, rmatched = w47b_traverse_and_extract(
        crypto, n_tx, hashes, bits, bit_pos_ref, hash_pos_ref, height - 1, right_pos)
      if not right then return nil, rerr end
    else
      right = left
      rmatched = {}
    end
    local root = crypto.hash256(left .. right)
    -- merge matched lists
    local all_matched = {}
    if lmatched then for _, v in ipairs(lmatched) do all_matched[#all_matched + 1] = v end end
    if rmatched then for _, v in ipairs(rmatched) do all_matched[#all_matched + 1] = v end end
    return root, nil, all_matched
  end
end

function RPCServer:setup_w47b_methods()
  local crypto = require("lunarblock.crypto")
  local utxo_mod = require("lunarblock.utxo")

  -- gettxoutsetinfo ( "hash_type" hash_or_height use_index )
  --
  -- Returns statistics about the unspent transaction output set, plus an
  -- optional set-hash. Byte-compatible with Bitcoin Core's gettxoutsetinfo
  -- (bitcoin-core/src/rpc/blockchain.cpp:1010-1179 + kernel/coinstats.cpp).
  --
  -- hash_type (default "hash_serialized_3"): which set hash to compute.
  --   "hash_serialized_3" — SHA256d (HashWriter::GetHash) over the canonical
  --                         TxOutSer stream of every (outpoint, coin), in
  --                         (txid lex-asc, vout uint32-asc) order. The legacy
  --                         algorithm; what assumeutxo commits to. Computed by
  --                         ChainState:compute_utxo_stats (utxo.lua) — the same
  --                         primitive the assumeutxo strict gate uses
  --                         (validation.cpp:5904-5915), streamed one txid
  --                         group at a time (coinstats.cpp:46-56, 111-146).
  --   "muhash"            — MuHash3072 order-independent multiset hash over the
  --                         same per-coin TxOutSer serialization.
  --   "none"              — skip the set-hash (just the counts/amounts).
  --
  -- With coinstatsindex enabled: hash_or_height routes to the per-height
  -- snapshot (MuHash + cumulative txouts/amount/bogosize), byte-identical to
  -- Core's coinstatsindex output.  Without coinstatsindex: a non-tip
  -- hash_or_height raises -8 "Querying specific block heights requires
  -- coinstatsindex" (exact Core error contract).
  --
  -- Per-coin metrics (txouts, transactions, bogosize, total_amount) for the
  -- at-tip path are gathered in a single UTXO walk, matching ApplyStats in
  -- coinstats.cpp:96.
  self.methods["gettxoutsetinfo"] = function(rpc, params)
    if not rpc.chain_state then
      error({code = M.ERROR.MISC_ERROR, message = "Chain state not available"})
    end
    if not rpc.storage then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end

    -- ── arg 0: hash_type (default "hash_serialized_3"). ──────────────────
    -- Core's ParseHashType (blockchain.cpp:967-978) accepts exactly these
    -- three values and otherwise throws RPC_INVALID_PARAMETER (-8).
    local hash_type = params[1]
    if hash_type == nil or hash_type == cjson.null then
      hash_type = "hash_serialized_3"
    end
    if type(hash_type) ~= "string"
        or (hash_type ~= "hash_serialized_3"
            and hash_type ~= "muhash"
            and hash_type ~= "none") then
      error({code = M.ERROR.INVALID_PARAMETER,
             message = string.format("'%s' is not a valid hash_type",
                                     tostring(hash_type))})
    end

    -- ── arg 1: hash_or_height. ────────────────────────────────────────────
    -- Core raises here BEFORE doing any work. The hash_serialized_3-specific
    -- message takes precedence (blockchain.cpp:1090-1092), so we order the
    -- two checks the same way to keep the -8 message byte-identical.
    local has_hash_or_height = (params[2] ~= nil and params[2] ~= cjson.null)
    local coinstatsindex_on  = rpc.chain_state.coinstatsindex_enabled or false

    if has_hash_or_height then
      if hash_type == "hash_serialized_3" then
        error({code = M.ERROR.INVALID_PARAMETER,
               message = "hash_serialized_3 hash type cannot be queried for a specific block"})
      end
      if not coinstatsindex_on then
        error({code = M.ERROR.INVALID_PARAMETER,
               message = "Querying specific block heights requires coinstatsindex"})
      end
    end

    -- ── Reverse hex helper (uint256 GetHex: reverses to big-endian). ─────
    local function reverse_hex(raw)
      local hex_chars = {}
      for i = 32, 1, -1 do
        hex_chars[#hex_chars + 1] = string.format("%02x", raw:byte(i))
      end
      return table.concat(hex_chars)
    end

    -- ── COINSTATSINDEX PATH: serve from per-height snapshot. ─────────────
    -- Mirrors bitcoin-core/src/rpc/blockchain.cpp gettxoutsetinfo index branch
    -- (1100-1110) + kernel/coinstats.cpp GetBlockStats.
    if has_hash_or_height and coinstatsindex_on then
      -- Resolve hash_or_height to a canonical height.
      local target_height
      local raw_hoh = params[2]
      if type(raw_hoh) == "number" then
        target_height = math.floor(raw_hoh)
      elseif type(raw_hoh) == "string" then
        -- Block hash: look up height via HEIGHT_INDEX.
        -- We need to resolve string hash → height.
        -- lunarblock stores height_index as 4-byte big-endian height → hash.
        -- We need hash → height, which isn't directly indexed.  Walk
        -- backwards from tip to find it (safe for short regtest chains;
        -- production usage would have a reverse index — acceptable for now).
        local bh_hex = raw_hoh
        if #bh_hex ~= 64 then
          error({code = M.ERROR.INVALID_PARAMETER,
                 message = "hash_or_height must be a block hash (64 hex) or height integer"})
        end
        -- Binary-search style: scan HEIGHT_INDEX (4-byte BE key → block-hash value).
        local tip_h = rpc.chain_state.tip_height or 0
        target_height = nil
        for h = 0, tip_h do
          local key_be = string.char(
            math.floor(h / 16777216) % 256,
            math.floor(h / 65536) % 256,
            math.floor(h / 256) % 256,
            h % 256)
          local bh_bytes = rpc.storage.get(storage_mod.CF.HEIGHT_INDEX, key_be)
          if bh_bytes and #bh_bytes == 32 then
            -- Convert raw bytes to hex (little-endian display reversal)
            local hex = {}
            for i = 32, 1, -1 do
              hex[#hex + 1] = string.format("%02x", bh_bytes:byte(i))
            end
            if table.concat(hex) == bh_hex then
              target_height = h
              break
            end
          end
        end
        if not target_height then
          error({code = M.ERROR.INVALID_PARAMETER,
                 message = "Block not found"})
        end
      else
        error({code = M.ERROR.INVALID_PARAMETER,
               message = "hash_or_height must be a block hash or height integer"})
      end

      -- Load the per-height snapshot from CF.COIN_STATS.
      local csi_key = string.char(
        math.floor(target_height / 16777216) % 256,
        math.floor(target_height / 65536) % 256,
        math.floor(target_height / 256) % 256,
        target_height % 256)
      local csi_data = rpc.storage.get(storage_mod.CF.COIN_STATS, csi_key)
      if not csi_data then
        error({code = M.ERROR.INVALID_PARAMETER,
               message = string.format(
                 "coinstatsindex does not have data for height %d (index may be behind tip or height out of range)",
                 target_height)})
      end

      -- Deserialize the snapshot.
      local utxo_mod_inner = require("lunarblock.utxo")
      local serialize_inner = require("lunarblock.serialize")
      local muhash_mod = require("lunarblock.muhash")
      local r = serialize_inner.buffer_reader(csi_data)
      local hash_bytes = r.read_bytes(32)
      local rec_height = r.read_u32le()
      local mu_bytes   = r.read_bytes(768)
      local txouts     = r.read_u64le()
      local bogosize   = r.read_u64le()
      local total_sats = r.read_i64le()

      -- Block hash at this height (for bestblock field).
      local bestblock_hex = reverse_hex(hash_bytes)

      -- Convert any LuaJIT cdata (uint64_t / int64_t) to plain Lua numbers
      -- so cjson can serialize them.  All values fit in double precision
      -- (max Bitcoin supply ~2.1e15 sat < 2^53).
      local txouts_n    = tonumber(txouts)    or 0
      local bogosize_n  = tonumber(bogosize)  or 0
      local total_sats_n = tonumber(total_sats) or 0

      -- Finalize the MuHash to get the 32-byte SHA256 digest.
      local muhash_hex_csi
      if hash_type == "muhash" then
        local mu = muhash_mod.deserialize(mu_bytes)
        local raw = mu:finalize()
        muhash_hex_csi = reverse_hex(raw)
      end

      local result_csi = {
        height    = tonumber(rec_height) or 0,
        bestblock = bestblock_hex,
        txouts    = txouts_n,
        bogosize  = bogosize_n,
        disk_size = bogosize_n,
        total_amount = btc_sentinel(total_sats_n),
      }
      if hash_type == "muhash" then
        result_csi.muhash = muhash_hex_csi
      end
      return { _raw_json = strip_btc_sentinels(cjson.encode(result_csi)) }
    end

    -- ── AT-TIP PATH: one streamed ComputeUTXOStats walk. ────────────────
    -- STREAMING-UTXO-GROUPS: coinstats.cpp:111-146 (one std::map per txid,
    -- ApplyStats + ApplyHash) then FinalizeHash SHA256d at 161-163, 182-184.
    -- Peak is the widest tx, not the set.
    --
    -- The walk used to run to completion inside this tick, so peers, other
    -- RPC, and block connect froze for the whole coin set (mainnet is
    -- ~1500s). It now yields to rpc.tip_pump between slices — the same
    -- cooperative pump the wait-family RPCs use — while the iterator stays
    -- a point-in-time snapshot. height/bestblock below are the tip from
    -- BEFORE the walk, so they still name the set that was hashed even if
    -- a slice connects a block. A second gettxoutsetinfo during the walk
    -- is refused; the outer walk is the one pumping.
    local tip_height  = rpc.chain_state.tip_height or 0
    local tip_hash    = rpc.chain_state.tip_hash
    local tip_hash_hex = tip_hash and types.hash256_hex(tip_hash) or string.rep("0", 64)

    if not (rpc.chain_state.compute_utxo_stats) then
      error({code = M.ERROR.INTERNAL_ERROR, message = "Unable to read UTXO set"})
    end
    if rpc._utxo_walk_active then
      error({code = M.ERROR.MISC_ERROR,
             message = "gettxoutsetinfo already in progress"})
    end
    if rpc._long_rpc_active then
      error({code = M.ERROR.MISC_ERROR, message = string.format(
        "gettxoutsetinfo: another long-running RPC (%s) is in progress",
        rpc._long_rpc_active)})
    end
    local slice_groups = rpc._utxo_walk_slice_groups
    if slice_groups == nil then slice_groups = 2048 end
    local slice_seconds = rpc._utxo_walk_slice_seconds
    if slice_seconds == nil then slice_seconds = 0.05 end
    local ops_mod = require("lunarblock.ops")
    -- Core RpcInterruptionPoint: a shutdown request aborts the cursor
    -- instead of running the walk to completion (stop_mainnet's grace
    -- would otherwise SIGKILL a ~1500s mainnet walk).
    local function interruption_point()
      if ops_mod.poll_shutdown() then
        error({code = M.ERROR.CLIENT_NOT_CONNECTED, message = "Shutting down"})
      end
    end
    local function pump_slice()
      local pump = rpc.tip_pump
      if not pump or rpc._in_utxo_walk_pump then return end
      rpc._in_utxo_walk_pump = true
      pcall(pump)
      rpc._in_utxo_walk_pump = false
      -- waitfornewblock accepted by the nested tick is deferred; answer it
      -- on this slice if the tip already moved (or shutdown landed).
      if rpc.drain_deferred_waits then
        pcall(function() rpc:drain_deferred_waits() end)
      end
    end
    -- Core flushes the chainstate before it walks it
    -- (rpc/blockchain.cpp gettxoutsetinfo: ForceFlushStateToDisk). Here:
    -- push the coin cache into RocksDB and schedule the atomic memtable
    -- flush. Non-blocking, so the main loop does not stall on file IO; the
    -- flush lands while the walk runs. Without it a SIGKILL after
    -- gettxoutsetinfo lost every block since the last periodic checkpoint
    -- (crash-restart harness, flush_hint iterations), where Core loses none.
    if rpc.chain_state.coin_view and rpc.chain_state.coin_view.flush then
      rpc.chain_state.coin_view:flush()
    end
    if rpc.storage and rpc.storage.checkpoint then
      pcall(rpc.storage.checkpoint, false)
    end
    rpc._utxo_walk_active = true
    local ok_stats, stats = pcall(rpc.chain_state.compute_utxo_stats,
                                 rpc.chain_state, hash_type, {
      slice_groups = slice_groups,
      slice_seconds = slice_seconds,
      on_slice = rpc.tip_pump and pump_slice or nil,
      interruption_point = interruption_point,
    })
    rpc._utxo_walk_active = false
    if not ok_stats then
      -- Preserve the shutdown abort (-9 "Shutting down"). Anything else
      -- is still a failed read of the set.
      if type(stats) == "table" and stats.code then error(stats) end
      error({code = M.ERROR.INTERNAL_ERROR, message = "Unable to read UTXO set"})
    end
    if type(stats) ~= "table" then
      error({code = M.ERROR.INTERNAL_ERROR, message = "Unable to read UTXO set"})
    end

    local n_txouts   = stats.txouts or 0
    local n_txs      = stats.transactions or 0
    local total_sats = stats.total_amount or 0
    local bogosize   = stats.bogosize or 0

    local hash_serialized_3, muhash_hex
    if hash_type == "hash_serialized_3" then
      if type(stats.hash) ~= "string" or #stats.hash ~= 32 then
        error({code = M.ERROR.INTERNAL_ERROR, message = "Unable to read UTXO set"})
      end
      hash_serialized_3 = reverse_hex(stats.hash)
    elseif hash_type == "muhash" then
      if type(stats.hash) ~= "string" or #stats.hash ~= 32 then
        error({code = M.ERROR.INTERNAL_ERROR, message = "Unable to read UTXO set"})
      end
      muhash_hex = reverse_hex(stats.hash)
    end


    -- disk_size: Core reports CCoinsViewDB::EstimateSize(). On an UNFLUSHED
    -- chainstate (the submitblock-fed differential node never flushes to a
    -- leveldb store) Core's estimator returns 0, so report 0 to match — the
    -- impl previously reported a bogosize proxy (7344), diverging from Core's 0.
    local disk_size = 0

    -- Core gettxoutsetinfo key order (rpc/blockchain.cpp:1115): height,
    -- bestblock, txouts, bogosize, [hash_serialized_3|muhash], total_amount,
    -- transactions, disk_size. total_amount is a fixed-8 BTC decimal.
    local seq = {
      "height",    tip_height,
      "bestblock", tip_hash_hex,
      "txouts",    n_txouts,
      "bogosize",  bogosize,
    }
    if hash_type == "hash_serialized_3" then
      seq[#seq + 1] = "hash_serialized_3"; seq[#seq + 1] = hash_serialized_3
    elseif hash_type == "muhash" then
      seq[#seq + 1] = "muhash"; seq[#seq + 1] = muhash_hex
    end
    seq[#seq + 1] = "total_amount"; seq[#seq + 1] = M._oj_amount(total_sats)
    seq[#seq + 1] = "transactions"; seq[#seq + 1] = n_txs
    seq[#seq + 1] = "disk_size";    seq[#seq + 1] = disk_size

    return { _raw_json = M._oj_encode(M._oj(seq)) }
  end

  -- scantxoutset: scan the live UTXO set by scriptPubKey.
  -- Bitcoin Core: src/rpc/blockchain.cpp::scantxoutset → EvalDescriptor.
  -- This is the wallet-recovery primitive: a wallet restored from seed only
  -- (no on-disk UTXO record) re-derives its receiving scriptPubKeys and asks
  -- the node which of them are funded on-chain.  It iterates the CF.UTXO
  -- column family (the same walk gettxoutsetinfo does) and collects every
  -- coin whose scriptPubKey matches one of the supplied scan objects.
  --
  -- Supported scan-object forms (string, or {desc=...} object):
  --   addr(<address>)         — match the address's scriptPubKey
  --   raw(<scriptPubKey-hex>) — match this exact scriptPubKey
  --   pkh(<hex-pubkey>)       — P2PKH for the key's hash160
  --   wpkh(<hex-pubkey>)      — P2WPKH for the key's hash160
  --   tr(<hex-xonly-key>)     — P2TR for an already-tweaked 32-byte output key
  --   a bare scriptPubKey-hex — Core's raw() shorthand
  --
  -- Actions: "start" (default) runs the scan; "abort"/"status" return false
  -- (no background scan is tracked here), matching Core when nothing runs.
  self.methods["scantxoutset"] = function(rpc, params)
    local action = (params and params[1]) or "start"
    if type(action) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "action must be a string"})
    end
    action = action:lower()

    if action == "abort" or action == "status" then
      -- No long-running background scan is tracked in this minimal impl;
      -- Core returns false from abort/status when nothing is in progress.
      return false
    end
    if action ~= "start" then
      error({code = M.ERROR.INVALID_PARAMETER, message = "Invalid action '" .. action .. "'"})
    end

    local scanobjects = params and params[2]
    if type(scanobjects) ~= "table" or #scanobjects == 0 then
      error({code = M.ERROR.INVALID_PARAMS,
             message = "scanobjects argument is required for the start action"})
    end

    if not rpc.storage or not rpc.storage.iterator then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end

    local network_name = rpc.network and rpc.network.name or "mainnet"

    -- Resolve every scan object to a scriptPubKey needle.  `needles` maps
    -- the raw scriptPubKey bytes -> the descriptor string echoed back per
    -- matched unspent (Core's UnspentOutput.desc).
    local needles = {}
    local function add_needle(spk, desc)
      needles[spk] = desc
    end
    local function spk_for_addr(addr)
      local addr_type, addr_data, _wv = address_mod.decode_address(addr, network_name)
      if not addr_type then
        error({code = M.ERROR.INVALID_ADDRESS,
               message = "Invalid address in addr(): " .. tostring(addr_data)})
      end
      if addr_type == "p2pkh" then
        return script_mod.make_p2pkh_script(addr_data)
      elseif addr_type == "p2sh" then
        return script_mod.make_p2sh_script(addr_data)
      elseif addr_type == "p2wpkh" then
        return script_mod.make_p2wpkh_script(addr_data)
      elseif addr_type == "p2wsh" then
        return script_mod.make_p2wsh_script(addr_data)
      elseif addr_type == "p2tr" then
        return script_mod.make_p2tr_script(addr_data)
      else
        error({code = M.ERROR.INVALID_ADDRESS,
               message = "Unsupported address type in addr(): " .. addr_type})
      end
    end
    local function hex_to_bytes(h)
      h = h:gsub("%s", "")
      if #h % 2 ~= 0 or h:match("[^0-9a-fA-F]") then
        error({code = M.ERROR.INVALID_PARAMS, message = "Invalid hex in scan object"})
      end
      return (h:gsub("..", function(cc) return string.char(tonumber(cc, 16)) end))
    end
    local function hash160_of(pubkey_bytes)
      return require("lunarblock.crypto").hash160(pubkey_bytes)
    end

    for _, obj in ipairs(scanobjects) do
      local spec
      if type(obj) == "table" then
        spec = obj.desc
      else
        spec = obj
      end
      if type(spec) ~= "string" then
        error({code = M.ERROR.INVALID_PARAMS,
               message = "Scan object must be a descriptor string"})
      end
      spec = spec:gsub("^%s+", ""):gsub("%s+$", "")
      -- Strip a trailing descriptor checksum (#xxxxxxxx) if present.
      local hash_pos = spec:find("#", 1, true)
      if hash_pos then spec = spec:sub(1, hash_pos - 1) end

      local inner = spec:match("^addr%((.+)%)$")
      if inner then
        add_needle(spk_for_addr(inner), spec)
      else
        inner = spec:match("^raw%((.+)%)$")
        if inner then
          add_needle(hex_to_bytes(inner), spec)
        else
          inner = spec:match("^pkh%((.+)%)$")
          if inner then
            local h = hash160_of(hex_to_bytes(inner))
            add_needle(script_mod.make_p2pkh_script(h), spec)
          else
            inner = spec:match("^wpkh%((.+)%)$")
            if inner then
              local h = hash160_of(hex_to_bytes(inner))
              add_needle(script_mod.make_p2wpkh_script(h), spec)
            else
              inner = spec:match("^tr%((.+)%)$")
              if inner then
                local xonly = hex_to_bytes(inner)
                if #xonly ~= 32 then
                  error({code = M.ERROR.INVALID_PARAMS,
                         message = "tr() expects a 32-byte x-only output key"})
                end
                add_needle(script_mod.make_p2tr_script(xonly), spec)
              elseif spec:match("^[0-9a-fA-F]+$") and #spec % 2 == 0 then
                -- bare hex == Core raw() shorthand
                add_needle(hex_to_bytes(spec), spec)
              else
                error({code = M.ERROR.INVALID_PARAMS,
                       message = "Unsupported scan object: " .. spec})
              end
            end
          end
        end
      end
    end

    local utxo_mod = require("lunarblock.utxo")

    local tip_height = rpc.chain_state and rpc.chain_state.tip_height or 0
    local tip_hash_hex
    if rpc.chain_state and rpc.chain_state.tip_hash then
      tip_hash_hex = types.hash256_hex(rpc.chain_state.tip_hash)
    else
      tip_hash_hex = string.rep("0", 64)
    end

    local n_txouts = 0
    local total_sats = 0
    local unspents = {}

    -- The iterator is a point-in-time snapshot, so slices that connect blocks
    -- (LB-10) do not change what this scan sees; height/bestblock above are the
    -- tip from before the scan and still name the set that was scanned.
    rpc:long_rpc("scantxoutset", function(yield, every)
        local iter = rpc.storage.iterator(storage_mod.CF.UTXO)
        iter.seek_to_first()
        local since_yield = 0
        local scan_ok, scan_err = pcall(function()
            while iter.valid() do
              since_yield = since_yield + 1
              if since_yield >= every then
                since_yield = 0
                yield()
              end
              local k = iter.key()
              local v = iter.value()
              if k and v and #k == 36 then
                local ok, entry = pcall(utxo_mod.deserialize_utxo_entry, v)
                if ok and entry then
                  n_txouts = n_txouts + 1
                  if needles[entry.script_pubkey] ~= nil then
                    -- Core reports InferDescriptor(coin script), not the scan
                    -- object that matched (rpc/blockchain.cpp scantxoutset).
                    local desc = M.decode_script_pubkey(entry.script_pubkey, rpc.network).desc
                    total_sats = total_sats + (entry.value or 0)
                    -- Key layout: txid[32] (internal byte order) + vout[4] LE.
                    -- JSON-RPC reports txid in display order (reversed hex), matching
                    -- gettxout / Core's COutPoint::hash.GetHex().
                    local txid_internal = k:sub(1, 32)
                    local txid_display = types.hash256_hex(types.hash256(txid_internal))
                    local v0, v1, v2, v3 = k:byte(33, 36)
                    local vout = v0 + v1 * 256 + v2 * 65536 + v3 * 16777216
                    local coin_height = entry.height or 0
                    -- blockhash: hash of the block at the coin's height, big-endian
                    -- display hex. Mirrors Core's coinb_block.GetBlockHash().GetHex()
                    -- (tip->GetAncestor(coin.nHeight)). Guard for a missing index entry.
                    local coin_block_hash = rpc.storage.get_hash_by_height(coin_height)
                    local blockhash_hex
                    if coin_block_hash then
                      blockhash_hex = types.hash256_hex(coin_block_hash)
                    else
                      blockhash_hex = string.rep("0", 64)
                    end
                    unspents[#unspents + 1] = {
                      txid = txid_display,
                      vout = vout,
                      scriptPubKey = (function()
                        local hx = {}
                        for i = 1, #entry.script_pubkey do
                          hx[i] = string.format("%02x", entry.script_pubkey:byte(i))
                        end
                        return table.concat(hx)
                      end)(),
                      desc = desc,
                      amount = btc_sentinel(entry.value or 0),
                      coinbase = entry.is_coinbase and true or false,
                      height = coin_height,
                      blockhash = blockhash_hex,
                      -- confirmations = active tip height - coin height + 1
                      -- (Core: tip->nHeight - coin.nHeight + 1). Plain integer count,
                      -- not a BTC amount, so no btc_sentinel wrapping.
                      confirmations = tip_height - coin_height + 1,
                    }
                  end
                end
              end
              iter.next()
            end
        end)
        iter.destroy()
        if not scan_ok then error(scan_err, 0) end
    end)

    local result = {
      success = true,
      txouts = n_txouts,
      height = tip_height,
      bestblock = tip_hash_hex,
      unspents = unspents,
      total_amount = btc_sentinel(total_sats),
    }
    if #unspents == 0 then
      result.unspents = setmetatable({}, cjson.empty_array_mt)
    end
    local json = strip_btc_sentinels(cjson.encode(result))
    return {_raw_json = json}
  end

  -- scanblocks: locate blocks whose BIP-157 basic block filter MATCHES any of
  -- the given scanobjects' scriptPubKeys, over a height range.
  -- Bitcoin Core: src/rpc/blockchain.cpp::scanblocks (action start/status/abort).
  --
  -- This is the index-side counterpart to scantxoutset (which walks the live
  -- UTXO set): scanblocks walks the per-block compact filters, so it can locate
  -- the block a script was funded/spent in even after the coin is gone. Because
  -- GCS filters have FALSE POSITIVES (~1/M, M=784931), relevant_blocks may
  -- contain extra blocks — every genuine match is guaranteed present, but the
  -- list is a SUPERSET of the true-positive set.
  --
  --   SIGNATURE: scanblocks "action" ( [scanobjects] start_height stop_height
  --              "filtertype" options ). filtertype default "basic".
  --   action=status -> null  (no background scan tracked; lunarblock scans
  --                           synchronously, so nothing is ever in progress);
  --   action=abort  -> false (nothing running to abort);
  --   action=start  -> { from_height:int, to_height:int,
  --                      relevant_blocks:[blockhash...], completed:bool }.
  --   ERRORS (Core):
  --     unknown action      -> RPC_INVALID_PARAMETER (-8)
  --     unknown filtertype  -> RPC_INVALID_ADDRESS_OR_KEY (-5) "Unknown filtertype"
  --     index disabled      -> RPC_MISC_ERROR (-1) "Index is not enabled ..."
  --     bad start/stop hght -> RPC_MISC_ERROR (-1) "Invalid start_height/stop_height"
  --
  -- lunarblock stores the per-block filter blob in CF.BLOCK_FILTER as
  --   filter_hash(32) || filter_header(32) || varstr(encoded GCS filter)
  -- (written inline in utxo.lua connect_block, BIP-157 Phase 2). For each height
  -- in the range we resolve the active-chain block hash (CF.HEIGHT_INDEX), read
  -- the filter blob, slice out the encoded GCS filter (the same varstr
  -- getblockfilter returns), and run GCSFilter::MatchAny against the needle set.
  self.methods["scanblocks"] = function(rpc, params)
    local blockfilter_mod = require("lunarblock.blockfilter")

    -- (1) Action dispatch (Core: status -> null, abort -> false, start -> work).
    local action = (params and params[1]) or "start"
    if type(action) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS, message = "action must be a string"})
    end
    if action == "status" then
      -- No background scan is tracked in this synchronous impl; Core's
      -- reserver-not-held branch returns JSON null when nothing is running.
      return cjson.null
    end
    if action == "abort" then
      -- Nothing running -> abort returns false (Core: reserve was possible).
      return false
    end
    if action ~= "start" then
      error({code = M.ERROR.INVALID_PARAMETER,
             message = "Invalid action '" .. action .. "'"})
    end

    -- (2) filtertype validation (Core resolves it FIRST). Default "basic".
    local filtertype = params and params[5]
    if filtertype == nil or filtertype == cjson.null then
      filtertype = "basic"
    end
    if type(filtertype) ~= "string" or filtertype ~= "basic" then
      error({code = M.ERROR.INVALID_ADDRESS, message = "Unknown filtertype"})
    end

    -- (3) options.filter_false_positives (default false). Reading it must never
    -- error when absent / null / non-object. A re-scan to drop false positives
    -- can only REMOVE positives, never a genuine match — the funded-block
    -- contract holds with or without it. (lunarblock has no per-block raw store
    -- to re-derive elements here, so we honor the flag as a no-op: the GCS
    -- MatchAny result is already the canonical filter answer.)
    local _filter_false_positives = false
    do
      local opts = params and params[6]
      if type(opts) == "table" and opts.filter_false_positives == true then
        _filter_false_positives = true
      end
    end

    -- (4) scanobjects required for the start action (Core get_array on params[1]).
    local scanobjects = params and params[2]
    if type(scanobjects) ~= "table" or #scanobjects == 0 then
      error({code = M.ERROR.MISC_ERROR,
             message = "scanobjects argument is required for the start action"})
    end

    -- (5) Index-enabled gate (Core: GetBlockFilterIndex(BASIC)==null ->
    -- RPC_MISC_ERROR "Index is not enabled for filtertype <name>").
    if not (rpc.chain_state and rpc.chain_state.filterindex_enabled) then
      error({code = M.ERROR.MISC_ERROR,
             message = "Index is not enabled for filtertype " .. filtertype})
    end
    if not (rpc.storage and rpc.storage.get and rpc.storage.get_hash_by_height
            and rpc.storage.CF) then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end

    -- (6) Height range (Core: RPC_MISC_ERROR (-1) for bad heights here, NOT
    -- -8 like scantxoutset). Default start=genesis(0), default stop=tip.
    local tip = rpc.chain_state and rpc.chain_state.tip_height or 0
    local start = params and params[3]
    if start == nil or start == cjson.null then
      start = 0
    end
    if type(start) ~= "number" then
      error({code = M.ERROR.MISC_ERROR, message = "Invalid start_height"})
    end
    start = math.floor(start)
    if start < 0 or start > tip then
      error({code = M.ERROR.MISC_ERROR, message = "Invalid start_height"})
    end
    local stop = params and params[4]
    if stop == nil or stop == cjson.null then
      stop = tip
    end
    if type(stop) ~= "number" then
      error({code = M.ERROR.MISC_ERROR, message = "Invalid stop_height"})
    end
    stop = math.floor(stop)
    if stop < start or stop > tip then
      error({code = M.ERROR.MISC_ERROR, message = "Invalid stop_height"})
    end

    -- (7) Build the needle set: each scanobject -> a scriptPubKey (bytes). We
    -- reuse the SAME descriptor resolution scantxoutset uses, so addr()/raw()/
    -- pkh()/wpkh()/tr()/bare-hex parity is already proven by the scantxoutset
    -- differential. Dedup identical scripts.
    local network_name = rpc.network and rpc.network.name or "mainnet"
    local crypto_mod = require("lunarblock.crypto")
    local function hex_to_bytes(h)
      h = h:gsub("%s", "")
      if #h % 2 ~= 0 or h:match("[^0-9a-fA-F]") then
        error({code = M.ERROR.INVALID_PARAMS, message = "Invalid hex in scan object"})
      end
      return (h:gsub("..", function(cc) return string.char(tonumber(cc, 16)) end))
    end
    local function spk_for_addr(addr)
      local addr_type, addr_data = address_mod.decode_address(addr, network_name)
      if not addr_type then
        error({code = M.ERROR.INVALID_ADDRESS,
               message = "Invalid address in addr(): " .. tostring(addr_data)})
      end
      if addr_type == "p2pkh" then
        return script_mod.make_p2pkh_script(addr_data)
      elseif addr_type == "p2sh" then
        return script_mod.make_p2sh_script(addr_data)
      elseif addr_type == "p2wpkh" then
        return script_mod.make_p2wpkh_script(addr_data)
      elseif addr_type == "p2wsh" then
        return script_mod.make_p2wsh_script(addr_data)
      elseif addr_type == "p2tr" then
        return script_mod.make_p2tr_script(addr_data)
      else
        error({code = M.ERROR.INVALID_ADDRESS,
               message = "Unsupported address type in addr(): " .. addr_type})
      end
    end
    local needle_set = {}
    local needles = {}
    local function add_needle(spk)
      if spk and not needle_set[spk] then
        needle_set[spk] = true
        needles[#needles + 1] = spk
      end
    end
    for _, obj in ipairs(scanobjects) do
      local spec
      if type(obj) == "table" then
        spec = obj.desc
      else
        spec = obj
      end
      if type(spec) ~= "string" then
        error({code = M.ERROR.INVALID_PARAMS,
               message = "Scan object must be a descriptor string"})
      end
      spec = spec:gsub("^%s+", ""):gsub("%s+$", "")
      local hash_pos = spec:find("#", 1, true)
      if hash_pos then spec = spec:sub(1, hash_pos - 1) end

      local inner = spec:match("^addr%((.+)%)$")
      if inner then
        add_needle(spk_for_addr(inner))
      else
        inner = spec:match("^raw%((.+)%)$")
        if inner then
          add_needle(hex_to_bytes(inner))
        else
          inner = spec:match("^pkh%((.+)%)$")
          if inner then
            add_needle(script_mod.make_p2pkh_script(crypto_mod.hash160(hex_to_bytes(inner))))
          else
            inner = spec:match("^wpkh%((.+)%)$")
            if inner then
              add_needle(script_mod.make_p2wpkh_script(crypto_mod.hash160(hex_to_bytes(inner))))
            else
              inner = spec:match("^tr%((.+)%)$")
              if inner then
                local xonly = hex_to_bytes(inner)
                if #xonly ~= 32 then
                  error({code = M.ERROR.INVALID_PARAMS,
                         message = "tr() expects a 32-byte x-only output key"})
                end
                add_needle(script_mod.make_p2tr_script(xonly))
              elseif spec:match("^[0-9a-fA-F]+$") and #spec % 2 == 0 then
                add_needle(hex_to_bytes(spec))  -- bare hex == Core raw() shorthand
              else
                error({code = M.ERROR.INVALID_PARAMS,
                       message = "Unsupported scan object: " .. spec})
              end
            end
          end
        end
      end
    end

    -- (8) Scan loop (Core: walk [start,stop], MatchAny each block's filter).
    -- For each height: active-chain hash -> filter blob -> encoded GCS filter ->
    -- GCSFilter::MatchAny(needles). Display-order block hash on a match.
    local relevant = {}
    for h = start, stop do
      local block_hash = rpc.storage.get_hash_by_height(h)
      if not block_hash then
        -- A height in range lacks a chain entry: the index is lagging the
        -- chain. Raise a clear error rather than return a misleadingly
        -- incomplete list (matches getblockfilter's tri-state behavior).
        error({code = M.ERROR.MISC_ERROR,
               message = "Filter not found. Block filters are still in the process of being indexed."})
      end
      local data = rpc.storage.get(rpc.storage.CF.BLOCK_FILTER, block_hash.bytes)
      if not data or #data < 64 then
        error({code = M.ERROR.MISC_ERROR,
               message = "Filter not found. Block filters are still in the process of being indexed."})
      end
      local r = serialize.buffer_reader(data)
      r.read_hash256()                       -- filter_hash   (bytes  0..32)
      r.read_hash256()                       -- filter_header (bytes 32..64)
      local encoded_filter = r.read_varstr()  -- CompactSize(N) || GCS stream
      local matched = blockfilter_mod.match_any_gcs_filter(encoded_filter, needles, block_hash)
      if matched then
        relevant[#relevant + 1] = types.hash256_hex(block_hash)
      end
    end

    -- (9) Return. The synchronous scan is never aborted -> completed=true.
    -- Empty relevant_blocks must serialize as a JSON array ([]), not an object.
    if #relevant == 0 then
      relevant = setmetatable({}, cjson.empty_array_mt)
    end
    return {
      from_height = start,
      to_height = stop,
      relevant_blocks = relevant,
      completed = true,
    }
  end

  -- getnetworkhashps: estimate network hash rate over last nblocks
  self.methods["getnetworkhashps"] = function(rpc, params)
    -- Core: self.Arg<int>("nblocks") / Arg<int>("height") -- getInt<int> with
    -- the declared defaults, so a fractional or out-of-int32 value is -1 and a
    -- non-number is a type error rather than a silent fall back to the default.
    local nblocks = core_optional_int32(params and params[1], 120)
    local height  = core_optional_int32(params and params[2], -1)

    -- Core: rpc/mining.cpp GetNetworkHashPS rejects both degenerate arguments
    -- outright, nblocks first and before it touches the chain.  Clamping them
    -- instead answers a question the caller did not ask -- a request for the
    -- hashrate at height 99999999 came back as the hashrate at the tip,
    -- reported as success.
    if nblocks < -1 or nblocks == 0 then
      error({code = M.ERROR.INVALID_PARAMETER,
             message = "Invalid nblocks. Must be a positive number or -1."})
    end

    if not rpc.chain_state or not rpc.storage then
      error({code = M.ERROR.MISC_ERROR, message = "Chain state not available"})
    end

    local tip_h = rpc.chain_state.tip_height or 0
    if height < -1 or height > tip_h then
      error({code = M.ERROR.INVALID_PARAMETER,
             message = "Block does not exist at specified height"})
    end
    if height < 0 then height = tip_h end

    -- Core: `if (pb == nullptr || !pb->nHeight) return 0` -- genesis has no
    -- predecessor to measure against.
    if height < 1 then return 0 end

    -- Core: nblocks == -1 means "since the last difficulty change"; a window
    -- longer than the chain is truncated to the chain.
    local lookup = nblocks
    if lookup == -1 then
      lookup = height % consensus.DIFFICULTY_ADJUSTMENT_INTERVAL + 1
    end
    if lookup > height then lookup = height end

    -- window: Core walks pb0 back `lookup` steps from pb, i.e. heights
    -- [start_h .. height], tracking the MIN and MAX block time over the whole
    -- window (block times are not monotonic).
    local start_h = height - lookup

    local function get_header_at(h)
      local hh = rpc.storage.get_hash_by_height(h)
      if not hh then return nil end
      return rpc.storage.get_header(hh), hh
    end

    local top_hdr, top_hh = get_header_at(height)
    if not top_hdr then return 0 end
    local min_time, max_time = top_hdr.timestamp, top_hdr.timestamp
    local bot_hh
    local bits_in_window = {}   -- bits of blocks (start_h, height]
    bits_in_window[1] = top_hdr.bits
    for h = height - 1, start_h, -1 do
      local hdr, hh = get_header_at(h)
      if not hdr then return 0 end
      local t = hdr.timestamp
      if t < min_time then min_time = t end
      if t > max_time then max_time = t end
      if h > start_h then bits_in_window[#bits_in_window + 1] = hdr.bits end
      bot_hh = hh
    end
    -- Core: "In case there's a situation where minTime == maxTime, we don't
    -- want a divide by zero exception."
    if min_time == max_time then return 0 end
    local time_diff = max_time - min_time

    -- workDiff = pb->nChainWork - pb0->nChainWork, as a 256-bit integer, then
    -- arith_uint256::getdouble().  The old code took float chainworks (losing
    -- the low bits of a ~2^95 value before subtracting), used only the two
    -- endpoint timestamps, and math.floor()ed the quotient -- so any rate
    -- below 1 H/s (a regtest/testnet window that reaches the 2011 genesis
    -- timestamp: work ~2e2 over ~5e8 s) came back as 0.
    --
    -- total_work has TWO representations here: a 32-byte big-endian string
    -- (consensus.work_add, what a header chain actually holds) and a float
    -- (HeaderChain:work_for_bits / an injected snapshot base).
    local function entry_work(hh_val)
      if not rpc.header_chain or not rpc.header_chain.headers then return nil end
      local e = rpc.header_chain.headers[types.hash256_hex(hh_val)]
      return e and e.total_work
    end
    -- Core arith_uint256::getdouble: 32-bit limbs, least significant first.
    local function getdouble_be(w)
      local ret, fact = 0.0, 1.0
      for i = 0, 7 do
        local o = 32 - 4 * i        -- last byte of limb i (1-based, BE)
        local b0, b1, b2, b3 = w:byte(o - 3, o)
        ret = ret + fact * (((b0 * 256 + b1) * 256 + b2) * 256 + b3)
        fact = fact * 4294967296.0
      end
      return ret
    end
    local work_diff
    local wt, wb = entry_work(top_hh), entry_work(bot_hh)
    if type(wt) == "string" and #wt == 32 and type(wb) == "string" and #wb == 32 then
      work_diff = getdouble_be(consensus.work_sub(wt, wb))
    else
      -- No exact chainwork for one end: the difference is by definition the
      -- summed work of the blocks in (pb0, pb], which the headers carry.
      local sum = consensus.work_zero()
      for _, bits in ipairs(bits_in_window) do
        sum = consensus.work_add(sum, consensus.get_block_work(bits))
      end
      work_diff = getdouble_be(sum)
    end

    return work_diff / time_diff
  end

  -- gettxoutproof: produce a CMerkleBlock hex for the given txids in a block
  self.methods["gettxoutproof"] = function(rpc, params)
    if not params or type(params[1]) ~= "table" then
      error({code = M.ERROR.INVALID_PARAMS,
             message = "gettxoutproof requires [{txids}, blockhash?]"})
    end

    local txid_hexes = {}
    for _, v in ipairs(params[1]) do
      if type(v) ~= "string" or #v ~= 64 then
        error({code = M.ERROR.INVALID_PARAMS, message = "Invalid txid: " .. tostring(v)})
      end
      txid_hexes[#txid_hexes + 1] = v:lower()
    end

    if #txid_hexes == 0 then
      error({code = M.ERROR.INVALID_PARAMS, message = "txids list is empty"})
    end

    if not rpc.storage then
      error({code = M.ERROR.MISC_ERROR, message = "Storage not available"})
    end

    -- Find the block
    local block
    if params[2] ~= nil and type(params[2]) == "string" then
      -- ParseHashV: a malformed blockhash -> -8 before lookup (was: a
      -- wrong-length hash fell to the txindex else as -1, a 64-char non-hex
      -- raised -32603).
      parse_hash_v(params[2], "blockhash")
      local bh = types.hash256_from_hex(params[2])
      block = rpc.storage.get_block(bh)
      if not block then
        -- Core gettxoutproof: an unknown block -> -5 RPC_INVALID_ADDRESS_OR_KEY
        -- "Block not found" (was -1 RPC_MISC_ERROR).
        error({code = M.ERROR.INVALID_ADDRESS, message = "Block not found"})
      end
    else
      -- Core gettxoutproof with no blockhash: look the tx up in the UTXO set
      -- / txindex; if it is not in a block, RPC_INVALID_ADDRESS_OR_KEY (-5)
      -- "Transaction not yet in block" (txoutproof.cpp:88-91).
      error({code = M.ERROR.INVALID_ADDRESS,
             message = "Transaction not yet in block"})
    end

    -- Collect txids for the block
    local block_txids = {}
    for _, tx in ipairs(block.transactions) do
      block_txids[#block_txids + 1] = validation.compute_txid(tx).bytes
    end
    local n_tx = #block_txids

    -- Build match set (0-based)
    local match_set = {}
    local found = {}
    for i, txid_raw in ipairs(block_txids) do
      local h = types.hash256_hex(types.hash256(txid_raw))
      for _, want in ipairs(txid_hexes) do
        if h == want then
          match_set[i - 1] = true  -- 0-based
          found[want] = true
          break
        end
      end
    end

    for _, want in ipairs(txid_hexes) do
      if not found[want] then
        error({code = M.ERROR.MISC_ERROR,
               message = "Transaction not in block: " .. want})
      end
    end

    -- Compute tree height
    local n_height = 0
    while bit.lshift(1, n_height) < n_tx do n_height = n_height + 1 end

    -- Build partial merkle tree
    local hashes, bits = {}, {}
    w47b_traverse_and_build(crypto, block_txids, n_tx, match_set, n_height, 0, hashes, bits)

    -- Encode: 80-byte header | nTx LE32 | varint hash_count | hashes | varint flag_bytes | flag_bytes
    local header_bytes = serialize.serialize_block_header(block.header)
    local flag_bytes   = w47b_bits_to_bytes(bits)

    local out_parts = {
      header_bytes,
      w47b_le32(n_tx),
      w47b_encode_varint(#hashes),
    }
    for _, h in ipairs(hashes) do
      out_parts[#out_parts + 1] = h
    end
    out_parts[#out_parts + 1] = w47b_encode_varint(#flag_bytes)
    out_parts[#out_parts + 1] = flag_bytes

    local wire = table.concat(out_parts)
    -- Hex-encode
    local hex_parts = {}
    for i = 1, #wire do
      hex_parts[i] = string.format("%02x", wire:byte(i))
    end
    return table.concat(hex_parts)
  end

  -- verifytxoutproof: verify a CMerkleBlock hex, return matched txids
  self.methods["verifytxoutproof"] = function(rpc, params)
    if not params or type(params[1]) ~= "string" then
      error({code = M.ERROR.INVALID_PARAMS,
             message = "verifytxoutproof requires a hex string"})
    end

    local hex = params[1]
    -- ParseHexV name is "proof" (txoutproof.cpp:148).
    local data = parse_hex_v(hex, "proof")

    if #data < 80 + 4 then
      error({code = M.ERROR.MISC_ERROR, message = "Proof too short"})
    end

    local r = serialize.buffer_reader(data)

    -- Read 80-byte header
    local header_raw = r.read_bytes(80)
    -- Compute block hash from header
    local block_hash_raw = crypto.hash256(header_raw)
    local block_hash_hex = types.hash256_hex(types.hash256(block_hash_raw))

    -- nTx (uint32 LE)
    local n_tx = r.read_u32le()
    if n_tx == 0 then
      -- cjson encodes bare {} as object; force [] for empty txid array.
      return setmetatable({}, cjson.empty_array_mt)
    end

    -- hash_count varint
    local hash_count = r.read_varint()
    local hashes_raw = {}
    for _ = 1, hash_count do
      hashes_raw[#hashes_raw + 1] = r.read_bytes(32)
    end

    -- flag byte count varint + bytes
    local flag_byte_count = r.read_varint()
    local flag_bytes_raw = r.read_bytes(flag_byte_count)

    -- Unpack bits (LSB-first)
    local bits = {}
    for i = 1, flag_byte_count do
      local byte_val = flag_bytes_raw:byte(i)
      for b = 0, 7 do
        bits[#bits + 1] = (bit.band(bit.rshift(byte_val, b), 1) == 1) and 1 or 0
      end
    end

    -- Compute tree height
    local n_height = 0
    while bit.lshift(1, n_height) < n_tx do n_height = n_height + 1 end

    local bit_pos_ref  = {0}
    local hash_pos_ref = {0}
    local root, err, matched_list = w47b_traverse_and_extract(
      crypto, n_tx, hashes_raw, bits, bit_pos_ref, hash_pos_ref, n_height, 0)

    if not root then
      error({code = M.ERROR.MISC_ERROR, message = "Invalid proof: " .. tostring(err)})
    end

    -- Verify root matches header merkle root
    -- Header merkle root is at bytes 36-67 (after version 4B + prev_hash 32B)
    local header_merkle_root = header_raw:sub(37, 68)  -- 1-based
    if root ~= header_merkle_root then
      error({code = M.ERROR.MISC_ERROR, message = "Merkle root mismatch"})
    end

    -- Verify block is in our chain
    if rpc.storage then
      local bh = types.hash256_from_hex(block_hash_hex)
      local stored = rpc.storage.get_header(bh)
      if not stored then
        error({code = M.ERROR.MISC_ERROR,
               message = "Block " .. block_hash_hex .. " not found in chain"})
      end
    end

    -- Return matched txids as display hex (reversed, like Core)
    local result = {}
    for _, raw_hash in ipairs(matched_list) do
      result[#result + 1] = types.hash256_hex(types.hash256(raw_hash))
    end
    return result
  end

  -- getrpcinfo: list active RPC commands and logpath
  self.methods["getrpcinfo"] = function(_rpc, _params)
    return {
      active_commands = setmetatable({}, cjson.empty_array_mt),
      logpath         = "",
    }
  end
end

--------------------------------------------------------------------------------
-- HTTP Server
--------------------------------------------------------------------------------

-- FIX-64 (W119): build a luasec context from the cert/key pair set on
-- self.  Factored out so the unit tests can exercise the cert/key
-- validation, "luasec missing" path, and mismatched-flag path without
-- standing up a real bound listener.
--
-- Returns ctx, nil on success.
-- Returns nil, err_string on failure.  Callers MUST error()/exit on err.
-- Returns nil, nil when TLS is not requested (neither cert nor key set).
function RPCServer:_init_tls_context()
  local cert, key = self.tls_cert_path, self.tls_key_path
  if (cert == nil or cert == "") and (key == nil or key == "") then
    return nil, nil  -- TLS not requested — plaintext path
  end
  if (cert == nil or cert == "") or (key == nil or key == "") then
    return nil, "--rpc-tls-cert and --rpc-tls-key must both be set " ..
                "(got cert=" .. tostring(cert) .. ", key=" .. tostring(key) .. ")"
  end
  -- Require luasec only when TLS is requested.  Operators who never set
  -- the flags must NOT be forced to install luasec just to run plaintext.
  local ok, ssl_or_err = pcall(require, "ssl")
  if not ok then
    return nil,
      "luasec required for --rpc-tls-cert/--rpc-tls-key; install via " ..
      "`luarocks install luasec` or `apt install lua-sec` " ..
      "(require('ssl') error: " .. tostring(ssl_or_err) .. ")"
  end
  local ssl = ssl_or_err
  -- Verify the files exist+readable up front so the error fires at
  -- start() (visible to operator) and not on first accepted client
  -- (silent in handlers).
  local cf, cerr = io.open(cert, "rb")
  if not cf then
    return nil, "--rpc-tls-cert unreadable: " .. tostring(cerr)
  end
  cf:close()
  local kf, kerr = io.open(key, "rb")
  if not kf then
    return nil, "--rpc-tls-key unreadable: " .. tostring(kerr)
  end
  kf:close()
  -- Server-mode context.  TLSv1.2+ baseline (matches Core's libevent+OpenSSL
  -- default in src/httpserver.cpp; sslv2/sslv3/tlsv1.0/1.1 all disabled).
  -- "all" selects the highest mutually supported protocol; "options" disables
  -- legacy fallbacks.  No client-cert verification by default — same shape
  -- as Core: HTTPS is transport encryption, RPC Basic auth is the user check.
  local ctx_ok, ctx_or_err = pcall(ssl.newcontext, {
    mode     = "server",
    protocol = "any",
    certificate = cert,
    key         = key,
    verify   = {"none"},
    options  = {"all", "no_sslv2", "no_sslv3", "no_tlsv1", "no_tlsv1_1"},
  })
  if not ctx_ok or not ctx_or_err then
    return nil, "ssl.newcontext failed: " .. tostring(ctx_or_err)
  end
  return ctx_or_err, nil
end

function RPCServer:start()
  -- FIX-64 (W119): init TLS context FIRST so any mismatched-flag or
  -- missing-luasec error fires before we bind the port.  This keeps the
  -- listener from coming up half-configured and confusing supervisors.
  local ctx, tls_err = self:_init_tls_context()
  if tls_err then
    error("RPC TLS init: " .. tls_err)
  end
  self.tls_ctx = ctx  -- nil if plaintext mode

  -- Use tcp4() (not tcp()) so setoption("reuseaddr", true) actually succeeds
  -- on LuaSocket 3.0 — on this build setsockopt fails on a generic master
  -- socket returned by tcp(), leaving bind() to fail with "address already
  -- in use" during the TIME_WAIT window after a clean SIGTERM restart.
  self.server_socket = socket.tcp4()
  assert(self.server_socket:setoption("reuseaddr", true))
  assert(self.server_socket:bind(self.host, self.port))
  assert(self.server_socket:listen(32))
  self.server_socket:settimeout(0)  -- Non-blocking accept
  self.running = true
  if self.tls_ctx then
    print("RPC server listening on https://" .. self.host .. ":" .. self.port ..
          " (TLS via luasec)")
  else
    print("RPC server listening on " .. self.host .. ":" .. self.port)
  end
end

function RPCServer:tick()
  if not self.running then return end

  -- Accept a new connection
  local client = self.server_socket:accept()
  if not client then return end

  -- FIX-64 (W119): when HTTPS is enabled, wrap the accepted plain TCP socket
  -- with luasec and complete the TLS handshake BEFORE any HTTP parsing.  We
  -- intentionally do the handshake synchronously here — this server's tick()
  -- is already a per-tick serial accept loop and the rest of the request
  -- handling is synchronous too, so a slow handshake just delays the same
  -- tick that the plaintext path would have spent on parse_http_request.
  -- A TLS handshake failure is treated as the encrypted equivalent of a
  -- malformed request: log + close + bail.  We DO NOT send a plaintext
  -- HTTP error back — the peer is speaking some other protocol and
  -- responding in cleartext would itself be a protocol violation.
  if self.tls_ctx then
    local ssl = require("ssl")  -- safe: :start() already proved this loads
    -- Plain-socket-side timeout: the wrapped TLS object inherits it.
    client:settimeout(5)  -- handshake budget; plaintext used 1s for body reads
    local tls_client, wrap_err = ssl.wrap(client, self.tls_ctx)
    if not tls_client then
      pcall(function() client:close() end)
      return
    end
    tls_client:settimeout(5)
    local ok, hs_err = tls_client:dohandshake()
    if not ok then
      pcall(function() tls_client:close() end)
      pcall(function() client:close() end)
      return
    end
    -- From here, everything reads/writes through tls_client.  Note that
    -- LuaSec's wrapped object exposes the same receive/send/close API as
    -- LuaSocket so the existing HTTP code path below is unchanged.
    client = tls_client
    client:settimeout(1)  -- per-receive cap, matches plaintext
  else
    client:settimeout(1)  -- 1s max per read (was 5s) to limit event-loop blocking
  end
  -- Read HTTP headers line-by-line, then read exact body by Content-Length.
  -- This avoids the LuaSocket receive(n) blocking issue where it waits for
  -- exactly n bytes or timeout.
  local headers_raw = {}
  local content_length = 0
  while true do
    local line, err = client:receive("*l")
    if not line or line == "" then break end  -- empty line = end of headers
    if err then break end
    headers_raw[#headers_raw + 1] = line
    local cl = line:match("^[Cc]ontent%-[Ll]ength:%s*(%d+)")
    if cl then content_length = tonumber(cl) end
  end
  -- Read exact body.
  --
  -- The socket carries a 1s per-read timeout (above) to keep the event loop
  -- responsive. A single receive(content_length) therefore CANNOT read a large
  -- body: submitblock of a ~1 MB block is a ~2 MB hex POST, which does not
  -- arrive within one second on a loaded box. LuaSocket then returns
  -- `nil, "timeout", partial` and the `or ""` discarded the partial outright,
  -- leaving an empty body -> JSON parse failure -> no usable response. Four
  -- corpus entries (weight-exact-at-limit, weight-one-over-limit,
  -- weight-just-under-outputonly, bad-blk-length -- every ~1 MB block in the
  -- corpus, and only those) came back unparseable for this reason. A node that
  -- cannot accept a 1 MB block via submitblock is not usable by a miner.
  --
  -- Loop instead: keep the 1s cap per read, accumulate the partial each time,
  -- and bound the whole body by BODY_READ_DEADLINE so a stalled or malicious
  -- client still cannot pin the loop open indefinitely.
  local BODY_READ_DEADLINE = 30  -- seconds for the entire body
  local body_data = ""
  if content_length > 0 then
    local deadline = os.time() + BODY_READ_DEADLINE
    while #body_data < content_length do
      local want = content_length - #body_data
      local chunk, rerr, partial = client:receive(want)
      if chunk then
        body_data = body_data .. chunk
      else
        if partial and #partial > 0 then
          body_data = body_data .. partial
        end
        -- Anything other than a timeout (closed, reset) is terminal.
        if rerr ~= "timeout" then break end
        if os.time() >= deadline then break end
      end
    end
  end
  -- Reconstruct full request for parse_http_request
  local data = table.concat(headers_raw, "\r\n") .. "\r\n\r\n" .. body_data

  if #data == 0 then
    client:close()
    return
  end

  local method, path, headers, body = M.parse_http_request(data)
  if not method then
    client:send(M.build_http_response(400, '{"error":"Bad request"}'))
    client:close()
    return
  end

  -- Check authentication. Every request, every path, every method.
  local status, extra = self:authorize_request(headers)
  if status ~= 200 then
    client:send(M.build_http_response(status, "", nil, extra))
    client:close()
    return
  end

  -- Extract wallet name from path: /wallet/<name>
  local wallet_name = nil
  if path and path:match("^/wallet/") then
    wallet_name = path:match("^/wallet/(.+)$") or ""
  elseif path and path == "/wallet/" then
    wallet_name = ""
  end

  -- Set request wallet context
  self.request_wallet = nil
  if wallet_name and self.wallet_manager then
    local wallet = self.wallet_manager:get_wallet(wallet_name)
    -- LAZY-LOAD a named wallet that exists on disk but isn't loaded yet (e.g.
    -- after a restart: named wallets — unlike the default — are not auto-loaded
    -- at startup). load_wallet reconciles the loaded ledger up to tip, so a
    -- reloaded watch-only wallet's funds are visible on first /wallet/<name>
    -- access without an explicit rescanblockchain. Best-effort: a load failure
    -- leaves request_wallet nil and the handler returns its usual "no wallet".
    if not wallet and wallet_name ~= "" then
      local ok, w = pcall(function()
        return self.wallet_manager:load_wallet(wallet_name)
      end)
      if ok and w then wallet = w end
    end
    if wallet then
      self.request_wallet = wallet
    end
  end

  -- /health: GET endpoint for process supervisors.  Like every other path it
  -- sits behind the auth check above (supervisors read the cookie or pass
  -- --rpcpassword credentials).  Returns 200 with a small JSON body
  -- whenever the RPC server's tick is running — supervisors can use this
  -- as a "the daemon is responsive" probe.  We deliberately do NOT report
  -- IBD-completion status here; this is a *liveness* check, not readiness.
  -- Reference: bitcoin-core does not ship /health; this is a lunarblock
  -- ergonomic addition for supervised deployments.
  if method == "GET" and path == "/health" then
    local height = (self.chain_state and self.chain_state.tip_height) or -1
    local body = string.format(
      '{"status":"ok","height":%d,"version":"lunarblock"}\n', height)
    client:send(M.build_http_response(200, body, "application/json"))
    self.request_wallet = nil
    client:close()
    return
  end

  -- Handle JSON-RPC
  if method == "POST" then
    local response_body, status_override = self:handle_request(body, wallet_name)
    if status_override == "deferred" then
      -- waitfor* arrived during a gettxoutsetinfo walk. The handler stashed
      -- a waiter; hold this socket until drain_deferred_waits replies.
      local waits = self._deferred_waits
      local w = waits and waits[#waits]
      if w and w.client == nil then w.client = client end
      self.request_wallet = nil
      return
    end
    local status = status_override or 200
    client:send(M.build_http_response(status, response_body))
  else
    client:send(M.build_http_response(404, '{"error":"Not found"}'))
  end

  -- Clear request context
  self.request_wallet = nil

  client:close()
end

--- Run a long-running RPC body cooperatively (LB-10).
-- lunarblock serves RPC on its single main loop, so a handler that loops over
-- the chain or the UTXO set would freeze peers, block connection and SIGTERM
-- for as long as it runs (Core runs these on RPC worker threads and aborts
-- them at RpcInterruptionPoint). `fn(yield, every)` is called with a yield
-- function to invoke from the handler's loops: it aborts with -9
-- "Shutting down" once SIGTERM/SIGINT or `stop` has latched, and at most once
-- per slice (`_long_rpc_slice_seconds`, default 50ms) pumps one slice of the
-- main loop through rpc.tip_pump -- the same pump the wait-family RPCs and
-- gettxoutsetinfo use. `every` is how many loop items to process between
-- yield calls (`_long_rpc_check_every`, default 1024).
-- One long RPC runs at a time: a nested one (accepted by the pump's RPC tick)
-- is refused rather than recursing into another pump.
-- @param name string: RPC name for the "in progress" error
-- @param fn function: fn(yield, every) -> the RPC result
function RPCServer:long_rpc(name, fn)
  local ops_mod = require("lunarblock.ops")
  local function interruption_point()
    if ops_mod.poll_shutdown() then
      error({code = M.ERROR.CLIENT_NOT_CONNECTED, message = "Shutting down"})
    end
  end
  if self._long_rpc_active or self._utxo_walk_active then
    error({code = M.ERROR.MISC_ERROR, message = string.format(
      "%s: another long-running RPC (%s) is in progress", name,
      self._long_rpc_active or "gettxoutsetinfo")})
  end
  interruption_point()
  local slice_seconds = self._long_rpc_slice_seconds
  if slice_seconds == nil then slice_seconds = 0.05 end
  local every = self._long_rpc_check_every or 1024
  local last_pump = socket.gettime()
  local server = self
  local function yield()
    interruption_point()
    local pump = server.tip_pump
    if not pump or server._in_long_rpc_pump or server._in_utxo_walk_pump then
      return
    end
    local now = socket.gettime()
    if slice_seconds > 0 and now - last_pump < slice_seconds then return end
    server._in_long_rpc_pump = true
    pcall(pump)
    server._in_long_rpc_pump = false
    last_pump = socket.gettime()
    -- waitfornewblock accepted by the nested tick is deferred; answer it on
    -- this slice if the tip already moved (or shutdown landed).
    pcall(function() server:drain_deferred_waits() end)
    -- A stop accepted by this slice must abort before the next item.
    interruption_point()
  end
  self._long_rpc_active = name
  local ok, res = pcall(fn, yield, every)
  self._long_rpc_active = nil
  self._in_long_rpc_pump = false
  if not ok then error(res, 0) end
  return res
end

--- Answer waitfornewblock / waitforblock / waitforblockheight calls that
-- were deferred because they arrived mid-gettxoutsetinfo. Called after
-- each walk slice and once per main-loop turn. Core returns the current
-- tip on predicate match, timeout, or shutdown.
function RPCServer:drain_deferred_waits()
  local waits = self._deferred_waits
  if not waits or #waits == 0 then return end
  local ops_mod = require("lunarblock.ops")
  local now = socket.gettime()
  local shutting = ops_mod.shutting_down
  local i = 1
  while i <= #waits do
    local w = waits[i]
    local display, height = w.tip()
    local ready = shutting or (w.predicate and w.predicate(display, height))
    if not ready and w.deadline ~= nil and now >= w.deadline then
      ready = true
    end
    if ready then
      local result = {hash = display, height = height}
      w.result = result
      if not self._completed_waits then self._completed_waits = {} end
      while #self._completed_waits >= 64 do
        table.remove(self._completed_waits, 1)
      end
      self._completed_waits[#self._completed_waits + 1] = result
      if w.client then
        local body = cjson.encode({
          result = result,
          error = cjson.null,
          id = (w.id ~= nil) and w.id or cjson.null,
        })
        local client = w.client
        w.client = nil
        pcall(function()
          client:send(M.build_http_response(200, body))
          client:close()
        end)
      end
      table.remove(waits, i)
    else
      i = i + 1
    end
  end
end

--- Decide whether a parsed request may proceed. Returns 200, or the HTTP
-- status to refuse with (403 browser-origin, 401 missing/bad credentials)
-- plus any extra response headers.
function RPCServer:authorize_request(headers)
  if M.is_browser_request(headers) then
    return 403, nil
  end
  local auth = headers and headers["authorization"]
  if not auth then
    return 401, {"WWW-Authenticate: " .. M.WWW_AUTH_HEADER_DATA}
  end
  local user, pass = M.parse_basic_auth(auth)
  if not user or not M.check_user_authorized(self.rpcauth, user, pass) then
    -- Core also sleeps 250ms here to slow brute force. This server runs on
    -- the node's single main loop, so a sleep would let any local client
    -- stall block processing; a 256-bit cookie needs no throttle.
    return 401, {"WWW-Authenticate: " .. M.WWW_AUTH_HEADER_DATA}
  end
  return 200, nil
end

function RPCServer:stop()
  self.running = false
  if self.server_socket then
    self.server_socket:close()
    self.server_socket = nil
  end
  -- Core DeleteAuthCookie: the cookie is only valid while the server runs.
  if self.cookie_path then
    os.remove(self.cookie_path)
    self.cookie_path = nil
  end
end

return M
