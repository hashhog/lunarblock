local bit = require("bit")
local crypto = require("lunarblock.crypto")
local serialize = require("lunarblock.serialize")
local types = require("lunarblock.types")
-- A parse failure caught by pcall below is a property of the script; an
-- allocation failure is not (gate 6) and must reach the caller unchanged.
local function is_alloc_failure(e)
  return type(e) == "string" and e:find("not enough memory", 1, true) ~= nil
end

local M = {}

-- All Bitcoin Script opcodes
M.OP = {
  -- Push value
  OP_0 = 0x00, OP_FALSE = 0x00,
  OP_PUSHDATA1 = 0x4c, OP_PUSHDATA2 = 0x4d, OP_PUSHDATA4 = 0x4e,
  OP_1NEGATE = 0x4f,
  OP_RESERVED = 0x50,
  OP_1 = 0x51, OP_TRUE = 0x51,
  OP_2 = 0x52, OP_3 = 0x53, OP_4 = 0x54, OP_5 = 0x55,
  OP_6 = 0x56, OP_7 = 0x57, OP_8 = 0x58, OP_9 = 0x59,
  OP_10 = 0x5a, OP_11 = 0x5b, OP_12 = 0x5c, OP_13 = 0x5d,
  OP_14 = 0x5e, OP_15 = 0x5f, OP_16 = 0x60,
  -- Flow control
  OP_NOP = 0x61, OP_VER = 0x62,
  OP_IF = 0x63, OP_NOTIF = 0x64,
  OP_VERIF = 0x65, OP_VERNOTIF = 0x66,
  OP_ELSE = 0x67, OP_ENDIF = 0x68,
  OP_VERIFY = 0x69, OP_RETURN = 0x6a,
  -- Stack
  OP_TOALTSTACK = 0x6b, OP_FROMALTSTACK = 0x6c,
  OP_2DROP = 0x6d, OP_2DUP = 0x6e, OP_3DUP = 0x6f,
  OP_2OVER = 0x70, OP_2ROT = 0x71, OP_2SWAP = 0x72,
  OP_IFDUP = 0x73, OP_DEPTH = 0x74, OP_DROP = 0x75,
  OP_DUP = 0x76, OP_NIP = 0x77, OP_OVER = 0x78,
  OP_PICK = 0x79, OP_ROLL = 0x7a, OP_ROT = 0x7b,
  OP_SWAP = 0x7c, OP_TUCK = 0x7d,
  -- Splice (disabled)
  OP_CAT = 0x7e, OP_SUBSTR = 0x7f, OP_LEFT = 0x80, OP_RIGHT = 0x81,
  OP_SIZE = 0x82,
  -- Bitwise logic
  OP_INVERT = 0x83, OP_AND = 0x84, OP_OR = 0x85, OP_XOR = 0x86,
  OP_EQUAL = 0x87, OP_EQUALVERIFY = 0x88,
  OP_RESERVED1 = 0x89, OP_RESERVED2 = 0x8a,
  -- Arithmetic
  OP_1ADD = 0x8b, OP_1SUB = 0x8c,
  OP_2MUL = 0x8d, OP_2DIV = 0x8e,
  OP_NEGATE = 0x8f, OP_ABS = 0x90,
  OP_NOT = 0x91, OP_0NOTEQUAL = 0x92,
  OP_ADD = 0x93, OP_SUB = 0x94,
  OP_MUL = 0x95, OP_DIV = 0x96, OP_MOD = 0x97,
  OP_LSHIFT = 0x98, OP_RSHIFT = 0x99,
  OP_BOOLAND = 0x9a, OP_BOOLOR = 0x9b,
  OP_NUMEQUAL = 0x9c, OP_NUMEQUALVERIFY = 0x9d,
  OP_NUMNOTEQUAL = 0x9e,
  OP_LESSTHAN = 0x9f, OP_GREATERTHAN = 0xa0,
  OP_LESSTHANOREQUAL = 0xa1, OP_GREATERTHANOREQUAL = 0xa2,
  OP_MIN = 0xa3, OP_MAX = 0xa4,
  OP_WITHIN = 0xa5,
  -- Crypto
  OP_RIPEMD160 = 0xa6, OP_SHA1 = 0xa7, OP_SHA256 = 0xa8,
  OP_HASH160 = 0xa9, OP_HASH256 = 0xaa,
  OP_CODESEPARATOR = 0xab,
  OP_CHECKSIG = 0xac, OP_CHECKSIGVERIFY = 0xad,
  OP_CHECKMULTISIG = 0xae, OP_CHECKMULTISIGVERIFY = 0xaf,
  -- NOPs (reserved for future softforks)
  OP_NOP1 = 0xb0,
  OP_CHECKLOCKTIMEVERIFY = 0xb1, OP_NOP2 = 0xb1,
  OP_CHECKSEQUENCEVERIFY = 0xb2, OP_NOP3 = 0xb2,
  OP_NOP4 = 0xb3, OP_NOP5 = 0xb4, OP_NOP6 = 0xb5,
  OP_NOP7 = 0xb6, OP_NOP8 = 0xb7, OP_NOP9 = 0xb8, OP_NOP10 = 0xb9,
  -- Taproot
  OP_CHECKSIGADD = 0xba,
  -- Invalid opcodes (0xbb-0xff are OP_INVALIDOPCODE)
  OP_INVALIDOPCODE = 0xff,
}

-- Build reverse lookup table: opcode number -> name string
M.OP_NAMES = {}
for name, code in pairs(M.OP) do
  -- Store first name encountered (some codes have aliases)
  if not M.OP_NAMES[code] then
    M.OP_NAMES[code] = name
  end
end

-- Script limits
local MAX_OPS = 201
local MAX_STACK_SIZE = 1000
local MAX_SCRIPT_ELEMENT_SIZE = 520
local MAX_SCRIPT_SIZE = 10000

-- BIP-342 tapscript validation-weight constants (script.h):
--   VALIDATION_WEIGHT_OFFSET            = 50  (initial budget bump)
--   VALIDATION_WEIGHT_PER_SIGOP_PASSED  = 50  (per-sigop deduction)
local VALIDATION_WEIGHT_OFFSET = 50
local VALIDATION_WEIGHT_PER_SIGOP_PASSED = 50

--- BIP-342 IsOpSuccess: true if `opcode` is one of the reserved opcodes
-- whose presence in a tapscript causes immediate-success short-circuit
-- (Core script/script.cpp::IsOpSuccess). Bytes: 0x50 (OP_RESERVED),
-- 0x62 (OP_VER), 0x7e-0x81, 0x83-0x86, 0x89-0x8a, 0x8d-0x8e, 0x95-0x99,
-- 0xbb-0xfe.  Used by ExecuteWitnessScript pre-scan
-- (interpreter.cpp:1846); a tapscript containing any of these MUST be
-- accepted unconditionally — overrides every other check including
-- disabled-opcode and stack-element-size limits.
function M.is_op_success(opcode)
  return opcode == 0x50
      or opcode == 0x62
      or (opcode >= 0x7e and opcode <= 0x81)
      or (opcode >= 0x83 and opcode <= 0x86)
      or (opcode >= 0x89 and opcode <= 0x8a)
      or (opcode >= 0x8d and opcode <= 0x8e)
      or (opcode >= 0x95 and opcode <= 0x99)
      or (opcode >= 0xbb and opcode <= 0xfe)
end

--- Compute the byte length of a Bitcoin compact-size encoding for n.
-- Mirrors Core's GetSizeOfCompactSize (serialize.h):
--   <  0xfd            -> 1 byte
--   <= 0xffff          -> 3 bytes
--   <= 0xffffffff      -> 5 bytes
--   else               -> 9 bytes
function M.compact_size_len(n)
  if n < 0xfd then return 1 end
  if n <= 0xffff then return 3 end
  if n <= 0xffffffff then return 5 end
  return 9
end

--- Compute the on-the-wire serialized size of a witness stack the way
-- Core's `::GetSerializeSize(witness.stack)` does it: a compact-size
-- item count followed by, for each item, its compact-size length
-- prefix and the item bytes themselves. Used to seed the BIP-342
-- tapscript validation-weight budget at the leaf entry point.
function M.serialized_witness_stack_size(items)
  local total = M.compact_size_len(#items)
  for _, it in ipairs(items) do
    total = total + M.compact_size_len(#it) + #it
  end
  return total
end

-- Check if a public key is compressed (33 bytes, starts with 0x02 or 0x03)
local function is_compressed_pubkey(pubkey)
  if #pubkey ~= 33 then
    return false
  end
  local first_byte = pubkey:byte(1)
  return first_byte == 0x02 or first_byte == 0x03
end

--- Check if a public key is compressed or uncompressed (valid encoding).
-- Accepts 02/03 (33 bytes) and 04 (65 bytes). Rejects 06/07 (hybrid).
local function is_compressed_or_uncompressed_pubkey(pk)
  if #pk < 1 then return false end
  local first = pk:byte(1)
  if first == 0x02 or first == 0x03 then
    return #pk == 33
  elseif first == 0x04 then
    return #pk == 65
  end
  return false
end

--- Strict DER signature encoding check (BIP66).
-- sig includes the hashtype byte at the end.
-- Returns true if valid, false otherwise.
local function is_valid_signature_encoding(sig)
  local len = #sig
  if len < 9 or len > 73 then return false end

  if sig:byte(1) ~= 0x30 then return false end
  if sig:byte(2) ~= len - 3 then return false end

  local lenR = sig:byte(4)
  if 5 + lenR >= len then return false end

  local lenS = sig:byte(6 + lenR)
  if lenR + lenS + 7 ~= len then return false end

  if sig:byte(3) ~= 0x02 then return false end
  if lenR == 0 then return false end
  if bit.band(sig:byte(5), 0x80) ~= 0 then return false end
  if lenR > 1 and sig:byte(5) == 0x00 and bit.band(sig:byte(6), 0x80) == 0 then
    return false
  end

  if sig:byte(lenR + 5) ~= 0x02 then return false end
  if lenS == 0 then return false end
  if bit.band(sig:byte(lenR + 7), 0x80) ~= 0 then return false end
  if lenS > 1 and sig:byte(lenR + 7) == 0x00 and bit.band(sig:byte(lenR + 8), 0x80) == 0 then
    return false
  end

  return true
end

--- Check if a signature has a defined hashtype.
local function is_defined_hashtype(sig)
  if #sig == 0 then return false end
  local ht = bit.band(sig:byte(#sig), bit.bnot(0x80))
  return ht >= 1 and ht <= 3
end

--- Check Low S - the S value must be at most half the curve order.
local function is_low_der_s(sig)
  if #sig < 9 then return false end
  local lenR = sig:byte(4)
  local sstart = lenR + 7
  local lenS = sig:byte(lenR + 6)
  if sstart + lenS - 1 > #sig - 1 then return false end

  local s_bytes = sig:sub(sstart, sstart + lenS - 1)
  local half_order = "\x7F\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\xFF\x5D\x57\x6E\x73\x57\xA4\x50\x1D\xDF\xE9\x2F\x46\x68\x1B\x20\xA0"

  local s_start = 1
  while s_start < #s_bytes and s_bytes:byte(s_start) == 0 do
    s_start = s_start + 1
  end
  local s_trimmed = s_bytes:sub(s_start)

  if #s_trimmed > 32 then return false end
  local s_padded = string.rep("\0", 32 - #s_trimmed) .. s_trimmed

  for ii = 1, 32 do
    local sb = s_padded:byte(ii)
    local hb = half_order:byte(ii)
    if sb < hb then return true end
    if sb > hb then return false end
  end
  return true
end

--- Check signature encoding against flags.
local function check_signature_encoding(sig, flags)
  if #sig == 0 then return true end

  if (flags.verify_dersig or flags.verify_strictenc or flags.verify_low_s) then
    if not is_valid_signature_encoding(sig) then
      return false, "SIG_DER"
    end
  end

  if flags.verify_low_s then
    if not is_low_der_s(sig) then
      return false, "SIG_HIGH_S"
    end
  end

  if flags.verify_strictenc then
    if not is_defined_hashtype(sig) then
      return false, "SIG_HASHTYPE"
    end
  end

  return true
end

--- Check public key encoding against flags.
local function check_pubkey_encoding(pubkey, flags)
  if flags.verify_strictenc then
    if not is_compressed_or_uncompressed_pubkey(pubkey) then
      return false, "PUBKEYTYPE"
    end
  end
  return true
end

--- Check public key encoding for witness v0 programs.
-- In witness v0, only compressed public keys are allowed.
-- @param pubkey string: The public key bytes
-- @param flags table: Verification flags (must have verify_witness_pubkeytype and is_witness_v0)
-- @return boolean, string|nil: true if valid, false and error message if not
function M.check_pubkey_encoding_witness(pubkey, flags)
  if flags and flags.verify_witness_pubkeytype and flags.is_witness_v0 then
    if not is_compressed_pubkey(pubkey) then
      return false, "WITNESS_PUBKEYTYPE"
    end
  end
  return true
end

-- Encode a number as Bitcoin Script's variable-length little-endian signed integer
-- If n==0, return empty string
-- Otherwise encode absolute value as little-endian bytes, then set MSB of last byte if negative
function M.script_num_encode(n)
  if n == 0 then
    return ""
  end

  local negative = n < 0
  local abs_n = math.abs(n)

  -- Build little-endian bytes
  local bytes = {}
  while abs_n > 0 do
    bytes[#bytes + 1] = abs_n % 256
    abs_n = math.floor(abs_n / 256)
  end

  -- If the high bit of the last byte is set, we need a sign byte
  if bytes[#bytes] >= 0x80 then
    if negative then
      bytes[#bytes + 1] = 0x80
    else
      bytes[#bytes + 1] = 0x00
    end
  elseif negative then
    -- Set the sign bit on the last byte
    bytes[#bytes] = bytes[#bytes] + 0x80
  end

  -- Convert to string
  local result = {}
  for i = 1, #bytes do
    result[i] = string.char(bytes[i])
  end
  return table.concat(result)
end

-- Decode Bitcoin Script number from bytes
function M.script_num_decode(bytes, max_len, require_minimal)
  max_len = max_len or 4
  if #bytes == 0 then
    return 0
  end
  assert(#bytes <= max_len, "script number too long")

  -- Check minimal encoding when MINIMALDATA flag is set
  if require_minimal then
    -- Single byte 0x00 or 0x80 (negative zero) is non-minimal: should be empty
    if #bytes == 1 and (bytes:byte(1) == 0x00 or bytes:byte(1) == 0x80) then
      error("non-minimal script number encoding")
    end
    if #bytes > 1 then
      local last = bytes:byte(#bytes)
      if last % 128 == 0 then
        if bytes:byte(#bytes - 1) < 128 then
          error("non-minimal script number encoding")
        end
      end
    end
  end

  -- Read as little-endian
  local result = 0
  for i = #bytes, 1, -1 do
    result = result * 256 + bytes:byte(i)
  end

  -- Check sign bit (MSB of last byte)
  local last_byte = bytes:byte(#bytes)
  if last_byte >= 0x80 then
    -- Negative: clear sign bit and negate
    result = result - (0x80 * (256 ^ (#bytes - 1)))
    result = -result
  end

  return result
end

-- Cast bytes to boolean
-- Empty string is false, all-zero bytes is false, negative zero is false
function M.cast_to_bool(bytes)
  if #bytes == 0 then
    return false
  end

  for i = 1, #bytes do
    local b = bytes:byte(i)
    if b ~= 0 then
      -- Check for negative zero: last byte is 0x80, all others are 0x00
      if i == #bytes and b == 0x80 then
        return false
      end
      return true
    end
  end

  return false
end

-- Parse a script into a list of {opcode=N, data=string_or_nil}
function M.parse_script(script_bytes)
  local ops = {}
  local pos = 1
  local len = #script_bytes

  while pos <= len do
    -- `start` is the 1-based byte offset of this op's first byte (its opcode).
    -- `next_pos` (recorded below) is the 1-based byte offset of the byte
    -- immediately after this op. For an executed OP_CODESEPARATOR, that
    -- next-byte offset is exactly Core's pbegincodehash (CScript scriptCode
    -- begins at the byte after the most-recent OP_CODESEPARATOR,
    -- interpreter.cpp:1054). Both are additive metadata; existing callers
    -- only read .opcode/.data.
    local start = pos
    local opcode = script_bytes:byte(pos)
    pos = pos + 1

    if opcode >= 0x01 and opcode <= 0x4b then
      -- Direct push: next N bytes
      local data_len = opcode
      assert(pos + data_len - 1 <= len, "unexpected end of script in push")
      local data = script_bytes:sub(pos, pos + data_len - 1)
      pos = pos + data_len
      ops[#ops + 1] = {opcode = opcode, data = data, pos = start, next_pos = pos}
    elseif opcode == 0x4c then
      -- OP_PUSHDATA1: read 1-byte length, then data
      assert(pos <= len, "unexpected end of script in PUSHDATA1")
      local data_len = script_bytes:byte(pos)
      pos = pos + 1
      assert(pos + data_len - 1 <= len, "unexpected end of script in PUSHDATA1 data")
      local data = script_bytes:sub(pos, pos + data_len - 1)
      pos = pos + data_len
      ops[#ops + 1] = {opcode = opcode, data = data, pos = start, next_pos = pos}
    elseif opcode == 0x4d then
      -- OP_PUSHDATA2: read 2-byte length (little-endian), then data
      assert(pos + 1 <= len, "unexpected end of script in PUSHDATA2")
      local data_len = script_bytes:byte(pos) + script_bytes:byte(pos + 1) * 256
      pos = pos + 2
      assert(pos + data_len - 1 <= len, "unexpected end of script in PUSHDATA2 data")
      local data = script_bytes:sub(pos, pos + data_len - 1)
      pos = pos + data_len
      ops[#ops + 1] = {opcode = opcode, data = data, pos = start, next_pos = pos}
    elseif opcode == 0x4e then
      -- OP_PUSHDATA4: read 4-byte length (little-endian), then data
      assert(pos + 3 <= len, "unexpected end of script in PUSHDATA4")
      local b1, b2, b3, b4 = script_bytes:byte(pos, pos + 3)
      local data_len = b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
      pos = pos + 4
      assert(pos + data_len - 1 <= len, "unexpected end of script in PUSHDATA4 data")
      local data = script_bytes:sub(pos, pos + data_len - 1)
      pos = pos + data_len
      ops[#ops + 1] = {opcode = opcode, data = data, pos = start, next_pos = pos}
    else
      -- Regular opcode
      ops[#ops + 1] = {opcode = opcode, data = nil, pos = start, next_pos = pos}
    end
  end

  return ops
end

-- Build a script from a list of {opcode=N, data=string_or_nil}
function M.build_script(ops)
  local parts = {}

  for _, op in ipairs(ops) do
    local opcode = op.opcode
    local data = op.data

    if opcode >= 0x01 and opcode <= 0x4b then
      -- Direct push
      assert(data and #data == opcode, "invalid push data length")
      parts[#parts + 1] = string.char(opcode) .. data
    elseif opcode == 0x4c then
      -- OP_PUSHDATA1
      assert(data, "PUSHDATA1 requires data")
      parts[#parts + 1] = string.char(0x4c, #data) .. data
    elseif opcode == 0x4d then
      -- OP_PUSHDATA2
      assert(data, "PUSHDATA2 requires data")
      local len = #data
      parts[#parts + 1] = string.char(0x4d, len % 256, math.floor(len / 256)) .. data
    elseif opcode == 0x4e then
      -- OP_PUSHDATA4
      assert(data, "PUSHDATA4 requires data")
      local len = #data
      parts[#parts + 1] = string.char(
        0x4e,
        len % 256,
        math.floor(len / 256) % 256,
        math.floor(len / 65536) % 256,
        math.floor(len / 16777216)
      ) .. data
    else
      -- Regular opcode
      parts[#parts + 1] = string.char(opcode)
    end
  end

  return table.concat(parts)
end

-- Minimal push-encoding of `data` as a CScript pushdata, matching
-- Core's `CScript() << vchSig` (the operand of FindAndDelete in
-- EvalChecksigPreTapscript / OP_CHECKMULTISIG). Mirrors
-- validation.serialize_push_data so the bytes searched for are identical
-- to those the legacy sighash FindAndDelete removes.
local function serialize_push_bytes(data)
  local len = #data
  if len <= 75 then
    return string.char(len) .. data
  elseif len <= 255 then
    return string.char(0x4c, len) .. data            -- OP_PUSHDATA1
  elseif len <= 65535 then
    return string.char(0x4d, len % 256, math.floor(len / 256)) .. data  -- OP_PUSHDATA2
  else
    return string.char(0x4e,
      len % 256,
      math.floor(len / 256) % 256,
      math.floor(len / 65536) % 256,
      math.floor(len / 16777216)) .. data            -- OP_PUSHDATA4
  end
end

-- Count occurrences of the push-encoded signature `sig` inside `script_code`
-- WITHOUT mutating it. This is the `FindAndDelete(scriptCode, CScript() << vchSig)`
-- return value (the number of deletions) used purely for the
-- SCRIPT_VERIFY_CONST_SCRIPTCODE consensus check
-- (interpreter.cpp:330-332 / 1146-1148). The actual signature removal for
-- the legacy sighash still happens in validation.find_and_delete.
local function findanddelete_count(script_code, sig)
  if not sig or #sig == 0 or not script_code or #script_code == 0 then
    return 0
  end
  local needle = serialize_push_bytes(sig)
  -- Lua's gsub returns (result, n); the second return is the match count.
  local pattern = needle:gsub("[%(%)%.%%%+%-%*%?%[%]%^%$]", "%%%1")
  local _, n = script_code:gsub(pattern, "")
  return n
end

-- Helper: create a push opcode for data
local function make_push(data)
  local len = #data
  if len == 0 then
    return {opcode = M.OP.OP_0, data = nil}
  elseif len <= 0x4b then
    return {opcode = len, data = data}
  elseif len <= 0xff then
    return {opcode = 0x4c, data = data}
  elseif len <= 0xffff then
    return {opcode = 0x4d, data = data}
  else
    return {opcode = 0x4e, data = data}
  end
end

-- Standard script template builders

-- P2PKH: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
-- Byte form, not build_script: this is reconstructed on every P2WPKH
-- CHECKSIG (validation.make_sig_checker) so the table-of-ops path was a
-- per-input allocation on the hottest connect_block script.
function M.make_p2pkh_script(pubkey_hash20)
  assert(#pubkey_hash20 == 20, "P2PKH requires 20-byte pubkey hash")
  return "\x76\xa9\x14" .. pubkey_hash20 .. "\x88\xac"
end

-- P2SH: OP_HASH160 <20 bytes> OP_EQUAL
function M.make_p2sh_script(script_hash20)
  assert(#script_hash20 == 20, "P2SH requires 20-byte script hash")
  return "\xa9\x14" .. script_hash20 .. "\x87"
end

-- P2WPKH: OP_0 <20 bytes>
function M.make_p2wpkh_script(pubkey_hash20)
  assert(#pubkey_hash20 == 20, "P2WPKH requires 20-byte pubkey hash")
  return "\x00\x14" .. pubkey_hash20
end

-- P2WSH: OP_0 <32 bytes>
function M.make_p2wsh_script(script_hash32)
  assert(#script_hash32 == 32, "P2WSH requires 32-byte script hash")
  return M.build_script({
    {opcode = M.OP.OP_0, data = nil},
    make_push(script_hash32),
  })
end

-- P2TR: OP_1 <32 bytes>
function M.make_p2tr_script(xonly_pubkey32)
  assert(#xonly_pubkey32 == 32, "P2TR requires 32-byte x-only pubkey")
  return M.build_script({
    {opcode = M.OP.OP_1, data = nil},
    make_push(xonly_pubkey32),
  })
end

-- P2A (Pay-to-Anchor): OP_1 <0x4e73> - witness v1 program with 2-byte data
-- This is a standardized anyone-can-spend output for anchor outputs in Lightning.
-- The exact bytes are: 0x51 0x02 0x4e 0x73 (OP_1, PUSH 2 bytes, 0x4e73)
M.P2A_SCRIPT = "\x51\x02\x4e\x73"

--- Check if a script is Pay-to-Anchor (P2A).
-- P2A is exactly 4 bytes: OP_1 (0x51), PUSH 2 bytes (0x02), 0x4e, 0x73
-- This is a witness v1 program with a 2-byte program (0x4e73).
-- @param script string: The raw script bytes
-- @return boolean: true if this is a P2A script
function M.is_pay_to_anchor(script)
  return script == M.P2A_SCRIPT
end

--- Check if a witness program is Pay-to-Anchor.
-- @param version number: Witness version (0-16)
-- @param program string: Witness program bytes
-- @return boolean: true if this is a P2A witness program
function M.is_pay_to_anchor_witness(version, program)
  return version == 1 and #program == 2 and program == "\x4e\x73"
end

--- Create a P2A (Pay-to-Anchor) scriptPubKey.
-- @return string: The 4-byte P2A script
function M.make_p2a_script()
  return M.P2A_SCRIPT
end

--- Parse a bare M-of-N CHECKMULTISIG script.
-- Recognises the canonical form `OP_M <pk1> <pk2> ... <pkN> OP_N OP_CHECKMULTISIG`
-- where M and N are 1..16 (encoded as OP_1..OP_16 = 0x51..0x60), each pubkey
-- push is a direct push of 33 (compressed) or 65 (uncompressed) bytes, and the
-- terminating opcode is OP_CHECKMULTISIG (0xae). Used by the wallet/PSBT
-- finalizer to detect multisig witnessScripts and assemble the correct
-- `[OP_0, sig1, sig2, ..., sigM, witnessScript]` witness stack.
-- Reference: bitcoin-core/src/script/standard.cpp::MatchMultisig
-- @param script_bytes string: raw witnessScript bytes
-- @return number|nil: M (signatures required) or nil if not multisig
-- @return number|nil: N (total pubkeys) or nil
-- @return table|nil:  Array of pubkey strings in canonical script order, or nil
function M.parse_multisig_script(script_bytes)
  if not script_bytes or #script_bytes < 1 + 1 + 33 + 1 + 1 then
    -- Need at least: OP_1, push(33-byte pk), OP_1, OP_CHECKMULTISIG
    return nil, nil, nil
  end

  local ok, ops = pcall(M.parse_script, script_bytes)
  if not ok and is_alloc_failure(ops) then error(ops, 0) end
  if not ok or not ops or #ops < 4 then
    return nil, nil, nil
  end

  -- Last opcode must be OP_CHECKMULTISIG
  local last = ops[#ops]
  if last.opcode ~= M.OP.OP_CHECKMULTISIG or last.data ~= nil then
    return nil, nil, nil
  end

  -- First opcode must be OP_1..OP_16 (M)
  local m_op = ops[1]
  if m_op.data ~= nil
     or m_op.opcode < M.OP.OP_1 or m_op.opcode > M.OP.OP_16 then
    return nil, nil, nil
  end
  local m = m_op.opcode - 0x50

  -- Second-to-last opcode must be OP_1..OP_16 (N)
  local n_op = ops[#ops - 1]
  if n_op.data ~= nil
     or n_op.opcode < M.OP.OP_1 or n_op.opcode > M.OP.OP_16 then
    return nil, nil, nil
  end
  local n = n_op.opcode - 0x50

  -- Pubkey pushes are ops[2..#ops-2]; expect exactly N of them.
  local pk_count = #ops - 3
  if pk_count ~= n then
    return nil, nil, nil
  end

  local pubkeys = {}
  for i = 2, #ops - 2 do
    local op = ops[i]
    if op.data == nil then
      return nil, nil, nil
    end
    -- Only direct pushes of 33 or 65 bytes; tolerate PUSHDATA1 of same lengths
    -- (Core's IsValidSignatureEncoding/MatchMultisig allows both forms).
    if op.opcode > M.OP.OP_PUSHDATA1 then
      return nil, nil, nil
    end
    local plen = #op.data
    if plen ~= 33 and plen ~= 65 then
      return nil, nil, nil
    end
    pubkeys[#pubkeys + 1] = op.data
  end

  if m < 1 or m > n then
    return nil, nil, nil
  end

  return m, n, pubkeys
end

-- Classify a script and extract the hash/data
-- Returns type string ("p2pkh", "p2sh", "p2wpkh", "p2wsh", "p2tr", "p2a", "nulldata", "nonstandard")
-- and the extracted hash (or nil for nulldata/p2a/nonstandard)
function M.classify_script(script)
  local len = #script

  -- An empty script matches none of the patterns below and is never P2SH.
  -- Guard here so the unguarded `script:byte(1)` comparisons further down
  -- (witness-program / OP_RETURN / bare-multisig detection) never index
  -- past the end of an empty string (`script:byte(1)` -> nil -> compare
  -- with a number raises). Core treats an empty scriptPubKey as
  -- non-P2SH, leaving the scriptSig's stack result to decide. (BIP16:
  -- a P2SH spk is exactly 23 bytes; nothing shorter can be P2SH.)
  if len == 0 then
    return "nonstandard", nil
  end

  -- P2PKH: 25 bytes: 76 a9 14 <20> 88 ac
  if len == 25 and
     script:byte(1) == 0x76 and
     script:byte(2) == 0xa9 and
     script:byte(3) == 0x14 and
     script:byte(24) == 0x88 and
     script:byte(25) == 0xac then
    return "p2pkh", script:sub(4, 23)
  end

  -- P2SH: 23 bytes: a9 14 <20> 87
  if len == 23 and
     script:byte(1) == 0xa9 and
     script:byte(2) == 0x14 and
     script:byte(23) == 0x87 then
    return "p2sh", script:sub(3, 22)
  end

  -- P2WPKH: 22 bytes: 00 14 <20>
  if len == 22 and
     script:byte(1) == 0x00 and
     script:byte(2) == 0x14 then
    return "p2wpkh", script:sub(3, 22)
  end

  -- P2WSH: 34 bytes: 00 20 <32>
  if len == 34 and
     script:byte(1) == 0x00 and
     script:byte(2) == 0x20 then
    return "p2wsh", script:sub(3, 34)
  end

  -- P2A (Pay-to-Anchor): 4 bytes: 51 02 4e 73
  -- Check before P2TR since P2A also starts with 0x51
  if M.is_pay_to_anchor(script) then
    return "p2a", nil
  end

  -- P2TR: 34 bytes: 51 20 <32>
  if len == 34 and
     script:byte(1) == 0x51 and
     script:byte(2) == 0x20 then
    return "p2tr", script:sub(3, 34)
  end

  -- WITNESS_UNKNOWN: any valid witness program not matched above.
  -- Bitcoin Core Solver() (solver.cpp:172-175): if the script is a witness
  -- program with version != 0 (and not v1+32 Taproot, not P2A) it returns
  -- WITNESS_UNKNOWN.  IsStandard() accepts WITNESS_UNKNOWN as standard
  -- (only NONSTANDARD triggers a false return).  We must do the same so
  -- that forward-compat segwit outputs (v1-v16, 2-40 byte programs) are
  -- not rejected at the relay gate with "scriptpubkey".
  -- This branch is reached only AFTER the canonical witness types are ruled
  -- out earlier: v0 P2WPKH/P2WSH (len 22/34), v1+32 Taproot (P2TR), and P2A
  -- (51 02 4e 73).  So v1 here is a v1 witness program whose size is NOT the
  -- 32-byte Taproot shape (e.g. a v1 16-byte or 2-byte program) -- Core still
  -- classifies that as WITNESS_UNKNOWN (witnessversion=1 != 0), NOT
  -- nonstandard.  The version range must therefore start at OP_1 (0x51, v1),
  -- not OP_2 (0x52); the pre-fix 0x52..0x60 range dropped all non-Taproot v1
  -- programs through to NONSTANDARD, over-rejecting them at the relay gate.
  -- Note: v0 with wrong size (not 20 or 32) is NONSTANDARD in Core and
  -- should remain "nonstandard" here (handled by fallthrough below).
  do
    local vbyte = script:byte(1)
    local version
    if vbyte >= 0x51 and vbyte <= 0x60 then  -- OP_1..OP_16 (v1-v16)
      version = vbyte - 0x50
    end
    if version then
      local prog_len = script:byte(2)
      if prog_len and prog_len >= 2 and prog_len <= 40 and len == 2 + prog_len then
        return "witness_unknown", nil
      end
    end
  end

  -- Nulldata: starts with OP_RETURN (0x6a) AND all remaining bytes are
  -- well-formed push-only (IsPushOnly check mirrors Bitcoin Core Solver).
  -- A script with a truncated push after OP_RETURN is NONSTANDARD.
  if len >= 1 and script:byte(1) == 0x6a then
    local j = 2  -- Lua 1-based; byte index after OP_RETURN
    local is_push_only = true
    while j <= len do
      local op = script:byte(j)
      if op >= 0x01 and op <= 0x4b then
        -- Direct push: need `op` more bytes
        if j + op > len then
          is_push_only = false; break
        end
        j = j + 1 + op
      elseif op == 0x4c then  -- OP_PUSHDATA1
        if j + 1 > len then
          is_push_only = false; break
        end
        local dlen = script:byte(j + 1)
        if j + 1 + dlen > len then
          is_push_only = false; break
        end
        j = j + 2 + dlen
      elseif op == 0x4d then  -- OP_PUSHDATA2
        if j + 2 > len then
          is_push_only = false; break
        end
        local dlen = script:byte(j + 1) + script:byte(j + 2) * 256
        if j + 2 + dlen > len then
          is_push_only = false; break
        end
        j = j + 3 + dlen
      elseif op == 0x4e then  -- OP_PUSHDATA4
        if j + 4 > len then
          is_push_only = false; break
        end
        local dlen = script:byte(j + 1) + script:byte(j + 2) * 256 +
                     script:byte(j + 3) * 65536 + script:byte(j + 4) * 16777216
        if j + 4 + dlen > len then
          is_push_only = false; break
        end
        j = j + 5 + dlen
      elseif op == 0x00 or (op >= 0x4f and op <= 0x60) then
        -- OP_0 (0x00) or OP_1NEGATE (0x4f) or OP_1..OP_16 (0x51..0x60): valid push ops
        j = j + 1
      else
        -- Opcode > OP_16 or non-push opcode → not push-only
        is_push_only = false; break
      end
    end
    if is_push_only then
      return "nulldata", nil
    end
  end

  -- W96: Bare multisig detection (Core Solver TxoutType::MULTISIG in
  -- script/solver.cpp:97-115).  A bare multisig is:
  --   OP_m <pubkey>...<pubkey> OP_n OP_CHECKMULTISIG
  -- where m is OP_1..OP_16, n is OP_1..OP_16, exactly n pubkeys (33 or 65
  -- bytes each, push-only), 1 <= m <= n <= 3 for Core's IsStandard, but the
  -- *classification* itself only requires 1 <= m <= n <= 16 — the n <= 3
  -- check happens in IsStandard().  We follow the same split: classify any
  -- syntactically-valid bare multisig as "multisig" and let the caller
  -- enforce the IsStandard limit (n <= 3) and bare-multisig policy.
  -- Returns ("multisig", "m_n") so callers know the m-of-n shape.
  if len >= 4 then
    local first = script:byte(1)
    local last = script:byte(len)
    if last == 0xae and first >= 0x51 and first <= 0x60 then
      local m = first - 0x50
      -- second-to-last byte must be OP_n
      local n_op = script:byte(len - 1)
      if n_op and n_op >= 0x51 and n_op <= 0x60 then
        local n = n_op - 0x50
        if m >= 1 and m <= n and n <= 16 then
          -- Walk the n pubkey pushes from index 2 to len-2.
          -- Core's MatchMultisig (solver.cpp:97) reads each key via GetScriptOp,
          -- which decodes direct pushes AND OP_PUSHDATA1/2/4 (script.cpp
          -- GetScriptOp), then accepts iff CPubKey::ValidSize(data) (pushed
          -- payload length 33 or 65; pubkey.h:77).  So a pubkey pushed with a
          -- PUSHDATA2/4 prefix is a valid bare-multisig key for relay
          -- standardness.  The pre-fix walk only accepted direct + PUSHDATA1,
          -- over-rejecting PUSHDATA2/4-prefixed pubkeys that Core relays as
          -- MULTISIG.  We mirror GetScriptOp's PUSHDATA decoding here and keep
          -- the 33/65 ValidSize length gate.
          local j = 2
          local pk_count = 0
          local ok_parse = true
          while j <= len - 2 do
            local op = script:byte(j)
            local plen, hdr
            if op >= 0x01 and op <= 0x4b then
              -- direct push of `op` bytes
              plen = op
              hdr = 1
            elseif op == 0x4c then  -- OP_PUSHDATA1
              if j + 1 > len - 2 then ok_parse = false; break end
              plen = script:byte(j + 1)
              hdr = 2
            elseif op == 0x4d then  -- OP_PUSHDATA2 (little-endian length)
              if j + 2 > len - 2 then ok_parse = false; break end
              plen = script:byte(j + 1) + script:byte(j + 2) * 256
              hdr = 3
            elseif op == 0x4e then  -- OP_PUSHDATA4 (little-endian length)
              if j + 4 > len - 2 then ok_parse = false; break end
              plen = script:byte(j + 1) + script:byte(j + 2) * 256 +
                     script:byte(j + 3) * 65536 + script:byte(j + 4) * 16777216
              hdr = 5
            else
              ok_parse = false; break
            end
            -- CPubKey::ValidSize: payload must be 33 or 65 bytes
            if plen ~= 33 and plen ~= 65 then ok_parse = false; break end
            if j + hdr - 1 + plen > len - 2 then ok_parse = false; break end
            j = j + hdr + plen
            pk_count = pk_count + 1
          end
          if ok_parse and j == len - 1 and pk_count == n then
            -- Pass m,n via the second return as a string "m_n" so callers can
            -- check the n<=3 IsStandard gate without re-parsing.
            return "multisig", string.format("%d_%d", m, n)
          end
        end
      end
    end
  end

  return "nonstandard", nil
end

--- Check if a script is a witness program (BIP141).
-- A witness program is: OP_n (0x00-0x10) followed by a direct push of 2-40 bytes.
-- Returns version (0-16) and program data, or nil if not a witness program.
-- @param script_bytes string: The raw script bytes
-- @return number|nil: witness version (0-16) or nil
-- @return string|nil: witness program data
function M.is_witness_program(script_bytes)
  local len = #script_bytes
  if len < 4 or len > 42 then return nil, nil end

  local version_byte = script_bytes:byte(1)
  -- OP_0 = 0x00, OP_1..OP_16 = 0x51..0x60
  local version
  if version_byte == 0x00 then
    version = 0
  elseif version_byte >= 0x51 and version_byte <= 0x60 then
    version = version_byte - 0x50
  else
    return nil, nil
  end

  -- Second byte must be a direct push length (2-40 bytes)
  local prog_len = script_bytes:byte(2)
  if prog_len < 2 or prog_len > 40 then return nil, nil end

  -- Script length must match exactly: 1 (version) + 1 (push len) + prog_len
  if len ~= 2 + prog_len then return nil, nil end

  return version, script_bytes:sub(3)
end

--- Check if a script contains only push operations.
-- A script is push-only if every opcode is <= OP_16 (0x60).
-- This includes: OP_0, direct pushes (0x01-0x4b), PUSHDATA1/2/4,
-- OP_1NEGATE, OP_RESERVED, and OP_1 through OP_16.
-- Note: OP_RESERVED is considered push-only per Bitcoin Core, but execution
-- of OP_RESERVED fails, so it's irrelevant for P2SH validation.
-- A script that ends mid-push (a PUSHDATA length or payload running past the
-- end, e.g. the single byte 0x4d) is NOT push-only: Core's IsPushOnly
-- (script/script.cpp:266-281) returns false as soon as GetOp fails.  This
-- used to call parse_script, which assert()s on a truncated push; the raise
-- escaped IsStandardTx (testmempoolaccept -> RPC -32603) and, via
-- validation.extract_p2sh_redeem_script, connect_block's sigop-cost pass,
-- where it is outside the script xpcall and is not a block verdict.  Walk the
-- ops the way GetOp does instead, without building the op list.
-- @param script_bytes string: The raw script bytes
-- @return boolean: true if script contains only push operations
function M.is_push_only(script_bytes)
  local pos = 1
  local len = #script_bytes
  while pos <= len do
    local opcode = script_bytes:byte(pos)
    pos = pos + 1
    -- A non-push opcode carries no payload, so GetOp cannot fail on it.
    if opcode > 0x60 then              -- OP_16
      return false
    end
    local data_len = 0
    if opcode <= 0x4b then             -- OP_0 (0 bytes) / direct push of N bytes
      data_len = opcode
    elseif opcode == 0x4c then         -- OP_PUSHDATA1
      if pos > len then return false end
      data_len = script_bytes:byte(pos)
      pos = pos + 1
    elseif opcode == 0x4d then         -- OP_PUSHDATA2
      if pos + 1 > len then return false end
      local b1, b2 = script_bytes:byte(pos, pos + 1)
      data_len = b1 + b2 * 256
      pos = pos + 2
    elseif opcode == 0x4e then         -- OP_PUSHDATA4
      if pos + 3 > len then return false end
      local b1, b2, b3, b4 = script_bytes:byte(pos, pos + 3)
      data_len = b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
      pos = pos + 4
    end                                -- OP_1NEGATE..OP_16: no payload
    if pos + data_len - 1 > len then
      return false
    end
    pos = pos + data_len
  end
  return true
end

--- Check if a script contains OP_CHECKMULTISIG or OP_CHECKMULTISIGVERIFY.
-- Walks the script in opcode order, skipping push payloads correctly so a
-- 0xae byte INSIDE a push (e.g. inside a 33-byte pubkey) is not mistaken
-- for an opcode. Used by the parallel-verify collector to gate the
-- inline-verify path: CHECKMULTISIG's trial-and-error sig/key pairing
-- depends on check_sig returning the *real* verify result, which the
-- deferred collector cannot do (collected sigs are batch-verified after
-- the script runs). For scripts with multisig, we fall back to inline
-- verify; for everything else we keep the parallel speedup.
--
-- This is a fast hot-path scanner. It does NOT try to handle malformed
-- scripts; on a parse error it returns false (the conservative default
-- that avoids classifying garbage as multisig). The script engine will
-- catch parse errors at execution time.
--
-- @param script_bytes string: The raw script bytes
-- @return boolean: true if any 0xae or 0xaf occurs as an opcode
function M.has_multisig_op(script_bytes)
  if not script_bytes or #script_bytes == 0 then
    return false
  end
  local len = #script_bytes
  local pos = 1
  while pos <= len do
    local opcode = script_bytes:byte(pos)
    pos = pos + 1
    if opcode >= 0x01 and opcode <= 0x4b then
      -- Direct push: skip N data bytes
      pos = pos + opcode
    elseif opcode == 0x4c then
      -- OP_PUSHDATA1
      if pos > len then return false end
      local data_len = script_bytes:byte(pos)
      pos = pos + 1 + data_len
    elseif opcode == 0x4d then
      -- OP_PUSHDATA2
      if pos + 1 > len then return false end
      local data_len = script_bytes:byte(pos) + script_bytes:byte(pos + 1) * 256
      pos = pos + 2 + data_len
    elseif opcode == 0x4e then
      -- OP_PUSHDATA4
      if pos + 3 > len then return false end
      local b1, b2, b3, b4 = script_bytes:byte(pos, pos + 3)
      local data_len = b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
      pos = pos + 4 + data_len
    elseif opcode == 0xae or opcode == 0xaf then
      -- OP_CHECKMULTISIG / OP_CHECKMULTISIGVERIFY as an opcode.
      return true
    end
    -- Other opcodes: just advance (already done above).
  end
  return false
end

--- Return true iff `script_bytes` is a simple single-signature template whose
-- lone, terminal OP_CHECKSIG result IS the whole script's result — i.e. one of
-- the two canonical forms P2PKH or P2PK. For these, "the signature must
-- verify" is exactly equivalent to "the script succeeds", which is the ONLY
-- condition under which the deferred/parallel signature collector is
-- consensus-correct: that collector returns `true` optimistically from
-- check_sig during script execution and then batch-verifies EVERY collected
-- (pubkey, sig, sighash) triple at end-of-block, requiring every one to pass.
--
-- Any richer script can legitimately tolerate a CHECKSIG returning false and
-- still succeed — via boolean logic (OP_BOOLOR / OP_IF / OP_NOTIF) or the
-- CHECKMULTISIG trial-and-error pairing loop. Bitcoin Core accepts such a
-- block (the failed CHECKSIG just pushes false; NULLFAIL is not consensus
-- pre-segwit), but the blind end-of-block batch would reject the
-- tolerated-false signature and split from Core. Mainnet block 269760 tx
-- be774942…input 0 spends exactly such a script:
--   OP_SHA256 <h> OP_EQUAL OP_SWAP <pk1> OP_CHECKSIG OP_BOOLOR
--                          OP_SWAP <pk2> OP_CHECKSIG OP_BOOLAND
-- The hash-preimage on the stack makes the first OP_BOOLOR true, so the
-- (pk1, sig_decoy) CHECKSIG legitimately fails and is irrelevant. Callers use
-- this predicate to force INLINE verification (real check_sig results, decided
-- by the interpreter's own boolean logic) for every script that is NOT one of
-- these templates, keeping the parallel speedup only for the P2PKH/P2PK bulk.
-- @param script_bytes string: The raw executed script (scriptPubKey / redeem /
--   witness script) whose CHECKSIG results would be collected.
-- @return boolean: true if the script is a deferrable single-sig template.
function M.is_deferrable_sig_template(script_bytes)
  if not script_bytes then return false end
  local len = #script_bytes

  -- P2PKH: OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG (25 bytes).
  if len == 25
     and script_bytes:byte(1) == 0x76
     and script_bytes:byte(2) == 0xa9
     and script_bytes:byte(3) == 0x14
     and script_bytes:byte(24) == 0x88
     and script_bytes:byte(25) == 0xac then
    return true
  end

  -- P2PK: <pubkey> OP_CHECKSIG — a single direct push of a 33-byte compressed
  -- (0x21) or 65-byte uncompressed (0x41) pubkey followed by the terminal
  -- OP_CHECKSIG. Exactly two opcodes; the CHECKSIG is the script's result.
  if len == 35
     and script_bytes:byte(1) == 0x21
     and script_bytes:byte(35) == 0xac then
    return true
  end
  if len == 67
     and script_bytes:byte(1) == 0x41
     and script_bytes:byte(67) == 0xac then
    return true
  end

  return false
end

--- Extract the last push payload from a script.
-- Used to find the P2SH redeem script (which is the last push of the
-- input's scriptSig). Returns nil if the script ends on a non-push or
-- on a parse error.
-- @param script_bytes string: The raw script bytes
-- @return string|nil: the last push payload, or nil
function M.extract_last_push(script_bytes)
  if not script_bytes or #script_bytes == 0 then
    return nil
  end
  local ok, ops = pcall(M.parse_script, script_bytes)
  if not ok and is_alloc_failure(ops) then error(ops, 0) end
  if not ok or not ops or #ops == 0 then
    return nil
  end
  local last = ops[#ops]
  if last.opcode <= M.OP.OP_PUSHDATA4 and last.data ~= nil then
    return last.data
  end
  -- Numeric pushes (OP_1NEGATE, OP_1..OP_16) are technically pushes too, but
  -- they don't carry a redeem-script payload, so return nil.
  return nil
end

-- Check if an opcode counts towards the 201 limit (non-push opcodes)
local function is_counted_opcode(opcode)
  return opcode > M.OP.OP_16
end

-- Check if opcode is disabled
local function is_disabled_opcode(opcode)
  return opcode == M.OP.OP_CAT or
         opcode == M.OP.OP_SUBSTR or
         opcode == M.OP.OP_LEFT or
         opcode == M.OP.OP_RIGHT or
         opcode == M.OP.OP_INVERT or
         opcode == M.OP.OP_AND or
         opcode == M.OP.OP_OR or
         opcode == M.OP.OP_XOR or
         opcode == M.OP.OP_2MUL or
         opcode == M.OP.OP_2DIV or
         opcode == M.OP.OP_MUL or
         opcode == M.OP.OP_DIV or
         opcode == M.OP.OP_MOD or
         opcode == M.OP.OP_LSHIFT or
         opcode == M.OP.OP_RSHIFT
end

-- P2PKH-template fast path. Kill switch for the A/B control and for
-- anyone who needs to force the generic interpreter.
M.use_p2pkh_fastpath = true
M.p2pkh_fastpath_hits = 0

-- Execute the canonical 25-byte P2PKH template
--   OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG
-- without parse_script / nested closures. Accept/reject matches
-- execute_script on the same bytes: HASH160 mismatch throws
-- OP_EQUALVERIFY (same as the generic EQUALVERIFY handler);
-- CHECKSIG encoding / NULLFAIL return nil, err; extra stack items
-- below (sig, pubkey) are preserved; a stack of 999 or more items hits
-- STACK_SIZE (Core's peak is #stack + 2). Used by native P2PKH and by BIP141's synthetic P2WPKH
-- script — the 900k connect_block hot path.
local function execute_p2pkh_template(script_bytes, stack, flags, checker)
  M.p2pkh_fastpath_hits = M.p2pkh_fastpath_hits + 1

  -- DUP copies the top item. Underflow and the 520-byte push limit
  -- fire on that copy in the generic interpreter.
  assert(#stack >= 1, "stack underflow")
  local pubkey = stack[#stack]
  assert(#pubkey <= MAX_SCRIPT_ELEMENT_SIZE, "element too large")

  -- Core checks stack+altstack > MAX_STACK_SIZE after every opcode; the
  -- altstack is empty at the start of execute_script. The template peaks
  -- at #stack + 2 after the <20> push (DUP +1, HASH160 0, push +1), so a
  -- 999-item stack fails there with STACK_SIZE, before OP_EQUALVERIFY.
  if #stack + 2 > MAX_STACK_SIZE then
    return nil, "STACK_SIZE"
  end

  -- HASH160(pubkey) EQUALVERIFY <program>. Generic EQUALVERIFY throws
  -- (does not return nil, err) so submitblock's pcall surface matches.
  local program = script_bytes:sub(4, 23)
  if crypto.hash160(pubkey) ~= program then
    error("OP_EQUALVERIFY failed")
  end

  -- CHECKSIG pops pubkey then sig. A 1-item stack that passed EQUALVERIFY
  -- underflows here, same as the generic interpreter.
  assert(#stack >= 2, "stack underflow")
  local sig = stack[#stack - 1]

  -- CONST_SCRIPTCODE / FindAndDelete: the 25-byte template never contains
  -- the signature as a script push, so the count is always 0.

  local sig_ok, sig_err = check_signature_encoding(sig, flags)
  if not sig_ok then
    return nil, sig_err
  end
  local pk_ok, pk_err = check_pubkey_encoding(pubkey, flags)
  if not pk_ok then
    return nil, pk_err
  end
  pk_ok, pk_err = M.check_pubkey_encoding_witness(pubkey, flags)
  if not pk_ok then
    return nil, pk_err
  end
  local valid = false
  if checker.check_sig then
    valid = checker.check_sig(sig, pubkey)
  end
  if not valid and flags.verify_nullfail and #sig > 0 then
    return nil, "NULLFAIL"
  end

  -- CHECKSIG replaces (sig, pubkey) with a bool. Net -1 vs the input stack.
  stack[#stack] = nil
  stack[#stack] = nil
  stack[#stack + 1] = valid and "\x01" or ""
  return stack
end

-- Execute a script
-- stack: initial stack (table of byte strings), defaults to {}
-- flags: table of boolean consensus flags
-- checker: table with check_sig, check_locktime, check_sequence, set_codesep methods
function M.execute_script(script_bytes, stack, flags, checker)
  stack = stack or {}
  flags = flags or {}
  checker = checker or {}

  -- Script size limit (10,000 bytes).
  -- BIP342: tapscripts are exempt from MAX_SCRIPT_SIZE — Core's
  -- interpreter.cpp only enforces this for SigVersion::BASE and
  -- SigVersion::WITNESS_V0, NOT for SigVersion::TAPSCRIPT. Mainnet has
  -- many >10 KB tapscripts (ordinals, inscriptions); enforcing the
  -- legacy cap on tapscript causes a deterministic SCRIPT_SIZE wedge
  -- (e.g. block 944,186 tx c6ff4027... vin[0] = 64,349-byte tapscript).
  if not flags.is_tapscript and #script_bytes > MAX_SCRIPT_SIZE then
    return nil, "SCRIPT_SIZE"
  end

  local altstack = {}
  -- Condition stack, Core's ConditionStack (interpreter.cpp): the IF/NOTIF
  -- state is a stack of booleans, but only two numbers are kept -- its size
  -- and the 1-based position of the first false entry (0 = all true). That
  -- makes "are we executing?" and OP_ELSE O(1). The previous boolean table
  -- was walked in full on every opcode; tapscript is exempt from SCRIPT_SIZE
  -- and OP_COUNT (BIP342), so D nested true IFs cost O(D^2) table reads.
  local cond_size = 0
  local cond_first_false = 0
  local op_count = 0
  local codesep_pos = 0xFFFFFFFF  -- BIP143/342: initialize to 0xFFFFFFFF

  -- Reset the legacy/segwit-v0 codeseparator byte offset at the start of
  -- every script execution: Core re-initializes pbegincodehash to
  -- script.begin() at the top of each EvalScript (interpreter.cpp:422), so a
  -- codeseparator that executed in the scriptSig must NOT leak into the
  -- scriptPubKey's (or redeem/witness script's) CHECKSIG scriptCode. nil
  -- byte_offset means "full scriptCode". The 3rd arg is the script CURRENTLY
  -- being evaluated: Core's legacy scriptCode is always CScript(pbegincodehash,
  -- pend) over THIS script, not the prevout scriptPubKey — that distinction
  -- matters when a CHECKSIG executes inside the scriptSig (script_tests rows
  -- "CHECKSIG is legal in scriptSigs"). The tapscript checker ignores the
  -- extra args (its codesep position is committed differently).
  if checker.set_codesep then
    checker.set_codesep(0xFFFFFFFF, nil, script_bytes)
  end

  -- P2PKH template (native P2PKH and BIP141's synthetic P2WPKH script).
  -- Tapscript never uses this 25-byte form; skip if the kill switch is off.
  if M.use_p2pkh_fastpath ~= false
     and not flags.is_tapscript
     and #script_bytes == 25
     and script_bytes:byte(1) == 0x76
     and script_bytes:byte(2) == 0xa9
     and script_bytes:byte(3) == 0x14
     and script_bytes:byte(24) == 0x88
     and script_bytes:byte(25) == 0xac then
    return execute_p2pkh_template(script_bytes, stack, flags, checker)
  end

  -- Helper: check if we're in an executing branch (ConditionStack::all_true)
  local function is_executing()
    return cond_first_false == 0
  end

  -- ConditionStack::push_back
  local function cond_push(f)
    cond_size = cond_size + 1
    if cond_first_false == 0 and not f then
      cond_first_false = cond_size
    end
  end

  -- Helper: pop from stack
  local function pop()
    assert(#stack > 0, "stack underflow")
    local val = stack[#stack]
    stack[#stack] = nil
    return val
  end

  -- Helper: peek at top of stack
  local function peek()
    assert(#stack > 0, "stack underflow")
    return stack[#stack]
  end

  -- Helper: push to stack.
  -- Stack-size is NOT gated here. Core EvalScript (interpreter.cpp:1221-1223)
  -- checks `stack.size() + altstack.size() > MAX_STACK_SIZE` AFTER the opcode
  -- and reports SCRIPT_ERR_STACK_SIZE. A pre-push assert fired first with
  -- "stack overflow", which submitblock mapped to generic "rejected" instead
  -- of block-script-verify-flag-failed (B1 stacksize-1001-reject).
  local function push(val)
    assert(#val <= MAX_SCRIPT_ELEMENT_SIZE, "element too large")
    stack[#stack + 1] = val
  end

  -- Helper: pop a number from stack
  local function pop_num(max_len)
    local bytes = pop()
    return M.script_num_decode(bytes, max_len or 4, flags and flags.verify_minimaldata)
  end

  -- Helper: push a number to stack
  local function push_num(n)
    push(M.script_num_encode(n))
  end

  -- Helper: push a boolean to stack
  local function push_bool(b)
    if b then
      push("\x01")
    else
      push("")
    end
  end

  -- Parse the script
  local ops = M.parse_script(script_bytes)

  -- Reconstruct the scriptCode the way Core does for the legacy/segwit-v0
  -- (SigVersion::BASE/WITNESS_V0) CHECKSIG family: the subset of the script
  -- starting at the most recent OP_CODESEPARATOR, i.e. CScript(pbegincodehash,
  -- pend) (interpreter.cpp:326). Used ONLY for the SCRIPT_VERIFY_CONST_SCRIPTCODE
  -- FindAndDelete check below — it must NOT alter the sighash subscript logic
  -- in validation.lua. When no OP_CODESEPARATOR has executed yet (codesep_pos ==
  -- 0xFFFFFFFF) the scriptCode is the full currently-executing script.
  local function compute_script_code()
    if codesep_pos == 0xFFFFFFFF then
      return script_bytes
    end
    -- codesep_pos is the 0-based op index of the OP_CODESEPARATOR; the
    -- subscript begins with the NEXT op (1-based codesep_pos + 2).
    local tail = {}
    for k = codesep_pos + 2, #ops do
      tail[#tail + 1] = ops[k]
    end
    return M.build_script(tail)
  end

  -- Execute each operation
  local i = 1
  while i <= #ops do
    local op = ops[i]
    local opcode = op.opcode
    local data = op.data

    -- Count non-push opcodes.
    -- BIP342: tapscript is exempt from MAX_OPS_PER_SCRIPT (Core's
    -- interpreter.cpp:450-455 only counts ops for BASE / WITNESS_V0).
    -- Same root cause as the SCRIPT_SIZE exemption above: large
    -- ordinals/inscription tapscripts blow past MAX_OPS legitimately.
    if not flags.is_tapscript and is_counted_opcode(opcode) then
      op_count = op_count + 1
      -- interpreter.cpp:452-454: SCRIPT_ERR_OP_COUNT. Keep error() so
      -- existing pcall(execute_script) specs still observe a throw.
      if op_count > MAX_OPS then
        error("OP_COUNT")
      end
    end

    -- OP_VERIF and OP_VERNOTIF always fail (even in non-executing branches)
    if opcode == M.OP.OP_VERIF or opcode == M.OP.OP_VERNOTIF then
      error("OP_VERIF/OP_VERNOTIF are invalid")
    end

    -- Handle IF/ELSE/ENDIF even in non-executing branches
    if opcode == M.OP.OP_IF then
      if is_executing() then
        local val = pop()
        -- MINIMALIF: For tapscript (is_tapscript), enforce unconditionally.
        -- For witness v0 (is_witness_v0), enforce when verify_minimalif flag is set.
        -- The input must be exactly "" (empty) or exactly "\x01".
        if flags.is_tapscript then
          -- Tapscript: MINIMALIF is mandatory consensus rule
          if #val > 1 or (#val == 1 and val:byte(1) ~= 1) then
            return nil, "MINIMALIF"
          end
        elseif flags.is_witness_v0 and flags.verify_minimalif then
          -- Witness v0: MINIMALIF is policy, enforced via flag
          if #val > 1 or (#val == 1 and val:byte(1) ~= 1) then
            return nil, "MINIMALIF"
          end
        end
        cond_push(M.cast_to_bool(val))
      else
        cond_push(false)
      end
      i = i + 1
      goto continue
    elseif opcode == M.OP.OP_NOTIF then
      if is_executing() then
        local val = pop()
        -- MINIMALIF: Same rules as OP_IF
        if flags.is_tapscript then
          -- Tapscript: MINIMALIF is mandatory consensus rule
          if #val > 1 or (#val == 1 and val:byte(1) ~= 1) then
            return nil, "MINIMALIF"
          end
        elseif flags.is_witness_v0 and flags.verify_minimalif then
          -- Witness v0: MINIMALIF is policy, enforced via flag
          if #val > 1 or (#val == 1 and val:byte(1) ~= 1) then
            return nil, "MINIMALIF"
          end
        end
        cond_push(not M.cast_to_bool(val))
      else
        cond_push(false)
      end
      i = i + 1
      goto continue
    elseif opcode == M.OP.OP_ELSE then
      -- interpreter.cpp:639-640: SCRIPT_ERR_UNBALANCED_CONDITIONAL
      if cond_size == 0 then
        error("UNBALANCED_CONDITIONAL")
      end
      -- ConditionStack::toggle_top: flip the top only when every entry below
      -- it is true. A false entry further down keeps the branch skipped.
      if cond_first_false == 0 then
        cond_first_false = cond_size        -- top was true, becomes false
      elseif cond_first_false == cond_size then
        cond_first_false = 0                -- top was the only false
      end
      i = i + 1
      goto continue
    elseif opcode == M.OP.OP_ENDIF then
      -- interpreter.cpp:647-648: SCRIPT_ERR_UNBALANCED_CONDITIONAL
      if cond_size == 0 then
        error("UNBALANCED_CONDITIONAL")
      end
      -- ConditionStack::pop_back
      if cond_first_false == cond_size then
        cond_first_false = 0
      end
      cond_size = cond_size - 1
      i = i + 1
      goto continue
    end

    -- Check for disabled opcodes - must fail even in unexecuted branches
    if is_disabled_opcode(opcode) then
      error("disabled opcode: " .. (M.OP_NAMES[opcode] or string.format("0x%02x", opcode)))
    end

    -- SCRIPT_VERIFY_CONST_SCRIPTCODE (interpreter.cpp:474-476): in
    -- SigVersion::BASE (legacy, NOT witness v0 / tapscript) an OP_CODESEPARATOR
    -- is rejected outright when the flag is set, EVEN in an unexecuted branch.
    -- This is the dispatch-level sibling of the FindAndDelete rule below and
    -- is independent of the legacy sighash subscript logic in validation.lua.
    if opcode == M.OP.OP_CODESEPARATOR
       and not flags.is_witness_v0 and not flags.is_tapscript
       and flags.verify_const_scriptcode then
      return nil, "OP_CODESEPARATOR"
    end

    -- PUSH_SIZE: 520-byte limit applies even in unexecuted branches
    if data and #data > MAX_SCRIPT_ELEMENT_SIZE then
      return nil, "PUSH_SIZE"
    end

    -- Skip non-executing branches (but OP_RETURN must NOT terminate)
    if not is_executing() then
      i = i + 1
      goto continue
    end

    -- Handle push operations
    if opcode == M.OP.OP_0 then
      push("")
    elseif opcode >= 0x01 and opcode <= 0x4e then
      -- All push variants (direct push, PUSHDATA1/2/4)
      -- MINIMALDATA: Check that push uses minimal encoding
      if flags.verify_minimaldata then
        local dlen = data and #data or 0
        if dlen == 0 then
          -- Should have used OP_0
          error("non-minimal push: empty data should use OP_0")
        elseif dlen == 1 then
          local b = data:byte(1)
          if b >= 1 and b <= 16 then
            -- Should have used OP_1 through OP_16
            error("non-minimal push: single byte 1-16 should use OP_N")
          elseif b == 0x81 then
            -- Should have used OP_1NEGATE
            error("non-minimal push: 0x81 should use OP_1NEGATE")
          end
        end
        if dlen <= 0x4b and opcode ~= dlen then
          -- Direct push should be used for data <= 75 bytes
          if opcode == 0x4c or opcode == 0x4d or opcode == 0x4e then
            error("non-minimal push: data fits in direct push")
          end
        elseif dlen <= 0xff and (opcode == 0x4d or opcode == 0x4e) then
          -- PUSHDATA1 should be used for data <= 255 bytes
          error("non-minimal push: data fits in PUSHDATA1")
        elseif dlen <= 0xffff and opcode == 0x4e then
          -- PUSHDATA2 should be used for data <= 65535 bytes
          error("non-minimal push: data fits in PUSHDATA2")
        end
      end
      push(data)
    elseif opcode == M.OP.OP_1NEGATE then
      push_num(-1)
    elseif opcode >= M.OP.OP_1 and opcode <= M.OP.OP_16 then
      push_num(opcode - M.OP.OP_1 + 1)

    -- Flow control
    elseif opcode == M.OP.OP_NOP then
      -- Do nothing
    elseif opcode == M.OP.OP_RESERVED then
      error("OP_RESERVED")
    elseif opcode == M.OP.OP_VER then
      error("OP_VER")
    elseif opcode == M.OP.OP_VERIFY then
      local val = pop()
      if not M.cast_to_bool(val) then
        error("OP_VERIFY failed")
      end
    elseif opcode == M.OP.OP_RETURN then
      error("OP_RETURN")

    -- Stack operations
    elseif opcode == M.OP.OP_TOALTSTACK then
      altstack[#altstack + 1] = pop()
    elseif opcode == M.OP.OP_FROMALTSTACK then
      assert(#altstack > 0, "altstack underflow")
      push(altstack[#altstack])
      altstack[#altstack] = nil
    elseif opcode == M.OP.OP_2DROP then
      pop()
      pop()
    elseif opcode == M.OP.OP_2DUP then
      assert(#stack >= 2, "stack too small for 2DUP")
      local a = stack[#stack - 1]
      local b = stack[#stack]
      push(a)
      push(b)
    elseif opcode == M.OP.OP_3DUP then
      assert(#stack >= 3, "stack too small for 3DUP")
      local a = stack[#stack - 2]
      local b = stack[#stack - 1]
      local c = stack[#stack]
      push(a)
      push(b)
      push(c)
    elseif opcode == M.OP.OP_2OVER then
      assert(#stack >= 4, "stack too small for 2OVER")
      local a = stack[#stack - 3]
      local b = stack[#stack - 2]
      push(a)
      push(b)
    elseif opcode == M.OP.OP_2ROT then
      assert(#stack >= 6, "stack too small for 2ROT")
      local a = stack[#stack - 5]
      local b = stack[#stack - 4]
      table.remove(stack, #stack - 5)
      table.remove(stack, #stack - 4)
      push(a)
      push(b)
    elseif opcode == M.OP.OP_2SWAP then
      assert(#stack >= 4, "stack too small for 2SWAP")
      local a = stack[#stack - 3]
      local b = stack[#stack - 2]
      local c = stack[#stack - 1]
      local d = stack[#stack]
      stack[#stack - 3] = c
      stack[#stack - 2] = d
      stack[#stack - 1] = a
      stack[#stack] = b
    elseif opcode == M.OP.OP_IFDUP then
      local val = peek()
      if M.cast_to_bool(val) then
        push(val)
      end
    elseif opcode == M.OP.OP_DEPTH then
      push_num(#stack)
    elseif opcode == M.OP.OP_DROP then
      pop()
    elseif opcode == M.OP.OP_DUP then
      push(peek())
    elseif opcode == M.OP.OP_NIP then
      assert(#stack >= 2, "stack too small for NIP")
      local top = pop()
      pop()
      push(top)
    elseif opcode == M.OP.OP_OVER then
      assert(#stack >= 2, "stack too small for OVER")
      push(stack[#stack - 1])
    elseif opcode == M.OP.OP_PICK then
      local n = pop_num()
      assert(n >= 0 and n < #stack, "PICK index out of range")
      push(stack[#stack - n])
    elseif opcode == M.OP.OP_ROLL then
      local n = pop_num()
      assert(n >= 0 and n < #stack, "ROLL index out of range")
      local val = table.remove(stack, #stack - n)
      push(val)
    elseif opcode == M.OP.OP_ROT then
      assert(#stack >= 3, "stack too small for ROT")
      local c = pop()
      local b = pop()
      local a = pop()
      push(b)
      push(c)
      push(a)
    elseif opcode == M.OP.OP_SWAP then
      assert(#stack >= 2, "stack too small for SWAP")
      local a = stack[#stack - 1]
      stack[#stack - 1] = stack[#stack]
      stack[#stack] = a
    elseif opcode == M.OP.OP_TUCK then
      assert(#stack >= 2, "stack too small for TUCK")
      local top = peek()
      table.insert(stack, #stack - 1, top)

    -- Splice operations (SIZE is the only one not disabled)
    elseif opcode == M.OP.OP_SIZE then
      local val = peek()
      push_num(#val)

    -- Bitwise logic
    elseif opcode == M.OP.OP_EQUAL then
      local b = pop()
      local a = pop()
      push_bool(a == b)
    elseif opcode == M.OP.OP_EQUALVERIFY then
      local b = pop()
      local a = pop()
      if a ~= b then
        error("OP_EQUALVERIFY failed")
      end
    elseif opcode == M.OP.OP_RESERVED1 then
      error("OP_RESERVED1")
    elseif opcode == M.OP.OP_RESERVED2 then
      error("OP_RESERVED2")

    -- Arithmetic
    elseif opcode == M.OP.OP_1ADD then
      push_num(pop_num() + 1)
    elseif opcode == M.OP.OP_1SUB then
      push_num(pop_num() - 1)
    elseif opcode == M.OP.OP_NEGATE then
      push_num(-pop_num())
    elseif opcode == M.OP.OP_ABS then
      push_num(math.abs(pop_num()))
    elseif opcode == M.OP.OP_NOT then
      local n = pop_num()
      push_bool(n == 0)
    elseif opcode == M.OP.OP_0NOTEQUAL then
      local n = pop_num()
      push_bool(n ~= 0)
    elseif opcode == M.OP.OP_ADD then
      local b = pop_num()
      local a = pop_num()
      push_num(a + b)
    elseif opcode == M.OP.OP_SUB then
      local b = pop_num()
      local a = pop_num()
      push_num(a - b)
    elseif opcode == M.OP.OP_BOOLAND then
      local b = pop_num()
      local a = pop_num()
      push_bool(a ~= 0 and b ~= 0)
    elseif opcode == M.OP.OP_BOOLOR then
      local b = pop_num()
      local a = pop_num()
      push_bool(a ~= 0 or b ~= 0)
    elseif opcode == M.OP.OP_NUMEQUAL then
      local b = pop_num()
      local a = pop_num()
      push_bool(a == b)
    elseif opcode == M.OP.OP_NUMEQUALVERIFY then
      local b = pop_num()
      local a = pop_num()
      if a ~= b then
        error("OP_NUMEQUALVERIFY failed")
      end
    elseif opcode == M.OP.OP_NUMNOTEQUAL then
      local b = pop_num()
      local a = pop_num()
      push_bool(a ~= b)
    elseif opcode == M.OP.OP_LESSTHAN then
      local b = pop_num()
      local a = pop_num()
      push_bool(a < b)
    elseif opcode == M.OP.OP_GREATERTHAN then
      local b = pop_num()
      local a = pop_num()
      push_bool(a > b)
    elseif opcode == M.OP.OP_LESSTHANOREQUAL then
      local b = pop_num()
      local a = pop_num()
      push_bool(a <= b)
    elseif opcode == M.OP.OP_GREATERTHANOREQUAL then
      local b = pop_num()
      local a = pop_num()
      push_bool(a >= b)
    elseif opcode == M.OP.OP_MIN then
      local b = pop_num()
      local a = pop_num()
      push_num(math.min(a, b))
    elseif opcode == M.OP.OP_MAX then
      local b = pop_num()
      local a = pop_num()
      push_num(math.max(a, b))
    elseif opcode == M.OP.OP_WITHIN then
      local max = pop_num()
      local min = pop_num()
      local x = pop_num()
      push_bool(x >= min and x < max)

    -- Crypto
    elseif opcode == M.OP.OP_RIPEMD160 then
      push(crypto.ripemd160(pop()))
    elseif opcode == M.OP.OP_SHA1 then
      push(crypto.sha1(pop()))
    elseif opcode == M.OP.OP_SHA256 then
      push(crypto.sha256(pop()))
    elseif opcode == M.OP.OP_HASH160 then
      push(crypto.hash160(pop()))
    elseif opcode == M.OP.OP_HASH256 then
      push(crypto.hash256(pop()))
    elseif opcode == M.OP.OP_CODESEPARATOR then
      -- BIP-341: record the 0-based opcode INDEX, not the 1-based Lua loop
      -- counter.  Core's `opcode_pos` is 0-based (interpreter.cpp:433,1055),
      -- committed to the tapscript sigmsg at interpreter.cpp:1565.
      -- `i` is 1-indexed in Lua, so the 0-based index is `i - 1`.
      codesep_pos = i - 1
      -- For LEGACY (BASE) + SegWit v0 sighash, Core slices the scriptCode at
      -- pbegincodehash = the BYTE position right AFTER this OP_CODESEPARATOR
      -- (interpreter.cpp:1054 `pbegincodehash = pc`), then SignatureHash uses
      -- CScript(pbegincodehash, pend). `op.next_pos` is exactly that 1-based
      -- byte offset within the currently-executing script. We pass it as the
      -- second arg so the checker can truncate its scriptCode. The first arg
      -- (0-based opcode index) is unchanged for the tapscript codesep
      -- commitment, which uses a different rule.
      if checker.set_codesep then
        checker.set_codesep(codesep_pos, op.next_pos, script_bytes)
      end
    elseif opcode == M.OP.OP_CHECKSIG then
      -- Pop pubkey first (top of stack), then signature (deeper)
      local pubkey = pop()
      local sig = pop()

      -- BIP342: Tapscript-specific OP_CHECKSIG behavior
      if flags.is_tapscript then
        -- BIP-342 validation-weight budget: decrement by 50 BEFORE
        -- pubkey inspection, gated on #sig > 0 AND init. Mirrors Core's
        -- success = !sig.empty() check at interpreter.cpp:357-366.
        -- Per Core's comment, "Passing with an upgradable public key
        -- version is also counted", so the deduction fires before the
        -- 32-byte vs unknown branching below. The init guard mirrors
        -- Core's m_validation_weight_left_init: direct test entries
        -- that don't go through verify_witness_program don't seed the
        -- budget and are not consensus paths.
        if #sig > 0 and flags.validation_weight_init then
          flags.validation_weight_left =
            flags.validation_weight_left - VALIDATION_WEIGHT_PER_SIGOP_PASSED
          if flags.validation_weight_left < 0 then
            return nil, "TAPSCRIPT_VALIDATION_WEIGHT"
          end
        end
        -- Empty pubkey (0 bytes) is a consensus error in tapscript
        if #pubkey == 0 then
          return nil, "TAPSCRIPT_EMPTY_PUBKEY"
        end
        local valid = false
        if #pubkey == 32 then
          if #sig > 0 and checker.check_sig then
            valid = checker.check_sig(sig, pubkey)
            if not valid then
              -- 32-byte pubkey + non-empty sig that fails Schnorr verify:
              -- Core returns SCRIPT_ERR_SCHNORR_SIG. (For unknown-length
              -- pubkeys Core does NOT verify and does NOT raise SIG_SCHNORR
              -- — see else branch below.)
              return nil, "SIG_SCHNORR"
            end
          end
        else
          -- Unknown pubkey type in tapscript: forward soft-fork reservation.
          -- Core (interpreter.cpp:373-382): with DISCOURAGE_UPGRADABLE_PUBKEYTYPE
          -- this becomes a policy reject; otherwise success is left as-is
          -- (i.e. success = !sig.empty()). It is critical that this branch
          -- NOT call check_sig — libsecp256k1's xonly_pubkey_parse will
          -- reject any pubkey whose length is not 32 and we'd surface
          -- SIG_SCHNORR for what Core treats as a forward-compatible accept.
          if flags.verify_discourage_upgradable_pubkeytype then
            return nil, "DISCOURAGE_UPGRADABLE_PUBKEYTYPE"
          end
          if #sig > 0 then
            valid = true
          end
        end
        push_bool(valid)
      else
        -- Legacy/segwit v0 OP_CHECKSIG
        -- SCRIPT_VERIFY_CONST_SCRIPTCODE (interpreter.cpp:329-332): only in
        -- SigVersion::BASE (legacy, NOT witness v0) FindAndDelete drops the
        -- signature from scriptCode; if it removed >=1 occurrence AND the flag
        -- is set, the script fails with SIG_FINDANDDELETE.
        if not flags.is_witness_v0 and flags.verify_const_scriptcode then
          if findanddelete_count(compute_script_code(), sig) > 0 then
            return nil, "SIG_FINDANDDELETE"
          end
        end
        local sig_ok, sig_err = check_signature_encoding(sig, flags)
        if not sig_ok then
          return nil, sig_err
        end
        local pk_ok, pk_err = check_pubkey_encoding(pubkey, flags)
        if not pk_ok then
          return nil, pk_err
        end
        pk_ok, pk_err = M.check_pubkey_encoding_witness(pubkey, flags)
        if not pk_ok then
          return nil, pk_err
        end
        local valid = false
        if checker.check_sig then
          valid = checker.check_sig(sig, pubkey)
        end
        if not valid and flags.verify_nullfail and #sig > 0 then
          return nil, "NULLFAIL"
        end
        push_bool(valid)
      end
    elseif opcode == M.OP.OP_CHECKSIGVERIFY then
      local pubkey = pop()
      local sig = pop()

      if flags.is_tapscript then
        -- BIP-342 validation-weight budget: same gate as CHECKSIG.
        if #sig > 0 and flags.validation_weight_init then
          flags.validation_weight_left =
            flags.validation_weight_left - VALIDATION_WEIGHT_PER_SIGOP_PASSED
          if flags.validation_weight_left < 0 then
            return nil, "TAPSCRIPT_VALIDATION_WEIGHT"
          end
        end
        if #pubkey == 0 then
          return nil, "TAPSCRIPT_EMPTY_PUBKEY"
        end
        local valid = false
        if #pubkey == 32 then
          if #sig > 0 and checker.check_sig then
            valid = checker.check_sig(sig, pubkey)
            if not valid then
              return nil, "SIG_SCHNORR"
            end
          end
        else
          -- Forward soft-fork reservation (see OP_CHECKSIG comment above).
          if flags.verify_discourage_upgradable_pubkeytype then
            return nil, "DISCOURAGE_UPGRADABLE_PUBKEYTYPE"
          end
          if #sig > 0 then
            valid = true
          end
        end
        if not valid then
          -- BIP342: OP_CHECKSIGVERIFY fails if `success == false`
          -- (i.e. empty sig under any pubkey, or unknown pubkey with
          -- empty sig). Mirrors Core's interpreter.cpp:1076-1079.
          return nil, "CHECKSIGVERIFY"
        end
      else
        -- SCRIPT_VERIFY_CONST_SCRIPTCODE (interpreter.cpp:329-332): BASE only.
        if not flags.is_witness_v0 and flags.verify_const_scriptcode then
          if findanddelete_count(compute_script_code(), sig) > 0 then
            return nil, "SIG_FINDANDDELETE"
          end
        end
        local sig_ok, sig_err = check_signature_encoding(sig, flags)
        if not sig_ok then
          return nil, sig_err
        end
        local pk_ok, pk_err = check_pubkey_encoding(pubkey, flags)
        if not pk_ok then
          return nil, pk_err
        end
        pk_ok, pk_err = M.check_pubkey_encoding_witness(pubkey, flags)
        if not pk_ok then
          return nil, pk_err
        end
        local valid = false
        if checker.check_sig then
          valid = checker.check_sig(sig, pubkey)
        end
        if not valid and flags.verify_nullfail and #sig > 0 then
          return nil, "NULLFAIL"
        end
        if not valid then
          error("OP_CHECKSIGVERIFY failed")
        end
      end
    elseif opcode == M.OP.OP_CHECKMULTISIG or opcode == M.OP.OP_CHECKMULTISIGVERIFY then
      -- BIP342: OP_CHECKMULTISIG is disabled in tapscript
      if flags.is_tapscript then
        return nil, "TAPSCRIPT_CHECKMULTISIG"
      end
      -- Pop n pubkeys
      local n = pop_num()
      assert(n >= 0 and n <= 20, "invalid pubkey count")
      op_count = op_count + n
      if op_count > MAX_OPS then
        error("OP_COUNT")
      end

      local pubkeys = {}
      for j = 1, n do
        pubkeys[j] = pop()
      end

      -- Pop m signatures
      local m = pop_num()
      assert(m >= 0 and m <= n, "invalid signature count")

      local sigs = {}
      for j = 1, m do
        sigs[j] = pop()
      end

      -- SCRIPT_VERIFY_CONST_SCRIPTCODE (interpreter.cpp:1142-1150): in
      -- SigVersion::BASE (legacy, NOT witness v0) drop each signature from
      -- scriptCode via FindAndDelete; if any removed >=1 occurrence AND the
      -- flag is set, fail with SIG_FINDANDDELETE. Runs over ALL sigs before
      -- the verify loop, and (per Core) before the NULLDUMMY check below.
      if not flags.is_witness_v0 and flags.verify_const_scriptcode then
        local sc = compute_script_code()
        for j = 1, m do
          if findanddelete_count(sc, sigs[j]) > 0 then
            return nil, "SIG_FINDANDDELETE"
          end
        end
      end

      -- Pop dummy element (off-by-one bug)
      local dummy = pop()
      if flags.verify_nulldummy and #dummy > 0 then
        error("CHECKMULTISIG dummy must be empty with NULLDUMMY flag")
      end

      -- Verify signatures LAZILY matching Bitcoin Core's exact flow:
      -- For 0-of-n multisig, the loop doesn't run, so no encoding checks.
      -- BIP141: WITNESS_PUBKEYTYPE check is done per-key inside the loop,
      -- not upfront, matching Bitcoin Core's CheckPubKeyEncoding call site.
      local ikey = 1
      local isig = 1
      local nKeysCount = n
      local nSigsCount = m
      local fSuccess = true

      while fSuccess and nSigsCount > 0 do
        local sig_j = sigs[isig]
        local pubkey = pubkeys[ikey]

        -- Check signature encoding (only for current sig being consumed)
        local sig_ok, sig_err = check_signature_encoding(sig_j, flags)
        if not sig_ok then
          return nil, sig_err
        end
        -- Check pubkey encoding (only for current pubkey being consumed)
        local pk_ok, pk_err = check_pubkey_encoding(pubkey, flags)
        if not pk_ok then
          return nil, pk_err
        end
        -- BIP141: Witness v0 requires compressed public keys
        pk_ok, pk_err = M.check_pubkey_encoding_witness(pubkey, flags)
        if not pk_ok then
          return nil, pk_err
        end

        local fOk = false
        if checker.check_sig then
          -- Core (interpreter.cpp:1138-1167) builds ONE scriptCode and
          -- FindAndDeletes EVERY signature (all `sigs`) from it before using
          -- it for each CheckECDSASignature. Pass the full sig list so the
          -- checker removes all of them, not just the one being verified.
          fOk = checker.check_sig(sig_j, pubkey, sigs)
        end

        if fOk then
          isig = isig + 1
          nSigsCount = nSigsCount - 1
        end
        ikey = ikey + 1
        nKeysCount = nKeysCount - 1

        -- If there are more sigs than keys remaining, no way to succeed
        if nSigsCount > nKeysCount then
          fSuccess = false
        end
      end

      local success = fSuccess

      -- BIP146 NULLFAIL: if operation failed, ALL signatures must be empty
      if not success and flags.verify_nullfail then
        for j = 1, m do
          if #sigs[j] > 0 then
            return nil, "NULLFAIL"
          end
        end
      end

      if opcode == M.OP.OP_CHECKMULTISIG then
        push_bool(success)
      else
        -- OP_CHECKMULTISIGVERIFY
        if not success then
          error("OP_CHECKMULTISIGVERIFY failed")
        end
      end

    -- Locktime opcodes
    elseif opcode == M.OP.OP_CHECKLOCKTIMEVERIFY then
      if flags.verify_checklocktimeverify then
        -- BIP65 / Bitcoin Core interpreter.cpp:529-558
        -- Stack must not be empty (SCRIPT_ERR_INVALID_STACK_OPERATION).
        -- interpreter.cpp:529-530. Keep assert(#stack > 0) form: W132 G20 greps it.
        assert(#stack > 0, "INVALID_STACK_OPERATION")
        -- Read top of stack WITHOUT consuming it (Core uses stacktop(-1)).
        -- 5-byte CScriptNum: avoids year-2038 problem on uint32 nLockTime.
        -- interpreter.cpp:546: CScriptNum nLockTime(stacktop(-1), fRequireMinimal, 5)
        local locktime = M.script_num_decode(peek(), 5, flags and flags.verify_minimaldata)
        -- Negative locktime is invalid (SCRIPT_ERR_NEGATIVE_LOCKTIME).
        -- interpreter.cpp:551-552
        if locktime < 0 then
          error("NEGATIVE_LOCKTIME")
        end
        -- Compare script locktime against transaction locktime.
        -- interpreter.cpp:555-556: CheckLockTime(nLockTime) → SCRIPT_ERR_UNSATISFIED_LOCKTIME
        if checker.check_locktime then
          if not checker.check_locktime(locktime) then
            error("UNSATISFIED_LOCKTIME")
          end
        end
        -- Stack is left unchanged: stacktop(-1) is not popped by CLTV.
      else
        -- When CLTV is not active, it acts as NOP2
        if flags.verify_discourage_upgradable_nops then
          error("DISCOURAGE_UPGRADABLE_NOPS")
        end
      end
    elseif opcode == M.OP.OP_CHECKSEQUENCEVERIFY then
      if flags.verify_checksequenceverify then
        -- interpreter.cpp:568-569: SCRIPT_ERR_INVALID_STACK_OPERATION.
        -- Keep assert(#stack > 0) form: W132 G20 greps it.
        assert(#stack > 0, "INVALID_STACK_OPERATION")
        -- Read top of stack WITHOUT consuming it (Core uses stacktop(-1),
        -- interpreter.cpp:574). The original element must be left byte-for-byte
        -- intact — popping + re-pushing the minimal re-encoding mutates it
        -- (e.g. "\x05\x00" would become "\x05") and diverges from Core.
        local sequence = M.script_num_decode(peek(), 5, flags and flags.verify_minimaldata)
        -- If the disable flag is set, treat as NOP
        if sequence >= 0 then
          -- Check disable flag (bit 31) using bitwise AND for correctness with 5-byte numbers
          local disable_flag = (math.floor(sequence / 0x80000000) % 2 == 1)
          if not disable_flag then
            if checker.check_sequence then
              if not checker.check_sequence(sequence) then
                -- interpreter.cpp:589-590: SCRIPT_ERR_UNSATISFIED_LOCKTIME
                error("UNSATISFIED_LOCKTIME")
              end
            end
          end
        else
          -- interpreter.cpp:579-580: SCRIPT_ERR_NEGATIVE_LOCKTIME (CSV and CLTV
          -- share the same error; Core does not have a distinct "negative sequence").
          error("NEGATIVE_LOCKTIME")
        end
      else
        -- When CSV is not active, it acts as NOP3
        if flags.verify_discourage_upgradable_nops then
          error("DISCOURAGE_UPGRADABLE_NOPS")
        end
      end

    -- Taproot
    elseif opcode == M.OP.OP_CHECKSIGADD then
      -- Core interpreter.cpp:1086-1087: OP_CHECKSIGADD is only available
      -- in tapscript. Legacy (BASE) and witness-v0 scripts must return
      -- BAD_OPCODE, before any stack manipulation, matching Core's ordering.
      if not flags.is_tapscript then
        return nil, "BAD_OPCODE"
      end
      -- BIP342 / Core interpreter.cpp:1089:
      --   stack layout (bottom -> top): sig, num, pubkey
      --   Result: push (num + (success ? 1 : 0)) back, popping all three.
      --
      -- Pop ORDER from the stack top therefore is:
      --   1. pubkey  (top of stack, stacktop(-1))
      --   2. num     (stacktop(-2)) — read as CScriptNum
      --   3. sig     (stacktop(-3))
      --
      -- Pre-fix this code popped pubkey, then sig, then `n` — i.e. the
      -- second and third pops were swapped. That handed the 64-byte
      -- Schnorr sig to pop_num(), which asserted "script number too long"
      -- and wedged mainnet block 944,188 (deterministic; tx contains an
      -- OP_CHECKSIGADD-style multisig under tapscript).
      -- See project_lunarblock_wedge_2026_04_28.
      local pubkey = pop()
      local n = pop_num()
      local sig = pop()
      -- BIP-342 OP_CHECKSIGADD must mirror Core's EvalChecksigTapscript
      -- (interpreter.cpp:347-385) exactly. Pre-fix this site lacked the
      -- empty-pubkey, unknown-pubkey-type, and discouraged-pubkey-type
      -- gates — three latent consensus splits:
      --   1. (sig empty, pubkey empty) Core rejects TAPSCRIPT_EMPTY_PUBKEY
      --      unconditionally; lunarblock pushed `n` (accept) → SPLIT.
      --   2. (sig non-empty, pubkey size NOT in {0, 32}) Core treats as
      --      success=true for forward-softfork compatibility; lunarblock
      --      called check_sig (libsecp256k1 rejects non-32-byte xonly)
      --      then `error()`d → SPLIT.
      --   3. (sig empty, pubkey size NOT in {0, 32}) Core treats as
      --      success=false (no error); lunarblock matches by coincidence
      --      (empty sig falls through to push_num(n)) but no longer relies
      --      on it.
      -- Step 1: success = !sig.empty().
      local success = #sig > 0
      -- Step 2: if success, decrement weight (gated on init).
      if success and flags.validation_weight_init then
        flags.validation_weight_left =
          flags.validation_weight_left - VALIDATION_WEIGHT_PER_SIGOP_PASSED
        if flags.validation_weight_left < 0 then
          return nil, "TAPSCRIPT_VALIDATION_WEIGHT"
        end
      end
      -- Step 3: empty pubkey is a hard reject regardless of success.
      if #pubkey == 0 then
        return nil, "TAPSCRIPT_EMPTY_PUBKEY"
      end
      -- Step 4: 32-byte pubkey → run Schnorr verify (only if success).
      if #pubkey == 32 then
        if success and checker.check_sig then
          if not checker.check_sig(sig, pubkey) then
            return nil, "SIG_SCHNORR"
          end
        end
      else
        -- Step 5: unknown pubkey size (forward soft-fork reservation).
        -- Core: SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE makes this
        -- a policy reject; absent the flag it succeeds (success unchanged).
        if flags.verify_discourage_upgradable_pubkeytype then
          return nil, "DISCOURAGE_UPGRADABLE_PUBKEYTYPE"
        end
        -- Otherwise: success stays as-is. Per Core comment "the new code
        -- should not do anything but failing the script execution. To
        -- avoid consensus bugs, it should not modify any existing values
        -- (including `success`)" (interpreter.cpp:375-378).
      end
      -- Step 6: push num + (success ? 1 : 0).
      if success then
        push_num(n + 1)
      else
        push_num(n)
      end

    -- Unknown NOPs (0xb0, 0xb3-0xb9): treat as NOP for softfork compatibility
    elseif opcode == M.OP.OP_NOP1 or
           (opcode >= 0xb3 and opcode <= 0xb9) then
      -- DISCOURAGE_UPGRADABLE_NOPS: error on unused NOPs when flag is set
      if flags.verify_discourage_upgradable_nops then
        error("DISCOURAGE_UPGRADABLE_NOPS")
      end

    else
      -- interpreter.cpp:1217-1218 default: SCRIPT_ERR_BAD_OPCODE
      error("BAD_OPCODE")
    end

    -- STACK_SIZE: stack + altstack must not exceed 1000 after each operation
    if (#stack + #altstack) > MAX_STACK_SIZE then
      return nil, "STACK_SIZE"
    end

    i = i + 1
    ::continue::
  end

  -- interpreter.cpp:1235-1236: leftover vfExec → SCRIPT_ERR_UNBALANCED_CONDITIONAL
  if cond_size ~= 0 then
    error("UNBALANCED_CONDITIONAL")
  end

  return stack
end

--- Execute a witness script with cleanstack enforcement.
-- BIP141: Witness scripts implicitly require cleanstack behavior.
-- After execution, the stack must have exactly 1 element and it must be true.
-- This function is NOT flag-gated - cleanstack is always enforced for witness.
-- @param script_bytes string: The witness script to execute
-- @param stack table: Initial stack (witness items)
-- @param flags table: Verification flags
-- @param checker table: Signature checker
-- @return boolean: true if script succeeds and cleanstack is satisfied
-- @return string|nil: Error message on failure
function M.execute_witness_script(script_bytes, stack, flags, checker)
  -- BIP-342: tapscript OP_SUCCESS pre-scan. Per Core
  -- script/interpreter.cpp:1836-1856 ExecuteWitnessScript, when
  -- sigversion is TAPSCRIPT we walk the script with GetOp, and if any
  -- IsOpSuccess opcode is encountered we return success immediately —
  -- this overrides everything (disabled-opcode error()s, stack-element
  -- size limits, MAX_OPS, all of it). If GetOp fails BEFORE we hit an
  -- OP_SUCCESS, that's BAD_OPCODE.
  --
  -- Concretely: any tapscript starting with OP_RESERVED (0x50),
  -- OP_VER (0x62), OP_CAT (0x7e), OP_SUBSTR (0x7f), ..., OP_RSHIFT (0x99),
  -- or 0xbb..0xfe MUST be accepted by lunarblock just as Core would.
  -- Pre-fix lunarblock would error() on disabled opcodes (OP_CAT etc.)
  -- and consensus-split from Core the moment any future soft fork
  -- assigned semantics to one of those bytes.
  if flags and flags.is_tapscript then
    local pos = 1
    local len = #script_bytes
    while pos <= len do
      local opcode = script_bytes:byte(pos)
      pos = pos + 1
      if opcode >= 0x01 and opcode <= 0x4b then
        -- direct push: skip payload
        if pos + opcode - 1 > len then
          return nil, "BAD_OPCODE"
        end
        pos = pos + opcode
      elseif opcode == 0x4c then
        -- OP_PUSHDATA1
        if pos > len then return nil, "BAD_OPCODE" end
        local n = script_bytes:byte(pos)
        pos = pos + 1
        if pos + n - 1 > len then return nil, "BAD_OPCODE" end
        pos = pos + n
      elseif opcode == 0x4d then
        -- OP_PUSHDATA2
        if pos + 1 > len then return nil, "BAD_OPCODE" end
        local n = script_bytes:byte(pos) + script_bytes:byte(pos + 1) * 256
        pos = pos + 2
        if pos + n - 1 > len then return nil, "BAD_OPCODE" end
        pos = pos + n
      elseif opcode == 0x4e then
        -- OP_PUSHDATA4
        if pos + 3 > len then return nil, "BAD_OPCODE" end
        local b1, b2, b3, b4 = script_bytes:byte(pos, pos + 3)
        local n = b1 + b2 * 256 + b3 * 65536 + b4 * 16777216
        pos = pos + 4
        if pos + n - 1 > len then return nil, "BAD_OPCODE" end
        pos = pos + n
      elseif M.is_op_success(opcode) then
        -- Per Core: SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS triggers
        -- DISCOURAGE_OP_SUCCESS (mempool/standardness only). Otherwise
        -- short-circuit success — this overrides every other check.
        if flags.verify_discourage_op_success then
          return nil, "DISCOURAGE_OP_SUCCESS"
        end
        return true
      end
      -- non-push, non-OP_SUCCESS opcode: continue scanning
    end

    -- TAPSCRIPT-only initial stack-size cap (Core interpreter.cpp:1855).
    -- This runs AFTER OP_SUCCESS pre-scan (so OP_SUCCESS shortcut overrides
    -- it) but BEFORE per-element PUSH_SIZE and EvalScript. Pre-fix the
    -- runtime in-loop `(#stack + #altstack) > MAX_STACK_SIZE` check could
    -- not catch an oversize initial witness stack that immediately pops:
    -- e.g. 1500 stack items, first op is OP_DROP; lunarblock would let it
    -- through, Core rejects STACK_SIZE on entry.
    if #stack > MAX_STACK_SIZE then
      return nil, "STACK_SIZE"
    end
  end

  -- Per-element initial cap: every witness stack item is constrained to
  -- MAX_SCRIPT_ELEMENT_SIZE (520 bytes), in BOTH WITNESS_V0 and TAPSCRIPT
  -- (Core interpreter.cpp:1858-1861, outside the SigVersion::TAPSCRIPT
  -- block, so it applies to every witness execution). Pre-fix lunarblock
  -- only enforced this at runtime push() time; a witness stack item that
  -- was never pushed-then-popped (e.g. a witness-only check that never
  -- touched the value) bypassed the check.
  for idx = 1, #stack do
    if #stack[idx] > MAX_SCRIPT_ELEMENT_SIZE then
      return nil, "PUSH_SIZE"
    end
  end

  -- Execute the script
  local result, err = M.execute_script(script_bytes, stack, flags, checker)
  if not result then
    return nil, err
  end

  -- BIP141: Witness scripts implicitly require cleanstack
  -- Check that stack has exactly 1 element (CLEANSTACK)
  if #result ~= 1 then
    return nil, "CLEANSTACK"
  end

  -- Check that the single element is true (not empty, not false/negative-zero)
  if not M.cast_to_bool(result[1]) then
    return nil, "EVAL_FALSE"
  end

  return true
end

--- Verify a witness program (BIP141).
-- @param witness table: Witness stack (list of byte strings)
-- @param witness_version number: Witness version (0-16)
-- @param witness_program string: Witness program data
-- @param flags table: Verification flags
-- @param checker table: Signature checker
-- @param is_p2sh boolean|nil: true if this witness program was discovered
--   inside a P2SH redeem script (P2SH-P2WPKH / P2SH-P2WSH). BIP-341 forbids
--   P2SH-wrapped Taproot — Core (interpreter.cpp:1947) only activates the
--   v1+32 Taproot branch when `!is_p2sh`. Pre-fix lunarblock omitted the
--   guard and would activate Taproot rules on a P2SH redeem script of
--   shape `OP_1 <32-byte-prog>`, which Core treats as the catch-all
--   forward-soft-fork branch (anyone-can-spend / DISCOURAGE optional).
-- @return boolean: true if valid
-- @return string|nil: Error message on failure
function M.verify_witness_program(witness, witness_version, witness_program, flags, checker, is_p2sh)
  if witness_version == 0 then
    if #witness_program == 20 then
      -- P2WPKH: witness = [sig, pubkey]
      if #witness ~= 2 then
        return nil, "WITNESS_PROGRAM_MISMATCH"
      end

      -- Verify: HASH160(pubkey) == witness_program
      local pubkey_hash = crypto.hash160(witness[2])
      if pubkey_hash ~= witness_program then
        return nil, "WITNESS_PROGRAM_MISMATCH"
      end

      -- Build synthetic P2PKH script and execute with witness stack
      local script_code = M.make_p2pkh_script(witness_program)
      local wit_stack = {}
      for i, v in ipairs(witness) do wit_stack[i] = v end

      -- Set witness v0 flags for the execution
      local wit_flags = {}
      for k, v in pairs(flags) do wit_flags[k] = v end
      wit_flags.is_witness_v0 = true

      -- Update checker to use segwit sighash
      if checker and checker.set_segwit then
        checker.set_segwit(true, witness_program, nil)
      end

      return M.execute_witness_script(script_code, wit_stack, wit_flags, checker)

    elseif #witness_program == 32 then
      -- P2WSH: witness = [item1, item2, ..., witness_script]
      if #witness == 0 then
        return nil, "WITNESS_PROGRAM_EMPTY"
      end

      -- Last witness item is the witness script
      local witness_script = witness[#witness]

      -- Verify: SHA256(witness_script) == witness_program
      local script_hash = crypto.sha256(witness_script)
      if script_hash ~= witness_program then
        return nil, "WITNESS_PROGRAM_MISMATCH"
      end

      -- Build stack from witness items (excluding the script)
      local wit_stack = {}
      for i = 1, #witness - 1 do
        wit_stack[i] = witness[i]
      end

      -- Set witness v0 flags
      local wit_flags = {}
      for k, v in pairs(flags) do wit_flags[k] = v end
      wit_flags.is_witness_v0 = true

      -- Update checker to use segwit sighash with witness script
      if checker and checker.set_segwit then
        checker.set_segwit(true, nil, witness_script)
      end

      -- BIP141: witness script size limit (10,000 bytes)
      if #witness_script > 10000 then
        return nil, "SCRIPT_SIZE"
      end

      return M.execute_witness_script(witness_script, wit_stack, wit_flags, checker)

    else
      return nil, "WITNESS_PROGRAM_WRONG_LENGTH"
    end
  elseif witness_version == 1 and #witness_program == 32 and flags.verify_taproot
         and not is_p2sh then
    -- BIP341/342: Taproot (witness v1, 32-byte program). Disabled for
    -- P2SH-wrapped paths per Core interpreter.cpp:1947 (`!is_p2sh`).
    -- (Other v1 program lengths fall through to the catch-all per BIP141 forward
    -- soft-fork compatibility; P2A is matched explicitly below.)

    if #witness == 0 then
      return nil, "WITNESS_PROGRAM_WITNESS_EMPTY"
    end

    local stack_end = #witness

    -- BIP341: If witness has >= 2 elements and last element starts with 0x50, it's an annex
    if #witness >= 2 and #witness[#witness] > 0 and witness[#witness]:byte(1) == 0x50 then
      stack_end = stack_end - 1
    end

    if stack_end >= 2 then
      -- Script-path spending
      local control_block = witness[stack_end]
      local tap_script = witness[stack_end - 1]

      -- BIP-341: control block must be 33 + 32*m bytes for m in [0, 128].
      -- Core (interpreter.h:243-246, interpreter.cpp:1970): rejects any
      -- size < TAPROOT_CONTROL_BASE_SIZE (33), > TAPROOT_CONTROL_MAX_SIZE
      -- (33 + 32*128 = 4129), or not aligned to the 32-byte node stride.
      -- Pre-fix the upper bound was missing; a 4129+ byte control block
      -- with a valid (33 + 32*m % 32 == 0) shape would have been accepted
      -- by lunarblock and rejected by Core.
      if #control_block < 33 or #control_block > 4129
         or (#control_block - 33) % 32 ~= 0 then
        return nil, "TAPROOT_WRONG_CONTROL_SIZE"
      end

      local leaf_version = bit.band(control_block:byte(1), 0xfe)
      local output_key_parity = bit.band(control_block:byte(1), 0x01)
      local internal_key = control_block:sub(2, 33)

      -- Compute tapleaf hash
      local tapleaf_data = string.char(leaf_version) .. crypto.compact_size(#tap_script) .. tap_script
      local current = crypto.tagged_hash("TapLeaf", tapleaf_data)

      -- Walk the Merkle path
      local path_len = (#control_block - 33) / 32
      for p = 0, path_len - 1 do
        local sibling = control_block:sub(34 + p * 32, 65 + p * 32)
        if current < sibling then
          current = crypto.tagged_hash("TapBranch", current .. sibling)
        else
          current = crypto.tagged_hash("TapBranch", sibling .. current)
        end
      end

      -- Compute tweaked output key and verify
      local tweak = crypto.tagged_hash("TapTweak", internal_key .. current)
      local computed_output_key, computed_parity = crypto.tweak_pubkey(internal_key, tweak)
      if not computed_output_key then
        return nil, "TAPROOT_TWEAK_FAILED"
      end

      if computed_output_key ~= witness_program then
        return nil, "WITNESS_PROGRAM_MISMATCH"
      end

      if computed_parity ~= output_key_parity then
        return nil, "WITNESS_PROGRAM_MISMATCH"
      end

      if leaf_version == 0xc0 then
        local tap_stack = {}
        for i = 1, stack_end - 2 do
          tap_stack[i] = witness[i]
        end

        local tap_flags = {}
        for k, v in pairs(flags) do tap_flags[k] = v end
        tap_flags.is_tapscript = true

        -- BIP-342 validation-weight budget (interpreter.cpp:1981):
        --   m_validation_weight_left = GetSerializeSize(witness.stack)
        --                              + VALIDATION_WEIGHT_OFFSET (50)
        -- `witness` here is the ORIGINAL pre-pop stack (annex INCLUDED,
        -- control block + script INCLUDED, args INCLUDED), matching
        -- what Core passes to ::GetSerializeSize(witness.stack).
        tap_flags.validation_weight_left = M.serialized_witness_stack_size(witness) + 50
        tap_flags.validation_weight_init = true

        return M.execute_witness_script(tap_script, tap_stack, tap_flags, checker)
      else
        if flags.verify_discourage_upgradable_taproot_version then
          return nil, "DISCOURAGE_UPGRADABLE_TAPROOT_VERSION"
        end
        return true
      end

    else
      -- BIP-341 key-path spend: witness must be a single Schnorr signature.
      -- (Annex, if present, was already detected and stack_end decremented.)
      if stack_end ~= 1 then
        return nil, "TAPROOT_INVALID_KEYPATH_WITNESS"
      end
      local sig = witness[1]
      local annex = nil
      if #witness >= 2 and #witness[#witness] > 0
         and witness[#witness]:byte(1) == 0x50 then
        annex = witness[#witness]
      end
      if not (checker and checker.check_schnorr_keypath) then
        -- Fail-closed: previously this returned true, silently accepting
        -- any witness. If the checker can't verify Schnorr, we can't
        -- claim the signature is valid.
        return nil, "TAPROOT_KEYPATH_NO_CHECKER"
      end
      if not checker.check_schnorr_keypath(witness_program, sig, annex) then
        return nil, "TAPROOT_KEYPATH_VERIFY_FAILED"
      end
      return true
    end

  elseif witness_version == 1
         and #witness_program == 2
         and witness_program:byte(1) == 0x4e
         and witness_program:byte(2) == 0x73 then
    -- BIP-444 Pay-to-Anchor (P2A): OP_1 <0x4e73>. Always spendable; the relay
    -- DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM flag does NOT apply (Core
    -- script/interpreter.cpp:1990 returns true unconditionally for P2A).
    return true
  elseif flags.verify_discourage_upgradable_witness then
    -- Unknown witness version with DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM flag
    return nil, "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM"
  else
    -- Unknown witness version/length: anyone-can-spend (future soft fork)
    return true
  end
end

-- Verify script execution (scriptSig + scriptPubKey)
function M.verify_script(script_sig, script_pubkey, flags, checker)
  flags = flags or {}

  -- SIG_PUSHONLY: scriptSig must contain only push operations
  if flags.verify_sigpushonly and not M.is_push_only(script_sig) then
    return nil, "SIG_PUSHONLY"
  end

  -- Execute scriptSig to get initial stack
  local stack, err = M.execute_script(script_sig, {}, flags, checker)
  if not stack then
    return nil, err
  end

  -- Save a copy of the stack for P2SH
  local stack_copy = {}
  for i, v in ipairs(stack) do
    stack_copy[i] = v
  end

  -- Execute scriptPubKey with the resulting stack
  stack, err = M.execute_script(script_pubkey, stack, flags, checker)
  if not stack then
    return nil, err
  end

  -- Check result
  if #stack == 0 then
    return false
  end
  if not M.cast_to_bool(stack[#stack]) then
    return false
  end

  -- P2SH handling
  local did_p2sh = false
  if flags.verify_p2sh then
    local script_type = M.classify_script(script_pubkey)
    if script_type == "p2sh" then
      did_p2sh = true
      -- BIP16: scriptSig must be push-only for P2SH (consensus rule, unconditional)
      if not M.is_push_only(script_sig) then
        return nil, "SIG_PUSHONLY"
      end

      -- The top element of stack_copy is the serialized redeem script
      if #stack_copy == 0 then
        return false
      end
      local redeem_script = stack_copy[#stack_copy]

      -- Remove the redeem script from stack_copy to get remaining items
      table.remove(stack_copy)

      -- Execute the redeem script.
      -- For P2SH, the sighash must be computed against the redeem script (not the P2SH
      -- scriptPubKey). Set flags.script_code so the checker uses the redeem script.
      local saved_script_code = flags.script_code
      flags.script_code = redeem_script
      local redeem_stack, redeem_err = M.execute_script(redeem_script, stack_copy, flags, checker)
      flags.script_code = saved_script_code
      if not redeem_stack then
        return nil, redeem_err
      end

      if #redeem_stack == 0 then
        return false
      end
      if not M.cast_to_bool(redeem_stack[#redeem_stack]) then
        return false
      end

      -- CLEANSTACK for P2SH: defer if this is a P2SH-wrapped witness program
      local is_p2sh_witness = false
      if flags.verify_witness then
        local wv, _ = M.is_witness_program(redeem_script)
        if wv then is_p2sh_witness = true end
      end
      if flags.verify_cleanstack and not is_p2sh_witness then
        if #redeem_stack ~= 1 then
          return nil, "CLEANSTACK"
        end
      end
    end
  end

  -- Whether a witness program was actually executed (native or P2SH-wrapped).
  -- Core (VerifyScript, interpreter.cpp:2045-2047 / 2090-2092) does
  -- `stack.resize(1)` right after a SUCCESSFUL VerifyWitnessProgram — "Bypass
  -- the cleanstack check ... the actual stack is obviously not clean for
  -- witness programs". We mirror that by skipping the legacy CLEANSTACK
  -- size==1 guard on the main stack whenever a witness program ran (the
  -- witness program's own ExecuteWitnessProgram already enforced its
  -- single-element / clean-stack requirement). Without this, a native
  -- witness spend (e.g. P2WPKH scriptPubKey `OP_0 <20-byte>`) leaves 2
  -- elements on the main stack and the size==1 guard false-rejects.
  local did_witness = false

  -- Witness handling (BIP141)
  if flags.verify_witness then
    local witness_version, witness_program
    local had_witness = false

    -- Check if scriptPubKey is a native witness program
    witness_version, witness_program = M.is_witness_program(script_pubkey)

    if witness_version then
      had_witness = true
      did_witness = true
      -- Native witness: scriptSig must be empty
      if #script_sig > 0 then
        return nil, "WITNESS_MALLEATED"
      end

      -- Get witness data from checker
      local witness = (checker and checker.get_witness and checker.get_witness()) or {}

      -- Native witness: is_p2sh=false. Taproot (v1+32) IS permitted here.
      local ok, werr = M.verify_witness_program(witness, witness_version, witness_program, flags, checker, false)
      if not ok then
        return nil, werr
      end

    elseif did_p2sh then
      -- Check if P2SH redeem script is a witness program (P2SH-P2WPKH / P2SH-P2WSH)
      -- We need the original redeem script. Re-extract from original scriptSig stack.
      local sig_stack_copy = {}
      do
        local tmp, _ = M.execute_script(script_sig, {}, flags, checker)
        if tmp then
          for i, v in ipairs(tmp) do sig_stack_copy[i] = v end
        end
      end
      local p2sh_redeem = sig_stack_copy[#sig_stack_copy]

      if p2sh_redeem then
        witness_version, witness_program = M.is_witness_program(p2sh_redeem)
        if witness_version then
          had_witness = true
          did_witness = true

          -- P2SH-wrapped witness: scriptSig must be BYTE-FOR-BYTE equal to the
          -- minimal canonical push of the redeemScript bytes.
          -- Core interpreter.cpp:2082-2085:
          --   if (scriptSig != CScript() << std::vector<unsigned char>(pubKey2.begin(), pubKey2.end()))
          --       return set_error(serror, SCRIPT_ERR_WITNESS_MALLEATED_P2SH);
          --
          -- A stack-size check (#sig_stack_copy ~= 1) is INSUFFICIENT: a
          -- non-minimal push (e.g. OP_PUSHDATA1 for a 22-byte redeemScript) is
          -- push-only and evaluates identically on the stack but its byte
          -- encoding differs from the minimal direct push (0x16 <W>).
          -- MINIMALDATA is policy-only (not in GetBlockScriptFlags), so the
          -- byte-exact malleation check is the only consensus guard.
          local canonical_sig = serialize_push_bytes(p2sh_redeem)
          if script_sig ~= canonical_sig then
            return nil, "WITNESS_MALLEATED_P2SH"
          end

          -- Get witness data from checker
          local witness = (checker and checker.get_witness and checker.get_witness()) or {}

          -- P2SH-wrapped witness: is_p2sh=true. Taproot is forbidden here
          -- (BIP-341 / interpreter.cpp:1947) and falls through to the
          -- forward-soft-fork catch-all (anyone-can-spend) inside
          -- verify_witness_program.
          local ok, werr = M.verify_witness_program(witness, witness_version, witness_program, flags, checker, true)
          if not ok then
            return nil, werr
          end
        end
      end
    end

    -- BIP141: If WITNESS flag is set and no witness program was found,
    -- the witness must be empty (null witness)
    if not had_witness then
      local witness = (checker and checker.get_witness and checker.get_witness()) or {}
      if #witness > 0 then
        return nil, "WITNESS_UNEXPECTED"
      end
    end
  end

  -- CLEANSTACK for non-P2SH non-witness: check main stack.
  -- Skip when a witness program ran: Core does stack.resize(1) after a
  -- successful VerifyWitnessProgram (interpreter.cpp:2047/2092) so the
  -- size==1 guard is satisfied for witness spends. did_p2sh already covers
  -- the P2SH(-wrapped-witness) case; did_witness covers native witness.
  if flags.verify_cleanstack and not did_p2sh and not did_witness then
    if #stack ~= 1 then
      return nil, "CLEANSTACK"
    end
  end

  return true
end

--- Execute a tapscript (BIP342) with witness data.
-- Tapscript is executed with the tapscript-specific rules:
-- - OP_CHECKSIG/OP_CHECKSIGVERIFY use Schnorr signatures (BIP340)
-- - OP_CHECKMULTISIG/OP_CHECKMULTISIGVERIFY are disabled
-- - OP_CHECKSIGADD is enabled
-- - MINIMALIF is a consensus rule (not just policy)
-- - SUCCESS opcodes (0x50, 0x62, 0x7e-0x81, 0x83-0x86, 0x95-0x99) cause immediate success
-- @param tapscript_bytes string: The tapscript to execute
-- @param witness_stack table: Array of witness stack items (excluding script and control block)
-- @param checker table: Signature checker with check_sig method for Schnorr verification
-- @param validation_weight_left number|nil: Initial BIP-342 validation-weight
--   budget (Core: GetSerializeSize(full_witness.stack) + VALIDATION_WEIGHT_OFFSET).
--   When nil, the budget gate is NOT seeded — callers that fail to pass
--   this would silently bypass per-sigop deduction. Native P2TR script-path
--   spends in utxo.lua MUST pass this; legacy/test entry points may omit it.
-- @return boolean: true if script succeeds
-- @return string|nil: Error message on failure
function M.verify_tapscript(tapscript_bytes, witness_stack, checker, validation_weight_left)
  -- BIP342: Max script size is not enforced for tapscript (no 10,000 byte limit)
  -- but we still enforce individual stack element size (520 bytes)

  -- Copy witness stack
  local stack = {}
  for i = 1, #witness_stack do
    stack[i] = witness_stack[i]
  end

  local tapscript_flags = {
    is_tapscript = true,
    verify_nullfail = true,
    verify_checklocktimeverify = true,
    verify_checksequenceverify = true,
  }

  -- BIP-342 validation-weight budget seeding. The OTHER tapscript code path
  -- (verify_witness_program at script.lua:1735) seeds this from the full
  -- witness stack. Native P2TR (utxo.lua:2203) calls this 3-arg form which,
  -- pre-fix, NEVER seeded the budget — meaning the per-sigop deduction in
  -- OP_CHECKSIG / CHECKSIGVERIFY / CHECKSIGADD (gated on
  -- flags.validation_weight_init) was a no-op. An adversarial tapscript
  -- with N CHECKSIGs s.t. 50*N > witness_size + 50 would be REJECTED by
  -- Core (TAPSCRIPT_VALIDATION_WEIGHT) but ACCEPTED by lunarblock — a
  -- deterministic consensus split.
  if validation_weight_left then
    tapscript_flags.validation_weight_init = true
    tapscript_flags.validation_weight_left = validation_weight_left
  end

  -- Execute the tapscript using the existing engine with tapscript flags
  return M.execute_witness_script(tapscript_bytes, stack, tapscript_flags, checker)
end

return M
