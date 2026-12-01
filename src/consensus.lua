local bit = require("bit")
local M = {}

--------------------------------------------------------------------------------
-- Fundamental Constants
--------------------------------------------------------------------------------

M.COIN = 100000000                   -- 1 BTC = 100,000,000 satoshis
M.MAX_MONEY = 2100000000000000       -- 21 million BTC in satoshis
M.MAX_BLOCK_WEIGHT = 4000000         -- 4M weight units (BIP141)
M.MAX_BLOCK_SIZE = 1000000           -- Legacy 1MB limit (pre-segwit)
M.MAX_BLOCK_SIGOPS_COST = 80000      -- Max sigops cost per block
M.WITNESS_SCALE_FACTOR = 4           -- SegWit discount factor
M.MAX_BLOCK_SERIALIZED_SIZE = 4000000
M.COINBASE_MATURITY = 100            -- Blocks before coinbase spendable
M.MAX_SCRIPT_SIZE = 10000
M.MAX_SCRIPT_ELEMENT_SIZE = 520
M.MAX_OPS_PER_SCRIPT = 201
M.MAX_PUBKEYS_PER_MULTISIG = 20
M.MAX_STACK_SIZE = 1000
-- MIN_TRANSACTION_WEIGHT / MIN_SERIALIZABLE_TRANSACTION_WEIGHT
-- Bitcoin Core consensus/consensus.h:23-24.
-- These are NOT validation gates in CheckTransaction; they serve as upper-bound
-- estimates for the number of transactions that can fit in a block (used in
-- merkle block and compact block DoS guards, e.g. merkleblock.cpp:159).
-- Reference: bitcoin-core/src/consensus/consensus.h lines 23-24.
M.MIN_TRANSACTION_WEIGHT = 240         -- WITNESS_SCALE_FACTOR * 60
M.MIN_SERIALIZABLE_TRANSACTION_WEIGHT = 40  -- WITNESS_SCALE_FACTOR * 10
M.MAX_TX_IN_SEQUENCE_NO = 0xFFFFFFFF
M.LOCKTIME_THRESHOLD = 500000000     -- Block height vs unix time threshold

-- Maximum amount of time a block timestamp may exceed the current wall-clock
-- time before the block is rejected.  Also used as TIMESTAMP_WINDOW.
-- Bitcoin Core chain.h:29.
M.MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60   -- 7200 seconds

-- Maximum amount of time that the first block of a difficulty adjustment
-- period is allowed to be *earlier* than the last block of the preceding
-- period (BIP94 / testnet4 only).
-- Bitcoin Core consensus/consensus.h:35.
M.MAX_TIMEWARP = 600   -- 600 seconds

--------------------------------------------------------------------------------
-- Block Reward Schedule
--------------------------------------------------------------------------------

M.INITIAL_BLOCK_REWARD = 5000000000  -- 50 BTC
M.HALVING_INTERVAL = 210000

-- @param height number: block height
-- @param halving_interval number|nil: subsidy halving interval. Defaults to
--   M.HALVING_INTERVAL (210000) so every existing caller (mainnet/testnet,
--   which all use 210000) is UNCHANGED. Bitcoin Core's GetBlockSubsidy
--   (validation.cpp:1832) reads consensusParams.nSubsidyHalvingInterval, which
--   is 210000 for mainnet/testnet3/testnet4/signet but **150 for regtest**
--   (kernel/chainparams.cpp:535). Hardcoding 210000 made every regtest block
--   below height 210000 over-pay-tolerant: a coinbase claiming up to the
--   un-halved 50 BTC was ACCEPTED where Core (150-block interval) rejects it as
--   bad-cb-amount. Callers that know the network (connect_block's coinbase cap)
--   pass network.subsidy_halving_interval; height-only callers keep 210000.
function M.get_block_subsidy(height, halving_interval)
  local interval = halving_interval or M.HALVING_INTERVAL
  local halvings = math.floor(height / interval)
  if halvings >= 64 then return 0 end
  local subsidy = M.INITIAL_BLOCK_REWARD
  for _ = 1, halvings do
    subsidy = math.floor(subsidy / 2)
  end
  return subsidy
end

--------------------------------------------------------------------------------
-- Difficulty Adjustment
--------------------------------------------------------------------------------

M.DIFFICULTY_ADJUSTMENT_INTERVAL = 2016
M.TARGET_TIMESPAN = 14 * 24 * 60 * 60   -- 1,209,600 seconds (2 weeks)
M.TARGET_SPACING = 10 * 60              -- 600 seconds
M.MIN_TIMESPAN = math.floor(M.TARGET_TIMESPAN / 4)  -- 302,400
M.MAX_TIMESPAN = M.TARGET_TIMESPAN * 4  -- 4,838,400

--- Convert compact "bits" to a 32-byte big-endian target.
-- Format: exponent = bits >> 24, mantissa = bits & 0x7FFFFF,
-- negative = bits & 0x800000. Target = mantissa * 2^(8*(exponent-3)).
-- @param bits number: compact difficulty representation
-- @return string: 32-byte big-endian target
function M.bits_to_target(bits)
  local exponent = bit.rshift(bits, 24)
  local mantissa = bit.band(bits, 0x007FFFFF)
  local negative = bit.band(bits, 0x00800000) ~= 0

  -- Target is mantissa * 2^(8*(exponent-3))
  -- This places the 3-byte mantissa at byte position (32 - exponent)

  if mantissa == 0 or exponent == 0 then
    return string.rep("\0", 32)
  end

  -- Handle overflow: if exponent > 34, result would exceed 32 bytes
  if exponent > 34 then
    return string.rep("\0", 32)
  end

  -- Build the target as a 32-byte big-endian number
  local target = {}
  for i = 1, 32 do
    target[i] = 0
  end

  -- Position the mantissa bytes (big-endian: high byte first)
  -- Mantissa occupies 3 bytes, placed starting at position (32 - exponent)
  local start_pos = 32 - exponent + 1  -- 1-indexed position in target array

  -- Extract mantissa bytes (big-endian)
  local m1 = bit.band(bit.rshift(mantissa, 16), 0xFF)  -- high byte
  local m2 = bit.band(bit.rshift(mantissa, 8), 0xFF)   -- middle byte
  local m3 = bit.band(mantissa, 0xFF)                  -- low byte

  if start_pos >= 1 and start_pos <= 32 then
    target[start_pos] = m1
  end
  if start_pos + 1 >= 1 and start_pos + 1 <= 32 then
    target[start_pos + 1] = m2
  end
  if start_pos + 2 >= 1 and start_pos + 2 <= 32 then
    target[start_pos + 2] = m3
  end

  -- Handle negative flag (rarely used in practice)
  if negative and mantissa ~= 0 then
    -- Negate the target (two's complement) - not typically used in Bitcoin
    -- For safety, just return zero target for negative
    return string.rep("\0", 32)
  end

  -- Convert to string
  local result = {}
  for i = 1, 32 do
    result[i] = string.char(target[i])
  end
  return table.concat(result)
end

--- Convert 32-byte big-endian target to compact "bits" format.
-- @param target string: 32-byte big-endian target
-- @return number: compact difficulty bits
function M.target_to_bits(target)
  assert(#target == 32, "target must be 32 bytes")

  -- Find the first non-zero byte (big-endian, so leftmost significant byte)
  local first_nonzero = 0
  for i = 1, 32 do
    if target:byte(i) ~= 0 then
      first_nonzero = i
      break
    end
  end

  if first_nonzero == 0 then
    return 0  -- zero target
  end

  -- Exponent is 32 - position of first nonzero byte + 1
  local exponent = 32 - first_nonzero + 1

  -- Extract up to 3 bytes for mantissa
  local b1 = target:byte(first_nonzero) or 0
  local b2 = target:byte(first_nonzero + 1) or 0
  local b3 = target:byte(first_nonzero + 2) or 0

  local mantissa = bit.bor(bit.lshift(b1, 16), bit.lshift(b2, 8), b3)

  -- If high bit of mantissa is set, we need to adjust to avoid
  -- the mantissa being interpreted as negative
  if bit.band(mantissa, 0x00800000) ~= 0 then
    mantissa = bit.rshift(mantissa, 8)
    exponent = exponent + 1
  end

  -- Clamp exponent to valid range
  if exponent > 255 then
    exponent = 255
  end

  return bit.bor(bit.lshift(exponent, 24), mantissa)
end

--- Check if a block hash (little-endian) meets the target (big-endian).
-- @param block_hash_le string: 32-byte little-endian block hash
-- @param target_be string: 32-byte big-endian target
-- @return boolean: true if hash <= target
function M.hash_meets_target(block_hash_le, target_be)
  assert(#block_hash_le == 32, "block hash must be 32 bytes")
  assert(#target_be == 32, "target must be 32 bytes")

  -- Reverse block hash to big-endian for comparison
  local hash_be = block_hash_le:reverse()

  -- Compare byte by byte (big-endian comparison)
  for i = 1, 32 do
    local h = hash_be:byte(i)
    local t = target_be:byte(i)
    if h < t then return true end
    if h > t then return false end
  end
  return true  -- equal
end

--- Calculate the next difficulty target.
-- @param last_target_bits number: compact bits of previous target
-- @param actual_timespan number: actual time elapsed for previous 2016 blocks
-- @param first_block_bits number|nil: bits of first block in period (for BIP94)
-- @return number: new compact bits
function M.calculate_next_target(last_target_bits, actual_timespan, first_block_bits)
  -- Clamp timespan to [MIN_TIMESPAN, MAX_TIMESPAN]
  if actual_timespan < M.MIN_TIMESPAN then
    actual_timespan = M.MIN_TIMESPAN
  elseif actual_timespan > M.MAX_TIMESPAN then
    actual_timespan = M.MAX_TIMESPAN
  end

  -- For BIP94 (testnet4): use the first block's bits instead of last
  -- This prevents time-warp attacks by preserving real difficulty in the first block
  local bits_to_use = first_block_bits or last_target_bits

  -- Get current target as bytes
  local old_target = M.bits_to_target(bits_to_use)

  -- Multiply by actual_timespan using big-number arithmetic
  -- new_target = old_target * actual_timespan / TARGET_TIMESPAN
  local product = {}
  for i = 1, 36 do product[i] = 0 end  -- extra bytes for overflow

  -- Multiply: result in little-endian for easier arithmetic
  local old_le = {}
  for i = 1, 32 do
    old_le[i] = old_target:byte(33 - i)  -- reverse to little-endian
  end

  -- Multiply old_le by actual_timespan (scalar multiplication)
  local carry = 0
  for i = 1, 32 do
    local val = old_le[i] * actual_timespan + carry
    product[i] = bit.band(val, 0xFF)
    carry = math.floor(val / 256)
  end
  -- Handle remaining carry
  local idx = 33
  while carry > 0 and idx <= 36 do
    product[idx] = bit.band(carry, 0xFF)
    carry = math.floor(carry / 256)
    idx = idx + 1
  end

  -- Divide by TARGET_TIMESPAN
  local divisor = M.TARGET_TIMESPAN
  local remainder = 0
  for i = 36, 1, -1 do
    local dividend = remainder * 256 + product[i]
    product[i] = math.floor(dividend / divisor)
    remainder = dividend % divisor
  end

  -- Convert back to 32-byte big-endian
  local new_target = {}
  for i = 1, 32 do
    new_target[i] = string.char(product[33 - i])
  end
  local new_target_str = table.concat(new_target)

  return M.target_to_bits(new_target_str)
end

--- Check if a difficulty transition between two blocks is permitted.
-- Mirrors Bitcoin Core src/pow.cpp PermittedDifficultyTransition (lines 89-136).
-- Used by headers-first presync to detect spoofed/impossible difficulty claims
-- without having to know the exact expected target (which requires knowing
-- the first block of each period, unavailable during blind presync).
--
-- Rules:
--   1. Networks with pow_allow_min_difficulty (testnet, regtest): always true.
--   2. At a retarget boundary (height % 2016 == 0): new target must be within
--      [old_target * MIN_TIMESPAN / TARGET_TIMESPAN,
--       old_target * MAX_TIMESPAN / TARGET_TIMESPAN], clamped to pow_limit.
--   3. Not at a retarget boundary: bits must be identical to previous block.
--
-- @param network table: network configuration (needs pow_allow_min_difficulty,
--   pow_limit_bits, and difficulty adjustment constants)
-- @param height number: height of the block whose bits we are checking
-- @param old_bits number: compact bits from the immediately preceding block
-- @param new_bits number: compact bits claimed by the block at `height`
-- @return boolean: true if transition is permitted
function M.permitted_difficulty_transition(network, height, old_bits, new_bits)
  -- Rule 1: testnet/regtest with min-difficulty blocks — always permitted.
  -- Bitcoin Core: if (params.fPowAllowMinDifficultyBlocks) return true;
  if network.pow_allow_min_difficulty then
    return true
  end

  if height % M.DIFFICULTY_ADJUSTMENT_INTERVAL == 0 then
    -- Rule 2: retarget boundary — verify the new target is within the 4× window.
    -- Bitcoin Core computes largest and smallest permitted targets, rounds them
    -- through GetCompact/SetCompact (the same rounding that CalculateNextWorkRequired
    -- applies), then checks that observed_new_target ∈ [min_rounded, max_rounded].
    local smallest_timespan = math.floor(M.TARGET_TIMESPAN / 4)  -- MIN_TIMESPAN
    local largest_timespan  = M.TARGET_TIMESPAN * 4               -- MAX_TIMESPAN

    local pow_limit = M.bits_to_target(network.pow_limit_bits)

    -- Compute largest permitted difficulty target (easiest = slowest blocks).
    -- largest_difficulty_target = SetCompact(old_bits) * largest_timespan / TARGET_TIMESPAN
    local largest_target = M.scale_target_by_timespan(old_bits, largest_timespan)
    -- Clamp to pow_limit
    if M.compare_targets(largest_target, pow_limit) > 0 then
      largest_target = pow_limit
    end
    -- Round through GetCompact/SetCompact (same rounding as CalculateNextWorkRequired)
    local maximum_new_bits   = M.target_to_bits(largest_target)
    local maximum_new_target = M.bits_to_target(maximum_new_bits)

    -- Compute smallest permitted difficulty target (hardest = fastest blocks).
    local smallest_target = M.scale_target_by_timespan(old_bits, smallest_timespan)
    if M.compare_targets(smallest_target, pow_limit) > 0 then
      smallest_target = pow_limit
    end
    local minimum_new_bits   = M.target_to_bits(smallest_target)
    local minimum_new_target = M.bits_to_target(minimum_new_bits)

    local observed_target = M.bits_to_target(new_bits)

    -- maximum_new_target < observed_target → too easy, not permitted
    if M.compare_targets(maximum_new_target, observed_target) < 0 then
      return false
    end
    -- minimum_new_target > observed_target → too hard, not permitted
    if M.compare_targets(minimum_new_target, observed_target) > 0 then
      return false
    end
    return true
  else
    -- Rule 3: non-retarget block — bits must be unchanged.
    return old_bits == new_bits
  end
end

--- Scale a compact-bits target by a timespan scalar and return the 32-byte target.
-- Implements the multiply-then-divide arithmetic used by PermittedDifficultyTransition
-- and CalculateNextWorkRequired: result = SetCompact(bits) * timespan / TARGET_TIMESPAN.
-- Returns a 32-byte big-endian target string.
-- @param bits number: compact bits
-- @param timespan number: timespan multiplier (already clamped by caller)
-- @return string: 32-byte big-endian target
function M.scale_target_by_timespan(bits, timespan)
  local old_target = M.bits_to_target(bits)

  -- Multiply in little-endian using the same big-num arithmetic as
  -- calculate_next_target (see above).
  local old_le = {}
  for i = 1, 32 do old_le[i] = old_target:byte(33 - i) end

  local product = {}
  for i = 1, 36 do product[i] = 0 end

  local carry = 0
  for i = 1, 32 do
    local val = old_le[i] * timespan + carry
    product[i] = bit.band(val, 0xFF)
    carry = math.floor(val / 256)
  end
  local idx = 33
  while carry > 0 and idx <= 36 do
    product[idx] = bit.band(carry, 0xFF)
    carry = math.floor(carry / 256)
    idx = idx + 1
  end

  -- Divide by TARGET_TIMESPAN
  local divisor = M.TARGET_TIMESPAN
  local remainder = 0
  for i = 36, 1, -1 do
    local dividend = remainder * 256 + product[i]
    product[i] = math.floor(dividend / divisor)
    remainder = dividend % divisor
  end

  -- Convert back to big-endian 32 bytes
  local result = {}
  for i = 1, 32 do result[i] = string.char(product[33 - i]) end
  return table.concat(result)
end

--- Compare two 32-byte big-endian targets numerically.
-- @param a string: 32-byte target
-- @param b string: 32-byte target
-- @return number: -1 if a < b, 0 if a == b, 1 if a > b
function M.compare_targets(a, b)
  for i = 1, 32 do
    local av = a:byte(i)
    local bv = b:byte(i)
    if av < bv then return -1 end
    if av > bv then return  1 end
  end
  return 0
end

--- Get the next required work for a block.
-- Implements full Bitcoin Core logic including testnet special rules and BIP94.
--
-- CONTRACT (changed 2026-08-09, snapshot-base diffbits fail-open fix):
--   returns `bits, nil`   when the required value could be COMPUTED, or
--   returns `nil, reason`  when a required ancestor is unavailable.
--
-- It previously returned a GUESS in three places (nil prev -> pow_limit_bits,
-- i.e. difficulty 1 as the REQUIRED value; missing period-first -> prev.nBits;
-- min-diff walk-back hitting a gap -> prev.nBits).  Every caller inherited the
-- guess and could not tell "computed" from "invented", which is exactly the
-- fail-open Bitcoin Core makes structurally impossible: pow.cpp:41-45 asserts
--   assert(nHeightFirst >= 0);
--   const CBlockIndex* pindexFirst = pindexLast->GetAncestor(nHeightFirst);
--   assert(pindexFirst);
-- Core can assert because it ALWAYS holds the full genesis->tip header chain
-- (even under assumeutxo, see validation.cpp ActivateSnapshot's requirement
-- that the base already appear in the headers chain).  lunarblock cannot
-- assert -- a snapshot-bootstrapped node genuinely may not have the ancestor
-- -- so it must say so and let the caller REJECT.  Returning a guess is the
-- bug: at a retarget boundary the guess is the previous period's bits, which
-- an attacker can satisfy for free.
--
-- The genesis terminator (`pindex_height > 0` in the min-diff walk-back) is
-- Core's `pindex->pprev` check (pow.cpp:33-34) and is NOT a fail-open: at
-- genesis there is legitimately nothing further to walk to.
--
-- @param height number: height of the block being validated
-- @param timestamp number: timestamp of the block being validated
-- @param network table: network configuration
-- @param get_ancestor function: fn(height) -> {header={bits, timestamp}} for ancestor lookup
-- @return number|nil, string|nil: expected compact bits, or nil + reason
function M.get_next_work_required(height, timestamp, network, get_ancestor)
  local prev = get_ancestor(height - 1)
  if not prev then
    -- FAIL-CLOSED.  Pre-fix this returned network.pow_limit_bits, i.e. it told
    -- every caller that DIFFICULTY 1 was the required value whenever the
    -- parent could not be resolved -- a latent accept-anything.
    return nil, string.format("missing-ancestor:%d", height - 1)
  end

  -- No retargeting (regtest): always return the previous block's bits.
  -- Bitcoin Core CalculateNextWorkRequired: if (fPowNoRetargeting) return pindexLast->nBits;
  -- Note: return prev.header.bits, NOT pow_limit_bits.  They are typically the same
  -- for regtest (genesis uses pow_limit_bits), but using prev.header.bits is the
  -- canonical behaviour and avoids divergence if a test ever mines a header at a
  -- different declared difficulty.
  if network.pow_no_retarget then
    return prev.header.bits
  end

  -- Check if this is a difficulty adjustment block
  if height % M.DIFFICULTY_ADJUSTMENT_INTERVAL ~= 0 then
    -- Not a retarget block
    if network.pow_allow_min_difficulty then
      -- Testnet special rules: if block's timestamp is more than 20 minutes
      -- after previous block, allow minimum difficulty
      local time_diff = timestamp - prev.header.timestamp
      if time_diff > M.TARGET_SPACING * 2 then
        return network.pow_limit_bits
      else
        -- Walk back to find the last non-minimum-difficulty block.
        -- Bitcoin Core pow.cpp:32-35:
        --   while (pindex->pprev && pindex->nHeight % interval != 0 &&
        --          pindex->nBits == nProofOfWorkLimit) pindex = pindex->pprev;
        --   return pindex->nBits;
        -- `pindex_height > 0` is Core's pprev/genesis terminator and stops
        -- cleanly.  A MISSING ancestor above genesis is a different thing: on a
        -- snapshot node the walk can descend below the snapshot base, where
        -- lunarblock's chain "root" is the base rather than genesis.  Stopping
        -- there and returning the base's bits would be a guess, not Core
        -- behaviour, so it is unresolvable -> reject.
        local pindex = prev
        local pindex_height = height - 1
        while pindex_height > 0 and
              pindex_height % M.DIFFICULTY_ADJUSTMENT_INTERVAL ~= 0 and
              pindex.header.bits == network.pow_limit_bits do
          pindex_height = pindex_height - 1
          pindex = get_ancestor(pindex_height)
          if not pindex then
            return nil, string.format("missing-ancestor:%d", pindex_height)
          end
        end
        return pindex.header.bits
      end
    end
    -- Not testnet min-diff: bits must match previous block
    return prev.header.bits
  end

  -- This is a difficulty adjustment block (height % 2016 == 0)
  -- Go back 2015 blocks to find the first block of the previous period
  local first_height = height - M.DIFFICULTY_ADJUSTMENT_INTERVAL
  local first = get_ancestor(first_height)
  if not first then
    -- FAIL-CLOSED.  Pre-fix this returned prev.header.bits -- the PREVIOUS
    -- period's difficulty -- as the "required" value at a retarget boundary.
    -- On a snapshot-bootstrapped node that is a free pass for any header at
    -- the first boundary above the base, and (because retargets are then
    -- recomputed along the attacker's own lineage) for tens of thousands of
    -- headers after it.  Core cannot reach this state: pow.cpp:45
    -- `assert(pindexFirst)`.
    return nil, string.format("missing-ancestor:%d", first_height)
  end

  local actual_timespan = prev.header.timestamp - first.header.timestamp

  -- For BIP94 (testnet4): use the first block's bits for the calculation
  -- This preserves real difficulty even when min-diff blocks are present
  local result
  if network.enforce_bip94 then
    result = M.calculate_next_target(prev.header.bits, actual_timespan, first.header.bits)
  else
    result = M.calculate_next_target(prev.header.bits, actual_timespan, nil)
  end

  -- Clamp to pow_limit: target must not exceed the minimum difficulty.
  -- Bitcoin Core: if (bnNew > bnPowLimit) bnNew = bnPowLimit;
  -- Compare as big-endian byte strings (lexicographic = numeric for same-length)
  local new_target = M.bits_to_target(result)
  local pow_limit = M.bits_to_target(network.pow_limit_bits)
  for i = 1, 32 do
    local a = new_target:byte(i) or 0
    local b = pow_limit:byte(i) or 0
    if a > b then
      return network.pow_limit_bits
    elseif a < b then
      break
    end
  end
  return result
end

--------------------------------------------------------------------------------
-- BIP9 Versionbits State Machine
--
-- INTENTIONALLY DECORATIVE: this module is NOT on the consensus path.
--
-- Lunarblock enforces every soft fork (BIP65, BIP66, BIP68/CSV, BIP141 SegWit,
-- BIP341 Taproot) via hard-coded buried activation heights stored in the
-- per-network table at the bottom of this file (see `bip65_height`,
-- `bip66_height`, `csv_height`, `segwit_height`, `taproot_height`). The actual
-- height-gate decisions live in src/utxo.lua connect_block (search for
-- `verify_dersig`, `verify_checklocktimeverify`, `verify_witness`,
-- `verify_taproot`).
--
-- This is the same approach Bitcoin Core eventually settled on: once a
-- deployment locks in and activates, its activation height is a fact of the
-- chain, and re-running the full BIP9 state machine on every block during IBD
-- is wasted work. Core hard-codes the heights in chainparams.cpp; we hard-code
-- them in M.networks.<name>.<fork>_height. See bitcoin-core/src/deploymentstatus.h
-- and the `DeploymentEnabled` / `DeploymentActiveAfter` helpers there.
--
-- The functions below (versionbits_condition, get_deployment_state,
-- get_deployment_state_for_block) are kept because:
--   1. They are exhaustively unit-tested in spec/consensus_spec.lua and serve
--      as a reference implementation of the BIP9 algorithm.
--   2. A future versionbits cache + getblockchaininfo `softforks.bip9` block
--      may legitimately drive them (see TODO at src/rpc.lua getdeploymentinfo).
--   3. Future testnet-only deployments that have not yet buried may need them.
--
-- They MUST NOT be called from the consensus / block-validation path. If you
-- find yourself wanting to wire this into utxo.lua connect_block, stop and
-- talk to whoever owns soft-fork activation policy first.
--
-- Defense-in-depth: validate_buried_deployment_consistency() at the bottom of
-- this section asserts that the per-deployment min_activation_height matches
-- the buried height in M.networks.mainnet, so a future patch that silently
-- changes one without the other will fail loud at module load time.
--------------------------------------------------------------------------------

-- Versionbits signaling constants (BIP9)
M.VERSIONBITS_TOP_BITS = 0x20000000    -- bits 31-30 = 00, bit 29 = 1
M.VERSIONBITS_TOP_MASK = 0xE0000000    -- mask for top 3 bits
M.VERSIONBITS_NUM_BITS = 29            -- max deployment bits (0-28)

-- BIP9 deployment states
M.DEPLOYMENT_STATE = {
  DEFINED   = "defined",
  STARTED   = "started",
  LOCKED_IN = "locked_in",
  ACTIVE    = "active",
  FAILED    = "failed"
}

-- Special start_time values
M.ALWAYS_ACTIVE = -1     -- deployment always active (for testing)
M.NEVER_ACTIVE  = -2     -- deployment never active (disabled)

-- Default deployment parameters
M.DEPLOYMENTS = {
  SEGWIT = {
    bit = 1,
    start_time = 1479168000,
    timeout = 1510704000,
    min_activation_height = 0
  },
  TAPROOT = {
    bit = 2,
    start_time = 1619222400,
    timeout = 1628640000,
    min_activation_height = 709632
  },
}

--- Check if a block version signals for a deployment.
-- @param version number: nVersion field from block header
-- @param deployment_bit number: bit position (0-28) for the deployment
-- @return boolean: true if block signals for the deployment
function M.versionbits_condition(version, deployment_bit)
  -- Top 3 bits must be 001 (indicating versionbits signaling)
  if bit.band(version, M.VERSIONBITS_TOP_MASK) ~= M.VERSIONBITS_TOP_BITS then
    return false
  end
  -- Check if the specific deployment bit is set
  return bit.band(version, bit.lshift(1, deployment_bit)) ~= 0
end

--- Get the deployment state for a deployment at a given block.
-- Implements the BIP9 state machine: DEFINED -> STARTED -> LOCKED_IN -> ACTIVE
-- States can also transition to FAILED if timeout is reached without lock-in.
-- @param deployment table: deployment parameters {bit, start_time, timeout, min_activation_height}
-- @param period number: retarget period (2016 for mainnet)
-- @param threshold number: minimum signaling blocks required (1815 for mainnet 95%)
-- @param height number: height of the block to check state for
-- @param get_block_info function: fn(height) -> {timestamp, mtp, version} for block lookup
-- @return string: one of "defined", "started", "locked_in", "active", "failed"
function M.get_deployment_state(deployment, period, threshold, height, get_block_info)
  local STATE = M.DEPLOYMENT_STATE

  -- Handle special start_time values
  if deployment.start_time == M.ALWAYS_ACTIVE then
    return STATE.ACTIVE
  end
  if deployment.start_time == M.NEVER_ACTIVE then
    return STATE.FAILED
  end

  -- Genesis block is always DEFINED
  if height == 0 then
    return STATE.DEFINED
  end

  -- Align to period boundaries: find the first block of this period
  -- For block at height h, state is determined by the period ending at or before h
  -- We calculate states at the END of each period (last block of period)
  -- Period boundary: blocks where (height + 1) % period == 0

  -- Walk backward to find the state
  -- Start from the last complete period boundary
  local current_height = height
  if (height + 1) % period ~= 0 then
    -- Not at a period boundary, go to the last period boundary
    current_height = height - ((height + 1) % period)
  end

  -- If we're before the first period boundary, we're in DEFINED state
  if current_height < 0 then
    return STATE.DEFINED
  end

  -- Build a stack of period boundaries to process (walking backward)
  local to_process = {}
  local state = nil
  local h = current_height

  while h >= 0 and state == nil do
    local block = get_block_info(h)
    if not block then
      -- No block info available, assume DEFINED
      state = STATE.DEFINED
      break
    end

    -- Check if we can determine the state is DEFINED (optimization)
    -- If MTP < start_time, state is DEFINED at this point
    if block.mtp < deployment.start_time then
      state = STATE.DEFINED
      break
    end

    -- We need to compute state for this period
    table.insert(to_process, h)

    -- Go back one period
    h = h - period
  end

  -- If we walked back past genesis, start state is DEFINED
  if state == nil then
    state = STATE.DEFINED
  end

  -- Now process periods forward to compute the final state
  for i = #to_process, 1, -1 do
    local period_end_height = to_process[i]
    local block = get_block_info(period_end_height)

    if state == STATE.DEFINED then
      -- Check if we should transition to STARTED
      if block.mtp >= deployment.start_time then
        state = STATE.STARTED
      end

    elseif state == STATE.STARTED then
      -- Count signaling blocks in this period first.
      -- Bitcoin Core versionbits.cpp:86-98: threshold check precedes timeout
      -- check so that LOCKED_IN takes priority over FAILED when both
      -- conditions are met in the same period.
      local count = 0
      local period_start = period_end_height - period + 1
      for bh = period_start, period_end_height do
        local b = get_block_info(bh)
        if b and M.versionbits_condition(b.version, deployment.bit) then
          count = count + 1
        end
      end

      if count >= threshold then
        state = STATE.LOCKED_IN
      elseif block.mtp >= deployment.timeout then
        -- Only transition to FAILED when threshold was NOT met.
        -- Core: if (count >= nThreshold) LOCKED_IN else if (mtp >= timeout) FAILED
        state = STATE.FAILED
      end
      -- Otherwise stay in STARTED

    elseif state == STATE.LOCKED_IN then
      -- Check if we can activate
      -- Activation happens when next block height >= min_activation_height
      local next_block_height = period_end_height + 1
      if next_block_height >= deployment.min_activation_height then
        state = STATE.ACTIVE
      end
      -- Otherwise stay in LOCKED_IN

    -- ACTIVE and FAILED are terminal states - no transitions
    end
  end

  return state
end

--- Get state for a block that may not be at a period boundary.
-- Returns the state that applies to blocks in the current period.
-- @param deployment table: deployment parameters
-- @param period number: retarget period
-- @param threshold number: minimum signaling blocks required
-- @param height number: height of the block
-- @param get_block_info function: fn(height) -> {timestamp, mtp, version}
-- @return string: deployment state
function M.get_deployment_state_for_block(deployment, period, threshold, height, get_block_info)
  local STATE = M.DEPLOYMENT_STATE

  -- Handle special start_time values
  if deployment.start_time == M.ALWAYS_ACTIVE then
    return STATE.ACTIVE
  end
  if deployment.start_time == M.NEVER_ACTIVE then
    return STATE.FAILED
  end

  -- Genesis block is always DEFINED
  if height == 0 then
    return STATE.DEFINED
  end

  -- Find the last period boundary before this block
  -- State for blocks in a period is determined by the state at the end of the PREVIOUS period
  local prev_period_end = height - 1 - ((height) % period)

  if prev_period_end < 0 then
    -- We're in the first period, state is DEFINED until first period completes
    -- But we need to check if STARTED based on MTP of prev block
    local prev_block = get_block_info(height - 1)
    if prev_block and prev_block.mtp >= deployment.start_time then
      -- Only the first full period can transition
      -- For blocks in period 0, always DEFINED
      return STATE.DEFINED
    end
    return STATE.DEFINED
  end

  return M.get_deployment_state(deployment, period, threshold, prev_period_end, get_block_info)
end

--- Compute the block version for a new block to be mined.
-- Mirrors Bitcoin Core VersionBitsCache::ComputeBlockVersion (versionbits.cpp:265-279).
-- Starts from VERSIONBITS_TOP_BITS and ORs in the Mask() for each deployment
-- that is in STARTED or LOCKED_IN state (per BIP9: miners MUST signal during
-- LOCKED_IN and SHOULD signal during STARTED).
-- @param net table: network config (must have .deployments list and .versionbits_period/.versionbits_threshold)
-- @param height number: height of the block being built (= prev_height + 1)
-- @param get_block_info function: fn(height) -> {timestamp, mtp, version}
-- @return number: nVersion for the new block header
function M.compute_block_version(net, height, get_block_info)
  local nVersion = M.VERSIONBITS_TOP_BITS

  local deployments = net.deployments
  if not deployments then
    -- No active BIP9 deployments on this network; return base version.
    return nVersion
  end

  local period    = net.versionbits_period
  local threshold = net.versionbits_threshold

  for _, dep in ipairs(deployments) do
    -- State is determined for the block being built, so we query height - 1
    -- as the "previous" block (same as Core's pindexPrev argument).
    local prev_height = height - 1
    local state
    if prev_height < 0 then
      state = M.DEPLOYMENT_STATE.DEFINED
    else
      state = M.get_deployment_state_for_block(dep, period, threshold, height, get_block_info)
    end

    -- Core: signal for STARTED and LOCKED_IN (versionbits.cpp:273)
    if state == M.DEPLOYMENT_STATE.LOCKED_IN or state == M.DEPLOYMENT_STATE.STARTED then
      nVersion = bit.bor(nVersion, bit.lshift(1, dep.bit))
    end
  end

  return nVersion
end

--------------------------------------------------------------------------------
-- Median Time Past (BIP113)
--------------------------------------------------------------------------------

M.MEDIAN_TIME_PAST_BLOCKS = 11

function M.get_median_time_past(timestamps)
  local sorted = {}
  for _, t in ipairs(timestamps) do sorted[#sorted + 1] = t end
  table.sort(sorted)
  return sorted[math.floor(#sorted / 2) + 1]
end

--------------------------------------------------------------------------------
-- Relative Lock-time (BIP68)
--------------------------------------------------------------------------------

M.SEQUENCE_LOCKTIME_DISABLE_FLAG = 0x80000000
M.SEQUENCE_LOCKTIME_TYPE_FLAG   = 0x00400000
M.SEQUENCE_LOCKTIME_MASK        = 0x0000FFFF
M.SEQUENCE_LOCKTIME_GRANULARITY = 9  -- 512 seconds per unit

--- Check if sequence lock is active (BIP68 enabled).
-- @param sequence number: input sequence number
-- @return boolean: true if relative lock-time is enabled
function M.sequence_locks_active(sequence)
  return bit.band(sequence, M.SEQUENCE_LOCKTIME_DISABLE_FLAG) == 0
end

--- Check if sequence lock is time-based (vs height-based).
-- @param sequence number: input sequence number
-- @return boolean: true if time-based, false if height-based
function M.sequence_lock_is_time_based(sequence)
  return bit.band(sequence, M.SEQUENCE_LOCKTIME_TYPE_FLAG) ~= 0
end

--- Get the sequence lock value (blocks or 512-second units).
-- @param sequence number: input sequence number
-- @return number: lock value
function M.sequence_lock_value(sequence)
  return bit.band(sequence, M.SEQUENCE_LOCKTIME_MASK)
end

--------------------------------------------------------------------------------
-- Signature Hash Types
--------------------------------------------------------------------------------

M.SIGHASH = {
  ALL = 0x01,
  NONE = 0x02,
  SINGLE = 0x03,
  ANYONECANPAY = 0x80
}

--------------------------------------------------------------------------------
-- Amount Validation
--------------------------------------------------------------------------------

--- Check if an amount is valid.
-- @param amount number: amount in satoshis
-- @return boolean: true if 0 <= amount <= MAX_MONEY
function M.is_valid_amount(amount)
  return amount >= 0 and amount <= M.MAX_MONEY
end

--------------------------------------------------------------------------------
-- Network Configurations
--------------------------------------------------------------------------------

M.networks = {}

-- Mainnet
M.networks.mainnet = {
  name = "mainnet",
  magic_bytes = "\xf9\xbe\xb4\xd9",
  port = 8333,
  rpc_port = 8332,
  pubkey_address_prefix = 0x00,
  script_address_prefix = 0x05,
  wif_prefix = 0x80,
  bech32_hrp = "bc",

  -- Genesis block
  genesis = {
    version = 1,
    timestamp = 1231006505,
    bits = 0x1d00ffff,
    nonce = 2083236893,
    coinbase_message = "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks"
  },
  genesis_hash = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",

  -- Checkpoints
  checkpoints = {
    [0] = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
    [11111] = "0000000069e244f73d78e8fd29ba2fd2ed618bd6fa2ee92559f542fdb26e7c1d",
    [33333] = "000000002dd5588a74784eaa7ab0507a18ad16a236e7b1ce69f00d7ddfb5d0a6",
    [74000] = "0000000000573993a3c9e41ce34471c079dcf5f52a0e824a81e7f953b8661a20",
    [105000] = "00000000000291ce28027faea320c8d2b054b2e0fe44a773f3eefb151d6bdc97",
    [134444] = "00000000000005b12ffd4cd315cd34ffd4a594f430ac814c91184a0d42d2b0fe",
    [168000] = "000000000000099e61ea72015e79632f216fe6cb33d7899acb35b75c8303b763",
    [210000] = "000000000000048b95347e83192f69cf0366076336c639f9b7228e9ba171342e",
    [250000] = "000000000000003887df1f29024b06fc2200b55f8af8f35453d7be294df2d214",
    [295000] = "00000000000000004d9b4ef50f0f9d686fd69db2e03af35a100370c64632a983"
  },

  -- Soft fork heights
  bip34_height = 227931,
  -- BIP34 activation hash: the hash of block 227931, needed for the BIP30
  -- short-circuit: once BIP34 is active at the canonical hash we can skip
  -- BIP30 UTXO-collision checks for blocks 0..1,983,701 (BIP34 makes coinbase
  -- txids unique by embedding height, so duplicate coinbases become impossible).
  -- Source: bitcoin-core/src/kernel/chainparams.cpp:89-90.
  bip34_hash = "000000000000024b89b42a942fe0d9fea3bb44ab7bd1b19115dd6a759c0808b8",
  bip65_height = 388381,
  bip66_height = 363725,
  csv_height = 419328,
  segwit_height = 481824,
  taproot_height = 709632,

  -- DNS seeds
  dns_seeds = {
    "seed.bitcoin.sipa.be",
    "dnsseed.bluematt.me",
    "dnsseed.bitcoin.dashjr-list-of-hierarchical-deterministic-wallets.org",
    "seed.bitcoinstats.com",
    "seed.bitcoin.jonasschnelli.ch",
    "seed.btc.petertodd.net",
    "seed.bitcoin.sprovoost.nl",
    "dnsseed.emzy.de",
    "seed.bitcoin.wiz.biz"
  },

  -- Fixed seeds (last-resort fallback, Bitcoin Core kernel/chainparams.cpp
  -- vFixedSeeds via src/chainparamsseeds.h).  These curated IPv4:8333 entries
  -- are injected into addrman ONLY when normal DNS bootstrap yields nothing AND
  -- the address book is empty — see PeerManager:maybe_add_fixed_seeds().  This is
  -- a fallback layered AFTER DNS; it never replaces or bypasses DNS.  Core clears
  -- vFixedSeeds for non-mainnet chains, so testnet3/testnet4/regtest carry none.
  fixed_seeds = {
    "2.121.116.198:8333",
    "3.86.179.235:8333",
    "4.2.51.251:8333",
    "5.2.23.226:8333",
    "12.11.29.34:8333",
    "14.49.142.41:8333",
    "18.27.125.103:8333",
    "23.93.18.82:8333",
    "24.16.202.74:8333",
    "27.83.109.113:8333",
    "31.41.23.249:8333",
    "34.65.45.157:8333",
    "35.78.97.86:8333",
    "37.15.61.236:8333",
    "38.52.3.192:8333",
    "40.160.1.232:8333",
    "44.223.26.178:8333",
    "45.19.130.200:8333",
    "46.126.216.3:8333",
    "47.90.137.13:8333",
    "50.4.123.66:8333",
    "51.154.0.142:8333",
    "52.182.185.242:8333",
    "60.241.1.72:8333",
    "62.34.57.141:8333",
    "63.247.147.166:8333",
    "64.23.97.128:8333",
    "65.94.134.253:8333",
    "66.35.84.14:8333",
    "67.4.139.122:8333",
    "68.61.69.53:8333",
    "69.4.94.226:8333",
    "70.44.20.24:8333",
    "71.56.178.136:8333",
    "72.88.192.74:8333",
    "73.42.33.255:8333",
    "74.48.195.218:8333",
    "75.80.3.4:8333",
    "76.124.35.108:8333",
    "77.38.72.37:8333"
  },

  -- Proof of work
  pow_limit_bits = 0x1d00ffff,
  pow_no_retarget = false,
  pow_allow_min_difficulty = false,
  enforce_bip94 = false,

  -- Headers sync anti-DoS parameters (Bitcoin Core kernel/chainparams.cpp:193-195).
  -- commitment_period: store 1 commitment bit every N headers during PRESYNC.
  -- redownload_buffer_size: keep this many headers buffered during REDOWNLOAD
  --   before releasing to the block index, ensuring ~23.7 commitments verified.
  headerssync_params = {
    commitment_period = 641,
    redownload_buffer_size = 15218,  -- 15218/641 = ~23.7 commitments
  },

  -- Minimum chain work required to accept a chain (anti-DoS)
  -- This is a hex string representation of the 256-bit value
  -- Updated periodically; this value corresponds to Bitcoin Core v28 (kernel/chainparams.cpp:109)
  min_chain_work = "0000000000000000000000000000000000000001128750f82f4c366153a3a030",

  -- Assumevalid block hash (skip script validation for ancestors)
  -- Height 938343, from Bitcoin Core v28
  assumevalid = "00000000000000000000ccebd6d74d9194d8dcdc1d177c478e094bfad51ba5ac",

  -- BIP9 versionbits parameters
  versionbits_period = 2016,
  versionbits_threshold = 1815,  -- 95% of 2016

  -- AssumeUTXO snapshots: validated UTXO set hashes at specific heights
  -- Format: {height = {hash_serialized = "...", m_chain_tx_count = N, blockhash = "..."}}
  -- hash_serialized is Bitcoin Core's CoinStatsHashType::HASH_SERIALIZED
  -- value: SHA256d (via HashWriter, see kernel/coinstats.cpp:161-163,
  -- 182-184) over canonical-order TxOutSer bytes for the entire UTXO set.
  -- Displayed in the same big-endian hex format used by uint256.ToString().
  -- This is what compute_utxo_hash() returns — NOT MuHash3072 (that is
  -- gettxoutsetinfo hash_type=muhash and lives on compute_muhash).
  -- Source of truth: bitcoin-core/src/kernel/chainparams.cpp m_assumeutxo_data
  -- (sha256 verified against bitcoin-core release manifests).
  assumeutxo = {
    [840000] = {
      hash_serialized = "a2a5521b1b5ab65f67818e5e8eccabb7171a517f9e2382208f77687310768f96",
      m_chain_tx_count = 991032194,
      blockhash = "0000000000000000000320283a032748cef8227873ff4872689bf23f1cda83a5"
    },
    [880000] = {
      hash_serialized = "dbd190983eaf433ef7c15f78a278ae42c00ef52e0fd2a54953782175fbadcea9",
      m_chain_tx_count = 1145604538,
      blockhash = "000000000000000000010b17283c3c400507969a9c2afd1dcf2082ec5cca2880"
    },
    [910000] = {
      hash_serialized = "4daf8a17b4902498c5787966a2b51c613acdab5df5db73f196fa59a4da2f1568",
      m_chain_tx_count = 1226586151,
      blockhash = "0000000000000000000108970acb9522ffd516eae17acddcb1bd16469194a821"
    },
    [935000] = {
      hash_serialized = "e4b90ef9eae834f56c4b64d2d50143cee10ad87994c614d7d04125e2a6025050",
      m_chain_tx_count = 1305397408,
      blockhash = "0000000000000000000147034958af1652b2b91bba607beacc5e72a56f0fb5ee"
    },
    -- hashhog-local snapshot at h=944183 (utxo-snapshot-raw.dat from
    -- /data/nvme1/hashhog-mainnet/), used to recover lunarblock + hotbuns
    -- mainnet nodes after chainstate corruption. NOT a Bitcoin Core
    -- chainparams entry; computed locally over the on-disk snapshot
    -- (165,095,935 coins) by tools/compute-snapshot-hash.py.
    -- hash_serialized below is uint256.ToString display order (reversed
    -- bytes), matching the convention used by the four entries above; raw
    -- HashWriter::GetHash output is a888bcbc200384747c0813c8e7f4650d9bc0
    -- 847b5147791c3ca869567271af2e (callers reverse before compare; see
    -- utxo.lua compute_utxo_hash docstring).
    [944183] = {
      hash_serialized = "2eaf71725669a83c1c7947517b84c09b0d65f4e7c813087c74840320bcbc88a8",
      m_chain_tx_count = 1334000000,
      blockhash = "0000000000000000000146180a1603839d0e9ac6c00d17a5ab45323398ced817",
      -- Snapshot forward-sync base block-index (Core assumeUTXO model).
      -- The snapshot file (utxo-snapshot-raw.dat) carries only the UTXO set
      -- plus a 51-byte metadata header (magic + base_blockhash + coins_count)
      -- — it does NOT carry the base block's *header*.  Without the header,
      -- a fresh `--import-utxo` leaves the header chain empty (genesis only),
      -- the base 944183 absent from the connectable block index, and the
      -- post-snapshot MTP window unable to reach the base.  These fields let
      -- main.lua inject a connectable base block-index at startup so the node
      -- forward-syncs from 944183 instead of re-downloading every header from
      -- genesis (which is what triggered the 3-layer stall at ~944184).
      --
      -- Header fields verified against bitcoind getblockheader 944183: the
      -- six fields below recompute to `blockhash` above (see test, 2026-05-30).
      -- chain_work is the *cumulative* work at 944183 (Core pindex->nChainWork,
      -- uint256.ToString big-endian display order).  As a float (lunarblock's
      -- HeaderChain.total_work representation) this is ~8.848e+28, well above
      -- mainnet min_chain_work (~4.217e+28), so LAYER-1 header batches built
      -- on top of the base clear the too-little-chainwork gate.
      header = {
        version    = 537247744,                                                          -- 0x2005c000
        prev_hash  = "00000000000000000000d6e603dff7e37cffedb78c4d090436cc428e956a6904",  -- 944182
        merkle_root = "0fb2e4c1582eea56eb68c2196b762237341119764c562a003711a14e72cf6ba8",
        timestamp  = 1775651930,
        bits       = 0x17020684,
        nonce      = 2918950304,
      },
      chain_work = "00000000000000000000000000000000000000011de68a167d5dad115a96be80",
      -- PINNED PRE-BASE ANCESTOR (see M.validate_assumeutxo_anchors below).
      --
      -- A snapshot-bootstrapped node forward-syncs headers from the base, so it
      -- holds NO header below 944183.  The first retarget boundary above the
      -- base is 945504, and its period-first ancestor is 945504-2016 = 943488,
      -- which is BELOW the base.  Without it get_next_work_required cannot
      -- compute the required nBits at that single height.
      --
      -- Bitcoin Core never needs this: ActivateSnapshot (validation.cpp:5611-
      -- 5624) REFUSES to activate a snapshot whose base is not already a real
      -- CBlockIndex in a genesis-synced header chain ("The base block header
      -- (%s) must appear in the headers chain..."), which is precisely why
      -- pow.cpp:41-45 can assert(pindexFirst).  lunarblock dropped that
      -- precondition, so the ancestor is pinned here instead.
      --
      -- TRUST CLASS: identical to the assumeutxo entry that houses it (which
      -- already pins blockhash, the full 80-byte base header, and chain_work).
      -- It is a compile-time constant, keyed to a hash-verified base, and is
      -- NOT attacker-steerable: sync.lua only consults it after proving the
      -- candidate's own parent-pointer ancestry reaches THIS base hash, and
      -- get_next_work_required only ever asks for boundary-2016.
      -- This is strictly weaker than Core (which DERIVES the value from a
      -- validated chain).  Endstate = backfill genesis..base headers before
      -- activating a snapshot and delete these constants; filed as follow-up.
      --
      -- `bits` is carried as well as `timestamp` because BIP94 networks
      -- retarget off pindexFirst->nBits (pow.cpp:68-73), not pindexLast->nBits.
      -- Mainnet (enforce_bip94=false) uses only the timestamp (pow.cpp:47).
      --
      -- VERIFIED 2026-08-09 against TWO independent genesis-synced mainnet
      -- nodes (blockbrew RPC 8355 and haskoin RPC 8354); both agree, and the
      -- values reproduce the REAL nBits of block 945504 (0x17021369) through
      -- calculate_next_target -- asserted in spec/snapshot_base_diffbits_spec.
      pre_base_ancestors = {
        [943488] = {
          blockhash = "00000000000000000000223415062538352e7e03e6720ef6a79bee4b7fa973b0",
          timestamp = 1775208520,
          bits      = 0x17020684,
        },
      },
    },
    [481823] = {
      hash_serialized = "25429c30cfa0b6051106c29d15b188d746d8e7ecd184bf34fae1cebe2ea447f4",
      m_chain_tx_count = 249036369,
      blockhash = "000000000000000000cbeff0b533f8e1189cf09dfbebf57a8ebe349362811b80",
      -- Track-B WINDOWED replay: last pre-segwit block (segwit activates 481824).
      -- hash_serialized + m_chain_tx_count from the boundary-snapshot result JSON
      -- (Core dumptxoutset rollback=481823). Header from bitcoind getblockheader 481823.
      header = {
        version     = 536870914,
        prev_hash   = "0000000000000000003bec88b7ba0bebd8eb3b1c1c599e44a2b270ad3e8203ca",
        merkle_root = "ff22679f40860900b0928529c6b01e432a943b1ac859dd0485e6038a6e4823c9",
        timestamp   = 1503539571,
        bits        = 0x180130e0,
        nonce       = 940461593,
      },
      chain_work = "0000000000000000000000000000000000000000007eb5d786594edfb7192580",
      -- PINNED PRE-BASE ANCESTOR — see the 944183 entry above for the full
      -- rationale and trust model.  base 481823 -> anchor floor(481823/2016)
      -- *2016 = 479808 (the period-first for the boundary 481824).
      -- VERIFIED 2026-08-09 against blockbrew (8355) AND haskoin (8354); the
      -- pair reproduces the real nBits of block 481824 (0x18013ce9).
      pre_base_ancestors = {
        [479808] = {
          blockhash = "0000000000000000012e6060980c6475a9a8e62a1bf44b76c5d51f707d54522c",
          timestamp = 1502282210,
          bits      = 0x180130e0,
        },
      },
    }
  }
}

-- Testnet (testnet3)
M.networks.testnet = {
  name = "testnet",
  magic_bytes = "\x0b\x11\x09\x07",
  port = 18333,
  rpc_port = 18332,
  pubkey_address_prefix = 0x6F,
  script_address_prefix = 0xC4,
  wif_prefix = 0xEF,
  bech32_hrp = "tb",

  -- Genesis block
  genesis = {
    version = 1,
    timestamp = 1296688602,
    bits = 0x1d00ffff,
    nonce = 414098458,
    coinbase_message = "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks"
  },
  genesis_hash = "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943",

  -- Checkpoints (minimal for testnet)
  checkpoints = {
    [0] = "000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"
  },

  -- Soft fork heights
  bip34_height = 21111,
  -- BIP34 activation hash for testnet3.
  -- Source: bitcoin-core/src/kernel/chainparams.cpp:212-213.
  bip34_hash = "0000000023b3a96d3484e5abb3755c413e7d41500f8e2a5c3f0dd01299cd8ef8",
  bip65_height = 581885,
  bip66_height = 330776,
  csv_height = 770112,
  segwit_height = 834624,
  taproot_height = 0,

  -- DNS seeds
  dns_seeds = {
    "testnet-seed.bitcoin.jonasschnelli.ch",
    "seed.tbtc.petertodd.net",
    "seed.testnet.bitcoin.sprovoost.nl",
    "testnet-seed.bluematt.me"
  },

  -- Proof of work
  pow_limit_bits = 0x1d00ffff,
  pow_no_retarget = false,
  pow_allow_min_difficulty = true,
  enforce_bip94 = false,

  -- Headers sync anti-DoS parameters (Bitcoin Core kernel/chainparams.cpp:294-296).
  headerssync_params = {
    commitment_period = 673,
    redownload_buffer_size = 14460,  -- 14460/673 = ~21.5 commitments
  },

  -- Minimum chain work (testnet3, Bitcoin Core kernel/chainparams.cpp:232)
  min_chain_work = "0000000000000000000000000000000000000000000017dde1c649f3708d14b6",

  -- Assumevalid — block 4842348 (Bitcoin Core kernel/chainparams.cpp:233)
  assumevalid = "000000007a61e4230b28ac5cb6b5e5a0130de37ac1faf2f8987d2fa6505b67f4",

  -- BIP9 versionbits parameters
  versionbits_period = 2016,
  versionbits_threshold = 1512,  -- 75% of 2016 (testnet uses lower threshold)

  -- AssumeUTXO (no snapshots for deprecated testnet3)
  assumeutxo = {}
}

-- Testnet4 (BIP94)
M.networks.testnet4 = {
  name = "testnet4",
  magic_bytes = "\x1c\x16\x3f\x28",
  port = 48333,
  rpc_port = 48332,
  pubkey_address_prefix = 0x6F,
  script_address_prefix = 0xC4,
  wif_prefix = 0xEF,
  bech32_hrp = "tb",

  -- Genesis block — testnet4 uses a DIFFERENT coinbase from mainnet.
  -- Ref: Bitcoin Core kernel/chainparams.cpp testnet4 section.
  genesis = {
    version = 1,
    timestamp = 1714777860,
    bits = 0x1d00ffff,
    nonce = 393743547,
    coinbase_message = "03/May/2024 000000000000000000001ebd58c244970b3aa9d783bb001011fbe8ea8e98e00e",
    coinbase_pubkey_hex = "000000000000000000000000000000000000000000000000000000000000000000",
  },
  genesis_hash = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",

  -- Checkpoints
  checkpoints = {
    [0] = "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"
  },

  -- All soft forks active from height 1 (BIP94)
  bip34_height = 1,
  -- BIP34 activation hash: testnet4 has BIP34 active from genesis (height 1),
  -- so bip34_hash is the empty hash (Core uses uint256{} for regtest/testnet4).
  -- Source: bitcoin-core/src/kernel/chainparams.cpp:455-456.
  bip34_hash = nil,  -- empty / undefined; BIP34 active from height 1 with no bypass
  bip65_height = 1,
  bip66_height = 1,
  csv_height = 1,
  segwit_height = 1,
  taproot_height = 1,

  -- DNS seeds
  dns_seeds = {
    "seed.testnet4.bitcoin.sprovoost.nl",
    "seed.testnet4.wiz.biz"
  },

  -- Proof of work
  pow_limit_bits = 0x1d00ffff,
  pow_no_retarget = false,
  pow_allow_min_difficulty = true,
  enforce_bip94 = true,

  -- Headers sync anti-DoS parameters (Bitcoin Core kernel/chainparams.cpp:400-401).
  headerssync_params = {
    commitment_period = 606,
    redownload_buffer_size = 16092,  -- 16092/606 = ~26.6 commitments
  },

  -- Minimum chain work (testnet4, Bitcoin Core kernel/chainparams.cpp:332)
  min_chain_work = "0000000000000000000000000000000000000000000009a0fe15d0177d086304",

  -- Assumevalid — block 123613
  assumevalid = "0000000002368b1e4ee27e2e85676ae6f9f9e69579b29093e9a82c170bf7cf8a",

  -- BIP9 versionbits parameters (all forks already active at height 1)
  versionbits_period = 2016,
  versionbits_threshold = 1512,  -- 75% of 2016

  -- AssumeUTXO (no snapshots for testnet4 yet)
  assumeutxo = {}
}

-- Regtest
M.networks.regtest = {
  name = "regtest",
  -- Bitcoin Core kernel/chainparams.cpp:535: regtest halves the subsidy every
  -- 150 blocks (NOT 210000 like mainnet/testnet). Drives get_block_subsidy via
  -- connect_block's bad-cb-amount coinbase cap so regtest coinbase amounts
  -- match Core. Absent on the other network tables => they fall back to the
  -- 210000 M.HALVING_INTERVAL default (unchanged).
  subsidy_halving_interval = 150,
  magic_bytes = "\xfa\xbf\xb5\xda",
  port = 18444,
  rpc_port = 18443,
  pubkey_address_prefix = 0x6F,
  script_address_prefix = 0xC4,
  wif_prefix = 0xEF,
  bech32_hrp = "bcrt",

  -- Genesis block
  genesis = {
    version = 1,
    timestamp = 1296688602,
    bits = 0x207fffff,
    nonce = 2,
    coinbase_message = "The Times 03/Jan/2009 Chancellor on brink of second bailout for banks"
  },
  genesis_hash = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",

  -- Checkpoints
  checkpoints = {
    [0] = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
  },

  -- All soft forks active from height 0 except BIP-34 which activates at 1
  -- (Bitcoin Core kernel/chainparams.cpp:536: consensus.BIP34Height = 1 for regtest)
  bip34_height = 1,
  -- BIP34 activation hash: regtest uses empty hash (uint256{}).
  -- Source: bitcoin-core/src/kernel/chainparams.cpp:536-537.
  bip34_hash = nil,  -- empty / undefined; no BIP30 bypass optimization applies
  bip65_height = 0,
  bip66_height = 0,
  csv_height = 0,
  segwit_height = 0,
  taproot_height = 0,

  -- DNS seeds (none for regtest)
  dns_seeds = {},

  -- Proof of work
  pow_limit_bits = 0x207fffff,
  pow_no_retarget = true,
  pow_allow_min_difficulty = true,
  enforce_bip94 = false,

  -- Minimum chain work (0 for regtest - disable anti-DoS)
  min_chain_work = "0000000000000000000000000000000000000000000000000000000000000000",

  -- Headers sync anti-DoS parameters for regtest (Bitcoin Core kernel/chainparams.cpp:559-562).
  -- regtest uses a small commitment_period (275) for faster testing.
  headerssync_params = {
    commitment_period = 275,
    redownload_buffer_size = 7017,  -- 7017/275 = ~25.5 commitments
  },

  -- Assumevalid (disabled for regtest, always verify)
  assumevalid = nil,

  -- BIP9 versionbits parameters (use small period for fast testing)
  versionbits_period = 144,     -- 1 day at 10 min/block
  versionbits_threshold = 108,   -- 75% of 144

  -- AssumeUTXO — Core-parity fixed regtest entries (bitcoin-core
  -- src/kernel/chainparams.cpp CRegTestParams m_assumeutxo_data, verbatim
  -- {height, blockhash, hash_serialized, m_chain_tx_count} quadruples; same
  -- display-order-hex convention as the mainnet table above). These three
  -- are Core's own fixture heights (110 for unit tests, 200 for
  -- src/test/fuzz/utxo_snapshot.cpp, 299 for
  -- test/functional/feature_assumeutxo.py and tool_bitcoin_chainstate.py) —
  -- boot-smoke's height-299 Core-parity fixture needs the 299 entry present
  -- so the load-time hash gate has a whitelist entry to check against.
  -- Additional entries (e.g. from HASHHOG_CAMPAIGN_ASSUMEUTXO, see
  -- load_campaign_assumeutxo below) are appended at startup on top of these.
  assumeutxo = {
    [110] = {
      hash_serialized = "b952555c8ab81fec46f3d4253b7af256d766ceb39fb7752b9d18cdf4a0141327",
      m_chain_tx_count = 111,
      blockhash = "6affe030b7965ab538f820a56ef56c8149b7dc1d1c144af57113be080db7c397",
    },
    [200] = {
      hash_serialized = "17dcc016d188d16068907cdeb38b75691a118d43053b8cd6a25969419381d13a",
      m_chain_tx_count = 201,
      blockhash = "385901ccbd69dff6bbd00065d01fb8a9e464dede7cfe0372443884f9b1dcf6b9",
    },
    [299] = {
      hash_serialized = "d2b051ff5e8eef46520350776f4100dd710a63447a8e01d917e92e79751a63e2",
      m_chain_tx_count = 334,
      blockhash = "7cc695046fec709f8c9394b6f928f81e81fd3ac20977bb68760fa1faa7916ea2",
    },
  }
}

--------------------------------------------------------------------------------
-- Script-flag exception table (Bitcoin Core script_flag_exceptions parity).
--
-- Bitcoin Core's GetBlockScriptFlags (validation.cpp:2263-2266) checks this
-- table first: if the block hash matches, the override FLAGS table completely
-- REPLACES the default P2SH|WITNESS|TAPROOT base before any by-height soft-fork
-- additions.  Two historical blocks on mainnet and one on testnet3 violated P2SH
-- or Taproot rules and required this treatment.
--
-- Keyed: network name → display-hex block hash (big-endian, matching
-- types.hash256_hex / Core uint256.ToString) → override flags table.
-- Empty table {} = SCRIPT_VERIFY_NONE (BIP16 violators: no flags at all).
-- {verify_p2sh=true, verify_witness=true} = Core P2SH|WITNESS (taproot violator).
--
-- testnet4 and regtest have empty exception tables (no historical violators).
--
-- Reference: bitcoin-core/src/kernel/chainparams.cpp:85-88 (mainnet),
--            bitcoin-core/src/kernel/chainparams.cpp:210-211 (testnet3),
--            bitcoin-core/src/validation.cpp:2262-2266 (GetBlockScriptFlags).
--------------------------------------------------------------------------------
M.SCRIPT_FLAG_EXCEPTIONS = {
  mainnet = {
    -- BIP16 violator: block that failed P2SH validation.
    -- Core: consensusparams.script_flag_exceptions[hash] = SCRIPT_VERIFY_NONE.
    -- Source: bitcoin-core/src/kernel/chainparams.cpp:85-86.
    ["00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22"] = {},
    -- Taproot violator: block that failed Taproot validation.
    -- Core: consensusparams.script_flag_exceptions[hash] = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS.
    -- Source: bitcoin-core/src/kernel/chainparams.cpp:87-88.
    ["0000000000000000000f14c35b2d841e986ab5441de8c585d5ffe55ea1e395ad"] = {
      verify_p2sh = true, verify_witness = true,
    },
  },
  testnet = {
    -- BIP16 violator on testnet3.
    -- Core: consensusparams.script_flag_exceptions[hash] = SCRIPT_VERIFY_NONE.
    -- Source: bitcoin-core/src/kernel/chainparams.cpp:210-211.
    ["00000000dd30457c001f4095d208cc1296b0eed002427aa599874af7a432b105"] = {},
  },
  testnet4 = {},
  regtest  = {},
}

--------------------------------------------------------------------------------
-- get_block_script_flags — faithful port of Bitcoin Core's GetBlockScriptFlags
-- (bitcoin-core/src/validation.cpp:2249-2289).
--
-- Core is a THREE-STEP sequence and the ORDER IS LOAD-BEARING:
--
--   step 1  BASE       flags = P2SH | WITNESS | TAPROOT, UNCONDITIONALLY, for
--                      every block (validation.cpp:2262).  Core has had no
--                      BIP16Height and no taprootHeight in this path since v23:
--                      "For simplicity, always leave P2SH+WITNESS+TAPROOT on
--                      except for the two violating blocks."  Height-gating any
--                      of these three is a divergence.
--
--   step 2  EXCEPTION  on a block-hash hit in script_flag_exceptions, REPLACE
--                      the entire flag set with the table's value
--                      (validation.cpp:2264-2267).  This is an assignment, NOT
--                      an early return.
--
--   step 3  HEIGHT     OR the four still-height-gated soft forks ON TOP of the
--                      step-2 result (validation.cpp:2268-2286): DERSIG (BIP66),
--                      CHECKLOCKTIMEVERIFY (BIP65), CHECKSEQUENCEVERIFY
--                      (BIP68/112/113) and NULLDUMMY (BIP147, rides SegWit).
--
-- Why step 3 MUST run after step 2: mainnet block 692261's exception value is
-- P2SH|WITNESS.  Returning early at step 2 yields P2SH|WITNESS alone and DROPS
-- DERSIG|CLTV|CSV|NULLDUMMY — all four of which are active at that height.
-- That is a FALSE-ACCEPT: the node would accept scripts Core rejects under
-- BIP-66/65/112/147.  (This was lunarblock's bug: the height gates were folded
-- into the base table and the exception assignment then wiped them.)
--
-- Buried-deployment activation predicate: Core uses DeploymentActiveAt(index),
-- which for a buried deployment is `index.nHeight >= DeploymentHeight`
-- (deploymentstatus.h) — the activation height itself IS active.
--
-- POLICY FLAGS ARE FORBIDDEN HERE.  NULLFAIL, CLEANSTACK, LOW_S, STRICTENC,
-- MINIMALDATA, MINIMALIF, WITNESS_PUBKEYTYPE and CONST_SCRIPTCODE are
-- STANDARD_SCRIPT_VERIFY_FLAGS (policy/policy.h:125) and must never appear in
-- the block-validation flag set — setting them here false-rejects blocks Core
-- accepts.
--
-- @param network table:  a M.networks entry (needs .name and the buried heights)
-- @param height  number: the height of the block being connected
-- @param block_hash  hash256 table | display-hex string | nil: the block's own
--        hash.  The exception table is keyed by DISPLAY-order (big-endian) hex,
--        which is what types.hash256_hex returns — the same orientation used by
--        the BIP-30 exemption tables above.  nil skips the exception lookup.
-- @return table: fresh flags table (never aliases SCRIPT_FLAG_EXCEPTIONS)
--------------------------------------------------------------------------------
function M.get_block_script_flags(network, height, block_hash)
  -- step 1: BASE — unconditional P2SH | WITNESS | TAPROOT.
  local flags = {
    verify_p2sh    = true,
    verify_witness = true,
    verify_taproot = true,
  }

  -- step 2: EXCEPTION — replace the WHOLE set on a block-hash hit.
  local exceptions = network and M.SCRIPT_FLAG_EXCEPTIONS[network.name]
  if exceptions and block_hash ~= nil then
    local hex
    if type(block_hash) == "string" then
      hex = block_hash
    else
      hex = require("lunarblock.types").hash256_hex(block_hash)
    end
    local override = exceptions[hex]
    if override then
      -- Copy, never alias: step 3 mutates `flags`, and aliasing the module
      -- table would permanently corrupt the exception entry for every later
      -- block in the process.
      flags = {}
      for k, v in pairs(override) do flags[k] = v end
    end
  end

  -- step 3: HEIGHT — OR the four buried soft forks on top of step 2.
  if network then
    if network.bip66_height and height >= network.bip66_height then
      flags.verify_dersig = true                    -- BIP66
    end
    if network.bip65_height and height >= network.bip65_height then
      flags.verify_checklocktimeverify = true       -- BIP65
    end
    if network.csv_height and height >= network.csv_height then
      flags.verify_checksequenceverify = true       -- BIP68/112/113
    end
    if network.segwit_height and height >= network.segwit_height then
      flags.verify_nulldummy = true                 -- BIP147 (rides SegWit)
    end
  end

  return flags
end

-- Convenience function to get network by name
function M.get_network(name)
  return M.networks[name]
end

--------------------------------------------------------------------------------
-- Buried-deployment consistency check (defense in depth)
--
-- The buried activation heights in M.networks.mainnet drive consensus
-- enforcement (see src/utxo.lua connect_block). The decorative BIP9 state
-- machine above carries its own copy of those heights in M.DEPLOYMENTS.
-- These two tables MUST agree for mainnet, otherwise a future RPC consumer
-- of M.DEPLOYMENTS would report a different activation height than the
-- one the validator actually enforces, leading to subtle disagreement with
-- Bitcoin Core in tooling.
--
-- This is run once at module load and raises immediately on disagreement.
-- Cost: a few comparisons per process startup. Zero IBD overhead.
--
-- Only mainnet is checked because:
--   * regtest activates everything from height 0
--   * testnet3/testnet4 use different activation heights and have no entry
--     in M.DEPLOYMENTS (which is mainnet-shaped). Adding per-network
--     deployment tables is out of scope for this defense-in-depth check.
--------------------------------------------------------------------------------
function M.validate_buried_deployment_consistency()
  local net = M.networks.mainnet
  if not net then
    error("consensus.lua: mainnet network table missing")
  end

  -- SEGWIT (BIP141): M.DEPLOYMENTS.SEGWIT.min_activation_height matches
  -- net.segwit_height. Core mainnet activated SegWit at height 481824 and
  -- BIP9 min_activation_height was 0 (i.e. activate as soon as locked in).
  -- We carry min_activation_height = 0 in M.DEPLOYMENTS.SEGWIT to match the
  -- BIP9 spec; the buried height is the *actual* activation height. They
  -- legitimately differ and this is fine — we only assert that the buried
  -- height is non-zero and sensible.
  if net.segwit_height == nil or net.segwit_height < 1 then
    error(string.format(
      "consensus.lua: mainnet segwit_height invalid (got %s, expected >= 1)",
      tostring(net.segwit_height)))
  end

  -- TAPROOT (BIP341): M.DEPLOYMENTS.TAPROOT.min_activation_height is the
  -- buried activation height per BIP341 (709632). Core hard-coded this in
  -- chainparams.cpp, so the BIP9 table value MUST match net.taproot_height
  -- exactly. If they ever drift, fail loud.
  local taproot_dep_height = M.DEPLOYMENTS.TAPROOT.min_activation_height
  if taproot_dep_height ~= net.taproot_height then
    error(string.format(
      "consensus.lua: TAPROOT min_activation_height mismatch: " ..
      "M.DEPLOYMENTS.TAPROOT.min_activation_height=%d, " ..
      "M.networks.mainnet.taproot_height=%d. " ..
      "Both must reference the same buried activation height (BIP341: 709632).",
      taproot_dep_height, net.taproot_height))
  end

  -- Sanity: every buried height referenced from the consensus path
  -- (utxo.lua) must be a non-negative integer.
  local buried = {
    bip34_height   = net.bip34_height,
    bip65_height   = net.bip65_height,
    bip66_height   = net.bip66_height,
    csv_height     = net.csv_height,
    segwit_height  = net.segwit_height,
    taproot_height = net.taproot_height,
  }
  for name, h in pairs(buried) do
    if type(h) ~= "number" or h < 0 or h ~= math.floor(h) then
      error(string.format(
        "consensus.lua: mainnet %s invalid (got %s, expected non-negative integer)",
        name, tostring(h)))
    end
  end
end

-- Run at module load. If a future patch breaks the invariant, the entire
-- node refuses to boot rather than silently disagreeing with Core.
M.validate_buried_deployment_consistency()

--------------------------------------------------------------------------------
-- AssumeUTXO pre-base anchor consistency
--------------------------------------------------------------------------------

--- Height of the pinned pre-base ancestor an INJECTABLE snapshot base needs.
--
-- A snapshot-bootstrapped node holds no header below the base, so the first
-- retarget boundary above the base cannot resolve its period-first ancestor
-- (boundary - 2016) from the chain.  There is at most ONE such height per
-- base, and it is exactly floor(base/2016)*2016:
--
--   first boundary above base B  = ceil((B+1)/2016)*2016
--   its period-first             = that - 2016 = floor(B/2016)*2016   (B%2016~=0)
--
-- When B is itself 2016-aligned the period-first of the next boundary IS the
-- base, which the node has -- so no anchor is needed.  Networks with
-- pow_no_retarget (regtest) never reach the retarget branch at all, so they
-- never need an anchor either.  The predicate is keyed off the same conditions
-- the math uses, so it cannot drift from it.
--
-- @param network table: network configuration
-- @param base_height number: snapshot base height
-- @return number|nil: required anchor height, or nil if none is required
function M.required_pre_base_anchor_height(network, base_height)
  if not network or not base_height then return nil end
  if network.pow_no_retarget then return nil end
  if base_height % M.DIFFICULTY_ADJUSTMENT_INTERVAL == 0 then return nil end
  return math.floor(base_height / M.DIFFICULTY_ADJUSTMENT_INTERVAL)
         * M.DIFFICULTY_ADJUSTMENT_INTERVAL
end

--- Look up the pinned pre-base ancestor for a base at an EXACT height.
-- Exact-height hit only: no interpolation, no nearest-match.  An attacker
-- cannot steer which height is asked for (see sync.lua
-- HeaderChain:resolve_pre_base_ancestor).
-- @param au_data table: an assumeutxo entry
-- @param height number: the pre-base height being resolved
-- @return table|nil: {blockhash, timestamp, bits}
function M.pre_base_ancestor(au_data, height)
  if not au_data or not au_data.pre_base_ancestors then return nil end
  local a = au_data.pre_base_ancestors[height]
  if type(a) ~= "table" then return nil end
  if type(a.timestamp) ~= "number" or type(a.bits) ~= "number" then return nil end
  return a
end

--- Validate that every INJECTABLE assumeutxo entry carries the pre-base anchor
--- its base requires.
--
-- "Injectable" == the entry carries `.header`, i.e. main.lua can synthesise a
-- base block-index from it and forward-sync (sync.lua inject_snapshot_base).
-- An entry without `.header` is only a UTXO-hash whitelist row and never
-- creates a header-chain hole.
--
-- Fails LOUD at module load so a future entry added without an anchor breaks
-- the build/boot instead of silently re-opening the hole at its own boundary.
-- (The runtime gate for entries that arrive later -- e.g. via
-- HASHHOG_CAMPAIGN_ASSUMEUTXO -- lives in inject_snapshot_base, which sees the
-- merged table.)
--
-- @param networks table|nil: networks table to check (defaults to M.networks)
-- @return boolean: true (raises on inconsistency)
function M.validate_assumeutxo_anchors(networks)
  networks = networks or M.networks
  for net_name, net in pairs(networks) do
    if type(net) == "table" and type(net.assumeutxo) == "table" then
      for base_height, entry in pairs(net.assumeutxo) do
        if type(entry) == "table" and entry.header then
          local need = M.required_pre_base_anchor_height(net, base_height)
          if need then
            local a = entry.pre_base_ancestors and entry.pre_base_ancestors[need]
            if type(a) ~= "table" then
              error(string.format(
                "consensus.lua: %s assumeutxo base %d is injectable (has .header) "
                .. "but has no pre_base_ancestors[%d]. The first retarget boundary "
                .. "above the base cannot resolve its period-first ancestor, which "
                .. "would silently disable the nBits check at that height. "
                .. "Add the pinned anchor or drop the .header field.",
                tostring(net_name), base_height, need))
            end
            if type(a.blockhash) ~= "string" or #a.blockhash ~= 64
               or a.blockhash:match("^%x+$") == nil then
              error(string.format(
                "consensus.lua: %s assumeutxo base %d pre_base_ancestors[%d].blockhash "
                .. "is not a 64-char hex string", tostring(net_name), base_height, need))
            end
            if type(a.timestamp) ~= "number" or a.timestamp <= 0
               or a.timestamp ~= math.floor(a.timestamp) then
              error(string.format(
                "consensus.lua: %s assumeutxo base %d pre_base_ancestors[%d].timestamp "
                .. "is not a positive integer", tostring(net_name), base_height, need))
            end
            -- `bits` is REQUIRED even on non-BIP94 networks: a BIP94 network
            -- retargets off pindexFirst->nBits (pow.cpp:70-73), and an anchor
            -- carrying only a timestamp would silently retarget off the wrong
            -- base there -- a chain split in the "too hard" direction.
            if type(a.bits) ~= "number" or a.bits <= 0
               or a.bits ~= math.floor(a.bits) then
              error(string.format(
                "consensus.lua: %s assumeutxo base %d pre_base_ancestors[%d].bits "
                .. "is missing or not a positive integer (BIP94 networks retarget "
                .. "off the period-first block's nBits, pow.cpp:70-73)",
                tostring(net_name), base_height, need))
            end
          end
        end
      end
    end
  end
  return true
end

-- Run at module load, same policy as the buried-deployment validator above.
M.validate_assumeutxo_anchors()

--------------------------------------------------------------------------------
-- 256-bit Chainwork Arithmetic (for anti-DoS header sync)
--------------------------------------------------------------------------------

--- Parse a hex string to a 32-byte big-endian work value.
-- @param hex string: 64-character hex string
-- @return string: 32-byte big-endian binary string
function M.work_from_hex(hex)
  if #hex ~= 64 then
    error("work hex must be 64 characters")
  end
  return (hex:gsub("%x%x", function(c) return string.char(tonumber(c, 16)) end))
end

--- Convert a 32-byte big-endian work value to hex string.
-- @param work string: 32-byte binary string
-- @return string: 64-character hex string
function M.work_to_hex(work)
  if #work ~= 32 then
    error("work must be 32 bytes")
  end
  return (work:gsub(".", function(c) return string.format("%02x", string.byte(c)) end))
end

--- Compare two 256-bit work values (big-endian).
-- @param a string: 32-byte work value
-- @param b string: 32-byte work value
-- @return number: -1 if a < b, 0 if a == b, 1 if a > b
function M.work_compare(a, b)
  for i = 1, 32 do
    local av = a:byte(i)
    local bv = b:byte(i)
    if av < bv then return -1 end
    if av > bv then return 1 end
  end
  return 0
end

--- Add two 256-bit work values (big-endian).
-- @param a string: 32-byte work value
-- @param b string: 32-byte work value
-- @return string: 32-byte sum (saturates at max 256-bit value)
function M.work_add(a, b)
  local result = {}
  local carry = 0
  for i = 32, 1, -1 do
    local sum = a:byte(i) + b:byte(i) + carry
    result[i] = sum % 256
    carry = math.floor(sum / 256)
  end
  -- Build result string
  local out = {}
  for i = 1, 32 do
    out[i] = string.char(result[i])
  end
  return table.concat(out)
end

--- Subtract two 256-bit work values (big-endian).  Returns zero if a <= b.
-- Used by load_from_storage to back out the base block's own work from the
-- assumeutxo seed so the forward pass re-adds it at the correct position.
-- @param a string: 32-byte work value (minuend)
-- @param b string: 32-byte work value (subtrahend)
-- @return string: 32-byte result (a - b), or zero if a < b
function M.work_sub(a, b)
  if M.work_compare(a, b) <= 0 then
    return string.rep("\x00", 32)
  end
  local r = {a:byte(1, 32)}
  local borrow = 0
  for i = 32, 1, -1 do
    local d = r[i] - b:byte(i) - borrow
    if d < 0 then d = d + 256; borrow = 1 else borrow = 0 end
    r[i] = d
  end
  local out = {}
  for i = 1, 32 do out[i] = string.char(r[i]) end
  return table.concat(out)
end

--- Calculate proof-of-work for a given difficulty target.
-- Work = floor(2^256 / (target + 1)) = (~target / (target + 1)) + 1
-- Exact 256-bit integer arithmetic — mirrors Bitcoin Core chain.cpp GetBitsProof:
--   return (~bnTarget / (bnTarget + 1)) + 1;
-- No floating-point intermediates; safe for near-equal-work chain comparison.
-- @param bits number: compact difficulty representation
-- @return string: 32-byte big-endian work value
function M.get_block_work(bits)
  local target = M.bits_to_target(bits)

  -- Check for zero target (maximum work)
  local is_zero = true
  for i = 1, 32 do
    if target:byte(i) ~= 0 then is_zero = false; break end
  end
  if is_zero then
    return string.rep("\xff", 32)
  end

  -- not_target = ~target: flip every bit
  local not_t = {}
  for i = 1, 32 do not_t[i] = 255 - target:byte(i) end

  -- target_plus1 = target + 1 (256-bit big-endian)
  local tp1 = {target:byte(1, 32)}
  local carry = 1
  for i = 32, 1, -1 do
    local s = tp1[i] + carry
    tp1[i] = s % 256
    carry = (s >= 256) and 1 or 0
    if carry == 0 then break end
  end
  -- (carry overflow = 2^256; not_t / 2^256 = 0, handled by zero check above)

  -- Binary long division: quotient = floor(not_target / target_plus1)
  -- Classic shift-subtract algorithm, O(256) iterations.
  local Q = {}; for i = 1, 32 do Q[i] = 0 end   -- quotient bytes
  local R = {}; for i = 1, 32 do R[i] = 0 end   -- remainder bytes

  local bit_vals = {128, 64, 32, 16, 8, 4, 2, 1}  -- 2^7 .. 2^0

  for byte_pos = 1, 32 do
    local n_byte = not_t[byte_pos]
    for bit_idx = 1, 8 do
      -- R = R << 1 (left-shift remainder by 1 bit, big-endian)
      local lc = 0
      for i = 32, 1, -1 do
        local v = R[i] * 2 + lc
        R[i] = v % 256
        lc = (v >= 256) and 1 or 0
      end
      -- Feed the current MSB of not_t into LSB of R
      local n_bit = (math.floor(n_byte / bit_vals[bit_idx])) % 2
      R[32] = R[32] + n_bit

      -- Compare R >= tp1 (lexicographic from MSB)
      local ge = false
      for i = 1, 32 do
        if R[i] > tp1[i] then ge = true; break end
        if R[i] < tp1[i] then break end
        if i == 32 then ge = true end  -- all equal → R == tp1
      end

      if ge then
        -- R = R - tp1
        local borrow = 0
        for i = 32, 1, -1 do
          local d = R[i] - tp1[i] - borrow
          if d < 0 then d = d + 256; borrow = 1 else borrow = 0 end
          R[i] = d
        end
        -- Set corresponding quotient bit
        Q[byte_pos] = Q[byte_pos] + bit_vals[bit_idx]
      end
    end
  end

  -- Build quotient string
  local q_parts = {}
  for i = 1, 32 do q_parts[i] = string.char(Q[i]) end
  local q_str = table.concat(q_parts)

  -- Result = quotient + 1
  return M.work_add(q_str, string.rep("\x00", 31) .. "\x01")
end

--- Get the zero work value.
-- @return string: 32-byte zero value
function M.work_zero()
  return string.rep("\0", 32)
end

--- Convert a cumulative-chainwork hex string (uint256 big-endian display
-- order) to the floating-point value used by HeaderChain.total_work.
-- This mirrors the float representation produced by HeaderChain:work_for_bits
-- so an injected snapshot-base total_work is comparable with subsequently
-- accumulated header work.  Used only for the AssumeUTXO snapshot-base
-- block-index injection (forward-sync); not on any consensus hot path.
-- @param hex string: 64-character hex string (big-endian)
-- @return number: float approximation of the 256-bit work value
function M.work_float_from_hex(hex)
  if #hex ~= 64 then
    error("work hex must be 64 characters")
  end
  local v = 0.0
  for i = 1, 64, 2 do
    v = v * 256.0 + tonumber(hex:sub(i, i + 1), 16)
  end
  return v
end

--------------------------------------------------------------------------------
-- Checkpoint Enforcement
--------------------------------------------------------------------------------

--- Get the last (highest) checkpoint height for a network.
-- @param network table: network configuration
-- @return number: highest checkpoint height, or 0 if no checkpoints
function M.get_last_checkpoint_height(network)
  local checkpoints = network.checkpoints or {}
  local max_height = 0
  for height, _ in pairs(checkpoints) do
    if height > max_height then
      max_height = height
    end
  end
  return max_height
end

--- Check if a block hash matches the checkpoint at the given height.
-- @param network table: network configuration
-- @param height number: block height
-- @param block_hash_hex string: block hash as hex string
-- @return boolean, string|nil: true if valid or no checkpoint, false with error if mismatch
function M.check_checkpoint(network, height, block_hash_hex)
  local checkpoints = network.checkpoints or {}
  local expected = checkpoints[height]
  if expected then
    if block_hash_hex ~= expected then
      return false, "CHECKPOINT"
    end
  end
  return true
end

--- Check if accepting a block at the given height would violate checkpoint rules.
-- Blocks at heights below the last checkpoint must be on the checkpoint chain.
-- @param network table: network configuration
-- @param height number: height of block being accepted
-- @param block_hash_hex string: block hash as hex string
-- @param get_ancestor function: fn(h) -> header_entry for ancestor lookup
-- @return boolean, string|nil: true if valid, false with error if checkpoint violation
function M.check_checkpoint_anti_fork(network, height, block_hash_hex, get_ancestor)
  local checkpoints = network.checkpoints or {}
  local last_checkpoint_height = M.get_last_checkpoint_height(network)

  -- If we're at or below the last checkpoint height, verify we're on checkpoint chain
  if height <= last_checkpoint_height then
    -- Check all checkpoints at or above this height
    for cp_height, cp_hash in pairs(checkpoints) do
      if cp_height >= height then
        -- For this checkpoint to be valid, if we look at the checkpoint height
        -- from our perspective, it must eventually lead to the checkpoint hash
        -- Since we're checking a potential fork, we need to verify that at height
        -- equal to this checkpoint, the hash matches
        if cp_height == height then
          if block_hash_hex ~= cp_hash then
            return false, "CHECKPOINT"
          end
        end
        -- For checkpoints above us, we can't verify yet - they will be checked
        -- when those headers arrive
      end
    end
  end

  -- Check that any checkpoint heights between genesis and this height are satisfied
  -- by checking that the ancestor at that height matches the checkpoint
  for cp_height, cp_hash in pairs(checkpoints) do
    if cp_height < height then
      local ancestor = get_ancestor(cp_height)
      if ancestor then
        local ancestor_hash = ancestor.hash_hex or ancestor.hash
        if type(ancestor_hash) ~= "string" then
          -- Convert hash object to hex if needed
          local types = require("lunarblock.types")
          if ancestor_hash.bytes then
            ancestor_hash = types.hash256_hex(ancestor_hash)
          end
        end
        if ancestor_hash ~= cp_hash then
          return false, "CHECKPOINT"
        end
      end
    end
  end

  return true
end

--------------------------------------------------------------------------------
-- Assumevalid Optimization
--------------------------------------------------------------------------------

--- Check if script validation should be skipped for a block.
-- Implements the Bitcoin Core v28.0 assumevalid ancestor-check semantic.
-- Script verification is skipped if and only if ALL six conditions hold:
--   1. assumed_valid hash is configured (non-nil, non-empty).
--   2. The assumed-valid block is present in the local header index
--      (is_av_in_index returns true).
--   3. The block being connected is an ancestor of the assumed-valid block
--      on the active header chain (is_ancestor_of_assumevalid returns true).
--   4. The block is also an ancestor of the best known header
--      (is_on_best_header_chain returns true).
--   5. The best-known-header chainwork >= minimumChainWork.
--   6. The best-known-header is at least TWO_WEEKS_BLOCKS above the block
--      being connected (prevents a manufactured shallow header chain from
--      unlocking the skip path).
--
-- Reference: Bitcoin Core src/validation.cpp ConnectBlock, lines 2345-2383.
--
-- @param network table: network configuration (must have .assumevalid, .min_chain_work)
-- @param block_height number: height of block being connected
-- @param block_hash_hex string: hex hash of block being connected
-- @param is_av_in_index function: fn() -> boolean — true if assumevalid hash is in header index
-- @param is_ancestor_of_assumevalid function: fn(height, hash_hex) -> boolean
--   Returns true iff the block at `height` with `hash_hex` is on the ancestor
--   path to the assumevalid block (i.e., the canonical chain's block at that
--   height IS this block, and the assumevalid block is at or above this height).
-- @param is_on_best_header_chain function: fn(height, hash_hex) -> boolean
--   Returns true iff the block at `height` with `hash_hex` is on the best header chain.
-- @param best_header_work string: 32-byte big-endian cumulative work of best header
-- @param best_header_height number: height of best known header
-- @return boolean: true if script validation should be skipped
function M.should_skip_script_validation(network, block_height, block_hash_hex,
    is_av_in_index, is_ancestor_of_assumevalid, is_on_best_header_chain,
    best_header_work, best_header_height)
  -- Condition 1: assumevalid must be configured
  local assumevalid = network.assumevalid
  if not assumevalid or assumevalid == "" then
    return false, "assumevalid not configured"
  end

  -- Condition 2: the assumed-valid block must be in our header index
  if not is_av_in_index() then
    return false, "assumevalid hash not in header index"
  end

  -- Condition 3: block must be an ancestor of the assumed-valid block
  if not is_ancestor_of_assumevalid(block_height, block_hash_hex) then
    return false, "block not in assumevalid chain"
  end

  -- Condition 4: block must be an ancestor of the best known header
  if not is_on_best_header_chain(block_height, block_hash_hex) then
    return false, "block not in best header chain"
  end

  -- Condition 5: best header must have minimum chain work
  local min_work = M.work_from_hex(network.min_chain_work or string.rep("00", 32))
  if M.work_compare(best_header_work, min_work) < 0 then
    return false, "best header chainwork below minimumchainwork"
  end

  -- Condition 6: best header must be at least ~2 weeks of blocks past this block
  -- Bitcoin Core uses GetBlockProofEquivalentTime for a precise 2-week equivalent-work
  -- check; we conservatively approximate as TWO_WEEKS_BLOCKS block-height gap.
  local TWO_WEEKS_BLOCKS = 2016  -- ~2 weeks at 10 min/block
  if best_header_height - block_height < TWO_WEEKS_BLOCKS then
    return false, "block too recent relative to best header"
  end

  return true  -- All conditions met — safe to skip script validation
end

--- Build the is_av_in_index, is_ancestor_of_assumevalid, and is_on_best_header_chain
-- callbacks needed by should_skip_script_validation, from a HeaderChain object.
--
-- The HeaderChain must expose:
--   .height_to_hash[height] -> hash_hex  (canonical chain hash at each height)
--   .headers[hash_hex] -> {height=N, ...}  (header index)
--   .header_tip_height -> number
--
-- @param network table: network configuration (must have .assumevalid)
-- @param header_chain table: HeaderChain object from sync.lua
-- @return is_av_in_index fn, is_ancestor fn, is_on_best_header_chain fn
function M.make_assumevalid_callbacks(network, header_chain)
  local av_hash = network.assumevalid  -- hex string or nil

  -- Condition 2 callback: is assumevalid hash in our header index?
  local function is_av_in_index()
    if not av_hash then return false end
    return header_chain.headers[av_hash] ~= nil
  end

  -- Find the height of the assumevalid block once (lazily cached).
  local av_height_cache = nil
  local function get_av_height()
    if av_height_cache then return av_height_cache end
    if not av_hash then return nil end
    local entry = header_chain.headers[av_hash]
    if entry then
      av_height_cache = entry.height
    end
    return av_height_cache
  end

  -- Condition 3 callback: is this block an ancestor of the assumevalid block?
  -- A block at `height` is an ancestor of assumevalid iff:
  --   a) height <= assumevalid_height
  --   b) the canonical chain's block at `height` IS this block
  --      (i.e. height_to_hash[height] == block_hash_hex)
  --
  -- Core: pindexAssumeValid->GetAncestor(pindex->nHeight) == pindex, the
  -- assumevalid block's OWN ancestry.  height_to_hash is the best header
  -- chain's ancestry, so it answers that only while the assumevalid block is
  -- on the best header chain.  When it is not (it sits on a side branch and
  -- the best chain forked below it), walk its parents instead; otherwise every
  -- best-chain block up to av_height would skip its scripts.  The walk is
  -- memoized from the assumevalid block down, so blocks connected in height
  -- order cost one pass in total.
  local side_walk = nil   -- {av = hex, cur_hex, cur, at = {[height] = hex}}
  local function av_ancestor_at(height)
    if not side_walk or side_walk.av ~= av_hash then
      side_walk = { av = av_hash, cur_hex = av_hash,
                    cur = header_chain.headers[av_hash], at = {} }
    end
    local w = side_walk
    local hit = w.at[height]
    if hit then return hit end
    local types = require("lunarblock.types")
    while w.cur and w.cur.height >= height do
      w.at[w.cur.height] = w.cur_hex
      if w.cur.height == height or not w.cur.header then break end
      w.cur_hex = types.hash256_hex(w.cur.header.prev_hash)
      w.cur = header_chain.headers[w.cur_hex]
    end
    return w.at[height]
  end

  local function is_ancestor_of_assumevalid(height, hash_hex)
    local av_height = get_av_height()
    if not av_height then return false end
    if height > av_height then return false end
    if header_chain.height_to_hash[av_height] == av_hash then
      return header_chain.height_to_hash[height] == hash_hex
    end
    return av_ancestor_at(height) == hash_hex
  end

  -- Condition 4 callback: is this block on the best known header chain?
  local function is_on_best_header_chain(height, hash_hex)
    return header_chain.height_to_hash[height] == hash_hex
  end

  return is_av_in_index, is_ancestor_of_assumevalid, is_on_best_header_chain
end

--------------------------------------------------------------------------------
-- AssumeUTXO Snapshot Configuration
--------------------------------------------------------------------------------

--- Get assumeutxo data for a specific height.
-- @param network table: network configuration
-- @param height number: snapshot base block height
-- @return table|nil: {hash_serialized, m_chain_tx_count, blockhash} or nil if not found
function M.assumeutxo_for_height(network, height)
  if not network.assumeutxo then return nil end
  return network.assumeutxo[height]
end

--- Get assumeutxo data for a specific blockhash.
-- @param network table: network configuration
-- @param blockhash_hex string: hex hash of the base block
-- @return table|nil: assumeutxo data or nil if not found
function M.assumeutxo_for_blockhash(network, blockhash_hex)
  if not network.assumeutxo then return nil end
  for height, data in pairs(network.assumeutxo) do
    if data.blockhash == blockhash_hex then
      return data, height
    end
  end
  return nil
end

--- Check if a height has a valid assumeutxo snapshot.
-- @param network table: network configuration
-- @param height number: height to check
-- @return boolean: true if assumeutxo data exists for this height
function M.has_assumeutxo(network, height)
  return M.assumeutxo_for_height(network, height) ~= nil
end

--- Get all assumeutxo heights for a network.
-- @param network table: network configuration
-- @return table: list of heights with assumeutxo data
function M.get_assumeutxo_heights(network)
  local heights = {}
  if not network.assumeutxo then return heights end
  for height, _ in pairs(network.assumeutxo) do
    heights[#heights + 1] = height
  end
  table.sort(heights)
  return heights
end

--------------------------------------------------------------------------------
-- Campaign AssumeUTXO Loader (HASHHOG_CAMPAIGN_ASSUMEUTXO)
--------------------------------------------------------------------------------

--- Verify a campaign entry's `base_tail_headers` band and read one ancestor out.
--
-- The band is an ASCENDING run of real, consecutive 80-byte block headers whose
-- LAST element is the snapshot base's own header, supplied because a
-- snapshot-bootstrapped node holds no header below the base (see the caller).
-- It is attacker-adjacent input that will be turned into a pinned consensus
-- constant, so NOTHING is taken on faith: every invariant that makes the band
-- self-proving is checked before a single field is read out of it.
--
--   * each element is exactly 160 hex chars / 80 bytes and deserialises;
--   * each header's prev_hash equals the double-SHA256 of its predecessor, so
--     the band is one unbroken chain and no element can be swapped;
--   * every header meets its OWN target and that target is within the
--     network's pow_limit (validation.check_proof_of_work's conditions 3+4,
--     Core pow.cpp DeriveTarget/CheckProofOfWorkImpl) -- forging a band that
--     links AND carries real work is the same cost as forging the chain;
--   * the last header hashes to the entry's declared blockhash, which is the
--     hash the snapshot's own commitment is keyed to, so the whole band is
--     anchored to a value the import path already verified;
--   * the band is no longer than the base height allows (it cannot start
--     below genesis).
--
-- Heights are implied, not supplied: the last header IS the base, so element
-- `idx` sits at `base_height - (n - idx)`.  That is why linkage has to hold for
-- the WHOLE band -- one missing link would silently shift every height below it.
--
-- @param raw_list table: the fixture's base_tail_headers array
-- @param base_height number: the entry's height (height of the LAST header)
-- @param base_blockhash string: the entry's blockhash, display-order hex
-- @param want_height number|nil: pre-base height to extract, nil for none
-- @param network table: network config (supplies pow_limit_bits)
-- @return table|nil, string|nil: {start_height, anchor={blockhash,timestamp,bits}|nil}
--                                 or nil + reason
local function verify_base_tail_headers(raw_list, base_height, base_blockhash,
                                        want_height, network)
  if type(raw_list) ~= "table" or raw_list[1] == nil then
    return nil, "base_tail_headers is not a non-empty array"
  end
  local n = #raw_list
  if n - 1 > base_height then
    return nil, string.format(
      "base_tail_headers has %d entries but the base height is only %d "
      .. "(the band would start below genesis)", n, base_height)
  end

  local serialize_mod = require("lunarblock.serialize")
  local types_mod     = require("lunarblock.types")
  local crypto_mod    = require("lunarblock.crypto")

  local start_height = base_height - (n - 1)
  local pow_limit = M.bits_to_target(network.pow_limit_bits)

  local prev_hash_le, last_hash, anchor

  for idx = 1, n do
    local hex = raw_list[idx]
    if type(hex) ~= "string" or #hex ~= 160 or hex:match("^%x+$") == nil then
      return nil, string.format(
        "base_tail_headers[%d] is not 160 hex chars / 80 bytes", idx)
    end
    local raw = hex:gsub("%x%x",
      function(byte_hex) return string.char(tonumber(byte_hex, 16)) end)
    local parse_ok, hdr = pcall(serialize_mod.deserialize_block_header, raw)
    if not parse_ok then
      return nil, string.format(
        "base_tail_headers[%d] failed to parse: %s", idx, tostring(hdr))
    end

    -- Linkage: this header's parent pointer must be the previous element.
    if prev_hash_le and hdr.prev_hash.bytes ~= prev_hash_le then
      return nil, string.format(
        "base_tail_headers[%d] prev-hash does not link to [%d]", idx, idx - 1)
    end

    -- Proof of work, on the header's own declared target.  Same two gates as
    -- validation.check_proof_of_work (which cannot be called from here --
    -- validation requires consensus).
    local hash = crypto_mod.hash256_type(raw)
    local target = M.bits_to_target(hdr.bits)
    if M.compare_targets(target, pow_limit) > 0
       or not M.hash_meets_target(hash.bytes, target) then
      return nil, string.format(
        "base_tail_headers[%d] (height %d) does not satisfy proof of work",
        idx, start_height + idx - 1)
    end

    prev_hash_le = hash.bytes
    last_hash = hash
    if want_height and start_height + idx - 1 == want_height then
      anchor = {
        blockhash = types_mod.hash256_hex(hash),
        timestamp = hdr.timestamp,
        bits      = hdr.bits,
      }
    end
  end

  local last_hex = types_mod.hash256_hex(last_hash)
  if last_hex ~= base_blockhash then
    return nil, string.format(
      "base_tail_headers ends at %s, which is not the entry blockhash %s",
      last_hex, base_blockhash)
  end

  return { start_height = start_height, anchor = anchor }
end

--- Merge a campaign entry that CONFIRMS an existing assumeutxo row (identical
-- height/blockhash/hash_serialized/m_chain_tx_count -- checked by the caller)
-- into that row.
--
-- The commitment fields are never touched.  Supplemental fields the campaign
-- entry carries (header, chain_work, base_mtp, base_tail_headers,
-- pre_base_ancestors) fill ONLY gaps in the existing row; a value that
-- differs from one the row already pins is a contradiction and refuses.  All
-- checks run before the first write, so a refused merge leaves the row as it
-- was.  A supplied base_header must also hash to the row's blockhash: it is
-- about to make a production row injectable, so it is not taken on faith.
--
-- @param existing table: the existing assumeutxo row (mutated on success)
-- @param entry table: the parsed campaign entry (same shape as a row)
-- @param base_header_hex string|nil: the fixture's raw base_header hex
-- @return table|nil, string|nil: list of filled field names, or nil + reason
local function merge_campaign_confirmation(existing, entry, base_header_hex)
  local function lower(v)
    if type(v) == "string" then return v:lower() end
    return v
  end

  if base_header_hex then
    local crypto_mod = require("lunarblock.crypto")
    local types_mod  = require("lunarblock.types")
    local raw = base_header_hex:gsub("%x%x",
      function(byte_hex) return string.char(tonumber(byte_hex, 16)) end)
    local got = types_mod.hash256_hex(crypto_mod.hash256_type(raw))
    if got:lower() ~= existing.blockhash:lower() then
      return nil, string.format(
        "its base_header hashes to %s, not the entry blockhash %s",
        got, existing.blockhash)
    end
  end

  if entry.header and existing.header then
    for _, k in ipairs({ "version", "prev_hash", "merkle_root",
                         "timestamp", "bits", "nonce" }) do
      if lower(existing.header[k]) ~= lower(entry.header[k]) then
        return nil, string.format(
          "its base_header contradicts the existing row's header (field %s)", k)
      end
    end
  end
  if entry.chain_work and existing.chain_work
     and lower(existing.chain_work) ~= lower(entry.chain_work) then
    return nil, string.format(
      "its chainwork %s contradicts the existing row's chain_work %s",
      entry.chain_work, existing.chain_work)
  end
  if entry.base_mtp and existing.base_mtp
     and existing.base_mtp ~= entry.base_mtp then
    return nil, string.format(
      "its base_mtp %s contradicts the existing row's base_mtp %s",
      tostring(entry.base_mtp), tostring(existing.base_mtp))
  end
  if entry.base_tail_headers and existing.base_tail_headers then
    local a, b = existing.base_tail_headers, entry.base_tail_headers
    if #a ~= #b then
      return nil, "its base_tail_headers contradict the existing row's band (length)"
    end
    for idx = 1, #a do
      if lower(a[idx]) ~= lower(b[idx]) then
        return nil, string.format(
          "its base_tail_headers contradict the existing row's band (element %d)", idx)
      end
    end
  end
  if entry.pre_base_ancestors and existing.pre_base_ancestors then
    for h, a in pairs(entry.pre_base_ancestors) do
      local pinned = existing.pre_base_ancestors[h]
      if pinned and (lower(pinned.blockhash) ~= lower(a.blockhash)
                     or pinned.timestamp ~= a.timestamp
                     or pinned.bits ~= a.bits) then
        return nil, string.format(
          "its pre-base ancestor at height %d (%s) contradicts the existing "
          .. "row's pinned ancestor (%s)", h, tostring(a.blockhash),
          tostring(pinned.blockhash))
      end
    end
  end

  -- No contradiction anywhere: fill the gaps.
  local filled = {}
  for _, k in ipairs({ "header", "chain_work", "base_mtp", "base_tail_headers" }) do
    if entry[k] ~= nil and existing[k] == nil then
      existing[k] = entry[k]
      filled[#filled + 1] = k
    end
  end
  if entry.pre_base_ancestors then
    existing.pre_base_ancestors = existing.pre_base_ancestors or {}
    for h, a in pairs(entry.pre_base_ancestors) do
      if existing.pre_base_ancestors[h] == nil then
        existing.pre_base_ancestors[h] = a
        filled[#filled + 1] = "pre_base_ancestors[" .. tostring(h) .. "]"
      end
    end
  end
  return filled
end

--- Load campaign-only assumeutxo entries from HASHHOG_CAMPAIGN_ASSUMEUTXO and
-- append them to `network`'s assumeutxo allowlist. Read ONCE at startup, after
-- network-params selection (see main.lua's main()). Unset or empty ⇒ this
-- function does exactly one os.getenv() and returns -- no table is copied or
-- mutated, bit-identical to today. See
-- receipts/CAMPAIGN-SNAPSHOT-TABLE-SPEC.md for the full schema + security
-- model (launcher-refusal-on-mainnet-P2P lives in tools/start_mainnet.sh,
-- uniform across all 10 impls, zero per-impl code).
--
-- Fixture JSON is an array of entries:
--   {height, blockhash, hash_serialized, m_chain_tx_count,
--    base_mtp?, base_header?, chainwork?, base_tail_headers?,
--    pre_base_ancestor?}
-- All hex fields are DISPLAY order (Core kernel/chainparams.cpp convention).
-- lunarblock's built-in tables (mainnet/regtest above) already store
-- hash_serialized/blockhash verbatim in that same display-order hex -- unlike
-- impls that key their table by internal byte order, lunarblock needs NO
-- byte-order conversion here; campaign hex is stored as-is.
--
-- Refuses (returns nil, error) on: missing/unreadable file, invalid JSON, a
-- malformed entry (bad hex length/height), a duplicate within the file, or a
-- collision with an existing entry (same height or same blockhash already
-- present) -- campaign data may never override a whitelisted production hash.
-- The one exception is an entry whose commitment (height, blockhash,
-- hash_serialized, m_chain_tx_count) is IDENTICAL to the existing row: that
-- is a confirmation, accepted without touching the commitment, and its
-- verified ancestry fills gaps in the row (merge_campaign_confirmation; any
-- contradiction with a value the row already pins still refuses).
--
-- @param network table: the network config to append into (the RUNNING
--                        network's table, already selected by the caller).
-- @return number|nil, string|nil: count of entries loaded (0 if the flag is
--                                  unset), or nil, error-message on failure.
function M.load_campaign_assumeutxo(network)
  local path = os.getenv("HASHHOG_CAMPAIGN_ASSUMEUTXO")
  if not path or path == "" then
    return 0  -- flag unset: no-op, bit-identical to today.
  end

  local f, ferr = io.open(path, "rb")
  if not f then
    return nil, "HASHHOG_CAMPAIGN_ASSUMEUTXO: cannot open " .. path .. ": " .. tostring(ferr)
  end
  local data = f:read("*a")
  f:close()

  local cjson = require("cjson")
  local decode_ok, entries = pcall(cjson.decode, data)
  if not decode_ok or type(entries) ~= "table" then
    return nil, "HASHHOG_CAMPAIGN_ASSUMEUTXO: invalid JSON in " .. path
  end

  local function is_hex(s, len)
    return type(s) == "string" and #s == len and s:match("^%x+$") ~= nil
  end

  if not network.assumeutxo then network.assumeutxo = {} end

  local loaded_heights = {}
  local confirmed_heights = {}
  local file_seen = {}
  for i, e in ipairs(entries) do
    if type(e) ~= "table" then
      return nil, string.format(
        "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d is not an object", i)
    end
    local height = e.height
    if type(height) ~= "number" or height <= 0 or height ~= math.floor(height) then
      return nil, string.format(
        "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d has invalid height", i)
    end
    if not is_hex(e.blockhash, 64) then
      return nil, string.format(
        "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) has invalid blockhash",
        i, height)
    end
    if not is_hex(e.hash_serialized, 64) then
      return nil, string.format(
        "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) has invalid hash_serialized",
        i, height)
    end
    if type(e.m_chain_tx_count) ~= "number" or e.m_chain_tx_count <= 0 then
      return nil, string.format(
        "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) has invalid m_chain_tx_count",
        i, height)
    end

    -- Refuse a duplicate inside the campaign file itself (by height OR
    -- blockhash), before any comparison with the existing table.
    local bh_lower = e.blockhash:lower()
    for _, prev in ipairs(file_seen) do
      if prev.height == height or prev.blockhash == bh_lower then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) duplicates an "
          .. "earlier entry in the same campaign file -- refusing to start",
          i, height)
      end
    end
    file_seen[#file_seen + 1] = { height = height, blockhash = bh_lower }

    -- Collision with an existing (built-in) entry: campaign data may never
    -- override a production hash. Checks both height (direct key collision)
    -- and blockhash (in case the campaign fixture disagrees with a built-in
    -- entry at a DIFFERENT height -- e.g. a stale/wrong fixture).
    --
    -- The ONE non-refusal: an entry whose whole commitment -- height,
    -- blockhash, hash_serialized AND m_chain_tx_count -- is IDENTICAL to the
    -- built-in row is not an override but a second source agreeing with the
    -- first (Core: an m_assumeutxo_data row is keyed by height+blockhash and
    -- the snapshot is checked against its hash_serialized; a byte-identical
    -- row adds no new trust). R4's rung at 910,000 was minted by dumping a
    -- Core clone there and came out equal to Core's own hardcoded anchor;
    -- refusing it BLOCKED the slice with the best provenance of any rung.
    -- Such an entry is a `confirms` of the existing row: the commitment is
    -- kept from the built-in, and only supplemental ancestry the built-in row
    -- lacks is filled in (see merge below) -- anything that contradicts a
    -- value the row already pins is still refused.
    local confirms = nil
    local existing_at_height = network.assumeutxo[height]
    if existing_at_height then
      local identical =
        type(existing_at_height.blockhash) == "string"
        and existing_at_height.blockhash:lower() == bh_lower
        and type(existing_at_height.hash_serialized) == "string"
        and existing_at_height.hash_serialized:lower() == e.hash_serialized:lower()
        and existing_at_height.m_chain_tx_count == e.m_chain_tx_count
      if not identical then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d collides with existing height %d "
          .. "(blockhash/hash_serialized/m_chain_tx_count differ from the existing "
          .. "entry) -- refusing to start", i, height)
      end
      confirms = existing_at_height
    end
    for existing_height, existing in pairs(network.assumeutxo) do
      if existing_height ~= height and type(existing.blockhash) == "string"
         and existing.blockhash:lower() == bh_lower then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d blockhash %s collides with "
          .. "existing height %d -- refusing to start",
          i, e.blockhash, existing_height)
      end
    end

    local entry = {
      hash_serialized = e.hash_serialized,
      m_chain_tx_count = e.m_chain_tx_count,
      blockhash = e.blockhash,
    }
    if e.base_mtp then entry.base_mtp = e.base_mtp end
    if e.chainwork then entry.chain_work = e.chainwork end
    if e.base_header then
      if not is_hex(e.base_header, 160) then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) has invalid base_header "
          .. "(want 160 hex chars / 80 bytes)", i, height)
      end
      -- Decompose the raw 80-byte header into lunarblock's native `.header`
      -- shape (hex-string sub-fields), matching the hand-filled 944183
      -- mainnet recovery entry above -- main.lua's snapshot forward-sync
      -- base-block-index injection (assumeutxo_for_blockhash + `.header` +
      -- `.chain_work`) reads that same shape regardless of which table
      -- populated it.
      local serialize_mod = require("lunarblock.serialize")
      local types_mod = require("lunarblock.types")
      local raw = e.base_header:gsub("%x%x",
        function(byte_hex) return string.char(tonumber(byte_hex, 16)) end)
      local parse_ok, hdr = pcall(serialize_mod.deserialize_block_header, raw)
      if not parse_ok then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) base_header failed to "
          .. "parse: %s", i, height, tostring(hdr))
      end
      entry.header = {
        version     = hdr.version,
        prev_hash   = types_mod.hash256_hex(hdr.prev_hash),
        merkle_root = types_mod.hash256_hex(hdr.merkle_root),
        timestamp   = hdr.timestamp,
        bits        = hdr.bits,
        nonce       = hdr.nonce,
      }
    end

    -- PRE-BASE ANCESTRY.  A snapshot-bootstrapped node holds no header below
    -- the base, so the first retarget boundary above it cannot resolve its
    -- period-first ancestor (boundary - 2016) from its own chain.  Core is
    -- never in this position: ActivateSnapshot (validation.cpp:5611-5616)
    -- REFUSES a snapshot whose base header is not already in a genesis-synced
    -- headers chain, and that precondition is exactly what lets pow.cpp:41-45
    -- assert(pindexFirst).  lunarblock deliberately accepts a base without
    -- synced headers -- the range-validation premise -- so it has to
    -- MATERIALISE that ancestor instead of assuming it.
    --
    -- Two optional sources, both merged into entry.pre_base_ancestors:
    --   base_tail_headers -- an ascending band of real consecutive 80-byte
    --                        headers ending at the base.  Fully verified
    --                        (linkage + PoW + it hashes to this entry's
    --                        blockhash) by verify_base_tail_headers BEFORE
    --                        anything is read out of it; the anchor the gate
    --                        needs is then read from the band at its own height.
    --   pre_base_ancestor -- a single hand-pinned {height, blockhash,
    --                        timestamp, bits} record (the original shape),
    --                        same trust model as the built-in tables (see
    --                        M.validate_assumeutxo_anchors).
    --
    -- Neither source weakens the gate.  An entry that supplies no usable
    -- ancestry is still loaded into the allowlist but stays NON-injectable:
    -- inject_snapshot_base refuses it at boot rather than forward-syncing into
    -- a chain whose first retarget boundary has no resolvable period-first
    -- ancestor.  That gate lives there (it sees the MERGED table) precisely so
    -- a campaign fixture cannot re-open the hole.
    local ancestors = nil
    if e.base_tail_headers ~= nil then
      -- There is at most ONE pre-base height any chain rooted at this base can
      -- ever ask for (consensus.required_pre_base_anchor_height), so the band
      -- is verified in full but only that height is pinned.
      local need = M.required_pre_base_anchor_height(network, height)
      local band, band_err = verify_base_tail_headers(
        e.base_tail_headers, height, e.blockhash, need, network)
      if not band then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) %s",
          i, height, band_err)
      end
      -- Keep the verified band on the entry so inject_snapshot_base can
      -- graft the real pre-base headers into the header index. Pinning the
      -- single retarget ancestor is not enough: GetMedianTimePast of the
      -- base needs the 11 headers ending at the base, and a truncated
      -- window (the base timestamp alone) false-rejects the first blocks
      -- above some seeds (mainnet 91,706 accepted, 91,707 time-too-old).
      entry.base_tail_headers = e.base_tail_headers
      if need and band.anchor then
        ancestors = { [need] = band.anchor }
        io.stdout:write(string.format(
          "[CAMPAIGN-ASSUMEUTXO] entry height %d: verified %d base_tail_headers "
          .. "(heights %d..%d, linkage + PoW, ends at the entry blockhash) -> "
          .. "pinned pre-base ancestor %d=%s\n",
          height, #e.base_tail_headers, band.start_height, height,
          need, band.anchor.blockhash))
        io.stdout:flush()
      elseif need then
        io.stderr:write(string.format(
          "[CAMPAIGN-ASSUMEUTXO] WARNING: entry height %d: base_tail_headers "
          .. "covers heights %d..%d, which does NOT include the required "
          .. "pre-base anchor height %d; the entry stays NON-injectable\n",
          height, band.start_height, height, need))
        io.stderr:flush()
      end
    end

    if e.pre_base_ancestor ~= nil then
      local a = e.pre_base_ancestor
      if type(a) ~= "table" then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) pre_base_ancestor is "
          .. "not an object", i, height)
      end
      if type(a.height) ~= "number" or a.height < 0 or a.height ~= math.floor(a.height)
         or a.height >= height then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) pre_base_ancestor.height "
          .. "must be a non-negative integer below the base height", i, height)
      end
      if not is_hex(a.blockhash, 64) then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) pre_base_ancestor.blockhash "
          .. "is invalid", i, height)
      end
      if type(a.timestamp) ~= "number" or a.timestamp <= 0
         or a.timestamp ~= math.floor(a.timestamp) then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) pre_base_ancestor.timestamp "
          .. "is invalid", i, height)
      end
      if type(a.bits) ~= "number" or a.bits <= 0 or a.bits ~= math.floor(a.bits) then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) pre_base_ancestor.bits "
          .. "is invalid (required even on non-BIP94 networks; pow.cpp:70-73)",
          i, height)
      end
      ancestors = ancestors or {}
      -- If base_tail_headers already produced an ancestor at this height the
      -- two must agree.  A disagreement means the fixture contradicts itself,
      -- and silently preferring either source would pin a value no check has
      -- corroborated -- refuse instead.
      local derived = ancestors[a.height]
      if derived and (derived.blockhash ~= a.blockhash
                      or derived.timestamp ~= a.timestamp
                      or derived.bits ~= a.bits) then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) pre_base_ancestor "
          .. "at height %d (%s) contradicts the ancestor derived from the "
          .. "verified base_tail_headers band (%s) -- refusing to start",
          i, height, a.height, a.blockhash, derived.blockhash)
      end
      ancestors[a.height] = {
        blockhash = a.blockhash,
        timestamp = a.timestamp,
        bits      = a.bits,
      }
    end
    if ancestors then entry.pre_base_ancestors = ancestors end

    if confirms then
      local filled, merr = merge_campaign_confirmation(confirms, entry, e.base_header)
      if not filled then
        return nil, string.format(
          "HASHHOG_CAMPAIGN_ASSUMEUTXO: entry %d (height %d) matches the existing "
          .. "commitment but %s -- refusing to start", i, height, merr)
      end
      io.stdout:write(string.format(
        "[CAMPAIGN-ASSUMEUTXO] entry height %d is IDENTICAL to the existing "
        .. "assumeutxo commitment (blockhash, hash_serialized, m_chain_tx_count) "
        .. "-- accepted as a confirmation; commitment kept, filled: [%s]\n",
        height, table.concat(filled, ",")))
      io.stdout:flush()
      confirmed_heights[#confirmed_heights + 1] = height
    else
      network.assumeutxo[height] = entry
    end
    loaded_heights[#loaded_heights + 1] = height
  end

  table.sort(loaded_heights)
  local height_strs = {}
  for i, h in ipairs(loaded_heights) do height_strs[i] = tostring(h) end
  table.sort(confirmed_heights)
  local confirmed_strs = {}
  for i, h in ipairs(confirmed_heights) do confirmed_strs[i] = tostring(h) end
  io.stdout:write(string.format(
    "[CAMPAIGN-ASSUMEUTXO] loaded %d entries from %s heights=[%s] "
    .. "(confirming existing: [%s])\n",
    #loaded_heights, path, table.concat(height_strs, ","),
    table.concat(confirmed_strs, ",")))
  io.stdout:flush()

  return #loaded_heights
end

return M
