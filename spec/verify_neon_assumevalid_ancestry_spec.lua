-- spec/verify_neon_assumevalid_ancestry_spec.lua
--
-- assumevalid condition 3 asks the assumevalid block's own ancestry (item
-- verify-neon-lunarblock-findings, Neon finding 18, claim 1).
--
-- Core v31.1 ConnectBlock (validation.cpp): scripts are skipped only if
--   it->second.GetAncestor(pindex->nHeight) == pindex
-- i.e. the block is an ancestor of the assumevalid block itself.
--
-- lunarblock master (076d240): is_ancestor_of_assumevalid checked
-- header_chain.height_to_hash[height] == hash, the best HEADER chain.  With
-- the assumevalid block on a side branch A and the best header chain B
-- forking below it, every B block up to the assumevalid height skipped its
-- scripts (an operator-set -assumevalid on regtest reaches this directly).

local consensus = require("lunarblock.consensus")
local types = require("lunarblock.types")

local FORK, AV_H, TIP = 100, 3000, 6000

local function id(tag, h)
  return string.format("%s%030x", tag, h)   -- 32 bytes
end
local function hexof(b) return types.hash256_hex(types.hash256(b)) end

-- Header index: common chain 0..FORK, best branch B FORK+1..TIP, side
-- branch A FORK+1..AV_H.  Entries carry header.prev_hash like HeaderChain's.
local function fake_chain()
  local hc = { headers = {}, height_to_hash = {}, header_tip_height = TIP }
  local function add(tag, h, parent_bytes, best)
    local b = id(tag, h)
    local x = hexof(b)
    hc.headers[x] = { height = h, header = { prev_hash = types.hash256(parent_bytes) } }
    if best then hc.height_to_hash[h] = x end
    return b
  end
  local prev = string.rep("\0", 32)
  for h = 0, FORK do prev = add("cc", h, prev, true) end
  local fork_parent = prev
  local p = fork_parent
  for h = FORK + 1, TIP do p = add("bb", h, p, true) end
  p = fork_parent
  for h = FORK + 1, AV_H do p = add("aa", h, p, false) end
  return hc
end

local function skip(av_tag, height, tag)
  local net = setmetatable({ assumevalid = hexof(id(av_tag, AV_H)),
                             min_chain_work = string.rep("00", 32) },
                           { __index = consensus.networks.regtest })
  local hc = fake_chain()
  local a, b, c = consensus.make_assumevalid_callbacks(net, hc)
  return consensus.should_skip_script_validation(net, height, hexof(id(tag, height)),
    a, b, c, string.rep("\255", 32), hc.header_tip_height)
end

describe("assumevalid ancestry (Core pindexAssumeValid->GetAncestor)", function()
  it("control: assumevalid on the best chain, its ancestor skips", function()
    assert.is_true(skip("bb", 2000, "bb"))
  end)

  it("control: assumevalid on the best chain, a common-prefix block skips", function()
    assert.is_true(skip("bb", 50, "cc"))
  end)

  it("assumevalid on a side branch: a best-chain block above the fork is verified", function()
    local s, why = skip("aa", 2000, "bb")
    assert.is_false(s, "skipped scripts of a block that is not an assumevalid ancestor")
    assert.equal("block not in assumevalid chain", why)
  end)

  it("assumevalid on a side branch: a best-chain block just above the fork is verified", function()
    assert.is_false(skip("aa", FORK + 1, "bb"))
  end)

  it("control: assumevalid on a side branch, a common-prefix block below the fork skips", function()
    assert.is_true(skip("aa", 50, "cc"))
    assert.is_true(skip("aa", FORK, "cc"))
  end)

  it("control: a block above the assumevalid height is verified", function()
    assert.is_false(skip("bb", AV_H + 1, "bb"))
  end)
end)
