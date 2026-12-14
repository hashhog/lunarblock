#!/usr/bin/env luajit
-- LunarBlock - Bitcoin full node in Lua
-- CLI & Application Entry Point

io.stdout:setvbuf("line")
io.stderr:setvbuf("line")

local VERSION = "0.1.0"

--------------------------------------------------------------------------------
-- Minimal argument parser (no external dependency)
--------------------------------------------------------------------------------

local function default_args()
  return {
    datadir = os.getenv("HOME") .. "/.lunarblock",
    network = "mainnet",
    rpcport = nil,  -- will default from network config
    rpcuser = "lunarblock",
    rpcpassword = "",
    -- --rpcauth USER:SALT$HASH (repeatable), Core's hashed-credential form.
    -- With no --rpcpassword the RPC server always writes <datadir>/.cookie
    -- and requires it: there is no unauthenticated mode.
    rpcauth = {},
    -- FIX-64 (W119): optional HTTPS/TLS termination for the RPC server.
    -- When BOTH paths are set, the JSON-RPC HTTP server wraps each accepted
    -- socket with luasec so traffic is TLS-encrypted (Core's httpserver.cpp
    -- pattern, mediated by libevent + OpenSSL).  When NEITHER is set, the
    -- server stays plaintext (backward-compat).  Mismatched (only one set) is
    -- a startup error.  Requires `luasec` (`luarocks install luasec` or
    -- `apt install lua-sec` on Debian/Ubuntu).
    rpc_tls_cert = nil,
    rpc_tls_key  = nil,
    port = nil,  -- will default from network config
    bind = nil,  -- nil = all interfaces (0.0.0.0 and [::]); --bind restricts
    maxpeers = 125,
    dbcache = 450,
    -- Script-check threads. Mirrors Bitcoin Core -par (init.cpp /
    -- chainstatemanager_args.cpp). 0 = auto (ncpus-1, cap 15);
    -- 1 = serial (no extra workers); N = N-1 extra workers after the
    -- Core "main thread counts" subtraction, which we implement as
    -- N C lua_State workers when N>=1 (the host lua_State waits).
    par = 0,
    connect = nil,
    testnet = false,
    regtest = false,
    printtoconsole = false,
    nowalletcreate = false,
    fallbackfee = nil,        -- Core -fallbackfee, BTC/kvB; nil = disabled (Core default 0)
    reindex = false,
    reindex_chainstate = false,
    daemon = false,
    asmap = nil,              -- Path to ASMap file for ASN-based IP bucketing (--asmap)
    jitprofile = false,
    jitverbose = false,
    prune = 0,  -- 0=disabled, 1=manual only, >=550=target MB
    rest = false,  -- Enable REST API
    restport = nil,  -- REST server port (default: 8080)
    -- ZMQ notification endpoints
    zmqpubhashblock = nil,
    zmqpubhashtx = nil,
    zmqpubrawblock = nil,
    zmqpubrawtx = nil,
    zmqpubsequence = nil,
    zmqpubhwm = 1000,  -- ZMQ high water mark
    nov2transport = false,  -- Disable BIP324 v2 transport
    peerbloomfilters = false, -- BIP-35 / NODE_BLOOM: matches Core DEFAULT_PEERBLOOMFILTERS=false (net_processing.h)
    peerblockfilters = false, -- BIP-157 / NODE_COMPACT_FILTERS: matches Core DEFAULT_PEERBLOCKFILTERS=false (init.cpp:993).
                              -- FIX-71 W121 BUG-2: gate plumbed but currently always false at advertisement time because
                              -- peer.lua:854 has no BIP-157 case branches (p2p.lua BIP157_P2P_DISPATCH_PRESENT=false).
                              -- When future P2P fix wave lands the dispatch + flips the flag, this CLI bit alone enables
                              -- the advertisement (assuming --blockfilterindex is also on, matching Core).
    import_blocks = nil,   -- Path to framed block file for import (or "-" for stdin)
    import_utxo = nil,     -- Path to Core-format UTXO snapshot file for AssumeUTXO import
    -- Operational-parity flags (mirrors Bitcoin Core init.cpp + util/system.cpp)
    pid = nil,             -- Path to PID file (default: <datadir>/lunarblock.pid)
    debug = nil,           -- Comma-separated debug categories (e.g. "net,mempool")
    log = nil,             -- Path to log file (default: <datadir>/debug.log)
    conf = nil,            -- Path to bitcoin.conf-style config file
    ready_fd = nil,        -- File descriptor for ready-signal (systemd-style)
    -- FIX-68 (W120 BUG-9): mempool full-RBF toggle.  Mirrors Bitcoin Core's
    -- -mempoolfullrbf, default TRUE per DEFAULT_MEMPOOL_FULL_RBF (Core v28+,
    -- policy/rbf.h).  When TRUE (default), accept_transaction skips BIP-125
    -- Rule 1 — any sufficiently-fee'd replacement is allowed, matching Core's
    -- cluster-mempool relay policy.  When FALSE, Rule 1 is enforced and
    -- non-signaling replacements are rejected with "conflicting tx does not
    -- signal RBF".  getmempoolinfo.fullrbf reads this value (honest).
    mempool_fullrbf = nil,  -- nil = take mempool.lua default; true/false override
    maxmempool = nil,       -- Core -maxmempool, megabytes (metric); nil = DEFAULT_MAX_MEMPOOL_SIZE
    -- Full-script-verification parity (mirrors Bitcoin Core's -assumevalid).
    -- Bitcoin Core ships a hard-coded assumevalid block hash and SKIPS script
    -- (signature) verification for every block that is an ancestor of it
    -- (validation.cpp ConnectBlock, GetBlockScriptFlags). Core lets the
    -- operator turn that optimization OFF with `-assumevalid=0`, forcing full
    -- signature verification of the ENTIRE chain from genesis. lunarblock
    -- exposes the same via --noassumevalid (bool) or --assumevalid=0. When set,
    -- network.assumevalid is cleared to nil so should_skip_script_validation()
    -- (consensus.lua) can NEVER return true → the script interpreter runs on
    -- every input of every block. This is the AV=0 full-replay knob the other
    -- nodes already have; it closes lunarblock's zero replay-coverage gap.
    noassumevalid = false,   -- true = disable assumevalid entirely (full script verify)
    assumevalid = nil,       -- optional hex override for the assumevalid hash; "0" == disable
    -- Self-address advertisement (Bitcoin Core -externalip / -discover).
    -- externalip: list of "<ip>[:port]" (repeatable / comma-separated); a bare
    -- IP is advertised with the P2P listen port.  discover: nil = default
    -- (on, but off when --externalip is given, Core init.cpp:815 soft-set).
    externalip = nil,
    discover = nil,
  }
end

--- Normalise args.externalip (CLI list and/or conf string, comma-separated)
-- into a flat list of trimmed, non-empty specs.
local function externalip_list(v)
  local out = {}
  if v == nil then return out end
  local items = type(v) == "table" and v or { v }
  for _, item in ipairs(items) do
    for part in tostring(item):gmatch("[^,]+") do
      part = part:match("^%s*(.-)%s*$")
      if part ~= "" then out[#out + 1] = part end
    end
  end
  return out
end

local function parse_args(argv)
  -- Snapshot defaults so conf-file merge can detect "still at default" cleanly.
  local args = default_args()
  local defaults = default_args()

  local i = 1
  while i <= #argv do
    local arg = argv[i]
    if arg == "--help" or arg == "-h" then
      print("Usage: lunarblock [OPTIONS]")
      print("")
      print("A Bitcoin full node in Lua")
      print("")
      print("Options:")
      print("  -d, --datadir DIR       Data directory (default: ~/.lunarblock)")
      print("  -n, --network NET       Network: mainnet, testnet, regtest (default: mainnet)")
      print("      --rpcport PORT      RPC server port")
      print("      --rpcuser USER      RPC username (default: lunarblock)")
      print("      --rpcpassword PW    RPC password (if unset, a random cookie is written to <datadir>/.cookie)")
      print("      --rpcauth U:SALT$H  Hashed RPC credential, as Core's share/rpcauth (repeatable)")
      print("      --rpc-tls-cert PATH PEM cert path (enables HTTPS; requires --rpc-tls-key)")
      print("      --rpc-tls-key PATH  PEM private-key path (requires --rpc-tls-cert)")
      print("      --port PORT         P2P listen port")
      print("      --bind ADDR[:PORT]  Bind P2P listen socket (repeatable; default 0.0.0.0 and [::])")
      print("      --maxpeers N        Maximum peer connections (default: 125)")
      print("      --maxconnections N  Alias for --maxpeers (Bitcoin Core name)")
      print("      --dbcache MB        Database cache size in MB (default: 450)")
      print("      --par N             Script-verification threads (0=auto, 1=serial, default 0)")
      print("      --connect IP:PORT   Connect to specific peer")
      print("      --testnet           Use testnet")
      print("      --regtest           Use regtest")
      print("      --printtoconsole    Print log to console")
      print("      --nowalletcreate    Do not create wallet on first run")
      print("      --fallbackfee AMT   Wallet fee rate (BTC/kvB) used when fee estimation has no data (default: 0 = disabled)")
      print("      --reindex           Rebuild UTXO set from blocks")
      print("      --reindex-chainstate Rebuild chainstate (UTXO set) from on-disk blocks")
      print("      --daemon            Run as daemon")
      print("      --jitprofile        Enable JIT profiling output")
      print("      --jitverbose        Enable verbose JIT compilation logging")
      print("      --prune N           Prune mode: 0=disabled, 1=manual, >=550=target MB")
      print("      --metricsport PORT  Prometheus metrics port (default: 9332, 0 = disabled)")
      print("      --metricsbind ADDR  Metrics listen address (default: 127.0.0.1; 0.0.0.0 = all interfaces)")
      print("      --rest              Enable REST API (no auth, read-only)")
      print("      --restport PORT     REST server port (default: 8080)")
      print("      --zmqpubhashblock ENDPOINT  Publish hashblock notifications")
      print("      --zmqpubhashtx ENDPOINT     Publish hashtx notifications")
      print("      --zmqpubrawblock ENDPOINT   Publish rawblock notifications")
      print("      --zmqpubrawtx ENDPOINT      Publish rawtx notifications")
      print("      --zmqpubsequence ENDPOINT   Publish sequence notifications")
      print("      --zmqpubhwm N               ZMQ high water mark (default: 1000)")
      print("      --nov2transport             Disable BIP324 v2 encrypted transport")
      print("      --asmap PATH                Path to ASMap file for ASN-based IP bucketing")
      print("      --peerbloomfilters BOOL     Advertise NODE_BLOOM and service BIP-35 mempool requests (default: 0)")
      print("      --txindex                   Maintain a full transaction index (txid → blockhash) for getrawtransaction")
      print("      --coinstatsindex            Maintain a per-height MuHash3072 UTXO-set stats index (enables gettxoutsetinfo at historical heights)")
      print("      --txospenderindex           Maintain a spent-outpoint -> spending-tx index (backs gettxspendingprevout confirmed-spend lookups)")
      print("      --blockfilterindex          Maintain a BIP-157/158 basic block-filter index (compact filters per block)")
      print("      --peerblockfilters BOOL     Advertise NODE_COMPACT_FILTERS service bit (default: 0; requires --blockfilterindex AND BIP-157 P2P dispatch)")
      print("      --import-blocks FILE        Import blocks from framed file (or - for stdin)")
      print("      --import-utxo FILE          Import UTXO snapshot from Core dumptxoutset file (AssumeUTXO)")
      print("      --pid PATH                  Path to PID file (default: <datadir>/lunarblock.pid)")
      print("      --debug CATS                Enable debug categories (comma-separated; e.g. net,mempool,1=all)")
      print("      --log PATH                  Path to log file (default: <datadir>/debug.log)")
      print("      --conf PATH                 Path to bitcoin.conf-style config file")
      print("      --ready-fd N                Write READY token to this FD when listeners are up")
      print("      --mempool-fullrbf BOOL      Mempool full-RBF policy (default: 1 = on, Core v28+ default)")
      print("      --maxmempool MB             Mempool memory limit in megabytes (default: 300)")
      print("      --noassumevalid             Disable assumevalid: verify every script/signature from genesis (AV=0 parity)")
      print("      --assumevalid HASH          Override assumevalid block hash; 0 disables (full script verification)")
      print("      --externalip IP[:PORT]      Own public address to advertise to peers (repeatable; bare IP = P2P listen port; implies --discover=0)")
      print("      --discover[=0|1]            Learn own public address from outbound peers (default: 1 unless --externalip)")
      print("      --version           Print version and exit")
      print("  -h, --help              Show this help message")
      os.exit(0)
    elseif arg == "--version" then
      print("LunarBlock v" .. VERSION)
      print("LuaJIT " .. (jit and jit.version or "unknown"))
      os.exit(0)
    elseif arg == "-d" or arg == "--datadir" then
      i = i + 1
      args.datadir = argv[i]
    elseif arg == "-n" or arg == "--network" then
      i = i + 1
      args.network = argv[i]
    elseif arg == "--rpcport" then
      i = i + 1
      args.rpcport = tonumber(argv[i])
    elseif arg == "--rpcuser" then
      i = i + 1
      args.rpcuser = argv[i]
    elseif arg == "--rpcpassword" then
      i = i + 1
      args.rpcpassword = argv[i]
    elseif arg == "--rpcauth" or arg:match("^%-%-rpcauth=") then
      local v = arg:match("^%-%-rpcauth=(.*)$")
      if not v then i = i + 1; v = argv[i] end
      args.rpcauth[#args.rpcauth + 1] = v
    elseif arg == "--rpc-tls-cert" or arg:match("^%-%-rpc%-tls%-cert=") then
      -- FIX-64 (W119): PEM cert path for HTTPS RPC.  Must be paired with
      -- --rpc-tls-key.  Mirrors Bitcoin Core's optional libevent+OpenSSL
      -- HTTPS termination in src/httpserver.cpp (Core's pattern is bind via
      -- evhttp_bind_socket_with_handle then wrap with SSL_CTX).  We use
      -- luasec instead; same shape: ssl.newcontext(params) + ssl.wrap(sock).
      local v = arg:match("^%-%-rpc%-tls%-cert=(.*)$")
      if v then args.rpc_tls_cert = v else i = i + 1; args.rpc_tls_cert = argv[i] end
    elseif arg == "--rpc-tls-key" or arg:match("^%-%-rpc%-tls%-key=") then
      -- FIX-64 (W119): PEM private-key path for HTTPS RPC.  Must be paired
      -- with --rpc-tls-cert.  No password-on-key support yet (Core's
      -- httpserver.cpp uses SSL_CTX_use_PrivateKey_file with PEM type and
      -- defers passphrase to the operator via SSL_CTX_set_default_passwd_cb;
      -- a follow-up can add --rpc-tls-key-passphrase if real deployments
      -- ever ship encrypted PEMs to lunarblock).
      local v = arg:match("^%-%-rpc%-tls%-key=(.*)$")
      if v then args.rpc_tls_key = v else i = i + 1; args.rpc_tls_key = argv[i] end
    elseif arg == "--port" then
      i = i + 1
      args.port = tonumber(argv[i])
    elseif arg == "--bind" or arg:match("^%-%-bind=") then
      -- Repeatable.  Default (unset) is all-interfaces 0.0.0.0 and [::].
      -- Passing --bind restricts the listener to the given address(es).
      local v = arg:match("^%-%-bind=(.*)$")
      if v == nil then i = i + 1; v = argv[i] end
      if not args.bind then args.bind = {} end
      args.bind[#args.bind + 1] = v
    elseif arg == "--maxpeers" or arg == "--maxconnections"
        or arg:match("^%-%-maxpeers=") or arg:match("^%-%-maxconnections=") then
      local v = arg:match("^%-%-maxpeers=(.*)$") or arg:match("^%-%-maxconnections=(.*)$")
      if v == nil then i = i + 1; v = argv[i] end
      args.maxpeers = tonumber(v)
    elseif arg == "--dbcache" then
      i = i + 1
      args.dbcache = tonumber(argv[i])
    elseif arg == "--par" or arg:match("^%-%-par=") then
      -- Core -par: 0=auto, negative=leave that many cores free, positive=
      -- script thread count. Lunarblock: set_script_check_workers gets
      -- the extra-worker count (par<=0 auto, par==1 serial=0 workers,
      -- par>=2 → par-1 C workers) matching Core's
      -- worker_threads_num = script_threads - 1.
      local v = arg:match("^%-%-par=(.*)$")
      if v == nil then i = i + 1; v = argv[i] end
      args.par = tonumber(v)
    elseif arg == "--connect" then
      i = i + 1
      args.connect = argv[i]
    elseif arg == "--testnet" then
      args.testnet = true
    elseif arg == "--regtest" then
      args.regtest = true
    elseif arg == "--printtoconsole" then
      args.printtoconsole = true
    elseif arg == "--nowalletcreate" then
      args.nowalletcreate = true
    elseif arg == "--fallbackfee" or arg:match("^%-%-fallbackfee=") then
      -- Core -fallbackfee=<amt>: BTC/kvB used by the wallet when fee
      -- estimation has no data. 0 (default) disables it: sends then fail
      -- with "Fee estimation failed. Fallbackfee is disabled...".
      -- Validated after the conf-file merge, so both sources are checked.
      local v = arg:match("^%-%-fallbackfee=(.*)$")
      if v == nil then i = i + 1; v = argv[i] end
      args.fallbackfee = v or ""
    elseif arg == "--reindex" then
      args.reindex = true
    elseif arg == "--reindex-chainstate" then
      args.reindex_chainstate = true
    elseif arg == "--daemon" then
      args.daemon = true
    elseif arg == "--jitprofile" then
      args.jitprofile = true
    elseif arg == "--jitverbose" then
      args.jitverbose = true
    elseif arg == "--nov2transport" then
      args.nov2transport = true
    elseif arg == "--asmap" or arg:match("^%-%-asmap=") then
      -- BUG-1 fix (W115 FIX-50): add --asmap CLI option for ASN-based bucketing.
      -- Mirrors Bitcoin Core's -asmap=<path> / -asmap (embedded) in init.cpp:540.
      local v = arg:match("^%-%-asmap=(.*)$")
      if v then
        args.asmap = v
      else
        i = i + 1
        args.asmap = argv[i]
      end
    elseif arg == "--peerbloomfilters" then
      i = i + 1
      local v = argv[i]
      args.peerbloomfilters = (v == "1" or v == "true" or v == "yes" or v == "on")
    elseif arg == "--peerblockfilters" or arg:match("^%-%-peerblockfilters=") then
      -- FIX-71 W121 BUG-2: opt-in to advertising NODE_COMPACT_FILTERS to
      -- peers.  Mirrors bitcoin-core init.cpp:993 -peerblockfilters.
      -- Setting this WITHOUT --blockfilterindex is a no-op (the gate in
      -- p2p.should_advertise_compact_filters() requires both).  Core
      -- treats the same combination as an init error; lunarblock chooses
      -- silent no-op to keep the gate simple and stay loud-error-free
      -- in the start_testnet4.sh / start_mainnet.sh paths.  Also
      -- requires p2p.BIP157_P2P_DISPATCH_PRESENT=true — currently false
      -- because peer.lua:854 has no BIP-157 case branches; the gate
      -- structurally returns false until the dispatch lands.
      local v = arg:match("^%-%-peerblockfilters=(.*)$")
      if v == nil then
        i = i + 1
        v = argv[i]
        args.peerblockfilters = (v == "1" or v == "true" or v == "yes" or v == "on")
      else
        args.peerblockfilters = (v == "1" or v == "true" or v == "yes" or v == "on")
      end
    elseif arg == "--txindex" or arg:match("^%-%-txindex=") then
      -- Pattern C0 (2026-05-06): enable inline txindex maintenance.
      -- Accepts "--txindex" (bare) or "--txindex=BOOL".  Mirrors
      -- bitcoin-core's -txindex CLI flag.  Default off; live mainnet
      -- runs unaffected unless the operator opts in on next restart.
      local v = arg:match("^%-%-txindex=(.*)$")
      if v == nil then
        args.txindex = true
      else
        args.txindex = (v == "1" or v == "true" or v == "yes" or v == "on")
      end
    elseif arg == "--coinstatsindex" or arg:match("^%-%-coinstatsindex=") then
      -- coinstatsindex (2026-06-08): per-height MuHash3072 UTXO accumulator.
      -- Enables gettxoutsetinfo "muhash" <height> for historical queries and
      -- reports in getindexinfo.  Accepts "--coinstatsindex" (bare) or
      -- "--coinstatsindex=BOOL".  Mirrors bitcoin-core's -coinstatsindex flag
      -- (DEFAULT_COINSTATSINDEX = false in Core).  Default off; fully inert
      -- when disabled (no extra work in connect/disconnect path).
      local v = arg:match("^%-%-coinstatsindex=(.*)$")
      if v == nil then
        args.coinstatsindex = true
      else
        args.coinstatsindex = (v == "1" or v == "true" or v == "yes" or v == "on")
      end
    elseif arg == "--txospenderindex" or arg:match("^%-%-txospenderindex=") then
      -- txospenderindex (2026-06-12): inline "spent outpoint -> spending tx"
      -- index.  Backs the CONFIRMED-spend path of gettxspendingprevout and is
      -- reported in getindexinfo.  Accepts "--txospenderindex" (bare) or
      -- "--txospenderindex=BOOL".  Mirrors bitcoin-core's -txospenderindex flag
      -- (DEFAULT_TXOSPENDERINDEX = false in Core).  Default off; fully inert
      -- when disabled (no extra work in connect/disconnect path).
      local v = arg:match("^%-%-txospenderindex=(.*)$")
      if v == nil then
        args.txospenderindex = true
      else
        args.txospenderindex = (v == "1" or v == "true" or v == "yes" or v == "on")
      end
    elseif arg == "--blockfilterindex" or arg:match("^%-%-blockfilterindex=") then
      -- BIP-157 Phase 2 (2026-05-07): enable inline block-filter index
      -- (basic GCS filter per block) maintained atomically with
      -- chainstate.  Accepts "--blockfilterindex" (bare) or
      -- "--blockfilterindex=BOOL".  Mirrors bitcoin-core's
      -- -blockfilterindex=basic CLI flag.  Default off; live mainnet
      -- IBD path is bit-for-bit unchanged unless the operator opts in
      -- on next restart.
      local v = arg:match("^%-%-blockfilterindex=(.*)$")
      if v == nil then
        args.blockfilterindex = true
      else
        args.blockfilterindex = (v == "1" or v == "true" or v == "yes"
                                 or v == "on" or v == "basic")
      end
    elseif arg == "--import-blocks" then
      i = i + 1
      args.import_blocks = argv[i]
    elseif arg == "--import-utxo" then
      i = i + 1
      args.import_utxo = argv[i]
    elseif arg == "--prune" then
      i = i + 1
      local prune_val = tonumber(argv[i])
      if not prune_val then
        io.stderr:write("--prune requires a numeric value\n")
        os.exit(1)
      end
      if prune_val < 0 then
        io.stderr:write("--prune cannot be negative\n")
        os.exit(1)
      end
      if prune_val > 1 and prune_val < 550 then
        io.stderr:write("--prune target must be 0, 1, or at least 550 MB\n")
        os.exit(1)
      end
      args.prune = prune_val
    elseif arg == "--metricsport" then
      i = i + 1
      args.metricsport = tonumber(argv[i])
    elseif arg == "--metricsbind" then
      i = i + 1
      args.metricsbind = argv[i]
    elseif arg == "--rest" then
      args.rest = true
    elseif arg == "--restport" then
      i = i + 1
      args.restport = tonumber(argv[i])
    elseif arg == "--zmqpubhashblock" then
      i = i + 1
      args.zmqpubhashblock = argv[i]
    elseif arg == "--zmqpubhashtx" then
      i = i + 1
      args.zmqpubhashtx = argv[i]
    elseif arg == "--zmqpubrawblock" then
      i = i + 1
      args.zmqpubrawblock = argv[i]
    elseif arg == "--zmqpubrawtx" then
      i = i + 1
      args.zmqpubrawtx = argv[i]
    elseif arg == "--zmqpubsequence" then
      i = i + 1
      args.zmqpubsequence = argv[i]
    elseif arg == "--zmqpubhwm" then
      i = i + 1
      args.zmqpubhwm = tonumber(argv[i])
    elseif arg == "--pid" or arg:match("^%-%-pid=") then
      -- Accept both "--pid PATH" and "--pid=PATH" (Bitcoin Core both forms).
      local v = arg:match("^%-%-pid=(.*)$")
      if v then args.pid = v else i = i + 1; args.pid = argv[i] end
    elseif arg == "--debug" or arg:match("^%-%-debug=") then
      local v = arg:match("^%-%-debug=(.*)$")
      if v then args.debug = v else i = i + 1; args.debug = argv[i] end
    elseif arg == "--log" or arg:match("^%-%-log=") then
      local v = arg:match("^%-%-log=(.*)$")
      if v then args.log = v else i = i + 1; args.log = argv[i] end
    elseif arg == "--conf" or arg:match("^%-%-conf=") then
      local v = arg:match("^%-%-conf=(.*)$")
      if v then args.conf = v else i = i + 1; args.conf = argv[i] end
    elseif arg == "--ready-fd" or arg:match("^%-%-ready%-fd=") then
      local v = arg:match("^%-%-ready%-fd=(.*)$")
      if v then args.ready_fd = tonumber(v) else i = i + 1; args.ready_fd = tonumber(argv[i]) end
    elseif arg == "--mempool-fullrbf" or arg:match("^%-%-mempool%-fullrbf=") then
      -- FIX-68 (W120 BUG-9): mempool full-RBF toggle.  Mirrors Bitcoin Core's
      -- -mempoolfullrbf option (init.cpp adds it via SetupServerArgs).  Default
      -- TRUE per DEFAULT_MEMPOOL_FULL_RBF (Core policy/rbf.h since v28).
      -- Accepts "0/1", "true/false", "yes/no", "on/off"; passing nothing
      -- after the bare flag is treated as "1" (enable).  Wired to mempool
      -- config below — getmempoolinfo.fullrbf then reflects the actual setting.
      local v = arg:match("^%-%-mempool%-fullrbf=(.*)$")
      if v == nil then
        -- Look ahead — if next arg is a known bool literal, consume it;
        -- otherwise treat bare "--mempool-fullrbf" as enable.
        local nxt = argv[i + 1]
        if nxt == "0" or nxt == "1" or nxt == "true" or nxt == "false"
           or nxt == "yes" or nxt == "no" or nxt == "on" or nxt == "off" then
          i = i + 1
          v = nxt
        else
          v = "1"
        end
      end
      args.mempool_fullrbf = (v == "1" or v == "true" or v == "yes" or v == "on")
    elseif arg == "--maxmempool" or arg:match("^%-%-maxmempool=") then
      -- Core -maxmempool=<n>: keep the mempool under n megabytes (metric) of
      -- DynamicMemoryUsage.  Core refuses a non-numeric or negative value.
      local v = arg:match("^%-%-maxmempool=(.*)$")
      if not v then i = i + 1; v = argv[i] end
      local mb = tonumber(v)
      if not mb or mb < 0 then
        io.stderr:write("Error: Invalid -maxmempool: '" .. tostring(v) .. "'\n")
        os.exit(1)
      end
      args.maxmempool = mb
    elseif arg == "--externalip" or arg:match("^%-%-externalip=") then
      -- Core -externalip=<ip>[:port]: our own public address to advertise.
      -- Repeatable and comma-separated.
      local v = arg:match("^%-%-externalip=(.*)$")
      if v == nil then i = i + 1; v = argv[i] end
      if not args.externalip then args.externalip = {} end
      args.externalip[#args.externalip + 1] = v
    elseif arg == "--discover" or arg:match("^%-%-discover=") then
      -- Core -discover: learn our public address from outbound peers.
      local v = arg:match("^%-%-discover=(.*)$")
      args.discover = (v == nil) or v == "1" or v == "true" or v == "yes" or v == "on"
    elseif arg == "--nodiscover" then
      args.discover = false
    elseif arg == "--noassumevalid" or arg:match("^%-%-noassumevalid=") then
      -- Full-script-verification parity with Bitcoin Core's -assumevalid=0.
      -- Bare "--noassumevalid" enables; "--noassumevalid=BOOL" is explicit.
      -- Clears network.assumevalid below so should_skip_script_validation()
      -- always returns false → the script interpreter verifies every input of
      -- every block (AV=0 full genesis→tip replay, matching the other nodes).
      local v = arg:match("^%-%-noassumevalid=(.*)$")
      if v == nil then
        args.noassumevalid = true
      else
        args.noassumevalid = (v == "1" or v == "true" or v == "yes" or v == "on")
      end
    elseif arg == "--assumevalid" or arg:match("^%-%-assumevalid=") then
      -- Bitcoin Core parity: -assumevalid=<hash> overrides the assumevalid
      -- block; -assumevalid=0 DISABLES the optimization (full script verify).
      -- We accept both "--assumevalid=VALUE" and "--assumevalid VALUE".
      local v = arg:match("^%-%-assumevalid=(.*)$")
      if v == nil then i = i + 1; v = argv[i] end
      if v == "0" then
        args.noassumevalid = true
      else
        args.assumevalid = v
      end
    else
      io.stderr:write("Unknown option: " .. arg .. "\n")
      os.exit(1)
    end
    i = i + 1
  end

  -- Conf-file merge.  CLI flags win; conf-file fills in remaining defaults.
  -- The network used for [section] gating is whichever the CLI selected
  -- (testnet/regtest flags applied below) — but since those flags also
  -- override `network` directly, we approximate by computing the effective
  -- network here.
  if args.conf then
    local effective_network = args.network
    if args.testnet then effective_network = "testnet" end
    if args.regtest then effective_network = "regtest" end
    local ok_ops, ops = pcall(require, "lunarblock.ops")
    if ok_ops then
      local conf, err = ops.parse_conf_file(args.conf, effective_network)
      if not conf then
        io.stderr:write(string.format(
          "Failed to read --conf=%s: %s\n", args.conf, tostring(err)))
        os.exit(1)
      end
      ops.apply_conf_to_args(args, defaults, conf)
    end
  end

  -- -fallbackfee (Core wallet.cpp): a value ParseMoney rejects refuses
  -- startup; one above HIGH_TX_FEE_PER_KB starts with a warning.
  if args.fallbackfee ~= nil then
    local ops = require("lunarblock.ops")
    local kvb, err, warn = ops.check_fallbackfee(args.fallbackfee)
    if not kvb then
      io.stderr:write("Error: " .. err .. "\n")
      os.exit(1)
    end
    if warn then io.stderr:write("Warning: " .. warn .. "\n") end
    args.fallbackfee_kvb = kvb
  end

  -- Self-advertisement: flatten --externalip and resolve the -discover
  -- default (Core init.cpp:815: -externalip soft-sets -discover=0).
  args.externalip = externalip_list(args.externalip)
  if args.discover == nil then
    args.discover = (#args.externalip == 0)
  end

  return args
end

--------------------------------------------------------------------------------
-- Block Import Mode
--------------------------------------------------------------------------------

local function run_import_blocks(args)
  local ffi = require("ffi")
  local consensus_mod = require("lunarblock.consensus")
  local storage_mod = require("lunarblock.storage")
  local utxo_mod = require("lunarblock.utxo")
  local validation = require("lunarblock.validation")
  local serialize = require("lunarblock.serialize")
  local types = require("lunarblock.types")

  -- Get network configuration
  local network = consensus_mod.networks[args.network]
  if not network then
    io.stderr:write("Unknown network: " .. args.network .. "\n")
    os.exit(1)
  end

  -- Create data directory
  local datadir = args.datadir
  if args.network ~= "mainnet" then
    datadir = datadir .. "/" .. args.network
  end
  require("lunarblock.fsutil").mkdir_p(datadir)  -- no shell

  print(string.format("import-blocks: network=%s datadir=%s source=%s",
    args.network, datadir, args.import_blocks))

  -- Initialize database
  local db = storage_mod.open(datadir .. "/chainstate", args.dbcache,
    { prune = (args.prune or 0) > 0 })

  -- Initialize chain state
  local chain_state = utxo_mod.new_chain_state(db, network)
  if args.txindex then
    chain_state:set_txindex_enabled(true)
  end
  if args.blockfilterindex then
    chain_state:set_filterindex_enabled(true)
  end
  chain_state:init()
  local tip_height = chain_state.tip_height or 0
  print(string.format("Chain tip at height %d, starting import", tip_height))

  -- Open input file
  local input
  if args.import_blocks == "-" then
    input = io.stdin
  else
    local err
    input, err = io.open(args.import_blocks, "rb")
    if not input then
      io.stderr:write("Cannot open file: " .. tostring(err) .. "\n")
      os.exit(1)
    end
  end

  -- Use C fread for efficient binary I/O via FFI
  pcall(ffi.cdef, [[
    typedef struct { void *_opaque; } FILE;
    size_t fread(void *ptr, size_t size, size_t count, FILE *stream);
    FILE *fdopen(int fd, const char *mode);
    int fileno(FILE *stream);
    int fclose(FILE *stream);
    FILE *fopen(const char *path, const char *mode);
  ]])

  local c_file
  if args.import_blocks == "-" then
    -- Use stdin file descriptor
    c_file = ffi.C.fdopen(0, "rb")
  else
    c_file = ffi.C.fopen(args.import_blocks, "rb")
  end
  if c_file == nil then
    io.stderr:write("Cannot open file via FFI\n")
    os.exit(1)
  end

  local frame_buf = ffi.new("uint8_t[8]")
  local imported = 0
  local skipped = 0
  local start_time = os.clock()
  local last_log_time = start_time
  local last_log_count = 0

  while true do
    -- Read frame header: [4 bytes height LE] [4 bytes size LE]
    local n = ffi.C.fread(frame_buf, 1, 8, c_file)
    if n == 0 then break end
    if n ~= 8 then
      io.stderr:write(string.format("Incomplete frame header: got %d bytes\n", tonumber(n)))
      break
    end

    local frame_height = frame_buf[0] + frame_buf[1] * 256 +
                         frame_buf[2] * 65536 + frame_buf[3] * 16777216
    local frame_size = frame_buf[4] + frame_buf[5] * 256 +
                       frame_buf[6] * 65536 + frame_buf[7] * 16777216

    if frame_size == 0 or frame_size > 4 * 1024 * 1024 then
      io.stderr:write(string.format("Invalid frame size %d at height %d\n", frame_size, frame_height))
      break
    end

    -- Read block data
    local block_buf = ffi.new("uint8_t[?]", frame_size)
    n = ffi.C.fread(block_buf, 1, frame_size, c_file)
    if tonumber(n) ~= frame_size then
      io.stderr:write(string.format("Incomplete block data at height %d: got %d of %d\n",
        frame_height, tonumber(n), frame_size))
      break
    end

    -- Skip blocks we already have
    if frame_height <= tip_height then
      skipped = skipped + 1
    else
      -- Convert to Lua string for deserialization
      local block_data = ffi.string(block_buf, frame_size)

      -- Deserialize the block
      local ok, block = pcall(serialize.deserialize_block, block_data)
      if not ok then
        io.stderr:write(string.format("Error deserializing block at height %d: %s\n",
          frame_height, tostring(block)))
        os.exit(1)
      end

      -- Compute block hash
      local block_hash = validation.compute_block_hash(block.header)

      -- Context-free validation: check_block with height for BIP-34.
      -- Operator-controlled import path still validates structural
      -- invariants (PoW, merkle, weight, BIP-34 height, per-tx sanity)
      -- so a corrupted or malicious .dat file is caught before chainstate
      -- is modified. skip_check_block=false (default).
      local ok_chk, chk_err = pcall(validation.check_block, block,
        chain_state.network, frame_height)
      if not ok_chk then
        io.stderr:write(string.format(
          "Error validating block at height %d: %s\n",
          frame_height, tostring(chk_err)))
        os.exit(1)
      end

      -- Connect block through unified accept_block pipeline.
      -- skip_check_block=true because we already validated above.
      -- skip_scripts=true: operator import for speed; no peer-supplied data.
      -- prev_block_mtp + get_block_mtp computed inside accept_block.
      local connect_ok, connect_err = chain_state:accept_block(
        block, frame_height, block_hash, {
          skip_check_block = true,
          skip_scripts     = true,
        })
      if not connect_ok then
        io.stderr:write(string.format("Error connecting block at height %d: %s\n",
          frame_height, tostring(connect_err)))
        os.exit(1)
      end

      imported = imported + 1

      -- Log progress periodically
      local now = os.clock()
      if now - last_log_time >= 10 or imported % 10000 == 0 then
        local elapsed = now - start_time
        local rate = (imported - last_log_count) / math.max(now - last_log_time, 0.001)
        print(string.format("import-blocks: height=%d imported=%d skipped=%d rate=%.1f blk/s",
          frame_height, imported, skipped, rate))
        last_log_time = now
        last_log_count = imported
      end
    end
  end

  -- Cleanup
  if args.import_blocks ~= "-" then
    ffi.C.fclose(c_file)
  end

  -- Close database (flushes on close)
  db.close()

  local elapsed = os.clock() - start_time
  local rate = imported / math.max(elapsed, 0.001)
  print(string.format("import-blocks complete: imported=%d skipped=%d elapsed=%.1fs rate=%.1f blk/s",
    imported, skipped, elapsed, rate))
end

--------------------------------------------------------------------------------
-- UTXO Snapshot Import Mode (AssumeUTXO)
--
-- Replaces the legacy HDOG-FFI fast path with a pure-Lua loader that
-- accepts Bitcoin Core's dumptxoutset wire format.  See utxo.lua
-- ChainState:load_snapshot for the parser.
--------------------------------------------------------------------------------

local function run_import_utxo(args)
  local consensus_mod = require("lunarblock.consensus")
  local storage_mod = require("lunarblock.storage")
  local utxo_mod = require("lunarblock.utxo")
  local types = require("lunarblock.types")

  -- Determine data directory
  local datadir = args.datadir
  if args.network ~= "mainnet" then
    datadir = datadir .. "/" .. args.network
  end
  require("lunarblock.fsutil").mkdir_p(datadir)  -- no shell

  print(string.format("import-utxo: network=%s datadir=%s source=%s",
    args.network, datadir, args.import_utxo))

  local network = consensus_mod.networks[args.network]
  if not network then
    io.stderr:write("import-utxo FAILED: unknown network " .. tostring(args.network) .. "\n")
    os.exit(1)
  end

  -- HASHHOG_CAMPAIGN_ASSUMEUTXO: the import path needs the campaign allowlist
  -- exactly as much as the daemon does, and used not to load it. main() reads
  -- the fixture right after network selection (see the comment there), but the
  -- --import-utxo branch returns BEFORE reaching that call, so a campaign
  -- snapshot arrived here with an empty allowlist: assumeutxo_for_blockhash()
  -- below missed, pre_base_height stayed nil, load_snapshot fell back to the
  -- fresh-datadir genesis tip (0), and the per-coin height guard killed the
  -- very first coin ("Bad snapshot data after deserializing 0 coins").
  -- Loading it here is strictly better than reaching for
  -- HASHHOG_UNSAFE_SNAPSHOT_HEIGHT: the campaign entry carries a real
  -- hash_serialized, so the commitment comparison at the bottom of this
  -- function RUNS instead of being skipped, and the import is reported
  -- VERIFIED rather than "NOT VERIFIED". Same call, same network table, same
  -- refuse-on-malformed/collision semantics as the daemon; unset (the default)
  -- is one os.getenv and a no-op. Only ONE of the two call sites ever runs per
  -- process -- import-utxo returns early -- so entries are never loaded twice.
  local campaign_count, campaign_err = consensus_mod.load_campaign_assumeutxo(network)
  if not campaign_count then
    io.stderr:write("import-utxo FAILED: HASHHOG_CAMPAIGN_ASSUMEUTXO error: "
      .. tostring(campaign_err) .. "\n")
    os.exit(1)
  end

  -- import-blocks (line 292) opens the same RocksDB at `datadir/chainstate`,
  -- and so does the daemon path (line 656). Without the `/chainstate` here,
  -- import-utxo wrote into a sibling DB at `datadir/` whose chain_tip was
  -- invisible to a subsequent daemon start and the snapshot UTXOs were
  -- effectively orphaned. Recovered manually 2026-05-01 by `mv`-ing the
  -- RocksDB files into `chainstate/`; this prevents the same trap on the
  -- next operator-driven snapshot import.
  local db = storage_mod.open(datadir .. "/chainstate")
  local cs = utxo_mod.new_chain_state(db, network)
  -- This import rewrites the whole UTXO set, so it may finish a snapshot load
  -- that an earlier run left half-written (ChainState:init refuses that
  -- datadir everywhere else).
  cs.resume_interrupted_snapshot_load = true
  cs:init()

  -- Peek the 51-byte snapshot metadata header BEFORE loading so we can
  -- resolve the snapshot's base height from the assumeutxo table and pass
  -- it to load_snapshot as base_height.  Without this, load_snapshot's
  -- per-coin height guard (Core validation.cpp:5814-5819 "Bad snapshot data
  -- after deserializing N coins") used effective_base_height = tip_height,
  -- which is 0 immediately after connect_genesis() on a fresh datadir.
  -- Every snapshot coin from a block > 0 then failed the guard, so the load
  -- aborted with "Bad snapshot data after deserializing 0 coins" on the very
  -- first coin.  We resolve the height here (the loaded-after lookup at the
  -- bottom of this function did the same thing, just too late to help the
  -- guard) and feed it in.
  local pre_base_height = nil
  -- The allowlisted commitment for the snapshot's base block, as 32 raw bytes
  -- in compute_utxo_hash order.  Handed to load_snapshot so a snapshot whose
  -- coins do not match it is refused in pass 1, BEFORE the live coins are
  -- wiped (Core: ActivateSnapshot checks hash_serialized before the snapshot
  -- chainstate is activated).  Checking it only after the load, as this path
  -- used to, left the mismatched set live with the marker cleared.
  local expected_set_hash = nil
  -- Set only when HASHHOG_UNSAFE_SNAPSHOT_HEIGHT bypassed the whitelist below;
  -- carried past the `do` block so the post-load chain-tip write can use it.
  local unsafe_base_height = nil
  do
    local hf = io.open(args.import_utxo, "rb")
    if not hf then
      db.close()
      io.stderr:write("import-utxo FAILED: cannot open snapshot file: "
        .. tostring(args.import_utxo) .. "\n")
      os.exit(1)
    end
    local header = hf:read(51)
    hf:close()
    if not header or #header < 51 then
      db.close()
      io.stderr:write("import-utxo FAILED: cannot read snapshot header\n")
      os.exit(1)
    end
    local meta, meta_err = utxo_mod.deserialize_snapshot_metadata(header)
    if not meta then
      db.close()
      io.stderr:write("import-utxo FAILED: " .. tostring(meta_err) .. "\n")
      os.exit(1)
    end
    local base_hex = types.hash256_hex(meta.base_blockhash)
    local _au_data, _au_height =
      consensus_mod.assumeutxo_for_blockhash(network, base_hex)
    if _au_height then
      pre_base_height = _au_height
      if _au_data and _au_data.hash_serialized then
        expected_set_hash = types.hash256_from_hex(_au_data.hash_serialized).bytes
      end
      print(string.format(
        "import-utxo: base block %s -> assumeutxo height %d",
        base_hex, _au_height))
    else
      -- HASHHOG_UNSAFE_SNAPSHOT_HEIGHT: development-only escape from the
      -- chainparams assumeutxo whitelist.  Core (and this node by default)
      -- only accepts snapshots whose base blockhash is a hardcoded trust
      -- anchor, because loadtxoutset is a trust shortcut for end users.
      -- Setting this variable to the snapshot's base height accepts ANY
      -- snapshot and takes that height on faith -- it exists so the fleet can
      -- validate arbitrary block ranges in parallel from a locally generated
      -- snapshot ladder, where correctness is established by checking the
      -- range's OUTPUT utxo hash against an independent commitment, not by
      -- trusting the input.  ONLY the whitelist membership requirement and its
      -- paired hardcoded `hash_serialized` comparison are bypassed; the header
      -- format/magic checks, the coin count, per-coin parsing, the per-coin
      -- height + MoneyRange guards and the trailing-data guard in
      -- utxo.lua:ChainState:load_snapshot all still run.  Unset (the default,
      -- and what ships) = unchanged behaviour.
      local raw_unsafe = os.getenv("HASHHOG_UNSAFE_SNAPSHOT_HEIGHT")
      local unsafe_digits = raw_unsafe and raw_unsafe:match("^%s*(%d+)%s*$")
      if raw_unsafe and raw_unsafe ~= "" and not unsafe_digits then
        db.close()
        io.stderr:write(string.format(
          "import-utxo FAILED: HASHHOG_UNSAFE_SNAPSHOT_HEIGHT=%q is not a "
          .. "block height\n", raw_unsafe))
        os.exit(1)
      end
      if unsafe_digits then
        unsafe_base_height = tonumber(unsafe_digits)
        pre_base_height = unsafe_base_height
        io.stderr:write(string.format(
          "import-utxo *** UNVERIFIED SNAPSHOT ACCEPTED *** "
          .. "HASHHOG_UNSAFE_SNAPSHOT_HEIGHT=%d bypassed the assumeutxo "
          .. "whitelist: base blockhash %s is NOT a chainparams trust anchor, "
          .. "so its hardcoded hash_serialized commitment does not exist and "
          .. "was NOT checked. Base height %d is taken on faith from the "
          .. "environment. DEVELOPMENT ONLY -- never enable this in "
          .. "production.\n",
          unsafe_base_height, base_hex, unsafe_base_height))
      else
        -- No assumeutxo entry for this base block and no explicit override:
        -- refuse before anything is written, exactly as loadtxoutset does
        -- (rpc.lua) and as Core's ActivateSnapshot does for a base blockhash
        -- with no m_assumeutxo_data entry (validation.cpp).  This path used
        -- to only warn and then load with no hash gate and the CURRENT TIP as
        -- the per-coin height bound, so on a datadir already past the base
        -- height any well-formed file replaced the live UTXO set and the run
        -- exited 0 ("NOT VERIFIED").  Same height derivation and wording as
        -- the RPC so operators and consensus-diff probes see one message.
        local base_height
        if base_hex == network.genesis_hash then
          base_height = 0
        elseif db.get_hash_by_height and cs.tip_height then
          for h = 0, cs.tip_height do
            local hh = db.get_hash_by_height(h)
            if hh and types.hash256_hex(hh) == base_hex then
              base_height = h
              break
            end
          end
        end
        db.close()
        io.stderr:write(string.format(
          "import-utxo FAILED: Assumeutxo height in snapshot metadata not "
          .. "recognized (%s) - refusing to load snapshot\n",
          base_height ~= nil and tostring(base_height) or "?"))
        os.exit(1)
      end
    end
  end

  local t0 = os.time()
  -- Pass base_height so the per-coin height guard uses the true snapshot
  -- height instead of the fresh-datadir genesis tip (0), and the allowlisted
  -- hash so a mismatch refuses before anything is written.  On a refusal
  -- nothing below runs: no chain tip, no snapshot record.
  -- Only the HASHHOG_UNSAFE_SNAPSHOT_HEIGHT branch above reaches here without
  -- an expected hash; it is the one caller allowed to say so.
  local ok, err = cs:load_snapshot(args.import_utxo, expected_set_hash,
    pre_base_height, nil, nil, nil, nil,
    { unsafe_unverified = (unsafe_base_height ~= nil) or nil })
  local elapsed = os.time() - t0

  if not ok then
    db.close()
    io.stderr:write("import-utxo FAILED: " .. tostring(err) .. "\n")
    os.exit(1)
  end

  -- Resolve assumeutxo height for the loaded base block.
  local tip_hex = types.hash256_hex(cs.tip_hash)
  local au_data, au_height = consensus_mod.assumeutxo_for_blockhash(network, tip_hex)
  if not au_height and unsafe_base_height then
    -- Whitelist bypassed above (HASHHOG_UNSAFE_SNAPSHOT_HEIGHT): the entry that
    -- normally supplies the base height does not exist, so take the height from
    -- the environment.  Without this the chain tip is never written and the
    -- imported snapshot is orphaned in the datadir.  au_data stays nil, so the
    -- hardcoded hash_serialized comparison below is skipped and the run reports
    -- "NOT VERIFIED".
    au_height = unsafe_base_height
  end
  if au_height then
    cs.tip_height = au_height
    db.set_chain_tip(cs.tip_hash, au_height, true)
    -- Record that this datadir starts at a snapshot: the bodies below the
    -- base are never downloaded, so the node must answer getblock /
    -- getchainstates / its service bits accordingly on every later boot.
    utxo_mod.write_snapshot_record(db, cs.tip_hash)
    if au_data and au_data.hash_serialized then
      print("import-utxo: blockhash matches assumeutxo height " .. au_height)
    end
  end

  -- Compute and display the resulting set hash.  This is the HASH_SERIALIZED
  -- pass over the whole UTXO set (Core's coinstats.cpp HashWriter path); on
  -- the ~190M-coin mainnet snapshot it is the dominant post-load cost, so we
  -- time it on its own line for operator visibility.
  local h0 = os.time()
  local set_hash, count = cs:compute_utxo_hash()
  local hash_elapsed = os.time() - h0
  -- Print the set hash in DISPLAY order (uint256::ToString, i.e. reversed),
  -- which is what Core's dumptxoutset/gettxoutsetinfo txoutset_hash, the
  -- chainparams/campaign `hash_serialized` field, and every other hashhog
  -- impl emit. This line used to loop over set_hash's raw bytes forwards and
  -- print INTERNAL order, so a correct import logged
  -- "set_hash=685e5326... MATCHES ... (hash_serialized=e3e6c52f...)" -- the
  -- same digest twice, byte-reversed, reading like a contradiction. Only the
  -- rendering changes: the equality test below still compares raw internal
  -- bytes (set_hash) against hash256_from_hex(hash_serialized), which reverses
  -- the display hex back to internal. Do NOT "fix" a future mismatch by
  -- flipping that comparison -- reversing one side twice would make the node
  -- accept snapshots it must reject.
  local set_hash_hex = types.hash256_hex(types.hash256(set_hash))

  db.close()

  -- Actually COMPARE the recomputed set hash against the whitelisted
  -- assumeutxo entry's hash_serialized, mirroring the RPC loadtxoutset
  -- strict gate (utxo.lua load_snapshot, "snapshot hash mismatch
  -- (hash_serialized)") and the background-chainstate re-verification (see
  -- utxo.lua activate_snapshot_with_background). Previously this CLI path
  -- only printed set_hash and always exited 0, silently accepting a
  -- mismatched snapshot -- issue #3.
  --
  -- au_data.hash_serialized is display-order hex (uint256.ToString
  -- convention); hash256_from_hex reverses it to compute_utxo_hash's raw
  -- byte order for a direct comparison against set_hash.
  if au_data and au_data.hash_serialized then
    local expected_hash = types.hash256_from_hex(au_data.hash_serialized).bytes
    if set_hash == expected_hash then
      print(string.format(
        "import-utxo complete: utxos=%d block=%s set_hash=%s MATCHES assumeutxo "
        .. "height %d (hash_serialized=%s) load_elapsed=%ds hash_elapsed=%ds",
        count, tip_hex, set_hash_hex, au_height, au_data.hash_serialized,
        elapsed, hash_elapsed))
    else
      io.stderr:write(string.format(
        "import-utxo FAILED: set_hash=%s MISMATCHES assumeutxo height %d "
        .. "expected hash_serialized=%s -- snapshot is NOT trustworthy, "
        .. "refusing to report success (utxos=%d block=%s load_elapsed=%ds "
        .. "hash_elapsed=%ds)\n",
        set_hash_hex, au_height, au_data.hash_serialized, count, tip_hex,
        elapsed, hash_elapsed))
      os.exit(1)
    end
  else
    -- No whitelist entry for this base block (already warned above at
    -- load time) -- nothing to verify against, so we can only report the
    -- computed hash, not confirm it.
    print(string.format(
      "import-utxo complete: utxos=%d block=%s set_hash=%s (NOT VERIFIED -- no "
      .. "assumeutxo entry for this base block) load_elapsed=%ds hash_elapsed=%ds",
      count, tip_hex, set_hash_hex, elapsed, hash_elapsed))
  end
end

--------------------------------------------------------------------------------
-- Module exports for testing
--------------------------------------------------------------------------------

local M = {}
M.VERSION = VERSION
M.parse_args = parse_args

--------------------------------------------------------------------------------
-- Main entry point
--------------------------------------------------------------------------------

-- Incremental LuaJIT GC tuning for steady-state mainnet tip-following.
-- LuaJIT defaults to pause=200 (wait until heap doubles) and stepmul=200; on a
-- multi-GiB live heap (headers + mempool + addrman) that allows multi-day,
-- multi-GiB dead-heap ramps between sweeps. Tightening pause to 115 (+15% live
-- threshold) and stepmul to 300 keeps dead-heap overhead bounded without any
-- stop-the-world collectgarbage("collect") stalls.
M.GC_PAUSE = 115
M.GC_STEPMUL = 300

function M.configure_gc()
  collectgarbage("setpause", M.GC_PAUSE)
  collectgarbage("setstepmul", M.GC_STEPMUL)
end

local function main()
  M.configure_gc()
  local socket = require("socket")
  local args = parse_args(arg)

  -- Override network from flags
  if args.testnet then args.network = "testnet" end
  if args.regtest then args.network = "regtest" end

  -- Check for import-utxo mode
  if args.import_utxo then
    run_import_utxo(args)
    return
  end

  -- Check for import-blocks mode
  if args.import_blocks then
    run_import_blocks(args)
    return
  end

  -- Block SIGHUP/SIGINT/SIGTERM BEFORE any thread exists (script-worker
  -- pool, storage, coin prefetch below): every later thread inherits the
  -- block, the kernel keeps the signal pending, and the main loop collects
  -- it with ops.poll_signals().  No FFI callback runs in signal context --
  -- that is what aborted the node with "PANIC: ... (bad callback)" on stop.
  do
    local sig_ok, sig_warn = require("lunarblock.ops").block_shutdown_signals()
    if not sig_ok then
      io.stderr:write("[signal] cannot block shutdown signals: "
        .. tostring(sig_warn) .. "\n")
    elseif sig_warn then
      io.stderr:write("[signal] WARNING: " .. sig_warn .. "\n")
    end
  end

  -- Load modules
  local consensus_mod = require("lunarblock.consensus")
  local storage_mod = require("lunarblock.storage")
  local sync_mod = require("lunarblock.sync")
  local fault = require("lunarblock.fault")
  local peerman_mod = require("lunarblock.peerman")
  local rpc_mod = require("lunarblock.rpc")
  local mempool_mod = require("lunarblock.mempool")
  local mempool_persist_mod = require("lunarblock.mempool_persist")
  local utxo_mod = require("lunarblock.utxo")
  local fee_mod = require("lunarblock.fee")
  local wallet_mod = require("lunarblock.wallet")
  local mining_mod = require("lunarblock.mining")
  local prune_mod = require("lunarblock.prune")
  local validation = require("lunarblock.validation")
  local p2p = require("lunarblock.p2p")
  local types = require("lunarblock.types")
  local serialize = require("lunarblock.serialize")
  local crypto = require("lunarblock.crypto")
  local blockfilter_mod = require("lunarblock.blockfilter")

  -- Get network configuration
  local network = consensus_mod.networks[args.network]
  if not network then
    io.stderr:write("Unknown network: " .. args.network .. "\n")
    os.exit(1)
  end

  -- HASHHOG_CAMPAIGN_ASSUMEUTXO: read ONCE at startup, right after network
  -- selection, appending campaign-only entries to the running network's
  -- assumeutxo allowlist. Unset -> load_campaign_assumeutxo does a single
  -- getenv and returns 0; no table is copied or mutated, bit-identical to
  -- today. Set -> refuses to start (not just warns) on a malformed fixture
  -- or a collision with a built-in entry -- campaign data may never override
  -- a whitelisted production hash. Launcher-level refusal on mainnet-P2P
  -- configs lives in tools/start_mainnet.sh (uniform across all 10 impls,
  -- zero per-impl code). See receipts/CAMPAIGN-SNAPSHOT-TABLE-SPEC.md.
  local campaign_count, campaign_err = consensus_mod.load_campaign_assumeutxo(network)
  if not campaign_count then
    io.stderr:write("HASHHOG_CAMPAIGN_ASSUMEUTXO error: " .. tostring(campaign_err) .. "\n")
    os.exit(1)
  end

  -- --noassumevalid / --assumevalid=0 : force full script verification.
  -- Clearing network.assumevalid to nil makes should_skip_script_validation()
  -- fail Condition 1 for EVERY block, so the script interpreter runs on every
  -- input from genesis onward (Bitcoin Core's -assumevalid=0 semantic).
  -- --assumevalid=<hash> instead overrides which block the shortcut trusts.
  -- Applied BEFORE make_assumevalid_callbacks() (which closes over
  -- network.assumevalid) so the callbacks see the effective value.
  if args.noassumevalid or args.assumevalid == "0" then
    network.assumevalid = nil
    print("assumevalid: DISABLED (--noassumevalid) — full script/signature "
      .. "verification for every block from genesis (AV=0 parity)")
  elseif args.assumevalid then
    network.assumevalid = args.assumevalid
    print("assumevalid: overridden to " .. args.assumevalid)
  end

  -- Apply default ports if not specified
  if not args.rpcport then args.rpcport = network.rpc_port end
  if not args.port then args.port = network.port end

  -- Create data directory
  local datadir = args.datadir
  if args.network ~= "mainnet" then
    datadir = datadir .. "/" .. args.network
  end
  require("lunarblock.fsutil").mkdir_p(args.datadir)  -- no shell
  require("lunarblock.fsutil").mkdir_p(datadir)  -- no shell

  print("LunarBlock v" .. VERSION .. " starting...")
  print("Network: " .. args.network)
  print("Data directory: " .. datadir)

  -- Announce the SHA-256 path. This exists because the accelerated path was
  -- silently absent for months: csrc/sha256_accel.c was never compiled (the
  -- Makefile `build` target printed "(no FFI helpers to build)"), so
  -- crypto.init_sha256_accel failed all five of its search paths and fell back
  -- to a full EVP_MD_CTX lifecycle per hash — twice per double-SHA, ~12-14 per
  -- transaction input, on the hottest path in the node. The loader is pcall'd
  -- and the fallback is correct, so NOTHING reported it. lib/*.so is
  -- gitignored and built by `make build`, so any deploy that skips that step
  -- silently takes the slow path again. Now it says so, every boot.
  do
    local ok, crypto_mod = pcall(require, "lunarblock.crypto")
    if ok and crypto_mod.sha256_hw_info then
      local hw = crypto_mod.sha256_hw_info()
      if hw == "generic" then
        print("SHA-256: GENERIC (no acceleration) — run `make build` to compile "
              .. "lib/sha256_accel.so; measured ~2.9x on double-SHA")
      else
        print("SHA-256: hardware-accelerated (" .. hw .. ")")
      end
    end
  end

  -- Script verification worker pool (Core CCheckQueue). LuaJIT cannot
  -- share a lua_State across threads, so each worker owns one and runs
  -- the same verify_input_script as the serial path. --par matches Core:
  -- 0=auto, 1=no extra workers, N=N-1 extra, negative=leave cores free.
  do
    local par = args.par or 0
    local ncpus = tonumber(os.getenv("LUNARBLOCK_NCPU"))
    if not ncpus then
      local f = io.open("/proc/cpuinfo", "r")
      local n = 0
      if f then
        for line in f:lines() do
          if line:match("^processor") then n = n + 1 end
        end
        f:close()
      end
      ncpus = n > 0 and n or 1
    end
    local script_threads = par
    if script_threads <= 0 then
      -- 0 = auto (ncpus); -k = ncpus - k
      script_threads = script_threads + ncpus
    end
    -- Subtract 1: the host lua_State counts as one script thread (it waits
    -- rather than helping, because FFI cannot re-enter the host state).
    local extra = script_threads - 1
    if extra < 0 then extra = 0 end
    if extra > 15 then extra = 15 end
    if extra == 0 then
      validation.set_script_check_workers(0)
      print("Script verification uses 0 additional threads (serial)")
    else
      local ok = validation.set_script_check_workers(extra)
      local got = validation.script_check_workers()
      if not ok or got < 1 then
        print("Script verification: worker lua_State bootstrap failed ("
          .. tostring(validation.script_check_boot_error())
          .. ") — serial fallback")
      else
        print("Script verification uses " .. tostring(got) .. " additional threads")
        if got < extra then
          -- A partially started pool is safe (a job claimed by a worker
          -- without a lua_State reports INTERNAL and the host re-runs it --
          -- never a script failure), but it is slower: say so.
          print(string.format("WARNING: only %d of %d script-check workers bootstrapped (%s)",
            got, extra, tostring(validation.script_check_boot_error())))
        end
      end
    end
  end

  -- Operational helpers: daemon, PID file, logger, signals, ready-fd.
  -- Must run before storage open() because daemonize() closes inherited
  -- FDs (Bitcoin Core init.cpp does the same: AppInitMain calls
  -- DaemonizeIfRequested *before* OpenDataDirectory).
  local ops = require("lunarblock.ops")

  -- Default log path lives in datadir.  --log may override.
  local log_path = args.log or (datadir .. "/debug.log")
  -- Default PID path lives in datadir.  --pid may override.
  local pid_path = args.pid or (datadir .. "/lunarblock.pid")

  -- --daemon: detach via double-fork.  Stdout/stderr get redirected to the
  -- log file inside the grandchild — anything we print BEFORE this call goes
  -- to the controlling terminal.  We DO NOT daemonize during import-blocks
  -- or import-utxo (those modes already returned early).
  if args.daemon then
    print("Daemonizing...")
    local ok, err = ops.daemonize({ log_path = log_path })
    if not ok then
      io.stderr:write("daemonize failed: " .. tostring(err) .. "\n")
      os.exit(1)
    end
    -- We're now in the grandchild.  io.stdout/io.stderr point at log_path
    -- (or /dev/null if no log was configured) via dup2.  Reset line-buffer
    -- mode that we set at the top of the file.
    io.stdout:setvbuf("line")
    io.stderr:setvbuf("line")
  end

  -- PID file: write our PID for ops scripts (start/stop_mainnet.sh).
  -- Bitcoin Core writes this in init.cpp after fork() but before main loop.
  local pid_ok, pid_err = ops.write_pid_file(pid_path)
  if not pid_ok then
    io.stderr:write(string.format("Warning: failed to write PID file %s: %s\n",
      pid_path, tostring(pid_err)))
  else
    print("PID file: " .. pid_path)
  end

  -- Build logger.  --debug=<cat>[,<cat>] gates per-category emission.
  local debug_cats = ops.parse_debug_cats(args.debug)
  local logger = ops.new_logger({
    log_file = (args.printtoconsole and not args.daemon) and nil or log_path,
    debug_cats = debug_cats,
    printtoconsole = args.printtoconsole,
  })
  local logger_ok, logger_err = logger:open()
  if not logger_ok then
    io.stderr:write(string.format(
      "Warning: failed to open log file %s: %s\n", log_path, tostring(logger_err)))
  end
  -- Stash on package.loaded so other modules can access it without an arg
  -- threading change.  (Most lunarblock modules use io.stdout directly today;
  -- migrating them to the category logger is a separate cleanup.)
  package.loaded["lunarblock.logger"] = logger
  if args.debug then
    print("Debug categories: " .. args.debug)
  end

  -- SIGHUP → reopen log file (logrotate).
  -- SIGTERM/SIGINT → graceful shutdown via the `running` flag below.
  -- Signal handlers run in async context; the main loop polls them.
  -- The actual `running` flag is created down at line ~1207 ("local running")
  -- — we install handlers there so the closure can mutate it.

  -- Enable JIT profiling if requested
  if args.jitprofile then
    local ok, jit_p = pcall(require, "jit.p")
    if ok then
      jit_p.start("vl", datadir .. "/jit_profile.txt")
      print("JIT profiling enabled, output to " .. datadir .. "/jit_profile.txt")
    else
      print("Warning: JIT profiling not available")
    end
  end
  if args.jitverbose then
    local ok, jit_v = pcall(require, "jit.v")
    if ok then
      jit_v.on(datadir .. "/jit_verbose.txt")
      print("JIT verbose logging enabled, output to " .. datadir .. "/jit_verbose.txt")
    else
      print("Warning: JIT verbose logging not available")
    end
  end

  -- Initialize database
  io.stdout:write("Opening database...\n"); io.stdout:flush()
  local db = storage_mod.open(datadir .. "/chainstate", args.dbcache,
    { prune = (args.prune or 0) > 0 })
  io.stdout:write("Database opened.\n"); io.stdout:flush()

  -- Initialize chain state
  io.stdout:write("Initializing chain state...\n"); io.stdout:flush()
  local chain_state = utxo_mod.new_chain_state(db, network, { dbcache = args.dbcache })

  -- Tip-change notifier for the wait-family RPCs (waitfornewblock /
  -- waitforblock / waitforblockheight).  Mirrors Bitcoin Core's WaitTipChanged
  -- kernel notification (KernelNotifications::blockTip).  notify() is wired
  -- below into ChainState's on_block_connected (IBD + post-IBD + submitblock/
  -- generate accept + reorg connect-half) and on_block_disconnected (reorg
  -- disconnect-half) callbacks; the RPC wait handlers poll its generation
  -- counter while pumping the main loop.  See src/tip_notifier.lua.
  local tip_notifier = require("lunarblock.tip_notifier").new()
  -- Pattern C0 (2026-05-06): enable txindex if requested.  Off by default
  -- so the live mainnet IBD path (which is intentionally not restarted in
  -- this fix wave) keeps the same hot loop.  When on, connect_block writes
  -- (txid → blockhash||height_le) into CF.TX_INDEX inside the per-block
  -- atomic batch, and disconnect_block deletes those keys symmetrically.
  if args.txindex then
    chain_state:set_txindex_enabled(true)
    io.stdout:write("txindex enabled (Pattern C0).\n"); io.stdout:flush()
  end
  -- BIP-157 Phase 2 (2026-05-07): enable filter index if requested.
  -- Off by default — see set_filterindex_enabled in src/utxo.lua.  When
  -- on, connect_block builds the BIP-158 basic filter and writes the
  -- filter+height-index entries plus the filter_last_header chain into
  -- the per-block atomic batch, and disconnect_block deletes them
  -- symmetrically (with prev_header rewind via Core's CustomRemove
  -- semantics).
  if args.blockfilterindex then
    chain_state:set_filterindex_enabled(true)
    io.stdout:write("blockfilterindex enabled (BIP-157 Phase 2).\n")
    io.stdout:flush()
  end
  -- coinstatsindex (2026-06-08): per-height MuHash3072 UTXO accumulator.
  -- Must be enabled BEFORE :init() so _csi_bootstrap() seeds the
  -- in-memory accumulator from the tip snapshot on startup.
  if args.coinstatsindex then
    chain_state:set_coinstatsindex_enabled(true)
    io.stdout:write("coinstatsindex enabled (per-height MuHash3072 UTXO stats).\n")
    io.stdout:flush()
  end
  -- txospenderindex (2026-06-12): inline spent-outpoint -> spending-tx index.
  -- Backs the confirmed-spend path of gettxspendingprevout.  Off by default
  -- (Core DEFAULT_TXOSPENDERINDEX = false).
  if args.txospenderindex then
    chain_state:set_txospenderindex_enabled(true)
    io.stdout:write("txospenderindex enabled (spent-outpoint -> spending-tx index).\n")
    io.stdout:flush()
  end
  chain_state:init()
  io.stdout:write(string.format("Chain state initialized: height=%d\n", chain_state.tip_height or -1)); io.stdout:flush()

  -- BUG-REPORT.md fix #3: post-restart consistency check + auto-rollback.
  -- Walk back from chain_tip up to 200 blocks; for each block, verify that
  -- its first ~5 non-coinbase transactions' inputs resolve to a UTXO in
  -- CF.UTXO or in the block's own undo data. If any block fails, roll back
  -- to the highest known-good height and let IBD re-apply.
  --
  -- This catches the post-EMFILE wedge class: a hard crash leaves
  -- chain_tip pointing at a block whose UTXO mutations didn't fully reach
  -- disk. Without this check, IBD continues from the inconsistent state
  -- and wedges thousands of blocks later when a tx finally references a
  -- lost UTXO (h=938344 on Apr 28). Skipped if --reindex-chainstate is
  -- requested (the reindex will rebuild from scratch anyway).
  if not args.reindex_chainstate and not args.reindex
      and chain_state.tip_height and chain_state.tip_height > 0 then
    io.stdout:write("Verifying chainstate consistency (last 200 blocks)...\n")
    io.stdout:flush()
    local rolled, final_h, details = chain_state:verify_chainstate_consistency(200, 5)
    if details.found_inconsistency then
      io.stdout:write(string.format(
        "[CHAINSTATE-RECOVERY] Detected inconsistency: %s\n",
        tostring(details.reason)))
      if rolled > 0 then
        io.stdout:write(string.format(
          "[CHAINSTATE-RECOVERY] Auto-rollback successful: disconnected %d block(s); new tip h=%d\n",
          rolled, final_h))
      end
      if details.undo_missing then
        io.stdout:write(
          "[CHAINSTATE-RECOVERY] WARNING: rollback was incomplete (undo data unavailable). "
          .. "If IBD re-wedges, restart with --reindex-chainstate to rebuild from on-disk blocks.\n")
      end
      io.stdout:flush()
    else
      io.stdout:write(string.format(
        "Chainstate consistency check passed (tip h=%d).\n", final_h))
      io.stdout:flush()
    end
  end

  -- Initialize header chain
  io.stdout:write("Initializing header chain...\n"); io.stdout:flush()
  local header_chain = sync_mod.new_header_chain(network, db)
  header_chain:init()
  -- LB-2/LB-4: ChainState answers active-chain / ancestry questions
  -- (invalidateblock, has_invalid_ancestor, reconsiderblock) from the
  -- in-memory header index instead of walking storage to genesis.
  chain_state.header_index = header_chain

  -- Snapshot-boundary boot audit (sync.lua HeaderChain:audit_snapshot_boundary).
  -- accept_header only ever gates NEW headers, so a datadir that admitted a
  -- fabricated header at the first retarget boundary above the snapshot base
  -- through the pre-2026-08-09 skip_diffbits hole keeps it forever.  The audit
  -- recomputes the required nBits for that one height with the pinned pre-base
  -- anchor in place; a mismatch means the stored chain (and the persisted
  -- height index built from it) is not trustworthy.  Refuse to start.
  if header_chain.snapshot_audit_error then
    io.stderr:write("[ALERT] " .. tostring(header_chain.snapshot_audit_error) .. "\n")
    io.stderr:flush()
    os.exit(1)
  end

  io.stdout:write("Header chain initialized.\n"); io.stdout:flush()
  print(string.format("Chain tip: height=%d hash=%s",
    header_chain.header_tip_height,
    header_chain.header_tip_hash and types.hash256_hex(header_chain.header_tip_hash) or "none"
  ))

  -- AssumeUTXO snapshot forward-sync: inject the snapshot base block-index.
  --
  -- After a fresh `--import-utxo`, the chainstate tip is the snapshot base
  -- (e.g. mainnet 944183) but the header chain only has genesis, because the
  -- snapshot file does not carry the base block's header.  Without a
  -- connectable base block-index the node cannot forward-sync past the base:
  -- it would have to re-download every header from genesis, and even then the
  -- post-snapshot blocks hit the 3-layer stall (chainwork below min /
  -- parent-not-found / empty MTP window) documented in
  -- sync.lua::inject_snapshot_base.
  --
  -- We detect the condition (chainstate tip is a known assumeutxo base AND the
  -- header chain sits below it) and inject a connectable base block-index from
  -- the assumeutxo entry's `header` + `chain_work` fields.  Forward-sync then
  -- starts directly from the base (Core's assumeUTXO model; mirrors nimrod's
  -- header-persist approach).  This touches ONLY the forward path — the base
  -- is only ever extended upward and never participates in reorg.
  if chain_state.tip_hash and (chain_state.tip_height or -1) > (header_chain.header_tip_height or -1) then
    local tip_hex = types.hash256_hex(chain_state.tip_hash)
    local au_data, au_height = consensus_mod.assumeutxo_for_blockhash(network, tip_hex)
    if au_data and au_height and au_data.header and au_data.chain_work then
      local hdr = au_data.header
      local base_header = types.block_header(
        hdr.version,
        types.hash256_from_hex(hdr.prev_hash),
        types.hash256_from_hex(hdr.merkle_root),
        hdr.timestamp,
        hdr.bits,
        hdr.nonce
      )
      -- Sanity: the reconstructed header must hash to the snapshot base block
      -- hash. A mismatch means the assumeutxo `header` fields are wrong; we
      -- refuse to inject a forged base block-index rather than poison the
      -- header chain.
      local computed_hex = types.hash256_hex(validation.compute_block_hash(base_header))
      if computed_hex ~= tip_hex then
        io.stderr:write(string.format(
          "[assumeutxo] WARNING: base header for height %d hashes to %s, expected %s; "
          .. "NOT injecting base block-index (header chain will sync from genesis)\n",
          au_height, computed_hex, tip_hex))
      else
        -- Exact 256-bit parse (B1 fix): inject_snapshot_base now takes a 32-byte string.
        local base_work = consensus_mod.work_from_hex(au_data.chain_work)
        local injected, why, code = header_chain:inject_snapshot_base(
          au_height, chain_state.tip_hash, base_header, base_work)
        if not injected and code == "missing-pre-base-anchor" then
          -- Core-equivalent refusal.  ActivateSnapshot (validation.cpp:5611-
          -- 5624) will not activate a snapshot whose base is not already in a
          -- genesis-synced header chain; that precondition is what guarantees
          -- the retarget ancestors exist (pow.cpp:41-45 assert).  lunarblock
          -- substitutes a pinned pre-base anchor; without it the node would
          -- boot happily and only discover it cannot validate the nBits of the
          -- first retarget boundary 1300+ blocks later, after committing to
          -- the datadir.  Fail at BOOT, loudly.
          io.stderr:write(string.format(
            "[ALERT] [assumeutxo] REFUSING to inject snapshot base: %s\n", tostring(why)))
          io.stderr:flush()
          os.exit(1)
        end
        if injected then
          io.stdout:write(string.format(
            "[assumeutxo] injected snapshot base block-index: height=%d hash=%s "
            .. "chain_work=%s -> header chain forward-syncs from base\n",
            au_height, tip_hex, au_data.chain_work))
          io.stdout:flush()
          -- Keep peer_manager's advertised height in sync with the new header
          -- tip (set later from header_chain.header_tip_height, but make the
          -- intent explicit here for clarity).
          print(string.format("Header tip advanced to snapshot base: height=%d", au_height))
        else
          io.stdout:write(string.format(
            "[assumeutxo] base block-index NOT injected (%s); height=%d\n",
            tostring(why), au_height))
          io.stdout:flush()
        end
      end
    end
  end

  -- Snapshot-booted datadir (fresh inject above, or restart): if the held
  -- header chain below the base does not reach genesis, open the pre-base
  -- backfill; block connection is held until it links (sync.lua).
  header_chain:refresh_prebase_gap()

  -- A snapshot-bootstrapped datadir never fetches the block bodies below its
  -- snapshot base, so it cannot honour NODE_NETWORK ("I can serve any block").
  -- Core advertises NODE_NETWORK_LIMITED only while it has a historical
  -- (unfinished) chainstate, including after a restart (init.cpp:1947).  The
  -- persisted snapshot record is our record of that state; set the
  -- process-wide gate before any peer (or getnetworkinfo) reads it.
  do
    local snap_hash = utxo_mod.read_snapshot_record(db)
    p2p.set_history_incomplete(snap_hash ~= nil)
    if snap_hash ~= nil then
      print(string.format(
        "[assumeutxo] no block bodies below snapshot base %s: advertising "
        .. "NODE_NETWORK_LIMITED without NODE_NETWORK", types.hash256_hex(snap_hash)))
    end
  end

  -- --reindex (full): Bitcoin Core re-reads every blk*.dat file from disk
  -- and rebuilds BOTH the block index AND the chainstate (init.cpp
  -- LoadBlocksFromDisk → ActivateBestChain).  In lunarblock today, the
  -- block-body store is a RocksDB CF (CF.BLOCKS), keyed by block hash, that
  -- IS the block index — there's no separate "block.idx" to rebuild.  So
  -- --reindex effectively reduces to --reindex-chainstate (replay every
  -- block-body via connect_block).  The remaining gap is a *block-body*
  -- re-import from an external source (e.g. -loadblock=bootstrap.dat),
  -- which is a separate feature and is left as a TODO below.
  --
  -- TODO(ops): full --reindex including block-body re-import from external
  -- bootstrap.dat is not yet implemented.  Today --reindex == --reindex-
  -- chainstate.  When the import-blocks framing pipeline is wired into
  -- startup, this is where it would chain off args.reindex.
  if args.reindex and not args.reindex_chainstate then
    print("[reindex] no separate block-body store to rebuild; running --reindex-chainstate")
    args.reindex_chainstate = true
  end

  -- --reindex-chainstate: wipe CF.UTXO + CF.UNDO and replay every
  -- block-body in CF.BLOCKS via connect_block. Recovers from the
  -- chainstate-corruption wedge documented in
  -- project_lunarblock_wedge_2026_04_28.
  if args.reindex_chainstate then
    local reindex_target = header_chain.header_tip_height
    if not reindex_target or reindex_target < 1 then
      io.stderr:write("--reindex-chainstate: no header tip to replay against — abort\n")
      os.exit(1)
    end
    io.stdout:write(string.format(
      "[reindex-chainstate] starting: target_height=%d (header tip)\n",
      reindex_target))
    io.stdout:flush()
    local progress_fn = function(msg, height)
      if msg then
        io.stdout:write(string.format("[reindex-chainstate] %s\n", msg))
      else
        io.stdout:write(string.format("[reindex-chainstate] replayed %d / %d (%.1f%%)\n",
          height, reindex_target, 100 * height / reindex_target))
      end
      io.stdout:flush()
    end
    local ok, msg = chain_state:reindex_chainstate(reindex_target, progress_fn)
    if not ok then
      io.stderr:write(string.format("[reindex-chainstate] FAILED: %s\n", tostring(msg)))
      os.exit(1)
    end
    io.stdout:write(string.format("[reindex-chainstate] %s\n", tostring(msg)))
    io.stdout:write(string.format("[reindex-chainstate] resuming normal startup at h=%d\n",
      chain_state.tip_height))
    io.stdout:flush()
  end

  -- Initialize block pruner.  args.prune is the user-supplied --prune
  -- value: 0=disabled (default), 1=manual-only, >=550=automatic with
  -- target MB.  When disabled, pruner.maybe_prune is a no-op so the
  -- IBD path remains identical to the un-pruned default.
  local pruner = prune_mod.new({
    target_mb = args.prune or 0,
    storage = db,
  })
  if pruner.enabled then
    print(string.format(
      "Pruning enabled: mode=%s target=%d MB (keep newest %d blocks)",
      pruner.automatic and "automatic" or "manual",
      pruner.target_mb,
      pruner.automatic and pruner:target_blocks_to_keep() or -1))
  end

  -- Reorg-depth parity (2026-07-02): give the chainstate the pruner so its reorg
  -- orchestrator (accept_side_branch_block) knows whether to follow the most-
  -- work chain to ANY depth (archive, the default — Core parity) or bound the
  -- reorg at the retained undo window (pruned).  Archive nodes previously
  -- refused any >288-deep reorg = a Class-A consensus split.
  chain_state:set_pruner(pruner)

  -- Initialize block downloader for IBD
  local block_downloader = sync_mod.new_block_downloader(
    header_chain, db, network, { dbcache = args.dbcache })
  -- Same parity concern on the P2P download path: an archive node must fetch a
  -- deep competing fork's bridging bodies down to the true fork point so the
  -- reorg can fire (mirrors the orchestrator's unbounded archive walk).
  block_downloader.pruner = pruner
  -- Start downloading from after the current chain tip
  block_downloader.next_connect_height = chain_state.tip_height + 1
  block_downloader.next_download_height = chain_state.tip_height + 1

  -- Reorg-drop fix (part 1/2 gate): give the downloader a read-only view of the
  -- ACTIVE VALIDATED tip (chain_state) so _apply_fork_aware_floor can tell a
  -- genuine competing fork (header tip does NOT descend from our validated tip)
  -- apart from ordinary IBD where the header tip simply extends it.  Without
  -- this the fork walk — which keys off "body present in CF.BLOCKS" — misfires
  -- during early IBD (no bodies downloaded yet => every header looks like a
  -- missing fork body) and would wrongly rewind the download/connect cursors.
  -- The downloader holds chain_state only through callbacks, never directly, so
  -- this closure is the seam (same pattern as connect_callback / side_branch).
  block_downloader.active_tip_provider = function()
    return chain_state.tip_hash, chain_state.tip_height
  end

  -- Consensus-invalid blocks (Core BLOCK_FAILED_VALID / FAILED_CHILD).  The
  -- downloader marks them in the header chain on a P2P verdict; persist the
  -- marks in ChainState.invalid_blocks (the set invalidateblock /
  -- reconsiderblock / has_invalid_ancestor already use) so a restart never
  -- re-fetches them, and seed the header chain from that set at boot.
  block_downloader.invalid_block_callback = function(hashes)
    for _, h in ipairs(hashes) do
      chain_state.invalid_blocks[h.bytes] = true
    end
    chain_state:save_invalid_blocks()
  end
  for hash_bytes in pairs(chain_state.invalid_blocks or {}) do
    header_chain.failed[types.hash256_hex(types.hash256(hash_bytes))] = true
  end
  header_chain:recalculate_best_header()

  -- Build assumevalid callbacks once; they close over header_chain which is
  -- updated in-place as new headers arrive, so the lookup is always current.
  local av_in_index, av_is_ancestor, av_on_best_chain =
    consensus_mod.make_assumevalid_callbacks(network, header_chain)

  -- Wire up block connection callback to update UTXO chain state.
  -- The fourth parameter (caller_batch_fn) is the BUG-REPORT.md fix #2
  -- atomic-barrier hook from sync.lua: it adds the block-body write to
  -- connect_block's atomic batch so chain_tip + UTXO + UNDO + block body
  -- all commit together. Pre-2026-04-30 the body was put separately by
  -- sync.lua AFTER the callback, leaving a window where chain_tip could
  -- advance past a block whose body was missing on disk.
  block_downloader.connect_callback = function(block, height, block_hash, caller_batch_fn)
    -- During IBD, skip fsync on every block (nosync=true). The sync.lua loop
    -- issues a sync flush every utxo_flush_interval blocks (default 200).
    -- This avoids ~5ms of fsync latency per block, giving ~200x speedup for
    -- small early blocks.

    -- Compute skip_scripts via the real ancestor-check semantic (Bitcoin Core
    -- v28.0 ConnectBlock logic).  Regtest has assumevalid=nil so skip_scripts
    -- will always be false there, preserving full script verification.
    local block_hash_hex = types.hash256_hex(block_hash)
    local best_header_work = header_chain:get_chain_work()
    local best_header_height = header_chain.header_tip_height or 0
    local skip_scripts = consensus_mod.should_skip_script_validation(
      network, height, block_hash_hex,
      av_in_index, av_is_ancestor, av_on_best_chain,
      best_header_work, best_header_height
    )

    -- Wrap connect_block in pcall so we can discard partial in-memory
    -- mutations on failure. connect_block iterates through txns, calling
    -- coin_view:spend()/add() for each — those are immediate cache
    -- mutations. If a later tx in the same block fails validation
    -- (e.g. tapscript SCRIPT_SIZE), the flush at the end of connect_block
    -- never runs (so disk is consistent), but the cache is left holding
    -- spent entries and fresh adds. A retry would then see "Missing UTXO"
    -- on inputs whose UTXOs the cache thinks are spent. Calling
    -- coin_view:discard_dirty() drops every dirty cache entry; subsequent
    -- :get() calls fall back to disk and see the real (pre-attempt) state.
    --
    -- This closes the secondary symptom of the 944,186 wedge — see
    -- project_lunarblock_wedge_2026_04_28: tapscript SCRIPT_SIZE failed,
    -- then retries reported "Missing UTXO for input 1 of tx 98a09ed2..."
    -- because that input had been pre-spent in the cache during attempt 1.
    -- Route through accept_block (unified pipeline). sync.lua's
    -- connect_pending_blocks has already run validation.check_block with the
    -- correct height, so skip_check_block=true avoids a redundant pass here.
    -- accept_block will still compute prev_block_mtp and get_block_mtp
    -- correctly from storage, fixing the silent BIP-113 IsFinalTx + BIP-68
    -- time-based sequence-lock degradation that existed when connect_block
    -- was called directly with nil MTP args.
    -- accept_block can fail in two ways:
    --   (a) raise a Lua error via assert() (e.g. tapscript SCRIPT_SIZE fires
    --       inside connect_block) → pcall_ok=false, ok_or_err=error message.
    --   (b) return (nil, err_string) from a structured validation gate
    --       (e.g. connect_block: "prev_hash mismatch ...", "non-final
    --       transaction: bad-txns-nonfinal", "bad-cb-amount ...",
    --       "too-far-ahead", "bad-blk-sigops ..."). These paths return
    --       cleanly without raising. pcall_ok=true, accept_ok=nil, accept_err=string.
    -- Pre-fix, only (a) was handled — (b) silently fell through, sync.lua's
    -- pcall around connect_callback returned cb_ok=true, and
    -- connect_pending_blocks then ran `next_connect_height += 1` on a block
    -- that was NEVER connected. The local chain_state.tip_height stayed put
    -- (because connect_block bailed before its `self.tip_height = height`
    -- assignment), but next_connect_height marched past. Two heights later
    -- the scheduler attempted a block whose prev had never been applied,
    -- producing the 949207 wedge: "Missing UTXO for input 2 of tx
    -- 201efbc8..." where the missing UTXO was created in 949205, which
    -- silently dropped on a structured-error path.
    -- Both failure modes are now funnelled to the same handler: discard the
    -- partial in-memory cache mutations and raise so sync.lua's `if not
    -- cb_ok` branch fires and next_connect_height is NOT incremented.
    local pcall_ok, accept_ok, accept_err = pcall(chain_state.accept_block, chain_state,
      block, height, block_hash, {
        skip_check_block = true,    -- already validated by sync.lua above
        skip_scripts     = skip_scripts,
        nosync           = true,    -- IBD: caller-managed periodic flush
        caller_batch_fn  = caller_batch_fn,
      })
    if not pcall_ok then
      -- (a) A Lua error was raised (typically assert() inside connect_block).
      -- accept_ok is the error message in this case (pcall's 2nd return).
      -- Discard partial in-memory cache mutations from the failed attempt
      -- so a retry (or any sibling block) sees pre-attempt UTXO state.
      -- Disk is already consistent (no flush ran).
      chain_state.coin_view:discard_dirty()
      -- Re-raise so pcall in connect_pending_blocks catches it.
      error(string.format("Failed to connect block %d: %s", height, tostring(accept_ok)))
    end
    if not accept_ok then
      -- (b) Structured validation failure — accept_block returned (nil, err).
      -- Symmetric handling to the raised-error path above: drop dirty cache
      -- so retry sees clean state, then raise so sync.lua does NOT advance
      -- next_connect_height past a block whose UTXO mutations never landed.
      chain_state.coin_view:discard_dirty()
      error(string.format("Failed to connect block %d: %s", height, tostring(accept_err)))
    end
    -- Run the prune sweep AFTER the block is connected. maybe_prune is
    -- self-throttled (PRUNE_INTERVAL_BLOCKS) and capped per-call
    -- (MAX_DELETES_PER_SWEEP), so calling it on every connected block
    -- adds at most a hash-table check on the fast path. When --prune=0
    -- this is a single early-return.
    if pruner.enabled then
      pruner:maybe_prune(height)
    end
    -- Block announcement to peers moved to the on_block_connected chokepoint
    -- (see "Announce every newly connected tip" below) so it also covers the
    -- submitblock/generate and reorg connect paths, and is gated on Core's
    -- IsInitialBlockDownload rather than block_downloader.ibd_complete.
  end

  -- Initialize mempool
  -- FIX-68 (W120 BUG-9): plumb --mempool-fullrbf into mempool config.  When
  -- the CLI flag was provided (true or false), it wins; otherwise the
  -- module-level default (Mempool.fullrbf = DEFAULT_MEMPOOL_FULL_RBF = true)
  -- applies.  getmempoolinfo.fullrbf then mirrors the actual relay policy.
  local mempool = mempool_mod.new(chain_state, {
    -- Read the POLICY CONSTANTS, never hardcoded literals, so the live
    -- admission floor stays coupled to the values getmempoolinfo /
    -- getnetworkinfo display (HONEST FEE POLICY):
    --   max_mempool_size = DEFAULT_MAX_MEMPOOL_SIZE = 300*1000*1000 (metric MB,
    --     not the binary 300*1024*1024 = 314572800 the old literal produced);
    --   min_relay_fee    = DEFAULT_MIN_RELAY_FEE   = 100 sat/kvB (Core
    --     policy.h:70). This is the floor accept() ENFORCES at mempool.lua:1337
    --     (fee_rate_per_kb < self.min_relay_fee). Passing nil here would also
    --     fall through to the same defaults; we pass them explicitly to make the
    --     coupling obvious.
    max_mempool_size = args.maxmempool and (args.maxmempool * 1000 * 1000)
      or mempool_mod.DEFAULT_MAX_MEMPOOL_SIZE,
    min_relay_fee = mempool_mod.DEFAULT_MIN_RELAY_FEE,
    fullrbf = args.mempool_fullrbf,  -- nil => mempool uses DEFAULT_MEMPOOL_FULL_RBF
    -- W96/DoS: run PolicyScriptChecks (STANDARD flags) at relay time so that
    -- invalid-script txs are caught on mempool admission and NOT relayed to
    -- peers. Bitcoin Core's MemPoolAccept always runs PolicyScriptChecks +
    -- ConsensusScriptChecks (validation.cpp:1382-1384); without this the P2P
    -- `tx` handler (accept_transaction) admits and re-announces txs whose
    -- input scripts never executed — a relay-time DoS / invalid-tx-propagation
    -- vector. The flag defaults OFF only to keep mock-script test fixtures
    -- green; the production node MUST set it. Witness-path verification is
    -- still left to block-connect (see accept_transaction step 8e comment).
    verify_input_scripts = true,
  })

  -- Orphan tx pool (Core txorphanage parity).  Buffers up to 100 txs that
  -- arrived before their parent so we can re-evaluate them on parent
  -- arrival rather than dropping them on the floor and waiting for a
  -- re-announce.  Bounded by mempool_mod.MAX_ORPHAN_TRANSACTIONS,
  -- MAX_ORPHAN_TX_SIZE and MAX_ORPHANS_PER_PEER (see src/mempool.lua).
  local orphan_pool = mempool_mod.new_orphan_pool()

  -- GAP3 fix — reorg-drop part 2.  Route the passive P2P block path through
  -- the EXISTING side-branch / reorg orchestrator (the SAME path the
  -- submitblock RPC uses, rpc.lua) so a heavier competing fork delivered over
  -- a live socket reorgs the active tip instead of being hard-rejected by
  -- connect_block's prev_hash check.  The block_downloader has no direct
  -- chain_state reference (it talks to it only via connect_callback); this
  -- closure gives it a side-branch entry point that closes over chain_state +
  -- mempool, mirroring how the connect_callback above closes over chain_state.
  --
  -- Contract (consumed by BlockDownloader:_route_fork_body in sync.lua):
  --   returns "extend"     when block.prev == active tip → caller uses its
  --                        NORMAL connect path (steady-state IBD/extension is
  --                        therefore byte-for-byte unaffected; the orchestrator
  --                        is not even consulted on that path).
  --   returns "connected"  when the side-branch became strictly heavier and the
  --                        reorg switched the active tip to this fork.
  --   returns "stored"     when the side-branch body was persisted but the
  --                        active chain is unchanged (fork not yet heavier).
  --   returns nil, err     for unknown-parent / reorg-depth-exceeded /
  --                        reorg-connect-failed / a malformed candidate.
  --
  -- Reference: bitcoin-core/src/validation.cpp ProcessNewBlock → AcceptBlock →
  -- ActivateBestChain.  Core stores every header-valid block and reorgs once
  -- cumulative work crosses the active tip; this is the lunarblock analog for
  -- the P2P entry point, reusing accept_side_branch_block verbatim.
  block_downloader.side_branch_callback = function(block, block_hash, fork_height)
    -- Steady-state fast path: the block extends the active validated tip.  This
    -- is NOT a side branch — tell the caller to use its normal connect path so
    -- IBD / steady-state extension stays on the unchanged code path and the
    -- reorg orchestrator is never invoked for ordinary blocks.
    if chain_state.tip_hash
        and types.hash256_eq(block.header.prev_hash, chain_state.tip_hash) then
      return "extend"
    end

    -- Side-branch path.  Validate the full block BEFORE handing it to the
    -- orchestrator so we never persist a malformed block (same ordering as the
    -- submitblock RPC).  Pass the fork body's ABSOLUTE height (from the header
    -- chain) so the height-dependent contextual gates inside check_block — most
    -- importantly the BIP-141 witness-commitment activation (segwit_active =
    -- height >= network.segwit_height) and BIP-34 — evaluate correctly.  The
    -- submitblock RPC passes nil here and so cannot validate a witness-bearing
    -- side branch; the P2P fork path always knows the height from the synced
    -- header chain, so we use it.
    local val_ok, val_err = pcall(validation.check_block, block, network, fork_height)
    if not val_ok then
      return nil, "check_block: " .. tostring(val_err)
    end
    if not val_err then
      return nil, "check_block returned false"
    end

    -- Hand off to the EXISTING reorg orchestrator (utxo.lua).  Pass the mempool
    -- so a reorg refills the disconnected-chain txs (Pattern B), exactly like
    -- the submitblock RPC.  skip_scripts=false: a competing fork delivered over
    -- P2P is fully script-verified on connect (no assumevalid shortcut for a
    -- reorg, matching the submitblock path).
    local result, sb_err = chain_state:accept_side_branch_block(
      block, block_hash,
      { skip_scripts = false, nosync = false, mempool = mempool }
    )
    if result == "connected" then
      -- Reorg fired.  Keep the mempool consistent with the new active tip,
      -- mirroring the submitblock RPC's post-reorg on_block_connected call.
      if mempool then
        local ok_mp = pcall(function() mempool:on_block_connected(block) end)
        if not ok_mp then
          print("[FORK-REORG] mempool on_block_connected failed (non-fatal)")
        end
      end
      return "connected"
    end
    -- "stored" → side-branch persisted, tip unchanged.
    -- nil, sb_err → unknown-parent / depth / connect failure.
    return result, sb_err
  end

  -- Bitcoin Core-compatible mempool.dat (kernel/mempool_persist.cpp).
  -- Load any prior dump now; persistence on shutdown is wired into the
  -- main-loop cleanup section below.
  local mempool_dat_path = datadir .. "/mempool.dat"
  do
    local f = io.open(mempool_dat_path, "rb")
    if f then
      f:close()
      local ok, stats_or_err = mempool_persist_mod.load(mempool, mempool_dat_path)
      if ok then
        print(string.format(
          "Loaded mempool.dat: %d accepted, %d failed, %d expired, %d already there",
          stats_or_err.count or 0, stats_or_err.failed or 0,
          stats_or_err.expired or 0, stats_or_err.already_there or 0))
      else
        print("Warning: failed to load mempool.dat: " .. tostring(stats_or_err))
      end
    end
  end

  -- Initialize ZMQ notifications (if any endpoints configured)
  local zmq_notifier = nil
  if args.zmqpubhashblock or args.zmqpubhashtx or args.zmqpubrawblock or
     args.zmqpubrawtx or args.zmqpubsequence then
    local zmq_mod = require("lunarblock.zmq")
    if zmq_mod.is_available() then
      zmq_notifier = zmq_mod.new_notification_manager({
        zmqpubhashblock = args.zmqpubhashblock,
        zmqpubhashtx = args.zmqpubhashtx,
        zmqpubrawblock = args.zmqpubrawblock,
        zmqpubrawtx = args.zmqpubrawtx,
        zmqpubsequence = args.zmqpubsequence,
        zmqpubhwm = args.zmqpubhwm,
      })
      if zmq_notifier.enabled then
        print("ZMQ notifications enabled")
        -- Wire up chain state callbacks for block notifications
        chain_state.callbacks.on_block_connected = function(block_hash, block)
          local block_data = serialize.serialize_block(block)
          zmq_notifier:on_block_connected(block_hash.bytes, block_data)
        end
        chain_state.callbacks.on_block_disconnected = function(block_hash)
          zmq_notifier:on_block_disconnected(block_hash.bytes)
        end
        -- Wire up mempool callback for tx removal notifications
        mempool.callbacks.on_tx_removed = function(txid_hex, _reason)
          local txid_bytes = types.hash256_from_hex(txid_hex)
          zmq_notifier:on_tx_removed(txid_bytes.bytes)
        end
      end
    else
      print("Warning: ZMQ notifications requested but libzmq not available")
    end
  end

  -- Initialize fee estimator
  local fee_estimator = fee_mod.new(144)
  local fee_est_path = datadir .. "/fee_estimates.dat"
  if fee_estimator:load(fee_est_path) then
    print("Loaded fee estimation data from " .. fee_est_path)
  end

  -- Wire fee estimator into mempool tx-removal callback.
  -- Wrap any existing callback (e.g. ZMQ) so both fire.
  -- Mirrors Core's removeTx(hash, inBlock=false): evicted/replaced/expired txs
  -- are recorded as failures in failAvg; "confirmed" and "test-accept" are skipped
  -- (tx_confirmed() handles confirmed txs; test-accept is a dry-run).
  local prev_on_tx_removed = mempool.callbacks.on_tx_removed
  mempool.callbacks.on_tx_removed = function(txid_hex, reason)
    fee_estimator:tx_removed(txid_hex, reason)
    if prev_on_tx_removed then
      prev_on_tx_removed(txid_hex, reason)
    end
  end

  -- Wire fee estimator into block-connected callback.
  -- Wrap any existing callback (e.g. ZMQ) so both fire.
  local prev_on_block_connected = chain_state.callbacks.on_block_connected
  chain_state.callbacks.on_block_connected = function(block_hash, block)
    -- Feed the fee estimator: record confirmations for tracked txs
    local height = chain_state.tip_height
    -- tx_confirmed is a no-op for a txid the estimator is not tracking, so
    -- with nothing tracked (IBD: empty mempool) skip hex-encoding every txid.
    if block and block.transactions and next(fee_estimator.unconfirmed) ~= nil then
      for _, tx in ipairs(block.transactions) do
        local txid = validation.compute_txid(tx)
        local txid_hex = types.hash256_hex(txid)
        fee_estimator:tx_confirmed(txid_hex, height)
      end
    end
    fee_estimator:on_block(height)
    -- Drain orphan pool: any orphan that named a tx in this block as a
    -- missing parent is now resolvable from the UTXO set.  Re-feed
    -- through the mempool acceptance pipeline; reject-on-persistent-fail
    -- is fine because we removed the orphan entry first.
    if orphan_pool and block and block.transactions then
      local resolved = orphan_pool:on_block_connected(block)
      for _, c in ipairs(resolved) do
        orphan_pool:remove(c.wtxid_hex)
        pcall(function()
          local accepted, reason = mempool:accept_transaction(c.tx)
          if mempool_mod.is_missing_inputs(reason) and not accepted then
            -- Still waiting on another parent: keep it orphaned.
            orphan_pool:add(c.tx, c.wtxid_hex, c.peer_id,
              mempool:missing_parents_for(c.tx))
          end
        end)
      end
      -- Time-based expiry: evict orphans older than ORPHAN_TX_EXPIRE_TIME
      -- (300 s / 5 min) whose parent chain never arrived.  Called here
      -- so expiry runs at most once per block (cheap, ~100 entries).
      -- Mirrors Core's LimitOrphans() age gate (txorphanage.cpp).
      orphan_pool:expire_stale()
    end
    -- Call previous callback (ZMQ, etc.)
    if prev_on_block_connected then
      prev_on_block_connected(block_hash, block)
    end
  end

  -- Wire the live mempool block-connect eviction into the block-connected
  -- callback chain, mirroring Bitcoin Core's CTxMemPool::removeForBlock from
  -- Chainstate::ConnectTip (validation.cpp:3073-3074: run after
  -- FlushStateToDisk, before SetTip). Without this, the only callers of
  -- Mempool:on_block_connected were the four RPC mining methods in rpc.lua
  -- (generateblock/generatetoaddress/submitblock) — the LIVE P2P/IBD
  -- block-connect path (ChainState:connect_block, utxo.lua:2502, which fires
  -- this callback at utxo.lua:3533 after the atomic chainstate batch commits
  -- and the tip advances) never evicted the now-confirmed txs, so a
  -- syncing/at-tip node's mempool grew without bound (the camlcoin
  -- 26,079-stuck-tx bug; camlcoin fix 72a372a). Installed unconditionally
  -- here (not gated on a wallet) right after the fee/orphan layer, in the
  -- lexical scope where both chain_state.callbacks and the live `mempool`
  -- upvalue are bound. Wrapped under pcall (best-effort): a mempool-side
  -- hiccup must never roll back an already-validated, already-connected
  -- block (Core runs removeForBlock after the chainstate flush). The four
  -- rpc.lua mempool:on_block_connected sites are deliberately left in place
  -- (generate*/submitblock stay self-sufficient); with this live wiring the
  -- submitblock-after-reorg case becomes a harmless idempotent double-evict
  -- (Mempool:on_block_connected guards each removal with
  -- `if self.entries[txid_hex]`, mempool.lua:1954, so a second pass no-ops).
  local prev_cb_for_mempool = chain_state.callbacks.on_block_connected
  chain_state.callbacks.on_block_connected = function(block_hash, block)
    if prev_cb_for_mempool then
      prev_cb_for_mempool(block_hash, block)
    end
    -- Evict the block's now-confirmed txs (+ in-mempool conflicts), clear
    -- their prioritisation, and reset the rolling-fee decay clock.
    local ok, err = pcall(function()
      mempool:on_block_connected(block)
    end)
    if not ok then
      io.stderr:write("mempool block-connect eviction error (non-fatal): " ..
        tostring(err) .. "\n")
    end
  end

  -- Initialize peer manager
  local peer_manager = peerman_mod.new(network, db, {
    maxpeers = args.maxpeers,
    max_peers = args.maxpeers,
    bind = args.bind,
    port = args.port,
    -- Core-semantic --connect: pin to ONLY the given peer, no auto-outbound
    -- fill (the block-downloader can stall on flaky DNS peers; a single
    -- reliable pinned peer avoids that).
    max_outbound = (args.connect and 0) or ((args.maxpeers == 0) and 0 or 8),
    nov2transport = args.nov2transport,
    peerbloomfilters = args.peerbloomfilters,
    -- BIP-159: when prune mode is enabled, peers see NODE_NETWORK_LIMITED
    -- in our outbound version handshake.  args.prune > 0 selects between
    -- archive-mode and limited-archive serving.
    prune_mode = (type(args.prune) == "number" and args.prune > 0),
    -- FIX-71 W121 BUG-2: NODE_COMPACT_FILTERS advertisement gate inputs.
    -- The gate function p2p.should_advertise_compact_filters() AND's
    -- three signals; the third (BIP157_P2P_DISPATCH_PRESENT) is module-
    -- level in p2p.lua and currently false because peer.lua:854 has no
    -- BIP-157 case branches.  When the future P2P fix wave lands the
    -- dispatch, no change is needed here — the module-level flag flips
    -- and the gate evaluates true (assuming the operator opted in via
    -- --peerblockfilters AND --blockfilterindex).
    peerblockfilters = args.peerblockfilters,
    blockfilterindex_enabled = args.blockfilterindex,
    data_dir = datadir,
    -- Self-address advertisement (Core -discover).
    discover = args.discover,
  })
  peer_manager.our_height = header_chain.header_tip_height

  -- Core -externalip: advertised with score LOCAL_MANUAL.  An unparseable
  -- value is fatal (Core InitError "Cannot resolve -externalip address");
  -- a non-routable one is ignored with a warning (Core AddLocal refuses it).
  for _, spec in ipairs(args.externalip or {}) do
    local ext_ip, ext_port = peerman_mod.parse_external_ip(spec)
    if not ext_ip then
      io.stderr:write("Error: cannot parse --externalip address '" .. spec .. "': "
        .. tostring(ext_port) .. "\n")
      os.exit(1)
    end
    if peer_manager:add_external_ip(ext_ip, ext_port) then
      print("externalip: advertising " .. spec)
    else
      print("WARNING: --externalip=" .. spec .. " is not publicly routable; ignored")
    end
  end

  -- IBD gate for the self-announcement (Core MaybeSendAddr checks
  -- !IsInitialBlockDownload()).  Core's IsInitialBlockDownload latches to
  -- false once the active tip has caught up AND is younger than
  -- DEFAULT_MAX_TIP_AGE (24h), and never re-enters IBD.  Same shape here:
  -- "caught up" is the block downloader's reached_tip/ibd_complete latch.
  do
    local ibd_latched_out = false
    peer_manager.is_ibd_func = function()
      if ibd_latched_out then return false end
      if not (block_downloader.reached_tip or block_downloader.ibd_complete) then
        return true
      end
      local entry = header_chain:get_header_at_height(chain_state.tip_height or 0)
      local ts = entry and entry.header and entry.header.timestamp
      if not ts or (os.time() - ts) > 24 * 60 * 60 then
        return true
      end
      ibd_latched_out = true
      return false
    end
  end
  -- Chain-sync-timeout probe locator (#72 row (4)): Core anchors this
  -- getheaders one block BELOW the work header (GetLocator(pprev),
  -- net_processing.cpp:5248) so a same-tip honest peer still answers
  -- with >=1 header. An empty locator (the old behavior) elicited
  -- nothing and guaranteed the eviction it was meant to avert.
  peer_manager.locator_provider = function()
    local h = math.max((header_chain.header_tip_height or 1) - 1, 0)
    return header_chain:build_locator_from_height(h)
  end

  -- Load ASMap for ASN-based IP bucketing (W115 FIX-50, BUG-25 startup log).
  -- --asmap PATH: load from disk.  No --asmap: skip (plain /16//32 bucketing).
  if args.asmap then
    local ok, asmap_err = peer_manager:load_asmap(args.asmap)
    if ok then
      -- BUG-25: log ASMap health on startup after loading.
      -- asmap_health_check also emits a log line to stderr internally.
      peer_manager:asmap_health_check()
    else
      io.stderr:write(string.format(
        "[asmap] WARNING: failed to load asmap from %s: %s\n",
        args.asmap, tostring(asmap_err)))
    end
  end

  -- Clear any stale bans from previous sessions (genesis hash was wrong,
  -- causing all peers to be banned — now fixed).
  peer_manager.banned = {}

  -- No automatic loopback dial at startup: Core only auto-dials addresses
  -- drawn from addrman, which never holds a non-routable one (AddSingle).  A
  -- local peer is reached through --connect / addnode, which are manual.

  -- Core MaybePunishNodeForBlock parity (net_processing.cpp): only genuinely
  -- consensus-INVALID header content is ban-worthy. A header that merely doesn't
  -- connect, is on a low-work chain, or has a slightly-future timestamp is an
  -- HONEST peer being ahead/behind or a transient sync state — Core's
  -- HandleUnconnectingHeaders / BLOCK_HEADER_LOW_WORK / BLOCK_TIME_FUTURE all
  -- handle these WITHOUT Misbehaving(). lunarblock instead 24h-banned on ANY
  -- header error (add_ban_score → misbehaving ignores the score and bans
  -- unconditionally), which filled banned.dat with 97 honest public IPs and
  -- emptied the addrman — the failure that forced the --connect loopback pin.
  local HEADERS_BAN_SUBSTRINGS = {
    "proof of work",          -- insufficient / invalid PoW (normal + presync/redownload)
    "difficulty transition",  -- invalid difficulty (presync/redownload)
    "non-continuous header",  -- presync/redownload
    "commitment",             -- exceeded-max / overrun / mismatch in presync/redownload
    "time-too-old",
    "time-timewarp",
    "bad-diffbits",
    "bad-version",
    "bad-prevblk",            -- builds on a failed block (Core BLOCK_INVALID_PREV)
  }
  local function headers_err_is_banworthy(err)
    for _, s in ipairs(HEADERS_BAN_SUBSTRINGS) do
      if string.find(err, s, 1, true) then return true end
    end
    return false
  end

  -- LB-5: feed Core's stale-tip / chain-sync-eviction machinery
  -- (CheckForStaleTipAndEvictPeers, ConsiderEviction).  Before this nothing
  -- in src/ called record_tip_update / set_peer_best_block / the in-flight
  -- tracker, so every peer's best block read as height 0 and every outbound
  -- peer was disconnected "outbound peer has old chain" ~22 min after it
  -- connected, and the tip looked stale forever (extra-outbound churn).
  peer_manager.active_tip_info = function()
    local th = chain_state.tip_hash
    local hx = th and (type(th) == "string" and th or types.hash256_hex(th)) or nil
    local e = hx and header_chain.headers[hx]
    return chain_state.tip_height, hx, e and e.total_work or nil
  end
  peer_manager.block_inflight_source = block_downloader
  -- The trickle reads the mempool sequence at each inv round so getdata
  -- serves a peer only the txs announced to it (Core m_last_inv_sequence).
  peer_manager.mempool = mempool
  -- A peer has shown us block `hx` (header known): raise its best known
  -- block (Core UpdateBlockAvailability).  `announce` = it was NEW to us and
  -- has more work than our tip (Core m_last_block_announcement).
  local function note_peer_has_block(peer, hx, announce)
    local e = hx and header_chain.headers[hx]
    if not e then return end
    peer_manager:note_peer_best_block(peer, e.height, hx, e.total_work)
    if announce then
      local tip = peer_manager:_our_tip()
      if peerman_mod._best_ge({ height = e.height, work = e.total_work }, tip)
          and not (tip.hash == hx) then
        peer_manager:record_peer_block_announcement(peer, hx)
      end
    end
  end
  -- Last header of a `headers` payload, as hex (nil for an empty message).
  local function last_header_hex(payload)
    local ok, n, off = pcall(function()
      local b = payload:byte(1)
      if not b then return 0, 1 end
      if b < 0xFD then return b, 2 end
      if b == 0xFD then return payload:byte(2) + payload:byte(3) * 256, 4 end
      return nil
    end)
    if not ok or not n or n == 0 then return nil end
    local start = off + (n - 1) * 81
    local hdr = payload:sub(start, start + 79)
    if #hdr ~= 80 then return nil end
    return types.hash256_hex(crypto.hash256_type(hdr))
  end

  -- Register P2P message handlers
  peer_manager:register_handler("headers", function(peer, payload)
    local accepted, err = header_chain:handle_headers(peer, payload)
    if not err then
      local ok_n, nerr = pcall(note_peer_has_block, peer, last_header_hex(payload),
        accepted and accepted > 0)
      if not ok_n then print("peer best-block note failed: " .. tostring(nerr)) end
    end
    if err then
      print("Invalid headers from " .. peer.ip .. ": " .. err)
      if header_chain.prebase_gap
         and string.find(err, "missing-ancestor-header", 1, true) then
        -- OUR gap, not the peer's fault: a header within 10 above the snapshot
        -- base needs a parent MTP window that lies below the band, and the
        -- pre-base backfill has not linked yet.  Keep the peer -- it is also
        -- the backfill source -- and keep the forward-sync latch on it, so
        -- the tick re-arm does not spin getheaders every loop.  Dropping it
        -- here made a band-less snapshot boot loop forever: every peer was
        -- disconnected right after its first headers reply, before the
        -- backfill could finish (regtest repro 2026-10-03).
        -- process_prebase_batch releases the latch once the backfill links,
        -- and forward sync re-arms with complete windows.
      elseif headers_err_is_banworthy(err) then
        -- genuine consensus-invalid header -> ban (Core Misbehaving)
        peer_manager:add_ban_score(peer, 100, err)
      else
        -- unknown parent / too many unconnecting / too-little-chainwork /
        -- time-too-new: drop the sync slot, NEVER 24h-ban (Core disconnect-only).
        peer_manager:disconnect_peer(peer, "headers (no-ban): " .. err)
      end
    elseif accepted and accepted > 0 then
      print(string.format("Accepted %d headers, tip now at height %d",
        accepted, header_chain.header_tip_height))
      peer_manager.our_height = header_chain.header_tip_height
      chain_state.header_tip_height = header_chain.header_tip_height
    end
  end)

  -- getheaders responder (Core net_processing.cpp ProcessGetHeaders).
  --
  -- Reorg-drop fix (state-gate / trigger): without this, lunarblock could
  -- only SYNC headers FROM a peer that serves them (Bitcoin Core) but could
  -- never SERVE its own active chain to a requesting lunarblock peer.  In a
  -- two-lunarblock topology — exactly the reorg proof, and any localhost fleet
  -- mesh — the node holding the heavier chain received the getheaders and
  -- silently dropped it (no handler registered), so the requesting node never
  -- learned the competing chain, the header tip never flipped, and the PART
  -- 1+2 reorg machinery (which keys off header_tip > active tip) was never
  -- triggered.  This serves headers along OUR active chain from the first
  -- locator hash we recognise, up to MAX_HEADERS_RESULTS or the stop hash —
  -- the standard full-node responsibility every Core peer already performs.
  peer_manager:register_handler("getheaders", function(peer, payload)
    local ok_p, req = pcall(p2p.deserialize_getheaders, payload)
    if not ok_p or not req then
      return  -- malformed; ignore (Core also tolerates a bad locator)
    end

    -- Core ProcessGetHeaders parity (peerman.getheaders_response): serve our
    -- ACTIVE chain after the locator fork point, and ALWAYS reply — an empty
    -- `headers` when there is nothing to send.
    peer:send_message("headers",
      peerman_mod.getheaders_response(req, header_chain, chain_state.tip_height))
  end)

  -- LB-1: a body found bad at CONNECT time (mutated copy recovered from
  -- pending, or a CheckBlock verdict) punishes the peer that SENT it (Core
  -- BlockChecked -> MaybePunishNodeForBlock via mapBlockSource), not the peer
  -- whose block happened to trigger the connect pass.
  block_downloader.punish_peer_callback = function(src_peer, reason)
    if src_peer and src_peer.state == "established"
        and sync_mod.should_punish_peer_for_block_error(reason) then
      peer_manager:add_ban_score(src_peer, 100, reason)
    end
  end

  peer_manager:register_handler("block", function(peer, payload)
    -- Process blocks both during IBD and at tip (for new blocks
    -- received via inv→getdata after IBD completes).
    local ok, err = block_downloader:handle_block(peer, payload)
    if not ok then
      local err_str = tostring(err)
      print(string.format("Block download error: %s", err_str))
      -- Bitcoin Core net_processing.cpp MaybePunishNodeForBlock:
      -- punish BLOCK_CONSENSUS / MUTATED / INVALID_HEADER / INVALID_PREV /
      -- MISSING_PREV. Deserialize is wire noise. Local RocksDB/ENOSPC and
      -- LuaJIT/FFI faults are not a peer fault — punishing them disconnected
      -- the only --connect feeder (900619 FFI __index, 2026-09-17; ENOSPC
      -- at 374505, 2026-09-12).
      if sync_mod.should_punish_peer_for_block_error(err_str) then
        peer_manager:add_ban_score(peer, 100, err_str)
      end
    end
  end)

  peer_manager:register_handler("notfound", function(peer, payload)
    -- Handle notfound responses: remove blocks from inflight so they can
    -- be re-requested from different peers. Without this handler, the
    -- inflight entry lingers until timeout, delaying stall recovery.
    local items = p2p.deserialize_inv(payload)
    for _, item in ipairs(items) do
      if item.type == p2p.INV_TYPE.MSG_BLOCK or
         item.type == p2p.INV_TYPE.MSG_WITNESS_BLOCK then
        local hash_hex = types.hash256_hex(item.hash)
        block_downloader:handle_notfound(hash_hex, peer)
      elseif item.type == p2p.INV_TYPE.MSG_TX or item.type == p2p.INV_TYPE.MSG_WITNESS_TX then
        peer_manager:tx_request_notfound("txid", item.hash.bytes, peer)
      elseif item.type == p2p.INV_TYPE.MSG_WTX then
        peer_manager:tx_request_notfound("wtxid", item.hash.bytes, peer)
      end
    end
  end)

  peer_manager:register_handler("inv", function(peer, payload)
    local items = p2p.deserialize_inv(payload)
    local to_request = {}
    -- Core net_processing.cpp INV: block items only remember the LAST unknown
    -- hash (best_block); one getheaders goes out after the loop, through
    -- MaybeSendGetHeaders' per-peer HEADERS_RESPONSE_TIME limit, and the
    -- header-sync peer is not changed.  Calling start_sync per item sent one
    -- getheaders per entry (50,000 for a MAX_INV_SZ inv) and handed the
    -- global sync latch to whoever announced last (security finding H7).
    local best_block = nil
    for _, item in ipairs(items) do
      if item.type == p2p.INV_TYPE.MSG_TX or item.type == p2p.INV_TYPE.MSG_WITNESS_TX then
        local txid_hex = types.hash256_hex(item.hash)
        if not mempool:has(txid_hex) and peer_manager:claim_tx_request("txid", item.hash.bytes, peer) then
          to_request[#to_request + 1] = {
            type = p2p.INV_TYPE.MSG_WITNESS_TX,
            hash = item.hash,
          }
        end
      elseif item.type == p2p.INV_TYPE.MSG_WTX then
        -- BIP-339: wtxid-relay peers announce via MSG_WTX (=5); hash is wtxid.
        -- Look up by wtxid hex; if not in mempool, request via MSG_WTX getdata.
        local wtxid_hex = types.hash256_hex(item.hash)
        if not mempool:has_wtxid(wtxid_hex) and peer_manager:claim_tx_request("wtxid", item.hash.bytes, peer) then
          to_request[#to_request + 1] = {
            type = p2p.INV_TYPE.MSG_WTX,
            hash = item.hash,
          }
        end
      elseif item.type == p2p.INV_TYPE.MSG_BLOCK or item.type == p2p.INV_TYPE.MSG_WITNESS_BLOCK then
        -- Core UpdateBlockAvailability: an inv for a block we know raises the
        -- peer's best known block (LB-5).
        local block_hex = types.hash256_hex(item.hash)
        pcall(note_peer_has_block, peer, block_hex, false)
        if not header_chain.headers[block_hex] then
          best_block = block_hex
        end
      end
    end
    if best_block then
      header_chain:maybe_send_getheaders(peer)
    end
    -- Core net_processing.cpp:128: MAX_GETDATA_SZ=1000 — cap each outgoing
    -- getdata to 1000 items.  An inv from a peer can carry up to 50000 entries
    -- (MAX_INV_SZ); sending them all in one getdata violates the cap and risks
    -- the remote peer dropping the oversized request.
    local i = 1
    while i <= #to_request do
      local batch = {}
      local limit = math.min(i + p2p.MAX_GETDATA_SZ - 1, #to_request)
      for j = i, limit do
        batch[#batch + 1] = to_request[j]
      end
      peer:send_message("getdata", p2p.serialize_inv(batch))
      i = i + p2p.MAX_GETDATA_SZ
    end
  end)

  -- Forward declaration so the tx handler can recurse into orphan
  -- resolution after a successful parent accept.
  local try_resolve_orphans

  peer_manager:register_handler("tx", function(peer, payload)
    local ok, err = pcall(function()
      local tx = serialize.deserialize_transaction(payload)
      peer_manager:release_tx_request("txid", validation.compute_txid(tx).bytes)
      peer_manager:release_tx_request("wtxid", validation.compute_wtxid(tx).bytes)
      local accepted, reason = mempool:accept_transaction(tx)
      if accepted then
        -- Relay to other peers via the trickle queue (Poisson delay, BIP-339
        -- correct inv type: MSG_WTX for wtxid_relay peers, MSG_TX otherwise).
        -- Do NOT call peer_manager:broadcast() here — that sends immediately to
        -- all peers with MSG_WITNESS_TX (legacy) and leaks timing/origin info.
        local txid  = validation.compute_txid(tx)
        local wtxid = validation.compute_wtxid(tx)
        -- Pass tx object so peers with bloom filters can do per-peer filtering
        -- (BIP-37 FIX-37: queue_tx_announcement now accepts optional tx arg).
        peer_manager:queue_tx_announcement(txid, wtxid, tx)
        -- Track for fee estimation
        local txid_hex = types.hash256_hex(txid)
        local entry = mempool:get_entry(txid_hex)
        if entry then
          fee_estimator:track_tx(txid_hex, entry.fee_rate, chain_state.tip_height)
        end
        -- ZMQ notification for new transaction
        if zmq_notifier then
          zmq_notifier:on_tx_added(txid.bytes, payload)
        end
        -- Re-check orphan pool: any orphan that named this tx as a missing
        -- parent may now be admissible.  Iterates with cycle protection
        -- via the orphan_pool's removal on each loop.
        try_resolve_orphans(txid_hex)
      elseif mempool_mod.is_missing_inputs(reason) then
        -- TX_MISSING_INPUTS (Core txdownloadman_impl.cpp MempoolRejectedTx):
        -- buffer in the orphan pool so that when the parent arrives we can
        -- re-evaluate.  Bounded; rejections are silent.  This used to test
        -- the stale token "missing inputs" after mempool switched to Core's
        -- "bad-txns-inputs-missingorspent", so every child-before-parent tx
        -- was dropped and never retried.
        -- Use wtxid as primary key (BIP-339 / W99 G14): two transactions
        -- with the same txid but different witnesses are distinct orphans.
        local wtxid = validation.compute_wtxid(tx)
        local wtxid_hex = types.hash256_hex(wtxid)
        local missing = mempool:missing_parents_for(tx)
        local pid = (peer and peer.ip and peer.port)
                    and (peer.ip .. ":" .. peer.port) or "anonymous"
        orphan_pool:add(tx, wtxid_hex, pid, missing)
      else
        -- Log rejection if verbose
        local _ = reason
      end
    end)
    if not ok then
      -- Never punish the relaying peer for a tx.  Current Core
      -- (net_processing.cpp ProcessInvalidTx) calls Misbehaving() for no
      -- TxValidationResult, and an exception while processing a message is
      -- only logged (ProcessMessages catch).  A thrown error here is either a
      -- system fault (DB error, allocation failure, the AbortNode latch —
      -- says nothing about the tx) or a bug in our own handler/mempool code;
      -- dropping an honest peer for either just sheds good peers.
      if fault.is_system_fault(err) then
        print("tx handler: system fault (no penalty): " .. tostring(err))
      else
        print("tx handler: error processing tx (no penalty): " .. tostring(err))
      end
    end
  end)

  -- After a tx is accepted to the mempool, re-feed any orphans that
  -- listed it as a missing parent.  Worklist style with depth-bounded
  -- recursion: each accepted child is itself enqueued so transitive
  -- chains drain in one call.
  try_resolve_orphans = function(parent_txid_hex)
    local worklist = {parent_txid_hex}
    local seen = {}
    while #worklist > 0 do
      local cur = table.remove(worklist)
      if not seen[cur] then
        seen[cur] = true
        local children = orphan_pool:children_of(cur)
        for _, c in ipairs(children) do
          -- Always remove first; on persistent reject we don't want to
          -- keep retrying the same tx every time the parent re-resolves.
          -- Remove by wtxid_hex (primary key); add txid_hex to worklist
          -- so subsequent children_of() calls resolve grandchildren.
          orphan_pool:remove(c.wtxid_hex)
          local accepted, reason = mempool:accept_transaction(c.tx)
          if accepted then
            worklist[#worklist + 1] = c.txid_hex
            -- Core ProcessOrphanTx → RelayTransaction: an orphan that
            -- becomes valid is relayed like any other accepted tx.
            local txid = validation.compute_txid(c.tx)
            local wtxid = validation.compute_wtxid(c.tx)
            peer_manager:queue_tx_announcement(txid, wtxid, c.tx)
          elseif mempool_mod.is_missing_inputs(reason) then
            -- Another parent is still missing (Core keeps such a tx in the
            -- orphanage): re-buffer with the updated missing-parent set.
            orphan_pool:add(c.tx, c.wtxid_hex, c.peer_id,
              mempool:missing_parents_for(c.tx))
          end
        end
      end
    end
  end

  -- BIP 35: respond to "mempool" by sending inv of every txid in our mempool.
  -- Reference: bitcoin-core/src/net_processing.cpp ProcessMessage MEMPOOL handler
  -- (the "Only process received mempool messages if we advertise NODE_BLOOM"
  -- block).  We mirror that exactly: gate on the per-peer our_services flag,
  -- disconnect the peer if they ask without us advertising NODE_BLOOM (Core's
  -- "fDisconnect = true; return;" path), then enqueue all mempool entries via
  -- the existing trickle queue so the actual sends are spread across ticks
  -- and never block the single-threaded event loop on a giant walk.
  local bit = require("bit")
  peer_manager:register_handler("mempool", function(peer, _payload)
    -- Gate: did *we* advertise NODE_BLOOM to this peer? (Core's m_our_services
    -- check.)  Without it, Core treats the request as misbehavior and drops
    -- the peer.  We follow the same policy.
    local advertised_bloom = bit.band(peer.our_services or 0,
                                      p2p.SERVICES.NODE_BLOOM) ~= 0
    if not advertised_bloom then
      peer:disconnect("mempool request with bloom filters disabled")
      return
    end

    -- Walk the mempool once and queue every entry onto this peer's trickle
    -- queue.  _process_trickle() drains MAX_INV_PER_MSG entries per tick, so
    -- even a 30k-tx mempool fans out across the next few ticks without
    -- starving the event loop.
    local trickle_state = peer_manager._peer_trickle and
                          peer_manager._peer_trickle[peer.ip .. ":" .. peer.port]
    if not trickle_state then
      -- Peer not yet established or already torn down — nothing to do.
      return
    end
    local use_wtxid = peer.wtxid_relay
    for _, entry in pairs(mempool.entries) do
      local hash = use_wtxid and entry.wtxid or entry.txid
      trickle_state.inv_queue[#trickle_state.inv_queue + 1] = {
        hash = hash,
        is_wtxid = use_wtxid,
      }
    end
    -- Force the next trickle send to fire on the next tick rather than
    -- waiting up to OUTBOUND_INTERVAL/INBOUND_INTERVAL seconds — BIP-35
    -- semantics expect a prompt response.
    trickle_state.next_send_time = 0
  end)

  -- BIP-37 / BIP-111: bloom filter P2P dispatch (FIX-37).
  -- Reference: bitcoin-core/src/net_processing.cpp FILTERLOAD/FILTERADD/
  --            FILTERCLEAR handlers (4963-5033).
  --
  -- filterload / filteradd / filterclear are inbound messages (peer → us).
  -- When NODE_BLOOM is not in our advertised services, Core disconnects the
  -- peer immediately (fDisconnect = true).  We mirror that exactly via
  -- bloom_guard().  When NODE_BLOOM IS advertised the messages are parsed
  -- and stored in per-peer state for outbound tx INV filtering (Step 4)
  -- and merkleblock serving (Step 5 via getdata MSG_FILTERED_BLOCK below).

  local bloom = require("lunarblock.bloom")

  local function bloom_guard(peer, msg_type)
    -- bit was already required above for the mempool handler; require again is
    -- idempotent in Lua (returns cached module).
    local bit_mod = require("bit")
    local advertised_bloom = bit_mod.band(peer.our_services or 0,
                                          p2p.SERVICES.NODE_BLOOM) ~= 0
    if not advertised_bloom then
      peer:disconnect(msg_type .. " received but NODE_BLOOM not advertised (BIP-111)")
      return false
    end
    return true
  end

  peer_manager:register_handler("filterload", function(peer, payload)
    -- BIP-111: disconnect if we did not advertise NODE_BLOOM.
    if not bloom_guard(peer, "filterload") then return end

    -- Parse the filter payload (varstr(vData) || nHashFuncs || nTweak || nFlags).
    local f, err = bloom.parse_filterload(payload)
    if not f then
      -- Malformed payload — misbehave and disconnect (mirrors Core's
      -- Misbehaving(peer, "bad filterload message") path).
      peer:disconnect("filterload parse error: " .. tostring(err))
      return
    end

    -- BIP-37: reject oversized filters (IsWithinSizeConstraints).
    -- Core calls Misbehaving(peer, "too-large bloom filter") → fDisconnect.
    if not bloom.is_within_size_constraints(f) then
      peer:disconnect("filterload: filter exceeds size constraints (BIP-37)")
      return
    end

    -- Store the filter in per-peer state and enable filtered tx relay.
    peer.bloom_filter = f
    peer.relay_txes   = true
    print(string.format("[bloom] filterload from %s:%d (vdata_len=%d hash_funcs=%d tweak=%d flags=%d)",
      peer.ip, peer.port, f.vdata_len, f.n_hash_funcs, f.n_tweak, f.n_flags))
  end)

  peer_manager:register_handler("filteradd", function(peer, payload)
    -- BIP-111: disconnect if we did not advertise NODE_BLOOM.
    if not bloom_guard(peer, "filteradd") then return end

    -- Parse element (varstr, max 520 bytes per BIP-37 / MAX_SCRIPT_ELEMENT_SIZE).
    local elem, err = bloom.parse_filteradd(payload)
    if not elem then
      -- Oversized element or parse failure.  Core calls
      -- Misbehaving(peer, "bad filteradd message") → fDisconnect.
      peer:disconnect("filteradd: " .. tostring(err))
      return
    end

    -- No filter loaded yet — treat as bad (Core "else bad = true" path).
    if not peer.bloom_filter then
      peer:disconnect("filteradd received without prior filterload")
      return
    end

    -- Insert the element into the existing filter.
    bloom.insert(peer.bloom_filter, elem)
  end)

  peer_manager:register_handler("filterclear", function(peer, _payload)
    -- BIP-111: disconnect if we did not advertise NODE_BLOOM.
    if not bloom_guard(peer, "filterclear") then return end

    -- Remove the filter and restore unconditional tx relay (Core:
    -- m_bloom_filter = nullptr; m_relay_txs = true; m_bloom_filter_loaded = false).
    peer.bloom_filter = nil
    peer.relay_txes   = true
    print(string.format("[bloom] filterclear from %s:%d — filter removed, relay restored",
      peer.ip, peer.port))
  end)

  -- merkleblock is server→client (we never expect to receive it as a server).
  -- Log and drop; no disconnect (not a protocol violation per BIP-111).
  peer_manager:register_handler("merkleblock", function(peer, _payload)
    print(string.format("[bloom] unexpected merkleblock from %s:%d — ignored",
      peer.ip, peer.port))
  end)

  -- BIP 152: Compact block message handlers
  local compact_block = require("lunarblock.compact_block")
  -- main()'s consensus module is `consensus_mod`; bind the one helper the
  -- handler needs here so the section is self-contained.
  local work_compare = require("lunarblock.consensus").work_compare

  -- LB-12: Core PartiallyDownloadedBlock::FillBlock runs IsBlockMutated on
  -- the reconstructed block (blockencodings.cpp) and returns
  -- READ_STATUS_FAILED; net_processing then falls back to a full getdata
  -- ("Might have collided, fall back to getdata now").  A short-id collision
  -- or a forged prefilled tx must never reach the connect path as if it
  -- were the block.
  local function cmpct_check_mutated(block_hash)
    return function(blk)
      local entry = header_chain:get_header(block_hash)
      local h = entry and entry.height
      if not h then
        local pe = header_chain.headers[types.hash256_hex(blk.header.prev_hash)]
        h = pe and (pe.height + 1) or nil
      end
      if not h then return false end   -- unknown parent: Core skips the check
      local segwit_active = network.segwit_height ~= nil and h >= network.segwit_height
      local ok_m, m = pcall(validation.is_block_mutated, blk, segwit_active)
      return (not ok_m) or m
    end
  end
  local function cmpct_fallback_getdata(peer, block_hash, why)
    if not block_hash then return end
    print(string.format("compact block for %s did not reconstruct (%s); "
      .. "requesting the full block", types.hash256_hex(block_hash), tostring(why)))
    peer:send_message("getdata", p2p.serialize_inv({
      { type = p2p.INV_TYPE.MSG_WITNESS_BLOCK, hash = block_hash } }))
  end

  peer_manager:register_handler("cmpctblock", function(peer, payload)
    local ok, err = pcall(function()
      local cmpctblock = p2p.deserialize_cmpctblock(payload)
      local header_bytes = serialize.serialize_block_header(cmpctblock.header)
      -- W112 BUG-1 fix: types.hash256 wraps raw bytes; we need double-SHA256
      -- of the 80-byte header to get the 32-byte block hash (crypto.hash256_type).
      local block_hash = crypto.hash256_type(header_bytes)

      -- C4: accept the header BEFORE any reconstruction work (Core
      -- net_processing.cpp CMPCTBLOCK).  Building a partial block scans the
      -- whole mempool and parks state on the peer, so it must only happen
      -- for a header that connects to a block we know and passes the same
      -- checks as a "headers" message (PoW, difficulty, timestamps, version,
      -- not building on a failed block).
      do
        local prev_hex = types.hash256_hex(cmpctblock.header.prev_hash)
        if not header_chain.headers[prev_hex] then
          -- Core: doesn't connect -> MaybeSendGetHeaders, no punishment.
          print(string.format("cmpctblock from %s:%d does not connect (prev %s) — ignored",
            peer.ip, peer.port, prev_hex))
          return
        end
        local accepted, herr = header_chain:process_headers({ cmpctblock.header }, peer)
        if herr then
          print(string.format("cmpctblock from %s:%d has an invalid header: %s",
            peer.ip, peer.port, herr))
          -- Core: MaybePunishNodeForBlock(..., "invalid header via cmpctblock")
          -- for an invalid header; low-work / time-too-new are only ignored.
          if headers_err_is_banworthy(herr) then
            peer_manager:add_ban_score(peer, 100, "invalid header via cmpctblock: " .. herr)
          end
          return
        end
        if header_chain:is_failed(types.hash256_hex(block_hash)) then
          return  -- cached invalid (Core BLOCK_CACHED_INVALID)
        end
        if accepted and accepted > 0 then
          peer_manager.our_height = header_chain.header_tip_height
          chain_state.header_tip_height = header_chain.header_tip_height
        end
      end

      -- W112 BUG-7 fix: enforce MAX_CMPCTBLOCK_DEPTH=5 — reject stale compact
      -- blocks more than 5 blocks below our current tip (Core net_processing.cpp).
      do
        local entry = header_chain:get_header(block_hash)
        local tip_h = header_chain.header_tip_height or 0
        if entry and tip_h - (entry.height or 0) > compact_block.MAX_CMPCTBLOCK_DEPTH then
          print(string.format("cmpctblock too deep (depth=%d, max=%d) — ignored",
            tip_h - entry.height, compact_block.MAX_CMPCTBLOCK_DEPTH))
          return
        end
      end

      print(string.format("Received compact block from %s:%d (short_ids=%d, prefilled=%d)",
        peer.ip, peer.port, #cmpctblock.short_ids, #cmpctblock.prefilled_txns))
      pcall(note_peer_has_block, peer, types.hash256_hex(block_hash), true)

      -- Core net_processing.cpp CMPCTBLOCK, before InitData: a block we
      -- already have (BLOCK_HAVE_DATA) or one with no more work than the
      -- active tip is never reconstructed; if we asked THIS peer for it,
      -- fetch the full block with getdata instead.  accept_header returns
      -- true for a known header, so without this every resent cmpctblock
      -- for the tip (or a block up to MAX_CMPCTBLOCK_DEPTH below it) ran a
      -- full mempool scan of SipHash short ids and sent a getblocktxn.
      do
        local hx = types.hash256_hex(block_hash)
        -- Core checks BLOCK_HAVE_DATA first.  The pending set is a table
        -- lookup; the stored-body probe is a DB read, so it is only done
        -- when the cheaper tests have not already decided.
        if block_downloader.pending_blocks and block_downloader.pending_blocks[hx] then
          return  -- body received, waiting to connect
        end
        local st = header_chain.storage
        local function have_stored_body()
          return st and st.get and st.CF and st.CF.BLOCKS
            and st.get(st.CF.BLOCKS, block_hash.bytes) ~= nil
        end
        local entry = header_chain.headers[hx]
        local tip_entry = chain_state.tip_hash
          and header_chain.headers[types.hash256_hex(chain_state.tip_hash)]
        if entry and entry.total_work and tip_entry and tip_entry.total_work
            and work_compare(entry.total_work, tip_entry.total_work) <= 0 then
          local inf = block_downloader.inflight and block_downloader.inflight[hx]
          if inf and inf.peer == peer and not have_stored_body() then
            peer:send_message("getdata", p2p.serialize_inv({
              { type = p2p.INV_TYPE.MSG_WITNESS_BLOCK, hash = block_hash } }))
          end
          return
        end
        if have_stored_body() then
          return  -- body already stored
        end
      end

      -- Create a partial block and try to reconstruct
      local partial = compact_block.new_partial_block()
      local init_err = partial:init(cmpctblock, mempool)
      if init_err then
        print("compact block init error: " .. init_err)
        -- Fall back to requesting full block
        return
      end

      if partial:is_complete() then
        -- All transactions available (all prefilled or from mempool)
        local blk, recon_err = partial:reconstruct(cmpct_check_mutated(block_hash))
        if blk then
          print("Compact block fully reconstructed")
          -- Serialize and pass through normal block handling
          local blk_data = serialize.serialize_block(blk)
          block_downloader:handle_block(peer, blk_data, { via_compact = true })
        else
          print("Compact block reconstruction failed: " .. (recon_err or "unknown"))
          cmpct_fallback_getdata(peer, block_hash, recon_err)
        end
      else
        -- Request missing transactions via getblocktxn
        local missing = partial:get_missing_indices()
        print(string.format("Compact block missing %d txns, sending getblocktxn", #missing))
        local req_payload = p2p.serialize_getblocktxn(block_hash, missing)
        peer:send_message("getblocktxn", req_payload)
        -- Store partial block for later completion: one slot per peer,
        -- replaced by a newer one, expired after PENDING_COMPACT_TIMEOUT (C4).
        compact_block.set_pending(peer, types.hash256_hex(block_hash), partial)
      end
    end)
    if not ok then
      print("Error processing compact block: " .. tostring(err))
    end
  end)

  peer_manager:register_handler("blocktxn", function(peer, payload)
    local ok, err = pcall(function()
      local blocktxn = p2p.deserialize_blocktxn(payload)
      local hash_hex = types.hash256_hex(blocktxn.block_hash)
      print(string.format("Received blocktxn from %s:%d (%d txns)",
        peer.ip, peer.port, #blocktxn.transactions))

      -- Look up (and take) the pending compact block; an expired one is
      -- discarded, the block arrives by the normal download path instead.
      local partial, why = compact_block.take_pending(peer, hash_hex)
      if not partial then
        print("Unexpected blocktxn (" .. tostring(why) .. ")")
        return
      end

      local fill_err = partial:fill_from_blocktxn(blocktxn.transactions)
      if fill_err then
        print("blocktxn fill error: " .. fill_err)
        return
      end

      local blk, recon_err = partial:reconstruct(
        cmpct_check_mutated(blocktxn.block_hash))
      if blk then
        print("Compact block reconstructed from blocktxn")
          local blk_data = serialize.serialize_block(blk)
          block_downloader:handle_block(peer, blk_data, { via_compact = true })
      else
        print("Compact block reconstruction failed: " .. (recon_err or "unknown"))
        cmpct_fallback_getdata(peer, blocktxn.block_hash, recon_err)
      end
    end)
    if not ok then
      print("Error processing blocktxn: " .. tostring(err))
    end
  end)

  -- Serves one queued getdata item; defined with the getdata handler below.
  -- The getblocktxn handler hands a too-deep request to it (Core pushes a
  -- MSG_WITNESS_BLOCK onto m_getdata_requests).
  local serve_getdata_item

  -- Core net_processing.cpp GETBLOCKTXN: a blocktxn is only built for a block
  -- at most MAX_BLOCKTXN_DEPTH below the active tip.  For an older block the
  -- request is answered as a getdata for the full block instead, so a peer
  -- that wants us to read a deep block from disk has to download all of it;
  -- otherwise every ~60-byte request cost one full block decode.

  peer_manager:register_handler("getblocktxn", function(peer, payload)
    local ok, err = pcall(function()
      local req = p2p.deserialize_getblocktxn(payload)
      print(string.format("Received getblocktxn from %s:%d (%d indexes)",
        peer.ip, peer.port, #req.indexes))

      -- Core: no block index entry -> "a block we don't have", ignored.
      local entry = header_chain:get_header(req.block_hash)
      if not (entry and entry.height) then
        print("getblocktxn: block not found")
        return
      end

      if entry.height < (chain_state.tip_height or 0) - compact_block.MAX_BLOCKTXN_DEPTH then
        print(string.format("getblocktxn from %s:%d for a block > %d deep; "
          .. "serving the full block instead", peer.ip, peer.port,
          compact_block.MAX_BLOCKTXN_DEPTH))
        peer:queue_getdata({ { type = p2p.INV_TYPE.MSG_WITNESS_BLOCK,
                               hash = req.block_hash } }, serve_getdata_item)
        return
      end

      local blk = db.get_block(req.block_hash)
      if not blk then
        print("getblocktxn: block not found")
        return
      end

      -- Core SendBlockTransactions: an index past the end of the block is
      -- Misbehaving("getblocktxn with out-of-bounds tx indices"), no reply.
      local transactions = {}
      local ntx = #blk.transactions
      for i, index in ipairs(req.indexes) do
        if index >= ntx then
          peer_manager:misbehaving(peer, 100,
            "getblocktxn with out-of-bounds tx indices")
          return
        end
        transactions[i] = blk.transactions[index + 1]  -- Convert to 1-based
      end
      local resp_payload = p2p.serialize_blocktxn(req.block_hash, transactions)
      peer:send_message("blocktxn", resp_payload)
    end)
    if not ok then
      print("Error processing getblocktxn: " .. tostring(err))
    end
  end)

  -- getdata is served incrementally: the handler only queues the items on the
  -- peer, and Peer:process_getdata serves them a bounded batch per tick, in
  -- order, stopping when the peer's send queue is full or it disconnects
  -- (Core ProcessGetData / m_getdata_requests / fPauseSend).  This function
  -- serves ONE item; not_found collects the items answered with `notfound`.
  function serve_getdata_item(peer, item, not_found)
    -- BIP-159 peer-served-blocks gate: when prune mode is on and the
    -- pruner has actually deleted blocks below the keep window, the
    -- `db.get_block(item.hash)` call below will return nil for those
    -- hashes and we fall through to the `not_found` branch — which
    -- emits the correct `notfound` reply per Core's net_processing.cpp
    -- behaviour.  An honest peer respecting our NODE_NETWORK_LIMITED
    -- bit should not request these in the first place; the not_found
    -- reply is the per-protocol fallback for misbehaving peers.
    -- Tx and block items (MSG_TX / MSG_WITNESS_TX / MSG_WTX / MSG_BLOCK /
    -- MSG_WITNESS_BLOCK) are answered by peerman.getdata_response, which
    -- mirrors Core's ProcessGetData: MSG_WTX is looked up by WTXID, and the
    -- plain MSG_TX / MSG_BLOCK types are served without witness data.
    local getdata_deps = {
      mempool = mempool, get_block = db.get_block,
      -- Tx items: only what we have announced to this peer (Core
      -- FindTxForGetData); 0 for a peer without trickle state = serve none.
      last_inv_sequence = peer_manager:get_last_inv_sequence(peer) or 0,
      -- MSG_CMPCT_BLOCK depth gate (Core: pindex->nHeight >= tip->nHeight -
      -- MAX_CMPCTBLOCK_DEPTH); nil when the block is not on our header chain.
      block_depth = function(hash)
        local entry = header_chain:get_header(hash)
        if not (entry and entry.height) then return nil end
        return (chain_state.tip_height or 0) - entry.height
      end,
    }
    do
      local cmd, data, status = peerman_mod.getdata_response(item, getdata_deps)
      if status == "served" then
        peer:send_message(cmd, data)
      elseif status == "notfound" then
        not_found[#not_found + 1] = item
      elseif item.type == p2p.INV_TYPE.MSG_FILTERED_BLOCK then
        -- BIP-37 Step 5: serve merkleblock for MSG_FILTERED_BLOCK (=3).
        -- Reference: bitcoin-core/src/net_processing.cpp:2438-2458.
        -- Only send if the peer has a bloom filter loaded (Core silently
        -- omits the response when m_bloom_filter == nullptr).
        local blk = db.get_block(item.hash)
        if blk and peer.bloom_filter then
          local ok_mb, mb_err = pcall(function()
            -- Build txid array and match flags from the block.
            local txid_strings = {}
            local v_match = {}
            local matched_tx = {}  -- 1-indexed matched transactions (for tx push)
            for tx_i, tx in ipairs(blk.transactions) do
              local tx_validation = require("lunarblock.validation")
              local txid_obj = tx_validation.compute_txid(tx)
              txid_strings[tx_i] = txid_obj.bytes
              local matched = bloom.is_relevant_and_update(peer.bloom_filter, tx)
              v_match[tx_i] = matched
              if matched then
                matched_tx[#matched_tx + 1] = tx
              end
            end
            -- Encode the 80-byte block header.
            local hdr_bytes = serialize.serialize_block_header(blk)
            -- Build and send the merkleblock message.
            local mb_payload = bloom.encode_merkle_block(hdr_bytes, txid_strings, v_match)
            peer:send_message("merkleblock", mb_payload)
            -- Push matched transactions immediately after (Core behaviour:
            -- "CMerkleBlock just contains hashes, so also push any transactions
            --  in the block the client did not see").
            for _, matched_tx_entry in ipairs(matched_tx) do
              local tx_data = serialize.serialize_transaction(matched_tx_entry, false)
              peer:send_message("tx", tx_data)
            end
          end)
          if not ok_mb then
            -- Merkleblock build failure (e.g. block has no transactions).
            -- Fall back to not_found rather than crashing the loop.
            print(string.format("[bloom] merkleblock build failed for %s:%d: %s",
              peer.ip, peer.port, tostring(mb_err)))
            not_found[#not_found + 1] = item
          end
        elseif not blk then
          not_found[#not_found + 1] = item
        end
        -- else: block found but no filter loaded → silently omit (Core behaviour)
      end
    end
  end

  peer_manager:register_handler("getdata", function(peer, payload)
    peer:queue_getdata(p2p.deserialize_inv(payload), serve_getdata_item)
  end)

  --------------------------------------------------------------------------
  -- BIP-157 compact-filter request handlers (FIX-81 — W121 BUG-1/2 closure)
  --
  -- Mirrors bitcoin-core/src/net_processing.cpp:
  --   PrepareBlockFilterRequest  (line 3262) — shared validation
  --   ProcessGetCFilters         (line 3315) — getcfilters → cfilter*
  --   ProcessGetCFHeaders        (line 3344) — getcfheaders → cfheaders
  --   ProcessGetCFCheckPt        (line 3386) — getcfcheckpt → cfcheckpt
  --
  -- Validation common to all 3:
  --   (a) filter_type != 0   → peer:disconnect (Core fDisconnect=true)
  --   (b) !NODE_COMPACT_FILTERS in our advertised services → disconnect
  --       (Core's `peer.m_our_services & NODE_COMPACT_FILTERS` check)
  --   (c) stop_hash not in active chain → disconnect
  --       (Core's LookupBlockIndex + BlockRequestAllowed)
  --   (d) start_height > stop_index.height → disconnect (cfilters/cfheaders)
  --   (e) (stop_index.height - start_height) >= max_height_diff → disconnect
  --
  -- On success: walk the active chain (height_to_hash) from start_height
  -- to stop_index.height, look up each filter via storage CF.BLOCK_FILTER,
  -- and send the response message(s).
  --
  -- We use the active-chain walk (header_chain.height_to_hash[h]) because
  -- Core's stop_index.GetAncestor(h) by definition walks back from
  -- stop_index, and BlockRequestAllowed restricts stop_hash to peers we
  -- can serve.  When stop_hash IS on the active chain (the only case
  -- where BlockRequestAllowed passes the W14_REQUEST_BLOCKS threshold),
  -- GetAncestor(h) == height_to_hash[h].  Cross-fork stop_hashes are
  -- rejected outright — matches Core's BlockRequestAllowed false path.
  --
  local function bip157_dispatch_present()
    return p2p.BIP157_P2P_DISPATCH_PRESENT
  end

  local function get_active_chain_hash(height)
    local hash_hex = header_chain.height_to_hash[height]
    if not hash_hex then return nil end
    return types.hash256_from_hex(hash_hex)
  end

  -- Resolve `stop_hash` to a height on the active chain, mirroring Core's
  -- LookupBlockIndex + active-chain check.  Returns the height or nil.
  -- Rejects unknown hashes AND known headers that are not on the active
  -- chain (cross-fork getcfilters).  The header_chain.get_header path
  -- returns an entry with a height; height_to_hash[entry.height] must
  -- equal the requested hash hex to confirm active-chain membership.
  local function resolve_stop_hash_on_active_chain(stop_hash)
    local entry = header_chain:get_header(stop_hash)
    if not entry then return nil end
    local stop_height = entry.height
    local active_hex = header_chain.height_to_hash[stop_height]
    if not active_hex then return nil end
    if active_hex ~= types.hash256_hex(stop_hash) then return nil end
    return stop_height
  end

  -- Read a filter blob directly from CF.BLOCK_FILTER (matches the inline
  -- writes done by chain_state.connect_block; see utxo.lua:2952).  The
  -- on-disk layout is {filter_hash || filter_header || varstr(filter)}.
  local function read_filter_blob(block_hash)
    local data = db.get(storage_mod.CF.BLOCK_FILTER, block_hash.bytes)
    if not data then return nil end
    local r = serialize.buffer_reader(data)
    return {
      filter_hash   = r.read_hash256(),
      filter_header = r.read_hash256(),
      filter        = r.read_varstr(),
    }
  end

  local function our_compact_filters_advertised(peer)
    local bit_mod = require("bit")
    return bit_mod.band(peer.our_services or 0,
                        p2p.SERVICES.NODE_COMPACT_FILTERS) ~= 0
  end

  peer_manager:register_handler("getcfilters", function(peer, payload)
    if not bip157_dispatch_present() then return end
    if not chain_state.filterindex_enabled then
      -- Core: !filter_index → log + return (no disconnect)
      return
    end
    local ok, req = pcall(p2p.deserialize_getcfilters, payload)
    if not ok or not req then
      peer:misbehaving(10, "malformed getcfilters")
      return
    end
    -- Validation (b): filter_type==BASIC + service advertised.
    if req.filter_type ~= p2p.FILTER_TYPE.BASIC or
       not our_compact_filters_advertised(peer) then
      peer:disconnect("getcfilters: unsupported filter_type or NODE_COMPACT_FILTERS not advertised")
      return
    end
    -- Validation (c): stop_hash on active chain.
    local stop_height = resolve_stop_hash_on_active_chain(req.stop_hash)
    if not stop_height then
      peer:disconnect("getcfilters: stop_hash not on active chain (BlockRequestAllowed)")
      return
    end
    -- Validation (d): start_height > stop_height.
    if req.start_height > stop_height then
      peer:disconnect("getcfilters: start_height > stop_height")
      return
    end
    -- Validation (e): range too large (Core: >= max).
    if stop_height - req.start_height >= p2p.MAX_GETCFILTERS_SIZE then
      peer:disconnect("getcfilters: range exceeds MAX_GETCFILTERS_SIZE")
      return
    end
    -- Walk active chain, look up each filter, send cfilter responses.
    for h = req.start_height, stop_height do
      local block_hash = get_active_chain_hash(h)
      if not block_hash then break end
      local info = read_filter_blob(block_hash)
      if not info then break end
      local out = p2p.serialize_cfilter(req.filter_type, block_hash, info.filter)
      peer:send_message("cfilter", out)
    end
  end)

  peer_manager:register_handler("getcfheaders", function(peer, payload)
    if not bip157_dispatch_present() then return end
    if not chain_state.filterindex_enabled then return end
    local ok, req = pcall(p2p.deserialize_getcfheaders, payload)
    if not ok or not req then
      peer:misbehaving(10, "malformed getcfheaders")
      return
    end
    if req.filter_type ~= p2p.FILTER_TYPE.BASIC or
       not our_compact_filters_advertised(peer) then
      peer:disconnect("getcfheaders: unsupported filter_type or NODE_COMPACT_FILTERS not advertised")
      return
    end
    local stop_height = resolve_stop_hash_on_active_chain(req.stop_hash)
    if not stop_height then
      peer:disconnect("getcfheaders: stop_hash not on active chain (BlockRequestAllowed)")
      return
    end
    if req.start_height > stop_height then
      peer:disconnect("getcfheaders: start_height > stop_height")
      return
    end
    if stop_height - req.start_height >= p2p.MAX_GETCFHEADERS_SIZE then
      peer:disconnect("getcfheaders: range exceeds MAX_GETCFHEADERS_SIZE")
      return
    end
    -- prev_header: filter_header at start_height - 1.  Genesis (h=0):
    -- prev_header = uint256() = all-zeros (BIP-157 §"Filter Headers").
    local prev_filter_header
    if req.start_height == 0 then
      prev_filter_header = types.hash256_zero()
    else
      local prev_block_hash = get_active_chain_hash(req.start_height - 1)
      if not prev_block_hash then return end
      local prev_info = read_filter_blob(prev_block_hash)
      if not prev_info then return end
      prev_filter_header = prev_info.filter_header
    end
    -- Collect filter_hashes from start_height..stop_height.
    local filter_hashes = {}
    for h = req.start_height, stop_height do
      local block_hash = get_active_chain_hash(h)
      if not block_hash then return end
      local info = read_filter_blob(block_hash)
      if not info then return end
      filter_hashes[#filter_hashes + 1] = info.filter_hash
    end
    -- stop_index.GetBlockHash() in Core: send the stop_hash itself.
    local stop_hash = get_active_chain_hash(stop_height) or req.stop_hash
    local out = p2p.serialize_cfheaders(req.filter_type, stop_hash,
                                        prev_filter_header, filter_hashes)
    peer:send_message("cfheaders", out)
  end)

  peer_manager:register_handler("getcfcheckpt", function(peer, payload)
    if not bip157_dispatch_present() then return end
    if not chain_state.filterindex_enabled then return end
    local ok, req = pcall(p2p.deserialize_getcfcheckpt, payload)
    if not ok or not req then
      peer:misbehaving(10, "malformed getcfcheckpt")
      return
    end
    if req.filter_type ~= p2p.FILTER_TYPE.BASIC or
       not our_compact_filters_advertised(peer) then
      peer:disconnect("getcfcheckpt: unsupported filter_type or NODE_COMPACT_FILTERS not advertised")
      return
    end
    local stop_height = resolve_stop_hash_on_active_chain(req.stop_hash)
    if not stop_height then
      peer:disconnect("getcfcheckpt: stop_hash not on active chain (BlockRequestAllowed)")
      return
    end
    -- Core (net_processing.cpp:3403): N = stop_index.height / CFCHECKPT_INTERVAL.
    -- For each i in [0, N): height = (i + 1) * CFCHECKPT_INTERVAL,
    -- header = filter_header at that height.
    local interval = blockfilter_mod.CFCHECKPT_INTERVAL
    local n = math.floor(stop_height / interval)
    local headers = {}
    for i = 1, n do
      local h = i * interval
      local block_hash = get_active_chain_hash(h)
      if not block_hash then return end
      local info = read_filter_blob(block_hash)
      if not info then return end
      headers[i] = info.filter_header
    end
    local stop_hash = get_active_chain_hash(stop_height) or req.stop_hash
    local out = p2p.serialize_cfcheckpt(req.filter_type, stop_hash, headers)
    peer:send_message("cfcheckpt", out)
  end)

  -- Peer established callback: start sync
  peer_manager.callbacks.on_peer_established = function(peer)
    print(string.format("Peer established: %s:%d %s (height=%d)",
      peer.ip, peer.port, peer.user_agent or "unknown", peer.start_height))
    if not header_chain.syncing and peer.start_height > header_chain.header_tip_height then
      header_chain:start_sync(peer)
    end
  end

  -- Peer disconnected callback: release the header-sync latch (LIVENESS FIX).
  --
  -- Header sync is a single in-memory latch (header_chain.syncing +
  -- header_chain.sync_peer).  It is only ever cleared by a headers message
  -- from the active sync peer, stop_sync(), or clear().  Without wiring this
  -- callback, a sync-peer disconnect leaves syncing=true pinned to a dead
  -- peer forever and header sync wedges permanently — every re-engagement
  -- point (on_peer_established above, the inv handler) is gated on
  -- `not header_chain.syncing`, so no surviving peer can take over.
  --
  -- HeaderChain:on_peer_disconnected resets the latch (and drops the peer's
  -- presync/unconnecting state) IFF the disconnected peer was the sync peer.
  -- Mirrors Bitcoin Core FinalizeNode (net_processing.cpp:1675) which
  -- decrements nSyncStarted so SendMessages re-arms StartHeadersSync on a
  -- surviving peer the next tick.  The tick-level re-engagement below is our
  -- equivalent of that SendMessages re-arm.
  peer_manager.callbacks.on_peer_disconnected = function(peer, reason)
    local was_sync_peer = header_chain:on_peer_disconnected(peer)
    -- LB-6: Core FinalizeNode frees the peer's blocks in flight so they are
    -- re-requested at once.  They used to sit until the stall timeout -- and
    -- with one remaining peer (single-peer mode never times out) forever,
    -- one STALL RECOVERY (90 s) per height.
    local freed = block_downloader:on_peer_disconnected(peer)
    if freed > 0 then
      print(string.format("Freed %d block request(s) in flight from disconnected peer %s:%d",
        freed, peer.ip or "?", peer.port or 0))
    end
    if was_sync_peer then
      print(string.format(
        "Header sync peer %s:%d disconnected (%s); released sync latch",
        peer.ip or "?", peer.port or 0, tostring(reason)))
    end

    -- DoS: erase all orphans contributed by the departing peer (Core's
    -- TxOrphanage::EraseForPeer, called from FinalizeNode →
    -- m_txdownloadman.DisconnectedPeer, net_processing.cpp:1710). The orphan
    -- pool is keyed by the same "ip:port" pid the `tx` handler uses when it
    -- buffers an orphan (orphan_pool:add(..., pid, ...) above). Without this,
    -- orphans from a disconnected peer linger until ORPHAN_TX_EXPIRE_TIME
    -- (5 min) or get globally evicted — a malicious peer can connect, flood up
    -- to MAX_ORPHANS_PER_PEER orphans, disconnect, reconnect, and repeat to
    -- pin memory and starve the global orphan cap for honest peers.
    if orphan_pool and peer and peer.ip and peer.port then
      local pid = peer.ip .. ":" .. peer.port
      local removed = orphan_pool:remove_for_peer(pid)
      if removed > 0 then
        print(string.format(
          "Erased %d orphan tx(s) from disconnected peer %s", removed, pid))
      end
    end
  end

  -- Initialize wallet manager (multi-wallet support)
  local wallet_manager = wallet_mod.new_manager(datadir, network, db)
  wallet_manager:ensure_wallets_dir()
  -- Wire chain context so load_wallet (e.g. a named watch-only wallet pulled in
  -- via /wallet/<name> or loadwallet after a restart) can reconcile the loaded
  -- wallet's ledger up to the current tip. The per-block hook below feeds every
  -- loaded wallet, not only the default; this startup reconcile covers the gap
  -- a wallet spent offline.
  wallet_manager:set_chain_context(chain_state, mempool)
  -- Wallet fee policy (Core wallet/fees.cpp): estimator, else -fallbackfee
  -- (BTC/kvB -> sat/vB), else the send fails.
  wallet_mod.fee_estimator = fee_estimator
  wallet_mod.mempool = mempool
  wallet_mod.fallback_fee_rate = args.fallbackfee_kvb and args.fallbackfee_kvb > 0
    and (args.fallbackfee_kvb / 1000) or nil

  -- Load or create default wallet (backward compatible)
  local wallet = nil
  local default_wallet_path = datadir .. "/wallet.json"
  if not args.nowalletcreate then
    -- Try to load existing default wallet. A missing / corrupt / partially
    -- written wallet file MUST NOT crash node startup: M.load is internally
    -- fault-tolerant (quarantines a bad file to .bak, recovers from a
    -- crashed-save .tmp), and we additionally pcall here so even an unexpected
    -- error in the post-decode key-rehydration path degrades to "create a fresh
    -- wallet" instead of aborting the node.
    if wallet_mod.exists(default_wallet_path) then
      local lok, lwallet, lerr = pcall(function()
        return wallet_manager:load_wallet("")
      end)
      if lok and lwallet then
        wallet = lwallet
        print("Loaded default wallet")
      else
        local why = lok and tostring(lerr) or tostring(lwallet)
        print("Warning: could not load default wallet (" .. why ..
          "); a fresh wallet will be created. The previous file (if any) was " ..
          "moved aside to wallet.json.bak.")
      end
    end
    -- Create new wallet if none exists / load failed.
    if not wallet then
      print("Creating new wallet...")
      local cok, cwallet = pcall(function()
        return wallet_manager:create_wallet("", {})
      end)
      if cok and cwallet then
        wallet = cwallet
        print("Wallet created. First address: " .. (wallet.addresses[1] or "none"))
      else
        print("Warning: failed to create wallet (non-fatal): " ..
          tostring(cwallet))
      end
    end
  end

  -- Make sure the default wallet knows where it persists, so save-on-mutation
  -- (getnewaddress keypool advance, ScanBlock credit/debit, periodic flush) can
  -- re-flush without re-supplying the path, and the shutdown save() can't pass
  -- a nil path. create_wallet/load go through the manager's own paths; the
  -- legacy default wallet lives at <datadir>/wallet.json.
  if wallet then
    wallet._save_path = wallet._save_path or default_wallet_path
    -- Bring the wallet's ledger up to the current chain tip on startup. If the
    -- chain advanced while we were down (or we crashed mid-IBD), this reconciles
    -- the gap using the persisted last_synced_height; cheap no-op when at tip.
    local rok, rerr = pcall(function()
      wallet:reconcile_to_tip(chain_state, mempool)
    end)
    if not rok then
      print("Warning: wallet startup reconcile failed (non-fatal): " .. tostring(rerr))
    end

    -- Feed the wallet from the LIVE block-connect loop (P2P/IBD), not just the
    -- mining/RPC path. Wrap the existing on_block_connected callback (fee
    -- estimator / ZMQ / orphan-drain) so the wallet credits/debits per block and
    -- persists progress. Errors are isolated under pcall — a wallet hiccup must
    -- never wedge chain connection. A periodic flush (every WALLET_FLUSH_BLOCKS
    -- blocks) bounds fsync cost on the hot IBD path; a clean shutdown flushes the
    -- rest. last_synced_height is advanced every block so a SIGKILL loses at
    -- most one flush interval of reconcile progress, never any keys.
    --
    -- The flush is also rate-limited in wall-clock time.  Each save is a
    -- tmp-file write + fsync + rename + directory fsync; MEASURED on the
    -- 725000 range slice and on 651100->653000 replay arms (main thread
    -- sampled from /proc, 2026-09-27/28) the every-50-blocks save of an
    -- otherwise idle wallet cost ~4-10% of the connect loop's wall time
    -- (~13 s per save), because on this box's ext4 each fsync waits
    -- for a journal commit behind the whole machine's dirty data.  Nothing
    -- is lost by saving less often: keys and keypool advances save
    -- immediately (Wallet:save_if_dirty at the mutation), the ledger is
    -- re-derived from the chainstate (scan_utxos / scan_history are
    -- idempotent), and reconcile_to_tip closes any gap on restart.  Core's
    -- wallet likewise writes its best-block locator only when the
    -- chainstate is flushed, not per block.
    local WALLET_FLUSH_BLOCKS = 50
    local WALLET_FLUSH_MIN_SECONDS = 600
    local wallet_blocks_since_flush = 0
    local wallet_last_flush_time = require("socket").gettime()
    local prev_cb_for_wallet = chain_state.callbacks.on_block_connected
    chain_state.callbacks.on_block_connected = function(block_hash, block)
      if prev_cb_for_wallet then
        prev_cb_for_wallet(block_hash, block)
      end
      local ok, err = pcall(function()
        local height = chain_state.tip_height
        -- Every loaded wallet, not just the startup default. createwallet
        -- adds named wallets after this hook is installed; they have to see
        -- the blocks that pay them or listunspent stays empty.
        for _, w in pairs(wallet_manager.wallets) do
          w:scan_block(chain_state, block, height, mempool)
        end
        wallet_blocks_since_flush = wallet_blocks_since_flush + 1
        local wnow = require("socket").gettime()
        if wallet_blocks_since_flush >= WALLET_FLUSH_BLOCKS
            and wnow - wallet_last_flush_time >= WALLET_FLUSH_MIN_SECONDS then
          wallet_blocks_since_flush = 0
          wallet_last_flush_time = wnow
          for _, w in pairs(wallet_manager.wallets) do
            if w.save_if_dirty then w:save_if_dirty() end
          end
        end
      end)
      if not ok then
        -- Best-effort: log once, keep connecting blocks.
        io.stderr:write("wallet block-connect hook error (non-fatal): " ..
          tostring(err) .. "\n")
      end
    end
  end

  -- Announce every newly connected tip to peers (Core UpdatedBlockTip ->
  -- m_blocks_for_headers_relay -> SendMessages). BIP-130: peers that sent
  -- `sendheaders` get a `headers` announce; BIP-152 HB peers get an
  -- unsolicited cmpctblock; everyone else gets `inv` (announce_block).
  -- Fires on every connect path (P2P, submitblock/generate, reorg), after
  -- the atomic chainstate write, so a getdata for the block can be served.
  -- Gate = Core's post-connect IsInitialBlockDownload (tip recent AND
  -- chainwork >= min_chain_work, latched), via should_announce_new_tip.
  -- It was previously `block_downloader.ibd_complete` inside the P2P
  -- connect_callback, which is never true there: sync.lua's IBD-RELATCH
  -- clears it as soon as a new block's header arrives and it is re-set only
  -- after connect_pending_blocks returns — so no block was ever announced.
  do
    local consensus_c = require("lunarblock.consensus")
    local min_work = network.min_chain_work
      and consensus_c.work_from_hex(network.min_chain_work) or nil
    local prev_conn = chain_state.callbacks.on_block_connected
    chain_state.callbacks.on_block_connected = function(block_hash, block)
      if prev_conn then prev_conn(block_hash, block) end
      local ok, err = pcall(function()
        if not (block and block.header) then return end
        local work_ok = nil
        local entry = (not peer_manager._block_relay_ibd_latched_out)
          and header_chain:get_header(block_hash) or nil
        if min_work and entry and type(entry.total_work) == "string"
            and #entry.total_work == 32 then
          work_ok = consensus_c.work_compare(entry.total_work, min_work) >= 0
        end
        if peer_manager:should_announce_new_tip(block.header.timestamp, work_ok) then
          peer_manager:announce_block(block_hash, block.header, block)
        end
      end)
      if not ok then
        io.stderr:write("block announce error (non-fatal): " .. tostring(err) .. "\n")
      end
    end
  end

  -- Wire the wait-family tip notifier into the connect / disconnect chokepoints
  -- (Core WaitTipChanged fires on EVERY active-chain tip update).  These are the
  -- OUTERMOST wrappers so notify() fires after every tip advance regardless of
  -- the other hooks (fee/ZMQ/orphan/mempool/wallet) chained above:
  --   * on_block_connected  -> block-connect during IBD AND post-IBD, the
  --     submitblock / generate accept path, AND the reorg connect-new-branch
  --     half (accept_side_branch_block routes each reconnected block through
  --     connect_block, which fires this callback).
  --   * on_block_disconnected -> the reorg disconnect-to-fork half.
  -- Best-effort: a notifier fault must never wedge chain connection.
  do
    local prev_conn = chain_state.callbacks.on_block_connected
    chain_state.callbacks.on_block_connected = function(block_hash, block)
      if prev_conn then prev_conn(block_hash, block) end
      pcall(function() tip_notifier:notify() end)
    end
    local prev_disc = chain_state.callbacks.on_block_disconnected
    chain_state.callbacks.on_block_disconnected = function(block_hash)
      if prev_disc then prev_disc(block_hash) end
      pcall(function() tip_notifier:notify() end)
    end
  end

  -- Initialize RPC server
  local rpc_server = rpc_mod.new({
    host = "127.0.0.1",
    rpcport = args.rpcport,
    rpcuser = args.rpcuser,
    rpcpassword = args.rpcpassword,
    rpcauth = args.rpcauth,
    -- Core writes .cookie in the network-specific datadir (regtest/.cookie).
    cookie_dir = datadir,
    -- FIX-64 (W119): optional HTTPS termination.  When both paths are set
    -- RPCServer:start() wraps the listening socket via luasec.  When neither
    -- is set, plaintext path (backward-compat).  Mismatch is a fatal error
    -- raised inside RPCServer:start() so callers see a clear message.
    rpc_tls_cert = args.rpc_tls_cert,
    rpc_tls_key  = args.rpc_tls_key,
    chain_state = chain_state,
    mempool = mempool,
    -- Orphan tx pool — read-only exposure via getorphantxs (Core v28).
    orphan_pool = orphan_pool,
    peer_manager = peer_manager,
    storage = db,
    network = network,
    fee_estimator = fee_estimator,
    wallet = wallet,  -- Legacy single wallet (backward compat)
    wallet_manager = wallet_manager,  -- Multi-wallet manager
    datadir = args.datadir,
    mining = mining_mod,
    block_downloader = block_downloader,
    -- Pass header_chain so submitblock can compute assumevalid skip decision
    header_chain = header_chain,
    -- Pre-built assumevalid callbacks (same closures as used by connect_callback)
    av_in_index = av_in_index,
    av_is_ancestor = av_is_ancestor,
    av_on_best_chain = av_on_best_chain,
    -- Pruner: enables `pruned`, `pruneheight`, `automatic_pruning` in
    -- getblockchaininfo and gates getblock with the right error code.
    pruner = pruner,
    -- Tip-change notifier for the wait-family RPCs.  The pump (tip_pump) is
    -- wired below, after the main-loop closures it drives are in scope.
    tip_notifier = tip_notifier,
  })
  rpc_server:start()

  -- Initialize REST server (if enabled)
  local rest_server = nil
  if args.rest then
    local rest_mod = require("lunarblock.rest")
    local rest_port = args.restport or 8080
    rest_server = rest_mod.new({
      host = "127.0.0.1",
      rest_port = rest_port,
      chain_state = chain_state,
      mempool = mempool,
      storage = db,
      network = network,
    })
    rest_server:start()
  end

  -- Initialize Prometheus metrics server. Loopback by default (Core's RPC
  -- default, httpserver.cpp HTTPBindAddresses); --metricsbind widens it.
  -- Requests are served without blocking the event loop: see
  -- src/metrics_server.lua.
  local metrics_port = args.metricsport or 9332
  local metrics_server = nil
  if metrics_port > 0 then
    local metrics_mod = require("lunarblock.metrics_server")
    local bind = args.metricsbind
    if bind == nil or bind == "" then bind = metrics_mod.DEFAULT_BIND end
    local srv, err = metrics_mod.new({
      port = metrics_port,
      bind = bind,
      render = function()
        local height = chain_state.tip_height or 0
        local peers = #(peer_manager:get_established_peers())
        local mp_count = mempool and mempool.tx_count or 0
        return string.format(
          "# HELP bitcoin_blocks_total Current block height\n" ..
          "# TYPE bitcoin_blocks_total gauge\n" ..
          "bitcoin_blocks_total %d\n" ..
          "# HELP bitcoin_peers_connected Number of connected peers\n" ..
          "# TYPE bitcoin_peers_connected gauge\n" ..
          "bitcoin_peers_connected %d\n" ..
          "# HELP bitcoin_mempool_size Mempool transaction count\n" ..
          "# TYPE bitcoin_mempool_size gauge\n" ..
          "bitcoin_mempool_size %d\n",
          height, peers, mp_count)
      end,
    })
    if srv then
      metrics_server = srv
      print(string.format("Prometheus metrics server on %s:%d", bind, metrics_port))
    else
      print(string.format("WARNING: Metrics server failed on %s:%d: %s", bind, metrics_port, tostring(err)))
    end
  end

  -- Connect to specific peer if requested
  if args.connect then
    local ip, port_str = args.connect:match("^([^:]+):?(%d*)$")
    local connect_port = tonumber(port_str) or network.port
    -- Register in manual_peers BEFORE the initial connect so the tick-level
    -- _reconnect_manual_peers() keeps the pin alive after any disconnect.
    -- With max_outbound forced to 0 (Core -connect semantics) the maintain
    -- loop opens NO outbound peers, so this is the only mechanism that
    -- re-establishes the pin if it drops (e.g. a transient handshake/headers
    -- hiccup) — without it the node falls to Peers:0 permanently and the body
    -- gap never downloads.  Same entry shape the addnode RPC uses.
    local key = ip .. ":" .. connect_port
    peer_manager.manual_peers[key] = {
      ip = ip,
      port = connect_port,
      use_v2_override = nil,
      last_try = 0,
      attempts = 0,
      success_count = 0,
    }
    -- Manual, diversity-exempt, eviction-protected pin (Core -connect
    -- semantics): with max_outbound forced to 0 above, this is the ONLY peer.
    peer_manager:connect_peer(ip, connect_port, true, nil, true)
  end

  -- Start P2P listener.  Default bind is all-interfaces (0.0.0.0 and [::]);
  -- --bind restricts it.  Do not hardcode loopback — inbound peers must be
  -- reachable once the operator opens the P2P port.
  local listen_ok, listen_err = peer_manager:start_listener()
  if listen_ok then
    local live = peer_manager:get_listening_binds()
    local parts = {}
    for _, b in ipairs(live) do
      local host = b.host
      if host:find(":") then host = "[" .. host .. "]" end
      parts[#parts + 1] = string.format("%s:%d", host, b.port)
    end
    print("P2P listening on " .. table.concat(parts, ", "))
  else
    print(string.format("WARNING: P2P listener failed: %s", tostring(listen_err)))
  end

  -- Dial last session's anchor peers FIRST (Core CConnman::Start), right after
  -- the listener is up and BEFORE the first maintain_connections tick. Anchors
  -- were loaded at PeerManager init (_load_anchors reads + deletes anchors.dat);
  -- _connect_to_anchors was dead code until now, so the eclipse-mitigation
  -- "reconnect block-relay peers first" guarantee was lost — addrman peers could
  -- saturate max_outbound before maintenance got around to draining the anchors.
  -- Skipped under -connect (max_outbound forced to 0: the manual pin is the only
  -- allowed peer). Isolated under pcall: an anchor-dial hiccup must not abort boot.
  if not args.connect then
    local aok, aerr = pcall(function() peer_manager:_connect_to_anchors() end)
    if not aok then
      io.stderr:write("anchor reconnect failed (non-fatal): " ..
        tostring(aerr) .. "\n")
    end
  end
  print(string.format("RPC listening on port %d", args.rpcport))
  if rest_server then
    print(string.format("REST listening on port %d", args.restport or 8080))
  end

  -- Ready signal: notify supervisor that listeners are up.
  -- Bitcoin Core uses sd_notify(READY=1); we use a simple write to a
  -- pre-opened FD so any process supervisor (s6, runit, shell) can wait on it.
  if args.ready_fd then
    if ops.signal_ready(args.ready_fd) then
      print(string.format("Ready signal sent on FD %d", args.ready_fd))
    else
      io.stderr:write(string.format(
        "Warning: failed to write READY to FD %d\n", args.ready_fd))
    end
  end

  -- Signal handling (graceful shutdown + log rotation).
  -- SIGTERM/SIGINT → flip running=false; main loop exits, cleanup runs.
  -- SIGHUP        → reopen log file (logrotate compatibility).
  local running = true
  -- AbortNode (Core node/abort.cpp): a fatal internal error -- a chainstate
  -- write that failed twice, a script check that could not complete twice,
  -- a second system fault on the same block -- stops the main loop.  The
  -- cleanup below then skips the chainstate flush and the process exits 1
  -- so systemd restarts it from the last durable state.
  fault.on_latch(function(reason)
    print("[FATAL] shutting down after fatal internal error: " .. tostring(reason))
    running = false
  end)
  ops.set_signal_handler(ops.SIGTERM, function()
    print("[signal] SIGTERM received, shutting down")
    running = false
  end)
  ops.set_signal_handler(ops.SIGINT, function()
    print("[signal] SIGINT received, shutting down")
    running = false
  end)
  ops.set_signal_handler(ops.SIGHUP, function()
    print("[signal] SIGHUP received, reopening log file")
    local rok, rerr = logger:reopen()
    if not rok then
      io.stderr:write("log reopen failed: " .. tostring(rerr) .. "\n")
    end
  end)

  -- tip_pump: one slice of main-loop work, driven by the wait-family RPC
  -- handlers (waitfornewblock / waitforblock / waitforblockheight) while they
  -- are "blocked".  In lunarblock's single-threaded cooperative model the RPC
  -- server runs synchronously inside this same loop, so a wait RPC must itself
  -- pump the work that advances the tip — otherwise P2P + block-connect would be
  -- frozen for the duration of the wait and the tip could never change.  This
  -- runs exactly the tip-advancing steps of the main loop (P2P tick, header
  -- re-sync re-engagement, block-download scheduling) plus a NESTED
  -- rpc_server:tick() so a concurrent miner / submitblock / second client
  -- connection is accepted and serviced (its connect_block -> on_block_connected
  -- -> tip_notifier:notify() is what wakes the waiting handler).  Every step is
  -- pcall-isolated so a fault in one cannot abort the wait.  The wait handler
  -- clears rpc.tip_pump for the duration of its loop (re-entrancy guard), so the
  -- nested tick() here cannot recurse into another pumping wait.
  local function tip_pump()
    pcall(function() ops.poll_signals() end)
    pcall(function() peer_manager:tick() end)
    -- Header-sync re-engagement (mirror of the main loop's StartHeadersSync
    -- re-arm) so a quiet/-connect-pinned node keeps requesting headers.
    pcall(function()
      if not header_chain.syncing then
        local peers = peer_manager:get_established_peers()
        for _, p in ipairs(peers) do
          if (p.start_height or 0) > (header_chain.header_tip_height or -1) then
            header_chain:start_sync(p)
            break
          end
        end
      end
    end)
    -- Schedule block downloads (IBD and at-tip) so a newly-announced block is
    -- fetched and connected while the wait RPC blocks.
    pcall(function()
      if header_chain.header_tip_height > chain_state.tip_height then
        local peers = peer_manager:get_established_peers()
        if #peers > 0 then
          block_downloader:schedule_downloads(peers)
        end
      end
    end)
    -- Drain buffered blocks (one per slice, matching the main loop) so a wait RPC
    -- also drives at-tip block connection when the connect cap is 1.
    pcall(function()
      if block_downloader:get_pending_count() > 0 then
        block_downloader:connect_pending_blocks()
      end
    end)
    -- Nested RPC accept: serve the concurrent connection (e.g. the miner's
    -- generatetoaddress / submitblock) that actually advances the tip.
    pcall(function() rpc_server:tick() end)
  end
  rpc_server.tip_pump = tip_pump
  -- A dumptxoutset rollback rewinds the chain while tip_pump keeps the node
  -- serving peers (LB-10): hold P2P block connection for its duration.
  block_downloader.connect_hold = function()
    return rpc_server.block_submission_paused == true
  end

  -- Main event loop
  print("Entering main loop...")
  local last_status = 0
  while running do
    -- Drain any pending POSIX signals (SIGTERM/SIGINT/SIGHUP).
    -- Cheap: just int compares when no signal is pending.
    ops.poll_signals()

    -- Process P2P (pcall — defense against malformed peer payloads
    -- crashing the main loop. A bad getdata varint mismatch trips an
    -- assert in src/serialize.lua:219 read_bytes that unwinds 5 frames
    -- and aborts the entire LuaJIT process; without this pcall the RPC
    -- server dies with it. Fixes the P0 DoS finding from Phase B
    -- fleet-replay 2026-05-24, see CORE-PARITY-AUDIT/_bug-reports/
    -- lunarblock-getblockcount-fails-2026-05-24.md.
    -- Per-peer dispatch isolation in src/peer.lua is the deeper fix;
    -- this top-level pcall is the symptom-layer safety net.)
    local p2p_ok, p2p_err = pcall(function() peer_manager:tick() end)
    if not p2p_ok then
      print(string.format("P2P tick error: %s", tostring(p2p_err)))
    end

    -- Header-sync re-engagement (LIVENESS FIX, mirrors Core SendMessages
    -- StartHeadersSync re-arm at net_processing.cpp).  on_peer_disconnected
    -- releases the sync latch when the active sync peer drops; this tick-level
    -- check is what actually re-fires start_sync on a SURVIVING peer.  The
    -- event-driven re-engagement points (on_peer_established fires only on a
    -- NEW handshake; the inv handler fires only on a fresh block announcement)
    -- do NOT cover the common case where the sync peer dropped but other
    -- already-established peers remain — without this, header sync stays idle
    -- until a new peer connects or a block is announced, which may never
    -- happen on a -connect-pinned or otherwise-quiet node.
    -- LB-5: a sync peer that stays connected but answers nothing would pin the
    -- latch forever; check_sync_timeout releases it, and says whether Core's
    -- conditions for also disconnecting the silent peer hold.
    local silent, drop = header_chain:check_sync_timeout(nil, peer_manager:get_established_peers())
    if silent then
      print(string.format("Timeout downloading headers from %s:%d, %s",
        silent.ip or "?", silent.port or 0,
        drop and "disconnecting" or "not disconnecting, retrying getheaders"))
      if drop then
        pcall(function() silent:disconnect("headers download timeout") end)
      end
    end
    if not header_chain.syncing then
      local peers = peer_manager:get_established_peers()
      for _, p in ipairs(peers) do
        if (p.start_height or 0) > (header_chain.header_tip_height or -1) then
          header_chain:start_sync(p)
          break
        end
      end
    end

    -- Snapshot boot: drive the pre-base header backfill (sync.lua
    -- refresh_prebase_gap).  Independent of the forward-sync latch above.
    if header_chain.prebase_gap then
      local peers = peer_manager:get_established_peers()
      if #peers > 0 then
        -- Rotate the backfill peer every retry window: a peer that silently
        -- ignores getheaders (Core does while its own chain is below
        -- MinimumChainWork; crawlers/light clients do too) must not pin the
        -- hold forever just because it sorts first.
        local win = header_chain.PREBASE_RETRY_SECONDS or 30
        local i = (math.floor(os.time() / win) % #peers) + 1
        pcall(function() header_chain:maybe_request_prebase(peers[i]) end)
      end
    end

    -- Schedule block downloads — both during IBD and at tip.
    -- After IBD, new blocks are discovered via inv→getheaders→headers
    -- and need to be downloaded and connected.
    if header_chain.header_tip_height > chain_state.tip_height then
      local peers = peer_manager:get_established_peers()
      if #peers > 0 then
        block_downloader:schedule_downloads(peers)
      end
    end

    -- Drive connection of any buffered blocks from the main loop, one block per
    -- iteration (the at-tip connect cap is 1), so the RPC/P2P tick below runs
    -- between each ~10-31s block validation instead of being frozen behind a
    -- multi-block connect batch. connect_pending_blocks is otherwise only invoked
    -- by handle_block on a fresh block message; this drain-drive guarantees
    -- buffered / out-of-order bodies still connect (they became connectable after
    -- their parent, but no new message would arrive to trigger them) and is what
    -- makes the single-block at-tip cap safe against a drain stall. Cheap no-op
    -- when nothing is pending (get_pending_count is O(pending)).
    if block_downloader:get_pending_count() > 0 then
      local cok, cerr = pcall(function() block_downloader:connect_pending_blocks() end)
      if not cok then
        print(string.format("connect-drive error: %s", tostring(cerr)))
      end
    end

    -- Process RPC (pcall to prevent tick errors from crashing the server socket)
    local rpc_ok, rpc_err = pcall(function() rpc_server:tick() end)
    if not rpc_ok then
      print(string.format("RPC tick error: %s", tostring(rpc_err)))
    end
    -- Long-polls deferred during a gettxoutsetinfo walk. A block connected
    -- above may be the tip they were waiting on; shutdown answers the rest.
    pcall(function() rpc_server:drain_deferred_waits() end)

    -- Process REST
    if rest_server then
      rest_server:tick()
    end

    -- Process Prometheus metrics requests (non-blocking)
    if metrics_server then
      metrics_server:tick()
    end

    -- Periodic status update
    local now = socket.gettime()
    if now - last_status > 60 then
      -- Bounded incremental GC step during periodic housekeeping so dead
      -- allocations drain steadily even during quiet intervals between blocks
      -- (never a stop-the-world collectgarbage("collect")).
      collectgarbage("step", 200)
      local peers = peer_manager:get_established_peers()
      print(string.format("[%s] Height: %d | Headers: %d | Peers: %d | Mempool: %d txs (%d bytes) | Pending: %d (%d bytes / %d cap) | Inflight: %d",
        os.date("%Y-%m-%d %H:%M:%S"),
        chain_state.tip_height or 0,
        header_chain.header_tip_height,
        #peers,
        mempool.tx_count,
        mempool.total_size,
        block_downloader:get_pending_count(),
        block_downloader:get_pending_bytes(),
        block_downloader.pending_bytes_cap or 0,
        block_downloader:get_inflight_count()
      ))

      -- [DIAG] Wedge-diagnostic line: captures state that the existing
      -- status line omits but that matters when the node wedges
      -- (state R, RPC unresponsive, RSS growing). Written so future
      -- post-mortems have data on whether the wedge is GC-stall,
      -- heap-blowup, cursor-skip, or peer-starvation.
      --
      --   gc_kb            : Lua heap via collectgarbage("count") — a
      --                      jump here correlates with a GC pause; a
      --                      steady climb means a leak.
      --   rss_kb           : process RSS from /proc/self/status — if
      --                      gc_kb stays flat but rss_kb grows, the
      --                      allocation is FFI or native (not Lua heap).
      --   dl_conn_gap      : next_download_height - next_connect_height
      --                      — shows whether the scheduler is running
      --                      ahead of the connector (normal) or stuck
      --                      at the cursor (wedge).
      --   since_connect_s  : seconds since next_connect_height last
      --                      advanced — the 90 s STALL RECOVERY timer
      --                      source-of-truth. If this grows past 90
      --                      without a STALL RECOVERY line, recovery
      --                      is broken.
      local gc_kb = collectgarbage("count")
      local rss_kb = 0
      local f = io.open("/proc/self/status", "r")
      if f then
        for line in f:lines() do
          local m = line:match("^VmRSS:%s*(%d+)")
          if m then rss_kb = tonumber(m); break end
        end
        f:close()
      end
      local dl_conn_gap = (block_downloader.next_download_height or 0)
        - (block_downloader.next_connect_height or 0)
      local since_connect_s = 0
      if block_downloader.last_connect_advance and block_downloader.last_connect_advance > 0 then
        since_connect_s = now - block_downloader.last_connect_advance
      end
      print(string.format(
        "[DIAG] gc_kb=%d rss_kb=%d dl_conn_gap=%d since_connect_s=%.0f peers=%d pending=%d pending_bytes=%d pending_cap=%d inflight=%d",
        math.floor(gc_kb), rss_kb, dl_conn_gap, since_connect_s,
        #peers,
        block_downloader:get_pending_count(),
        block_downloader:get_pending_bytes(),
        block_downloader.pending_bytes_cap or 0,
        block_downloader:get_inflight_count()))

      last_status = now
    end

    -- Short sleep to avoid busy-waiting (reduced for RPC throughput)
    socket.sleep(0.001)
  end

  -- Cleanup
  print("Shutting down...")
  -- Core's waitfor* returns the current block on shutdown. Do this before
  -- the RPC socket is closed so a deferred long-poll still gets a reply.
  pcall(function() rpc_server:drain_deferred_waits() end)

  -- Stop JIT profiling
  if args.jitprofile then
    local ok, jit_p = pcall(require, "jit.p")
    if ok then
      jit_p.stop()
      print("JIT profile written to " .. datadir .. "/jit_profile.txt")
    end
  end
  if args.jitverbose then
    local ok, jit_v = pcall(require, "jit.v")
    if ok then
      jit_v.off()
      print("JIT verbose log written to " .. datadir .. "/jit_verbose.txt")
    end
  end

  peer_manager:stop()
  rpc_server:stop()
  if rest_server then rest_server:stop() end
  -- Final wallet flush on clean shutdown. The variable `wallet_path` was never
  -- defined in this scope (latent bug: a nil path made save() a silent no-op),
  -- so persist to the wallet's remembered path (set at load/create) and fall
  -- back to the default path. save() is atomic+durable; save_if_dirty avoids a
  -- redundant write when the periodic flush already caught everything.
  if wallet then
    local sok, serr = wallet:save(wallet._save_path or default_wallet_path)
    if not sok then
      print("Warning: failed to save wallet on shutdown: " .. tostring(serr))
    end
  end
  -- Persist fee estimation data
  local save_ok, save_err = fee_estimator:save(fee_est_path)
  if save_ok then
    print("Saved fee estimation data to " .. fee_est_path)
  else
    print("Warning: failed to save fee estimates: " .. tostring(save_err))
  end
  -- Persist mempool to mempool.dat (Bitcoin Core compatible).
  local dump_ok, dump_count_or_err = mempool_persist_mod.dump(mempool, mempool_dat_path)
  if dump_ok then
    print(string.format("Dumped %d mempool transactions to %s",
      dump_count_or_err or 0, mempool_dat_path))
  else
    print("Warning: failed to dump mempool: " .. tostring(dump_count_or_err))
  end
  if fault.is_latched() then
    -- Do NOT close the DB: close() flushes the memtables, i.e. persists
    -- whatever the failed connect left behind (Core: AbortNode skips the
    -- coins-cache flush).  Exit without running destructors; the chainstate
    -- reopens at its last durable checkpoint.
    print("[FATAL] (AbortNode) exiting 1 without flushing the chainstate: "
      .. tostring(fault.reason()))
    ops.remove_pid_file(pid_path)
    pcall(function() logger:close() end)
    io.stdout:flush()
    io.stderr:flush()
    os.exit(1, false)
  end
  db.close()
  -- Remove PID file (Bitcoin Core init.cpp does this in the Shutdown path).
  ops.remove_pid_file(pid_path)
  -- Close logger so the file gets fsynced before exit.
  logger:close()
  if fault.is_latched() then
    -- db.close()'s final flush failed: the node did not stop cleanly.
    print("LunarBlock stopped WITH A FATAL ERROR (exit 1): " .. tostring(fault.reason()))
    io.stdout:flush()
    os.exit(1, false)
  end
  print("LunarBlock stopped.")
end

-- Export module for testing or run main if executed directly
M.main = main

-- Check if being run directly (not required as a module)
if not pcall(debug.getlocal, 4, 1) then
  -- Running as script
  -- First check for --help and --version before loading any modules
  for _, v in ipairs(arg) do
    if v == "--help" or v == "-h" then
      print("Usage: lunarblock [OPTIONS]")
      print("")
      print("A Bitcoin full node in Lua")
      print("")
      print("Options:")
      print("  -d, --datadir DIR       Data directory (default: ~/.lunarblock)")
      print("  -n, --network NET       Network: mainnet, testnet, regtest (default: mainnet)")
      print("      --rpcport PORT      RPC server port")
      print("      --rpcuser USER      RPC username (default: lunarblock)")
      print("      --rpcpassword PW    RPC password (if unset, a random cookie is written to <datadir>/.cookie)")
      print("      --rpcauth U:SALT$H  Hashed RPC credential, as Core's share/rpcauth (repeatable)")
      print("      --rpc-tls-cert PATH PEM cert path (enables HTTPS; requires --rpc-tls-key)")
      print("      --rpc-tls-key PATH  PEM private-key path (requires --rpc-tls-cert)")
      print("      --port PORT         P2P listen port")
      print("      --bind ADDR[:PORT]  Bind P2P listen socket (repeatable; default 0.0.0.0 and [::])")
      print("      --maxpeers N        Maximum peer connections (default: 125)")
      print("      --maxconnections N  Alias for --maxpeers (Bitcoin Core name)")
      print("      --dbcache MB        Database cache size in MB (default: 450)")
      print("      --par N             Script-verification threads (0=auto, 1=serial, default 0)")
      print("      --connect IP:PORT   Connect to specific peer")
      print("      --testnet           Use testnet")
      print("      --regtest           Use regtest")
      print("      --printtoconsole    Print log to console")
      print("      --nowalletcreate    Do not create wallet on first run")
      print("      --reindex           Rebuild UTXO set from blocks")
      print("      --reindex-chainstate Rebuild chainstate (UTXO set) from on-disk blocks")
      print("      --daemon            Run as daemon")
      print("      --jitprofile        Enable JIT profiling output")
      print("      --jitverbose        Enable verbose JIT compilation logging")
      print("      --prune N           Prune mode: 0=disabled, 1=manual, >=550=target MB")
      print("      --metricsport PORT  Prometheus metrics port (default: 9332, 0 = disabled)")
      print("      --metricsbind ADDR  Metrics listen address (default: 127.0.0.1; 0.0.0.0 = all interfaces)")
      print("      --rest              Enable REST API (no auth, read-only)")
      print("      --restport PORT     REST server port (default: 8080)")
      print("      --zmqpubhashblock ENDPOINT  Publish hashblock notifications")
      print("      --zmqpubhashtx ENDPOINT     Publish hashtx notifications")
      print("      --zmqpubrawblock ENDPOINT   Publish rawblock notifications")
      print("      --zmqpubrawtx ENDPOINT      Publish rawtx notifications")
      print("      --zmqpubsequence ENDPOINT   Publish sequence notifications")
      print("      --zmqpubhwm N               ZMQ high water mark (default: 1000)")
      print("      --import-blocks FILE        Import blocks from framed file (or - for stdin)")
      print("      --import-utxo FILE          Import UTXO snapshot from Core dumptxoutset file (AssumeUTXO)")
      print("      --pid PATH                  Path to PID file (default: <datadir>/lunarblock.pid)")
      print("      --debug CATS                Enable debug categories (comma-separated; e.g. net,mempool,1=all)")
      print("      --log PATH                  Path to log file (default: <datadir>/debug.log)")
      print("      --conf PATH                 Path to bitcoin.conf-style config file")
      print("      --ready-fd N                Write READY token to this FD when listeners are up")
      print("      --mempool-fullrbf BOOL      Mempool full-RBF policy (default: 1 = on, Core v28+ default)")
      print("      --noassumevalid             Disable assumevalid: verify every script/signature from genesis (AV=0 parity)")
      print("      --assumevalid HASH          Override assumevalid block hash; 0 disables (full script verification)")
      print("      --externalip IP[:PORT]      Own public address to advertise to peers (repeatable; bare IP = P2P listen port; implies --discover=0)")
      print("      --discover[=0|1]            Learn own public address from outbound peers (default: 1 unless --externalip)")
      print("      --version           Print version and exit")
      print("  -h, --help              Show this help message")
      os.exit(0)
    elseif v == "--version" then
      print("LunarBlock v" .. VERSION)
      print("LuaJIT " .. (jit and jit.version or "unknown"))
      os.exit(0)
    end
  end
  main()
end

return M
