"""Fork-specific ord configuration, patch overlay, and launch script templates."""
from __future__ import annotations


def render_ord_yaml(ctx: dict) -> str:
    """Render ord/ord.yaml aligned with the fork's deterministic RPC and HTTP ports."""
    slug = ctx["slug"]
    ticker = ctx["ticker"]
    return f"""# ord 0.29.1 configuration for {ctx['name']} ({ticker})
# Fork launch_id: {ctx['launch_id']}
# Descriptor hash: {ctx['descriptor_hash']}
# Mining is OFF by default (ord is read-only indexer/explorer here).
chain: mainnet
bitcoin_rpc_url: "http://127.0.0.1:{ctx['rpc_port']}"
bitcoin_data_dir: "./data/node"
data_dir: "./data/ord"
http_port: {ctx['ord_port']}
index_sats: true
index_addresses: true
index_transactions: true
index_runes: false
no_index_inscriptions: false
mining_enabled: false
fork:
  ticker: "{ticker}"
  slug: "{slug}"
  hrp: "{ctx['hrp']}"
  p2p_port: {ctx['p2p_port']}
  rpc_port: {ctx['rpc_port']}
  magic: "{ctx['magic']}"
  genesis_hash: "{ctx['genesis_hash']}"
"""


def render_ord_patch(ctx: dict) -> str:
    """Render ord/ord-fork.patch aligned with patches/ord-0.29.1-qwencoin.patch."""
    ticker = ctx["ticker"]
    name = ctx["name"]
    rpc_port = ctx["rpc_port"]
    genesis_hex = ctx["genesis_block_hex"]
    pow_mode = ctx["pow"]["mode"]

    cargo_patch = ""
    if pow_mode == "model_hash":
        cargo_patch = (
            "diff --git a/Cargo.toml b/Cargo.toml\n"
            "--- a/Cargo.toml\n"
            "+++ b/Cargo.toml\n"
            "@@ -120,3 +120,8 @@ doctest = false\n"
            " [[test]]\n"
            " name = \"integration\"\n"
            " path = \"tests/lib.rs\"\n"
            "+\n"
            f"+# {name} ({ticker}): model-tied PoW routes rust-bitcoin/secp256k1 SHA-256 through qsha-sys.\n"
            "+[patch.crates-io]\n"
            "+bitcoin_hashes = { path = \"../rust/bitcoin_hashes\" }\n"
            "+secp256k1-sys = { path = \"../rust/secp256k1-sys\" }\n"
        )

    return (
        f"{cargo_patch}"
        "diff --git a/src/chain.rs b/src/chain.rs\n"
        "--- a/src/chain.rs\n"
        "+++ b/src/chain.rs\n"
        "@@ -1,5 +1,7 @@\n"
        " use {super::*, clap::ValueEnum};\n"
        " \n"
        f"+const FORK_GENESIS: &str = \"{genesis_hex}\";\n"
        "+\n"
        " #[derive(Default, ValueEnum, Copy, Clone, Debug, PartialEq, Serialize, Deserialize)]\n"
        " #[serde(rename_all = \"kebab-case\")]\n"
        " pub enum Chain {\n"
        "@@ -28,7 +30,7 @@ impl Chain {\n"
        " \n"
        "   pub(crate) fn default_rpc_port(self) -> u16 {\n"
        "     match self {\n"
        "-      Self::Mainnet => 8332,\n"
        f"+      Self::Mainnet => {rpc_port},\n"
        "       Self::Regtest => 18443,\n"
        "       Self::Signet => 38332,\n"
        "       Self::Testnet => 18332,\n"
        "@@ -45,7 +47,7 @@ impl Chain {\n"
        " \n"
        "   pub(crate) fn first_inscription_height(self) -> u32 {\n"
        "     match self {\n"
        "-      Self::Mainnet => 767430,\n"
        "+      Self::Mainnet => 0,\n"
        "       Self::Regtest => 0,\n"
        "       Self::Signet => 112402,\n"
        "       Self::Testnet => 2413343,\n"
        "@@ -59,7 +61,7 @@ impl Chain {\n"
        " \n"
        "   pub(crate) fn jubilee_height(self) -> u32 {\n"
        "     match self {\n"
        "-      Self::Mainnet => 824544,\n"
        "+      Self::Mainnet => 0,\n"
        "       Self::Regtest => 110,\n"
        "       Self::Signet => 175392,\n"
        "       Self::Testnet => 2544192,\n"
        "@@ -68,5 +70,9 @@ impl Chain {\n"
        "   }\n"
        " \n"
        "   pub(crate) fn genesis_block(self) -> Block {\n"
        f"+    // {name} ({ticker}): fork genesis committed by descriptor {ctx['descriptor_hash'][:16]}..\n"
        "+    if self == Self::Mainnet {\n"
        "+      return bitcoin::consensus::deserialize(&hex::decode(FORK_GENESIS).unwrap()).unwrap();\n"
        "+    }\n"
        "     bitcoin::blockdata::constants::genesis_block(self.network())\n"
        "   }\n"
        "diff --git a/src/index/updater.rs b/src/index/updater.rs\n"
        "--- a/src/index/updater.rs\n"
        "+++ b/src/index/updater.rs\n"
        "@@ -77,7 +77,19 @@ impl Updater<'_> {\n"
        " \n"
        "     let mut uncommitted = 0;\n"
        "     let mut utxo_cache = HashMap::new();\n"
        "+    // Fork reorg guard (from patches/ord-0.29.1-qwencoin.patch): drop batch if blocks unlink.\n"
        "+    let mut previous: Option<BlockHash> = None;\n"
        "     while let Ok(block) = rx.recv() {\n"
        "+      if let Some(previous) = previous {\n"
        "+        if block.header.prev_blockhash != previous {\n"
        "+          bail!(\n"
        "+            \"block at height {} does not link to previous block in batch; dropping batch\",\n"
        "+            self.height,\n"
        "+          );\n"
        "+        }\n"
        "+      }\n"
        "+      previous = Some(block.header.block_hash());\n"
        "+\n"
        "       self.index_block(\n"
        "         &mut output_sender,\n"
        "         &mut txout_receiver,\n"
        "diff --git a/src/settings.rs b/src/settings.rs\n"
        "--- a/src/settings.rs\n"
        "+++ b/src/settings.rs\n"
        "@@ -437,7 +437,20 @@ impl Settings {\n"
        "       );\n"
        "     }\n"
        " \n"
        "-    let client = Client::new(&rpc_url, bitcoin_credentials.clone()).with_context(|| {\n"
        "+    // Extended RPC timeout matching patches/ord-0.29.1-qwencoin.patch.\n"
        "+    let client = (|| -> Result<Client> {\n"
        "+      let (user, pass) = bitcoin_credentials.clone().get_user_pass()?;\n"
        "+      let mut builder = bitcoincore_rpc::jsonrpc::simple_http::Builder::new()\n"
        "+        .url(&rpc_url)?\n"
        "+        .timeout(Duration::from_secs(3600));\n"
        "+      if let Some(user) = user {\n"
        "+        builder = builder.auth(user, pass);\n"
        "+      }\n"
        "+      Ok(Client::from_jsonrpc(\n"
        "+        bitcoincore_rpc::jsonrpc::Client::with_transport(builder.build()),\n"
        "+      ))\n"
        "+    })()\n"
        "+    .with_context(|| {\n"
        "       format!(\n"
        "         \"failed to connect to Bitcoin Core RPC at `{rpc_url}` with {}\",\n"
        "         match bitcoin_credentials {\n"
        "diff --git a/src/wallet/batch/plan.rs b/src/wallet/batch/plan.rs\n"
        "--- a/src/wallet/batch/plan.rs\n"
        "+++ b/src/wallet/batch/plan.rs\n"
        "@@ -695,6 +695,7 @@ impl Plan {\n"
        "         active: Some(false),\n"
        "         range: None,\n"
        "         next_index: None,\n"
        "-        internal: Some(false),\n"
        "+        // Bitcoin Inquisition 29.4 rejects `internal` on an inactive descriptor\n"
        "+        internal: None,\n"
        "         label: Some(\"commit tx recovery key\".to_string()),\n"
        "       })?;\n"
    )


def render_run_ord_sh(ctx: dict) -> str:
    """Render ord/run-ord.sh pointing at the fork's RPC and HTTP ports."""
    slug = ctx["slug"]
    ticker = ctx["ticker"]
    rpc_port = ctx["rpc_port"]
    ord_port = ctx["ord_port"]

    return f"""#!/usr/bin/env bash
# Launch ord explorer/indexer for {ctx['name']} ({ticker}).
# Read-only HTTP explorer; holds no spending key and does not mine (mine=0).
set -euo pipefail

KIT_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
FORK_TICKER="{ticker}"
FORK_SLUG="{slug}"
FORK_RPC_URL="${{FORK_RPC_URL:-http://127.0.0.1:{rpc_port}}}"
ORD_BIND="${{ORD_BIND:-127.0.0.1}}"
ORD_PORT="${{ORD_PORT:-{ord_port}}}"
ORD_DATA_DIR="${{ORD_DATA_DIR:-$KIT_ROOT/data/ord}}"
NODE_DATA_DIR="${{NODE_DATA_DIR:-$KIT_ROOT/data/node}}"
ORD_BIN="${{ORD_BIN:-ord}}"
MINING_ENABLED=0

if [ "${{1:-}}" = "--check-only" ]; then
  echo "ord[{ticker}]: rpc=$FORK_RPC_URL http=$ORD_BIND:$ORD_PORT config=$KIT_ROOT/ord/ord.yaml mining=$MINING_ENABLED"
  exit 0
fi

command -v "$ORD_BIN" >/dev/null 2>&1 || {{
  echo "run-ord: '$ORD_BIN' not found in PATH (set ORD_BIN=/path/to/ord)" >&2
  exit 1
}}

mkdir -p "$ORD_DATA_DIR"
exec "$ORD_BIN" \\
  --config "$KIT_ROOT/ord/ord.yaml" \\
  --bitcoin-rpc-url "$FORK_RPC_URL" \\
  --bitcoin-data-dir "$NODE_DATA_DIR" \\
  --data-dir "$ORD_DATA_DIR" \\
  --index-sats \\
  server \\
  --http \\
  --address "$ORD_BIND" \\
  --http-port "$ORD_PORT"
"""
