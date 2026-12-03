mod wallet_cli;

use ed25519_dalek::SigningKey;
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

use solzin_chain::blockchain;
use solzin_chain::network::{
    handshake::HandshakeConfig,
    listener::NodeListener,
    manager::NetworkManager,
    runtime::{MiningStepResult, NodeRuntime},
};

use blockchain::chain::{COIN, INITIAL_TARGET, MAX_SUPPLY, MINING_BUDGET};
use blockchain::economics::GenesisAllocations;
use blockchain::storage::{create_chain_if_absent, load_chain, save_chain};

const MAX_DISCOVERED_RECONNECT_PEERS: usize = 64;

fn is_valid_peer_address(address: &str) -> bool {
    if address.parse::<std::net::SocketAddr>().is_ok() {
        return address
            .parse::<std::net::SocketAddr>()
            .is_ok_and(|socket| socket.port() != 0);
    }

    let Some((host, port)) = address.rsplit_once(':') else {
        return false;
    };

    if port.parse::<u16>().ok().filter(|port| *port > 0).is_none()
        || host.is_empty()
        || host.len() > 253
        || !host.is_ascii()
    {
        return false;
    }

    let hostname = host.strip_suffix('.').unwrap_or(host);

    !hostname.is_empty()
        && hostname.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn queue_discovered_peer_addresses(
    addresses: Vec<String>,
    reconnect_peers: &mut Vec<(String, String, Duration, Instant)>,
    seen_ids: &mut HashSet<String>,
    seen_addresses: &mut HashSet<String>,
    protected_ids: &HashSet<String>,
    discovered_peer_count: &mut usize,
) -> Vec<String> {
    let mut queued = Vec::new();

    for address in addresses {
        let address_key = address
            .parse::<std::net::SocketAddr>()
            .map(|socket| socket.to_string())
            .unwrap_or(address);

        if seen_addresses.contains(&address_key) {
            continue;
        }

        let id = format!("discovered-{address_key}");
        if id.len() > 128 || seen_ids.contains(&id) {
            continue;
        }

        if *discovered_peer_count >= MAX_DISCOVERED_RECONNECT_PEERS {
            let Some(index) = reconnect_peers.iter().position(|(peer_id, _, _, _)| {
                peer_id.starts_with("discovered-") && !protected_ids.contains(peer_id)
            }) else {
                continue;
            };

            let (evicted_id, evicted_address, _, _) = reconnect_peers.remove(index);
            seen_ids.remove(&evicted_id);
            seen_addresses.remove(&evicted_address);
            *discovered_peer_count -= 1;
        }

        seen_addresses.insert(address_key.clone());
        seen_ids.insert(id.clone());

        reconnect_peers.push((
            id,
            address_key.clone(),
            Duration::from_secs(5),
            Instant::now() + Duration::from_secs(5),
        ));

        *discovered_peer_count += 1;
        queued.push(address_key);
    }

    queued
}

#[cfg(test)]
fn load_or_create_node_id(path: &Path) -> Result<[u8; 32], String> {
    match fs::read(path) {
        Ok(bytes) => return parse_node_id(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("Cannot read node identity: {error}")),
    }

    let mut node_id = [0u8; 32];
    getrandom::fill(&mut node_id)
        .map_err(|error| format!("Secure random generation failed: {error}"))?;

    if node_id.iter().all(|byte| *byte == 0) {
        return Err("Secure random generator returned an invalid node identity".to_string());
    }

    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    options.mode(0o600);

    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return parse_node_id(fs::read(path).map_err(|read_error| {
                format!("Cannot read existing node identity: {read_error}")
            })?);
        }
        Err(error) => return Err(format!("Cannot create node identity: {error}")),
    };

    let result = file.write_all(&node_id).and_then(|()| file.sync_all());

    if let Err(error) = result {
        drop(file);
        return Err(format!(
            "Cannot persist node identity; file was preserved for manual recovery: {error}"
        ));
    }

    Ok(node_id)
}

fn signing_key_from_secret_bytes(mut bytes: Vec<u8>) -> Result<SigningKey, String> {
    if bytes.len() != 32 {
        bytes.zeroize();
        return Err("Node key file must contain exactly 32 bytes".to_string());
    }

    let mut secret = [0u8; 32];
    secret.copy_from_slice(&bytes);
    bytes.zeroize();

    let key = SigningKey::from_bytes(&secret);
    secret.zeroize();
    Ok(key)
}

fn load_or_create_node_key(path: &Path) -> Result<SigningKey, String> {
    match fs::read(path) {
        Ok(bytes) => signing_key_from_secret_bytes(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut secret = [0u8; 32];
            getrandom::fill(&mut secret)
                .map_err(|error| format!("Secure random generation failed: {error}"))?;

            let key = SigningKey::from_bytes(&secret);

            #[cfg(unix)]
            use std::os::unix::fs::OpenOptionsExt;

            let mut options = OpenOptions::new();
            options.write(true).create_new(true);

            #[cfg(unix)]
            options.mode(0o600);

            let mut file = match options.open(path) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    secret.zeroize();
                    let bytes = fs::read(path).map_err(|read_error| {
                        format!("Cannot read existing node key: {read_error}")
                    })?;
                    return signing_key_from_secret_bytes(bytes);
                }
                Err(error) => {
                    secret.zeroize();
                    return Err(format!("Cannot create node key: {error}"));
                }
            };

            if let Err(error) = file.write_all(&secret).and_then(|()| file.sync_all()) {
                secret.zeroize();
                drop(file);
                return Err(format!(
                    "Cannot persist node key; file was preserved for manual recovery: {error}"
                ));
            }

            secret.zeroize();
            Ok(key)
        }
        Err(error) => Err(format!("Cannot read node key: {error}")),
    }
}

#[cfg(test)]
fn node_id_from_signing_key(key: &SigningKey) -> [u8; 32] {
    use sha2::Digest;

    let mut hasher = sha2::Sha256::new();
    hasher.update(b"SOLZIN-NODE-ID-V1");
    hasher.update(key.verifying_key().as_bytes());
    hasher.finalize().into()
}

#[cfg(test)]
fn parse_node_id(bytes: Vec<u8>) -> Result<[u8; 32], String> {
    let node_id: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "Node identity file must contain exactly 32 bytes".to_string())?;

    if node_id.iter().all(|byte| *byte == 0) {
        return Err("Node identity file contains an invalid identity".to_string());
    }

    Ok(node_id)
}

fn initialize_genesis(path: &Path, args: &[String]) -> Result<String, String> {
    if args.len() != 4 {
        return Err(
            "Usage: init-genesis <founder> <community> <games-rewards> <development>".to_string(),
        );
    }

    let allocations = GenesisAllocations {
        founder: args[0].clone(),
        community: args[1].clone(),
        games_rewards: args[2].clone(),
        development: args[3].clone(),
    };

    let chain = blockchain::Blockchain::new_with_genesis(allocations)?;
    create_chain_if_absent(&chain, path)?;

    Ok(chain.blocks[0].hash.clone())
}

fn verify_genesis(path: &Path) -> Result<(), String> {
    let chain = load_chain(path)?;

    if !chain.is_valid() {
        return Err("Blockchain validation failed".to_string());
    }

    if chain.blocks.len() != 1 {
        return Err("Genesis verification requires exactly one block".to_string());
    }

    let genesis = &chain.blocks[0];
    let allocations = genesis
        .genesis_allocations
        .as_ref()
        .ok_or_else(|| "Genesis allocations are missing".to_string())?;

    println!("SOLZIN V3 Genesis verified.");
    println!("Genesis Hash: {}", genesis.hash);

    for (address, amount) in allocations.entries() {
        println!(
            "Allocation: {address} | {}.{:08} SOLZIN",
            amount / 100_000_000,
            amount % 100_000_000
        );
    }

    Ok(())
}

fn show_chain_status(path: &Path) -> Result<(), String> {
    let chain = load_chain(path)?;
    let ledger = chain.ledger()?;

    let genesis = chain
        .blocks
        .first()
        .ok_or_else(|| "Blockchain is empty".to_string())?;

    let allocations = genesis
        .genesis_allocations
        .as_ref()
        .ok_or_else(|| "Genesis allocations are missing".to_string())?;

    let total_issued = ledger.total_issued();
    let mining_issued = ledger.mining_issued();

    let mining_remaining = MINING_BUDGET
        .checked_sub(mining_issued)
        .ok_or_else(|| "Mining issuance exceeds its budget".to_string())?;

    let supply_remaining = MAX_SUPPLY
        .checked_sub(total_issued)
        .ok_or_else(|| "Total issuance exceeds maximum supply".to_string())?;

    println!("SOLZIN V3 Chain Status");
    println!("Genesis Hash: {}", genesis.hash);
    println!("Height: {}", chain.blocks.len() - 1);
    println!(
        "Total Issued: {}.{:08} SOLZIN",
        total_issued / COIN,
        total_issued % COIN
    );
    println!(
        "Mining Issued: {}.{:08} SOLZIN",
        mining_issued / COIN,
        mining_issued % COIN
    );
    println!(
        "Mining Budget Remaining: {}.{:08} SOLZIN",
        mining_remaining / COIN,
        mining_remaining % COIN
    );
    println!(
        "Maximum Supply Remaining: {}.{:08} SOLZIN",
        supply_remaining / COIN,
        supply_remaining % COIN
    );

    for (address, initial) in allocations.entries() {
        let balance = ledger.balance_of(address);
        println!(
            "Treasury: {address} | Initial: {}.{:08} | Current: {}.{:08} SOLZIN",
            initial / COIN,
            initial % COIN,
            balance / COIN,
            balance % COIN
        );
    }

    Ok(())
}

fn mine_test_block(reward_address: &str) -> Result<(), String> {
    let source_path = Path::new("solzin-chain.dat");
    let test_path = Path::new("solzin-mining-test.dat");

    if test_path.exists() {
        return Err("Mining test file already exists; refusing to overwrite it".to_string());
    }

    let mut chain = load_chain(source_path)?;

    if !chain.is_valid() || chain.blocks.len() != 1 {
        return Err("Mining test requires a valid Genesis-only source chain".to_string());
    }

    if chain.blocks[0].genesis_allocations.is_none() {
        return Err("Source chain has no V3 Genesis allocations".to_string());
    }

    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| format!("System clock error: {error}"))?
        .as_secs();

    chain.add_local_block(Vec::new(), timestamp, reward_address.to_string(), timestamp)?;

    create_chain_if_absent(&chain, test_path)?;

    let ledger = chain.ledger()?;
    let block = chain
        .blocks
        .last()
        .ok_or_else(|| "Mined block is missing".to_string())?;

    println!("SOLZIN V3 test block mined.");
    println!("Test file: {}", test_path.display());
    println!("Height: {}", block.index);
    println!("Nonce: {}", block.nonce);
    println!("Hash: {}", block.hash);
    println!("Reward recipient: {}", reward_address);
    println!(
        "Total issued: {}.{:08} SOLZIN",
        ledger.total_issued() / COIN,
        ledger.total_issued() % COIN
    );

    Ok(())
}

fn show_mining_test_status(path: &Path) -> Result<(), String> {
    let chain = load_chain(path)?;
    let ledger = chain.ledger()?;

    if chain.blocks.len() != 2 {
        return Err("Mining test chain must contain exactly one mined block".to_string());
    }

    let genesis = &chain.blocks[0];
    if genesis.genesis_allocations.is_none() {
        return Err("Mining test chain has no V3 Genesis allocations".to_string());
    }

    let block = &chain.blocks[1];
    let recipient = block
        .reward_recipient
        .as_deref()
        .ok_or_else(|| "Mined block has no reward recipient".to_string())?;

    let mining_issued = ledger.mining_issued();
    if mining_issued == 0 {
        return Err("Mining test chain has no mining rewards".to_string());
    }

    let mining_remaining = MINING_BUDGET
        .checked_sub(mining_issued)
        .ok_or_else(|| "Mining issuance exceeds its budget".to_string())?;
    let supply_remaining = MAX_SUPPLY
        .checked_sub(ledger.total_issued())
        .ok_or_else(|| "Total issuance exceeds maximum supply".to_string())?;
    let balance = ledger.balance_of(recipient);

    println!("SOLZIN V3 Mining Test Status");
    println!("Test file: {}", path.display());
    println!("Genesis Hash: {}", genesis.hash);
    println!("Height: {}", block.index);
    println!("Block Hash: {}", block.hash);
    println!("Nonce: {}", block.nonce);
    println!("Reward Recipient: {recipient}");
    println!(
        "Recipient Balance: {}.{:08} SOLZIN",
        balance / COIN,
        balance % COIN
    );
    println!(
        "Mining Reward: {}.{:08} SOLZIN",
        mining_issued / COIN,
        mining_issued % COIN
    );
    println!(
        "Total Issued: {}.{:08} SOLZIN",
        ledger.total_issued() / COIN,
        ledger.total_issued() % COIN
    );
    println!(
        "Mining Budget Remaining: {}.{:08} SOLZIN",
        mining_remaining / COIN,
        mining_remaining % COIN
    );
    println!(
        "Maximum Supply Remaining: {}.{:08} SOLZIN",
        supply_remaining / COIN,
        supply_remaining % COIN
    );

    Ok(())
}

fn verify_mining_test(test_path: &Path, source_path: &Path) -> Result<(), String> {
    let source = load_chain(source_path)?;
    if !source.is_valid() || source.blocks.len() != 1 {
        return Err("Main Genesis chain is invalid or not Genesis-only".to_string());
    }

    let test = load_chain(test_path)?;
    if !test.is_valid() {
        return Err("Mining test blockchain validation failed".to_string());
    }
    if test.blocks.len() != 2 {
        return Err("Mining test must contain exactly one mined block".to_string());
    }

    let source_genesis = &source.blocks[0];
    let genesis = &test.blocks[0];

    if source_genesis.hash != genesis.hash {
        return Err("Mining test Genesis does not match main Genesis".to_string());
    }
    if genesis.genesis_allocations.is_none() {
        return Err("Mining test Genesis allocations are missing".to_string());
    }

    let block = &test.blocks[1];
    if block.index != 1 {
        return Err("Unexpected mining test block height".to_string());
    }
    if !block.transactions.is_empty() {
        return Err("Mining test block unexpectedly contains transactions".to_string());
    }

    let recipient = block
        .reward_recipient
        .as_deref()
        .ok_or_else(|| "Mining test block has no reward recipient".to_string())?;

    let expected_reward = blockchain::chain::block_subsidy(block.index);
    if expected_reward == 0 {
        return Err("Expected mining reward is zero".to_string());
    }

    let source_ledger = source.ledger()?;
    let test_ledger = test.ledger()?;

    if test_ledger.mining_issued() != expected_reward {
        return Err("Mining issuance does not match expected block subsidy".to_string());
    }

    let expected_total = source_ledger
        .total_issued()
        .checked_add(expected_reward)
        .ok_or_else(|| "Expected total issuance overflow".to_string())?;

    if test_ledger.total_issued() != expected_total {
        return Err("Total issuance does not match expected mining reward".to_string());
    }

    let expected_balance = source_ledger
        .balance_of(recipient)
        .checked_add(expected_reward)
        .ok_or_else(|| "Expected recipient balance overflow".to_string())?;

    if test_ledger.balance_of(recipient) != expected_balance {
        return Err("Recipient balance does not match expected mining reward".to_string());
    }

    let mining_remaining = MINING_BUDGET
        .checked_sub(test_ledger.mining_issued())
        .ok_or_else(|| "Mining issuance exceeds its budget".to_string())?;

    let supply_remaining = MAX_SUPPLY
        .checked_sub(test_ledger.total_issued())
        .ok_or_else(|| "Total issuance exceeds maximum supply".to_string())?;

    println!("SOLZIN V3 Mining Test Verified.");
    println!("Genesis Hash: {}", genesis.hash);
    println!("Block Hash: {}", block.hash);
    println!("Height: {}", block.index);
    println!("Reward Recipient: {recipient}");
    println!(
        "Verified Block Reward: {}.{:08} SOLZIN",
        expected_reward / COIN,
        expected_reward % COIN
    );
    println!(
        "Verified Recipient Balance: {}.{:08} SOLZIN",
        expected_balance / COIN,
        expected_balance % COIN
    );
    println!(
        "Total Issued: {}.{:08} SOLZIN",
        test_ledger.total_issued() / COIN,
        test_ledger.total_issued() % COIN
    );
    println!(
        "Mining Budget Remaining: {}.{:08} SOLZIN",
        mining_remaining / COIN,
        mining_remaining % COIN
    );
    println!(
        "Maximum Supply Remaining: {}.{:08} SOLZIN",
        supply_remaining / COIN,
        supply_remaining % COIN
    );

    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("mine-test") {
        if args.len() != 2 {
            eprintln!("Usage: mine-test <reward-address>");
        } else if let Err(error) = mine_test_block(&args[1]) {
            eprintln!("Test mining failed: {error}");
        }
        return;
    }

    if args.first().map(String::as_str) == Some("verify-mining-test") {
        if let Err(error) = verify_mining_test(
            Path::new("solzin-mining-test.dat"),
            Path::new("solzin-chain.dat"),
        ) {
            eprintln!("Mining test verification failed: {error}");
        }
        return;
    }

    if args.first().map(String::as_str) == Some("mining-test-status") {
        if let Err(error) = show_mining_test_status(Path::new("solzin-mining-test.dat")) {
            eprintln!("Mining test status failed: {error}");
        }
        return;
    }

    if args.first().map(String::as_str) == Some("chain-status") {
        if let Err(error) = show_chain_status(Path::new("solzin-chain.dat")) {
            eprintln!("Chain status failed: {error}");
        }
        return;
    }

    if args.first().map(String::as_str) == Some("verify-genesis") {
        if let Err(error) = verify_genesis(Path::new("solzin-chain.dat")) {
            eprintln!("Genesis verification failed: {error}");
        }
        return;
    }

    if args.first().map(String::as_str) == Some("init-genesis") {
        match initialize_genesis(Path::new("solzin-chain.dat"), &args[1..]) {
            Ok(hash) => println!("SOLZIN V3 Genesis created. Hash: {hash}"),
            Err(error) => eprintln!("Genesis initialization failed: {error}"),
        }
        return;
    }

    if args.first().map(String::as_str) == Some("wallet") {
        if let Err(error) = wallet_cli::run(&args[1..]) {
            eprintln!("Wallet command failed: {error}");
        }
        return;
    }

    let storage_path = Path::new("solzin-chain.dat");
    let node_key_path = Path::new("solzin-node-key.dat");

    let chain = match load_chain(storage_path) {
        Ok(saved_chain) => {
            println!("Existing blockchain loaded.");
            saved_chain
        }
        Err(error) => {
            eprintln!("Cannot load SOLZIN V3 blockchain: {error}");
            return;
        }
    };

    if !chain.is_valid() {
        eprintln!("Blockchain validation failed. Node startup refused.");
        return;
    }

    for block in &chain.blocks {
        let pow_valid = block.index == 0 || block.has_valid_pow_target(INITIAL_TARGET);

        println!(
            "Block: {} | Nonce: {} | Hash: {} | Target PoW: {}",
            block.index, block.nonce, block.hash, pow_valid
        );
    }

    match chain.ledger() {
        Ok(ledger) => {
            let total_issued = ledger.total_issued();
            println!(
                "Total issued: {}.{:08} SOLZIN",
                total_issued / 100_000_000,
                total_issued % 100_000_000
            );
        }
        Err(error) => {
            eprintln!("Ledger error: {error}");
            return;
        }
    }

    let node_key = match load_or_create_node_key(node_key_path) {
        Ok(key) => key,
        Err(error) => {
            eprintln!("Node key error: {error}");
            return;
        }
    };

    let listen_address =
        std::env::var("SOLZIN_LISTEN_ADDR").unwrap_or_else(|_| "127.0.0.1:0".to_string());

    let listener = match NodeListener::bind(&listen_address) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("Cannot bind node listener: {error}");
            return;
        }
    };

    let actual_address = match listener.local_addr() {
        Ok(address) => address,
        Err(error) => {
            eprintln!("Cannot determine listener address: {error}");
            return;
        }
    };

    let config = HandshakeConfig::new_authenticated(node_key);
    let network_manager =
        match NetworkManager::new_with_identity_store("solzin-peer-identities.dat") {
            Ok(manager) => manager,
            Err(error) => {
                eprintln!("Cannot load peer identity store: {error}");
                return;
            }
        };

    let mut runtime = match NodeRuntime::new(chain, network_manager) {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("Cannot initialize node runtime: {error}");
            return;
        }
    };

    let mut saved_height = runtime.blockchain().blocks.len();
    let miner_address = std::env::var("SOLZIN_MINER_ADDRESS")
        .ok()
        .map(|address| address.trim().to_string())
        .filter(|address| !address.is_empty());
    let mut next_mining_attempt = Instant::now();

    if miner_address.is_some() {
        println!("Local mining enabled by SOLZIN_MINER_ADDRESS.");
    } else {
        println!("Local mining is disabled; set SOLZIN_MINER_ADDRESS to enable it.");
    }

    let mut reconnect_peers: Vec<(String, String, Duration, Instant)> = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut seen_addresses = HashSet::new();
    let mut discovered_peer_count = 0usize;
    let mut pending_connect_ids = HashSet::new();
    let mut synced_peer_ids = HashSet::new();
    let mut sync_retry_delays: HashMap<String, Duration> = HashMap::new();
    let mut next_sync_attempts: HashMap<String, Instant> = HashMap::new();

    if let Ok(peers) = std::env::var("SOLZIN_PEERS") {
        for entry in peers
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
        {
            let Some((id, address)) = entry.split_once('@') else {
                eprintln!("Ignoring invalid peer entry: expected id@host:port");
                continue;
            };

            let id = id.trim();
            let address = address.trim();

            if !is_valid_peer_address(address) {
                eprintln!("Ignoring peer {id}: invalid host:port address.");
                continue;
            }

            let address_key = address
                .parse::<std::net::SocketAddr>()
                .map(|socket| socket.to_string())
                .unwrap_or_else(|_| address.to_string());

            if id.is_empty()
                || address.is_empty()
                || !seen_ids.insert(id.to_string())
                || !seen_addresses.insert(address_key)
            {
                eprintln!("Ignoring peer entry with empty or duplicate ID/address.");
                continue;
            }

            reconnect_peers.push((
                id.to_string(),
                address.to_string(),
                Duration::from_secs(5),
                Instant::now() + Duration::from_secs(5),
            ));

            match runtime.start_connect_peer_address(
                id.to_string(),
                address,
                &config,
                Duration::from_secs(10),
            ) {
                Ok(()) => {
                    pending_connect_ids.insert(id.to_string());
                    println!("Started connection attempt to peer {id} at {address}.");
                }
                Err(error) => {
                    eprintln!("Cannot start connection to peer {id} at {address}: {error}");
                }
            }
        }
    }

    println!("SOLZIN V3 node is running.");
    println!("Listening on: {actual_address}");
    println!("Node identity loaded.");
    println!("Waiting for incoming peer connections.");

    loop {
        match runtime.poll_network_once(&listener, &config, Duration::from_secs(10)) {
            Ok(report) => {
                for (peer_id, error) in report.peer_errors {
                    pending_connect_ids.remove(&peer_id);
                    eprintln!("Peer {peer_id} error: {error}");
                }

                for (peer_id, replaced) in report.sync_completed {
                    if replaced {
                        println!("Synchronized blockchain with peer {peer_id}.");

                        if let Some(tip) = runtime.blockchain().blocks.last() {
                            let height = tip.index;
                            let hash = tip.hash.clone();

                            match runtime.announce_new_block(height, &hash) {
                                Ok(errors) => {
                                    for (target_peer, error) in errors {
                                        eprintln!(
                                            "Block announcement to {target_peer} failed: {error}"
                                        );
                                    }
                                }
                                Err(error) => {
                                    eprintln!("Block announcement failed: {error}");
                                }
                            }
                        }
                    } else {
                        println!("Peer {peer_id} has no higher-work chain.");
                    }
                }

                if let Some(error) = report.incoming_error {
                    eprintln!("Incoming connection error: {error}");
                }

                if let Some(reward_address) = miner_address.as_ref() {
                    if !runtime.has_mining_job() && Instant::now() >= next_mining_attempt {
                        match runtime.start_mining(reward_address.clone()) {
                            Ok(()) => println!("Started incremental mining job."),
                            Err(error) => {
                                eprintln!("Cannot start mining job: {error}");
                                next_mining_attempt = Instant::now() + Duration::from_secs(5);
                            }
                        }
                    }

                    if runtime.has_mining_job() {
                        match runtime.poll_mining_step(20_000) {
                            Ok(MiningStepResult::Idle | MiningStepResult::InProgress) => {}
                            Ok(MiningStepResult::Stale) => {
                                println!("Mining job cancelled because the chain tip changed.");
                                next_mining_attempt = Instant::now();
                            }
                            Ok(MiningStepResult::Mined { height, hash }) => {
                                println!("Mined block {height}: {hash}");
                                match runtime.announce_new_block(height, &hash) {
                                    Ok(errors) => {
                                        for (peer_id, error) in errors {
                                            eprintln!(
                                                "Block announcement to {peer_id} failed: {error}"
                                            );
                                        }
                                    }
                                    Err(error) => {
                                        eprintln!("Block announcement failed: {error}");
                                    }
                                }
                                next_mining_attempt = Instant::now();
                            }
                            Err(error) => {
                                eprintln!("Mining step failed: {error}");
                                next_mining_attempt = Instant::now() + Duration::from_secs(5);
                            }
                        }
                    }
                }

                let current_height = runtime.blockchain().blocks.len();

                if current_height != saved_height {
                    match save_chain(runtime.blockchain(), storage_path) {
                        Ok(()) => {
                            saved_height = current_height;
                            println!("Blockchain saved at height {}.", current_height - 1);
                        }
                        Err(error) => {
                            eprintln!("CRITICAL: Cannot persist updated blockchain: {error}");
                            return;
                        }
                    }
                }
            }
            Err(error) => {
                eprintln!("Node runtime error: {error}");
                return;
            }
        }

        let active_peer_ids: HashSet<String> = runtime.network().peer_ids().into_iter().collect();

        pending_connect_ids.retain(|id| runtime.network().has_pending_connection(id));

        let mut protected_peer_ids = active_peer_ids.clone();
        protected_peer_ids.extend(pending_connect_ids.iter().cloned());

        let known_addresses = runtime.network().peer_addresses();
        let known_address_set: HashSet<String> = known_addresses.iter().cloned().collect();
        seen_addresses.retain(|address| known_address_set.contains(address));

        let queued_addresses = queue_discovered_peer_addresses(
            known_addresses,
            &mut reconnect_peers,
            &mut seen_ids,
            &mut seen_addresses,
            &protected_peer_ids,
            &mut discovered_peer_count,
        );
        for address in queued_addresses {
            println!("Discovered peer address queued: {address}");
        }

        synced_peer_ids.retain(|id| active_peer_ids.contains(id));
        sync_retry_delays.retain(|id, _| active_peer_ids.contains(id));
        next_sync_attempts.retain(|id, _| active_peer_ids.contains(id));

        for (id, address, retry_delay, next_attempt) in &mut reconnect_peers {
            if active_peer_ids.contains(id) {
                pending_connect_ids.remove(id);

                if !synced_peer_ids.contains(id) {
                    let now = Instant::now();
                    let retry_ready = next_sync_attempts.get(id).map_or(true, |next| now >= *next);

                    if retry_ready {
                        match runtime.start_sync_peer(id) {
                            Ok(()) => {
                                synced_peer_ids.insert(id.clone());
                                sync_retry_delays.remove(id);
                                next_sync_attempts.remove(id);
                                println!(
                                    "Started incremental blockchain synchronization with peer {id}."
                                );
                            }
                            Err(_error) if runtime.has_sync_session(id) => {
                                synced_peer_ids.insert(id.clone());
                                sync_retry_delays.remove(id);
                                next_sync_attempts.remove(id);
                                println!("Synchronization is already active for peer {id}.");
                            }
                            Err(error) => {
                                let delay = *sync_retry_delays
                                    .entry(id.clone())
                                    .or_insert(Duration::from_secs(5));
                                next_sync_attempts.insert(id.clone(), now + delay);
                                sync_retry_delays.insert(
                                    id.clone(),
                                    delay.saturating_mul(2).min(Duration::from_secs(300)),
                                );
                                eprintln!("Cannot start sync with peer {id}: {error}");
                            }
                        }
                    }
                }

                *retry_delay = Duration::from_secs(5);
                *next_attempt = Instant::now() + *retry_delay;
                continue;
            }

            if pending_connect_ids.contains(id) || Instant::now() < *next_attempt {
                continue;
            }

            match runtime.start_connect_peer_address(
                id.clone(),
                address.as_str(),
                &config,
                Duration::from_secs(10),
            ) {
                Ok(()) => {
                    pending_connect_ids.insert(id.clone());
                    println!("Started connection attempt to peer {id} at {address}.");
                    *next_attempt = Instant::now() + *retry_delay;
                    *retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(300));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    *next_attempt = Instant::now() + Duration::from_secs(1);
                }
                Err(error) => {
                    eprintln!("Reconnect to peer {id} at {address} failed: {error}");
                    *next_attempt = Instant::now() + *retry_delay;
                    *retry_delay = retry_delay.saturating_mul(2).min(Duration::from_secs(300));
                }
            }
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_path(label: &str) -> std::path::PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "solzin-node-id-{label}-{}-{unique}",
            std::process::id()
        ))
    }

    #[test]
    fn creates_and_reloads_stable_node_identity() {
        let path = test_path("stable");

        let first = load_or_create_node_id(&path).unwrap();
        let second = load_or_create_node_id(&path).unwrap();

        assert_ne!(first, [0u8; 32]);
        assert_eq!(first, second);

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_truncated_node_identity() {
        let path = test_path("truncated");
        fs::write(&path, [1u8; 16]).unwrap();

        assert!(load_or_create_node_id(&path).is_err());

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_zero_node_identity() {
        let path = test_path("zero");
        fs::write(&path, [0u8; 32]).unwrap();

        assert!(load_or_create_node_id(&path).is_err());

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_oversized_node_identity() {
        let path = test_path("oversized");
        fs::write(&path, [1u8; 33]).unwrap();

        assert!(load_or_create_node_id(&path).is_err());

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn creates_and_reloads_stable_node_key() {
        let path = test_path("key-stable");
        let first = load_or_create_node_key(&path).unwrap();
        let second = load_or_create_node_key(&path).unwrap();

        assert_eq!(first.to_bytes(), second.to_bytes());
        assert_eq!(
            node_id_from_signing_key(&first),
            node_id_from_signing_key(&second)
        );

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_invalid_node_key_lengths() {
        let path = test_path("key-invalid");
        fs::write(&path, [1u8; 16]).unwrap();

        assert!(load_or_create_node_key(&path).is_err());

        fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn creates_node_key_with_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let path = test_path("key-permissions");
        let _key = load_or_create_node_key(&path).unwrap();
        let permissions = fs::metadata(&path).unwrap().permissions();

        assert_eq!(permissions.mode() & 0o777, 0o600);

        fs::remove_file(path).unwrap();
    }

    #[test]
    fn node_id_is_derived_from_public_key() {
        let first = SigningKey::from_bytes(&[21u8; 32]);
        let second = SigningKey::from_bytes(&[22u8; 32]);

        assert_eq!(
            node_id_from_signing_key(&first),
            node_id_from_signing_key(&first)
        );
        assert_ne!(
            node_id_from_signing_key(&first),
            node_id_from_signing_key(&second)
        );
    }
}

#[cfg(test)]
mod peer_discovery_tests {
    use super::*;

    #[test]
    fn validates_peer_socket_addresses() {
        for address in [
            "8.8.8.8:8333",
            "[2001:4860:4860::8888]:8333",
            "seed.solzin.org:8333",
            "node-1.example.net:443",
        ] {
            assert!(is_valid_peer_address(address), "{address}");
        }

        for address in [
            "",
            "8.8.8.8",
            "8.8.8.8:0",
            "8.8.8.8:abc",
            "example..com:8333",
            "-invalid.example:8333",
            "invalid-.example:8333",
            "example.com:65536",
            "host name:8333",
            "[2001:4860::1:8333",
        ] {
            assert!(!is_valid_peer_address(address), "{address}");
        }
    }

    #[test]
    fn queues_unique_discovered_addresses_only_once() {
        let mut reconnect_peers = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut seen_addresses = HashSet::new();
        let mut discovered_peer_count = 0;

        let queued = queue_discovered_peer_addresses(
            vec![
                "8.8.8.8:8333".to_string(),
                "8.8.8.8:8333".to_string(),
                "1.1.1.1:8333".to_string(),
            ],
            &mut reconnect_peers,
            &mut seen_ids,
            &mut seen_addresses,
            &HashSet::new(),
            &mut discovered_peer_count,
        );

        assert_eq!(queued, vec!["8.8.8.8:8333", "1.1.1.1:8333"]);
        assert_eq!(reconnect_peers.len(), 2);
        assert_eq!(discovered_peer_count, 2);
    }

    #[test]
    fn limits_discovered_reconnect_queue_to_64_addresses() {
        let mut reconnect_peers = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut seen_addresses = HashSet::new();
        let mut discovered_peer_count = 0;

        let addresses = (0..100)
            .map(|index| format!("11.{}.{}.1:8333", index / 256, index % 256))
            .collect();

        let queued = queue_discovered_peer_addresses(
            addresses,
            &mut reconnect_peers,
            &mut seen_ids,
            &mut seen_addresses,
            &HashSet::new(),
            &mut discovered_peer_count,
        );

        assert_eq!(queued.len(), 100);
        assert_eq!(reconnect_peers.len(), MAX_DISCOVERED_RECONNECT_PEERS);
        assert_eq!(discovered_peer_count, MAX_DISCOVERED_RECONNECT_PEERS);
    }

    #[test]
    fn rotates_discovered_queue_without_evicting_protected_peer() {
        let mut reconnect_peers = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut seen_addresses = HashSet::new();
        let mut discovered_peer_count = 0;

        let addresses: Vec<String> = (0..MAX_DISCOVERED_RECONNECT_PEERS)
            .map(|index| format!("11.0.{}.1:8333", index))
            .collect();

        queue_discovered_peer_addresses(
            addresses,
            &mut reconnect_peers,
            &mut seen_ids,
            &mut seen_addresses,
            &HashSet::new(),
            &mut discovered_peer_count,
        );

        let protected_id = "discovered-11.0.0.1:8333".to_string();
        let protected_ids = HashSet::from([protected_id.clone()]);

        let queued = queue_discovered_peer_addresses(
            vec!["12.0.0.1:8333".to_string()],
            &mut reconnect_peers,
            &mut seen_ids,
            &mut seen_addresses,
            &protected_ids,
            &mut discovered_peer_count,
        );

        assert_eq!(queued, vec!["12.0.0.1:8333"]);
        assert!(
            reconnect_peers
                .iter()
                .any(|(id, _, _, _)| id == &protected_id)
        );
        assert!(
            reconnect_peers
                .iter()
                .any(|(id, _, _, _)| id == "discovered-12.0.0.1:8333")
        );
        assert!(
            !reconnect_peers
                .iter()
                .any(|(id, _, _, _)| id == "discovered-11.0.1.1:8333")
        );
        assert_eq!(reconnect_peers.len(), MAX_DISCOVERED_RECONNECT_PEERS);
        assert_eq!(discovered_peer_count, MAX_DISCOVERED_RECONNECT_PEERS);
    }
}

#[cfg(test)]
mod genesis_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_path(label: &str) -> std::path::PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();

        std::env::temp_dir().join(format!(
            "solzin-genesis-{label}-{}-{unique}.dat",
            std::process::id()
        ))
    }

    fn valid_args() -> Vec<String> {
        vec![
            format!("SZ{}", "1".repeat(40)),
            format!("SZ{}", "2".repeat(40)),
            format!("SZ{}", "3".repeat(40)),
            format!("SZ{}", "4".repeat(40)),
        ]
    }

    #[test]
    fn initializes_genesis_with_valid_allocations() {
        let path = test_path("valid");
        let args = valid_args();

        let hash = initialize_genesis(&path, &args).unwrap();
        let chain = load_chain(&path).unwrap();

        assert_eq!(chain.blocks.len(), 1);
        assert_eq!(chain.blocks[0].hash, hash);
        assert!(chain.blocks[0].genesis_allocations.is_some());

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn refuses_to_initialize_over_existing_chain_file() {
        let path = test_path("existing");
        let original = b"preserve existing data";
        std::fs::write(&path, original).unwrap();

        assert!(initialize_genesis(&path, &valid_args()).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), original);

        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn rejects_invalid_genesis_address() {
        let path = test_path("invalid");
        let mut args = valid_args();
        args[0] = "invalid-address".to_string();

        assert!(initialize_genesis(&path, &args).is_err());
        assert!(!path.exists());
    }
}
