#![allow(unused)]
use std::{error::Error, path::PathBuf, process::Command, collections::{HashSet, HashMap}};
use num::bigint::{BigInt, Sign};
use sha2::{Digest, Sha256, Sha512};
use ripemd::Ripemd160;
use secp256k1::{PublicKey, Secp256k1, SecretKey, constants};
use hmac::{Hmac, Mac};
use serde_json::Value;

// Provided by administrator
pub const WALLET_NAME: &str = "wallet_211";
pub const EXTENDED_PRIVATE_KEY: &str = "tprv8ZgxMBicQKsPfQP9VoHP7n9e3R9yxkcBcRaBNJrXyFUp6bQxxYtgwNPVhsoPFAYthsxZsFNNSXXc1RVDKSQCdrdSfqvo3QKZSpc58CwZNNL";

#[derive(Debug)]
pub enum BalanceError {
    MissingCodeCantRun,
    // Add relevant error variants for various cases.
}

struct ExKey {
    version: [u8; 4],
    depth: [u8; 1],
    finger_print: [u8; 4],
    child_number: [u8; 4],
    chaincode: [u8; 32],
    key: [u8; 32],
}

// final wallet state struct
pub struct WalletState {
    utxos: HashMap<String, f64>,
    witness_programs: Vec<Vec<u8>>,
    public_keys: Vec<Vec<u8>>,
    private_keys: Vec<Vec<u8>>,
    script_pubkey_lookup: HashMap<String, String>,
    privkey_lookup: HashMap<Vec<u8>, [u8; 32]>,
}

impl WalletState {
    // Given a WalletState find the balance is satoshis
    pub fn balance(&self) -> f64 {
        let mut bal = 0_f64;
        for (txid, val) in self.utxos.clone().into_iter() {
            bal += val;
        }
        bal 
    }

    pub fn get_utxos(&self) -> HashMap<String, f64> {
        self.utxos.clone()
    }
    pub fn get_witness_programs(&self) -> Vec<Vec<u8>> {
        self.witness_programs.clone()
    }
    pub fn get_public_keys(&self) -> Vec<Vec<u8>> {
        self.public_keys.clone()
    }
    pub fn get_script_pubkey_lookup(&self) -> HashMap<String, String> {
        self.script_pubkey_lookup.clone()
    }
    pub fn get_privkey_lookup(&self) -> HashMap<Vec<u8>, [u8; 32]> {
        self.privkey_lookup.clone()
    }
}

// Decode a base58 string into an array of bytes
fn base58_decode(base58_string: &str) -> Vec<u8> {
    let base58_alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    // Convert Base58 string to a big integer
    let mut bigint_value = BigInt::from(0);

    for c in base58_string.chars() {
        let index = BigInt::from(base58_alphabet.find(c).expect("Base58 decode error"));
        bigint_value = bigint_value * 58_u32 + index;
    }

    // Convert the integer to bytes
    let (sign, bytes_value) = bigint_value.to_bytes_be();

    // Chop off the 32 checksum bits and return
    let (final_value, checksum) = bytes_value.split_at(bytes_value.len() - 4);

    // BONUS POINTS: Verify the checksum!
    let mut hasher1 = Sha256::new();
    let mut hasher2 = Sha256::new();

    hasher1.update(final_value);
    let hash_one = hasher1.finalize();
    hasher2.update(hash_one);
    let hash_two = hasher2.finalize();
    let first_4_bytes = &hash_two[..4];
    assert_eq!(first_4_bytes, checksum);

    final_value.to_vec()
}

// Deserialize the extended pubkey bytes and return a ExKey object
// Bip32 Serialization format: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#serialization-format
// 4 byte: version bytes (mainnet: 0x0488B21E public, 0x0488ADE4 private; testnet: 0x043587CF public, 0x04358394 private)
// 1 byte: depth: 0x00 for master nodes, 0x01 for level-1 derived keys, ....
// 4 bytes: the fingerprint of the parent's key (0x00000000 if master key)
// 4 bytes: child number. This is ser32(i) for i in xi = xpar/i, with xi the key being serialized. (0x00000000 if master key)
// 32 bytes: the chain code
// 33 bytes: the public key or private key data (serP(K) for public keys, 0x00 || ser256(k) for private keys)
fn deserialize_key(bytes: &[u8]) -> ExKey {
    let mut res = ExKey {
        version: [0u8; 4],
        depth: [0u8; 1],
        finger_print: [0u8; 4],
        child_number: [0u8; 4],
        chaincode: [0u8; 32],
        key: [0u8; 32]
    };
    res.version.copy_from_slice(&bytes[..4]);
    res.depth.copy_from_slice(&bytes[4..5]);
    res.finger_print.copy_from_slice(&bytes[5..9]);
    res.child_number.copy_from_slice(&bytes[9..13]);
    res.chaincode.copy_from_slice(&bytes[13..45]);
    res.key.copy_from_slice(&bytes[46..bytes.len()]);
    res
}

// Derive the secp256k1 compressed public key from a given private key
// BONUS POINTS: Implement ECDSA yourself and multiply you key by the generator point!
pub fn derive_public_key_from_private(key: &[u8]) -> Vec<u8> {
    let secp = Secp256k1::new();
    let secret_key = SecretKey::from_slice(&key).expect("Bad private key");
    let full_pub_key = PublicKey::from_secret_key(&secp, &secret_key);
    let compressed = full_pub_key.serialize();
    compressed.to_vec()
}

// Perform a BIP32 parent private key -> child private key derivation
// Return a derived child Xpriv, given a child_number. Check the struct docs for APIs.
// Key derivation steps: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#user-content-Private_parent_key_rarr_private_child_key
fn derive_priv_child(key: ExKey, child_num: u32) -> ExKey {
    type HmacSha512 = Hmac<Sha512>;
    let secp = Secp256k1::new();
    let use_parent_key = if (child_num >= 0x80000000) { key.key.to_vec() } else { derive_public_key_from_private(&key.key) };
    let use_chaincode = key.chaincode.to_vec();
    let use_child_num = child_num.to_be_bytes();
    let mut hmac_input = if (child_num >= 0x80000000) { vec![0_u8] } else { vec![] };
    hmac_input.extend(use_parent_key);
    hmac_input.extend(use_child_num);
    let mut hmac = HmacSha512::new_from_slice(&key.chaincode).expect("Failed initializing hmac");
    hmac.update(&hmac_input);
    let res_bytes = hmac.finalize().into_bytes();
    let priv_key_bytes = &res_bytes[..32];
    let chaincode_bytes = &res_bytes[32..64];
    let bigint_parent_priv_key = BigInt::from_bytes_be(Sign::Plus, &key.key);
    let bigint_priv_key_bytes = BigInt::from_bytes_be(Sign::Plus, &priv_key_bytes);
    let order = BigInt::from_bytes_be(Sign::Plus, &constants::CURVE_ORDER);
    let bigint_final_private_key = (bigint_parent_priv_key + bigint_priv_key_bytes) % order;
    let (sign, final_private_key) = bigint_final_private_key.to_bytes_be();
    let mut new_depth = key.depth;
    new_depth[0] += 1;
    let mut zero_padded = [0_u8; 32];
    for i in 0..final_private_key.len() {
        zero_padded[i] = final_private_key[i];
    }
    ExKey {
        version: key.version,
        depth: new_depth,
        finger_print: key.finger_print,
        child_number: use_child_num,
        chaincode: chaincode_bytes.try_into().expect("Wrong number of chaincode bytes"),
        key: zero_padded.try_into().expect("Wrong number of private key bytes")
    }
}

fn copy_key(old_key: &ExKey) -> ExKey {
    let mut new_key = ExKey {
        version: [0_u8; 4],
        depth: [0_u8; 1],
        finger_print: [0_u8; 4],
        child_number: [0_u8; 4],
        chaincode: [0_u8; 32],
        key: [0_u8; 32],
    };
    new_key.version.copy_from_slice(&old_key.version);
    new_key.depth.copy_from_slice(&old_key.depth);
    new_key.finger_print.copy_from_slice(&old_key.finger_print);
    new_key.child_number.copy_from_slice(&old_key.child_number);
    new_key.chaincode.copy_from_slice(&old_key.chaincode);
    new_key.key.copy_from_slice(&old_key.key);
    new_key
}

// Given an extended private key and a BIP32 derivation path, compute the child private key found at the path
// Derivation paths are strings like "m/0'/1/2h/2"
fn get_child_key_at_path(key: ExKey, derivation_path: &str) -> ExKey {
    let mut current_key = copy_key(&key);
    let splitted = derivation_path.split("/");
    for part in splitted {
        if (part == "m") {
            continue;
        }
        let mut use_part = part;
        let last_char = part.chars().last().expect("Bad path string");
        let hardened = last_char == '\'' || last_char == 'h';
        if (hardened) {
            let mut chars = use_part.chars();
            chars.next_back();
            use_part = chars.as_str();
        }
        let mut child_number = use_part.parse().expect("Bad path string");
        if (hardened) {
            child_number += 0x80000000;
        }
        current_key = derive_priv_child(current_key, child_number);
    }
    current_key
}

// Compute the first N child private keys.
// Return an array of keys.
fn get_keys_at_child_key_path(child_key: ExKey, num_keys: u32) -> Vec<ExKey> {
    let mut res = Vec::new();
    for i in 0..num_keys {
        let cur_key = derive_priv_child(copy_key(&child_key), i);
        res.push(cur_key);
    }
    res
}

// Derive the p2wpkh witness program (aka scriptPubKey) for a given compressed public key
// Return a bytes array to be compared with the JSON output of Bitcoin Core RPC getblock
// so we can find our received transactions in blocks
// These are segwit version 0 pay-to-public-key-hash witness programs
// https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#user-content-P2WPKH
fn get_p2wpkh_program(pubkey: &[u8]) -> Vec<u8> {
    let mut sha_hasher = Sha256::new();
    sha_hasher.update(pubkey);
    let sha_hash = sha_hasher.finalize();
    let mut ripemd_hasher = Ripemd160::new();
    ripemd_hasher.update(sha_hash);
    let hashed = ripemd_hasher.finalize();
    let hash_vec = hashed.to_vec();
    let mut p2wpkh_program = vec![0x00, 0x14];
    p2wpkh_program.extend(hash_vec);
    p2wpkh_program
}

// Assuming Bitcoin Core is running and connected to signet using default datadir,
// execute an RPC and return its value or error message.
// https://github.com/bitcoin/bitcoin/blob/master/doc/bitcoin-conf.md#configuration-file-path
// Examples: bcli("getblockcount")
//            bcli("getblockhash 100")
fn bcli(cmd: &str) -> Result<Vec<u8>, BalanceError> {
    let mut args = vec!["-signet"];
    args.extend(cmd.split(' '));

    let result = Command::new("bitcoin-cli")
        .args(&args)
        .output()
        .map_err(|_| BalanceError::MissingCodeCantRun)?;

    if result.status.success() {
        return Ok(result.stdout);
    } else {
        return Ok(result.stderr);
    }
}

fn print_ex_key(title: &str, key: &ExKey) -> () {
    println!("{} {{", title);
    println!("  version {:x?}", key.version);
    println!("  depth {:x?}", key.depth);
    println!("  fingerprint {:x?}", key.finger_print);
    println!("  child_number {:x?}", key.child_number);
    println!("  chaincode {:x?}", key.chaincode);
    println!("  key {:x?}", key.key);
    println!("}}");
}

// public function that will be called by `run` here as well as the spend program externally
pub fn recover_wallet_state(
    extended_private_key: &str,
) -> Result<WalletState, BalanceError> {
    // Deserialize the provided extended private key
    let decoded_private_key = base58_decode(EXTENDED_PRIVATE_KEY);
    let master_key = deserialize_key(&decoded_private_key);
    // Derive the key and chaincode at the path in the descriptor (`84h/1h/0h/0`)
    let child_at_path = get_child_key_at_path(master_key, "m/84h/1h/0h/0");
    // Get the child key at the derivation path
    // Compute 2000 private keys from the child key path
    let child_keys = get_keys_at_child_key_path(child_at_path, 2000);
    // For each private key, collect compressed public keys and witness programs
    let mut private_keys = vec![];
    let mut public_keys = vec![];
    let mut witness_programs = vec![];
    let mut witness_program_map: HashSet<String> = HashSet::new();
    let mut privkey_lookup: HashMap<Vec<u8>, [u8; 32]> = HashMap::new();
    let mut ind = 0;
    for ck in child_keys.iter() {
        let private_key = ck.key;
        let public_key = derive_public_key_from_private(&private_key);
        let witness_program = get_p2wpkh_program(&public_key);
        //println!("{} {:?}", ind, hex::encode(private_key.clone()));
        private_keys.push(private_key.to_vec());
        public_keys.push(public_key.clone());
        ind = ind + 1;
        privkey_lookup.insert(witness_program.clone(), private_key);
        let witness_program_string = hex::encode(&witness_program);
        witness_program_map.insert(witness_program_string);
        witness_programs.push(witness_program);
    }

    // Collect outgoing and spending txs from a block scan
    //let mut outgoing_txs: Vec<Vec<u8>> = vec![];
    //let mut spending_txs: Vec<Vec<u8>> = vec![];
    //let mut utxos: Vec<(Vec<u8>, u32)> = vec![];

    let mut utxos: HashMap<String, f64> = HashMap::new();
    let mut script_pubkey_lookup: HashMap<String, String> = HashMap::new();

    for bh in 0..=300 {
        let block_hash_utf8 = bcli(&format!("getblockhash {}", bh)).expect("Failed to get block hash");
        let block_hash = String::from_utf8(block_hash_utf8).expect("Block hash malformed");
        let block_utf8 = bcli(&format!("getblock {} 2", block_hash.trim())).expect("Failed to get block");
        let block: Value = serde_json::from_slice(block_utf8.as_slice()).expect("Malformed block");
        if let Some(transactions) = block["tx"].as_array() {
            for tx in transactions {
                if let (Some(txid), Some(vouts), Some(vins)) = (
                    tx["txid"].as_str(),
                    tx["vout"].as_array(),
                    tx["vin"].as_array()
                ) {
                    //println!("{}", serde_json::to_string_pretty(vins).expect("Shoukd"));
                    for vout in vouts {
                        if let (Some(script_str), Some(n), Some(value)) = (
                            vout["scriptPubKey"]["hex"].as_str(),
                            vout["n"].as_u64(),
                            vout["value"].as_f64()
                        ) {
                            if (witness_program_map.contains(script_str)) {
                                //let sats = (value * 100_000_000.0) as u64;
                                let output_identifier = format!("{}-{}", n, txid);
                                utxos.insert(output_identifier.clone(), value);
                                script_pubkey_lookup.insert(output_identifier, script_str.to_string());
                            }
                        }
                    }
                    for vin in vins {
                        if let (Some(other_txid), Some(vout_index)) = (
                            vin["txid"].as_str(),
                            vin["vout"].as_u64()
                        ) {
                            let output_identifier = format!("{}-{}", vout_index, other_txid);
                            if (utxos.contains_key(&output_identifier)) {
                                utxos.remove(&output_identifier);
                            }
                        }
                    }
                }
            }
        }
    }

    // Scan blocks 0 to 300 for transactions
    // Check every tx input (witness) for our own compressed public keys. These are coins we have spent.
    // Check every tx output for our own witness programs. These are coins we have received.
    // Keep track of outputs by their outpoint so we can check if it was spent later by an input
    // Collect outputs that have not been spent into a utxo set
    // Return Wallet State
    Ok(WalletState {
        utxos,
        public_keys,
        private_keys,
        witness_programs,
        script_pubkey_lookup,
        privkey_lookup,
    })
}

