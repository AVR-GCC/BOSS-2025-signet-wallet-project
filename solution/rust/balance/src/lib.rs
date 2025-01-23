#![allow(unused)]
use std::{error::Error, path::PathBuf, process::Command};
use num::bigint::{BigInt, Sign};
use sha2::{Digest, Sha256};

// Provided by administrator
pub const WALLET_NAME: &str = "wallet_211";
pub const EXTENDED_PRIVATE_KEY: &str = "tprv8zgxmbicqkspfqp9vohp7n9e3r9yxkcbcrabnjrxyfup6bqxxytgwnpvhsopfaythsxzsfnnsxxc1rvdksqcdrdsfqvo3qkzspc58cwznnl";

#[derive(Debug)]
pub enum BalanceError {
    MissingCodeCantRun,
    Base58DecodeError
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
    utxos: Vec<Vec<u8>>,
    witness_programs: Vec<Vec<u8>>,
    public_keys: Vec<Vec<u8>>,
    private_keys: Vec<Vec<u8>>,
}

impl WalletState {
    // Given a WalletState find the balance is satoshis
    pub fn balance(&self) -> u32 {
        unimplemented!("implement the logic")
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
    let (sign, mut bytes_value) = bigint_value.to_bytes_be();
    //let (sign, mut bytes_value) = bigint_value.to_bytes_le();

    // Chop off the 32 checksum bits and return
    let (final_value, checksum) = bytes_value.split_at(bytes_value.len() - 4);
    //let (checksum, final_value) = bytes_value.split_at(4);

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
    //println!("Got bytes {:?}", bytes);
    unimplemented!("implement the logic")
}

// Derive the secp256k1 compressed public key from a given private key
// BONUS POINTS: Implement ECDSA yourself and multiply you key by the generator point!
fn derive_public_key_from_private(key: &[u8]) -> Vec<u8> {
    unimplemented!("implement the logic")
}

// Perform a BIP32 parent private key -> child private key derivation
// Return a derived child Xpriv, given a child_number. Check the struct docs for APIs.
// Key derivation steps: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki#user-content-Private_parent_key_rarr_private_child_key
fn derive_priv_child(key: ExKey, child_num: u32) -> ExKey {
    unimplemented!("implement the logic")
}

// Given an extended private key and a BIP32 derivation path, compute the child private key found at the path
// Derivation paths are strings like "m/0'/1/2h/2"
fn get_child_key_at_path(key: ExKey, derivation_path: &str) -> ExKey {
    unimplemented!("implement the logic")
}

// Compute the first N child private keys.
// Return an array of keys.
fn get_keys_at_child_key_path(child_key: ExKey, num_keys: u32) -> Vec<ExKey> {
    unimplemented!("implement the logic")
}

// Derive the p2wpkh witness program (aka scriptPubKey) for a given compressed public key
// Return a bytes array to be compared with the JSON output of Bitcoin Core RPC getblock
// so we can find our received transactions in blocks
// These are segwit version 0 pay-to-public-key-hash witness programs
// https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#user-content-P2WPKH
fn get_p2wpkh_program(pubkey: &[u8]) -> Vec<u8> {
    unimplemented!("implement the logic")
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

// public function that will be called by `run` here as well as the spend program externally
pub fn recover_wallet_state(
    extended_private_key: &str,
) -> Result<WalletState, BalanceError> {
    // Deserialize the provided extended private key
    // 3HUomxKJT72GzhgA8kjbZTvXiYbDPpmNdD
    base58_decode("3HUomxKJT72GzhgA8kjbZTvXiYbDPpmNdD");
    // xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi
    //deserialize_key(b"xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi");
    // Derive the key and chaincode at the path in the descriptor (`84h/1h/0h/0`)

    // Get the child key at the derivation path

    // Compute 2000 private keys from the child key path
    // For each private key, collect compressed public keys and witness programs
    let private_keys = vec![];
    let public_keys = vec![];
    let witness_programs = vec![];

    // Collect outgoing and spending txs from a block scan
    let mut outgoing_txs: Vec<Vec<u8>> = vec![];
    let mut spending_txs: Vec<Vec<u8>> = vec![];
    let mut utxos: Vec<Vec<u8>> = vec![];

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
    })
}

#[cfg(test)]
mod test {
    use super::base58_decode;
    #[test]
    fn test_base58_decode() {
        let test_string = "3HUomxKJT72GzhgA8kjbZTvXiYbDPpmNdD";
        let result = base58_decode(test_string);
        assert!(result.is_ok());
        let decoded = result.unwrap();

        let decoded_string = vec![
            0x05, 0xad, 0x32, 0xe1, 0x5a, 0x4c, 0x97, 0x4b,
            0xf2, 0x32, 0x0b, 0x7d, 0xc5, 0xb2, 0x00, 0xc4,
            0xaa, 0xf7, 0xc8, 0xfa, 0x1a
        ];

        assert_eq!(decoded, decoded_string);

        // Test invalid input
        let invalid_string = "0IOl"; // Contains invalid Base58 characters
        assert!(base58_decode(invalid_string).is_err());
    }
}
