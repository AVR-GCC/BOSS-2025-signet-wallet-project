#![allow(unused)]
extern crate balance;
use balance::{WalletState, derive_public_key_from_private};
use sha2::{Digest, Sha256, Sha512};
use ripemd::Ripemd160;
use secp256k1::{constants, ecdsa::serialized_signature, Keypair, Message, PublicKey, Secp256k1, SecretKey};
use rand::{rngs::OsRng, seq::IndexedRandom, TryRngCore};

#[derive(Debug)]
pub enum SpendError {
    MissingCodeCantRun,
    // Add more relevant error variants
}

#[derive(Debug, Clone)]
pub struct Utxo {
    script_pubkey: Vec<u8>,
    amount: u64,
}

#[derive(Debug, Clone)]
pub struct Outpoint {
    txid: [u8; 32],
    index: u32,
}

fn do_sha256(val: &[u8]) -> Vec<u8> {
    let mut sha_hasher = Sha256::new();
    sha_hasher.update(val);
    let res = sha_hasher.finalize();
    res.to_vec()
}

// Given 2 compressed public keys as byte arrays, construct
// a 2-of-2 multisig output script. No length byte prefix is necessary.
fn create_multisig_script(keys: Vec<Vec<u8>>) -> Vec<u8> {
    let check_multisig_verify = 0xaf;
    let op2 = 0x52;
    let pub_key_len = 0x21;
    let mut res = vec![];
    res.extend([op2]);
    res.extend([pub_key_len]);
    res.extend(keys[0].clone());
    res.extend([pub_key_len]);
    res.extend(keys[1].clone());
    res.extend([op2]);
    res.extend([check_multisig_verify]);
    res
}

// The address to which the first transaction will be sent - Should be scriptPubKey

// Given an output script as a byte array, compute the p2wsh witness program
// This is a segwit version 0 pay-to-script-hash witness program.
// https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#p2wsh
fn get_p2wsh_program(script: &[u8], version: Option<u32>) -> Vec<u8> {
    let script_hash = do_sha256(script);
    // Version will always be 0 for p2wsh
    let mut res = vec![0x00, 0x20];
    res.extend(script_hash);
    res
}

// Given an outpoint, return a serialized transaction input spending it
// Use hard-coded defaults for sequence and scriptSig
fn input_from_utxo(txid: &[u8], index: u32) -> Vec<u8> {
    let reversed_txid = txid.iter().rev();
    let le_index = index.to_le_bytes();
    let hardcoded_script_sig = [0x00];// This is to indicate that our script sig is empty because we are using segwit
    let hardcoded_sequence = [0xff; 4];
    let mut res = vec![];
    res.extend(reversed_txid);
    res.extend(le_index);
    res.extend(hardcoded_script_sig);
    res.extend(hardcoded_sequence);
    res
}

// Given an output script and value (in satoshis), return a serialized transaction output
fn output_from_options(script: &[u8], value: u64) -> Vec<u8> {
    let mut res = vec![];
    let bytes_value = &(value as u64).to_le_bytes();
    res.extend(bytes_value);
    let script_length = script.len();
    res.push(script_length as u8);
    res.extend(script);
    res 
}

// Given a Utxo object, extract the public key hash from the output script
// and assemble the p2wpkh scriptcode as defined in BIP143
// <script length> OP_DUP OP_HASH160 <pubkey hash> OP_EQUALVERIFY OP_CHECKSIG
// https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki#specification
fn get_p2wpkh_scriptcode(utxo: Utxo) -> Vec<u8> {
    let script_length = [0x19];// constant 25 bytes
    let op_dup = [0x76];
    let op_hash160 = [0xa9];
    let spk_size = [0x14];
    let spk = &utxo.script_pubkey[2..];// cut out version
    let op_equalverify = [0x88];
    let op_checksig = [0xac];
    let mut res = vec![];
    res.extend(script_length);
    res.extend(op_dup);
    res.extend(op_hash160);
    res.extend(spk_size);
    res.extend(spk);
    res.extend(op_equalverify);
    res.extend(op_checksig);
    res
}

// Compute the commitment hash for a single input and return bytes to sign.
// This implements the BIP 143 transaction digest algorithm
// https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki#specification
// We assume only a single input and two outputs,
// as well as constant default values for sequence and locktime
fn get_commitment_hash(
    outpoint: Outpoint,
    scriptcode: &[u8],
    value: u64,
    outputs: Vec<Utxo>,
) -> Vec<u8> {
    let mut preimage = vec![];
    // Version
    let version = 2_u32.to_le_bytes();
    preimage.extend(version);

    // All TX input outpoints (only one in our case)
    let mut serialized_outpoint = vec![];
    serialized_outpoint.extend(outpoint.txid);
    serialized_outpoint.extend(outpoint.index.to_le_bytes());
    let hash_prevouts = do_sha256(&do_sha256(&serialized_outpoint));
    preimage.extend(hash_prevouts);

    // All TX input sequences (only one for us, always default value)
    let sequence = [0xff; 4];
    let hash_sequence = do_sha256(&do_sha256(&sequence));
    preimage.extend(hash_sequence);

    // Single outpoint being spent
    preimage.extend(serialized_outpoint);

    // Scriptcode (the scriptPubKey in/implied by the output being spent, see BIP 143)
    preimage.extend(scriptcode);

    // Value of output being spent
    let use_value = (value as u64).to_le_bytes();
    preimage.extend(use_value);

    // Sequence of output being spent (always default for us)
    let n_sequence = [0xff; 4];
    preimage.extend(n_sequence);

    // All TX outputs
    let mut all_outputs = vec![];
    for utxo in outputs {
        let serialized = output_from_options(&utxo.script_pubkey, utxo.amount);
        all_outputs.extend(serialized);
    }
    let hash_outputs = do_sha256(&do_sha256(&all_outputs));
    preimage.extend(hash_outputs);

    // Locktime (always default for us)
    let lock_time = [0_u8; 4];
    preimage.extend(lock_time);

    // SIGHASH_ALL (always default for us)
    let sighash_type = 1_u32.to_le_bytes();
    preimage.extend(sighash_type);

    do_sha256(&do_sha256(&preimage))
}

// Given a JSON utxo object and a list of all of our wallet's witness programs,
// return the index of the derived key that can spend the coin.
// This index should match the corresponding private key in our wallet's list.
fn get_key_index(utxo: Utxo, programs: Vec<&str>) -> u32 {
    for (index, program) in programs.iter().enumerate() {
        if (hex::encode(&utxo.script_pubkey) == *program) {
            return index.try_into().unwrap();
        }
    }
    panic!("Witness program not found!");
}

// Given a private key and message digest as bytes, compute the ECDSA signature.
// Bitcoin signatures:
// - Must be strict-DER encoded
// - Must have the SIGHASH_ALL byte (0x01) appended
// - Must have a low s value as defined by BIP 62:
//   https://github.com/bitcoin/bips/blob/master/bip-0062.mediawiki#user-content-Low_S_values_in_signatures
fn sign(privkey: &[u8; 32], msg: Vec<u8>) -> Vec<u8> {
    // Keep signing until we produce a signature with "low s value"
    // We will have to decode the DER-encoded signature and extract the s value to check it
    // Format: 0x30 [total-length] 0x02 [R-length] [R] 0x02 [S-length] [S] [sighash]
    let secp = Secp256k1::new();
    let secret_key = SecretKey::from_slice(privkey).expect("Bad private key");

    //let mut nonce = [0u8; 32];
    //let mut rng = OsRng;
    //TryRngCore::try_fill_bytes(&mut rng, &mut nonce);
    //
    //let rand_secret_key = SecretKey::from_slice(privkey).expect("Bad nonce");
    let message = Message::from_digest(do_sha256(&msg).try_into().expect("Sha malfunction"));

    let mut original_sig = secp.sign_ecdsa(&message, &secret_key);
    original_sig.normalize_s();

    let mut vec_sig = original_sig.serialize_der().to_vec();

    vec_sig.push(0x01);

    vec_sig
}

// Given a private key and transaction commitment hash to sign,
// compute the signature and assemble the serialized p2pkh witness
// as defined in BIP 141 (2 stack items: signature, compressed public key)
// https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki#specification
fn get_p2wpkh_witness(privkey: &[u8; 32], msg: Vec<u8>) -> Vec<u8> {
    let stack_items = [0x02];
    let signature = sign(privkey, msg);
    let signature_len = [signature.len() as u8];
    let compressed_public_key = derive_public_key_from_private(privkey);
    let pub_key_len = [compressed_public_key.len() as u8];
    let mut witness = vec![];
    witness.extend(stack_items);
    witness.extend(signature_len);
    witness.extend(signature);
    witness.extend(pub_key_len);
    witness.extend(compressed_public_key);
    witness
}

// Given two private keys and a transaction commitment hash to sign,
// compute both signatures and assemble the serialized p2pkh witness
// as defined in BIP 141
// Remember to add a 0x00 byte as the first witness element for CHECKMULTISIG bug
// https://github.com/bitcoin/bips/blob/master/bip-0147.mediawiki
fn get_p2wsh_witness(privs: Vec<&[u8; 32]>, msg: Vec<u8>) -> Vec<u8> {
    let stack_items = [0x04];
    let zero_item_size = [0x00];
    let sig1 = sign(privs[0], msg.clone());
    let sig2 = sign(privs[1], msg.clone());
    let signature_len = [sig1.len() as u8];
    let compressed_public_key1 = derive_public_key_from_private(privs[0]);
    let compressed_public_key2 = derive_public_key_from_private(privs[1]);
    let script = create_multisig_script(vec![compressed_public_key1, compressed_public_key2]);
    let script_len = [script.len() as u8];
    let mut witness = vec![];
    witness.extend(stack_items);
    witness.extend(zero_item_size);
    witness.extend(signature_len);
    witness.extend(sig1);
    witness.extend(signature_len);
    witness.extend(sig2);
    witness.extend(script_len);
    witness.extend(script);
    witness
}

// Given arrays of inputs, outputs, and witnesses, assemble the complete
// transaction and serialize it for broadcast. Return bytes as hex-encoded string
// suitable to broadcast with Bitcoin Core RPC.
// https://en.bitcoin.it/wiki/Protocol_documentation#tx
fn assemble_transaction(
    inputs: Vec<Vec<u8>>,
    outputs: Vec<Utxo>,
    witnesses: Vec<Vec<u8>>,
) -> Vec<u8> {
    let version = 2_u32.to_le_bytes();
    let marker = [0x00];
    let flag = [1_u8];
    let input_count = [inputs.len() as u8];
    let mut serialized_inputs = vec![];
    for input in inputs {
        serialized_inputs.extend(input);
    }
    let output_count = [outputs.len() as u8];
    let mut serialized_outputs = vec![];
    for utxo in outputs {
        let serialized = output_from_options(&utxo.script_pubkey, utxo.amount);
        serialized_outputs.extend(serialized);
    }
    let serialized_witnesses = witnesses.into_iter().flatten();
    let locktime = 0_u32.to_le_bytes();
    let mut transaction = vec![];
    transaction.extend(version);
    transaction.extend(marker);
    transaction.extend(flag);
    transaction.extend(input_count);
    transaction.extend(serialized_inputs);
    transaction.extend(output_count);
    transaction.extend(serialized_outputs);
    transaction.extend(serialized_witnesses);
    transaction.extend(locktime);
    transaction
}

// Given arrays of inputs and outputs (no witnesses!) compute the txid.
// Return the 32 byte txid as a *reversed* hex-encoded string.
// https://developer.bitcoin.org/reference/transactions.html#raw-transaction-format
fn get_txid(inputs: Vec<Vec<u8>>, outputs: Vec<Utxo>) -> [u8; 32] {
    let version = 2_u32.to_le_bytes();
    let input_count = [inputs.len() as u8];
    let mut serialized_inputs = vec![];
    for input in inputs {
        serialized_inputs.extend(input);
    }
    let output_count = [outputs.len() as u8];
    let mut serialized_outputs = vec![];
    for utxo in outputs {
        let serialized = output_from_options(&utxo.script_pubkey, utxo.amount);
        serialized_outputs.extend(serialized);
    }
    let locktime = 0_u32.to_le_bytes();
    let mut raw_transaction = vec![];
    raw_transaction.extend(version);
    raw_transaction.extend(input_count);
    raw_transaction.extend(serialized_inputs);
    raw_transaction.extend(output_count);
    raw_transaction.extend(serialized_outputs);
    raw_transaction.extend(locktime);
    let hashed = do_sha256(&do_sha256(&raw_transaction));
    let mut array = [0_u8; 32];
    array.copy_from_slice(&hashed);
    array.reverse();
    array
}

// Spend a p2wpkh utxo to a 2 of 2 multisig p2wsh and return the (txid, transaction) tupple
pub fn spend_p2wpkh(wallet_state: &WalletState) -> Result<([u8; 32], Vec<u8>), SpendError> {
    const FEE: u64 = 1000;
    const AMT: u64 = 1000000;
    const SATS_PER_BIT: f64 = 100000000.0;
    // Choose an unspent coin worth more than 0.01 BTC
    let pubkey_lookup = wallet_state.get_pubkey_lookup();
    let public_keys = wallet_state.get_public_keys();
    let mut utxo = Utxo {
        script_pubkey: vec![],
        amount: 0
    };
    let mut outpoint = Outpoint {
        txid: [0; 32],
        index: 0,
    };
    for (key, value) in wallet_state.get_utxos().into_iter() {
        let sats = (value * SATS_PER_BIT) as u64;
        if (sats >= AMT + FEE) {
            let pubkey_string = pubkey_lookup.get(&key).expect("Utxo not found");
            let script_pubkey = hex::decode(pubkey_string.clone()).expect("Bad pubkey string");
            utxo = Utxo {
                script_pubkey: script_pubkey.clone(),
                amount: sats
            };
            let parts = key.split('-').collect::<Vec<&str>>();
            let decoded_txid = hex::decode(parts[1]).expect("Malformed txid");
            outpoint = Outpoint {
                txid: decoded_txid.try_into().expect("txid wrong length"),
                index: parts[0].parse().expect("Malfrom output index"),
            };
            break;
        }
    }

    // Create the input from the utxo
    // Reverse the txid hash so it's little-endian
    let input = input_from_utxo(&outpoint.txid, outpoint.index);
    let inputs = vec![input];

    // Compute destination output script and output
    let multisig_script = create_multisig_script(vec![public_keys[0].clone(), public_keys[1].clone()]);
    let output_destination = Utxo {
        script_pubkey: multisig_script,
        amount: AMT
    };

    // Compute change output script and output
    let change_amount = utxo.amount - AMT - FEE;
    let output_change = Utxo {
        script_pubkey: utxo.script_pubkey.clone(),
        amount: change_amount
    };
    let outputs = vec![output_destination.clone(), output_change.clone()];
    let outputs2 = vec![output_destination.clone(), output_change.clone()];
    let outputs3 = vec![output_destination, output_change];

    // Get the message to sign
    let script = get_p2wpkh_scriptcode(utxo.clone());
    let commitment_hash = get_commitment_hash(outpoint, &script, utxo.amount, outputs);
    // Fetch the private key we need to sign with
    let privkey_lookup = wallet_state.get_privkey_lookup();
    let privkey = privkey_lookup.get(&utxo.script_pubkey).expect("Private key not found");

    // Sign!
    let sig = sign(&privkey, commitment_hash);

    // Assemble
    let witness = get_p2wpkh_witness(&privkey, sig);
    let witnesses = vec![witness];
    let transaction = assemble_transaction(inputs.clone(), outputs2, witnesses);

    // Reserialize without witness data and double-SHA256 to get the txid
    let txid = get_txid(inputs, outputs3);

    // For debugging you can use RPC `testmempoolaccept ["<final hex>"]` here

    // return txid, final-tx

    Ok((txid, transaction))
}

// Spend a 2-of-2 multisig p2wsh utxo and return the transaction
pub fn spend_p2wsh(wallet_state: &WalletState, txid: [u8; 32]) -> Result<Vec<Vec<u8>>, SpendError> {
    // COIN_VALUE = 1000000
    // FEE = 1000
    // AMT = 0
    // Create the input from the utxo
    // Reverse the txid hash so it's little-endian
    let pubkey_lookup = wallet_state.get_pubkey_lookup();
    let witness_programs = wallet_state.get_witness_programs();
    let inputs = vec![input_from_utxo(&txid, 0)];
    // Compute destination output script and output
    let name_encoded_script_pub_key = vec![0x6a, 0x0a, 0x42, 0x61, 0x72, 0x59, 0x65, 0x68, 0x75, 0x64, 0x61, 0x69];
    let output_1 = output_from_options(&name_encoded_script_pub_key, 0);
    let utxo_1 = Utxo { script_pubkey: name_encoded_script_pub_key, amount: 0 };

    // Compute change output script and output
    let amount = 1_000_000 - 1_000;
    let mut public_key_0_script_pub_key = vec![0x00, 0x14];
    public_key_0_script_pub_key.extend(witness_programs[0].clone());
    let output_2 = output_from_options(&public_key_0_script_pub_key, amount);
    let utxo_2 = Utxo { script_pubkey: public_key_0_script_pub_key, amount };

    let outputs = vec![output_1, output_2];
    let output_utxos = vec![utxo_1, utxo_2];

    // Get the message to sign
    let outpoint = Outpoint {
        txid,
        index: 0
    };
    let multisig_script = create_multisig_script(vec![witness_programs[0].clone(), witness_programs[1].clone()]);
    let commitment_hash = get_commitment_hash(outpoint, &multisig_script.clone(), amount, output_utxos.clone());

    // Sign!
    let privkey_lookup = wallet_state.get_privkey_lookup();
    let privkey1 = privkey_lookup.get(&witness_programs[0]).expect("Private key not found");
    let privkey2 = privkey_lookup.get(&witness_programs[1]).expect("Private key not found");
    let witnesses = vec![get_p2wsh_witness(vec![privkey1, privkey2], commitment_hash)];

    // Assemble
    let transaction = assemble_transaction(inputs.clone(), output_utxos.clone(), witnesses);

    let txid = get_txid(inputs, output_utxos);
    // For debugging you can use RPC `testmempoolaccept ["<final hex>"]` here
    // return txid final-tx
    Ok(vec![transaction, txid.to_vec()])
}
