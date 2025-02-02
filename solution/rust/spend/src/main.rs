extern crate balance;
use balance::{recover_wallet_state, EXTENDED_PRIVATE_KEY};

use spend::{spend_p2wpkh, spend_p2wsh};
fn main() {
    // Default Bitcoin Core cookie path
    //let cookie_filepath = "~/.bitcoin/signet/.cookie";

    let wallet_state = recover_wallet_state(EXTENDED_PRIVATE_KEY).unwrap();
    let (txid1, tx1) = spend_p2wpkh(&wallet_state).unwrap();
    let tx1_hex = hex::encode(tx1);
    let without_quotes_1 = &tx1_hex[1..tx1_hex.len() - 1];
    println!("{}", without_quotes_1);

    let (_txid2, tx2) = spend_p2wsh(&wallet_state, txid1).unwrap();
    let tx2_hex = hex::encode(tx2);
    let without_quotes_2 = &tx2_hex[1..tx2_hex.len() - 1];
    println!("{}", without_quotes_2);
}
