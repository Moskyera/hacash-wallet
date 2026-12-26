//! Generate signed interoperability vectors using the Hub's codecs. All accounts
//! are public, disposable test fixtures. No client or network access.
use basis::interface::{Transaction, TransactionRead};
use field::{AddrHac, AddrOrPtr, Address, Amount, ChannelId, Field, Serialize as _, Uint4};
use l2_fast_pay_hub::channel_id::derive_channel_id;
use mint::action::{ChannelClose, ChannelOpen};
use protocol::action::{ChainAllow, ChainIDList, HacFromToTrs};
use protocol::transaction::TransactionType2;
use sys::Account;

#[test]
fn signed_channel_vectors_for_db1() {
    l2_fast_pay_hub::protocol_registry::ensure_hacash_protocol_setup();
    let user = Account::create_by("hpay-db1-public-test-user").unwrap();
    let hub = Account::create_by("hpay-db1-public-test-operator").unwrap();
    let address = |a: &Account| Address::from_readable(a.readable()).unwrap();
    let id = derive_channel_id(user.readable(), hub.readable(), 1);
    let channel_id = ChannelId::from(<[u8; 16]>::try_from(hex::decode(id).unwrap()).unwrap());
    let mut vectors = format!("{} {}\n", user.readable(), hub.readable());
    for step in 0..3 {
        let mut tx = TransactionType2::new_by(
            address(&user),
            // Cover the default DB1 relay price for both signatures.
            Amount::from("0.0003").unwrap(),
            1_750_000_000 + step,
        );
        let mut guard = ChainAllow::new();
        guard.chains = ChainIDList::from_list(vec![Uint4::from(0u32)]).unwrap();
        tx.push_action(Box::new(guard)).unwrap();
        if step == 0 {
            let mut action = ChannelOpen::new();
            action.channel_id = channel_id;
            action.left_bill = AddrHac {
                address: address(&user),
                amount: Amount::from("0.01").unwrap(),
            };
            action.right_bill = AddrHac {
                address: address(&hub),
                amount: Amount::from("0").unwrap(),
            };
            tx.push_action(Box::new(action)).unwrap();
        } else {
            let mut action = ChannelClose::new();
            action.channel_id = channel_id;
            tx.push_action(Box::new(action)).unwrap();
            if step == 2 {
                let mut transfer = HacFromToTrs::new();
                transfer.from = AddrOrPtr::from_addr(address(&user));
                transfer.to = AddrOrPtr::from_addr(address(&hub));
                transfer.hacash = Amount::from("0.002").unwrap();
                tx.push_action(Box::new(transfer)).unwrap();
            }
        }
        tx.fill_sign(&user).unwrap();
        tx.fill_sign(&hub).unwrap();
        tx.verify_signature().unwrap();
        vectors.push_str(&format!(
            "{} {}\n",
            hex::encode(tx.hash().as_bytes()),
            hex::encode(tx.serialize())
        ));
    }
    if let Some(dir) = std::env::var_os("HPAY_DB1_VECTORS_DIR") {
        let path = std::path::PathBuf::from(dir).join("hpay-vectors.txt");
        std::fs::write(path, vectors).unwrap();
    }
}
