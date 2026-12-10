//! The official shrincs-bip test vectors.

use shrincs::*;

/// Rows of a vector CSV as raw fields, header skipped. The vectors hold only
/// hex and integers, so no field is quoted.
fn rows(csv: &str) -> impl Iterator<Item = Vec<&str>> {
    csv.lines().skip(1).map(|line| line.split(',').collect())
}

fn unhex<const N: usize>(field: &str) -> [u8; N] {
    hex::decode(field).unwrap().try_into().unwrap()
}

#[test]
fn keygen() {
    for row in rows(include_str!("vectors/keygen.csv")) {
        let (seckey, pubkey) = shrincs_keygen(&unhex(row[0]), unhex(row[1])).unwrap();
        assert_eq!(hex::encode(seckey), row[2], "structure {}", row[1]);
        assert_eq!(hex::encode(pubkey), row[3], "structure {}", row[1]);
        assert_eq!(shrincs_pubkey_from_seckey(&seckey), pubkey);
    }
}
