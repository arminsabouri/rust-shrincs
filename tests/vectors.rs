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

#[test]
fn signatures_valid() {
    for (i, row) in rows(include_str!("vectors/signatures_valid.csv")).enumerate() {
        let seckey = unhex(row[0]);
        let (pubkey, message, ctx) = (
            hex::decode(row[1]).unwrap(),
            hex::decode(row[2]).unwrap(),
            hex::decode(row[3]).unwrap(),
        );
        let opt_rand: Option<[u8; 16]> = (!row[4].is_empty()).then(|| unhex(row[4]));
        let state_ctr = (!row[5].is_empty()).then(|| row[5].parse().unwrap());

        let signature =
            shrincs_sign(&message, &ctx, &seckey, state_ctr, opt_rand.as_ref()).unwrap();
        assert_eq!(hex::encode(&signature), row[6], "vector {i}");
        assert!(
            shrincs_verify(&message, &signature, &ctx, &pubkey),
            "vector {i}"
        );
    }
}
