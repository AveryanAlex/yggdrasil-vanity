use chrono::Utc;
use ed25519_dalek::SigningKey;
use hex::ToHex;
use regex::Regex;

use std::fs;
use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;

pub fn handle_keypair(
    seed: &[u8],
    pk: &[u8],
    regex_sources: &[String],
    regexes: &[Regex],
    max_leading_zeros: &[AtomicU8],
    csv_file: &Option<Mutex<fs::File>>,
) {
    let zeros = leading_zeros_of_pubkey(pk);
    let leading_zeros = zeros as u8;

    let mut str_addr = None;

    for ((re, mlz), re_src) in regexes
        .iter()
        .zip(max_leading_zeros.iter())
        .zip(regex_sources.iter())
    {
        if mlz.load(Ordering::Relaxed) <= leading_zeros {
            let str_addr =
                str_addr.get_or_insert_with(|| address_for_pubkey(pk, zeros).to_string());

            if re.is_match(str_addr)
                && mlz.fetch_max(leading_zeros, Ordering::SeqCst) <= leading_zeros
            {
                {
                    let mut fixed_seed = [0; 32];
                    fixed_seed.copy_from_slice(seed);
                    let signing_key = SigningKey::from_bytes(&fixed_seed);
                    let verifying_key_bytes = signing_key.verifying_key().to_bytes();
                    assert_eq!(verifying_key_bytes, pk);
                }

                let mut sk = [0u8; 64];
                sk[..32].copy_from_slice(seed);
                sk[32..].copy_from_slice(pk);
                let privkey_str: String = sk.encode_hex();

                {
                    let mut lock = std::io::stdout().lock();
                    writeln!(lock, "=======================================").unwrap();
                    writeln!(lock, "PrivateKey: {privkey_str}",).unwrap();
                    writeln!(lock, "Address: {}", str_addr).unwrap();
                    if !re_src.is_empty() {
                        writeln!(lock, "Regex: {}", re_src).unwrap();
                    }
                    writeln!(lock, "Height: {}", leading_zeros).unwrap();
                    writeln!(lock, "=======================================").unwrap();
                }

                if let Some(csv_file) = csv_file {
                    let mut csv_file = csv_file.lock().unwrap();
                    writeln!(
                        csv_file,
                        "{},{str_addr},{leading_zeros},{re_src},{privkey_str}",
                        Utc::now().timestamp()
                    )
                    .unwrap();
                }
            }
        }
    }
}

fn leading_zeros_of_pubkey(pk: &[u8]) -> usize {
    let mut zeros = 0;
    for b in pk {
        let z = b.leading_zeros();
        zeros += z as usize;
        if z != 8 {
            break;
        }
    }
    zeros
}

fn address_for_pubkey(pk: &[u8], zeros: usize) -> std::net::Ipv6Addr {
    let mut buf = [0u8; 16];
    buf[0] = 0x02;
    buf[1] = zeros as u8;
    // Skip the first set bit, then copy whole bytes of the inverted key.
    let shift = 7 - zeros % 8;
    for (src, trg) in pk[zeros / 8..].windows(2).zip(&mut buf[2..]) {
        *trg = !((u16::from_be_bytes([src[0], src[1]]) >> shift) as u8);
    }
    std::net::Ipv6Addr::from(buf)
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use super::{address_for_pubkey, leading_zeros_of_pubkey};

    #[test]
    fn test_address_for_pubkey() {
        let pk = hex::decode("000000000c4f58e09d19592f242951e6aa3185bd5ec6b95c0d56c93ae1268cbd")
            .unwrap();
        assert_eq!(
            address_for_pubkey(&pk, leading_zeros_of_pubkey(&pk)),
            std::net::Ipv6Addr::from_str("224:7614:e3ec:5cd4:da1b:7ad5:c32a:b9cf").unwrap()
        )
    }

    #[test]
    fn address_payload_at_every_bit_offset() {
        let payload = b"Yggdrasil IPv6";
        for height in 0..=256 {
            let mut pk = [0u8; 32];
            if height < 256 {
                pk[height / 8] = 0x80 >> (height % 8);
            }
            for bit in 0..(payload.len() * 8).min(255usize.saturating_sub(height)) {
                if payload[bit / 8] & (0x80 >> (bit % 8)) == 0 {
                    let pos = height + 1 + bit;
                    pk[pos / 8] |= 0x80 >> (pos % 8);
                }
            }

            let mut expected = [0u8; 16];
            expected[0] = 0x02;
            expected[1] = height as u8;
            let len = payload.len().min(255usize.saturating_sub(height) / 8);
            expected[2..2 + len].copy_from_slice(&payload[..len]);

            let zeros = leading_zeros_of_pubkey(&pk);
            assert_eq!(zeros, height);
            assert_eq!(
                address_for_pubkey(&pk, zeros).octets(),
                expected,
                "height {height}"
            );
        }
    }
}
