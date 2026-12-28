//! Public DB-IP Lite estimates only. Never used as measured exit or trust evidence.
use serde::Serialize;
use std::{
    collections::HashMap,
    io::{Cursor, Read},
    net::IpAddr,
    sync::OnceLock,
};
use zip::ZipArchive;

const DB: &[u8] = include_bytes!("../assets/offline-ip.zip");

#[derive(Serialize, Debug)]
pub struct Estimate {
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub owner: Option<String>,
    pub month: String,
}

struct Tables {
    country: [Vec<u8>; 2],
    asn: [Vec<u8>; 2],
    owners: HashMap<u32, String>,
    month: String,
}

impl Tables {
    fn load() -> Option<Self> {
        let mut zip = ZipArchive::new(Cursor::new(DB)).ok()?;
        let mut read = |name: &str| {
            let mut buf = Vec::new();
            zip.by_name(name).ok()?.read_to_end(&mut buf).ok()?;
            Some(buf)
        };
        Some(Self {
            country: [read("country4")?, read("country6")?],
            asn: [read("asn4")?, read("asn6")?],
            owners: serde_json::from_slice(&read("owners")?).ok()?,
            month: String::from_utf8(read("month")?).ok()?,
        })
    }
}

fn range<'a>(table: &'a [u8], ip: &[u8], width: usize) -> Option<&'a [u8]> {
    let n = ip.len();
    let step = 2 * n + width;
    let (mut low, mut high) = (0, table.len() / step);
    while low < high {
        let mid = (low + high) / 2;
        let row = &table[mid * step..(mid + 1) * step];
        if ip < &row[..n] {
            high = mid
        } else if ip > &row[n..2 * n] {
            low = mid + 1
        } else {
            return Some(&row[2 * n..]);
        }
    }
    None
}

pub fn lookup(q: &str) -> Option<Estimate> {
    static TABLES: OnceLock<Option<Tables>> = OnceLock::new();
    if q.len() > 64 {
        return None;
    }
    let query = q.trim();
    let ip = query.parse::<IpAddr>().ok().map(|v| v.to_canonical());
    let number = if let Some(ip) = ip {
        if !net_probe::is_public_routable_ip(ip) {
            return None;
        }
        None
    } else {
        let raw = query
            .strip_prefix("AS")
            .or_else(|| query.strip_prefix("as"))?;
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(raw.parse::<u32>().ok()?)
    };
    let db = TABLES.get_or_init(Tables::load).as_ref()?;
    let (country, asn) = if let Some(ip) = ip {
        let (i, key) = match ip {
            IpAddr::V4(v) => (0, v.octets().to_vec()),
            IpAddr::V6(v) => (1, v.octets().to_vec()),
        };
        let country = range(&db.country[i], &key, 2)
            .and_then(|c| std::str::from_utf8(c).ok())
            .map(str::to_owned);
        let asn = range(&db.asn[i], &key, 4)
            .and_then(|a| a.try_into().ok())
            .map(u32::from_be_bytes);
        (country, asn)
    } else {
        (None, number.filter(|n| db.owners.contains_key(n)))
    };
    if country.is_none() && asn.is_none() {
        return None;
    }
    Some(Estimate {
        country,
        asn,
        owner: asn.and_then(|n| db.owners.get(&n).cloned()),
        month: db.month.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inclusive_edges_and_holes() {
        let data = [1, 3, 11, 5, 7, 22];
        for key in 0..=8 {
            let value = match key {
                1..=3 => Some(11),
                5..=7 => Some(22),
                _ => None,
            };
            assert_eq!(range(&data, &[key], 1).map(|s| s[0]), value);
        }
    }
    #[test]
    fn public_estimates_only() {
        use sha2::{Digest, Sha256};
        let pins: serde_json::Value =
            serde_json::from_str(include_str!("../assets/offline-sources.json")).unwrap();
        assert_eq!(
            pins["archives"]["offline-ip.zip"],
            hex::encode(Sha256::digest(DB))
        );
        assert_eq!(pins["month"], lookup("AS13335").unwrap().month);
        for q in [
            "localhost",
            "192.0.2.1",
            "::1",
            "10.0.0.1",
            "::ffff:127.0.0.1",
            "AS+1",
            "AS0",
            "198.18.0.1",
        ] {
            assert!(lookup(q).is_none())
        }
        for q in [
            "1.1.1.1",
            "::ffff:1.1.1.1",
            "2606:4700:4700::1111",
            "AS13335",
        ] {
            let e = lookup(q).unwrap();
            assert_eq!(e.asn, Some(13335));
            assert!(e.owner.unwrap().to_lowercase().contains("cloudflare"));
            assert_eq!(e.country.is_some(), !q.starts_with("AS"));
        }
    }
}
