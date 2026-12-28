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

struct V4Table {
    data: Vec<u8>,
    step: usize,
    // First-octet [start_row, end_row) buckets narrow IPv4 binary search ~100x.
    buckets: [(usize, usize); 256],
}

impl V4Table {
    fn build(data: Vec<u8>, width: usize) -> Option<Self> {
        let step = 8 + width;
        if !data.len().is_multiple_of(step) {
            return None;
        }
        let rows = data.len() / step;
        let mut buckets = [(0usize, 0usize); 256];
        let mut counts = [0usize; 256];
        // A range can span multiple /8 octets; assign each row to every /8 it touches.
        // For sorted non-overlapping ranges, each octet's matching rows form one contiguous span.
        let mut first = [usize::MAX; 256];
        let mut last = [0usize; 256];
        for idx in 0..rows {
            let row = &data[idx * step..idx * step + 8];
            let lo = row[0] as usize;
            let hi = row[4] as usize;
            for b in lo..=hi {
                if first[b] == usize::MAX {
                    first[b] = idx;
                }
                last[b] = idx + 1;
                counts[b] += 1;
            }
        }
        for b in 0..256 {
            if counts[b] > 0 {
                buckets[b] = (first[b], last[b]);
            }
        }
        Some(Self {
            data,
            step,
            buckets,
        })
    }

    fn lookup(&self, ip: [u8; 4]) -> Option<&[u8]> {
        let target = u32::from_be_bytes(ip);
        let (mut low, mut high) = self.buckets[ip[0] as usize];
        while low < high {
            let mid = low + (high - low) / 2;
            let off = mid * self.step;
            let row = &self.data[off..off + self.step];
            let start = u32::from_be_bytes([row[0], row[1], row[2], row[3]]);
            if target < start {
                high = mid;
            } else {
                let end = u32::from_be_bytes([row[4], row[5], row[6], row[7]]);
                if target > end {
                    low = mid + 1;
                } else {
                    return Some(&row[8..]);
                }
            }
        }
        None
    }
}

struct Tables {
    country4: V4Table,
    country6: Vec<u8>,
    asn4: V4Table,
    asn6: Vec<u8>,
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
        let country6 = read("country6")?;
        let asn6 = read("asn6")?;
        if !country6.len().is_multiple_of(34) || !asn6.len().is_multiple_of(36) {
            return None;
        }
        Some(Self {
            country4: V4Table::build(read("country4")?, 2)?,
            country6,
            asn4: V4Table::build(read("asn4")?, 4)?,
            asn6,
            owners: serde_json::from_slice(&read("owners")?).ok()?,
            month: String::from_utf8(read("month")?).ok()?,
        })
    }
}

fn range<'a>(table: &'a [u8], ip: &[u8], width: usize) -> Option<&'a [u8]> {
    let n = ip.len();
    let step = 2 * n + width;
    if step == 0 {
        return None;
    }
    let (mut low, mut high) = (0, table.len() / step);
    while low < high {
        let mid = low + (high - low) / 2;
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
        if query.len() <= 2 || !query.as_bytes()[..2].eq_ignore_ascii_case(b"as") {
            return None;
        }
        let raw = &query[2..];
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(raw.parse::<u32>().ok()?)
    };
    let db = TABLES.get_or_init(Tables::load).as_ref()?;
    let (country, asn) = match ip {
        Some(IpAddr::V4(v)) => {
            let octets = v.octets();
            let country = db
                .country4
                .lookup(octets)
                .and_then(|c| std::str::from_utf8(c).ok())
                .map(str::to_owned);
            let asn = db
                .asn4
                .lookup(octets)
                .and_then(|a| a.try_into().ok())
                .map(u32::from_be_bytes);
            (country, asn)
        }
        Some(IpAddr::V6(v)) => {
            let octets = v.octets();
            let country = range(&db.country6, &octets, 2)
                .and_then(|c| std::str::from_utf8(c).ok())
                .map(str::to_owned);
            let asn = range(&db.asn6, &octets, 4)
                .and_then(|a| a.try_into().ok())
                .map(u32::from_be_bytes);
            (country, asn)
        }
        None => (None, number.filter(|n| db.owners.contains_key(n))),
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
    fn ipv4_bucketed_lookup_matches_generic_range_across_edges_and_holes() {
        // Two ranges: [1.0.0.1 ..= 2.0.0.5] -> "US", [2.0.0.10 ..= 2.0.0.20] -> "JP"
        let mut raw = Vec::new();
        raw.extend_from_slice(&[1, 0, 0, 1, 2, 0, 0, 5, b'U', b'S']);
        raw.extend_from_slice(&[2, 0, 0, 10, 2, 0, 0, 20, b'J', b'P']);
        let v4 = V4Table::build(raw.clone(), 2).unwrap();
        for probe in [
            [1, 0, 0, 0],
            [1, 0, 0, 1],
            [1, 255, 255, 255],
            [2, 0, 0, 0],
            [2, 0, 0, 5],
            [2, 0, 0, 6],
            [2, 0, 0, 9],
            [2, 0, 0, 10],
            [2, 0, 0, 20],
            [2, 0, 0, 21],
            [3, 0, 0, 1],
        ] {
            assert_eq!(v4.lookup(probe), range(&raw, &probe, 2));
        }
        assert!(V4Table::build(vec![0; 9], 2).is_none());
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
            "AS",
            "198.18.0.1",
        ] {
            assert!(lookup(q).is_none())
        }
        for q in [
            "1.1.1.1",
            "::ffff:1.1.1.1",
            "2606:4700:4700::1111",
            "AS13335",
            "as13335",
            "As13335",
            "aS13335",
        ] {
            let e = lookup(q).unwrap();
            assert_eq!(e.asn, Some(13335));
            assert!(e.owner.unwrap().to_lowercase().contains("cloudflare"));
            assert_eq!(e.country.is_some(), !q.as_bytes()[..2].eq_ignore_ascii_case(b"as"));
        }
    }
}
