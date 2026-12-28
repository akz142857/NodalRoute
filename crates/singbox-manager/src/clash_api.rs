use std::collections::HashMap;

use core_model::{
    ConnectionRecord, ConnectionsSnapshot, FailureStage, ProxiesSnapshot, ProxyGroupInfo,
    ProxyNodeInfo, RouteError, RouteResult, RoutingMode,
};
use reqwest::Client;
use serde_json::Value;

// Bound the loopback controller too. Count chunks rather than trusting the
// content-length header. Refuse partial evidence instead of silently clipping.
async fn read_response(mut resp: reqwest::Response, limit: usize) -> RouteResult<Vec<u8>> {
    let oversize = || {
        RouteError::new(
            FailureStage::ApiProbe,
            "Controller response exceeds size limit",
        )
    };
    let size = resp.content_length().unwrap_or(0);
    if size > limit as u64 {
        return Err(oversize());
    }
    let mut bytes = Vec::with_capacity((size as usize).min(1024 * 1024));
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        RouteError::new(FailureStage::ApiProbe, "Failed reading controller response")
            .with_detail(e.without_url().to_string())
    })? {
        if chunk.len() > limit - bytes.len() {
            return Err(oversize());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn error_detail(resp: reqwest::Response) -> String {
    match read_response(resp, 8192).await {
        Ok(raw) => core_model::redaction::redact_diagnostic_text(&String::from_utf8_lossy(&raw)),
        Err(e) => e.message,
    }
}

async fn read_json<T: serde::de::DeserializeOwned + Send + 'static>(
    resp: reqwest::Response,
    limit: usize,
    context: &'static str,
) -> RouteResult<T> {
    let bytes = read_response(resp, limit).await?;
    parse_json_bytes(bytes, context, |raw| serde_json::from_slice(raw)).await
}

async fn parse_json_bytes<T, F>(
    bytes: Vec<u8>,
    context: &'static str,
    parser: F,
) -> RouteResult<T>
where
    T: Send + 'static,
    F: FnOnce(&[u8]) -> serde_json::Result<T> + Send + 'static,
{
    let large = bytes.len() >= 1024 * 1024;
    let parse = move || {
        parser(&bytes).map_err(|e| {
            RouteError::new(FailureStage::ApiProbe, context).with_detail(e.to_string())
        })
    };
    if large {
        tokio::task::spawn_blocking(parse)
            .await
            .map_err(|e| RouteError::new(FailureStage::ApiProbe, e.to_string()))?
    } else {
        parse()
    }
}

fn port_from_str(s: &str) -> Option<u16> {
    s.parse::<u16>().ok().filter(|p| *p > 0)
}

fn port_from_u64(n: u64) -> Option<u16> {
    u16::try_from(n).ok().filter(|p| *p > 0)
}

#[cfg(test)]
fn port_number(v: &Value) -> Option<u16> {
    v.as_str()
        .and_then(port_from_str)
        .or_else(|| v.as_u64().and_then(port_from_u64))
}

#[cfg(test)]
fn connection_port(meta: &Value) -> String {
    port_number(&meta["destinationPort"])
        .map(|p| p.to_string())
        .unwrap_or_default()
}

// Visit one record at a time. The overview never builds the metadata tree or chains.
// Both projections count the same records (string id + metadata, including null).
#[derive(serde::Deserialize)]
struct Summary {
    #[serde(default, deserialize_with = "count_connections")]
    connections: usize,
}

// Only the fields needed to identify a monitor socket. Do not copy process
// names, traffic counters or routing rules into the monitor.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct ProbeConnection {
    pub metadata: Option<ProbeMetadata>,
    pub chains: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProbeMetadata {
    pub network: String,
    #[serde(rename = "type")]
    pub inbound: String,
    pub host: Option<String>,
    #[serde(rename = "destinationIP")]
    pub destination_ip: Option<String>,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    #[serde(deserialize_with = "read_port")]
    pub source_port: u16,
    #[serde(deserialize_with = "read_port")]
    pub destination_port: u16,
}

macro_rules! ignore_non_matching {
    ($val:ty, $default:expr; $($skip:ident),*) => {
        $(ignore_non_matching!(@one $val, $default, $skip);)*
    };
    (@one $val:ty, $default:expr, unit) => {
        fn visit_unit<E>(self) -> Result<$val, E> { Ok($default) }
        fn visit_none<E>(self) -> Result<$val, E> { Ok($default) }
        fn visit_some<D2: serde::Deserializer<'de>>(self, d: D2) -> Result<$val, D2::Error> { d.deserialize_any(self) }
    };
    (@one $val:ty, $default:expr, bool) => {
        fn visit_bool<E>(self, _: bool) -> Result<$val, E> { Ok($default) }
    };
    (@one $val:ty, $default:expr, ints) => {
        fn visit_i64<E>(self, _: i64) -> Result<$val, E> { Ok($default) }
        fn visit_u64<E>(self, _: u64) -> Result<$val, E> { Ok($default) }
    };
    (@one $val:ty, $default:expr, float) => {
        fn visit_f64<E>(self, _: f64) -> Result<$val, E> { Ok($default) }
    };
    (@one $val:ty, $default:expr, str) => {
        fn visit_str<E>(self, _: &str) -> Result<$val, E> { Ok($default) }
    };
    (@one $val:ty, $default:expr, seq) => {
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<$val, A::Error> {
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok($default)
        }
    };
    (@one $val:ty, $default:expr, map) => {
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<$val, A::Error> {
            while map.next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?.is_some() {}
            Ok($default)
        }
    };
}

/// Zero-allocation port visitor accepting JSON numbers or strings without `serde_json::Value`.
fn read_port<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u16, D::Error> {
    struct PortVisitor;
    impl<'de> serde::de::Visitor<'de> for PortVisitor {
        type Value = u16;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("port number, numeric string, or null")
        }
        fn visit_u64<E>(self, v: u64) -> Result<u16, E> {
            Ok(port_from_u64(v).unwrap_or(0))
        }
        fn visit_i64<E>(self, v: i64) -> Result<u16, E> {
            Ok(u64::try_from(v).ok().and_then(port_from_u64).unwrap_or(0))
        }
        fn visit_str<E>(self, v: &str) -> Result<u16, E> {
            Ok(port_from_str(v).unwrap_or(0))
        }
        ignore_non_matching!(u16, 0; unit, bool, float, seq, map);
    }
    d.deserialize_any(PortVisitor)
}

// sing-box on macOS decorates processPath with " (login)". Match the
// effective account exactly, preserving parenthesized application names.
fn executable_path(path: std::borrow::Cow<'_, str>) -> String {
    let path = path.into_owned();
    #[cfg(target_os = "macos")]
    if path.starts_with('/') && path.ends_with(')') {
        use nix::unistd::{Uid, User};
        static SUFFIX: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
        let suffix = SUFFIX.get_or_init(|| {
            User::from_uid(Uid::effective()).ok().flatten().map(|u| format!(" ({})", u.name))
        });
        if let Some(base) = suffix.as_deref().and_then(|s| path.strip_suffix(s))
            && !base.ends_with('/')
        {
            return base.to_owned();
        }
    }
    path
}

fn read_opt_string<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<std::borrow::Cow<'de, str>>, D::Error> {
    struct OptStr;
    impl<'de> serde::de::Visitor<'de> for OptStr {
        type Value = Option<std::borrow::Cow<'de, str>>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("optional string")
        }
        fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E> {
            Ok(Some(std::borrow::Cow::Borrowed(v)))
        }
        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(std::borrow::Cow::Owned(v.to_owned())))
        }
        fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
            Ok(Some(std::borrow::Cow::Owned(v)))
        }
        ignore_non_matching!(Option<std::borrow::Cow<'de, str>>, None; unit, bool, ints, float, seq, map);
    }
    d.deserialize_any(OptStr)
}

fn read_opt_u64<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    struct OptU64;
    impl<'de> serde::de::Visitor<'de> for OptU64 {
        type Value = u64;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("optional u64")
        }
        fn visit_u64<E>(self, v: u64) -> Result<u64, E> {
            Ok(v)
        }
        fn visit_i64<E>(self, v: i64) -> Result<u64, E> {
            Ok(u64::try_from(v).unwrap_or(0))
        }
        ignore_non_matching!(u64, 0; unit, bool, float, str, seq, map);
    }
    d.deserialize_any(OptU64)
}

fn read_string_vec<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    struct StrVec;
    impl<'de> serde::de::Visitor<'de> for StrVec {
        type Value = Vec<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("string array or null")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element::<OptStringOnly>()? {
                if let Some(s) = item.0 {
                    out.push(s);
                }
            }
            Ok(out)
        }
        ignore_non_matching!(Vec<String>, Vec::new(); unit, bool, ints, float, str, map);
    }
    struct OptStringOnly(Option<String>);
    impl<'de> serde::Deserialize<'de> for OptStringOnly {
        fn deserialize<D2: serde::Deserializer<'de>>(d: D2) -> Result<Self, D2::Error> {
            Ok(Self(read_opt_string(d)?.map(|c| c.into_owned())))
        }
    }
    d.deserialize_any(StrVec)
}

/// Zero-copy streaming filter over `/connections` JSON: skips `chains` and all
/// unrelated rows with zero heap allocations when `source_ports` is non-empty.
fn parse_probe_connections_for(
    bytes: &[u8],
    source_ports: &[u16],
) -> serde_json::Result<Vec<ProbeConnection>> {
    use std::borrow::Cow;

    #[derive(Default, serde::Deserialize)]
    #[serde(default, rename_all = "camelCase")]
    struct BorrowedMeta<'a> {
        #[serde(borrow, deserialize_with = "read_opt_string")]
        network: Option<Cow<'a, str>>,
        #[serde(borrow, rename = "type", deserialize_with = "read_opt_string")]
        inbound: Option<Cow<'a, str>>,
        #[serde(borrow, deserialize_with = "read_opt_string")]
        host: Option<Cow<'a, str>>,
        #[serde(borrow, rename = "destinationIP", deserialize_with = "read_opt_string")]
        destination_ip: Option<Cow<'a, str>>,
        #[serde(borrow, rename = "sourceIP", deserialize_with = "read_opt_string")]
        source_ip: Option<Cow<'a, str>>,
        #[serde(deserialize_with = "read_port")]
        source_port: u16,
        #[serde(deserialize_with = "read_port")]
        destination_port: u16,
    }

    impl<'a> BorrowedMeta<'a> {
        fn matches_ports(&self, ports: &[u16]) -> bool {
            ports.is_empty()
                || (self.destination_port == 443
                    && ports.contains(&self.source_port)
                    && self
                        .network
                        .as_deref()
                        .is_some_and(|n| n.eq_ignore_ascii_case("tcp")))
        }

        fn into_owned(self) -> ProbeMetadata {
            ProbeMetadata {
                network: self.network.map(Cow::into_owned).unwrap_or_default(),
                inbound: self.inbound.map(Cow::into_owned).unwrap_or_default(),
                host: self.host.map(Cow::into_owned),
                destination_ip: self.destination_ip.map(Cow::into_owned),
                source_ip: self.source_ip.map(Cow::into_owned).unwrap_or_default(),
                source_port: self.source_port,
                destination_port: self.destination_port,
            }
        }
    }

    struct RowSeed<'p>(&'p [u16]);
    impl<'de, 'p> serde::de::DeserializeSeed<'de> for RowSeed<'p> {
        type Value = Option<ProbeConnection>;
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            struct RowVisitor<'p>(&'p [u16]);
            impl<'de, 'p> serde::de::Visitor<'de> for RowVisitor<'p> {
                type Value = Option<ProbeConnection>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("connection object")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut meta: Option<BorrowedMeta<'de>> = None;
                    let mut rejected = false;
                    let mut chains: Option<Vec<String>> = None;
                    while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                        match key.as_ref() {
                            "metadata" => {
                                let m: Option<BorrowedMeta<'de>> = map.next_value()?;
                                if let Some(m) = m {
                                    if m.matches_ports(self.0) {
                                        meta = Some(m);
                                    } else {
                                        rejected = true;
                                        chains = None;
                                    }
                                } else if !self.0.is_empty() {
                                    rejected = true;
                                    chains = None;
                                }
                            }
                            "chains" if !rejected => {
                                chains = map.next_value()?;
                            }
                            _ => {
                                map.next_value::<serde::de::IgnoredAny>()?;
                            }
                        }
                    }
                    if rejected || (!self.0.is_empty() && meta.is_none()) {
                        return Ok(None);
                    }
                    Ok(Some(ProbeConnection {
                        metadata: meta.map(BorrowedMeta::into_owned),
                        chains,
                    }))
                }
            }
            d.deserialize_map(RowVisitor(self.0))
        }
    }

    struct ListSeed<'p>(&'p [u16]);
    impl<'de, 'p> serde::de::DeserializeSeed<'de> for ListSeed<'p> {
        type Value = Vec<ProbeConnection>;
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            struct ListVisitor<'p>(&'p [u16]);
            impl<'de, 'p> serde::de::Visitor<'de> for ListVisitor<'p> {
                type Value = Vec<ProbeConnection>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("connection list or null")
                }
                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(Vec::new())
                }
                fn visit_none<E>(self) -> Result<Self::Value, E> {
                    Ok(Vec::new())
                }
                fn visit_seq<A: serde::de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut rows = Vec::new();
                    while let Some(item) = seq.next_element_seed(RowSeed(self.0))? {
                        if let Some(conn) = item {
                            rows.push(conn);
                        }
                    }
                    Ok(rows)
                }
            }
            d.deserialize_any(ListVisitor(self.0))
        }
    }

    struct RootSeed<'p>(&'p [u16]);
    impl<'de, 'p> serde::de::DeserializeSeed<'de> for RootSeed<'p> {
        type Value = Vec<ProbeConnection>;
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
            struct RootVisitor<'p>(&'p [u16]);
            impl<'de, 'p> serde::de::Visitor<'de> for RootVisitor<'p> {
                type Value = Vec<ProbeConnection>;
                fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                    f.write_str("connections response object")
                }
                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut rows = Vec::new();
                    while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                        if key == "connections" {
                            rows = map.next_value_seed(ListSeed(self.0))?;
                        } else {
                            map.next_value::<serde::de::IgnoredAny>()?;
                        }
                    }
                    Ok(rows)
                }
            }
            d.deserialize_map(RootVisitor(self.0))
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let out = serde::de::DeserializeSeed::deserialize(RootSeed(source_ports), &mut de)?;
    de.end()?;
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrafficConnSample {
    pub id: String,
    pub source_ip: String,
    pub source_port: u16,
    pub host: String,
    pub is_tcp: Option<bool>,
    pub process: Option<String>,
    pub direct: bool,
    pub outbound: Option<String>,
    pub rule: String,
    pub rule_payload: String,
    pub upload: u64,
    pub download: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrafficConnectionsSample {
    pub download_total: u64,
    pub upload_total: u64,
    pub connections: Vec<TrafficConnSample>,
}

#[derive(Default, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct TrafficDetails {
    download_total: u64,
    upload_total: u64,
    #[serde(deserialize_with = "read_traffic_connections")]
    connections: Vec<TrafficConnSample>,
}

pub fn is_direct_leaf(leaf: &str) -> bool {
    let leaf = leaf.trim();
    leaf.is_empty()
        || leaf.eq_ignore_ascii_case("direct")
        || leaf.eq_ignore_ascii_case("direct-out")
        || leaf.eq_ignore_ascii_case("bypass")
        || leaf.eq_ignore_ascii_case("lan")
        || leaf.eq_ignore_ascii_case("block")
        || leaf.eq_ignore_ascii_case("reject")
        || leaf.eq_ignore_ascii_case("dns")
        || leaf.eq_ignore_ascii_case("dns-out")
        || (leaf.starts_with("nodalroute-internal-dns") && leaf.ends_with("-direct"))
}

/// Extracts `(direct, leaf_outbound)` from `chains[0]` without allocating a `Vec<String>`.
/// Skips non-string / null entries (matching `read_string_vec`) instead of aborting `/connections`.
fn read_chains_leaf<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<(bool, Option<String>), D::Error> {
    use std::borrow::Cow;
    struct OptCowStr<'a>(Option<Cow<'a, str>>);
    impl<'de> serde::Deserialize<'de> for OptCowStr<'de> {
        fn deserialize<D2: serde::Deserializer<'de>>(d: D2) -> Result<Self, D2::Error> {
            Ok(Self(read_opt_string(d)?))
        }
    }
    struct FirstLeaf;
    impl<'de> serde::de::Visitor<'de> for FirstLeaf {
        type Value = (bool, Option<String>);
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("chain array")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut direct = true;
            let mut leaf: Option<String> = None;
            while let Some(OptCowStr(elem)) = seq.next_element::<OptCowStr<'de>>()? {
                if let Some(s) = elem {
                    direct = is_direct_leaf(&s);
                    if !s.is_empty() {
                        leaf = Some(s.into_owned());
                    }
                    // Skip remaining chain elements with zero allocation.
                    while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                    break;
                }
            }
            Ok((direct, leaf))
        }
        ignore_non_matching!((bool, Option<String>), (true, None); unit, bool, ints, float, str, map);
    }
    d.deserialize_any(FirstLeaf)
}

// `metadata: null` is still a present metadata key in Clash API responses.
fn present_meta_or_null<'de, T, D>(d: D) -> Result<Option<T>, D::Error>
where
    T: Default + serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    struct MetaOrNull<T>(std::marker::PhantomData<T>);
    impl<'de, T: Default + serde::Deserialize<'de>> serde::de::Visitor<'de> for MetaOrNull<T> {
        type Value = Option<T>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("metadata object or null")
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Some(T::default()))
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            map: A,
        ) -> Result<Self::Value, A::Error> {
            serde::Deserialize::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                .map(Some)
        }
    }
    d.deserialize_any(MetaOrNull(std::marker::PhantomData))
}

fn read_traffic_connections<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<TrafficConnSample>, D::Error> {
    use std::borrow::Cow;

    #[derive(Default, serde::Deserialize)]
    #[serde(default)]
    struct SlimMeta<'a> {
        #[serde(borrow, deserialize_with = "read_opt_string")]
        host: Option<Cow<'a, str>>,
        #[serde(borrow, rename = "sourceIP", deserialize_with = "read_opt_string")]
        source_ip: Option<Cow<'a, str>>,
        #[serde(rename = "sourcePort", deserialize_with = "read_port")]
        source_port: u16,
        #[serde(borrow, rename = "destinationIP", deserialize_with = "read_opt_string")]
        destination_ip: Option<Cow<'a, str>>,
        #[serde(borrow, deserialize_with = "read_opt_string")]
        network: Option<Cow<'a, str>>,
        #[serde(borrow, rename = "processPath", deserialize_with = "read_opt_string")]
        process_path: Option<Cow<'a, str>>,
        #[serde(borrow, deserialize_with = "read_opt_string")]
        process: Option<Cow<'a, str>>,
    }

    fn default_direct_leaf() -> (bool, Option<String>) {
        (true, None)
    }

    #[derive(serde::Deserialize)]
    struct SlimConn<'a> {
        #[serde(default, borrow, deserialize_with = "read_opt_string")]
        id: Option<Cow<'a, str>>,
        #[serde(default, borrow, deserialize_with = "present_meta_or_null")]
        metadata: Option<SlimMeta<'a>>,
        #[serde(default = "default_direct_leaf", deserialize_with = "read_chains_leaf")]
        chains: (bool, Option<String>),
        #[serde(default, borrow, deserialize_with = "read_opt_string")]
        rule: Option<Cow<'a, str>>,
        #[serde(
            default,
            borrow,
            rename = "rulePayload",
            deserialize_with = "read_opt_string"
        )]
        rule_payload: Option<Cow<'a, str>>,
        #[serde(default, deserialize_with = "read_opt_u64")]
        upload: u64,
        #[serde(default, deserialize_with = "read_opt_u64")]
        download: u64,
    }

    struct Read;
    impl<'de> serde::de::Visitor<'de> for Read {
        type Value = Vec<TrafficConnSample>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("connection list or null")
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut rows = Vec::new();
            while let Some(raw) = seq.next_element::<SlimConn<'de>>()? {
                let (Some(id), Some(meta)) = (raw.id, raw.metadata) else {
                    continue;
                };
                let is_tcp = match meta.network.as_deref() {
                    Some(n) if n.eq_ignore_ascii_case("tcp") => Some(true),
                    Some(n) if n.eq_ignore_ascii_case("udp") => Some(false),
                    _ => None,
                };
                let process = meta
                    .process_path
                    .filter(|s| !s.is_empty())
                    .map(executable_path)
                    .or_else(|| meta.process.filter(|s| !s.is_empty()).map(Cow::into_owned));
                let host = meta
                    .host
                    .filter(|s| {
                        let t = s.trim();
                        !t.is_empty() && t != "-"
                    })
                    .or_else(|| meta.destination_ip.filter(|s| !s.trim().is_empty()))
                    .map(Cow::into_owned)
                    .unwrap_or_default();
                let (direct, outbound) = raw.chains;
                rows.push(TrafficConnSample {
                    id: id.into_owned(),
                    source_ip: meta.source_ip.map(Cow::into_owned).unwrap_or_default(),
                    source_port: meta.source_port,
                    host,
                    is_tcp,
                    process,
                    direct,
                    outbound,
                    rule: raw.rule.map(Cow::into_owned).unwrap_or_default(),
                    rule_payload: raw.rule_payload.map(Cow::into_owned).unwrap_or_default(),
                    upload: raw.upload,
                    download: raw.download,
                });
            }
            Ok(rows)
        }
    }
    d.deserialize_any(Read)
}

#[derive(Default, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Details {
    download_total: u64,
    upload_total: u64,
    #[serde(deserialize_with = "read_connections")]
    connections: Vec<ConnectionRecord>,
}

fn count_connections<'de, D: serde::Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
    struct Count;
    impl<'de> serde::de::Visitor<'de> for Count {
        type Value = usize;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("connection list or null")
        }
        fn visit_unit<E>(self) -> Result<usize, E> {
            Ok(0)
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
            let mut n = 0;
            while let Some(row) = seq.next_element::<Row>()? {
                n += usize::from(row.id_is_string && row.has_metadata);
            }
            Ok(n)
        }
    }
    #[derive(serde::Deserialize)]
    struct Row {
        #[serde(default, rename = "id", deserialize_with = "is_string")]
        id_is_string: bool,
        #[serde(default, rename = "metadata", deserialize_with = "present")]
        has_metadata: bool,
    }
    fn is_string<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
        struct IsStr;
        impl<'de> serde::de::Visitor<'de> for IsStr {
            type Value = bool;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E>(self, _: &str) -> Result<bool, E> {
                Ok(true)
            }
            ignore_non_matching!(bool, false; unit, bool, ints, float, seq, map);
        }
        d.deserialize_any(IsStr)
    }
    fn present<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
        <serde::de::IgnoredAny as serde::Deserialize>::deserialize(d).map(|_| true)
    }
    d.deserialize_any(Count)
}

fn read_connections<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Vec<ConnectionRecord>, D::Error> {
    use std::borrow::Cow;

    #[derive(Default, serde::Deserialize)]
    #[serde(default)]
    struct RawMeta<'a> {
        #[serde(borrow, deserialize_with = "read_opt_string")]
        host: Option<Cow<'a, str>>,
        #[serde(borrow, rename = "sourceIP", deserialize_with = "read_opt_string")]
        source_ip: Option<Cow<'a, str>>,
        #[serde(rename = "sourcePort", deserialize_with = "read_port")]
        source_port: u16,
        #[serde(borrow, rename = "destinationIP", deserialize_with = "read_opt_string")]
        destination_ip: Option<Cow<'a, str>>,
        #[serde(rename = "destinationPort", deserialize_with = "read_port")]
        destination_port: u16,
        #[serde(borrow, deserialize_with = "read_opt_string")]
        network: Option<Cow<'a, str>>,
        #[serde(borrow, rename = "processPath", deserialize_with = "read_opt_string")]
        process_path: Option<Cow<'a, str>>,
        #[serde(borrow, deserialize_with = "read_opt_string")]
        process: Option<Cow<'a, str>>,
    }

    #[derive(serde::Deserialize)]
    struct RawConn<'a> {
        #[serde(default, borrow, deserialize_with = "read_opt_string")]
        id: Option<Cow<'a, str>>,
        #[serde(default, borrow, deserialize_with = "present_meta_or_null")]
        metadata: Option<RawMeta<'a>>,
        #[serde(default, borrow, deserialize_with = "read_opt_string")]
        rule: Option<Cow<'a, str>>,
        #[serde(default, borrow, rename = "rulePayload", deserialize_with = "read_opt_string")]
        rule_payload: Option<Cow<'a, str>>,
        #[serde(default, deserialize_with = "read_string_vec")]
        chains: Vec<String>,
        #[serde(default, deserialize_with = "read_opt_u64")]
        upload: u64,
        #[serde(default, deserialize_with = "read_opt_u64")]
        download: u64,
        #[serde(default, borrow, deserialize_with = "read_opt_string")]
        start: Option<Cow<'a, str>>,
    }

    struct Read;
    impl<'de> serde::de::Visitor<'de> for Read {
        type Value = Vec<ConnectionRecord>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("connection list or null")
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut rows = Vec::new();
            while let Some(raw) = seq.next_element::<RawConn<'de>>()? {
                let (Some(id), Some(meta)) = (raw.id, raw.metadata) else {
                    continue;
                };
                let host = meta
                    .host
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .or(meta.destination_ip.as_deref())
                    .unwrap_or("-")
                    .to_owned();
                let source_ip = meta.source_ip.map(Cow::into_owned).unwrap_or_default();
                let source_port = if meta.source_port > 0 {
                    meta.source_port.to_string()
                } else {
                    String::new()
                };
                let destination_ip = meta.destination_ip.map(Cow::into_owned).unwrap_or_default();
                let destination_port = if meta.destination_port > 0 {
                    meta.destination_port.to_string()
                } else {
                    String::new()
                };
                let network = meta
                    .network
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let process = meta
                    .process_path
                    .filter(|s| !s.is_empty())
                    .map(executable_path)
                    .or_else(|| meta.process.filter(|s| !s.is_empty()).map(Cow::into_owned));
                rows.push(ConnectionRecord {
                    id: id.into_owned(),
                    host,
                    source_ip,
                    source_port,
                    destination_ip,
                    destination_port,
                    network,
                    process,
                    rule: raw.rule.map(Cow::into_owned).unwrap_or_default(),
                    rule_payload: raw.rule_payload.map(Cow::into_owned).unwrap_or_default(),
                    chains: raw.chains,
                    upload: raw.upload,
                    download: raw.download,
                    start: raw.start.map(Cow::into_owned).unwrap_or_default(),
                });
            }
            Ok(rows)
        }
    }
    d.deserialize_any(Read)
}

#[cfg(test)]
fn connection_record(c: &Value) -> Option<ConnectionRecord> {
    let id = c.get("id")?.as_str()?.to_string();
    let meta = c.get("metadata")?;
    let host = meta
        .get("host")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| meta.get("destinationIP").and_then(|v| v.as_str()))
        .unwrap_or("-")
        .to_string();
    let source_ip = meta
        .get("sourceIP")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let source_port = port_number(&meta["sourcePort"])
        .map(|p| p.to_string())
        .unwrap_or_default();
    let destination_ip = meta
        .get("destinationIP")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let destination_port = connection_port(meta);
    let network = meta["network"].as_str().unwrap_or("").to_ascii_lowercase();
    let process = ["processPath", "process"]
        .iter()
        .filter_map(|k| meta[*k].as_str())
        .find(|s| !s.is_empty())
        .map(str::to_owned);

    let chains = c
        .get("chains")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    Some(ConnectionRecord {
        id,
        host,
        source_ip,
        source_port,
        destination_ip,
        destination_port,
        network,
        process,
        rule: c
            .get("rule")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        rule_payload: c
            .get("rulePayload")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        chains,
        upload: c.get("upload").and_then(|v| v.as_u64()).unwrap_or(0),
        download: c.get("download").and_then(|v| v.as_u64()).unwrap_or(0),
        start: c
            .get("start")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

#[derive(Debug, Clone)]
pub struct ClashApiClient {
    controller_id: String,
    base_url: String,
    secret: String,
    http: Client,
}

impl ClashApiClient {
    pub fn new(addr: &str, secret: impl Into<String>) -> RouteResult<Self> {
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed building Clash API HTTP client")
                    .with_detail(e.to_string())
            })?;
        Ok(Self {
            controller_id: uuid::Uuid::new_v4().to_string(),
            base_url: format!("http://{addr}"),
            secret: secret.into(),
            http,
        })
    }

    pub fn ws_url(&self, path: &str) -> String {
        let host = self.base_url.trim_start_matches("http://");
        format!("ws://{host}{path}?token={}", self.secret)
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn controller_id(&self) -> &str {
        &self.controller_id
    }

    pub fn secret(&self) -> &str {
        &self.secret
    }

    // Optional, authenticated extension of the bundled desktop core.
    pub async fn rule_updates(&self) -> Option<Vec<core_model::RuleUpdate>> {
        let response = self.http.get(format!("{}/nr/rules", self.base_url))
            .bearer_auth(&self.secret).send().await.ok()?.error_for_status().ok()?;
        read_json(response, 1024 * 1024, "Invalid rule status").await.ok()
    }

    pub async fn probe_version(&self) -> RouteResult<String> {
        let resp = self
            .http
            .get(format!("{}/version", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Clash API version probe failed")
                    .with_detail(e.to_string())
            })?;

        if !resp.status().is_success() {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("Clash API returned HTTP {}", resp.status()),
            ));
        }

        let body: Value = read_json(resp, 64 * 1024, "Invalid Clash API version JSON").await?;

        Ok(body
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("sing-box")
            .to_string())
    }

    pub async fn get_proxies(&self) -> RouteResult<ProxiesSnapshot> {
        let resp = self
            .http
            .get(format!("{}/proxies", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed fetching /proxies")
                    .with_detail(e.to_string())
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = error_detail(resp).await;
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("/proxies returned HTTP {status}"),
            )
            .with_detail(text));
        }

        #[derive(Default, serde::Deserialize)]
        #[serde(default)]
        struct RawHistoryEntry {
            delay: Option<u64>,
        }
        #[derive(Default, serde::Deserialize)]
        #[serde(default)]
        struct RawProxyEntry {
            #[serde(rename = "type")]
            proxy_type: Option<String>,
            all: Option<Vec<String>>,
            now: Option<String>,
            udp: Option<bool>,
            alive: Option<bool>,
            history: Vec<RawHistoryEntry>,
        }
        #[derive(Default, serde::Deserialize)]
        #[serde(default)]
        struct RawProxiesEnvelope {
            proxies: HashMap<String, RawProxyEntry>,
        }

        let parsed: RawProxiesEnvelope =
            read_json(resp, 64 * 1024 * 1024, "Invalid /proxies response").await?;

        let mut groups = Vec::new();
        let mut nodes = HashMap::with_capacity(parsed.proxies.len());

        for (name, info) in parsed.proxies {
            let p_type = info.proxy_type.unwrap_or_else(|| "unknown".to_string());
            let delay_ms = info.history.last().and_then(|e| e.delay);

            if let Some(all) = info.all {
                groups.push(ProxyGroupInfo {
                    name,
                    group_type: p_type,
                    now: info.now,
                    all,
                    automatic: None,
                    effective: None,
                    follow: None,
                });
            } else {
                nodes.insert(
                    name.clone(),
                    ProxyNodeInfo {
                        name,
                        node_type: p_type,
                        udp: info.udp,
                        delay_ms,
                        alive: info.alive,
                    },
                );
            }
        }

        groups.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(ProxiesSnapshot {
            controller_id: self.controller_id.clone(),
            global_outbound: None,
            groups,
            nodes,
        })
    }

    pub async fn select_proxy(&self, group: &str, node: &str) -> RouteResult<()> {
        let encoded_group = encode_path_segment(group);
        let resp = self
            .http
            .put(format!("{}/proxies/{encoded_group}", self.base_url))
            .bearer_auth(&self.secret)
            .json(&serde_json::json!({ "name": node }))
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed switching proxy group node")
                    .with_detail(e.to_string())
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let text = error_detail(resp).await;
            return Err(RouteError::new(
                if status.is_client_error() && status.as_u16() != 408 {
                    FailureStage::SelectorRejected
                } else {
                    FailureStage::ApiProbe
                },
                format!("Proxy switch rejected with HTTP {status}"),
            )
            .with_detail(text));
        }
        Ok(())
    }

    pub async fn test_proxy_delay(
        &self,
        name: &str,
        test_url: &str,
        timeout_ms: u64,
    ) -> RouteResult<u64> {
        let encoded_name = encode_path_segment(name);
        // The controller parses this query as a signed 16-bit millisecond value.
        let timeout_ms = timeout_ms.min(i16::MAX as u64);
        let resp = self
            .http
            .get(format!("{}/proxies/{encoded_name}/delay", self.base_url))
            .timeout(std::time::Duration::from_millis(timeout_ms.saturating_add(2000)))
            .bearer_auth(&self.secret)
            .query(&[
                ("url", test_url),
                ("timeout", &timeout_ms.to_string()),
            ])
            .send()
            .await
            .map_err(|e| {
                RouteError::new(
                    FailureStage::ApiProbe,
                    format!("Delay test failed for {name}"),
                )
                .with_detail(e.without_url().to_string())
            })?;

        if !resp.status().is_success() {
            let text = error_detail(resp).await;
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("Delay test failed for {name}"),
            )
            .with_detail(text));
        }

        let val: Value = read_json(resp, 64 * 1024, "Invalid delay JSON").await?;

        val.get("delay").and_then(|v| v.as_u64()).ok_or_else(|| {
            RouteError::new(FailureStage::ApiProbe, "Delay field missing from response")
        })
    }

    pub async fn get_connection_count(&self) -> RouteResult<usize> {
        let Summary { connections } = self.fetch_connections().await?;
        Ok(connections)
    }

    pub async fn probe_connections_for(
        &self,
        source_ports: &[u16],
    ) -> RouteResult<Vec<ProbeConnection>> {
        let bytes = self.fetch_connections_bytes().await?;
        let ports = source_ports.to_vec();
        parse_json_bytes(bytes, "Invalid /connections JSON", move |raw| {
            parse_probe_connections_for(raw, &ports)
        })
        .await
    }

    pub async fn get_connections(&self) -> RouteResult<ConnectionsSnapshot> {
        let details: Details = self.fetch_connections().await?;
        Ok(ConnectionsSnapshot {
            download_total: details.download_total,
            upload_total: details.upload_total,
            connections: details.connections,
        })
    }

    pub async fn get_traffic_connections(&self) -> RouteResult<TrafficConnectionsSample> {
        let details: TrafficDetails = self.fetch_connections().await?;
        Ok(TrafficConnectionsSample {
            download_total: details.download_total,
            upload_total: details.upload_total,
            connections: details.connections,
        })
    }

    async fn fetch_connections_bytes(&self) -> RouteResult<Vec<u8>> {
        let resp = self
            .http
            .get(format!("{}/connections", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed fetching /connections")
                    .with_detail(e.to_string())
            })?;

        if !resp.status().is_success() {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("/connections returned HTTP {}", resp.status()),
            ));
        }
        read_response(resp, 64 * 1024 * 1024).await
    }

    async fn fetch_connections<T: serde::de::DeserializeOwned + Send + 'static>(
        &self,
    ) -> RouteResult<T> {
        let bytes = self.fetch_connections_bytes().await?;
        parse_json_bytes(bytes, "Invalid /connections JSON", |raw| {
            serde_json::from_slice(raw)
        })
        .await
    }

    pub async fn close_connection(&self, id: &str) -> RouteResult<()> {
        if id.trim().is_empty() {
            return Err(RouteError::new(
                FailureStage::SchemaGuard,
                "Connection id must not be empty",
            ));
        }
        let encoded_id = encode_path_segment(id);
        let resp = self
            .http
            .delete(format!("{}/connections/{encoded_id}", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed closing connection")
                    .with_detail(e.to_string())
            })?;
        if !resp.status().is_success() {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("Closing connection rejected with HTTP {}", resp.status()),
            ));
        }
        Ok(())
    }

    pub async fn close_all_connections(&self) -> RouteResult<()> {
        let resp = self
            .http
            .delete(format!("{}/connections", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed closing all connections")
                    .with_detail(e.to_string())
            })?;
        if !resp.status().is_success() {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("Closing all connections rejected with HTTP {}", resp.status()),
            ));
        }
        Ok(())
    }

    pub async fn set_mode(&self, mode: RoutingMode) -> RouteResult<()> {
        let mode_str = match mode {
            RoutingMode::Rule => "rule",
            RoutingMode::Global => "global",
            RoutingMode::Direct => "direct",
        };
        self.set_named_mode(mode_str).await
    }

    pub async fn current_mode(&self) -> RouteResult<String> {
        let response = self
            .http
            .get(format!("{}/configs", self.base_url))
            .bearer_auth(&self.secret)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|_| RouteError::new(FailureStage::ApiProbe, "Cannot verify routing mode"))?;
        let config: Value = read_json(response, 65536, "Invalid routing mode response").await?;
        config["mode"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| RouteError::new(FailureStage::ApiProbe, "Missing routing mode"))
    }

    pub async fn set_named_mode(&self, mode_str: &str) -> RouteResult<()> {
        let resp = self
            .http
            .patch(format!("{}/configs", self.base_url))
            .bearer_auth(&self.secret)
            .json(&serde_json::json!({ "mode": mode_str }))
            .send()
            .await
            .map_err(|e| {
                RouteError::new(FailureStage::ApiProbe, "Failed updating routing mode")
                    .with_detail(e.to_string())
            })?;
        if !resp.status().is_success() {
            return Err(RouteError::new(
                FailureStage::ApiProbe,
                format!("Mode update rejected with HTTP {}", resp.status()),
            ));
        }
        if !self.current_mode().await?.eq_ignore_ascii_case(mode_str) {
            return Err(RouteError::new(FailureStage::ApiProbe, "内核未确认分流模式，请检查配置。"));
        }
        Ok(())
    }
}

/// RFC 3986 unreserved-only percent encoder for single URL path segments.
/// Ensures proxy group / node names containing CJK, Emoji, spaces, `/`, `?`, `#`, `%`
/// are safely routed to sing-box's Clash API.
pub fn encode_path_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len() * 2);
    for b in segment.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char);
            }
            other => {
                use std::fmt::Write;
                let _ = write!(&mut out, "%{other:02X}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn process_owner_suffix_is_not_part_of_the_executable() {
        use nix::unistd::{Uid, User};
        let user = User::from_uid(Uid::effective()).unwrap().unwrap();
        let name = "/Applications/Chrome Helper (Renderer)";
        let decorated = format!("{name} ({})", user.name);
        let body = serde_json::json!({"connections":[{"id":"a","metadata":{"processPath":decorated}}]});
        let parsed: Details = serde_json::from_str(&body.to_string()).unwrap();
        assert_eq!(parsed.connections[0].process.as_deref(), Some(name));
        assert_eq!(executable_path(name.into()), name);
        assert_eq!(executable_path("App (Beta)".into()), "App (Beta)");
    }

    #[test]
    fn overview_and_detail_agree() {
        for (body, expected) in [
            (r#"{"connections":null}"#, 0),
            (r#"{}"#, 0),
            (
                r#"{"connections":[{"id":"a","metadata":{}},{"metadata":{}},{"id":"b"},{"id":7,"metadata":{}},{"id":"c","metadata":null}]}"#,
                2,
            ),
        ] {
            assert_eq!(
                serde_json::from_str::<Summary>(body).unwrap().connections,
                expected
            );
            assert_eq!(
                serde_json::from_str::<Details>(body)
                    .unwrap()
                    .connections
                    .len(),
                expected
            );
        }
    }

    #[test]
    fn overview_projection_benchmark() {
        let row = serde_json::json!({
            "id":"8356424e-abcdefgh","metadata":{"host":"example.com","destinationIP":"192.0.2.1",
            "destinationPort":443,"network":"TCP","processPath":"/Applications/Example","sourceIP":"127.0.0.1"},
            "chains":["Node1","AI-Exit"],"upload":1000111,"download":223455,"rule":"domain_suffix=[example.com] => route(AI-Exit)","rulePayload":"example.com","start":"2026-01-01T00:00:00Z"
        });
        let raw=serde_json::to_vec(&serde_json::json!({"connections":vec![row;1000],"downloadTotal":100,"uploadTotal":200})).unwrap();
        let full = || {
            let value: Value = serde_json::from_slice(&raw).unwrap();
            let result = ConnectionsSnapshot {
                download_total: value["downloadTotal"].as_u64().unwrap(),
                upload_total: value["uploadTotal"].as_u64().unwrap(),
                connections: value["connections"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter_map(connection_record)
                    .collect(),
            };
            serde_json::to_vec(&result).unwrap()
        };
        let summary = || {
            serde_json::to_vec(&serde_json::from_slice::<Summary>(&raw).unwrap().connections)
                .unwrap()
        };
        let parsed: Details = serde_json::from_slice(&raw).unwrap();
        let details = ConnectionsSnapshot {
            download_total: parsed.download_total,
            upload_total: parsed.upload_total,
            connections: parsed.connections,
        };
        assert_eq!(serde_json::to_vec(&details).unwrap(), full());
        assert_eq!(summary(), b"1000");
        let run = |f: &dyn Fn() -> Vec<u8>| {
            let mut times = (0..11)
                .map(|_| {
                    let start = std::time::Instant::now();
                    std::hint::black_box(f());
                    start.elapsed()
                })
                .collect::<Vec<_>>();
            times.sort();
            times[5]
        };
        let probe_full = || parse_probe_connections_for(&raw, &[]).unwrap().len();
        let probe_filtered = || parse_probe_connections_for(&raw, &[54321, 54322]).unwrap().len();
        let run_usize = |f: &dyn Fn() -> usize| {
            let mut times = (0..11)
                .map(|_| {
                    let start = std::time::Instant::now();
                    std::hint::black_box(f());
                    start.elapsed()
                })
                .collect::<Vec<_>>();
            times.sort();
            times[5]
        };
        eprintln!(
            "1000 connections, median parse + encode: {:?} -> {:?}, IPC bytes: {} -> {}, probe parse: {:?} -> {:?}",
            run(&full),
            run(&summary),
            full().len(),
            summary().len(),
            run_usize(&probe_full),
            run_usize(&probe_filtered),
        );
    }

    #[test]
    fn streaming_probe_filter_handles_any_field_order_and_matches_full_parse() {
        let body = serde_json::to_vec(&serde_json::json!({
            "connections": [
                {
                    "chains": ["NodeA", "Proxy"],
                    "metadata": {
                        "network": "TCP",
                        "type": "mixed/in",
                        "sourceIP": "127.0.0.1",
                        "sourcePort": "54321",
                        "destinationPort": 443,
                        "host": "www.gstatic.com",
                        "destinationIP": "142.250.1.1"
                    }
                },
                {
                    "metadata": {
                        "network": "tcp",
                        "type": "tun/utun8",
                        "sourceIP": "::ffff:127.0.0.1",
                        "sourcePort": 54322,
                        "destinationPort": "443",
                        "host": "www.cloudflare.com"
                    },
                    "chains": ["NodeB", "Proxy"]
                },
                {
                    "metadata": {
                        "network": "udp",
                        "type": "mixed/in",
                        "sourceIP": "127.0.0.1",
                        "sourcePort": 54321,
                        "destinationPort": 443,
                        "host": "www.gstatic.com"
                    },
                    "chains": ["NodeUDP"]
                },
                {
                    "metadata": {
                        "network": "tcp",
                        "type": "mixed/in",
                        "sourceIP": "127.0.0.1",
                        "sourcePort": 9999,
                        "destinationPort": 443,
                        "host": "other.example"
                    },
                    "chains": ["Ignored"]
                },
                {"metadata": null, "chains": ["NullMeta"]}
            ]
        }))
        .unwrap();
        let filtered = parse_probe_connections_for(&body, &[54321, 54322]).unwrap();
        assert_eq!(filtered.len(), 2);
        assert_eq!(filtered[0].chains.as_deref(), Some(&["NodeA".into(), "Proxy".into()][..]));
        assert_eq!(filtered[0].metadata.as_ref().unwrap().source_port, 54321);
        assert_eq!(filtered[1].chains.as_deref(), Some(&["NodeB".into(), "Proxy".into()][..]));
        assert_eq!(filtered[1].metadata.as_ref().unwrap().source_port, 54322);
        assert_eq!(parse_probe_connections_for(&body, &[]).unwrap().len(), 5);
        assert!(parse_probe_connections_for(br#"{"connections":null}"#, &[54321]).unwrap().is_empty());
    }

    #[test]
    fn encodes_cjk_emoji_and_reserved_chars_in_path_segments() {
        let encoded = encode_path_segment("🚀 香港 01 | IEPL / #1?a=b");
        assert!(!encoded.contains(' '));
        assert!(!encoded.contains('/'));
        assert!(!encoded.contains('?'));
        assert!(!encoded.contains('#'));
        assert!(encoded.contains("%20"));
        assert!(encoded.contains("%2F"));
        assert!(encoded.contains("%23"));
        assert!(encoded.contains("%3F"));
        assert_eq!(encode_path_segment("SG-Node_1.0~a"), "SG-Node_1.0~a");
    }

    #[test]
    fn traffic_projection_matches_full_details() {
        let body = serde_json::to_vec(&serde_json::json!({
            "downloadTotal": 12345,
            "uploadTotal": 6789,
            "connections": [
                {
                    "id": "c1",
                    "metadata": {
                        "network": "tcp",
                        "sourceIP": "127.0.0.1",
                        "sourcePort": "54321",
                        "destinationIP": "93.184.216.34",
                        "destinationPort": "443",
                        "host": "example.com",
                        "processPath": "/Applications/Safari.app/Contents/MacOS/Safari"
                    },
                    "upload": 100,
                    "download": 200,
                    "chains": ["Proxy-US", "Auto"],
                    "rule": "Match"
                },
                {
                    "id": "c2",
                    "metadata": {
                        "network": "UDP",
                        "sourceIP": "::1",
                        "sourcePort": 5353,
                        "process": "curl"
                    },
                    "upload": 50,
                    "download": 75,
                    "chains": ["DIRECT"]
                }
            ]
        }))
        .unwrap();
        let slim: TrafficDetails = serde_json::from_slice(&body).unwrap();
        assert_eq!(slim.download_total, 12345);
        assert_eq!(slim.upload_total, 6789);
        assert_eq!(slim.connections.len(), 2);
        assert_eq!(slim.connections[0].id, "c1");
        assert_eq!(slim.connections[0].source_port, 54321);
        assert_eq!(slim.connections[0].host, "example.com");
        assert_eq!(slim.connections[0].is_tcp, Some(true));
        assert!(!slim.connections[0].direct);
        assert_eq!(slim.connections[0].outbound.as_deref(), Some("Proxy-US"));
        assert_eq!(slim.connections[0].rule, "Match");
        assert_eq!(
            slim.connections[0].process.as_deref(),
            Some("/Applications/Safari.app/Contents/MacOS/Safari")
        );
        assert_eq!(slim.connections[1].id, "c2");
        assert_eq!(slim.connections[1].source_port, 5353);
        assert_eq!(slim.connections[1].is_tcp, Some(false));
        assert!(slim.connections[1].direct);
        assert_eq!(slim.connections[1].outbound.as_deref(), Some("DIRECT"));
        assert_eq!(slim.connections[1].process.as_deref(), Some("curl"));

        // Non-string entries in `chains` must be skipped gracefully instead of failing `/connections`.
        let noisy = serde_json::to_vec(&serde_json::json!({
            "downloadTotal": 1,
            "uploadTotal": 2,
            "connections": [{
                "id": "c3",
                "metadata": {"network": "tcp", "host": "ok.example"},
                "chains": [123, null, ["nested"], "Proxy-JP", "Auto"]
            }]
        }))
        .unwrap();
        let parsed: TrafficDetails = serde_json::from_slice(&noisy).unwrap();
        assert_eq!(parsed.connections.len(), 1);
        assert!(!parsed.connections[0].direct);
        assert_eq!(parsed.connections[0].outbound.as_deref(), Some("Proxy-JP"));
    }

    #[tokio::test]
    async fn close_connection_rejects_empty_id() {
        let client = ClashApiClient::new("127.0.0.1:9090", "secret").unwrap();
        let err = client.close_connection("   ").await.unwrap_err();
        assert_eq!(err.stage, FailureStage::SchemaGuard);
    }
}

#[test]
fn port_evidence_accepts_both_api_encodings_but_never_guesses() {
    for port in [serde_json::json!(443), serde_json::json!("443")] {
        assert_eq!(
            connection_port(&serde_json::json!({"destinationPort":port})),
            "443"
        );
    }
    for port in [
        serde_json::json!(0),
        serde_json::json!("65536"),
        Value::Null,
    ] {
        assert_eq!(
            connection_port(&serde_json::json!({"destinationPort":port})),
            ""
        );
    }
}
