//! Opt-in, single-source SRS management. Source documents stay untouched. Immutable,
//! content-addressed files let the old process and its LKG keep using their own bytes.
//! Only a user-confirmed reload changes a live mapping. Background checks only stage.
use super::*;
use serde_json::json;
use std::time::Duration;
use uuid::Uuid;

pub(super) mod probe;
#[cfg(test)]
mod tests;

const MAX_BYTES: usize = 16 * 1024 * 1024;
const CHANGED: &str = "规则源、版本或运行环境已改变，请刷新后重试";
const CORRUPT: &str = "规则文件校验失败，请重新下载或取消托管";
const VERIFY: &str = "隔离验证未通过，请检查内核和命中、未命中样例";
const FETCH: &str = "无法下载规则集，请检查来源、代理或稍后重试";
fn error(message: &str) -> RouteError {
    RouteError::new(FailureStage::KernelPreflight, message)
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Source {
    tag: String,
    host: String,
    identity: String,
    proxy: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Revision {
    sha256: String,
    bytes: usize,
    hit: String,
    miss: String,
    verified_at: i64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Record {
    source: Source,
    token: String,
    current: Option<Revision>,
    previous: Option<Revision>,
    staged: Option<Revision>,
    automatic: bool,
    checked_at: i64,
    applied_at: Option<i64>,
    next_check: i64,
    failures: u8,
    #[serde(default)]
    last_failure: Option<String>,
    // Never sent over IPC. Only meaningful for the last successfully checked body.
    #[serde(default)]
    etag: Option<String>,
}

#[derive(Deserialize)]
pub struct StageRequest {
    pub source: String,
    pub token: Option<String>,
    pub hit: String,
    pub miss: String,
    pub automatic: bool,
    #[serde(default)]
    pub pause: bool,
}

#[derive(Serialize)]
pub struct ManagedStatus {
    sources: Vec<Source>,
    record: Option<Record>,
    running: bool,
    loaded: bool,
    route: u64,
    tun_busy: bool,
}

fn manifest(paths: &VaultPaths, id: &str) -> PathBuf {
    paths.profile_dir(id).join("managed-rule.json")
}

fn load(paths: &VaultPaths, id: &str) -> RouteResult<Option<Record>> {
    paths.validate_profile(id)?;
    vault::load_json_or_default(&manifest(paths, id))
}

/// Confirmed version for a profile. Do not infer a version from native remote URLs.
pub fn active_digest(paths: &VaultPaths, profile_id: &str) -> RouteResult<Option<String>> {
    let Some(record) = load(paths, profile_id)?.filter(|r| r.current.is_some()) else {
        return Ok(None);
    };
    let expected = mapping(paths, profile_id, &record)?;
    let runtime: Option<Value> =
        vault::load_json_or_default(&paths.profile_runtime_path(profile_id))?;
    if runtime.is_some_and(|doc| !sets(&doc).contains(&expected)) {
        return Err(error(CHANGED));
    }
    Ok(record.current.map(|c| c.sha256))
}

fn revision_path(paths: &VaultPaths, id: &str, sha: &str) -> RouteResult<PathBuf> {
    if sha.len() != 64 || !sha.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(error(CORRUPT));
    }
    Ok(paths.profile_dir(id).join(format!("nr-managed-{sha}.srs")))
}

fn read_verified(path: &Path, rev: &Revision) -> RouteResult<Vec<u8>> {
    let bytes = read_rule(path, rev.bytes)?;
    if digest(&bytes) != rev.sha256 {
        return Err(error(CORRUPT));
    }
    Ok(bytes)
}

pub(super) fn matches_file(path: &Path, expected: &[u8]) -> bool {
    read_rule(path, expected.len()).is_ok_and(|bytes| bytes == expected)
}

fn read_rule(path: &Path, size: usize) -> RouteResult<Vec<u8>> {
    use std::io::Read;
    // Validate the opened descriptor, not a previous pathname lookup. A FIFO
    // must not stall a worker and a concurrent append must not escape the cap.
    let mut options = std::fs::File::options();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(0x00200000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    let file = options.read(true).open(path)
        .map_err(|_| error(CORRUPT))?;
    let metadata = file.metadata().map_err(|_| error(CORRUPT))?;
    if vault::unsafe_link(&metadata) || !metadata.is_file() || metadata.len() != size as u64 || size > MAX_BYTES {
        return Err(error(CORRUPT));
    }
    let mut bytes = Vec::with_capacity(size);
    file.take(size as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| error(CORRUPT))?;
    if bytes.len() != size {
        return Err(error(CORRUPT));
    }
    Ok(bytes)
}

fn source(value: &Value) -> Option<Source> {
    let tag = value["tag"].as_str()?.trim();
    if (tag == singbox_compiler::ads::TAG && value["url"] == singbox_compiler::ads::URL)
        || tag.is_empty()
        || value["tag"] != tag
        || value.get("download_detour").is_some_and(|v| !v.is_string())
        || value
            .pointer("/http_client/detour")
            .is_some_and(|v| !v.is_string())
        || value["type"] != "remote"
        || !matches!(value["format"].as_str(), None | Some("binary"))
    {
        return None;
    }
    let url = url::Url::parse(value["url"].as_str()?).ok()?;
    if url.scheme() != "https"
        || url.password().is_some()
        || !url.username().is_empty()
        || url.fragment().is_some()
        || !url.path().ends_with(".srs")
    {
        return None;
    }
    // A custom client may require headers, certificate pinning, or a named transport.
    // Do not silently drop those restrictions.
    if let Some(client) = value.get("http_client")
        && !client
            .as_object()
            .is_some_and(|o| o.keys().all(|k| k == "detour"))
    {
        return None;
    }
    let proxy = [
        value.get("download_detour"),
        value.pointer("/http_client/detour"),
    ]
    .into_iter()
    .flatten()
    .any(|v| v != "direct" && v != "");
    Some(Source {
        tag: tag.into(),
        host: url.host_str()?.into(),
        identity: digest(value.to_string().as_bytes()),
        proxy,
    })
}

const UNCONFIRMED_PROXY: &str =
    "无法确认规则源要求的代理路径。请检查当前配置与策略组，或保留内核管理。";

/// Reaching a local mixed port does not imply a proxy exit. Only accept a
/// named detour when this profile routes the source to that exact proxy, or
/// to a flat group containing only proxy members. Reject ambiguity and cycles.
fn proxy_path_matches(doc: &Value, entry: &Value, mode: RoutingMode) -> bool {
    if mode == RoutingMode::Direct {
        return false;
    }
    let mut detours = [
        entry.get("download_detour"),
        entry.pointer("/http_client/detour"),
    ]
    .into_iter()
    .flatten()
    .filter_map(Value::as_str)
    .filter(|s| !s.is_empty());
    let Some(tag) = detours.next() else {
        return false;
    };
    if tag == "direct" || detours.any(|other| other != tag) {
        return false;
    }
    let Some(url) = entry["url"].as_str().and_then(|u| url::Url::parse(u).ok()) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let Some(outs) = doc["outbounds"].as_array() else {
        return false;
    };
    let by_tag: HashMap<_, _> = outs
        .iter()
        .filter_map(|v| v["tag"].as_str().map(|k| (k, v)))
        .collect();
    if by_tag.len() != outs.len() {
        return false;
    }
    let Some(outbound) = by_tag.get(tag) else {
        return false;
    };
    let remote = |o: &Value| {
        matches!(
            o["type"].as_str(),
            Some(
                "socks"
                    | "http"
                    | "shadowsocks"
                    | "vmess"
                    | "vless"
                    | "trojan"
                    | "hysteria"
                    | "hysteria2"
                    | "tuic"
                    | "anytls"
                    | "shadowtls"
                    | "naive"
                    | "ssh"
            )
        ) && o["server"].as_str().is_some_and(|s| !s.is_empty())
            && o.get("detour").is_none()
    };
    let proxy_only = remote(outbound)
        || (matches!(outbound["type"].as_str(), Some("selector" | "urltest"))
            && outbound["outbounds"].as_array().is_some_and(|a| {
                !a.is_empty()
                    && a.iter().all(|name| {
                        name.as_str()
                            .and_then(|n| by_tag.get(n))
                            .is_some_and(|o| remote(o))
                    })
            }));
    if !proxy_only {
        return false;
    }
    let input = RuleLabInput {
        target: host.into(),
        port: url.port_or_known_default(),
        network: "tcp".into(),
        process_name: None,
    };
    let trace = singbox_compiler::rule_lab::simulate_rule_lab_in_mode(doc, &[], &input, mode);
    trace.final_outbound == tag && trace.final_outbound != "unknown"
}

fn sets(doc: &Value) -> &[Value] {
    doc.pointer("/route/rule_set")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn sources(doc: &Value) -> Vec<Source> {
    let mut seen = std::collections::HashSet::new();
    let mut unique = std::collections::HashSet::new();
    let mut urls = HashMap::new();
    for item in sets(doc) {
        if let Some(url) = item["url"].as_str() {
            *urls.entry(url).or_insert(0) += 1;
        }
        if let Some(tag) = item["tag"].as_str() {
            if seen.insert(tag) {
                unique.insert(tag);
            } else {
                unique.remove(tag);
            }
        }
    }
    sets(doc)
        .iter()
        .filter(|item| {
            item["url"]
                .as_str()
                .is_some_and(|url| urls.get(url) == Some(&1))
        })
        .filter_map(source)
        .filter(|s| unique.contains(s.tag.as_str()))
        .collect()
}

fn mapping(paths: &VaultPaths, id: &str, record: &Record) -> RouteResult<Value> {
    let rev = record.current.as_ref().ok_or_else(|| error(CHANGED))?;
    let path = revision_path(paths, id, &rev.sha256)?;
    read_verified(&path, rev)?;
    Ok(json!({"type":"local","format":"binary","tag":record.source.tag,"path":path}))
}

pub(super) fn resolve(
    paths: &VaultPaths,
    id: &str,
    mut compiled: CompilationOutput,
    proposed: Option<&Record>,
) -> RouteResult<CompilationOutput> {
    let saved;
    let record = if let Some(r) = proposed {
        Some(r)
    } else {
        saved = load(paths, id)?;
        saved.as_ref()
    };
    let Some(record) = record.filter(|r| r.current.is_some()) else {
        return Ok(compiled);
    };
    let doc = &mut compiled.compiled_json;
    if !source_matches(doc, record) {
        return Err(error(
            "托管规则源已变化，请在分流覆写中取消托管并重新确认来源",
        ));
    }
    let entry = doc
        .pointer_mut("/route/rule_set")
        .and_then(Value::as_array_mut)
        .and_then(|a| a.iter_mut().find(|v| v["tag"] == record.source.tag))
        .ok_or_else(|| error(CHANGED))?;
    *entry = mapping(paths, id, record)?;
    compiled.compiled_pretty = serde_json::to_string_pretty(doc).map_err(|_| error(CORRUPT))?;
    compiled.sha256 = digest(compiled.compiled_pretty.as_bytes());
    Ok(compiled)
}

fn source_matches(doc: &Value, record: &Record) -> bool {
    sources(doc)
        .iter()
        .any(|s| s.identity == record.source.identity && s.tag == record.source.tag)
}

// Path inspection only fingerprints the route and DNS programs. Reuse one
// verified mapping and the same runtime read for both identity and evidence.
pub(super) fn preview_route(
    paths: &VaultPaths,
    id: &str,
    doc: &Value,
    runtime: Option<&Value>,
) -> RouteResult<Option<(Value, String)>> {
    let Some(record) = load(paths, id)?.filter(|r| r.current.is_some()) else {
        if let Some(runtime) = runtime {
            reject_orphan(paths, id, runtime)?;
        }
        return Ok(None);
    };
    let expected = mapping(paths, id, &record)?;
    if !source_matches(doc, &record) || runtime.is_some_and(|r| !sets(r).contains(&expected)) {
        return Err(error(CHANGED));
    }
    let mut route = doc["route"].clone();
    let entry = route["rule_set"]
        .as_array_mut()
        .and_then(|a| a.iter_mut().find(|v| v["tag"] == record.source.tag))
        .ok_or_else(|| error(CHANGED))?;
    *entry = expected;
    Ok(Some((
        route,
        record.current.ok_or_else(|| error(CHANGED))?.sha256,
    )))
}

pub(super) fn verify_rollback(paths: &VaultPaths, id: &str, doc: &Value) -> RouteResult<()> {
    let saved = load(paths, id)?;
    if let Some(r) = saved.as_ref().filter(|r| r.current.is_some()) {
        let expected = mapping(paths, id, r)?;
        if !sets(doc).contains(&expected) {
            return Err(error("回退配置与已确认的规则版本不一致"));
        }
    } else {
        reject_orphan(paths, id, doc)?;
    }
    Ok(())
}

fn reject_orphan(paths: &VaultPaths, id: &str, doc: &Value) -> RouteResult<()> {
    if sets(doc).iter().any(|s| {
        s["path"].as_str().is_some_and(|p| {
            Path::new(p).parent() == Some(paths.profile_dir(id).as_path())
                && Path::new(p)
                    .file_name()
                    .is_some_and(|f| f.to_string_lossy().starts_with("nr-managed-"))
        })
    }) {
        return Err(error("已解除托管，不能使用旧托管配置回退"));
    }
    Ok(())
}

fn selected_kernel(data: &OrchestratorData) -> RouteResult<KernelVersionRecord> {
    data.state
        .kernels
        .iter()
        .find(|k| Some(&k.id) == data.state.active_kernel_id.as_ref())
        .cloned()
        .ok_or_else(|| error("请先安装内核"))
}

fn running(data: &OrchestratorData, id: &str) -> bool {
    data.active_kernel
        .as_ref()
        .is_some_and(|k| k.profile_id == id)
}

// A failed manifest commit must never let a later update garbage-collect a file
// still used by the live process. A controlled restart reconciles the pointer.
fn check_owner(data: &OrchestratorData, id: &str) -> RouteResult<()> {
    if running(data, id) {
        let doc: Option<Value> = vault::load_json_or_default(&data.paths.profile_runtime_path(id))?;
        verify_rollback(&data.paths, id, &doc.ok_or_else(|| error(CHANGED))?)?;
    }
    Ok(())
}

fn loaded(paths: &VaultPaths, id: &str, record: &Record) -> bool {
    let Ok(expected) = mapping(paths, id, record) else {
        return false;
    };
    vault::load_json_or_default::<Value>(&paths.profile_runtime_path(id))
        .is_ok_and(|doc| sets(&doc).contains(&expected))
}

fn clean(paths: &VaultPaths, id: &str, record: Option<&Record>) {
    let Ok(files) = std::fs::read_dir(paths.profile_dir(id)) else {
        return;
    };
    for file in files.flatten() {
        let name = file.file_name();
        let Some(sha) = name
            .to_str()
            .and_then(|s| s.strip_prefix("nr-managed-"))
            .and_then(|s| s.strip_suffix(".srs"))
        else {
            continue;
        };
        if revision_path(paths, id, sha).is_ok()
            && !record.is_some_and(|r| {
                [&r.current, &r.previous, &r.staged]
                    .into_iter()
                    .flatten()
                    .any(|v| v.sha256 == sha)
            })
        {
            let _ = std::fs::remove_file(file.path());
        }
    }
}

async fn download(
    client: reqwest::ClientBuilder,
    url: &str,
    proxy: Option<String>,
    etag: Option<&str>,
) -> RouteResult<Option<(Vec<u8>, Option<String>)>> {
    // Origin consent is exact. Never follow a redirect or fall back to a system proxy.
    let mut client = client
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    if let Some(addr) = proxy {
        client =
            client.proxy(reqwest::Proxy::all(format!("http://{addr}")).map_err(|_| error(FETCH))?);
    }
    let mut request = client.build().map_err(|_| error(FETCH))?.get(url);
    if let Some(tag) = etag {
        request = request.header(reqwest::header::IF_NONE_MATCH, tag);
    }
    let mut response = request.send().await.map_err(|_| error(FETCH))?;
    if response.status() == reqwest::StatusCode::NOT_MODIFIED && etag.is_some() {
        return Ok(None);
    }
    if response.status() != reqwest::StatusCode::OK
        || response
            .content_length()
            .is_some_and(|len| len > MAX_BYTES as u64)
    {
        return Err(error(FETCH));
    }
    let tag = response
        .headers()
        .get(reqwest::header::ETAG)
        .and_then(|v| v.to_str().ok())
        .filter(|s| s.len() <= 512)
        .map(String::from);
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| error(FETCH))? {
        if chunk.len() > MAX_BYTES - bytes.len() {
            return Err(error(FETCH));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Some((bytes, tag)))
}

fn next_check(failures: u8) -> i64 {
    let delay = match failures {
        0 => 86400 + (Uuid::new_v4().as_u128() % 300) as i64,
        1 => 300,
        2 => 900,
        3 => 1800,
        _ => 3600,
    };
    Utc::now().timestamp() + delay
}

fn check_token(current: Option<&Record>, token: Option<&str>) -> RouteResult<()> {
    if current.map(|r| r.token.as_str()) != token {
        return Err(error(CHANGED));
    }
    Ok(())
}

impl Orchestrator {
    pub async fn managed_rule_status(&self, id: &str) -> RouteResult<ManagedStatus> {
        let compiled = self.preview_compile_cached(id).await?;
        let (paths, running, ready, route, tun_busy) = {
            let data = self.data.read().await;
            data.profile(id)?;
            (
                data.paths.clone(),
                running(&data, id),
                data.snapshot.kernel_ready,
                data.eval_route,
                !matches!(data.snapshot.tun, TunState::Disabled),
            )
        };
        let id = id.to_owned();
        let status = tokio::task::spawn_blocking(move || {
            let mut record = load(&paths, &id)?;
            if let Some(r) = &mut record {
                r.etag = None;
                r.last_failure = r.last_failure.take().filter(|reason|
                    matches!(reason.as_str(), CHANGED | UNCONFIRMED_PROXY | VERIFY | FETCH));
            }
            Ok::<_, RouteError>(ManagedStatus {
                sources: sources(&compiled.output().compiled_json),
                running,
                loaded: running && ready && record.as_ref().is_some_and(|r| loaded(&paths, &id, r)),
                record,
                route,
                tun_busy,
            })
        })
        .await
        .map_err(|_| error(CHANGED))??;
        if self.data.read().await.eval_route != route {
            return Err(error(CHANGED));
        }
        Ok(status)
    }

    pub async fn stage_managed_rule(&self, id: &str, request: StageRequest) -> RouteResult<()> {
        let client = reqwest::Client::builder().timeout(Duration::from_secs(20));
        self.stage_with_client(id, request, client).await
    }

    async fn stage_with_client(
        &self,
        id: &str,
        request: StageRequest,
        client: reqwest::ClientBuilder,
    ) -> RouteResult<()> {
        if request.pause {
            let _op = self.op_lock.lock().await;
            let data = self.data.read().await;
            data.profile(id)?;
            let mut record = load(&data.paths, id)?.ok_or_else(|| error(CHANGED))?;
            check_token(Some(&record), request.token.as_deref())?;
            record.automatic = false;
            record.token = Uuid::new_v4().to_string();
            return vault::save_json_atomic(&manifest(&data.paths, id), &record);
        }
        let _check = self
            .rule_check
            .try_lock()
            .map_err(|_| error("正在检查规则集，请稍后重试"))?;
        let compiled = self.preview_compile_cached(id).await?;
        let selected = sources(&compiled.output().compiled_json)
            .into_iter()
            .find(|s| s.identity == request.source)
            .ok_or_else(|| error(CHANGED))?;
        let entry = sets(&compiled.output().compiled_json)
            .iter()
            .find(|v| v["tag"] == selected.tag)
            .ok_or_else(|| error(CHANGED))?;
        let url = entry["url"].as_str().ok_or_else(|| error(CHANGED))?;
        let (paths, kernel, route, old, proxy, mode, runtime) = {
            let data = self.data.read().await;
            data.profile(id)?;
            let old = load(&data.paths, id)?;
            check_token(old.as_ref(), request.token.as_deref())?;
            if old
                .as_ref()
                .is_some_and(|r| r.source.identity != selected.identity)
            {
                return Err(error(CHANGED));
            }
            (
                data.paths.clone(),
                selected_kernel(&data)?,
                data.eval_route,
                old,
                data.subscription_proxy(selected.proxy),
                data.snapshot.routing_mode,
                data.active_kernel
                    .as_ref()
                    .filter(|k| k.profile_id == id)
                    .map(|k| k.config_path.clone()),
            )
        };
        let cache = old
            .as_ref()
            .and_then(|r| r.staged.as_ref().or(r.current.as_ref()));
        let etag = old.as_ref().and_then(|r| r.etag.as_deref()).filter(|_| {
            cache.is_some_and(|v| {
                v.hit == request.hit
                    && v.miss == request.miss
                    && revision_path(&paths, id, &v.sha256)
                        .and_then(|p| read_verified(&p, v))
                        .is_ok()
            })
        });
        let result = async {
            let proxy = proxy?;
            if selected.proxy {
                let path = runtime.ok_or_else(|| error(UNCONFIRMED_PROXY))?;
                let bytes = tokio::fs::read(path)
                    .await
                    .map_err(|_| error(UNCONFIRMED_PROXY))?;
                let doc: Value =
                    serde_json::from_slice(&bytes).map_err(|_| error(UNCONFIRMED_PROXY))?;
                if !proxy_path_matches(&doc, entry, mode)
                    || self.data.read().await.eval_route != route
                {
                    return Err(error(UNCONFIRMED_PROXY));
                }
            }
            let Some((bytes, etag)) = download(client, url, proxy, etag).await? else {
                return Ok(None);
            };
            probe::verify(&kernel, &bytes, &request.hit, &request.miss).await?;
            Ok(Some((bytes, etag)))
        }
        .await;
        let _op = self.op_lock.lock().await;
        let now = self.preview_compile_cached(id).await?;
        let data = self.data.read().await;
        check_token(load(&paths, id)?.as_ref(), request.token.as_deref())?;
        check_owner(&data, id)?;
        if data.eval_route != route
            || selected_kernel(&data)?.sha256 != kernel.sha256
            || !sources(&now.output().compiled_json)
                .iter()
                .any(|s| s.identity == request.source)
        {
            return Err(error(CHANGED));
        }
        let mut record = old.unwrap_or(Record {
            source: selected,
            token: String::new(),
            current: None,
            previous: None,
            staged: None,
            checked_at: 0,
            applied_at: None,
            automatic: false,
            next_check: 0,
            failures: 0,
            last_failure: None,
            etag: None,
        });
        record.checked_at = Utc::now().timestamp();
        match result {
            Err(e) => {
                if request.token.is_some() {
                    record.failures = record.failures.saturating_add(1);
                    record.last_failure = Some(match e.message.as_str() {
                        UNCONFIRMED_PROXY => UNCONFIRMED_PROXY,
                        VERIFY => VERIFY,
                        _ => FETCH,
                    }.into());
                    record.next_check = next_check(record.failures);
                    vault::save_json_atomic(&manifest(&paths, id), &record)?;
                }
                return Err(e);
            }
            Ok(Some((bytes, etag))) => {
                let rev = Revision {
                    sha256: digest(&bytes),
                    bytes: bytes.len(),
                    hit: request.hit,
                    miss: request.miss,
                    verified_at: record.checked_at,
                };
                let path = revision_path(&paths, id, &rev.sha256)?;
                if record
                    .current
                    .as_ref()
                    .is_some_and(|v| v.sha256 == rev.sha256)
                {
                    // Never touch a live file, even if the source sent the same bytes.
                    read_verified(&path, &rev)?;
                    record.current = Some(rev);
                    record.staged = None;
                } else {
                    vault::write_bytes_atomic(&path, &bytes)?;
                    record.staged = Some(rev);
                }
                record.etag = etag;
            }
            Ok(None) => {}
        }
        record.token = Uuid::new_v4().to_string();
        record.automatic = request.automatic;
        record.next_check = next_check(0);
        record.failures = 0;
        record.last_failure = None;
        vault::save_json_atomic(&manifest(&paths, id), &record)?;
        clean(&paths, id, Some(&record));
        Ok(())
    }

    pub async fn check_managed_rule_updates(&self) {
        let job = {
            let data = self.data.read().await;
            data.state.profiles.iter().find_map(|p| {
                let r = load(&data.paths, &p.id).ok()??;
                if !r.automatic
                    || r.current.is_none()
                    || r.staged.is_some()
                    || r.next_check > Utc::now().timestamp()
                {
                    return None;
                }
                let current = r.current?;
                Some((
                    p.id.clone(),
                    StageRequest {
                        source: r.source.identity,
                        token: Some(r.token),
                        hit: current.hit,
                        miss: current.miss,
                        automatic: true,
                        pause: false,
                    },
                ))
            })
        };
        if let Some((id, request)) = job {
            let token = request.token.clone();
            if self.stage_managed_rule(&id, request).await.is_err() {
                // A vanished source or a missing binary can fail before downloading.
                // Back off that profile too, so later jobs are not starved.
                let _op = self.op_lock.lock().await;
                let data = self.data.read().await;
                let now = Utc::now().timestamp();
                if let Ok(Some(mut record)) = load(&data.paths, &id)
                    && token.as_ref() == Some(&record.token)
                    && record.next_check <= now
                {
                    record.checked_at = now;
                    record.last_failure = Some(CHANGED.into());
                    record.failures = record.failures.saturating_add(1);
                    record.next_check = next_check(record.failures);
                    let _ = vault::save_json_atomic(&manifest(&data.paths, &id), &record);
                }
            }
        }
    }

    pub async fn apply_managed_rule(
        &self,
        id: &str,
        token: &str,
        rollback: bool,
        route: u64,
    ) -> RouteResult<()> {
        let _check = self
            .rule_check
            .try_lock()
            .map_err(|_| error("正在检查规则集，请稍后重试"))?;
        let (paths, kernel, mut proposed) = {
            let data = self.data.read().await;
            data.profile(id)?;
            let record = load(&data.paths, id)?.ok_or_else(|| error(CHANGED))?;
            check_token(Some(&record), Some(token))?;
            (data.paths.clone(), selected_kernel(&data)?, record)
        };
        let next = if rollback {
            proposed.previous.take()
        } else {
            proposed.staged.take()
        }
        .ok_or_else(|| error(CHANGED))?;
        let path = revision_path(&paths, id, &next.sha256)?;
        let bytes = read_verified(&path, &next)?;
        probe::verify(&kernel, &bytes, &next.hit, &next.miss).await?;
        proposed.previous = proposed.current.replace(next);
        proposed.token = Uuid::new_v4().to_string();
        proposed.applied_at = Some(Utc::now().timestamp());
        if rollback {
            proposed.etag = None;
            proposed.automatic = false;
        }
        let _op = self.op_lock.lock().await;
        let compiled = self.preview_compile_cached(id).await?;
        resolve(&paths, id, compiled.output().clone(), Some(&proposed))?;
        let reload = {
            let data = self.data.read().await;
            check_token(load(&paths, id)?.as_ref(), Some(token))?;
            check_owner(&data, id)?;
            if route != data.eval_route || selected_kernel(&data)?.sha256 != kernel.sha256 {
                return Err(error(CHANGED));
            }
            if !matches!(data.snapshot.tun, TunState::Disabled) {
                return Err(error("请先关闭 TUN 并确认已清理"));
            }
            running(&data, id)
        };
        // The manifest is the commit point. If the app dies earlier, the next startup
        // still resolves the old version. A stale LKG is never allowed to silently win.
        let pending = vault::stage_json(
            &paths.profile_dir(id),
            &serde_json::to_vec(&proposed).map_err(|_| error(CORRUPT))?,
        )?;
        if reload {
            let result = self.start_with_rules_locked(id, Some(&proposed)).await;
            let mut data = self.data.write().await;
            self.invalidate_eval_network(&mut data);
            let ready = running(&data, id) && data.snapshot.kernel_ready;
            drop(data);
            if !ready || !loaded(&paths, id, &proposed) {
                result?;
                return Err(error("无法确认运行版本，请停止内核后重试"));
            }
            // A post-launch LKG or system proxy error can leave the new process alive.
            // Persist its actual mapping, but still surface that error to the caller.
            vault::commit_file(pending, &manifest(&paths, id))?;
            result?;
        } else {
            vault::commit_file(pending, &manifest(&paths, id))?;
        }
        clean(&paths, id, Some(&proposed));
        Ok(())
    }

    pub async fn remove_managed_rule(&self, id: &str, token: &str) -> RouteResult<()> {
        let _op = self.op_lock.lock().await;
        let data = self.data.read().await;
        data.profile(id)?;
        let r = load(&data.paths, id)?.ok_or_else(|| error(CHANGED))?;
        check_token(Some(&r), Some(token))?;
        check_owner(&data, id)?;
        if r.current.is_some()
            && (running(&data, id) || !matches!(data.snapshot.tun, TunState::Disabled))
        {
            return Err(error("请先停止当前配置和 TUN，再取消托管"));
        }
        vault::save_json_atomic(&manifest(&data.paths, id), &Value::Null)?;
        clean(&data.paths, id, None);
        Ok(())
    }
}
