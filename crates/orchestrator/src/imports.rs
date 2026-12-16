//! An import preview is a single-use capability. The renderer never receives
//! the downloaded text, the full source, or a backend-generated credential.
use super::*;
use singbox_compiler::source;
use std::time::{Duration, Instant};

pub(super) fn invalid(msg: impl Into<String>) -> RouteError {
    RouteError::new(FailureStage::ParseSource, msg)
}

#[derive(Serialize)]
pub struct Preview {
    pub token: Option<String>,
    pub origin: Option<String>,
    pub wrapped: bool,
    pub credentialed: bool,
    pub nodes: usize,
    pub blocked: usize,
    pub unsupported: usize,
    pub issues: Vec<String>,
    pub format: Option<SourceKind>,
}
pub(super) struct Pending {
    token: String,
    until: Instant,
    source: Option<String>,
    body: String,
    via: bool,
    userinfo: Option<core_model::SubscriptionUserInfo>,
    blocked: bool,
    skip: bool,
}

pub(super) fn clean(raw: String, kind: SourceKind, skip: bool) -> RouteResult<String> {
    if kind != SourceKind::UriList || !skip {
        return Ok(raw);
    }
    let review = singbox_compiler::uri_parser::review_uri_list(&raw)?;
    if review.blocked != 0 {
        return Err(invalid(review.issues.join(" · ")));
    }
    Ok(review.clean)
}

impl Orchestrator {
    // Audit legacy files once per loaded version, without fetching, changing
    // source text, running user scripts or opening every Keychain entry.
    pub(super) async fn audit_legacy_sources(&self) {
        let (paths, legacy) = {
            let g = self.data.read().await;
            let pending: Vec<_> = g
                .state
                .profiles
                .iter()
                .filter(|p| !p.source_checked)
                .map(|p| (p.id.clone(), p.source_kind, p.last_updated_at))
                .collect();
            if pending.is_empty() {
                return;
            }
            (g.paths.clone(), pending)
        };
        let Ok(results) = tokio::task::spawn_blocking(move || {
            legacy
                .into_iter()
                .map(|(id, kind, version)| {
                    let check = || {
                        paths.validate_profile(&id)?;
                        let raw = std::fs::read_to_string(paths.profile_raw_path(&id))
                            .map_err(|_| invalid("Missing profile source"))?;
                        match kind {
                            SourceKind::UriList => {
                                singbox_compiler::uri_parser::review_uri_list(&raw).and_then(
                                    |r| {
                                        if r.blocked + r.unsupported > 0 {
                                            Err(invalid(r.issues.join(" · ")))
                                        } else {
                                            Ok(())
                                        }
                                    },
                                )?;
                            }
                            SourceKind::ClashYaml => {
                                source::check_size(&raw)?;
                                singbox_compiler::clash_translator::translate_clash_yaml(&raw)?;
                            }
                            SourceKind::SingBoxJson => {}
                        }
                        Ok::<(), RouteError>(())
                    };
                    let notice = check().err().map(|e| e.message);
                    (id, (version, notice))
                })
                .collect::<HashMap<_, _>>()
        })
        .await
        else {
            return;
        };
        let _op = self.op_lock.lock().await;
        let mut g = self.data.write().await;
        for p in &mut g.state.profiles {
            if !p.source_checked
                && let Some((version, notice)) = results.get(&p.id)
                && p.last_updated_at == *version
            {
                p.migration_notice = notice.clone();
                p.source_checked = true;
            }
        }
    }

    pub async fn preview_import(
        &self,
        input: String,
        via: bool,
        fetch: bool,
    ) -> RouteResult<Preview> {
        if input.len() > source::MAX_INPUT {
            return Err(invalid("Input exceeds 16 MiB"));
        }
        let input = input.trim().trim_start_matches('\u{feff}');
        let wrapped = source::is_wrapped(input);
        let remote = wrapped
            || (!input.contains(['\r', '\n'])
                && input.get(..8.min(input.len())).is_some_and(|s| {
                    let s = s.to_ascii_lowercase();
                    s.starts_with("http://") || s.starts_with("https://")
                }));
        let source = remote.then(|| subscription::normalize(input)).transpose()?;
        let credentialed = remote
            && !wrapped
            && url::Url::parse(input)
                .is_ok_and(|u| !u.username().is_empty() || u.password().is_some());
        let mut preview = Preview {
            token: None,
            origin: source.as_deref().map(subscription::mask_url),
            wrapped,
            credentialed,
            nodes: 0,
            blocked: 0,
            unsupported: 0,
            issues: vec![],
            format: None,
        };
        let (raw, userinfo) = if let Some(link) = source.as_deref() {
            if !fetch {
                return Ok(preview);
            }
            let proxy = self.data.read().await.subscription_proxy(via)?;
            let response = subscription::fetch_profile(link, proxy.as_deref()).await?;
            (response.body, response.userinfo)
        } else {
            (input.to_owned(), None)
        };
        let (preview, candidate) = tokio::task::spawn_blocking(move || {
            let kind = singbox_compiler::detect_source_kind(&raw)?;
            if wrapped && kind != SourceKind::UriList {
                return Err(invalid(
                    "Use standard profile import for Clash YAML or sing-box JSON",
                ));
            }
            preview.format = Some(kind);
            let body = if kind == SourceKind::UriList {
                let r = singbox_compiler::uri_parser::review_uri_list(&raw)?;
                preview.blocked = r.blocked;
                preview.unsupported = r.unsupported;
                preview.issues = r.issues;
                preview.issues.extend(r.warnings);
                preview.nodes = r.clean.lines().count();
                r.clean
            } else {
                let out = singbox_compiler::compile_profile(
                    "preview",
                    &raw,
                    kind,
                    &[],
                    &AppSettings::default(),
                    None,
                    None,
                )?;
                preview.nodes = source::proxy_count(&out.compiled_json);
                preview.issues.extend(
                    out.warnings
                        .into_iter()
                        .filter(|w| w.starts_with("Proxy ") || w.starts_with("Rule ")),
                );
                raw
            };
            if preview.nodes == 0 {
                return Err(invalid("No valid proxy nodes"));
            }
            preview.issues.truncate(source::MAX_ISSUES);
            let token = uuid::Uuid::new_v4().to_string();
            preview.token = Some(token.clone());
            let pending = Pending {
                token,
                until: Instant::now() + Duration::from_secs(300),
                source,
                body,
                via,
                userinfo,
                blocked: preview.blocked != 0,
                skip: preview.unsupported != 0,
            };
            Ok((preview, pending))
        })
        .await
        .map_err(|_| invalid("Import preview failed"))??;
        let expires = candidate.until;
        *self.imports.lock().await = Some(candidate);
        let slot = Arc::downgrade(&self.imports);
        tokio::spawn(async move {
            tokio::time::sleep_until(expires.into()).await;
            if let Some(slot) = slot.upgrade() {
                slot.lock().await.take_if(|p| p.until <= Instant::now());
            }
        });
        Ok(preview)
    }

    pub async fn discard_import(&self, token: &str) {
        let mut slot = self.imports.lock().await;
        if slot.as_ref().is_some_and(|p| p.token == token) {
            slot.take();
        }
    }

    pub async fn save_import(
        &self,
        token: &str,
        name: String,
        local: bool,
        accept_skip: bool,
    ) -> RouteResult<ProfileMeta> {
        let p = self
            .imports
            .lock()
            .await
            .take_if(|p| p.token == token)
            .ok_or_else(|| invalid("Preview changed. Preview again."))?;
        if p.until <= Instant::now()
            || ((p.blocked || p.skip) && !accept_skip)
            || (p.blocked && !local)
        {
            return Err(invalid(
                "Preview expired or selection requires explicit confirmation",
            ));
        }
        let url = if local { None } else { p.source };
        let label = if name.trim().is_empty() {
            url.as_deref()
                .map(subscription::mask_url)
                .unwrap_or_else(|| "Local Profile".into())
        } else {
            name.trim().to_owned()
        };
        if label.contains("://")
            && url
                .as_deref()
                .is_none_or(|s| label != subscription::mask_url(s))
        {
            return Err(invalid("Use a name without links"));
        }
        let pref = url.as_ref().map(|_| p.via);
        self.import_profile(
            label,
            p.body,
            url,
            if local { None } else { p.userinfo },
            pref,
            p.skip && !local,
        )
        .await
    }
}
