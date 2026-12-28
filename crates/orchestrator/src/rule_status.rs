//! Join a live controller snapshot only to the same profile, session and rule URL.
use super::*;
use core_model::RuleUpdate;

fn controller(data: &OrchestratorData, profile: &str) -> Option<ClashApiClient> {
    match &data.snapshot.tun {
        TunState::Active {
            profile_id: Some(id),
            ..
        } if id == profile && data.snapshot.tun_proxy_ready && !data.exit.tun_unverified => {
            data.exit.tun_client.clone()
        }
        TunState::Disabled if data.snapshot.kernel_ready => data
            .active_kernel
            .as_ref()
            .filter(|k| k.profile_id == profile)
            .map(|k| k.api_client.clone()),
        _ => None,
    }
}

fn merge(doc: &Value, live: Vec<RuleUpdate>) -> Vec<RuleSetStatus> {
    let mut rows = singbox_compiler::diff_and_guard::inspect_rule_sets(doc);
    let mut updates: HashMap<_, _> = live
        .into_iter()
        .map(|mut r| (std::mem::take(&mut r.id), r))
        .collect();
    let Some(sets) = doc.pointer("/route/rule_set").and_then(Value::as_array) else {
        return rows;
    };
    for (row, set) in rows
        .iter_mut()
        .zip(sets.iter().filter(|item| item["tag"].is_string()))
    {
        let Some(url) = row.url.take() else { continue };
        // Never send tokens, paths or userinfo in a rule status.
        row.url = url::Url::parse(&url)
            .ok()
            .filter(|u| matches!(u.scheme(), "http" | "https"))
            .map(|u| u.origin().ascii_serialization());
        if row.source_type != "remote" {
            continue;
        }
        row.bundled = rule_seeds::available(set);
        let expanded = url.replace("{tag}", &row.tag);
        let id = hex::encode(Sha256::digest(format!("{}\0{}", row.tag, expanded)));
        if let Some(mut state) = updates.remove(&id) {
            if !matches!(
                state.source.as_str(),
                "initial" | "cache" | "remote" | "previous"
            ) {
                continue;
            }
            if !matches!(
                state.failure.as_str(),
                "" | "storage" | "timeout" | "certificate" | "network" | "invalid" | "too_large"
            ) && !state
                .failure
                .strip_prefix("http_")
                .is_some_and(|v| v.len() == 3 && v.bytes().all(|b| b.is_ascii_digit()))
            {
                state.failure = "network".into();
            }
            row.cached_size_bytes = Some(state.size);
            row.runtime = Some(state);
        }
    }
    rows
}

impl Orchestrator {
    pub async fn inspect_rule_sets(&self, profile_id: &str) -> RouteResult<Vec<RuleSetStatus>> {
        let compiled = self.preview_compile_cached(profile_id).await?;
        let (epoch, client) = {
            let data = self.data.read().await;
            (data.eval_route, controller(&data, profile_id))
        };
        let mut live = Vec::new();
        if let Some(api) = client {
            let result =
                tokio::time::timeout(std::time::Duration::from_secs(2), api.rule_updates()).await;
            let data = self.data.read().await;
            if data.eval_route == epoch
                && controller(&data, profile_id)
                    .is_some_and(|c| c.controller_id() == api.controller_id())
            {
                live = result.ok().flatten().unwrap_or_default();
            }
        }
        Ok(merge(&compiled.output().compiled_json, live))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn source_change_and_private_values_never_cross_ipc() {
        let url = "https://user:fixture@example.org/a.srs?token=private";
        let mut doc = json!({"route":{"rule_set":[{"type":"remote","tag":"t","url":url}]}});
        let state:RuleUpdate=serde_json::from_value(json!({"id":hex::encode(Sha256::digest(format!("t\0{url}"))),"source":"cache","size":16,"updated":7,"next":15,"failure":url})).unwrap();
        let rows = merge(&doc, vec![state.clone()]);
        assert_eq!(rows[0].runtime.as_ref().unwrap().failure, "network");
        assert_eq!(rows[0].url.as_deref(), Some("https://example.org"));
        assert!(!serde_json::to_string(&rows).unwrap().contains("private"));
        doc["route"]["rule_set"][0]["url"] = json!("https://example.org/other.srs");
        assert!(merge(&doc, vec![state])[0].runtime.is_none());
    }
}
