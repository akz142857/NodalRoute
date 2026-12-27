//! Ephemeral, route-local performance measurements. No endpoint names, exit
//! addresses or new per-request records go into the persisted history.
use super::*;
use core_model::probe::{EndpointTrend, NodeComparison, ServiceTrend};

const LIMIT: usize = 12;
const HORIZON: chrono::Duration = chrono::Duration::minutes(30);

#[derive(Default)]
pub(crate) struct Window(Vec<Round>);

struct Round {
    service: String,
    at: DateTime<Utc>,
    scope: String,
    readings: Vec<Reading>,
}

struct Reading {
    responded: bool,
    latency_ms: Option<u64>,
    challenged: bool,
}

fn percentile(values: &[u64], p: usize) -> Option<u64> {
    values
        .get((values.len() * p).div_ceil(100).checked_sub(1)?)
        .copied()
}

impl Window {
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }

    pub(super) fn record(
        &mut self,
        report: &AiReadinessReport,
        path: Option<&GuardPath>,
        samples: &[ServiceSample],
        history: &[EvalHistoryPoint],
        now: DateTime<Utc>,
    ) -> Vec<ServiceTrend> {
        self.0.retain(|r| {
            r.at <= now && now - r.at <= HORIZON && samples.iter().any(|s| s.service == r.service)
        });
        let mut trends = Vec::new();
        for svc in &report.services {
            let Some(sample) = samples.iter().find(|s| s.service == svc.id) else {
                continue;
            };
            let node = path.filter(|_| sample.verified);
            let measured = svc.measured_exit();
            // Without a proven route or trace, don't merge unrelated exits.
            if measured.is_none() && node.is_none() {
                self.0.retain(|r| r.service != svc.id);
                continue;
            }
            let scope = digest((
                &svc.id,
                report.via_proxy,
                measured,
                node.map(|p| p.node_key(&p.current)),
                svc.endpoints
                    .iter()
                    .map(|e| (&e.host, &e.name))
                    .collect::<Vec<_>>(),
            ));
            // Returning to A after A -> B must not count as two consecutive hits.
            self.0.retain(|r| r.service != svc.id || r.scope == scope);
            let readings = svc
                .endpoints
                .iter()
                .map(|ep| {
                    let responded = ep.reachable && ep.status_code.is_some();
                    Reading {
                        responded,
                        latency_ms: ep.latency_ms.filter(|_| responded),
                        challenged: responded && ep.cf_mitigated.is_some(),
                    }
                })
                .collect();
            self.0.push(Round {
                service: svc.id.clone(),
                at: now,
                scope: scope.clone(),
                readings,
            });
            let recent: Vec<_> = self
                .0
                .iter()
                .rev()
                .filter(|r| r.scope == scope)
                .take(LIMIT)
                .collect();
            let endpoints = (0..svc.endpoints.len())
                .map(|i| {
                    let mut times: Vec<u64> = recent
                        .iter()
                        .filter_map(|r| r.readings[i].latency_ms)
                        .collect();
                    times.sort_unstable();
                    EndpointTrend {
                        responses: recent.iter().filter(|r| r.readings[i].responded).count(),
                        challenges: recent.iter().filter(|r| r.readings[i].challenged).count(),
                        p50_ms: percentile(&times, 50),
                        p95_ms: percentile(&times, 95),
                    }
                })
                .collect();
            let comparison = node.and_then(|p| comparison(p, sample, history, now));
            trends.push(ServiceTrend {
                service: svc.id.clone(),
                samples: recent.len(),
                endpoints,
                comparison,
            });
        }
        let keep = LIMIT * report.services.len();
        self.0.drain(..self.0.len().saturating_sub(keep));
        trends
    }
}

// This is a comparison only. Never set GuardAdvice.candidate, which is
// reserved for the separately verified transport failure protocol.
fn comparison(
    path: &GuardPath,
    current: &ServiceSample,
    history: &[EvalHistoryPoint],
    now: DateTime<Utc>,
) -> Option<NodeComparison> {
    if !current.verified || (current.phase != "challenge" && current.p95_ms? <= 900) {
        return None;
    }
    let mut by_key: HashMap<&str, Vec<(DateTime<Utc>, &ServiceSample)>> = HashMap::new();
    for point in history {
        let Some(key) = point.node_key.as_deref() else {
            continue;
        };
        let Ok(at) = point.timestamp.parse::<DateTime<Utc>>() else {
            continue;
        };
        if at > now || now - at > HORIZON {
            continue;
        }
        if let Some(s) = point
            .samples
            .iter()
            .find(|s| s.verified && s.service == current.service)
        {
            by_key.entry(key).or_default().push((at, s));
        }
    }
    if !by_key.values().any(|v| v.len() >= 3) {
        return None;
    }
    path.members
        .iter()
        .filter(|name| *name != &path.current)
        .filter_map(|name| {
            let observations = by_key.get(path.node_key(name).as_str())?;
            if observations.len() < 3
                || now - observations.last()?.0 > chrono::Duration::minutes(10)
                || observations.windows(2).any(|w| w[0].0 >= w[1].0)
                || observations.iter().any(|(_, s)| {
                    s.total == 0
                        || s.total != current.total
                        || s.reachable != s.total
                        || !matches!(s.phase.as_str(), "http" | "auth")
                        || s.p95_ms.is_none()
                })
            {
                return None;
            }
            let worst = observations.iter().filter_map(|(_, s)| s.p95_ms).max()?;
            if worst.saturating_add(100) > current.p95_ms? {
                return None;
            }
            Some(NodeComparison {
                node: name.clone(),
                samples: observations.len(),
                p95_ms: worst,
            })
        })
        .min_by_key(|item| item.p95_ms)
}
