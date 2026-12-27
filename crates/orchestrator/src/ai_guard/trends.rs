//! Ephemeral, route-local performance measurements. No endpoint names, exit
//! addresses or new per-request records go into the persisted history.
use std::collections::{BTreeMap, HashMap, VecDeque};

use super::*;
use core_model::probe::{EndpointTrend, NodeComparison, ServiceTrend};

const LIMIT: usize = 12;
const HORIZON: chrono::Duration = chrono::Duration::minutes(30);

#[derive(Default)]
pub(crate) struct Window(HashMap<String, ServiceWindow>);

#[derive(PartialEq, Eq)]
struct ScopeKey {
    via_proxy: bool,
    measured: Option<String>,
    node_key: Option<String>,
    endpoints: Vec<(String, String)>,
}

struct ServiceWindow {
    scope: ScopeKey,
    rounds: VecDeque<Round>,
}

struct Round {
    at: DateTime<Utc>,
    readings: Vec<Reading>,
}

struct Reading {
    responded: bool,
    latency_ms: Option<u64>,
    challenged: bool,
}

#[derive(PartialEq, Eq)]
struct HistObs {
    healthy: bool,
    p95_ms: Option<u64>,
    total: usize,
}

type NodeSeries = BTreeMap<DateTime<Utc>, HistObs>;
type ComparisonIndex<'a> = HashMap<(&'a str, &'a str), NodeSeries>;

fn percentile(values: &[u64], p: usize) -> Option<u64> {
    values
        .get((values.len() * p).div_ceil(100).checked_sub(1)?)
        .copied()
}

fn build_comparison_index(
    history: &[EvalHistoryPoint],
    now: DateTime<Utc>,
) -> ComparisonIndex<'_> {
    let mut index: ComparisonIndex<'_> = HashMap::new();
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
        for s in &point.samples {
            if !s.verified {
                continue;
            }
            let obs = HistObs {
                healthy: s.total > 0
                    && s.reachable == s.total
                    && matches!(s.phase.as_str(), "http" | "auth")
                    && s.p95_ms.is_some(),
                p95_ms: s.p95_ms,
                total: s.total,
            };
            // Consistent with I17: order-independent by timestamp; conflicting
            // observations at the exact same instant disqualify the node.
            index
                .entry((s.service.as_str(), key))
                .or_default()
                .entry(at)
                .and_modify(|prev| {
                    if *prev != obs {
                        prev.healthy = false;
                    }
                })
                .or_insert(obs);
        }
    }
    index
}

fn needs_comparison(sample: &ServiceSample) -> bool {
    sample.verified
        && (sample.phase == "challenge" || sample.p95_ms.is_some_and(|ms| ms > 900))
        && sample.p95_ms.is_some()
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
        self.0.retain(|service, sw| {
            if !samples.iter().any(|s| s.service == *service) {
                return false;
            }
            sw.rounds.retain(|r| r.at <= now && now - r.at <= HORIZON);
            !sw.rounds.is_empty()
        });

        let mut cmp_index: Option<ComparisonIndex<'_>> = None;
        let mut trends = Vec::with_capacity(report.services.len());
        let mut times = Vec::with_capacity(LIMIT);

        for svc in &report.services {
            let Some(sample) = samples.iter().find(|s| s.service == svc.id) else {
                continue;
            };
            let node = path.filter(|_| sample.verified);
            let measured = svc.measured_exit();
            // Without a proven route or trace, don't merge unrelated exits.
            if measured.is_none() && node.is_none() {
                self.0.remove(&svc.id);
                continue;
            }
            let scope = ScopeKey {
                via_proxy: report.via_proxy,
                measured: measured.map(str::to_owned),
                node_key: node.map(|p| p.node_key(&p.current)),
                endpoints: svc
                    .endpoints
                    .iter()
                    .map(|e| (e.host.clone(), e.name.clone()))
                    .collect(),
            };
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

            // Per-service cap (I98): returning to A after A -> B clears stale
            // rounds for this service without ever evicting another service.
            let entry = self
                .0
                .entry(svc.id.clone())
                .and_modify(|sw| {
                    if sw.scope != scope {
                        sw.scope = ScopeKey {
                            via_proxy: scope.via_proxy,
                            measured: scope.measured.clone(),
                            node_key: scope.node_key.clone(),
                            endpoints: scope.endpoints.clone(),
                        };
                        sw.rounds.clear();
                    }
                })
                .or_insert_with(|| ServiceWindow {
                    scope,
                    rounds: VecDeque::with_capacity(LIMIT),
                });
            if entry.rounds.len() == LIMIT {
                entry.rounds.pop_front();
            }
            entry.rounds.push_back(Round { at: now, readings });

            let rounds = &entry.rounds;
            let endpoints = (0..svc.endpoints.len())
                .map(|i| {
                    times.clear();
                    let mut responses = 0usize;
                    let mut challenges = 0usize;
                    for r in rounds {
                        let reading = &r.readings[i];
                        if reading.responded {
                            responses += 1;
                            if reading.challenged {
                                challenges += 1;
                            }
                            if let Some(ms) = reading.latency_ms {
                                times.push(ms);
                            }
                        }
                    }
                    times.sort_unstable();
                    EndpointTrend {
                        responses,
                        challenges,
                        p50_ms: percentile(&times, 50),
                        p95_ms: percentile(&times, 95),
                    }
                })
                .collect();

            let comparison = node
                .filter(|_| history.len() >= 3 && needs_comparison(sample))
                .and_then(|p| {
                    let idx = cmp_index
                        .get_or_insert_with(|| build_comparison_index(history, now));
                    comparison(p, sample, idx, now)
                });
            trends.push(ServiceTrend {
                service: svc.id.clone(),
                samples: rounds.len(),
                endpoints,
                comparison,
            });
        }
        trends
    }
}

// This is a comparison only. Never set GuardAdvice.candidate, which is
// reserved for the separately verified transport failure protocol.
fn comparison(
    path: &GuardPath,
    current: &ServiceSample,
    index: &ComparisonIndex<'_>,
    now: DateTime<Utc>,
) -> Option<NodeComparison> {
    let current_p95 = current.p95_ms?;
    if !needs_comparison(current) {
        return None;
    }
    let has_enough = index
        .iter()
        .any(|((svc, _), series)| *svc == current.service && series.len() >= 3);
    if !has_enough {
        return None;
    }
    path.members
        .iter()
        .filter(|name| *name != &path.current)
        .filter_map(|name| {
            let key = path.node_key(name);
            let observations = index.get(&(current.service.as_str(), key.as_str()))?;
            let (&latest_at, _) = observations.last_key_value()?;
            if observations.len() < 3
                || now - latest_at > chrono::Duration::minutes(10)
                || observations
                    .values()
                    .any(|obs| !obs.healthy || obs.total != current.total)
            {
                return None;
            }
            let worst = observations.values().filter_map(|obs| obs.p95_ms).max()?;
            if worst.saturating_add(100) > current_p95 {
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
