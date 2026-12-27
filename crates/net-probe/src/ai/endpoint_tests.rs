// Same HTTP client, policy, proxy and fresh connection pool in both arms.
// Never print hostnames, response bodies, credentials or exit identities.
use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Default)]
struct Counts {
    connections: AtomicUsize,
    requests: AtomicUsize,
    challenges: AtomicUsize,
}

async fn fixture(block_trace: bool) -> (String, Arc<Counts>, tokio::task::JoinHandle<()>) {
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", server.local_addr().unwrap());
    let counts = Arc::new(Counts::default());
    let counter = counts.clone();
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = server.accept().await {
            counter.connections.fetch_add(1, Ordering::Relaxed);
            let n = counter.clone();
            tokio::spawn(async move {
                let mut stream = BufReader::new(socket);
                // One setup delay per TCP connection and one RTT per request.
                tokio::time::sleep(Duration::from_millis(50)).await;
                loop {
                    let mut line = String::new();
                    if !matches!(stream.read_line(&mut line).await, Ok(1..)) {
                        return;
                    }
                    let trace = line.contains("/cdn-cgi/trace");
                    let homepage = line.starts_with("GET /home ");
                    let broken_hop = line.starts_with("GET /broken-hop ");
                    let dropped = line.starts_with("GET /drop ");
                    let transient = line.starts_with("GET /once ");
                    let login = line.starts_with("GET /login?");
                    let redirect = line.contains("/redirect");
                    let close = line.contains("/close");
                    let limited = line.contains("/limited");
                    let temporary = line.contains("/temporary");
                    let delayed = line.contains("/delayed");
                    let challenged = line.contains("/waf");
                    let stalled = line.contains("/stalled");
                    while line != "\r\n" {
                        line.clear();
                        if !matches!(stream.read_line(&mut line).await, Ok(1..)) {
                            return;
                        }
                    }
                    let index = n.requests.fetch_add(1, Ordering::Relaxed);
                    if dropped || (transient && index == 0) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(8)).await;
                    if stalled {
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                    let (status, body) = if broken_hop {
                        ("302 Found\r\nLocation: /drop", "")
                    } else if homepage {
                        ("302 Found\r\nLocation: /login?synthetic=private", "")
                    } else if redirect {
                        ("302 Found\r\nLocation: /waf", "")
                    } else if close && trace {
                        ("200 OK\r\nConnection: close", "ip=1.1.1.1\nloc=US\n")
                    } else if limited {
                        ("429 Too Many Requests", "")
                    } else if delayed {
                        ("503 Unavailable\r\nRetry-After: 60", "")
                    } else if temporary {
                        ("503 Unavailable", "")
                    } else if (trace && block_trace) || challenged || login {
                        n.challenges.fetch_add(1, Ordering::Relaxed);
                        ("403 Forbidden\r\ncf-mitigated: challenge", "")
                    } else if trace {
                        ("200 OK", "ip=1.1.1.1\nloc=US\n")
                    } else {
                        ("200 OK", "")
                    };
                    if stream
                        .get_mut()
                        .write_all(
                            format!(
                                "HTTP/1.1 {status}\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (base, counts, task)
}

async fn baseline(
    client: &reqwest::Client,
    sem: &Arc<Semaphore>,
    trace: &str,
    eps: &[PolicyEndpointDef],
) -> (Result<CfTraceInfo, TraceFailure>, Vec<AiEndpointProbe>) {
    tokio::join!(
        async {
            if let Ok(t) = fetch_cf_trace_once(client, trace).await {
                return Ok(t);
            }
            tokio::time::sleep(Duration::from_millis(150)).await;
            fetch_cf_trace_once(client, trace).await
        },
        join_all(eps.iter().map(|ep| probe_ai_endpoint(
            client,
            sem,
            &ep.name,
            &ep.url,
            ep.is_api_endpoint
        )))
    )
}

fn percentile(values: &[u64], p: usize) -> u64 {
    let mut values = values.to_vec();
    values.sort_unstable();
    values
        .get((p * values.len()).div_ceil(100).saturating_sub(1))
        .copied()
        .unwrap_or(0)
}
async fn compare(blocked: bool, rounds: usize) {
    let mut eps = endpoints_for_service(&ScoringPolicy::builtin_v3(), "claude");
    let (base, counts, task) = fixture(blocked).await;
    eps.truncate(1);
    eps[0].url = format!("{base}/");
    let trace = format!("{base}/cdn-cgi/trace");
    for i in 0..rounds {
        for variant in [i % 2, 1 - i % 2] {
            let client = local_client();
            let sem = Arc::new(Semaphore::new(6));
            let t = Instant::now();
            let (loc, endpoints) = if variant == 0 {
                baseline(&client, &sem, &trace, &eps).await
            } else {
                traced_endpoints(&client, &sem, &trace, &eps).await
            };
            let wall = t.elapsed().as_millis();
            let times: Vec<_> = endpoints
                .iter()
                .filter(|ep| ep.reachable)
                .filter_map(|ep| ep.latency_ms)
                .collect();
            let hits = endpoints
                .iter()
                .filter(|ep| ep.cf_mitigated.is_some())
                .count();
            let requests = counts.requests.swap(0, Ordering::Relaxed);
            let sockets = counts.connections.swap(0, Ordering::Relaxed);
            let challenges = counts.challenges.swap(0, Ordering::Relaxed);
            println!(
                "BENCH {blocked} {variant} {requests} {sockets} {challenges} {hits} {} {wall} {} {} {} {}",
                times.len(),
                loc.is_ok(),
                percentile(&times, 50),
                percentile(&times, 95),
                endpoints[0].latency_ms.unwrap_or(0)
            );
        }
    }
    task.abort();
}

#[tokio::test]
#[ignore = "local loopback performance comparison"]
async fn benchmark_local() {
    for blocked in [false, true] {
        compare(blocked, 12).await;
    }
}

// Paired, cold-pool comparison against the preceding revision. Keep the
// original hostname only here. No cookies, retries on denials, or raw logs.
const OLD_CONSOLE: &str = "https://console.anthropic.com/";

#[test]
fn builtin_console_targets_final_origin_and_keeps_explicit_custom_destinations() {
    let mut policy = ScoringPolicy::builtin_v3();
    let console = &mut policy
        .services
        .iter_mut()
        .find(|s| s.id == "claude")
        .unwrap()
        .endpoints[2];
    assert_eq!(console.url, "https://platform.claude.com/");
    assert!(!console.is_api_endpoint);
    console.url = OLD_CONSOLE.into();
    assert_eq!(endpoints_for_service(&policy, "claude")[2].url, OLD_CONSOLE);
    policy.services.clear();
    assert_eq!(
        endpoints_for_service(&policy, "claude")[2].url,
        "https://platform.claude.com/"
    );
}

#[tokio::test]
#[ignore = "explicit opt-in via active loopback proxy only"]
async fn benchmark_public() {
    let port = std::env::var("NR_BENCH_PROXY_PORT")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    assert!(port > 0);
    let defs = endpoints_for_service(&ScoringPolicy::builtin_v3(), "claude");
    assert_eq!(defs[2].url, "https://platform.claude.com/");
    let mut first_exit = None;
    let mut challenges = 0;
    for pair in 0..6 {
        // Bound web traffic independently of console sampling. Stop after
        // consecutive challenges. Never count an omitted check as a pass.
        let with_web = (pair == 0 || pair == 5) && challenges < 2;
        for variant in [pair % 2, 1 - pair % 2] {
            let client = readiness_client(Some(port)).unwrap();
            let sem = Arc::new(Semaphore::new(6));
            let mut eps = if with_web {
                defs.clone()
            } else {
                vec![defs[2].clone()]
            };
            if variant == 0 {
                eps.last_mut().unwrap().url = OLD_CONSOLE.into();
            }
            let start = Instant::now();
            let (loc, results) =
                traced_endpoints(&client, &sem, "https://claude.ai/cdn-cgi/trace", &eps).await;
            let wall = start.elapsed().as_millis();
            let ip = loc.expect("exit trace unavailable").ip;
            assert!(
                first_exit.get_or_insert_with(|| ip.clone()) == &ip,
                "exit changed"
            );
            assert!(
                results
                    .iter()
                    .all(|e| e.reachable && e.status_code != Some(429)),
                "stop on transport failure or rate limit"
            );
            let console = results.last().unwrap();
            let timing = console.timing.as_ref().unwrap();
            println!(
                "CONSOLE {pair} {variant} {with_web} {} {} {} {wall}",
                console.status_code.unwrap(),
                console.latency_ms.unwrap(),
                timing.connection_ms.unwrap_or_default()
            );
            assert!(
                console.status_code == Some(200) && console.cf_mitigated.is_none(),
                "stop on console refusal"
            );
            if with_web {
                let web = &results[0];
                challenges += usize::from(web.cf_mitigated.is_some());
                println!(
                    "WEB {pair} {variant} {} {} {} API {} {}",
                    web.status_code.unwrap(),
                    web.cf_mitigated.is_some(),
                    web.latency_ms.unwrap(),
                    results[1].status_code.unwrap(),
                    results[1].latency_ms.unwrap()
                );
            }
            if pair != 5 || variant != 0 {
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
        }
    }
}

fn local_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .connector_layer(timing::Measure::default())
        .build()
        .unwrap()
}

#[tokio::test]
async fn trace_and_head_share_socket_and_keep_challenge_evidence() {
    for blocked in [false, true] {
        let (base, counts, task) = fixture(blocked).await;
        let client = local_client();
        let sem = Arc::new(Semaphore::new(1));
        let mut eps = endpoints_for_service(&ScoringPolicy::builtin_v3(), "claude");
        eps.truncate(1);
        eps[0].url = format!("{base}/waf");
        let (trace, results) =
            traced_endpoints(&client, &sem, &format!("{base}/cdn-cgi/trace"), &eps).await;
        assert_eq!(trace.is_err(), blocked);
        assert_eq!(counts.requests.load(Ordering::Relaxed), 2);
        assert_eq!(counts.connections.load(Ordering::Relaxed), 1);
        let ep = &results[0];
        assert_eq!(ep.cf_mitigated.as_deref(), Some("challenge"));
        assert_eq!(ep.status_code, Some(403));
        let timing = ep.timing.as_ref().unwrap();
        assert_eq!(timing.same_trace_connection, (!blocked).then_some(true));
        assert!(!timing.redirected);
        assert!(timing.wait_ms >= 50);
        assert_eq!(timing.connection_ms, None);
        assert_eq!(timing.dns_ms, None);
        assert_eq!(timing.attempts, 1);
        assert!(timing.headers_ms <= ep.latency_ms.unwrap());
        let fresh = probe_ai_endpoint(&local_client(), &sem, "web", &base, false).await;
        assert!(fresh.timing.unwrap().connection_ms.is_some());
        assert_eq!(counts.connections.load(Ordering::Relaxed), 2);
        task.abort();
    }
}

#[tokio::test]
async fn transient_trace_retry_respects_challenge_and_backpressure() {
    let (base, counts, task) = fixture(false).await;
    let client = local_client();
    for (path, requests) in [
        ("limited", 1),
        ("delayed", 1),
        ("waf", 1),
        ("invalid", 1),
        ("temporary", 2),
    ] {
        assert!(
            fetch_cf_trace(&client, &format!("{base}/{path}"))
                .await
                .is_err()
        );
        assert_eq!(
            counts.requests.swap(0, Ordering::Relaxed),
            requests,
            "{path}"
        );
    }
    task.abort();
}

#[tokio::test]
async fn independent_endpoints_and_trace_start_without_serializing_the_round() {
    // All resolutions stay pending. The first poll alone must start the
    // independent probes and trace, but not a second socket for Web.
    #[derive(Default)]
    struct PendingDns(std::sync::Mutex<Vec<String>>);
    impl reqwest::dns::Resolve for PendingDns {
        fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            self.0.lock().unwrap().push(name.as_str().to_owned());
            Box::pin(std::future::pending())
        }
    }
    let dns = Arc::new(PendingDns::default());
    let client = reqwest::Client::builder()
        .no_proxy()
        .dns_resolver(dns.clone())
        .build()
        .unwrap();
    let mut defs = endpoints_for_service(&ScoringPolicy::builtin_v3(), "claude");
    for (ep, host) in defs.iter_mut().zip(["web", "api", "console"]) {
        ep.url = format!("https://{host}.example.test/");
    }
    let sem = Arc::new(Semaphore::new(2));
    {
        let mut round = std::pin::pin!(traced_endpoints(
            &client,
            &sem,
            "https://web.example.test/cdn-cgi/trace",
            &defs
        ));
        assert!(futures_util::poll!(&mut round).is_pending());
        let mut started = dns.0.lock().unwrap().clone();
        started.sort_unstable();
        assert_eq!(
            started,
            [
                "api.example.test",
                "console.example.test",
                "web.example.test"
            ]
        );
        assert_eq!(sem.available_permits(), 0);
    }
    assert_eq!(sem.available_permits(), 2);
}

#[tokio::test]
async fn stalled_trace_cannot_starve_api_or_indefinitely_hold_web() {
    let (base, counts, task) = fixture(false).await;
    let client = local_client();
    let sem = Arc::new(Semaphore::new(1));
    let mut eps = endpoints_for_service(&ScoringPolicy::builtin_v3(), "claude");
    eps.truncate(2);
    eps[0].url = format!("{base}/web");
    eps[1].url = format!("{base}/api");
    let (_, results) = traced_endpoints(
        &client,
        &sem,
        &format!("{base}/stalled/cdn-cgi/trace"),
        &eps,
    )
    .await;
    assert_eq!(counts.requests.load(Ordering::Relaxed), 3);
    let web = results[0].timing.as_ref().unwrap();
    let api = results[1].timing.as_ref().unwrap();
    assert!(api.wait_ms < web.wait_ms);
    assert!(web.wait_ms >= 1200 && web.wait_ms < 2000);
    task.abort();
}

// One matched pair of anonymous application checks. No alternate
// headers, challenge handling, browser state, proxy fallback or address logs.
#[tokio::test]
#[ignore = "requires explicit loopback proxy and outbound access"]
async fn observe_web_challenge() {
    let port = std::env::var("NR_BENCH_PROXY_PORT")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    assert!(port > 0);
    let defs = endpoints_for_service(&ScoringPolicy::builtin_v3(), "claude");
    assert_eq!(defs[0].url, "https://claude.ai/");
    assert!(!defs[0].is_api_endpoint);
    // Compare the original HEAD probe with the current built-in web probe.
    // Neither arm interacts with challenges.
    let mut first_exit = None;
    for observed in [false, true] {
        let client = readiness_client(Some(port)).unwrap();
        let sem = Arc::new(Semaphore::new(6));
        let trace_url = "https://claude.ai/cdn-cgi/trace";
        let (trace, web) = if observed {
            let (trace, mut results) = traced_endpoints(&client, &sem, trace_url, &defs[..1]).await;
            (trace, results.remove(0))
        } else {
            let ready = tokio::sync::Notify::new();
            tokio::join!(
                async {
                    let trace = fetch_cf_trace(&client, trace_url).await;
                    ready.notify_one();
                    trace
                },
                async {
                    let _ =
                        tokio::time::timeout(Duration::from_millis(1200), ready.notified()).await;
                    probe_ai_endpoint(&client, &sem, &defs[0].name, &defs[0].url, false).await
                }
            )
        };
        let ip = trace.expect("missing exit observation").ip;
        assert!(
            first_exit.get_or_insert_with(|| ip.clone()) == &ip,
            "exit changed"
        );
        let timing = web.timing.as_ref().expect("no HTTP response");
        println!(
            "OBSERVED new={observed} status={} marker={} exact_challenge={} attempts={} new_connection={} same_trace_connection={:?} redirected={}",
            web.status_code.unwrap(),
            web.cf_mitigated.is_some(),
            web.cf_mitigated.as_deref() == Some("challenge"),
            timing.attempts,
            timing.connection_ms.is_some(),
            timing.same_trace_connection,
            timing.redirected
        );
        assert_ne!(web.status_code, Some(429), "rate limited");
        if !observed {
            tokio::time::sleep(Duration::from_secs(20)).await;
        }
    }
}

#[tokio::test]
async fn same_host_is_not_proof_of_same_connection_or_same_url() {
    let (base, _, task) = fixture(false).await;
    let mut eps = endpoints_for_service(&ScoringPolicy::builtin_v3(), "claude");
    eps.truncate(1);
    eps[0].url = format!("{base}/redirect");
    let client = local_client();
    let sem = Arc::new(Semaphore::new(1));
    let (trace, responses) =
        traced_endpoints(&client, &sem, &format!("{base}/close/cdn-cgi/trace"), &eps).await;
    assert!(trace.is_ok());
    let web = &responses[0];
    assert_eq!(web.cf_mitigated.as_deref(), Some("challenge"));
    let timing = web.timing.as_ref().unwrap();
    assert!(timing.redirected);
    assert_eq!(timing.same_trace_connection, Some(false));
    let wire = serde_json::to_string(timing).unwrap();
    assert!(!wire.contains("127.0.0.1"));
    assert!(!wire.contains("1.1.1.1"));
    task.abort();
}

#[test]
fn console_budget_requires_the_builtin_claude_target() {
    let trace = "https://claude.ai/cdn-cgi/trace";
    let mut ep = endpoints_for_service(&ScoringPolicy::builtin_v3(), "claude").remove(2);
    assert_eq!(endpoint_request(&ep, trace), EndpointRequest::ClaudeConsole);
    assert_eq!(
        endpoint_request(&ep, "https://example.test/cdn-cgi/trace"),
        EndpointRequest::Headers
    );
    ep.is_api_endpoint = true;
    assert_eq!(endpoint_request(&ep, trace), EndpointRequest::Api);
    ep.is_api_endpoint = false;
    ep.name = "Custom".into();
    assert_eq!(endpoint_request(&ep, trace), EndpointRequest::Headers);
    ep.name = "Anthropic Console".into();
    ep.url.push_str("custom");
    assert_eq!(endpoint_request(&ep, trace), EndpointRequest::Headers);
}

#[tokio::test]
async fn console_deadline_never_shortens_the_response_wait_or_replays_a_head() {
    let (base, counts, task) = fixture(false).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .connector_layer(timing::Measure { proxied: true })
        .build()
        .unwrap();
    // This loopback server waits 2 s *after* accepting the connection.
    let (response, t) = timing::send(
        client.head(format!("{base}/stalled/waf")),
        0,
        Instant::now(),
        Some(Duration::from_millis(500)),
    )
    .await
    .ok()
    .expect("the connector budget must end before reading headers");
    assert_eq!(response.status(), 403);
    assert_eq!(response.headers()["cf-mitigated"], "challenge");
    assert_eq!(t.attempts, 1);
    assert_eq!(counts.requests.load(Ordering::Relaxed), 1);
    task.abort();
}

#[tokio::test]
async fn stalled_console_tunnel_releases_the_connection_before_retrying() {
    use tokio::io::AsyncReadExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = readiness_client(Some(listener.local_addr().unwrap().port())).unwrap();
    let proxy = tokio::spawn(async move {
        for attempt in 0..2 {
            let (socket, _) = listener.accept().await.unwrap();
            let mut stream = BufReader::new(socket);
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            assert!(line.starts_with("CONNECT platform.claude.com:443 "));
            loop {
                line.clear();
                assert_ne!(stream.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            if attempt == 0 {
                // No CONNECT response. The first socket must close before
                // the second tunnel can proceed.
                assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
            } else {
                // A sluggish second handshake retains the usual 8 s budget.
                // If it inherits the 3 s limit the client will close early.
                assert!(
                    tokio::time::timeout(Duration::from_millis(3300), stream.read(&mut [0; 1]))
                        .await
                        .is_err()
                );
                stream
                    .get_mut()
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        }
    });
    let defs = endpoints_for_service(&ScoringPolicy::builtin_v3(), "claude");
    let ep = &defs[2];
    let sem = Arc::new(Semaphore::new(1));
    let result = tokio::time::timeout(Duration::from_secs(9), async {
        let result = probe_ai_endpoint_since(
            &client,
            &sem,
            &ep.name,
            &ep.url,
            endpoint_request(ep, "https://claude.ai/cdn-cgi/trace"),
            Instant::now(),
            None,
        )
        .await;
        proxy.await.unwrap();
        result
    })
    .await
    .expect("first tunnel consumed the full connection timeout");
    assert!(!result.reachable && result.status_code.is_none());
    assert_eq!(sem.available_permits(), 1);
}

// A subsequent edge request is an estimate of path latency. Preserve a
// negative difference when that request is slower; never label it origin CPU.
fn console_waits(
    console: &core_model::probe::EndpointTiming,
    edge: &core_model::probe::EndpointTiming,
) -> Option<(u64, i128)> {
    if console.redirected
        || console.first_redirect.is_some()
        || edge.connection_ms.is_some()
        || edge.first_redirect.is_some()
        || edge.redirected
    {
        return None;
    }
    let wait = console.headers_ms.checked_sub(console.connection_ms?)?;
    Some((wait, i128::from(wait) - i128::from(edge.headers_ms)))
}

#[tokio::test]
async fn edge_comparison_requires_reuse_and_preserves_negative_differences() {
    let (base, counts, task) = fixture(false).await;
    let client = local_client();
    let start = Instant::now();
    let (head, mut console) = timing::send(client.head(&base), 0, start, None)
        .await
        .ok()
        .expect("console unavailable");
    assert_eq!(head.status(), 200);
    drop(head);
    let (_, mut edge) = timing::send(client.get(format!("{base}/cdn-cgi/trace")), 0, start, None)
        .await
        .ok()
        .expect("edge unavailable");
    assert_eq!(counts.connections.load(Ordering::Relaxed), 1);
    assert!(console_waits(&console, &edge).is_some());
    let (_, fresh) = timing::send(
        local_client().get(format!("{base}/cdn-cgi/trace")),
        0,
        start,
        None,
    )
    .await
    .ok()
    .expect("fresh connection unavailable");
    assert_eq!(counts.connections.load(Ordering::Relaxed), 2);
    assert_eq!(console_waits(&console, &fresh), None);
    console.connection_ms = Some(200);
    console.headers_ms = 690;
    console.wait_ms = 1200;
    edge.headers_ms = 200;
    assert_eq!(console_waits(&console, &edge), Some((490, 290)));
    edge.headers_ms = 500;
    assert_eq!(console_waits(&console, &edge), Some((490, -10)));
    edge.redirected = true;
    assert_eq!(console_waits(&console, &edge), None);
    edge.redirected = false;
    console.first_redirect = Some(302);
    assert_eq!(console_waits(&console, &edge), None);
    console.first_redirect = None;
    console.connection_ms = Some(691);
    assert_eq!(console_waits(&console, &edge), None);
    console.connection_ms = None;
    assert_eq!(console_waits(&console, &edge), None);
    task.abort();
}

// Run each revision in a fresh process. Check the egress *after* the timed
// HEAD on its existing connection. Never warm the measured connection.
#[tokio::test]
#[ignore = "explicit anonymous Console comparison through a local proxy"]
async fn measure_console() {
    let port = std::env::var("NR_BENCH_PROXY_PORT")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    assert_ne!(port, 0);
    let mut expected = String::new();
    std::io::stdin().read_line(&mut expected).unwrap();
    let expected = expected
        .trim()
        .parse::<IpAddr>()
        .expect("missing reference exit");
    let edge = std::env::var_os("NR_EDGE").map(|value| {
        reference_edge(value.to_str().unwrap_or_default()).expect("invalid reference edge")
    });
    let parallel = std::env::var("NR_CONSOLE_LOAD").as_deref() == Ok("parallel");
    console_sample(port, expected, edge.as_deref(), parallel).await;
}

const CONSOLE_TRACE: &str = "https://platform.claude.com/cdn-cgi/trace";

// Pin the edge across separate baseline and candidate processes. A provided
// but invalid reference must never silently disable the comparison.
fn reference_edge(value: &str) -> Option<String> {
    (value.len() == 3 && value.bytes().all(|b| b.is_ascii_alphabetic()))
        .then(|| value.to_ascii_uppercase())
}

fn matches_exit(observed: &CfTraceInfo, expected: IpAddr, edge: Option<&str>) -> bool {
    observed.ip == expected.to_canonical().to_string()
        && edge.is_none_or(|code| observed.colo.as_deref() == Some(code))
}

async fn console_sample(port: u16, expected: IpAddr, edge: Option<&str>, parallel: bool) -> u64 {
    assert!(port != 0 && crate::is_public_routable_ip(expected));
    let client = readiness_client(Some(port)).unwrap();
    let defs = endpoints_for_service(&ScoringPolicy::builtin_v3(), "claude");
    let ep = &defs[2];
    assert_eq!(ep.url, "https://platform.claude.com/");
    assert!(!ep.is_api_endpoint);
    let sem = Arc::new(Semaphore::new(6));
    let start = Instant::now();
    let (console, elapsed) = if parallel {
        // Mirror the production join order with just the public checks needed
        // for this experiment. No model API, web session or external intel.
        let (network, (service, mut endpoints), status) = tokio::join!(
            fetch_cf_trace_once(&client, "https://www.cloudflare.com/cdn-cgi/trace"),
            traced_endpoints(
                &client,
                &sem,
                "https://claude.ai/cdn-cgi/trace",
                std::slice::from_ref(ep)
            ),
            fetch_single_status(&client, &status::CLAUDE)
        );
        assert!(network.is_ok() && service.is_ok() && status.indicator != "unknown");
        let console = endpoints.pop().expect("missing Console sample");
        let t = console.timing.as_ref().expect("no final response");
        assert_eq!(t.attempts, 1, "exclude retry runs from normal comparison");
        let elapsed = t.wait_ms + t.headers_ms;
        (console, elapsed)
    } else {
        let console = probe_ai_endpoint_since(
            &client,
            &sem,
            &ep.name,
            &ep.url,
            endpoint_request(ep, "https://claude.ai/cdn-cgi/trace"),
            start,
            None,
        )
        .await;
        (console, start.elapsed().as_millis() as u64)
    };
    let wall = start.elapsed().as_millis();
    assert_eq!(console.status_code, Some(200));
    assert!(console.cf_mitigated.is_none());
    let t = console.timing.unwrap();
    assert!(!t.redirected && t.connection_ms.is_some());
    if edge.is_some() {
        assert_eq!(t.attempts, 1, "tunnel comparison interrupted by retry");
    }
    let url = CONSOLE_TRACE;
    let (response, trace) = timing::send(client.get(url), 0, Instant::now(), None)
        .await
        .ok()
        .expect("missing exit observation");
    let (wait, difference) = console_waits(&t, &trace).expect("not a comparable connection");
    assert!(complete_probe_response(&response) && response.url().as_str() == url);
    let body = crate::probe_text(response)
        .await
        .expect("trace unavailable");
    let exit = parse_trace(&body, "platform.claude.com", 0).expect("invalid trace");
    assert!(matches_exit(&exit, expected, edge), "exit or edge changed");
    println!(
        "CONSOLE 200 {elapsed} {} {} {} {} {} {wall} {wait} {difference}",
        t.connection_ms.unwrap(),
        t.headers_ms,
        t.wait_ms,
        t.attempts,
        trace.headers_ms
    );
    elapsed
}

// Balance each position and both directions of every pair. Never print the
// supplied ports, exit address, edge location or any response data.
fn tunnel_orders(ports: &[u16], rounds: usize) -> Option<Vec<Vec<usize>>> {
    if ports
        .iter()
        .enumerate()
        .any(|(i, p)| *p == 0 || ports[..i].contains(p))
    {
        return None;
    }
    let cycle = match (ports.len(), rounds) {
        (2, 6 | 20) => vec![vec![0, 1], vec![1, 0]],
        (3, 6 | 24) => vec![
            vec![0, 1, 2],
            vec![2, 1, 0],
            vec![1, 2, 0],
            vec![0, 2, 1],
            vec![2, 0, 1],
            vec![1, 0, 2],
        ],
        _ => return None,
    };
    Some(cycle.into_iter().cycle().take(rounds).collect())
}

// Durations remain in paired order. Never sort the two arms before comparing.
fn tunnel_summary(samples: &[u64], baseline: &[u64]) -> Option<(f64, u64, u64, usize)> {
    if samples.len() != baseline.len() || !matches!(samples.len(), 6 | 20 | 24) {
        return None;
    }
    let wins = samples.iter().zip(baseline).filter(|(a, b)| a < b).count();
    let mut ordered = samples.to_vec();
    ordered.sort_unstable();
    let n = ordered.len();
    let median = (ordered[n / 2 - 1] as f64 + ordered[n / 2] as f64) / 2.;
    let p95 = ordered[(n * 95).div_ceil(100) - 1];
    Some((median, p95, ordered[n - 1], wins))
}

#[test]
fn tunnel_summary_keeps_tail_and_pairing_separate() {
    let baseline: Vec<_> = (1..=20).collect();
    let mut samples = baseline.clone();
    samples.rotate_right(1);
    samples[0] = 2000;
    assert_eq!(
        tunnel_summary(&samples, &baseline),
        Some((10.5, 19, 2000, 19))
    );
    assert_eq!(
        tunnel_summary(&baseline, &baseline),
        Some((10.5, 19, 20, 0))
    );
    assert_eq!(
        tunnel_summary(&samples[..6], &baseline[..6]),
        Some((3.5, 2000, 2000, 5))
    );
    assert_eq!(tunnel_summary(&samples[..6], &baseline), None);
    assert_eq!(tunnel_summary(&[], &[]), None);
}

#[test]
fn tunnel_comparison_rejects_exit_or_edge_drift() {
    assert_eq!(reference_edge("aBc").as_deref(), Some("ABC"));
    for invalid in ["", "AB", "AB ", "A12", "abc\n", "ABC,XYZ", "Ａ"] {
        assert_eq!(reference_edge(invalid), None);
    }
    let host = "platform.claude.com";
    let sample = parse_trace("h=platform.claude.com\nip=1.1.1.1\ncolo=abc", host, 0).unwrap();
    let address = "1.1.1.1".parse().unwrap();
    assert!(matches_exit(&sample, address, Some("ABC")));
    assert!(matches_exit(
        &sample,
        "::ffff:1.1.1.1".parse().unwrap(),
        Some("ABC")
    ));
    assert!(!matches_exit(
        &sample,
        "8.8.8.8".parse().unwrap(),
        Some("ABC")
    ));
    assert!(!matches_exit(&sample, address, Some("DEF")));
    let missing = parse_trace("ip=1.1.1.1", host, 0).unwrap();
    assert!(!matches_exit(&missing, address, Some("ABC")));
    assert!(matches_exit(&missing, address, None));
}

#[test]
fn tunnel_orders_are_balanced_and_reject_invalid_arms() {
    for invalid in [&[][..], &[1], &[0, 1], &[1, 2, 1], &[1, 2, 3, 4]] {
        assert!(tunnel_orders(invalid, 6).is_none());
    }
    assert!(tunnel_orders(&[1, 2, 3], 20).is_none());
    assert!(tunnel_orders(&[1, 2], usize::MAX).is_none());
    for (ports, rounds) in [
        (&[1, 2][..], 6),
        (&[1, 2, 3], 6),
        (&[1, 2], 20),
        (&[1, 2, 3], 24),
    ] {
        let orders = tunnel_orders(ports, rounds).unwrap();
        let n = ports.len();
        assert_eq!(orders.len(), rounds);
        for i in 0..n {
            for j in 0..n {
                assert_eq!(orders.iter().filter(|o| o[j] == i).count(), rounds / n);
                if i != j {
                    let first = orders
                        .iter()
                        .filter(|o| {
                            o.iter().position(|&k| k == i).unwrap()
                                < o.iter().position(|&k| k == j).unwrap()
                        })
                        .count();
                    assert_eq!(first, rounds / 2);
                }
            }
        }
    }
}

#[tokio::test]
#[ignore = "explicit comparison of two or three already running loopback tunnels"]
async fn compare_console_tunnels() {
    let ports: Vec<u16> = std::env::var("NR_CONSOLE_PROXY_PORTS")
        .unwrap()
        .split(',')
        .map(|s| s.trim().parse().expect("invalid proxy port"))
        .collect();
    let rounds = std::env::var_os("NR_CONSOLE_ROUNDS")
        .map(|s| {
            s.to_str()
                .unwrap_or_default()
                .parse()
                .expect("invalid round count")
        })
        .unwrap_or(6);
    let orders = tunnel_orders(&ports, rounds).expect("invalid ports or unbalanced round count");
    let mut reference = None;
    for &port in &ports {
        let client = readiness_client(Some(port)).unwrap();
        let exit = fetch_cf_trace_once(&client, CONSOLE_TRACE)
            .await
            .expect("trace unavailable");
        let (ip, edge) = reference.get_or_insert_with(|| {
            (
                exit.ip.parse::<IpAddr>().unwrap(),
                exit.colo.clone().expect("missing edge observation"),
            )
        });
        assert!(
            matches_exit(&exit, *ip, Some(edge)),
            "different exit or edge"
        );
    }
    let (ip, edge) = reference.unwrap();
    let mut samples = vec![Vec::new(); ports.len()];
    for (round, order) in orders.iter().enumerate() {
        for &index in order {
            if samples.iter().any(|arm| !arm.is_empty()) {
                tokio::time::sleep(Duration::from_secs(7)).await;
            }
            let elapsed = console_sample(ports[index], ip, Some(&edge), false).await;
            samples[index].push(elapsed);
            println!("TUNNEL round={round} arm={index} elapsed_ms={elapsed}");
        }
    }
    for (index, values) in samples.iter().enumerate() {
        let (median, p95, max, wins) = tunnel_summary(values, &samples[0]).unwrap();
        println!(
            "SUMMARY arm={index} n={rounds} median_ms={median} p95_ms={p95} max_ms={max} wins_vs_first={wins}"
        );
    }
}

// Invoked only by scripts/compare-claude-browser.py. The browser trace
// arrives via a private pipe, never as a process argument or test output.
#[tokio::test]
#[ignore = "requires an explicit Chrome comparison via the current loopback proxy"]
async fn compare_browser_exit() {
    use std::io::BufRead;
    let port = std::env::var("NR_BENCH_PROXY_PORT")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    assert!(port > 0);
    let mut input = String::new();
    std::io::stdin().lock().read_line(&mut input).unwrap();
    let browser = input
        .trim()
        .parse::<IpAddr>()
        .expect("missing browser observation");
    let defs = endpoints_for_service(&ScoringPolicy::builtin_v3(), "claude");
    assert_eq!(defs[0].url, "https://claude.ai/");
    assert!(!defs[0].is_api_endpoint);
    let client = readiness_client(Some(port)).unwrap();
    let (trace, results) = traced_endpoints(
        &client,
        &Arc::new(Semaphore::new(6)),
        "https://claude.ai/cdn-cgi/trace",
        &defs[..1],
    )
    .await;
    let ip = trace.expect("exit trace unavailable").ip;
    assert!(ip == browser.to_canonical().to_string(), "exit mismatch");
    let web = &results[0];
    let timing = web.timing.as_ref().expect("no HTTP response");
    println!(
        "PROBE exit_match=true http={} challenge={} attempts={} same_socket={:?} redirected={} first_redirect={:?} login_path={}",
        web.status_code.unwrap(),
        web.cf_mitigated.as_deref() == Some("challenge"),
        timing.attempts,
        timing.same_trace_connection,
        timing.redirected,
        timing.first_redirect,
        timing.login_page
    );
}

#[tokio::test]
async fn direct_challenges_count_once_per_scheduled_get() {
    let (base, counts, task) = fixture(false).await;
    let client = local_client();
    let sem = Arc::new(Semaphore::new(1));
    for i in 1..=3 {
        let ep = probe_ai_endpoint_since(
            &client,
            &sem,
            "Web",
            &format!("{base}/waf"),
            EndpointRequest::ClaudeWeb,
            Instant::now(),
            None,
        )
        .await;
        assert_eq!(ep.status_code, Some(403));
        assert_eq!(ep.cf_mitigated.as_deref(), Some("challenge"));
        let timing = ep.timing.unwrap();
        assert!(!timing.redirected);
        assert_eq!(timing.attempts, 1);
        assert_eq!(counts.requests.load(Ordering::Relaxed), i);
        assert_eq!(counts.challenges.load(Ordering::Relaxed), i);
    }
    task.abort();
}

#[tokio::test]
async fn a_blocked_redirect_does_not_replay_the_homepage() {
    check_redirect_failure("home", 1).await;
}

#[tokio::test]
async fn a_failed_hop_does_not_replay_the_homepage() {
    check_redirect_failure("broken-hop", 2).await;
}

async fn check_redirect_failure(path: &str, expected_requests: usize) {
    let (base, counts, task) = fixture(false).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::custom(|a| {
            if a.url().path() == "/login" {
                return a.error("redirect refused");
            }
            timing::followed(a.status());
            a.follow()
        }))
        .build()
        .unwrap();
    let endpoint = probe_ai_endpoint_since(
        &client,
        &Arc::new(Semaphore::new(1)),
        "Web",
        &format!("{base}/{path}"),
        EndpointRequest::ClaudeWeb,
        Instant::now(),
        None,
    )
    .await;
    assert_eq!(
        counts.requests.load(Ordering::Relaxed),
        expected_requests,
        "{path}"
    );
    assert!(!endpoint.reachable && endpoint.status_code.is_none());
    assert_eq!(endpoint.error.as_deref(), Some("Redirect"));
    assert!(
        !serde_json::to_string(&endpoint)
            .unwrap()
            .contains("synthetic")
    );
    task.abort();
}

#[tokio::test]
async fn a_transient_failure_before_headers_still_retries_once() {
    let (base, counts, task) = fixture(false).await;
    let endpoint = probe_ai_endpoint_since(
        &local_client(),
        &Arc::new(Semaphore::new(1)),
        "Web",
        &format!("{base}/once"),
        EndpointRequest::ClaudeWeb,
        Instant::now(),
        None,
    )
    .await;
    assert_eq!(counts.requests.load(Ordering::Relaxed), 2);
    assert_eq!(endpoint.status_code, Some(200));
    assert_eq!(endpoint.timing.unwrap().attempts, 2);
    task.abort();
}

#[tokio::test]
async fn web_navigation_retains_login_challenge_and_only_exports_status() {
    let trace = "https://claude.ai/cdn-cgi/trace";
    let mut eps = endpoints_for_service(&ScoringPolicy::builtin_v3(), "claude");
    assert_eq!(endpoint_request(&eps[0], trace), EndpointRequest::ClaudeWeb);
    assert_eq!(endpoint_request(&eps[1], trace), EndpointRequest::Api);
    eps[0].url.push_str("custom");
    assert_eq!(endpoint_request(&eps[0], trace), EndpointRequest::Headers);

    let (base, counts, task) = fixture(false).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .connector_layer(timing::Measure::default())
        .redirect(reqwest::redirect::Policy::custom(|a| {
            timing::followed(a.status());
            a.follow()
        }))
        .build()
        .unwrap();
    let sem = Arc::new(Semaphore::new(1));
    let result = probe_ai_endpoint_since(
        &client,
        &sem,
        "Web",
        &format!("{base}/home"),
        EndpointRequest::ClaudeWeb,
        Instant::now(),
        None,
    )
    .await;
    assert_eq!(counts.requests.load(Ordering::Relaxed), 2);
    assert_eq!(result.status_code, Some(403));
    assert_eq!(result.cf_mitigated.as_deref(), Some("challenge"));
    let timing = result.timing.as_ref().unwrap();
    assert!(timing.redirected && timing.login_page);
    assert_eq!(timing.first_redirect, Some(302));
    assert_eq!(timing.attempts, 1);
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("synthetic")
    );
    // I95: stage timings must always stay monotonic within wall-clock headers_ms.
    if let Some(conn) = timing.connection_ms {
        assert!(conn <= timing.headers_ms);
        if let Some(dns) = timing.dns_ms {
            assert!(dns <= conn);
        }
    }
    task.abort();
}

#[tokio::test]
async fn i94_redirect_with_new_connection_never_claims_shared_trace_socket() {
    let (base, _counts, task) = fixture(false).await;
    let client = reqwest::Client::builder()
        .no_proxy()
        .connector_layer(timing::Measure::default())
        .redirect(reqwest::redirect::Policy::custom(|a| {
            timing::followed(a.status());
            a.follow()
        }))
        .build()
        .unwrap();
    let sem = Arc::new(Semaphore::new(1));
    // First probe establishes a socket and redirects; pass the SAME socket that
    // the redirect target lands on as a synthetic trace_connection and verify
    // that because a new connection was opened during a redirected request,
    // same_trace_connection cannot falsely claim Some(true).
    let trace_info = fetch_cf_trace_once(&client, &format!("{base}/cdn-cgi/trace"))
        .await
        .unwrap();
    let trace_conn = trace_info.connection.unwrap();
    let fresh_client = reqwest::Client::builder()
        .no_proxy()
        .connector_layer(timing::Measure::default())
        .redirect(reqwest::redirect::Policy::custom(|a| {
            timing::followed(a.status());
            a.follow()
        }))
        .build()
        .unwrap();
    let res = probe_ai_endpoint_since(
        &fresh_client,
        &sem,
        "Web",
        &format!("{base}/home"),
        EndpointRequest::ClaudeWeb,
        Instant::now(),
        Some(trace_conn),
    )
    .await;
    let timing = res.timing.as_ref().unwrap();
    assert!(timing.redirected && timing.connection_ms.is_some());
    assert_ne!(timing.same_trace_connection, Some(true));
    task.abort();
}
