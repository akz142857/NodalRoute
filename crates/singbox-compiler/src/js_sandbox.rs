use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use core_model::{FailureStage, RouteError, RouteResult};
use serde::Serialize;
use serde_json::Value;

const MAX_OUTPUT_BYTES: u64 = 32 * 1024 * 1024;
const MAX_DIAGNOSTIC_BYTES: u64 = 16 * 1024;

#[derive(Serialize)]
struct JsPayload<'a> {
    config_json: String,
    script: &'a str,
}

/// Runs local JS overrides in a time-bounded Node subprocess with a cleared environment.
/// The VM limits available globals and dynamic code generation. Node's permission model
/// adds defense in depth. Overrides should come from a source the user trusts.
pub fn run_js_override(script: &str, config: &Value) -> RouteResult<Value> {
    let config_json = serde_json::to_string(config).map_err(|e| {
        RouteError::new(
            FailureStage::CompileOverride,
            "Failed serializing config for JS override",
        )
        .with_detail(e.to_string())
    })?;
    let payload_bytes = serde_json::to_vec(&JsPayload {
        config_json,
        script,
    })
    .map_err(|e| {
        RouteError::new(
            FailureStage::CompileOverride,
            "Failed serializing payload for JS override",
        )
        .with_detail(e.to_string())
    })?;

    let runner = r#"
const fs = require('fs');
const vm = require('vm');
const raw = fs.readFileSync(0, 'utf8');
const { config_json, script } = JSON.parse(raw);
const sandbox = Object.create(null);
sandbox.config = config_json;
const ctx = vm.createContext(sandbox, {
  name: 'nodalroute-js-override',
  microtaskMode: 'afterEvaluate',
  codeGeneration: { strings: false, wasm: false }
});
vm.runInContext('config = JSON.parse(config)', ctx, { timeout: 500 });
const wrapped = '"use strict";\n' + script + '\nif (typeof main !== "function") { throw new Error("JS override must define function main(config)"); }\nJSON.stringify(main(config));';
const outJson = vm.runInContext(wrapped, ctx, { timeout: 500 });
if (typeof outJson !== 'string') { throw new Error('main(config) must return a serializable config object'); }
process.stdout.write(outJson);
"#;

    let node_bin = resolve_node_binary()?;

    let mut cmd = Command::new(node_bin);
    cmd.env_clear();
    #[cfg(windows)]
    for key in ["SystemRoot", "WINDIR"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    let mut child = cmd
        .args(["--permission", "--max-old-space-size=256", "-e", runner])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            RouteError::new(
                FailureStage::CompileOverride,
                "Failed launching isolated Node JS sandbox for JS override",
            )
            .with_detail(e.to_string())
        })?;

    let mut stdin = child.stdin.take().expect("configured piped stdin");
    let stdout = child.stdout.take().expect("configured piped stdout");
    let stderr = child.stderr.take().expect("configured piped stderr");

    let (status, sent, stdout, stderr) = std::thread::scope(|scope| {
        // Drain output while the child is alive. Waiting first deadlocks on an ordinary
        // config larger than the OS pipe buffer.
        let input = scope.spawn(move || stdin.write_all(&payload_bytes));
        let output = scope.spawn(move || {
            let mut bytes = Vec::new();
            stdout.take(MAX_OUTPUT_BYTES + 1).read_to_end(&mut bytes)?;
            std::io::Result::Ok(bytes)
        });
        let diagnostic = scope.spawn(move || {
            let mut bytes = Vec::new();
            let mut stderr = stderr;
            stderr
                .by_ref()
                .take(MAX_DIAGNOSTIC_BYTES)
                .read_to_end(&mut bytes)?;
            std::io::copy(&mut stderr, &mut std::io::sink())?;
            std::io::Result::Ok(bytes)
        });

        let deadline = Instant::now() + Duration::from_millis(1500);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let error = match result {
                        Err(error) => io_error("Failed waiting for JS override sandbox", error),
                        _ => RouteError::new(
                            FailureStage::CompileOverride,
                            "JS override exceeded the 1.5s subprocess limit",
                        ),
                    };
                    break Err(error);
                }
            }
        };
        let sent = input.join().expect("JS input thread");
        let stdout = output.join().expect("JS output thread");
        let stderr = diagnostic.join().expect("JS diagnostic thread");
        (status, sent, stdout, stderr)
    });

    let status = status?;
    let stdout = stdout.map_err(|e| io_error("Failed reading JS override output", e))?;
    if stdout.len() as u64 > MAX_OUTPUT_BYTES {
        return Err(RouteError::new(
            FailureStage::CompileOverride,
            "JS override output exceeds 32 MiB",
        ));
    }

    if !status.success() {
        let stderr = stderr.map_err(|e| io_error("Failed reading JS override diagnostics", e))?;
        let stderr = String::from_utf8_lossy(&stderr).trim().to_string();
        return Err(RouteError::new(
            FailureStage::CompileOverride,
            "JS override script returned an error",
        )
        .with_detail(stderr));
    }

    sent.map_err(|e| io_error("Failed sending config to JS override sandbox", e))?;
    let config = serde_json::from_slice::<Value>(&stdout).map_err(|e| {
        RouteError::new(
            FailureStage::CompileOverride,
            "JS override returned invalid JSON",
        )
        .with_detail(e.to_string())
    })?;
    if !config.is_object() {
        return Err(RouteError::new(
            FailureStage::CompileOverride,
            "JS override must return a configuration object",
        ));
    }
    Ok(config)
}

fn io_error(message: &str, error: std::io::Error) -> RouteError {
    RouteError::new(FailureStage::CompileOverride, message).with_detail(error.to_string())
}

fn resolve_node_binary() -> RouteResult<PathBuf> {
    static NODE_BIN: OnceLock<Option<PathBuf>> = OnceLock::new();
    let cached = NODE_BIN.get_or_init(|| {
        let exe = if cfg!(windows) { "node.exe" } else { "node" };
        if let Some(paths) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&paths) {
                let cand = dir.join(exe);
                if cand.is_file() {
                    return Some(cand);
                }
            }
        }
        #[cfg(not(windows))]
        for fixed in [
            "/opt/homebrew/bin/node",
            "/usr/local/bin/node",
            "/usr/bin/node",
        ] {
            let p = PathBuf::from(fixed);
            if p.is_file() {
                return Some(p);
            }
        }
        None
    });
    cached.clone().ok_or_else(|| {
        RouteError::new(
            FailureStage::CompileOverride,
            "Node.js runtime not found for JS override sandbox",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_override_round_trips_a_config_larger_than_the_pipe_buffer() {
        let config = serde_json::json!({"data": "中".repeat(100_000)});
        let output = run_js_override(
            "function main(config) { config.changed = true; return config; }",
            &config,
        )
        .unwrap();
        assert_eq!(output["data"], config["data"]);
        assert_eq!(output["changed"], true);
    }
    #[test]
    fn rejects_non_object_result_before_runtime_injection() {
        let error = run_js_override("function main() { return []; }", &serde_json::json!({}))
            .unwrap_err();
        assert_eq!(error.stage, FailureStage::CompileOverride);
    }

}
