use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use core_model::{FailureStage, RouteError, RouteResult};
use serde_json::Value;

/// Executes a Clash Party-compatible JS override (`function main(config) { ... return config; }`)
/// inside Node's `--permission` + `vm.runInNewContext` sandbox:
/// - Cleared environment (`env_clear`) so host env vars / tokens cannot leak
/// - Zero filesystem / child_process / worker permissions
/// - Isolated V8 context with `require` / `process` absent and `codeGeneration` disabled
/// - Hard 500ms CPU execution timeout against `while (true) {}` DoS
pub fn run_js_override(script: &str, config: &Value) -> RouteResult<Value> {
    let payload = serde_json::json!({
        "config": config,
        "script": script
    });
    let payload_bytes = serde_json::to_vec(&payload).map_err(|e| {
        RouteError::new(
            FailureStage::CompileOverride,
            "Failed serializing config for JS override",
        )
        .with_detail(e.to_string())
    })?;

    let runner = r#"
const fs = require('fs');
const vm = require('vm');
const raw = fs.readFileSync(0, 'utf8');
const { config, script } = JSON.parse(raw);
const sandbox = Object.create(null);
sandbox.config = config;
const ctx = vm.createContext(sandbox, {
  name: 'nodalroute-js-override',
  codeGeneration: { strings: false, wasm: false }
});
const wrapped = '"use strict";\n' + script + '\nif (typeof main !== "function") { throw new Error("JS override must define function main(config)"); }\nJSON.stringify(main(config));';
const outJson = vm.runInContext(wrapped, ctx, { timeout: 500, microtaskMode: 'afterEvaluate' });
if (typeof outJson !== 'string') { throw new Error('main(config) must return a serializable config object'); }
process.stdout.write(outJson);
"#;

    let node_bin = resolve_node_binary()?;

    let mut child = Command::new(node_bin)
        .env_clear()
        .args(["--permission", "-e", runner])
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

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(&payload_bytes).map_err(|e| {
            RouteError::new(
                FailureStage::CompileOverride,
                "Failed sending config to JS override sandbox",
            )
            .with_detail(e.to_string())
        })?;
    }

    // Extra wall-clock guard in Rust in case child hangs before V8 timeout fires
    let deadline = std::time::Instant::now() + Duration::from_millis(1500);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(RouteError::new(
                        FailureStage::CompileOverride,
                        "JS override execution timed out (>500ms CPU limit)",
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                return Err(RouteError::new(
                    FailureStage::CompileOverride,
                    "Failed waiting for JS override sandbox",
                )
                .with_detail(e.to_string()));
            }
        }
    }

    let output = child.wait_with_output().map_err(|e| {
        RouteError::new(
            FailureStage::CompileOverride,
            "JS override sandbox execution failed",
        )
        .with_detail(e.to_string())
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        return Err(RouteError::new(
            FailureStage::CompileOverride,
            "JS override script returned an error",
        )
        .with_detail(stderr));
    }

    serde_json::from_slice::<Value>(&output.stdout).map_err(|e| {
        RouteError::new(
            FailureStage::CompileOverride,
            "JS override returned invalid JSON",
        )
        .with_detail(e.to_string())
    })
}

fn resolve_node_binary() -> RouteResult<std::path::PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join("node");
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    for fixed in [
        "/opt/homebrew/bin/node",
        "/usr/local/bin/node",
        "/usr/bin/node",
    ] {
        let p = std::path::PathBuf::from(fixed);
        if p.is_file() {
            return Ok(p);
        }
    }
    Err(RouteError::new(
        FailureStage::CompileOverride,
        "Node.js runtime not found for JS override sandbox",
    ))
}
