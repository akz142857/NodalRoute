# Intended for a clean, disposable Windows runner.
$ErrorActionPreference = 'Stop'
if (!$IsWindows -or $env:GITHUB_ACTIONS -ne 'true') { throw 'Requires a disposable Windows runner' }
$env:WEBVIEW2_USER_DATA_FOLDER = Join-Path $env:RUNNER_TEMP "WebView-$([guid]::NewGuid())"

$version = (Get-Content apps/desktop/src-tauri/tauri.conf.json -Raw | ConvertFrom-Json).version
$installer = Get-Item "target/release/bundle/nsis/NodalRoute_${version}_x64-setup.exe"
$root = Join-Path $env:LOCALAPPDATA 'NodalRoute'
if (Test-Path $root) { throw "Existing install at $root" }
$env:NODAL_ROUTE_HOME = Join-Path $env:RUNNER_TEMP "NodalRoute test $([guid]::NewGuid())"
New-Item $env:NODAL_ROUTE_HOME -ItemType Directory | Out-Null
'{"auto_start_kernel":false,"auto_update_kernel":false,"auto_eval_interval_mins":0,"check_app_updates_on_startup":false}' |
    Set-Content (Join-Path $env:NODAL_ROUTE_HOME settings.json) -Encoding utf8NoBOM
function Invoke-Installer([string]$File) {
    $process = Start-Process $File -ArgumentList '/S' -PassThru -Wait
    if ($process.ExitCode -ne 0) { throw "Installer failed with $($process.ExitCode)" }
}
Invoke-Installer $installer.FullName
$exe = Get-Item (Join-Path $root 'nodalroute-desktop.exe')
$cores = Join-Path $root 'cores'
$kernel = Join-Path $cores 'sing-box.exe'
python -B scripts/bundle_core.py verify --output $cores
if ($LASTEXITCODE) { throw 'Missing sing-box license or source notice' }
$kernelHash = (Get-FileHash 'apps/desktop/src-tauri/resources/bundled/sing-box.exe').Hash
if ((Get-FileHash $kernel).Hash -ne $kernelHash) { throw 'Installed sing-box differs from build' }
$coreVersion = python -B -c 'from scripts.bundle_core import VERSION; print(VERSION)'
if ($LASTEXITCODE -or (& $kernel version | Select-Object -First 1) -ne "sing-box version $coreVersion") {
    throw 'Unexpected bundled sing-box version'
}
# Validate the actual bundled core with isolated DNS and proxy listeners.
$env:NODAL_ROUTE_TEST_SING_BOX = $kernel
cargo test --locked --release -p singbox-compiler --test lan_dns -- --include-ignored --test-threads=1
if ($LASTEXITCODE) { throw 'Private DNS routing checks failed' }
if ($exe.VersionInfo.ProductVersion -notlike "$version*") { throw "Wrong installed version" }
# Bundling changes the Tauri bundle type from UNK to NSS. Allow only that difference.
@'
from pathlib import Path
import sys
installed, build = [Path(arg).read_bytes() for arg in sys.argv[1:]]
offset = int.from_bytes(installed[60:64], "little")
assert installed[offset:offset + 6] == b"PE\0\0\x64\x86", "Expected AMD64"
if installed != build:
    marker = b"__TAURI_BUNDLE_TYPE_VAR_NSS"
    assert installed.count(marker) == 1
    assert installed.replace(marker, b"__TAURI_BUNDLE_TYPE_VAR_UNK") == build
'@ | python - $exe.FullName target/release/nodalroute-desktop.exe
if ($LASTEXITCODE) { throw 'Installed file differs from build' }
$installedHash = (Get-FileHash $exe.FullName).Hash
$env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = '--force-renderer-accessibility'
$app = Start-Process $exe.FullName -PassThru
try {
    for ($i = 0; $i -lt 45; $i++) {
        Start-Sleep 1
        $app.Refresh()
        if ($app.HasExited) { throw "App exited with $($app.ExitCode)" }
        $web = Get-CimInstance Win32_Process -Filter "ParentProcessId=$($app.Id) AND Name='msedgewebview2.exe'"
        if ($web -and $app.MainWindowHandle -ne 0 -and (Test-Path "$env:NODAL_ROUTE_HOME\profiles")) { break }
    }
    if ($i -eq 45) { throw "Main window, WebView2 or vault initialization failed" }
    $index = Join-Path $env:NODAL_ROUTE_HOME 'kernels.json'
    for ($i = 0; $i -lt 30 -and !(Test-Path $index); $i++) { Start-Sleep 1 }
    $selected = @(Get-Content $index -Raw | ConvertFrom-Json)[0]
    if ($selected.source -ne 'bundled' -or $selected.version -ne $coreVersion -or $selected.sha256 -ne $kernelHash) {
        throw 'First launch did not select the installed core'
    }
    powershell.exe -NoProfile -NonInteractive -File scripts/test-windows-ui.ps1 -AppId $app.Id -AppVersion $version
    $webFailed = $LASTEXITCODE -ne 0
    $second = Start-Process $exe.FullName -PassThru
    if (!$second.WaitForExit(10000) -or $second.ExitCode -ne 0 -or $app.HasExited) {
        throw 'Duplicate launch did not preserve the original instance'
    }
    Write-Host "NodalRoute $version window, WebView2, vault and single-instance lock verified"
} finally {
    $env:WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS = $null
    if (!$app.HasExited) { Stop-Process -Id $app.Id -Force; $app.WaitForExit() }
}
# A disposable key is used only by the test harness. Ship only the unsigned installer to the signing host.
$env:TAURI_SIGNING_PRIVATE_KEY_PATH = Join-Path $env:RUNNER_TEMP 'test-signing.key'
$env:NODALROUTE_UPDATE_DIR = $installer.DirectoryName
node apps/desktop/node_modules/@tauri-apps/cli/tauri.js signer generate --ci -w $env:TAURI_SIGNING_PRIVATE_KEY_PATH | Out-Null
if ($LASTEXITCODE) { throw 'Test key generation failed' }
$env:NODALROUTE_TEST_PUBLIC_KEY = (Get-Content "$env:TAURI_SIGNING_PRIVATE_KEY_PATH.pub" -Raw).Trim()
python scripts/windows-update.py $env:NODALROUTE_UPDATE_DIR
if ($LASTEXITCODE) { throw 'Test signing failed' }
cargo test --locked --release -p nodalroute-desktop --bin nodalroute-desktop updates::tests::signed_windows_installer -- --exact --ignored --nocapture
if ($LASTEXITCODE) { throw 'Signed updater handoff failed' }
$restarted = $null
for ($i = 0; $i -lt 90; $i++) {
    Start-Sleep 1
    $restarted = Get-Process -Name 'nodalroute-desktop' -ErrorAction SilentlyContinue |
        Where-Object { $_.Path -eq $exe.FullName -and $_.Id -ne $app.Id -and $_.MainWindowHandle -ne 0 } | Select-Object -First 1
    if ($restarted) { break }
}
if (!$restarted -or (Get-FileHash $exe.FullName).Hash -ne $installedHash) { throw 'NSIS did not restart the expected application' }
if ((Get-FileHash $kernel).Hash -ne $kernelHash) { throw 'NSIS update lost the bundled kernel' }
Write-Host "Test version 0.0.0 to $version with signed NSIS handoff and relaunch. PIDs $($app.Id) and $($restarted.Id)"
Stop-Process -Id $restarted.Id -Force
$restarted.WaitForExit()
Invoke-Installer (Join-Path $root 'uninstall.exe')
for ($i = 0; $i -lt 20 -and (Test-Path $exe.FullName); $i++) { Start-Sleep 1 }
if ((Test-Path $exe.FullName) -or (Test-Path $kernel)) { throw 'Uninstall left an executable behind' }
Get-FileHash $installer.FullName | Format-List
Get-AuthenticodeSignature $installer.FullName | Select-Object Status
if ($webFailed) { throw "WebView verification failed" }
