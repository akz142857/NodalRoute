# Intended for a clean, disposable Windows runner.
$ErrorActionPreference = 'Stop'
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
if ($exe.VersionInfo.ProductVersion -notlike "$version*") { throw "Wrong installed version" }
if ((Get-FileHash $exe.FullName).Hash -ne (Get-FileHash target/release/nodalroute-desktop.exe).Hash) {
    throw "Installed file differs from build"
}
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
    Write-Host "NodalRoute $version window, WebView2 and vault verified"
} finally {
    if (!$app.HasExited) { Stop-Process -Id $app.Id -Force; $app.WaitForExit() }
}
Invoke-Installer (Join-Path $root 'uninstall.exe')
for ($i = 0; $i -lt 20 -and (Test-Path $exe.FullName); $i++) { Start-Sleep 1 }
if (Test-Path $exe.FullName) { throw 'Uninstall left the executable behind' }
Get-FileHash $installer.FullName | Format-List
Get-AuthenticodeSignature $installer.FullName | Select-Object Status
