# Use Windows PowerShell (Desktop) for UIAutomationClient. No debug port or app test API.
param([int]$AppId, [string]$AppVersion)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { throw 'Requires a disposable Windows runner' }
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$window = [System.Windows.Automation.AutomationElement]::FromHandle((Get-Process -Id $AppId).MainWindowHandle)
$descendants = [System.Windows.Automation.TreeScope]::Descendants
$condition = [System.Windows.Automation.Condition]::TrueCondition
$button = [System.Windows.Automation.ControlType]::Button
$opened = $false
$last = ''
for ($i = 0; $i -lt 45; $i++) {
    Start-Sleep -Seconds 1
    $nodes = $window.FindAll($descendants, $condition)
    $names = @()
    $versionButton = $null
    foreach ($node in $nodes) {
        try {
            $item = $node.Current
            if (!$item.Name) { continue }
            $names += $item.Name
            if ($item.ControlType -eq $button -and $item.Name.Contains($AppVersion)) {
                $versionButton = $node
            }
        } catch [System.Windows.Automation.ElementNotAvailableException] { continue }
    }
    $summary = "$($nodes.Count) accessible elements, sample: " + (($names | Select-Object -First 8) -join ' / ')
    if ($last -ne $summary) { Write-Host $summary; $last = $summary }
    if (!$opened) {
        if (!$versionButton -or !($names -like '*Windows*')) { continue }
        if ($names -match '\bTUN\b') { throw ("Unexpected TUN in overview: " + ($names -match '\bTUN\b')) }
        $action = $versionButton.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern)
        $action.Invoke()
        $opened = $true
        Write-Host 'Found Windows proxy control and invoked version button'
    } elseif (($names -like '*GitHub Releases*') -and ($names -like "*$AppVersion*")) {
        # Updates settings are only rendered after the native settings IPC returns.
        Write-Host "Verified installed overview and loaded update settings for $AppVersion"
        exit 0
    }
}
throw "Expected Windows overview and update settings. Last observation: $last"
