#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Safely uninstalls FamilyGuard after restoring the exact pre-install AppLocker baseline.
.DESCRIPTION
    Refuses to remove FamilyGuard or clear AppLocker if the protected baseline backup is missing or invalid.
    Restores the original AppIDSvc startup state when recorded by the installer.
    Does not remove generic NTFS Deny ACEs because ownership cannot be proven without per-file ACL snapshots.
#>

param(
    [string]$ServiceName = "FamilyGuardService",
    [string]$InstallDir = $(if ($PSScriptRoot -like "$env:ProgramFiles\FamilyGuard*") { $PSScriptRoot } else { "$env:ProgramFiles\FamilyGuard" }),
    [string]$DataDir = "C:\ProgramData\FamilyGuard",
    [switch]$RemoveData
)

$ErrorActionPreference = "Stop"

if (([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($InstallDir)) -ne $env:ProgramFiles -or [IO.Path]::GetFileName($InstallDir) -notmatch '^FamilyGuard(?:-[a-zA-Z0-9_-]+)?$') -or $DataDir -ne "$env:ProgramData\FamilyGuard" -or $ServiceName -ne "FamilyGuardService") {
    throw "Refusing to delete outside the dedicated FamilyGuard installation."
}
foreach ($path in @($InstallDir,$DataDir)) {
    if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Refusing to operate on a redirected installation directory."
    }
}
$baselinePath = Join-Path $DataDir "applocker-baseline-backup.xml"
$serviceBaselinePath = Join-Path $DataDir "appidsvc-baseline.json"

# Preflight before stopping the service or changing Windows configuration.
if (-not (Test-Path -LiteralPath $baselinePath)) {
    throw "SAFE ABORT: AppLocker baseline backup is missing ($baselinePath). FamilyGuard was not removed and no Windows policy was changed."
}
try {
    [xml]$baselineXml = Get-Content -LiteralPath $baselinePath -Raw
} catch {
    throw "SAFE ABORT: AppLocker baseline backup cannot be parsed: $($_.Exception.Message)"
}
if ($baselineXml.DocumentElement.LocalName -ne "AppLockerPolicy") {
    throw "SAFE ABORT: AppLocker backup is not an AppLockerPolicy document. No changes were made."
}

if (Get-Process -Name 'FamilyGuard.UI' -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq (Join-Path $InstallDir 'FamilyGuard.UI.exe') }) {
    throw "Close the FamilyGuard user interface before uninstalling."
}
Write-Host "[1/5] Stopping FamilyGuard service..." -ForegroundColor Cyan
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
$wasRunning = $svc -and $svc.Status -eq "Running"
if ($svc -and $svc.Status -ne "Stopped") {
    Stop-Service -Name $ServiceName -Force -ErrorAction Stop
}

Write-Host "[2/5] Restoring the exact pre-FamilyGuard AppLocker policy..." -ForegroundColor Cyan
try {
    Import-Module AppLocker -ErrorAction Stop
    Set-AppLockerPolicy -XmlPolicy $baselinePath -ErrorAction Stop

    $restoredXml = Get-AppLockerPolicy -Local -Xml -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($restoredXml)) {
        throw "Windows returned an empty local policy after restore."
    }
    [xml]$verifiedRestore = $restoredXml
    if ($verifiedRestore.DocumentElement.OuterXml -cne $baselineXml.DocumentElement.OuterXml) {
        throw "Windows did not return a valid AppLockerPolicy after restore."
    }
    Write-Host "  Original AppLocker baseline restored and read back successfully." -ForegroundColor Green
} catch {
    # Re-enable the service so an interrupted uninstall does not leave FamilyGuard stopped silently.
    if ($svc -and $wasRunning) {
        try { Start-Service -Name $ServiceName -ErrorAction Stop } catch {
            Write-Warning "FamilyGuard service could not be restarted after restore failure: $($_.Exception.Message)"
        }
    }
    throw "RESTORE FAILED. FamilyGuard binaries and baseline backup were preserved. Resolve the policy restore issue before retrying. Details: $($_.Exception.Message)"
}

Write-Host "[3/5] Restoring original AppIDSvc startup state..." -ForegroundColor Cyan
if (Test-Path -LiteralPath $serviceBaselinePath) {
    $serviceBaseline = Get-Content -LiteralPath $serviceBaselinePath -Raw | ConvertFrom-Json
    $startMode = [string]$serviceBaseline.StartMode
    $scStart = switch -Regex ($startMode) {
        "^Auto$" { "auto"; break }
        "^Manual$" { "demand"; break }
        "^Disabled$" { "disabled"; break }
        default { $null }
    }

    if (-not $scStart) { throw "Unknown saved AppIDSvc startup mode." }
    if ((Get-CimInstance Win32_Service -Filter "Name='AppIDSvc'").StartMode -ne $startMode) {
        & sc.exe config appidsvc start= $scStart | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Could not restore AppIDSvc startup mode '$startMode'. FamilyGuard remains installed but stopped."
        }
    
    }

    if ([string]$serviceBaseline.State -eq "Running") {
        Start-Service -Name AppIDSvc -ErrorAction Stop
    } else {
        $appId = Get-Service AppIDSvc
        if ($appId.Status -ne "Stopped") {
            if ($appId.CanStop) { Stop-Service -Name AppIDSvc -ErrorAction Stop }
            else { Write-Warning "Windows protects AppIDSvc from stopping. Its original start mode is restored. Recheck its runtime state after the next normal restart." }
        }
    }
} else {
    Write-Warning "No AppIDSvc baseline was recorded (older installation). Its startup configuration was left unchanged."
}

Write-Host "[4/5] Removing FamilyGuard service..." -ForegroundColor Cyan
if ($svc) {
    & sc.exe delete $ServiceName | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Could not delete service '$ServiceName'. Application binaries and baseline backup were preserved."
    }
    Start-Sleep -Seconds 2
}

Write-Host "[5/5] Cleaning explicitly marked experimental IFEO entries and installed binaries..." -ForegroundColor Cyan
$ifeoRoot = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
Get-ChildItem -Path $ifeoRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $managed = (Get-ItemProperty -Path $_.PSPath -Name "FamilyGuardManaged" -ErrorAction SilentlyContinue).FamilyGuardManaged
    if ($managed -eq 1) {
        Remove-ItemProperty -Path $_.PSPath -Name "Debugger" -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $_.PSPath -Name "FamilyGuardManaged" -ErrorAction SilentlyContinue
        Write-Host "  Removed FamilyGuard-marked experimental IFEO value for $($_.PSChildName)"
    }
}

$fw = Get-NetFirewallRule -Name "FamilyGuard-Parent-Private" -ErrorAction SilentlyContinue
if ($fw -and (($fw | Get-NetFirewallApplicationFilter).Program -eq (Join-Path $InstallDir "FamilyGuard.Service.exe"))) { $fw | Remove-NetFirewallRule }
$link = Join-Path ([Environment]::GetFolderPath("CommonPrograms")) "FamilyGuard.lnk"
if ((Test-Path $link) -and ((New-Object -ComObject WScript.Shell).CreateShortcut($link).TargetPath -eq (Join-Path $InstallDir "FamilyGuard.UI.exe"))) { Remove-Item -LiteralPath $link }
if (Test-Path -LiteralPath $InstallDir) {
    Remove-Item -LiteralPath $InstallDir -Recurse -Force
}
if ((Test-Path (Join-Path $DataDir "event-source-created")) -and [System.Diagnostics.EventLog]::SourceExists($ServiceName)) {
    Remove-EventLog -Source $ServiceName
}
if ($RemoveData -and (Test-Path -LiteralPath $DataDir)) {
    Remove-Item -LiteralPath $DataDir -Recurse -Force
    Write-Host "  Removed FamilyGuard data directory."
}

$registration = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\FamilyGuard'
if ((Test-Path $registration) -and (Get-ItemProperty $registration).InstallLocation -eq $InstallDir) {
    Remove-Item -LiteralPath $registration
}
Write-Warning "Generic NTFS Deny ACEs were not removed: the earlier preview did not preserve exact ACL snapshots, so automatic removal could erase unrelated permissions."
Write-Host "FamilyGuard uninstalled. The original AppLocker policy was restored." -ForegroundColor Green
