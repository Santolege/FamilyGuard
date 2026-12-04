#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Installs and configures FamilyGuard Windows Client 2.1 (.NET 10 LTS + Windows AppLocker + ETW).
.DESCRIPTION
    1. Checks Windows 10/11 build & KB 5024351 compatibility (prints honest .NET 10 LTS support tier)
    2. Publishes FamilyGuard.Service and FamilyGuard.UI to C:\Program Files\FamilyGuard
       (Experimental FamilyGuard.Blocker is NOT deployed unless -IncludeExperimentalBlocker is passed)
    3. Hardens C:\ProgramData\FamilyGuard NTFS DACL (SYSTEM + Administrators FullControl only)
    4. Backs up existing local Windows AppLocker policy to applocker-baseline-backup.xml before changes
    5. Configures and starts Application Identity service (AppIDSvc) required for AppLocker enforcement
    6. Registers Windows Event Log source, generates manifest.sha256.json, installs FamilyGuardService
       with automatic crash recovery (sc.exe failure), and starts in SAFE AuditOnly mode by default.
#>

param(
    [string]$InstallDir = "C:\Program Files\FamilyGuard",
    [string]$DataDir = "C:\ProgramData\FamilyGuard",
    [string]$ServiceName = "FamilyGuardService",
    [switch]$SelfContained,
    [switch]$IncludeExperimentalBlocker
)

$ErrorActionPreference = "Stop"
$SolutionRoot = Split-Path -Parent $PSScriptRoot

Write-Host "[1/7] Checking Windows OS & AppLocker KB 5024351 compatibility..." -ForegroundColor Cyan
$cv = Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
$build = [int]$cv.CurrentBuildNumber
$ubr = [int]$cv.UBR
$edition = $cv.EditionID
$isWin11 = $build -ge 22000
Write-Host "  Detected: $($cv.ProductName) ($edition), Build $build.$ubr"
if ($isWin11) {
    Write-Host "  .NET 10 LTS & AppLocker: Officially supported on Windows 11 ($edition)." -ForegroundColor Green
} elseif ($build -ge 19041 -and ($edition -match "EnterpriseS|IoTEnterpriseS")) {
    Write-Host "  .NET 10 LTS & AppLocker: Supported Windows 10 LTSC channel." -ForegroundColor Green
} elseif ($build -ge 19041) {
    Write-Warning "Windows 10 ($edition) is outside Microsoft's official .NET 10 LTS matrix (recommended: Windows 11 or -SelfContained). AppLocker requires KB 5024351 (UBR >= 2728; current UBR=$ubr)."
} else {
    throw "Unsupported Windows build $build. Minimum required: Windows 10 2004 (19041) with KB 5024351 or Windows 11."
}

Write-Host "[2/7] Publishing .NET 10 LTS binaries (SelfContained=$($SelfContained.IsPresent))..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$scArg = if ($SelfContained) { "true" } else { "false" }

dotnet publish "$SolutionRoot\FamilyGuard.Service\FamilyGuard.Service.csproj" -c Release -r win-x64 --self-contained $scArg -o $InstallDir
dotnet publish "$SolutionRoot\FamilyGuard.UI\FamilyGuard.UI.csproj" -c Release -r win-x64 --self-contained $scArg -o $InstallDir
if ($IncludeExperimentalBlocker) {
    Write-Warning "Deploying isolated experimental FamilyGuard.Blocker (opt-in only; disabled by default)."
    dotnet publish "$SolutionRoot\FamilyGuard.Blocker\FamilyGuard.Blocker.csproj" -c Release -r win-x64 --self-contained $scArg -o $InstallDir
}

Write-Host "[3/7] Hardening $DataDir NTFS ACLs (SYSTEM + Administrators only)..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
icacls $DataDir /inheritance:r | Out-Null
icacls $DataDir /grant "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null

Write-Host "[4/7] Backing up AppLocker policy and original AppIDSvc startup state..." -ForegroundColor Cyan
$baselinePath = Join-Path $DataDir "applocker-baseline-backup.xml"
$serviceBaselinePath = Join-Path $DataDir "appidsvc-baseline.json"

# Never continue if the existing policy cannot be read and validated. An empty fallback could erase
# policies that were already present before FamilyGuard was installed.
if (-not (Test-Path -LiteralPath $baselinePath)) {
    Import-Module AppLocker -ErrorAction Stop
    $existingXml = Get-AppLockerPolicy -Local -Xml -ErrorAction Stop
    if ([string]::IsNullOrWhiteSpace($existingXml)) {
        throw "ABORTING: Get-AppLockerPolicy returned no XML. Existing Windows policy cannot be safely backed up."
    }
    try {
        [xml]$validatedBaseline = $existingXml
    } catch {
        throw "ABORTING: the existing AppLocker policy is not valid XML: $($_.Exception.Message)"
    }
    if ($validatedBaseline.DocumentElement.LocalName -ne "AppLockerPolicy") {
        throw "ABORTING: Get-AppLockerPolicy did not return an AppLockerPolicy document."
    }

    $tempBaseline = "$baselinePath.tmp"
    [System.IO.File]::WriteAllText($tempBaseline, $existingXml, [System.Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $tempBaseline -Destination $baselinePath -Force
    Write-Host "  Saved and validated pre-FamilyGuard AppLocker baseline."
} else {
    try {
        [xml]$validatedBaseline = Get-Content -LiteralPath $baselinePath -Raw
    } catch {
        throw "ABORTING: the existing FamilyGuard AppLocker baseline backup is unreadable: $($_.Exception.Message)"
    }
    if ($validatedBaseline.DocumentElement.LocalName -ne "AppLockerPolicy") {
        throw "ABORTING: the existing FamilyGuard AppLocker baseline is not valid AppLockerPolicy XML."
    }
}

if (-not (Test-Path -LiteralPath $serviceBaselinePath)) {
    $appIdService = Get-CimInstance Win32_Service -Filter "Name='AppIDSvc'"
    if (-not $appIdService) {
        throw "ABORTING: Windows Application Identity service (AppIDSvc) was not found."
    }
    @{
        StartMode = [string]$appIdService.StartMode
        State = [string]$appIdService.State
    } | ConvertTo-Json | Set-Content -LiteralPath $serviceBaselinePath -Encoding UTF8
}

# Preserve the pre-install startup configuration for an exact uninstall.
$scConfig = & sc.exe config appidsvc start= auto
if ($LASTEXITCODE -ne 0) {
    throw "Unable to configure AppIDSvc. sc.exe exit code: $LASTEXITCODE"
}
$appIdSvc = Get-Service -Name AppIDSvc -ErrorAction Stop
if ($appIdSvc.Status -ne "Running") {
    Start-Service -Name AppIDSvc -ErrorAction Stop
}
Get-Service -Name AppIDSvc | Format-Table Name, Status, StartType

Write-Host "[5/7] Generating SHA-256 component integrity manifest & EventLog source..." -ForegroundColor Cyan
$manifest = @{}
foreach ($file in @("FamilyGuard.Service.exe", "FamilyGuard.Core.dll", "FamilyGuard.UI.exe")) {
    $full = Join-Path $InstallDir $file
    if (Test-Path $full) {
        $manifest[$file] = (Get-FileHash -Path $full -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
$manifest | ConvertTo-Json | Set-Content -Path (Join-Path $InstallDir "manifest.sha256.json") -Encoding UTF8

if (-not [System.Diagnostics.EventLog]::SourceExists($ServiceName)) {
    New-EventLog -LogName Application -Source $ServiceName
}

Write-Host "[6/7] Registering Windows Service '$ServiceName' with automatic crash recovery..." -ForegroundColor Cyan
$serviceExe = Join-Path $InstallDir "FamilyGuard.Service.exe"
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne "Stopped") { Stop-Service -Name $ServiceName -Force }
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

sc.exe create $ServiceName binPath= "`"$serviceExe`"" start= auto DisplayName= "FamilyGuard Parental Control Service" | Out-Null
sc.exe description $ServiceName "Local-First parental control service using Windows AppLocker and ETW telemetry." | Out-Null
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
sc.exe failureflag $ServiceName 1 | Out-Null

Write-Host "[7/7] Starting $ServiceName (default mode: AuditOnly)..." -ForegroundColor Cyan
Start-Service -Name $ServiceName
Get-Service -Name $ServiceName | Format-Table Name, Status, StartType

Write-Host "Installation complete! Launch '$InstallDir\FamilyGuard.UI.exe' as Administrator." -ForegroundColor Green
Write-Host "IMPORTANT: FamilyGuard starts in AuditOnly mode. Verify Event ID 8003 logs before switching to Enforced." -ForegroundColor Yellow
