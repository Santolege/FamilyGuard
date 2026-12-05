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
    5. Starts Application Identity service (AppIDSvc) required for AppLocker enforcement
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

Write-Host "[2/7] Preparing Windows client binaries..." -ForegroundColor Cyan
# This service uses fixed names and a fixed ProgramData directory at runtime.
if (([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($InstallDir)) -ne $env:ProgramFiles -or [IO.Path]::GetFileName($InstallDir) -notmatch '^FamilyGuard(?:-[a-zA-Z0-9_-]+)?$') -or $DataDir -ne "$env:ProgramData\FamilyGuard" -or $ServiceName -ne "FamilyGuardService") {
    throw "Use the standard FamilyGuard service name and dedicated install/data directories."
}
if ((Test-Path -LiteralPath $InstallDir) -or (Test-Path -LiteralPath $DataDir) -or (Get-Service $ServiceName -ErrorAction SilentlyContinue)) {
    throw "Clean install required. Review the existing installation and its backup before proceeding."
}
Import-Module AppLocker -ErrorAction Stop
[xml]$effective = Get-AppLockerPolicy -Effective -Xml
if ($effective.DocumentElement.LocalName -ne "AppLockerPolicy" -or $effective.SelectNodes("//RuleCollection[* or @EnforcementMode='Enabled']").Count -gt 0) {
    throw "Existing effective AppLocker policy requires administrator review before this audit installation."
}
$payload = Join-Path $PSScriptRoot 'payload'
New-Item -ItemType Directory -Path $InstallDir | Out-Null
if (Test-Path -LiteralPath $payload -PathType Container) {
    Get-ChildItem -LiteralPath $payload | Copy-Item -Destination $InstallDir -Recurse -ErrorAction Stop
} else {
    $projects = @('FamilyGuard.Service','FamilyGuard.UI')
    if ($IncludeExperimentalBlocker) { $projects += 'FamilyGuard.Blocker' }
    foreach ($project in $projects) {
        dotnet publish "$SolutionRoot\$project\$project.csproj" -c Release -r win-x64 --self-contained ($SelfContained.IsPresent.ToString().ToLowerInvariant()) -o $InstallDir
        if ($LASTEXITCODE -ne 0) { throw "Publishing $project failed ($LASTEXITCODE)." }
    }
}
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'uninstall-service.ps1') -Destination $InstallDir
$launcher = Join-Path $PSScriptRoot 'FamilyGuard.Setup.exe'
if (Test-Path $launcher) { Copy-Item -LiteralPath $launcher -Destination $InstallDir }
Write-Host "[3/7] Hardening $DataDir NTFS ACLs (SYSTEM + Administrators only)..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
icacls $DataDir /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Unable to grant SYSTEM and administrator access." }
icacls $DataDir /inheritance:r | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Unable to protect the data directory." }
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

$appIdSvc = Get-Service -Name AppIDSvc -ErrorAction Stop
if ($appIdSvc.Status -ne "Running") {
    Start-Service -Name AppIDSvc -ErrorAction Stop
}
Get-Service -Name AppIDSvc | Format-Table Name, Status, StartType

Write-Host "[5/7] Generating SHA-256 component integrity manifest & EventLog source..." -ForegroundColor Cyan
$manifest = @{}
foreach ($file in @("FamilyGuard.Service.exe", "FamilyGuard.Core.dll", "FamilyGuard.Service.dll", "FamilyGuard.UI.dll", "FamilyGuard.UI.exe")) {
    $full = Join-Path $InstallDir $file
    if (-not (Test-Path -LiteralPath $full)) { throw "Missing required file: $file" }
    $manifest[$file] = (Get-FileHash -Path $full -Algorithm SHA256).Hash.ToLowerInvariant()
}
$manifest | ConvertTo-Json | Set-Content -Path (Join-Path $InstallDir "manifest.sha256.json") -Encoding UTF8

if (-not [System.Diagnostics.EventLog]::SourceExists($ServiceName)) {
    New-EventLog -LogName Application -Source $ServiceName
    New-Item -Path (Join-Path $DataDir "event-source-created") -ItemType File | Out-Null
}

Write-Host "[6/7] Registering Windows Service '$ServiceName' with automatic crash recovery..." -ForegroundColor Cyan
$serviceExe = Join-Path $InstallDir "FamilyGuard.Service.exe"
sc.exe create $ServiceName binPath= "`"$serviceExe`"" start= auto DisplayName= "FamilyGuard Parental Control Service" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Service registration failed ($LASTEXITCODE)." }
sc.exe description $ServiceName "Local-First parental control service using Windows AppLocker and ETW telemetry." | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Service registration failed ($LASTEXITCODE)." }
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Service registration failed ($LASTEXITCODE)." }
sc.exe failureflag $ServiceName 1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Service registration failed ($LASTEXITCODE)." }

Write-Host "[7/7] Starting $ServiceName (default mode: AuditOnly)..." -ForegroundColor Cyan
New-NetFirewallRule -Name "FamilyGuard-Parent-Private" -DisplayName "FamilyGuard: смартфон родителя" -Direction Inbound -Action Allow -Program $serviceExe -Protocol TCP -LocalPort 48761 -Profile Private -RemoteAddress LocalSubnet -ErrorAction Stop | Out-Null
Start-Service -Name $ServiceName
Get-Service -Name $ServiceName | Format-Table Name, Status, StartType

$registration = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\FamilyGuard'
New-Item -Path $registration -Force | Out-Null
New-ItemProperty $registration -Name DisplayName -Value 'FamilyGuard Parental Control' -Force | Out-Null
New-ItemProperty $registration -Name DisplayVersion -Value '2.1.0' -Force | Out-Null
New-ItemProperty $registration -Name InstallLocation -Value $InstallDir -Force | Out-Null
$uninstaller = Join-Path $InstallDir 'uninstall-service.ps1'
$windowsPowerShell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$command = '"{0}" -NoProfile -ExecutionPolicy RemoteSigned -File "{1}"' -f $windowsPowerShell,$uninstaller

if (Test-Path $launcher) { $command = '"{0}\FamilyGuard.Setup.exe" /uninstall' -f $InstallDir }
New-ItemProperty $registration -Name UninstallString -Value $command -Force | Out-Null
$shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path ([Environment]::GetFolderPath("CommonPrograms")) "FamilyGuard.lnk"))
$shortcut.TargetPath = Join-Path $InstallDir "FamilyGuard.UI.exe"
$shortcut.WorkingDirectory = $InstallDir
$shortcut.Save()
Write-Host "Installation complete! Launch '$InstallDir\FamilyGuard.UI.exe' as Administrator." -ForegroundColor Green
Write-Host "IMPORTANT: FamilyGuard starts in AuditOnly mode. Verify Event ID 8003 logs before switching to Enforced." -ForegroundColor Yellow
