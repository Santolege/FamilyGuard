#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Builds, installs, secures, and starts FamilyGuard Windows Client (.NET 10 LTS).
.DESCRIPTION
    1. Publishes FamilyGuard.Service, FamilyGuard.Blocker, and FamilyGuard.UI to C:\Program Files\FamilyGuard
    2. Creates C:\ProgramData\FamilyGuard with strict NTFS DACL (SYSTEM + Administrators FullControl only)
    3. Generates SHA-256 component integrity manifest (manifest.sha256.json)
    4. Installs FamilyGuardService as an automatic LocalSystem Windows Service
    5. Configures Windows Service Recovery (automatic restart on unexpected crash)
#>

param(
    [string]$InstallDir = "C:\Program Files\FamilyGuard",
    [string]$DataDir = "C:\ProgramData\FamilyGuard",
    [string]$ServiceName = "FamilyGuardService"
)

$ErrorActionPreference = "Stop"
$SolutionRoot = Split-Path -Parent $PSScriptRoot

Write-Host "[1/6] Publishing .NET 10 LTS binaries..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

dotnet publish "$SolutionRoot\FamilyGuard.Service\FamilyGuard.Service.csproj" -c Release -r win-x64 --self-contained false -o $InstallDir
dotnet publish "$SolutionRoot\FamilyGuard.Blocker\FamilyGuard.Blocker.csproj" -c Release -r win-x64 --self-contained false -o $InstallDir
dotnet publish "$SolutionRoot\FamilyGuard.UI\FamilyGuard.UI.csproj" -c Release -r win-x64 --self-contained false -o $InstallDir

Write-Host "[2/6] Hardening $DataDir NTFS ACLs (SYSTEM + Administrators only)..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
icacls $DataDir /inheritance:r | Out-Null
icacls $DataDir /grant "NT AUTHORITY\SYSTEM:(OI)(CI)F" "BUILTIN\Administrators:(OI)(CI)F" | Out-Null

Write-Host "[3/6] Generating SHA-256 component integrity manifest..." -ForegroundColor Cyan
$manifest = @{}
foreach ($file in @("FamilyGuard.Service.exe", "FamilyGuard.Core.dll", "FamilyGuard.Blocker.exe", "FamilyGuard.UI.exe")) {
    $full = Join-Path $InstallDir $file
    if (Test-Path $full) {
        $manifest[$file] = (Get-FileHash -Path $full -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}
$manifest | ConvertTo-Json | Set-Content -Path (Join-Path $InstallDir "manifest.sha256.json") -Encoding UTF8

Write-Host "[4/6] Registering Windows Service '$ServiceName'..." -ForegroundColor Cyan
$serviceExe = Join-Path $InstallDir "FamilyGuard.Service.exe"
$existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existing) {
    if ($existing.Status -ne "Stopped") { Stop-Service -Name $ServiceName -Force }
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

sc.exe create $ServiceName binPath= "`"$serviceExe`"" start= auto DisplayName= "FamilyGuard Parental Control Service" | Out-Null
sc.exe description $ServiceName "Local-First parental control service enforcing application schedules and pre-execution blocks." | Out-Null

Write-Host "[5/6] Configuring Windows Service Recovery (auto-restart on crash)..." -ForegroundColor Cyan
sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
sc.exe failureflag $ServiceName 1 | Out-Null

Write-Host "[6/6] Starting $ServiceName..." -ForegroundColor Cyan
Start-Service -Name $ServiceName
Get-Service -Name $ServiceName | Format-Table Name, Status, StartType

Write-Host "Installation complete! Launch '$InstallDir\FamilyGuard.UI.exe' as Administrator to configure games and schedule." -ForegroundColor Green
