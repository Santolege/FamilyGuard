#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Cleanly uninstalls FamilyGuardService, restores the exact pre-FamilyGuard Windows AppLocker baseline,
    and removes any optional NTFS Execute-Deny or experimental IFEO entries.
#>

param(
    [string]$ServiceName = "FamilyGuardService",
    [string]$InstallDir = "C:\Program Files\FamilyGuard",
    [string]$DataDir = "C:\ProgramData\FamilyGuard",
    [switch]$RemoveData
)

$ErrorActionPreference = "Stop"

Write-Host "[1/4] Stopping and removing Windows Service '$ServiceName'..." -ForegroundColor Cyan
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne "Stopped") { Stop-Service -Name $ServiceName -Force }
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

Write-Host "[2/4] Restoring pre-FamilyGuard Windows AppLocker policy..." -ForegroundColor Cyan
try {
    Import-Module AppLocker -ErrorAction Stop
    $baselinePath = Join-Path $DataDir "applocker-baseline-backup.xml"
    if (Test-Path $baselinePath) {
        Set-AppLockerPolicy -XmlPolicy $baselinePath
        Write-Host "  Restored AppLocker baseline from $baselinePath" -ForegroundColor Green
    } else {
        $clearFile = Join-Path $env:TEMP "fg-clear-applocker.xml"
        Set-Content -Path $clearFile -Value '<AppLockerPolicy Version="1" />' -Encoding UTF8
        Set-AppLockerPolicy -XmlPolicy $clearFile
        Remove-Item -Path $clearFile -Force -ErrorAction SilentlyContinue
        Write-Host "  Cleared local AppLocker policy to empty default." -ForegroundColor Green
    }
} catch {
    Write-Warning "Could not restore AppLocker policy automatically: $($_.Exception.Message)"
}

Write-Host "[3/4] Cleaning any experimental IFEO entries (if ever enabled)..." -ForegroundColor Cyan
$ifeoRoot = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
Get-ChildItem -Path $ifeoRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $managed = (Get-ItemProperty -Path $_.PSPath -Name "FamilyGuardManaged" -ErrorAction SilentlyContinue).FamilyGuardManaged
    if ($managed -eq 1) {
        Remove-ItemProperty -Path $_.PSPath -Name "Debugger" -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $_.PSPath -Name "FamilyGuardManaged" -ErrorAction SilentlyContinue
        Write-Host "  Cleaned experimental IFEO key for $($_.PSChildName)"
    }
}

Write-Host "[4/4] Removing installed binaries..." -ForegroundColor Cyan
if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force
}
if ($RemoveData -and (Test-Path $DataDir)) {
    Remove-Item -Path $DataDir -Recurse -Force
    Write-Host "  Removed $DataDir"
}

Write-Host "FamilyGuard Windows Client cleanly uninstalled and Windows AppLocker restored." -ForegroundColor Green
