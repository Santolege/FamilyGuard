#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Cleanly uninstalls FamilyGuardService and restores all FamilyGuard-managed IFEO registry locks.
#>

param(
    [string]$ServiceName = "FamilyGuardService",
    [string]$InstallDir = "C:\Program Files\FamilyGuard",
    [switch]$RemoveData
)

$ErrorActionPreference = "Stop"

Write-Host "[1/3] Stopping and removing Windows Service '$ServiceName'..." -ForegroundColor Cyan
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne "Stopped") { Stop-Service -Name $ServiceName -Force }
    sc.exe delete $ServiceName | Out-Null
    Start-Sleep -Seconds 2
}

Write-Host "[2/3] Removing FamilyGuard-managed HKLM IFEO Debugger entries..." -ForegroundColor Cyan
$ifeoRoot = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
Get-ChildItem -Path $ifeoRoot -ErrorAction SilentlyContinue | ForEach-Object {
    $managed = (Get-ItemProperty -Path $_.PSPath -Name "FamilyGuardManaged" -ErrorAction SilentlyContinue).FamilyGuardManaged
    if ($managed -eq 1) {
        Remove-ItemProperty -Path $_.PSPath -Name "Debugger" -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $_.PSPath -Name "FamilyGuardManaged" -ErrorAction SilentlyContinue
        Write-Host "  Restored IFEO for $($_.PSChildName)"
    }
}

Write-Host "[3/3] Cleaning up program files..." -ForegroundColor Cyan
if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force
}
if ($RemoveData -and (Test-Path "C:\ProgramData\FamilyGuard")) {
    Remove-Item -Path "C:\ProgramData\FamilyGuard" -Recurse -Force
}

Write-Host "FamilyGuard Windows Client cleanly uninstalled." -ForegroundColor Green
