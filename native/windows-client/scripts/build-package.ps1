param([Parameter(Mandatory)][string]$OutputDirectory)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$output = [IO.Path]::GetFullPath($OutputDirectory)
if (Test-Path -LiteralPath $output) { throw "Choose a new output directory." }
New-Item -ItemType Directory -Path $output | Out-Null
Push-Location $root
try {
    dotnet test FamilyGuard.Tests -c Release -r win-x64 --filter 'Category!=WindowsVM'
    if ($LASTEXITCODE) { throw "Tests failed." }
    foreach ($project in 'FamilyGuard.Service','FamilyGuard.UI') {
        dotnet publish $project -c Release -r win-x64 --self-contained true -o (Join-Path $output 'payload')
        if ($LASTEXITCODE) { throw "Publishing $project failed." }
    }
    $compiler = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    & $compiler /nologo /platform:x64 "/win32manifest:$PSScriptRoot\setup.manifest" "/out:$output\FamilyGuard.Setup.exe" "$PSScriptRoot\Setup.cs"
    if ($LASTEXITCODE) { throw "Installer compilation failed." }
    Copy-Item -LiteralPath "$PSScriptRoot\install-service.ps1","$PSScriptRoot\uninstall-service.ps1" -Destination $output
    & (Join-Path $PSScriptRoot "build-single.ps1") -Payload (Join-Path $output "payload") -Output (Join-Path $output "FamilyGuard-Windows.exe")
} finally { Pop-Location }
