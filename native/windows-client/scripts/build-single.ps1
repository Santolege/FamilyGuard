param([Parameter(Mandatory)][string]$Payload,[Parameter(Mandatory)][string]$Output)
$ErrorActionPreference="Stop"
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip=[IO.Path]::ChangeExtension($Output,".zip")
if(Test-Path $zip){throw "Choose an unused archive path."}
$z=[IO.Compression.ZipFile]::Open($zip,"Create")
try {
    $base=(Resolve-Path -LiteralPath $Payload).Path
    foreach($f in Get-ChildItem $base -Recurse -File){
        $relative=$f.FullName.Substring($base.Length+1).Replace('\','/')
        [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z,$f.FullName,"payload/$relative")
    }
    foreach($name in "install-service.ps1","uninstall-service.ps1"){[void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z,(Join-Path $PSScriptRoot $name),$name)}
}finally{$z.Dispose()}
$compiler="$env:SystemRoot\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
& $compiler /nologo /target:winexe /platform:x64 /reference:System.IO.Compression.dll /reference:System.IO.Compression.FileSystem.dll "/win32manifest:$PSScriptRoot\setup.manifest" "/resource:$zip,package" "/out:$Output" "$PSScriptRoot\SingleInstaller.cs"
if($LASTEXITCODE){throw "Installer compilation failed"}
