param([switch]$Test)

$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$OutDir = Join-Path $Root "out"
if (Test-Path $OutDir) {
    Remove-Item -Recurse -Force $OutDir
}
New-Item -ItemType Directory -Path $OutDir | Out-Null

$Sources = Get-ChildItem -Path (Join-Path $Root "src\main\java") -Recurse -Filter "*.java" | ForEach-Object { $_.FullName }
& javac --release 21 -encoding UTF-8 -d $OutDir $Sources
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Write-Host "Build succeeded -> $OutDir"
if ($Test) {
    $TestSources = Get-ChildItem (Join-Path $Root "src/test/java") -Recurse -Filter "*.java" | ForEach-Object { $_.FullName }
    & javac --release 21 -encoding UTF-8 -cp $OutDir -d $OutDir $TestSources
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Push-Location $Root
    try {
        & java -cp $OutDir com.packetanalyzer.PacketAnalyzerTestSuite
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        Pop-Location
    }
}
Write-Host "Run multi-threaded DPI engine:"
Write-Host "  java -cp out com.packetanalyzer.cli.DpiMtMain src/test/resources/offline.pcap output.pcap --block-domain blocked.test"
