#requires -Version 7
# Restores, builds and tests one sample scenario, then writes a credential-free report.
param(
    [Parameter(Mandatory)] [ValidateSet('MyOrg', 'Graph', 'Todo', 'B2C', 'B2CTodo', 'Sql')] [string] $Scenario,
    [Parameter(Mandatory)] [string] $Out
)
$ErrorActionPreference = 'Stop'
$required = 'SampleTests.' + @{
    MyOrg   = 'CircuitTest.ConnectedCircuitDisplaysAuthenticatedClaims'
    B2C     = 'CircuitTest.ConnectedCircuitDisplaysAuthenticatedClaims'
    Graph   = 'GraphTest.ProfileReadsMeUsingDelegatedUserRead'
    Todo    = 'TodoTest.TodoPageReadsOwnedItemThroughDelegatedApi'
    B2CTodo = 'B2CTodoTest.ApiRequiresSignInAndClientCanRenderAUser'
    Sql     = 'SqlTest.SqlConnectionUsesDelegatedTokenWithoutConnecting'
}[$Scenario]
$sdk = if ($Scenario -eq 'Sql') { '6.0.428' } else { '7.0.410' }
$env:SAMPLE_BROWSER_CHANNEL = 'msedge'
$env:DOTNET_ROLL_FORWARD = 'LatestPatch'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'

$root = (Resolve-Path "$PSScriptRoot/../..").Path
$project = "tests/Samples/$Scenario/$Scenario.csproj"
$trxDir = Join-Path ([IO.Path]::GetTempPath()) "sample-$Scenario-$PID"
$env:SAMPLE_SERVER_ERRORS = "$trxDir-server.log"
$stage = 'setup'
$compiler = @()
$tests = @()
$server = ''
$passed = $false
Push-Location $root
if (Test-Path global.json) { throw 'A root global.json would override the scenario SDK' }
try {
    @{ sdk = @{ version = $sdk; rollForward = 'disable' } } | ConvertTo-Json | Set-Content global.json
    if ((dotnet --version) -ne $sdk) { throw "SDK $sdk is required" }
    $steps = [ordered]@{
        restore = @('restore', $project)
        build   = @('build', $project, '-c', 'Release', '--no-restore')
        test    = @('test', $project, '-c', 'Release', '--no-build', '--logger', 'trx;LogFileName=offline.trx', '--results-directory', $trxDir)
    }
    foreach ($step in $steps.GetEnumerator()) {
        $stage = $step.Key
        $arguments = $step.Value
        & dotnet @arguments 2>&1 | Tee-Object -Variable lines | Out-Host
        $code = $LASTEXITCODE
        $compiler += @($lines | ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '\berror [A-Z]{2,}\d+:' } |
            ForEach-Object { $_.Replace($root, '').Replace('\', '/').TrimStart('/') } | Select-Object -Unique -First 80)
        if ($stage -eq 'test' -and (Test-Path "$trxDir/offline.trx")) {
            [xml] $trx = Get-Content "$trxDir/offline.trx" -Raw
            $tests = @($trx.TestRun.Results.UnitTestResult | Where-Object { $_ } | ForEach-Object {
                $detail = if ($_.outcome -eq 'Passed') { '' } else { "$($_.Output.ErrorInfo.Message)`n$($_.Output.ErrorInfo.StackTrace)" }
                [ordered]@{ test = $_.testName; outcome = $_.outcome; detail = $detail.Substring(0, [Math]::Min(6000, $detail.Length)) }
            })
        }
        if ($code) { break }
    }
    if (Test-Path $env:SAMPLE_SERVER_ERRORS) {
        $server = Get-Content $env:SAMPLE_SERVER_ERRORS -Raw
        $server = $server.Substring(0, [Math]::Min(12000, $server.Length))
    }
    $passed = !$code -and @($tests | Where-Object test -eq $required).Count -eq 1 -and
        @($tests | Where-Object outcome -ne 'Passed').Count -eq 0
}
catch { Write-Host "::error::$_" }
finally {
    Remove-Item global.json -ErrorAction SilentlyContinue
    Pop-Location
    [ordered]@{
        scenario = $Scenario; status = if ($passed) { 'PASS' } else { 'FAIL' }; stage = $stage; sdk = $sdk
        required = $required; compiler = @($compiler); tests = @($tests); server = $server
    } | ConvertTo-Json -Depth 5 | Set-Content $Out
}
$summary = "$Scenario offline: $(if ($passed) { 'PASS' } else { "FAIL at $stage" }) ($($tests.Count) tests)"
Write-Host $summary
if ($env:GITHUB_STEP_SUMMARY) { $summary >> $env:GITHUB_STEP_SUMMARY }
if (!$passed) { exit 1 }
