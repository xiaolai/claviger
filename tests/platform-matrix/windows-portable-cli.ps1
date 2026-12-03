param([string] $Work)
$ErrorActionPreference = "Stop"

function Invoke-TestCLI([string] $Binary, [string] $Options, [string] $Payload) {
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo.FileName = $Binary
    $process.StartInfo.Arguments = $Options
    $process.StartInfo.UseShellExecute = $false
    $process.StartInfo.CreateNoWindow = $true
    $process.StartInfo.RedirectStandardInput = $true
    $process.StartInfo.RedirectStandardOutput = $true
    $process.StartInfo.RedirectStandardError = $true
    if (-not $process.Start()) { throw "Unable to start the Claviger command." }
    try {
        $process.StandardInput.Write($Payload)
        $process.StandardInput.Close()
        $out = $process.StandardOutput.ReadToEndAsync()
        $err = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(40000)) {
            $process.Kill()
            throw "Claviger command timed out."
        }
        return @{Code=$process.ExitCode; Out=$out.Result.Trim(); Err=$err.Result.Trim()}
    } finally {
        $process.Dispose()
    }
}

try {
    $sdk = Join-Path $Work "sdk-probe.exe"
    $binary = Join-Path $Work "claviger-cli.exe"
    $fixture = Join-Path $Work "claviger-cli-fixture.exe"
    $ca = Join-Path $Work "fixture-ca.crt"
    $path = Join-Path $Work "fixture-config.json"
    $config = [System.IO.File]::ReadAllText($path) | ConvertFrom-Json
    if ($config.url -notmatch "^https://localhost:[0-9]+$" -or $config.primaryEmail -notmatch "^[A-Za-z0-9._@+]+@claviger\.invalid$") {
        throw "Invalid disposable fixture endpoint."
    }
    $proof = Invoke-TestCLI $sdk "" ""
    if ($proof.Code -ne 0) { throw "Native SDK ABI check failed." }
    Write-Output $proof.Out
    $help = Invoke-TestCLI $binary "--help" ""
    if ($help.Code -ne 0 -or -not $help.Out.StartsWith("Usage:") -or $help.Err) { throw "Product help failed." }
    $options = "--server $($config.url) --email $($config.primaryEmail) --credentials-stdin --fixture-ca `"$ca`""
    $refused = Invoke-TestCLI $binary "list $options" ""
    if ($refused.Code -ne 64 -or $refused.Out) { throw "Product accepted fixture trust." }
    $credentials = @{password=$config.password} | ConvertTo-Json -Compress
    $listed = Invoke-TestCLI $fixture "list $options" $credentials
    if ($listed.Code -ne 0 -or $listed.Err) { throw "Fixture vault listing failed with exit $($listed.Code)." }
    $items = ConvertFrom-Json -InputObject $listed.Out
    if ($items.Count -ne 6) { throw "Fixture item count did not match ($($items.Count))." }
    $item = $items | Where-Object {$_.name -eq "Claviger TOTP fixture"}
    $protected = $items | Where-Object {$_.name -eq "Claviger protected fixture"}
    if (-not $item -or -not $protected) { throw "Required fixture records missing." }
    $before = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $otp = Invoke-TestCLI $fixture "totp $($item.id) $options" $credentials
    $after = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if ($otp.Code -ne 0 -or $otp.Err -or $otp.Out -notmatch '^[0-9]{8}$') {
        throw "The verification code command failed with exit $($otp.Code)."
    }
    $gated = Invoke-TestCLI $fixture "totp $($protected.id) $options" $credentials
    if ($gated.Code -ne 77 -or $gated.Out -or -not $gated.Err) { throw "Protected disclosure was not refused." }
    Write-Output (@{before=$before; after=$after; otp=$otp.Out} | ConvertTo-Json -Compress)
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
