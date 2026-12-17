param(
    [string]$BuildveilPath = (Join-Path $PSScriptRoot "..\buildveil.exe")
)

$ErrorActionPreference = "Stop"
$BuildveilPath = [System.IO.Path]::GetFullPath($BuildveilPath)
if (-not (Test-Path -LiteralPath $BuildveilPath -PathType Leaf)) {
    throw "Buildveil executable not found: $BuildveilPath"
}

function Invoke-BuildveilCaptured {
    param(
        [Parameter(Mandatory = $true)][string]$ArgumentLine,
        [Parameter(Mandatory = $true)][string]$StdOutPath,
        [Parameter(Mandatory = $true)][string]$StdErrPath
    )

    # Use Start-Process rather than invoking the native executable directly.
    # Windows PowerShell 5.1 can promote native stderr output to NativeCommandError
    # records; with ErrorActionPreference=Stop, that can abort this test even
    # when Buildveil intentionally writes a unified diff to stderr and exits 0.
    $process = Start-Process `
        -FilePath $BuildveilPath `
        -ArgumentList $ArgumentLine `
        -Wait `
        -PassThru `
        -NoNewWindow `
        -RedirectStandardOutput $StdOutPath `
        -RedirectStandardError $StdErrPath

    return [int]$process.ExitCode
}

$testId = [guid]::NewGuid().ToString("N")
$context = Join-Path $env:TEMP ("buildveil-crlf-remediation-" + $testId)
$captureRoot = Join-Path $env:TEMP ("buildveil-crlf-capture-" + $testId)
New-Item -ItemType Directory -Path $context -Force | Out-Null
New-Item -ItemType Directory -Path $captureRoot -Force | Out-Null
$completed = $false

try {
    [System.IO.File]::WriteAllText(
        (Join-Path $context "Dockerfile"),
        "FROM scratch`r`n",
        [System.Text.Encoding]::ASCII
    )

    $ignorePath = Join-Path $context ".dockerignore"
    [System.IO.File]::WriteAllText(
        $ignorePath,
        ".env`r`ncache/`r`n",
        [System.Text.Encoding]::ASCII
    )

    [System.IO.File]::WriteAllText(
        (Join-Path $context "exposed-config.txt"),
        "API_TOKEN=crlf-remediation-test-secret-123456789`r`n",
        [System.Text.Encoding]::ASCII
    )

    # Keep process-capture files OUTSIDE the directory being scanned. If logs
    # are written inside the build context, Buildveil correctly inventories
    # them and remediation may propose ignoring the test's own output files.
    $previewOut = Join-Path $captureRoot "preview.stdout"
    $previewErr = Join-Path $captureRoot "preview.stderr"
    $beforePreview = (Get-FileHash -LiteralPath $ignorePath -Algorithm SHA256).Hash

    $previewExit = Invoke-BuildveilCaptured `
        -ArgumentLine ("scan `"$context`" -fix -dry-run -fail-on none") `
        -StdOutPath $previewOut `
        -StdErrPath $previewErr

    if ($previewExit -ne 0) {
        throw "Dry-run exited with code $previewExit. See $previewErr"
    }

    $preview = [System.IO.File]::ReadAllText($previewOut) + [System.IO.File]::ReadAllText($previewErr)
    $afterPreview = (Get-FileHash -LiteralPath $ignorePath -Algorithm SHA256).Hash
    if ($beforePreview -ne $afterPreview) {
        throw "Dry-run modified .dockerignore"
    }
    if ($preview -notmatch '(?m)^\+exposed-config\.txt\s*$') {
        throw "Dry-run did not propose exposed-config.txt"
    }
    if ($preview -match '(?m)^\+\.env\s*$' -or $preview -match '(?m)^\+cache/\s*$') {
        throw "Dry-run proposed a rule that already exists"
    }

    $applyOut = Join-Path $captureRoot "apply.stdout"
    $applyErr = Join-Path $captureRoot "apply.stderr"
    $applyExit = Invoke-BuildveilCaptured `
        -ArgumentLine ("scan `"$context`" -fix -fail-on none") `
        -StdOutPath $applyOut `
        -StdErrPath $applyErr

    if ($applyExit -ne 0) {
        throw "Automatic remediation exited with code $applyExit. See $applyErr"
    }

    $expected = [System.Text.Encoding]::ASCII.GetBytes(".env`r`ncache/`r`nexposed-config.txt`r`n")
    $actual = [System.IO.File]::ReadAllBytes($ignorePath)
    if ([Convert]::ToBase64String($actual) -ne [Convert]::ToBase64String($expected)) {
        throw "CRLF preservation or exact rule insertion failed. Actual bytes: $($actual.Length); expected: $($expected.Length)"
    }

    $beforeSecond = (Get-FileHash -LiteralPath $ignorePath -Algorithm SHA256).Hash
    $secondExit = Invoke-BuildveilCaptured `
        -ArgumentLine ("scan `"$context`" -fix -fail-on none") `
        -StdOutPath (Join-Path $captureRoot "second.stdout") `
        -StdErrPath (Join-Path $captureRoot "second.stderr")

    if ($secondExit -ne 0) {
        throw "Second remediation exited with code $secondExit"
    }

    $afterSecond = (Get-FileHash -LiteralPath $ignorePath -Algorithm SHA256).Hash
    if ($beforeSecond -ne $afterSecond) {
        throw "Second remediation changed .dockerignore; idempotency failed"
    }

    Write-Host "Dry-run non-destructive: PASS" -ForegroundColor Green
    Write-Host "Existing-rule deduplication: PASS" -ForegroundColor Green
    Write-Host "CRLF byte preservation: PASS" -ForegroundColor Green
    Write-Host "No artificial blank line: PASS" -ForegroundColor Green
    Write-Host "Second-run idempotency: PASS" -ForegroundColor Green
    $completed = $true
}
finally {
    if ($completed) {
        if (Test-Path -LiteralPath $context) {
            Remove-Item -LiteralPath $context -Recurse -Force
        }
        if (Test-Path -LiteralPath $captureRoot) {
            Remove-Item -LiteralPath $captureRoot -Recurse -Force
        }
    }
    else {
        Write-Warning "Remediation test context retained: $context"
        Write-Warning "Process output retained separately: $captureRoot"
    }
}
