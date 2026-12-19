[CmdletBinding()]
param(
    [switch]$SkipVSIX,
    [switch]$SkipDocker,
    [switch]$SkipGoReleaser
)

$ErrorActionPreference = "Stop"

$script:Root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $script:Root

$script:Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$script:RunRoot = Join-Path $env:TEMP ("buildveil-final-validation-" + $script:Timestamp)
$script:LogRoot = Join-Path $script:RunRoot "logs"
$script:Results = New-Object 'System.Collections.Generic.List[object]'
$script:Utf8 = New-Object System.Text.UTF8Encoding($false)
$script:StageNumber = 0

$exeSuffix = if ($env:OS -eq "Windows_NT") { ".exe" } else { "" }
$script:BuiltCli = Join-Path $script:RunRoot ("buildveil" + $exeSuffix)

$SdkRoot = Join-Path $script:Root "sdk\javascript"
$ExtensionRoot = Join-Path $script:Root "vscode-extension"
$VsixTestRoot = Join-Path $ExtensionRoot "test"
$Checklist = Join-Path $script:Root "docs\V1_RELEASE_CHECKLIST.md"

New-Item -ItemType Directory -Path $script:LogRoot -Force | Out-Null

function Add-Result {
    param(
        [string]$Name,
        [string]$Status,
        [string]$Detail = "",
        [string]$Log = ""
    )

    $script:Results.Add([pscustomobject]@{
        Name = $Name
        Status = $Status
        Detail = $Detail
        Log = $Log
    }) | Out-Null
}

function Add-Skip {
    param([string]$Name, [string]$Reason)

    Add-Result -Name $Name -Status "SKIP" -Detail $Reason
    Write-Host ("    SKIP: " + $Reason) -ForegroundColor Yellow
}

function Invoke-Native {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,

        [string[]]$Arguments = @(),

        [string]$WorkingDirectory = $script:Root,

        [hashtable]$Environment = @{}
    )

    $savedEnvironment = @{}
    $locationChanged = $false
    $previousPreference = $ErrorActionPreference

    try {
        foreach ($key in $Environment.Keys) {
            $savedEnvironment[$key] = [Environment]::GetEnvironmentVariable($key, "Process")
            [Environment]::SetEnvironmentVariable($key, [string]$Environment[$key], "Process")
        }

        if ($WorkingDirectory) {
            if (-not (Test-Path -LiteralPath $WorkingDirectory -PathType Container)) {
                throw ("Working directory does not exist: " + $WorkingDirectory)
            }

            Push-Location -LiteralPath $WorkingDirectory
            $locationChanged = $true
        }

        # In Windows PowerShell 5.1 native stderr can become a PowerShell
        # error record. Capture it without treating a warning as a failure.
        $ErrorActionPreference = "Continue"
        $nativeOutput = @(& $FilePath @Arguments 2>&1)
        $nativeCode = $LASTEXITCODE

        $lines = @(
            $nativeOutput | ForEach-Object {
                if ($_ -is [System.Management.Automation.ErrorRecord]) {
                    $_.ToString()
                }
                else {
                    [string]$_
                }
            }
        )

        if ($null -eq $nativeCode) {
            $nativeCode = 0
        }

        if ($nativeCode -ne 0) {
            $details = $lines -join "`n"
            throw ("Command exited with code " + $nativeCode + ": " + $FilePath +
                " " + ($Arguments -join " ") + "`n" + $details)
        }

        return $lines
    }
    finally {
        if ($locationChanged) {
            Pop-Location
        }

        foreach ($key in $savedEnvironment.Keys) {
            [Environment]::SetEnvironmentVariable($key, $savedEnvironment[$key], "Process")
        }

        $ErrorActionPreference = $previousPreference
    }
}

function Invoke-Stage {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [scriptblock]$Action
    )

    $script:StageNumber++
    $safeName = $Name -replace '[^a-zA-Z0-9_-]', '-'
    $logPath = Join-Path $script:LogRoot ("{0:D2}-{1}.log" -f $script:StageNumber, $safeName)

    [System.IO.File]::WriteAllText($logPath, "", $script:Utf8)

    Write-Host ""
    Write-Host ("[{0:D2}] {1}" -f $script:StageNumber, $Name) -ForegroundColor Cyan

    try {
        & $Action 2>&1 | ForEach-Object {
            if ($_ -is [System.Management.Automation.ErrorRecord]) {
                $line = $_.ToString()
            }
            else {
                $line = [string]$_
            }

            [System.IO.File]::AppendAllText(
                $logPath,
                $line + [Environment]::NewLine,
                $script:Utf8
            )

            Write-Host ("    " + $line)
        }

        Add-Result -Name $Name -Status "PASS" `
            -Detail "Completed successfully." -Log $logPath

        Write-Host "    PASS" -ForegroundColor Green
    }
    catch {
        $message = $_.Exception.Message

        [System.IO.File]::AppendAllText(
            $logPath,
            "`r`nFAIL: " + $message + "`r`n",
            $script:Utf8
        )

        Add-Result -Name $Name -Status "FAIL" `
            -Detail $message -Log $logPath

        Write-Host ("    FAIL: " + $message) -ForegroundColor Red
    }
}

function Test-CommandAvailable {
    param([string]$Name)

    $command = Get-Command -Name $Name -ErrorAction SilentlyContinue
    if (-not $command) {
        return $null
    }

    if ($command.Source) {
        return $command.Source
    }

    return $command.Path
}

# ---------------------------------------------------------
# 1. Toolchain
# ---------------------------------------------------------

Write-Host ""
Write-Host "========================================================" -ForegroundColor Cyan
Write-Host "             BUILDVEIL FINAL VALIDATION                " -ForegroundColor Cyan
Write-Host "========================================================" -ForegroundColor Cyan
Write-Host ("Repository: " + $script:Root)
Write-Host ("Started: " + (Get-Date))
Write-Host ("Report directory: " + $script:RunRoot)

Invoke-Stage "Local toolchain and prerequisites" {
    $script:Go = Test-CommandAvailable "go"
    $script:Gofmt = Test-CommandAvailable "gofmt"
    $script:Node = Test-CommandAvailable "node"
    $script:Npm = Test-CommandAvailable "npm.cmd"
    $script:Git = Test-CommandAvailable "git"

    foreach ($entry in @{
        go = $script:Go
        gofmt = $script:Gofmt
        node = $script:Node
        npm = $script:Npm
        git = $script:Git
    }.GetEnumerator()) {
        if (-not $entry.Value) {
            throw ("Required command unavailable: " + $entry.Key)
        }
    }

    $goOutput = @(Invoke-Native -FilePath $script:Go -Arguments @("version"))
    $nodeOutput = @(Invoke-Native -FilePath $script:Node -Arguments @("--version"))
    $npmOutput = @(Invoke-Native -FilePath $script:Npm -Arguments @("--version"))
    $gitOutput = @(Invoke-Native -FilePath $script:Git -Arguments @("--version"))

    $goText = $goOutput -join "`n"
    $goMatch = [regex]::Match($goText, 'go(\d+\.\d+\.\d+)')

    if (-not $goMatch.Success -or [version]$goMatch.Groups[1].Value -lt [version]"1.26.0") {
        throw ("Go 1.26 or newer is required. Found: " + $goText)
    }

    $nodeText = $nodeOutput -join "`n"
    $nodeMatch = [regex]::Match($nodeText, 'v?(\d+\.\d+\.\d+)')

    if (-not $nodeMatch.Success -or [version]$nodeMatch.Groups[1].Value -lt [version]"22.0.0") {
        throw ("Node.js 22 or newer is required. Found: " + $nodeText)
    }

    Write-Output ("Go: " + $goText)
    Write-Output ("Node: " + $nodeText)
    Write-Output ("npm: " + ($npmOutput -join " "))
    Write-Output ("Git: " + ($gitOutput -join " "))
}

# ---------------------------------------------------------
# 2. Formatting
# ---------------------------------------------------------

Invoke-Stage "Go formatting validation" {
    $goFiles = @(
        Get-ChildItem -LiteralPath $script:Root -Recurse -File -Filter "*.go" |
        Where-Object {
            $_.FullName -notmatch '\\(\.git|node_modules|dist|vendor)\\'
        }
    )

    if ($goFiles.Count -eq 0) {
        throw "No Go source files found."
    }

    $unformatted = @(
        Invoke-Native -FilePath $script:Gofmt `
            -Arguments (@("-l") + @($goFiles.FullName))
    ) | Where-Object { $_.Trim() -ne "" }

    if (@($unformatted).Count -gt 0) {
        throw ("Unformatted Go files: " + ($unformatted -join "; "))
    }

    Write-Output ("All " + $goFiles.Count + " Go files are formatted.")
}

# ---------------------------------------------------------
# 3. Go validation
# ---------------------------------------------------------

Invoke-Stage "Go test suite" {
    Invoke-Native -FilePath $script:Go -Arguments @("test", "-count=1", "./...")
}

Invoke-Stage "Go static analysis" {
    Invoke-Native -FilePath $script:Go -Arguments @("vet", "./...")
}

Invoke-Stage "Production CLI build" {
    Invoke-Native -FilePath $script:Go -Arguments @(
        "build", "-trimpath", "-o", $script:BuiltCli, "./cmd/buildveil"
    )

    if (-not (Test-Path -LiteralPath $script:BuiltCli -PathType Leaf)) {
        throw "CLI executable was not created."
    }

    $size = (Get-Item -LiteralPath $script:BuiltCli).Length
    if ($size -le 0) {
        throw "CLI executable is empty."
    }

    Write-Output ("Built: " + $script:BuiltCli)
    Write-Output ("Size: " + $size + " bytes")
}

Invoke-Stage "CLI version and help smoke tests" {
    $versionLines = @(Invoke-Native -FilePath $script:BuiltCli -Arguments @("version"))
    $versionText = $versionLines -join "`n"

    if ($versionText -notmatch '(?im)^Buildveil\s+\S+') {
        throw ("Unexpected CLI version output: " + $versionText)
    }

    $helpLines = @(Invoke-Native -FilePath $script:BuiltCli -Arguments @("--help"))
    $helpText = $helpLines -join "`n"

    if ($helpText -notmatch '(?i)usage|buildveil') {
        throw ("Unexpected CLI help output: " + $helpText)
    }

    Write-Output $versionText
    Write-Output "CLI version and help commands passed."
}

# ---------------------------------------------------------
# 4. All six Go release targets
# ---------------------------------------------------------

Invoke-Stage "Cross-compile all six release targets" {
    $targets = @(
        @{ GOOS = "linux"; GOARCH = "amd64" },
        @{ GOOS = "linux"; GOARCH = "arm64" },
        @{ GOOS = "darwin"; GOARCH = "amd64" },
        @{ GOOS = "darwin"; GOARCH = "arm64" },
        @{ GOOS = "windows"; GOARCH = "amd64" },
        @{ GOOS = "windows"; GOARCH = "arm64" }
    )

    $crossRoot = Join-Path $script:RunRoot "cross-compiled"
    New-Item -ItemType Directory -Path $crossRoot -Force | Out-Null

    foreach ($target in $targets) {
        $suffix = if ($target.GOOS -eq "windows") { ".exe" } else { "" }
        $outputPath = Join-Path $crossRoot ($target.GOOS + "-" + $target.GOARCH + $suffix)

        Invoke-Native -FilePath $script:Go -Arguments @(
            "build", "-trimpath", "-o", $outputPath, "./cmd/buildveil"
        ) -Environment @{
            GOOS = $target.GOOS
            GOARCH = $target.GOARCH
            CGO_ENABLED = "0"
        }

        if (-not (Test-Path -LiteralPath $outputPath -PathType Leaf)) {
            throw ("Missing output for " + $target.GOOS + "/" + $target.GOARCH)
        }

        Write-Output ("PASS: " + $target.GOOS + "/" + $target.GOARCH)
    }
}

# ---------------------------------------------------------
# 5. JavaScript SDK
# ---------------------------------------------------------

Invoke-Stage "JavaScript SDK syntax and checks" {
    Invoke-Native -FilePath $script:Npm -Arguments @(
        "run", "check", "--prefix", $SdkRoot
    )
}

Invoke-Stage "JavaScript SDK unit tests" {
    Invoke-Native -FilePath $script:Npm -Arguments @(
        "test", "--prefix", $SdkRoot
    )
}

# ---------------------------------------------------------
# 6. Published SDK package, consumer and TypeScript
# ---------------------------------------------------------

Invoke-Stage "SDK package, installed consumer and TypeScript declarations" {
    $packRoot = Join-Path $script:RunRoot "sdk-package"
    $consumerRoot = Join-Path $script:RunRoot "sdk-consumer"
    $typescriptRoot = Join-Path $script:RunRoot "typescript"

    New-Item -ItemType Directory -Path $packRoot, $consumerRoot, $typescriptRoot -Force | Out-Null

    $manifest = Get-Content -LiteralPath (Join-Path $SdkRoot "package.json") -Raw |
        ConvertFrom-Json

    if ($manifest.types -ne "./index.d.mts") {
        throw "SDK package types entry must point to index.d.mts."
    }

    $declaration = [System.IO.File]::ReadAllText(
        (Join-Path $SdkRoot "index.d.ts")
    ).Replace("`r`n", "`n")

    $esmDeclaration = [System.IO.File]::ReadAllText(
        (Join-Path $SdkRoot "index.d.mts")
    ).Replace("`r`n", "`n")

    if ($declaration -cne $esmDeclaration) {
        throw "index.d.ts and index.d.mts declarations differ."
    }

    # npm pack must run with sdk/javascript as its working directory.
    $packLines = @(
        Invoke-Native -FilePath $script:Npm `
            -Arguments @("pack", "--json", "--silent", "--pack-destination", $packRoot) `
            -WorkingDirectory $SdkRoot
    )

    $packText = $packLines -join "`n"
    $jsonStart = $packText.IndexOf("[")
    $jsonEnd = $packText.LastIndexOf("]")

    if ($jsonStart -lt 0 -or $jsonEnd -lt $jsonStart) {
        throw ("npm pack did not return valid JSON metadata: " + $packText)
    }

    $packageInfo = ConvertFrom-Json (
        $packText.Substring($jsonStart, $jsonEnd - $jsonStart + 1)
    )

    if ($packageInfo -is [array]) {
        $packageInfo = $packageInfo[0]
    }

    $packedFiles = @($packageInfo.files | ForEach-Object { $_.path })

    foreach ($required in @(
        "package.json", "index.mjs", "index.d.ts",
        "index.d.mts", "README.md", "LICENSE"
    )) {
        if ($packedFiles -notcontains $required) {
            throw ("SDK tarball is missing " + $required)
        }
    }

    $tarball = Join-Path $packRoot $packageInfo.filename
    if (-not (Test-Path -LiteralPath $tarball -PathType Leaf)) {
        throw "npm pack did not create the expected tarball."
    }

    Write-Output ("Packed: " + $packageInfo.filename)
    Write-Output ("Contents: " + ($packedFiles -join ", "))

    [System.IO.File]::WriteAllText(
        (Join-Path $consumerRoot "package.json"),
        '{"name":"buildveil-sdk-consumer-smoke","private":true,"type":"module"}',
        $script:Utf8
    )

    Invoke-Native -FilePath $script:Npm -Arguments @(
        "install", "--prefix", $consumerRoot,
        "--no-save", "--no-audit", "--no-fund", $tarball
    )

    [System.IO.File]::WriteAllText(
        (Join-Path $typescriptRoot "package.json"),
        '{"name":"buildveil-validation-typescript","private":true}',
        $script:Utf8
    )

    Invoke-Native -FilePath $script:Npm -Arguments @(
        "install", "--prefix", $typescriptRoot,
        "--no-save", "--no-package-lock", "--no-audit",
        "--no-fund", "--ignore-scripts", "typescript@5.9.3"
    )

    $tscScript = Join-Path $typescriptRoot "node_modules\typescript\bin\tsc"
    if (-not (Test-Path -LiteralPath $tscScript -PathType Leaf)) {
        throw "Pinned TypeScript compiler was not installed."
    }

    $typeLines = @(
        'import { BuildveilError, compareIgnoreFile, scanContext, type IgnoreCompareOptions, type IgnoreComparison, type ScanOptions, type ScanReport } from "@buildveil/sdk";',
        'const scanOptions: ScanOptions = { failOn: "high", maxFileSize: 4096 };',
        'const ignoreOptions: IgnoreCompareOptions = { dockerfile: "Dockerfile", maxFileSize: 2048, failOn: "high" };',
        'const scan: Promise<ScanReport> = scanContext(".", scanOptions);',
        'const comparison: Promise<IgnoreComparison> = compareIgnoreFile(".", ".dockerignore", ignoreOptions);',
        'const errorType: typeof BuildveilError = BuildveilError;',
        'void [scan, comparison, errorType];'
    )

    $consumerTypeFile = Join-Path $consumerRoot "consumer.mts"

    [System.IO.File]::WriteAllText(
        $consumerTypeFile,
        ($typeLines -join "`n"),
        $script:Utf8
    )

    Invoke-Native -FilePath $script:Node -Arguments @(
        $tscScript,
        "--noEmit", "--strict",
        "--target", "ES2022",
        "--module", "NodeNext",
        "--moduleResolution", "NodeNext",
        $consumerTypeFile
    )

    $runtimeSmokePath = Join-Path $consumerRoot "runtime-smoke.mjs"

    $runtimeLines = @(
        'import * as m from "@buildveil/sdk";',
        'const names = ["BuildveilError","runBuildveil","scanContext","explainPath","compareIgnoreFile","scanCompose","scanImage","generateSBOM"];',
        'const missing = names.filter((name) => !(name in m));',
        'if (missing.length > 0) throw new Error("Missing exports: " + missing.join(", "));',
        'console.log("Verified " + names.length + " runtime exports.");'
    )

    [System.IO.File]::WriteAllText(
        $runtimeSmokePath,
        ($runtimeLines -join "`n"),
        $script:Utf8
    )

    Invoke-Native -FilePath $script:Node -Arguments @($runtimeSmokePath) `
        -WorkingDirectory $consumerRoot

    Write-Output "Packed SDK installation, runtime exports and TypeScript NodeNext consumer passed."
}

# ---------------------------------------------------------
# 7. VS Code extension and renderer
# ---------------------------------------------------------

Invoke-Stage "VS Code extension syntax and checks" {
    Invoke-Native -FilePath $script:Npm -Arguments @(
        "run", "check", "--prefix", $ExtensionRoot
    )
}

Invoke-Stage "VS Code renderer unit tests" {
    Invoke-Native -FilePath $script:Npm -Arguments @(
        "test", "--prefix", $ExtensionRoot
    )
}

Invoke-Stage "Install pinned VSIX integration dependencies" {
    Invoke-Native -FilePath $script:Npm -Arguments @(
        "ci", "--prefix", $VsixTestRoot, "--no-audit"
    )
}

Invoke-Stage "VSIX dependency security audit" {
    Invoke-Native -FilePath $script:Npm -Arguments @(
        "audit", "--prefix", $VsixTestRoot, "--audit-level=moderate"
    )
}

# ---------------------------------------------------------
# 8. Installed VSIX, both tested VS Code versions
# ---------------------------------------------------------

if ($SkipVSIX) {
    Add-Skip "Installed VSIX integration matrix" "Skipped by request."
}
else {
    foreach ($vscodeVersion in @("1.85.0", "1.151.1")) {
        Invoke-Stage ("Installed VSIX integration - VS Code " + $vscodeVersion) {
            $environment = @{
                VSCODE_TEST_VERSION = $vscodeVersion
            }

            $cacheDirectory = Join-Path $env:TEMP (
                "buildveil-vscode-test-cache\vscode-win32-x64-archive-" + $vscodeVersion
            )

            $cachedExe = Join-Path $cacheDirectory "Code.exe"

            if (Test-Path -LiteralPath $cachedExe -PathType Leaf) {
                $environment.BUILDVEIL_TEST_VSCODE_EXECUTABLE = $cachedExe
                Write-Output ("Using cached VS Code executable: " + $cachedExe)
            }
            else {
                Write-Output "Cached executable not found. The test harness may download the requested version."
            }

            Invoke-Native -FilePath $script:Npm -Arguments @(
                "test", "--prefix", $VsixTestRoot
            ) -Environment $environment
        }
    }
}

# ---------------------------------------------------------
# 9. Docker preflight and real local smoke tests
# ---------------------------------------------------------

$dockerPath = Test-CommandAvailable "docker"
$dockerDaemonReady = $false

if ($dockerPath -and -not $SkipDocker) {
    $previousPreference = $ErrorActionPreference

    try {
        $ErrorActionPreference = "Continue"
        $null = @(& $dockerPath info 2>&1)
        $dockerDaemonReady = ($LASTEXITCODE -eq 0)
    }
    catch {
        $dockerDaemonReady = $false
    }
    finally {
        $ErrorActionPreference = $previousPreference
    }
}

if ($SkipDocker) {
    Add-Skip "Local Docker BuildKit and Compose smoke" "Skipped by request."
}
elseif (-not $dockerPath) {
    Add-Skip "Local Docker BuildKit and Compose smoke" "Docker CLI is not installed."
}
elseif (-not $dockerDaemonReady) {
    Add-Skip "Local Docker BuildKit and Compose smoke" "Docker CLI is installed, but Docker Engine is not running or reachable."
}
else {
    Invoke-Stage "Docker BuildKit image and Compose smoke" {
        Invoke-Native -FilePath $dockerPath -Arguments @("version")
        Invoke-Native -FilePath $dockerPath -Arguments @("buildx", "version")
        Invoke-Native -FilePath $dockerPath -Arguments @("compose", "version")

        $dockerRoot = Join-Path $script:RunRoot "docker-smoke"
        $context = Join-Path $dockerRoot "context"
        $composeRoot = Join-Path $dockerRoot "compose"
        $composeApp = Join-Path $composeRoot "app"

        New-Item -ItemType Directory -Path $context, $composeApp -Force | Out-Null

        [System.IO.File]::WriteAllText(
            (Join-Path $context "Dockerfile"),
            "FROM scratch`nCOPY message.txt /message.txt`n",
            $script:Utf8
        )

        [System.IO.File]::WriteAllText(
            (Join-Path $context "message.txt"),
            "Buildveil final validation fixture`n",
            $script:Utf8
        )

        [System.IO.File]::WriteAllText(
            (Join-Path $context ".dockerignore"),
            ".git`n",
            $script:Utf8
        )

        $lintLines = @(
            Invoke-Native -FilePath $script:BuiltCli -Arguments @(
                "dockerfile", "lint", $context,
                "--buildx", "--fail-on", "none", "--format", "json"
            )
        )

        $lintText = $lintLines -join "`n"
        $lintReport = ConvertFrom-Json $lintText

        if ($lintReport.schema_version -ne "1.0") {
            throw "Unexpected Buildx report schema."
        }

        $imageTag = "buildveil-final-validation:" + $script:Timestamp.ToLowerInvariant()

        Invoke-Native -FilePath $dockerPath -Arguments @(
            "buildx", "build", "--load", "--tag", $imageTag, $context
        )

        Invoke-Native -FilePath $dockerPath -Arguments @(
            "image", "inspect", $imageTag
        )

        [System.IO.File]::WriteAllText(
            (Join-Path $composeApp "Dockerfile"),
            "FROM scratch`nCOPY message.txt /message.txt`n",
            $script:Utf8
        )

        [System.IO.File]::WriteAllText(
            (Join-Path $composeApp "message.txt"),
            "Buildveil Compose validation fixture`n",
            $script:Utf8
        )

        $composeYaml = @(
            "services:",
            "  app:",
            "    build:",
            "      context: ./app",
            "      dockerfile: Dockerfile",
            ""
        ) -join "`n"

        [System.IO.File]::WriteAllText(
            (Join-Path $composeRoot "compose.yaml"),
            $composeYaml,
            $script:Utf8
        )

        $projectName = "buildveil-validation-" + $script:Timestamp.Replace("-", "").ToLowerInvariant()

        Invoke-Native -FilePath $dockerPath -Arguments @(
            "compose", "--project-name", $projectName,
            "--file", (Join-Path $composeRoot "compose.yaml"),
            "config", "--quiet"
        ) -WorkingDirectory $composeRoot

        Invoke-Native -FilePath $dockerPath -Arguments @(
            "compose", "--project-name", $projectName,
            "--file", (Join-Path $composeRoot "compose.yaml"),
            "build", "--no-cache"
        ) -WorkingDirectory $composeRoot

        Write-Output "Buildx report, real image build, image inspection and Compose build passed."
    }
}

# ---------------------------------------------------------
# 10. GoReleaser snapshot
# ---------------------------------------------------------

$goreleaserPath = Test-CommandAvailable "goreleaser"

if ($SkipGoReleaser) {
    Add-Skip "GoReleaser snapshot" "Skipped by request."
}
elseif (-not $goreleaserPath) {
    Add-Skip "GoReleaser snapshot" "GoReleaser CLI is not installed locally."
}
else {
    Invoke-Stage "GoReleaser snapshot archives" {
        $distRoot = Join-Path $script:RunRoot "goreleaser-dist"
        New-Item -ItemType Directory -Path $distRoot -Force | Out-Null

        Invoke-Native -FilePath $goreleaserPath -Arguments @(
            "release", "--snapshot", "--clean", "--distpath", $distRoot
        )

        $archives = @(
            Get-ChildItem -LiteralPath $distRoot -File |
            Where-Object { $_.Name -match '\.(zip|gz)$' }
        )

        if ($archives.Count -lt 6) {
            throw ("Expected six release archives, found " + $archives.Count)
        }

        if (-not (Test-Path -LiteralPath (Join-Path $distRoot "checksums.txt"))) {
            throw "GoReleaser did not produce checksums.txt."
        }

        Write-Output ("Created " + $archives.Count + " release archives and checksums.")
    }
}

# ---------------------------------------------------------
# 11. Git and release checklist inspection
# ---------------------------------------------------------

Invoke-Stage "Git diff whitespace validation" {
    # Git may emit CRLF warnings with exit code 0. Those are notices,
    # not whitespace-check failures.
    Invoke-Native -FilePath $script:Git -Arguments @("diff", "--check")
}

Invoke-Stage "Repository status and release checklist inspection" {
    Invoke-Native -FilePath $script:Git -Arguments @("status", "--short")

    if (Test-Path -LiteralPath $Checklist -PathType Leaf) {
        $openItems = @(
            Select-String -LiteralPath $Checklist -Pattern '^\s*-\s*\[\s\]\s+'
        )

        Write-Output ("Unchecked checklist items: " + $openItems.Count)

        foreach ($item in ($openItems | Select-Object -First 20)) {
            Write-Output ("OPEN: " + $item.Line.Trim())
        }

        if ($openItems.Count -gt 20) {
            Write-Output ("Additional unchecked items: " + ($openItems.Count - 20))
        }
    }
}

# ---------------------------------------------------------
# 12. Remote and platform-specific gates
# ---------------------------------------------------------

Add-Result "GitHub Actions cross-platform matrix" "PENDING-CI" `
    "Ubuntu, macOS and Windows, with Go 1.26.x and 1.27.x."

Add-Result "Go race detector matrix" "PENDING-CI" `
    "Ubuntu Go race tests with Go 1.26.x and 1.27.x."

Add-Result "JavaScript CI runtime" "PENDING-CI" `
    "GitHub Actions Node.js 24 Ubuntu run."

Add-Result "Headless Linux VSIX matrix" "PENDING-CI" `
    "Ubuntu/Xvfb installed-VSIX runs for VS Code 1.85.0 and 1.151.1."

Add-Result "Full Docker BuildKit product integration" "PENDING-CI" `
    "Linux context parity, COPY/ADD comparison against real BuildKit, Docker Compose builds."

Add-Result "Composite GitHub Action consumer smoke" "PENDING-CI" `
    "Must execute inside a GitHub Actions consumer workflow."

Add-Result "GoReleaser Ubuntu snapshot workflow" "PENDING-CI" `
    "The Linux GoReleaser snapshot job must pass."

Add-Result "Six platform-target runtime verification" "PENDING-PLATFORM" `
    "Cross-compilation is not runtime evidence for Linux, macOS and Windows on AMD64 and ARM64."

Add-Result "Release checklist manual triage" "PENDING-REVIEW" `
    "Unchecked checklist items require review against implemented features and actual release scope."

# ---------------------------------------------------------
# 13. Consolidated report
# ---------------------------------------------------------

$finished = Get-Date
$passCount = @($script:Results | Where-Object { $_.Status -eq "PASS" }).Count
$failCount = @($script:Results | Where-Object { $_.Status -eq "FAIL" }).Count
$skipCount = @($script:Results | Where-Object { $_.Status -eq "SKIP" }).Count
$pendingCount = @($script:Results | Where-Object { $_.Status -like "PENDING*" }).Count

$report = [ordered]@{
    Project = "Buildveil"
    Repository = $script:Root
    Started = $script:Timestamp
    Finished = $finished.ToString("o")
    MachineOS = [Environment]::OSVersion.VersionString
    PowerShell = $PSVersionTable.PSVersion.ToString()
    Results = @($script:Results.ToArray())
    Counts = [ordered]@{
        Passed = $passCount
        Failed = $failCount
        Skipped = $skipCount
        PendingRemoteOrReview = $pendingCount
    }
}

$jsonPath = Join-Path $script:RunRoot "final-validation-report.json"
$summaryPath = Join-Path $script:RunRoot "final-validation-summary.txt"

[System.IO.File]::WriteAllText(
    $jsonPath,
    ($report | ConvertTo-Json -Depth 8),
    $script:Utf8
)

$summaryLines = @(
    "BUILDVEIL FINAL VALIDATION",
    ("Repository: " + $script:Root),
    ("Finished: " + $finished.ToString("o")),
    "",
    ("PASSED: " + $passCount),
    ("FAILED: " + $failCount),
    ("SKIPPED: " + $skipCount),
    ("PENDING: " + $pendingCount),
    "",
    "RESULTS",
    "-------"
)

foreach ($result in $script:Results) {
    $summaryLines += ("[" + $result.Status + "] " + $result.Name)

    if ($result.Detail) {
        $summaryLines += ("    " + $result.Detail)
    }

    if ($result.Log) {
        $summaryLines += ("    Log: " + $result.Log)
    }
}

$summaryLines += ""
$summaryLines += ("JSON: " + $jsonPath)
$summaryLines += ("Logs: " + $script:LogRoot)

[System.IO.File]::WriteAllLines($summaryPath, $summaryLines, $script:Utf8)

Write-Host ""
Write-Host "========================================================" -ForegroundColor Cyan
Write-Host "                 VALIDATION SUMMARY                    " -ForegroundColor Cyan
Write-Host "========================================================" -ForegroundColor Cyan

$script:Results |
    Select-Object Status, Name, Detail |
    Format-Table -Wrap -AutoSize |
    Out-Host

Write-Host ("PASSED:  " + $passCount) -ForegroundColor Green
Write-Host ("FAILED:  " + $failCount) -ForegroundColor $(if ($failCount -gt 0) { "Red" } else { "Green" })
Write-Host ("SKIPPED: " + $skipCount) -ForegroundColor Yellow
Write-Host ("PENDING: " + $pendingCount) -ForegroundColor Yellow

Write-Host ""
Write-Host ("Report: " + $jsonPath)
Write-Host ("Summary: " + $summaryPath)
Write-Host ("Logs: " + $script:LogRoot)

if ($failCount -gt 0) {
    Write-Host ""
    Write-Host "FINAL VALIDATION FAILED. Review the failed stages and logs." -ForegroundColor Red
    exit 1
}

Write-Host ""
if ($skipCount -gt 0 -or $pendingCount -gt 0) {
    Write-Host "All executed required local stages passed. Skipped and remote gates remain open." -ForegroundColor Yellow
}
else {
    Write-Host "All validation gates passed." -ForegroundColor Green
}

exit 0