<#
.SYNOPSIS
    Install Mewtwo on Windows and check that it works.

.DESCRIPTION
    What this script does, in order:
      1. Checks that Python 3.10+, Git and (for the optional Rust parts) Rust and the
         Microsoft C++ Build Tools are installed. It does NOT install them: if one is missing it
         prints the winget command for you to run yourself, then stops (or carries on without
         the Rust parts if only those are missing).
      2. Clones Mewtwo into -InstallDir, or updates an existing clone (fast-forward only).
      3. Creates a virtual environment in <InstallDir>\.venv and installs Mewtwo into it.
      4. Builds the optional Rust parts: the mewtwo_fast module (pip install .\rust\fast) and
         the mewtwo-portscan scanner, which it copies into .venv\Scripts.
      5. Runs the test suites: pytest, and cargo test for the Rust code.
      6. Runs a smoke test against Mewtwo's own lab app on 127.0.0.1 only, in a temporary
         Mewtwo home folder, then deletes that folder.

    It never needs administrator rights, never changes system settings, PATH or the execution
    policy, and never sends traffic anywhere except GitHub (to clone), PyPI and crates.io (to
    download packages) and 127.0.0.1 (the smoke test).

.PARAMETER InstallDir
    Where Mewtwo goes. Default: a "Mewtwo" folder in your home folder.

.PARAMETER SkipRust
    Don't build the Rust parts. Mewtwo works without them (it uses its Python code and nmap).

.PARAMETER SkipTests
    Don't run pytest and cargo test (the smoke test still runs).

.EXAMPLE
    # From the folder you saved this file in. -ExecutionPolicy Bypass applies to this one run only.
    powershell -ExecutionPolicy Bypass -File .\install-windows.ps1

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\install-windows.ps1 -InstallDir D:\tools\Mewtwo -SkipRust
#>
[CmdletBinding()]
param(
    [string]$InstallDir = (Join-Path $HOME "Mewtwo"),
    [string]$RepoUrl = "https://github.com/MithunSreeram/Mewtwo.git",
    [switch]$SkipRust,
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$failures = New-Object System.Collections.Generic.List[string]

function Write-Step([string]$Number, [string]$Text) {
    Write-Host ""
    Write-Host "[$Number] $Text" -ForegroundColor Cyan
}

function Write-Ok([string]$Text)   { Write-Host "    OK   $Text" -ForegroundColor Green }
function Write-Warn([string]$Text) { Write-Host "    NOTE $Text" -ForegroundColor Yellow }

# Run a program and stop the script if it fails (PowerShell doesn't stop on its own for these).
function Invoke-Native {
    param([string]$File, [string[]]$Arguments)
    & $File @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "'$File $($Arguments -join ' ')' failed with exit code $LASTEXITCODE."
    }
}

# Run a test command; record a failure instead of stopping, so every suite gets its turn.
function Invoke-Test {
    param([string]$Name, [string]$File, [string[]]$Arguments)
    & $File @Arguments
    if ($LASTEXITCODE -eq 0) { Write-Ok "$Name passed" }
    else { Write-Warn "$Name FAILED (exit code $LASTEXITCODE)"; $failures.Add($Name) }
}

# Find a Python 3.10 or newer. Tries the "py" launcher first, then "python". The "python"
# that Windows ships as a Microsoft Store shortcut fails this check, which is what we want.
function Find-Python {
    foreach ($candidate in @("py -3", "python")) {
        $words = $candidate.Split(" ")
        $exe = $words[0]
        $prefix = @($words | Select-Object -Skip 1)
        if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
        try {
            $out = & $exe @prefix -c "import sys; print(sys.version_info[0], sys.version_info[1], sys.executable)" 2>$null
        } catch { continue }
        if ($LASTEXITCODE -ne 0 -or -not $out) { continue }
        $parts = "$out".Trim().Split(" ", 3)
        if ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 10) {
            return @{ Exe = $parts[2]; Version = "$($parts[0]).$($parts[1])" }
        }
    }
    return $null
}

# The Rust compiler on Windows needs the Microsoft C++ linker from the Build Tools.
function Test-MsvcBuildTools {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path $vswhere)) { return $false }
    $path = & $vswhere -latest -products * `
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    return [bool]$path
}

# ---------------------------------------------------------------------------------------------
Write-Step "1/6" "Checking prerequisites (nothing is installed here)"
# ---------------------------------------------------------------------------------------------
$missing = New-Object System.Collections.Generic.List[string]

$python = Find-Python
if ($python) { Write-Ok "Python $($python.Version) at $($python.Exe)" }
else { $missing.Add("winget install --id Python.Python.3.12 -e    # Python 3.12") }

if (Get-Command git -ErrorAction SilentlyContinue) { Write-Ok "Git found" }
else { $missing.Add("winget install --id Git.Git -e    # Git") }

$buildRust = -not $SkipRust
$rustMissing = New-Object System.Collections.Generic.List[string]
if ($buildRust) {
    if (Get-Command cargo -ErrorAction SilentlyContinue) { Write-Ok "Rust (cargo) found" }
    else { $rustMissing.Add("winget install --id Rustlang.Rustup -e    # Rust, then open a new terminal") }
    if (Test-MsvcBuildTools) { Write-Ok "Microsoft C++ Build Tools found" }
    else {
        $rustMissing.Add('winget install --id Microsoft.VisualStudio.2022.BuildTools -e --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"    # C++ Build Tools for Rust')
    }
}

if ($missing.Count -gt 0) {
    Write-Host ""
    Write-Host "Mewtwo needs these first. Run each command yourself, open a new PowerShell window," -ForegroundColor Yellow
    Write-Host "then run this script again:" -ForegroundColor Yellow
    foreach ($m in (@($missing) + @($rustMissing))) { Write-Host "    $m" }
    exit 1
}
if ($rustMissing.Count -gt 0) {
    Write-Warn "The optional Rust parts will be skipped. To add them later, run these yourself,"
    Write-Warn "open a new PowerShell window and run this script again:"
    foreach ($m in $rustMissing) { Write-Host "    $m" }
    $buildRust = $false
}

# ---------------------------------------------------------------------------------------------
Write-Step "2/6" "Getting the code into $InstallDir"
# ---------------------------------------------------------------------------------------------
if (Test-Path (Join-Path $InstallDir ".git")) {
    # Only update a checked-out branch, and only if it can move forward without merging.
    & git -C $InstallDir symbolic-ref -q HEAD > $null
    if ($LASTEXITCODE -eq 0) {
        Invoke-Native git @("-C", $InstallDir, "pull", "--ff-only")
        Write-Ok "Updated the existing clone"
    } else {
        Write-Ok "Using the existing clone as it is (not on a branch, so not updated)"
    }
} elseif ((Test-Path $InstallDir) -and (Get-ChildItem $InstallDir -Force | Select-Object -First 1)) {
    throw "$InstallDir exists and isn't a Mewtwo clone. Pick another folder with -InstallDir."
} else {
    Invoke-Native git @("clone", $RepoUrl, $InstallDir)
    Write-Ok "Cloned"
}
Set-Location $InstallDir

# ---------------------------------------------------------------------------------------------
Write-Step "3/6" "Creating .venv and installing Mewtwo into it"
# ---------------------------------------------------------------------------------------------
$venvPython = Join-Path $InstallDir ".venv\Scripts\python.exe"
if (-not (Test-Path $venvPython)) {
    Invoke-Native $python.Exe @("-m", "venv", ".venv")
}
Invoke-Native $venvPython @("-m", "pip", "install", "--upgrade", "pip")
# The [dev] extra adds pytest and the other test tools listed in pyproject.toml.
Invoke-Native $venvPython @("-m", "pip", "install", "-e", ".[dev]")
$mewtwo = Join-Path $InstallDir ".venv\Scripts\mewtwo.exe"
Invoke-Native $mewtwo @("--version")
Write-Ok "Mewtwo installed in .venv"

# ---------------------------------------------------------------------------------------------
Write-Step "4/6" "Building the optional Rust parts"
# ---------------------------------------------------------------------------------------------
if ($buildRust) {
    # mewtwo_fast: the JS/HTML content scan and the scope matcher in Rust.
    Invoke-Native $venvPython @("-m", "pip", "install", ".\rust\fast")
    # mewtwo-portscan: the rate-limited port scanner. Copied into .venv\Scripts, where Mewtwo
    # looks for it, so nothing outside the Mewtwo folder changes.
    Invoke-Native cargo @("build", "--release", "-p", "mewtwo-portscan", "--manifest-path", "rust\Cargo.toml")
    Copy-Item "rust\target\release\mewtwo-portscan.exe" (Join-Path $InstallDir ".venv\Scripts\") -Force
    Invoke-Native $venvPython @("-c", "from mewtwo import fast; from mewtwo.modules.recon import ports; assert fast.available(), 'mewtwo_fast did not import'; assert ports.scanner_path(), 'scanner not found'; print('    mewtwo_fast and mewtwo-portscan are in use')")
    Write-Ok "Rust parts built"
} else {
    Write-Warn "Skipped. Mewtwo uses its Python code instead (and nmap for port scans, if installed)."
}

# ---------------------------------------------------------------------------------------------
Write-Step "5/6" "Running the tests"
# ---------------------------------------------------------------------------------------------
if ($SkipTests) {
    Write-Warn "Skipped (-SkipTests)."
} else {
    # pytest starts Mewtwo's lab app on 127.0.0.1 and tests against it; nothing leaves the machine.
    Invoke-Test "pytest" $venvPython @("-m", "pytest", "-q", "-rs")
    if ($buildRust) {
        Invoke-Test "cargo test" cargo @("test", "--manifest-path", "rust\Cargo.toml")
    }
}

# ---------------------------------------------------------------------------------------------
Write-Step "6/6" "Smoke test against the lab on 127.0.0.1 (temporary Mewtwo home)"
# ---------------------------------------------------------------------------------------------
# A throwaway MEWTWO_HOME, so your real workspaces in ~\.mewtwo are untouched.
$smokeHome = Join-Path ([System.IO.Path]::GetTempPath()) ("mewtwo-smoke-" + [guid]::NewGuid().ToString("N"))
$oldHome = $env:MEWTWO_HOME
$env:MEWTWO_HOME = $smokeHome
$lab = $null
try {
    $lab = Start-Process -FilePath $venvPython -ArgumentList @("-m", "tests.lab.app") `
        -WorkingDirectory $InstallDir -PassThru -WindowStyle Hidden
    $up = $false
    for ($i = 0; $i -lt 40 -and -not $up; $i++) {
        Start-Sleep -Milliseconds 250
        try {
            $client = New-Object System.Net.Sockets.TcpClient
            $client.Connect("127.0.0.1", 8088)
            $client.Close()
            $up = $true
        } catch { }
    }
    if (-not $up) { throw "The lab app didn't start on 127.0.0.1:8088 (is something else using that port?)." }
    Write-Ok "Lab running on http://127.0.0.1:8088"

    Invoke-Native $mewtwo @("init", "Smoke Test", "--domain", "lab.test")
    Invoke-Native $mewtwo @("scope", "add", "127.0.0.1", "--type", "in")
    Invoke-Native $mewtwo @("program", "set", "--rate", "50")
    Invoke-Native $mewtwo @("scope", "check", "http://127.0.0.1:8088/")
    # 8088 is the lab; 8089 should be closed. Both attempts go to the request log.
    Invoke-Native $mewtwo @("recon", "ports", "127.0.0.1", "--ports", "8088,8089")
    Invoke-Native $mewtwo @("recon", "crawl", "http://127.0.0.1:8088")
    Invoke-Native $mewtwo @("requests")
    Write-Ok "Smoke test passed"
} catch {
    Write-Warn "Smoke test FAILED: $_"
    $failures.Add("smoke test")
} finally {
    if ($lab -and -not $lab.HasExited) { Stop-Process -Id $lab.Id -Force }
    $env:MEWTWO_HOME = $oldHome
    if (Test-Path $smokeHome) { Remove-Item $smokeHome -Recurse -Force }
}

# ---------------------------------------------------------------------------------------------
Write-Host ""
if ($failures.Count -eq 0) {
    Write-Host "All done. Mewtwo is installed in $InstallDir" -ForegroundColor Green
} else {
    Write-Host "Installed in $InstallDir, but these failed: $($failures -join ', ')" -ForegroundColor Red
}
Write-Host @"

Next time, run Mewtwo without activating anything:
    $mewtwo --help
or activate the venv for this window only (no system setting changes):
    Set-ExecutionPolicy -Scope Process Bypass; & "$InstallDir\.venv\Scripts\Activate.ps1"
Only test programs you're authorised to test, within their published scope.
"@
if ($failures.Count -gt 0) { exit 1 }
