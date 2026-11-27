<#
.SYNOPSIS
  Builds, tests, signs and packages easy-dpi.

.EXAMPLE
  .\release.ps1                      # sign with the pinned test certificate in CurrentUser\My
  .\release.ps1 -PfxPath my.pfx      # your own code-signing certificate (asks for the password)
  .\release.ps1 -SkipSign            # build + package only (the updater rejects unsigned builds)

  Outputs in dist\:
    easy-dpi.exe                       the signed exe (upload as a release asset: the auto-updater downloads this)
    easy-dpi-<ver>-win-x64.zip         exe + README (with screenshots) + CHANGELOG + licences
    easy-dpi-<ver>-source.zip          the committed source (git archive)
    SHA256SUMS.txt                     hashes of the three files above

  The auto-updater only installs builds signed by a thumbprint in src\updater.rs PINNED_SIGNERS,
  so the script refuses to finish when the signer isn't pinned.
  A self-signed certificate does NOT remove SmartScreen or antivirus warnings;
  only a certificate from a trusted CA (ideally EV) does.
#>
[CmdletBinding()]
param(
    [string]$PfxPath,
    [switch]$SkipSign,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [string]$CertSubject = 'CN=discord-dpi test signing'
)
# Cmdlet failures stop the script. Native tools (cargo, signtool, git) are judged by their exit
# code only: with 'Stop' as the global preference, Windows PowerShell 5.1 turns their ordinary
# stderr progress output ("Compiling ...") into a terminating error whenever output is redirected.
$ErrorActionPreference = 'Continue'
$PSDefaultParameterValues = @{ '*:ErrorAction' = 'Stop' }
Set-Location $PSScriptRoot

$version = (Select-String -Path Cargo.toml -Pattern '^version\s*=\s*"(.+)"').Matches[0].Groups[1].Value
Write-Host "== easy-dpi $version"

cargo test --lib
if ($LASTEXITCODE) { throw 'unit tests failed' }
cargo clippy --all-targets -- -D warnings
if ($LASTEXITCODE) { throw 'clippy found warnings' }
cargo build --release
if ($LASTEXITCODE) { throw 'release build failed' }
$exe = Join-Path $PSScriptRoot 'target\release\easy-dpi.exe'

# Thumbprints the updater accepts, read from the source so the two can't drift apart.
$pinned = [regex]::Matches((Get-Content src\updater.rs -Raw), '(?s)PINNED_SIGNERS[^=]*=\s*&\[(.*?)\]') |
    ForEach-Object { [regex]::Matches($_.Groups[1].Value, '"([0-9A-Fa-f]{40})"') } | ForEach-Object { $_.Groups[1].Value.ToUpper() }

if (-not $SkipSign) {
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
        Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
    if (-not $signtool) { throw 'signtool.exe not found: install the Windows 10/11 SDK' }

    # An antivirus usually scans a freshly linked exe and holds it open for a few seconds
    # ("The file is being used by another process"), so signing is retried for up to ~60 s.
    function Invoke-Sign([string[]]$signArgs) {
        for ($i = 1; $i -le 12; $i++) {
            & $signtool.FullName sign @signArgs $exe
            if (-not $LASTEXITCODE) { return }
            Write-Host "signing attempt $i failed; retrying in 5 s"
            Start-Sleep -Seconds 5
        }
        throw 'signing failed'
    }
    if ($PfxPath) {
        $pw = Read-Host 'PFX password' -AsSecureString
        $ptr = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($pw)
        try {
            $plain = [Runtime.InteropServices.Marshal]::PtrToStringUni($ptr)
            Invoke-Sign @('/fd', 'SHA256', '/f', $PfxPath, '/p', $plain, '/tr', $TimestampUrl, '/td', 'SHA256', '/d', 'easy-dpi')
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($ptr)
            $plain = $null
        }
    } else {
        $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
            Where-Object Subject -eq $CertSubject | Sort-Object NotAfter -Descending | Select-Object -First 1
        if (-not $cert) { throw "No code-signing certificate '$CertSubject' in CurrentUser\My (the updater pins its thumbprint)." }
        Invoke-Sign @('/fd', 'SHA256', '/sha1', $cert.Thumbprint, '/s', 'My', '/tr', $TimestampUrl, '/td', 'SHA256', '/d', 'easy-dpi')
    }
    $sig = Get-AuthenticodeSignature $exe
    $thumb = $sig.SignerCertificate.Thumbprint
    Write-Host "Signature: $($sig.Status) ($($sig.SignerCertificate.Subject), $thumb); timestamped: $([bool]$sig.TimeStamperCertificate)"
    if ($sig.Status -eq 'HashMismatch' -or -not $thumb) { throw 'the signature is broken' }
    if ($pinned -notcontains $thumb) { throw "signer $thumb is not in PINNED_SIGNERS ($($pinned -join ', ')): installed copies would refuse this update" }
}

$dist = Join-Path $PSScriptRoot 'dist'
New-Item -ItemType Directory -Force $dist | Out-Null
$name = "easy-dpi-$version-win-x64"
$stage = Join-Path $dist $name
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force (Join-Path $stage 'licenses') | Out-Null
Copy-Item $exe, README.md, CHANGELOG.md, LICENSE $stage
Copy-Item licenses\* (Join-Path $stage 'licenses')
if (Test-Path docs\images) {   # the README's screenshots
    New-Item -ItemType Directory -Force (Join-Path $stage 'docs\images') | Out-Null
    Copy-Item docs\images\* (Join-Path $stage 'docs\images')
}
$zip = Join-Path $dist "$name.zip"
Remove-Item $zip -Force -ErrorAction SilentlyContinue
Compress-Archive -Path "$stage\*" -DestinationPath $zip

# The bare exe is the auto-update asset.
$assetExe = Join-Path $dist 'easy-dpi.exe'
Copy-Item $exe $assetExe -Force

$src = Join-Path $dist "easy-dpi-$version-source.zip"
Remove-Item $src -Force -ErrorAction SilentlyContinue
git archive --format=zip --prefix="easy-dpi-$version/" -o $src HEAD
if ($LASTEXITCODE) { Write-Warning 'git archive failed; no source zip' }

$sums = foreach ($f in @($zip, $assetExe, $src) | Where-Object { Test-Path $_ }) {
    '{0}  {1}' -f (Get-FileHash $f -Algorithm SHA256).Hash.ToLower(), (Split-Path $f -Leaf)
}
$sums | Set-Content (Join-Path $dist 'SHA256SUMS.txt') -Encoding ascii
Write-Host "== dist\ ready:"
$sums | ForEach-Object { Write-Host "   $_" }
