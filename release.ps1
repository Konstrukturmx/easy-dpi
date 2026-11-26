<#
.SYNOPSIS
  Builds, signs and zips easy-dpi.

.EXAMPLE
  .\release.ps1                      # self-signed test certificate (created once in CurrentUser\My)
  .\release.ps1 -PfxPath my.pfx      # your own code-signing certificate (asks for the password)
  .\release.ps1 -SkipSign            # build + zip only

  A self-signed certificate does NOT remove SmartScreen or antivirus warnings;
  only a certificate from a trusted CA (ideally EV) does.
#>
[CmdletBinding()]
param(
    [string]$PfxPath,
    [switch]$SkipSign,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [string]$CertSubject = 'CN=easy-dpi test signing'
)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$version = (Select-String -Path Cargo.toml -Pattern '^version\s*=\s*"(.+)"').Matches[0].Groups[1].Value
Write-Host "== easy-dpi $version"

cargo test --lib
if ($LASTEXITCODE) { throw 'unit tests failed' }
cargo build --release
if ($LASTEXITCODE) { throw 'release build failed' }
$exe = Join-Path $PSScriptRoot 'target\release\easy-dpi.exe'

if (-not $SkipSign) {
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
        Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
    if (-not $signtool) { throw 'signtool.exe not found: install the Windows 10/11 SDK' }

    if ($PfxPath) {
        $pw = Read-Host 'PFX password' -AsSecureString
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringUni(
            [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($pw))
        & $signtool.FullName sign /fd SHA256 /f $PfxPath /p $plain /tr $TimestampUrl /td SHA256 /d easy-dpi $exe
        $plain = $null
    } else {
        $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
            Where-Object Subject -eq $CertSubject | Sort-Object NotAfter -Descending | Select-Object -First 1
        if (-not $cert) {
            Write-Host "Creating self-signed test certificate '$CertSubject' in CurrentUser\My"
            $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $CertSubject `
                -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA -KeyLength 3072 `
                -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(3)
        }
        & $signtool.FullName sign /fd SHA256 /sha1 $cert.Thumbprint /s My /tr $TimestampUrl /td SHA256 /d easy-dpi $exe
    }
    if ($LASTEXITCODE) { throw 'signing failed' }
    $sig = Get-AuthenticodeSignature $exe
    Write-Host "Signature: $($sig.Status) ($($sig.SignerCertificate.Subject)); timestamped: $([bool]$sig.TimeStamperCertificate)"
}

$name = "easy-dpi-$version-win-x64"
$stage = Join-Path $PSScriptRoot "dist\$name"
Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force (Join-Path $stage 'licenses') | Out-Null
Copy-Item $exe, README.md $stage
Copy-Item licenses\* (Join-Path $stage 'licenses')
$zip = Join-Path $PSScriptRoot "dist\$name.zip"
Remove-Item $zip -Force -ErrorAction SilentlyContinue
Compress-Archive -Path "$stage\*" -DestinationPath $zip
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash
"$hash  $name.zip" | Set-Content "$zip.sha256" -Encoding ascii
Write-Host "== $zip"
Write-Host "   SHA256 $hash"
