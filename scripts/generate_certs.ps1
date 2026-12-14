<#
.SYNOPSIS
    SOVEREIGN-ID Local Sandbox PKI Generator (Windows PowerShell 5.1+).
.DESCRIPTION
    Menghasilkan rantai sertifikat X.509 v3 ES256 (ECDSA P-256) simulasi lokal
    PSrE Induk BSSN (LOCAL_PSRE_SIMULATION) dan Local TSA (LOCAL_TSA_SIMULATION):
      - certs/psre_root_ca.crt   & certs/psre_root_ca.key
      - certs/trusted_camera.crt & certs/trusted_camera.key (+ trusted_camera_chain.pem)
      - certs/ai_provider.crt    & certs/ai_provider.key    (+ ai_provider_chain.pem)
      - certs/local_tsa.crt      & certs/local_tsa.key
#>
$ErrorActionPreference = 'Stop'

function Resolve-OpenSSL {
    $cmd = Get-Command openssl -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $candidates = @(
        'C:\Program Files\Git\usr\bin\openssl.exe',
        'C:\Program Files\Git\mingw64\bin\openssl.exe',
        'C:\Program Files\OpenSSL-Win64\bin\openssl.exe',
        'C:\Program Files (x86)\OpenSSL-Win32\bin\openssl.exe'
    )
    foreach ($p in $candidates) {
        if (Test-Path $p) { return $p }
    }
    throw 'OpenSSL tidak ditemukan di PATH maupun direktori instalasi standar Git/OpenSSL.'
}

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Text.Replace("`r`n", "`n"), $utf8NoBom)
}

function Invoke-OpenSSL {
    param([string]$Exe, [string[]]$ArgsList)
    & $Exe @ArgsList
    if ($LASTEXITCODE -ne 0) {
        throw "OpenSSL gagal (exit code $LASTEXITCODE): openssl $($ArgsList -join ' ')"
    }
}

$openssl = Resolve-OpenSSL
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$repoRoot = Split-Path -Parent $scriptDir
$certsDir = Join-Path $repoRoot 'certs'

New-Item -ItemType Directory -Force -Path $certsDir | Out-Null
Write-Host "[SOVEREIGN-ID] Menggunakan OpenSSL: $openssl"

# 1. Root CA (Simulasi PSrE Induk BSSN)
$rootEcKey = Join-Path $certsDir 'psre_root_ca_ec.key'
$rootKey   = Join-Path $certsDir 'psre_root_ca.key'
$rootCrt   = Join-Path $certsDir 'psre_root_ca.crt'
$rootCnf   = Join-Path $certsDir 'psre_root_ca.cnf'

Write-Host '[SOVEREIGN-ID] Membuat Root CA: certs/psre_root_ca.crt & .key (ECDSA P-256)...'
Invoke-OpenSSL $openssl @('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', $rootEcKey)
Invoke-OpenSSL $openssl @('pkcs8', '-topk8', '-nocrypt', '-in', $rootEcKey, '-out', $rootKey)
Remove-Item -Force -ErrorAction SilentlyContinue $rootEcKey

$rootCnfBody = @'
[req]
default_bits = 256
prompt = no
default_md = sha256
distinguished_name = dn
x509_extensions = v3_ca

[dn]
C = ID
ST = DKI Jakarta
L = Jakarta
O = SOVEREIGN-ID LOCAL_PSRE_SIMULATION
OU = PSrE Induk BSSN Sandbox Root CA
CN = SOVEREIGN-ID PSrE Root CA [LOCAL_PSRE_SIMULATION]

[v3_ca]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always,issuer
basicConstraints = critical, CA:TRUE, pathlen:1
keyUsage = critical, digitalSignature, keyCertSign, cRLSign
'@
Write-Utf8NoBom -Path $rootCnf -Text $rootCnfBody

Invoke-OpenSSL $openssl @('req', '-x509', '-new', '-nodes', '-key', $rootKey, '-sha256', '-days', '1825', '-config', $rootCnf, '-out', $rootCrt)
Remove-Item -Force -ErrorAction SilentlyContinue $rootCnf

function New-LeafCertificate {
    param(
        [string]$Name,
        [string]$OrgUnit,
        [string]$CommonName,
        [string]$ExtKeyUsage
    )
    $ecKey    = Join-Path $certsDir "${Name}_ec.key"
    $keyPath  = Join-Path $certsDir "${Name}.key"
    $csrPath  = Join-Path $certsDir "${Name}.csr"
    $crtPath  = Join-Path $certsDir "${Name}.crt"
    $cnfPath  = Join-Path $certsDir "${Name}.cnf"
    $chainPem = Join-Path $certsDir "${Name}_chain.pem"

    Write-Host "[SOVEREIGN-ID] Membuat sertifikat leaf: certs/${Name}.crt & .key (${CommonName})..."
    Invoke-OpenSSL $openssl @('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', $ecKey)
    Invoke-OpenSSL $openssl @('pkcs8', '-topk8', '-nocrypt', '-in', $ecKey, '-out', $keyPath)
    Remove-Item -Force -ErrorAction SilentlyContinue $ecKey

    $cnfBody = @"
[req]
prompt = no
default_md = sha256
distinguished_name = dn

[dn]
C = ID
ST = DKI Jakarta
L = Jakarta
O = SOVEREIGN-ID LOCAL_PSRE_SIMULATION
OU = $OrgUnit
CN = $CommonName

[v3_ext]
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = $ExtKeyUsage
"@
    Write-Utf8NoBom -Path $cnfPath -Text $cnfBody

    Invoke-OpenSSL $openssl @('req', '-new', '-key', $keyPath, '-config', $cnfPath, '-out', $csrPath)
    Invoke-OpenSSL $openssl @('x509', '-req', '-in', $csrPath, '-CA', $rootCrt, '-CAkey', $rootKey, '-CAcreateserial', '-out', $crtPath, '-days', '730', '-sha256', '-extfile', $cnfPath, '-extensions', 'v3_ext')

    $leafText = [System.IO.File]::ReadAllText($crtPath)
    $rootText = [System.IO.File]::ReadAllText($rootCrt)
    Write-Utf8NoBom -Path $chainPem -Text ($leafText.TrimEnd() + "`n" + $rootText.TrimEnd() + "`n")

    Remove-Item -Force -ErrorAction SilentlyContinue $csrPath, $cnfPath
}

# 2. Perangkat perekam organik tepercaya (ditandatangani Root CA)
New-LeafCertificate -Name 'trusted_camera' -OrgUnit 'TrustedCaptureDevice' -CommonName 'Trusted Organic Camera 01 [LOCAL_PSRE_SIMULATION]' -ExtKeyUsage 'emailProtection'

# 3. Penyedia sistem KA generatif (ditandatangani Root CA)
New-LeafCertificate -Name 'ai_provider' -OrgUnit 'GenerativeAIProvider' -CommonName 'SovereignAI Provider v1.0 [LOCAL_PSRE_SIMULATION]' -ExtKeyUsage 'emailProtection'

# 4. Simulasi Local RFC 3161 TSA (ditandatangani Root CA)
New-LeafCertificate -Name 'local_tsa' -OrgUnit 'LocalTimestampAuthority' -CommonName 'Sovereign Local TSA [LOCAL_TSA_SIMULATION]' -ExtKeyUsage 'critical,timeStamping'

Write-Host '[SOVEREIGN-ID] Memverifikasi rantai sertifikat X.509 terhadap psre_root_ca.crt...'
Invoke-OpenSSL $openssl @(
    'verify', '-CAfile', $rootCrt,
    (Join-Path $certsDir 'trusted_camera.crt'),
    (Join-Path $certsDir 'ai_provider.crt'),
    (Join-Path $certsDir 'local_tsa.crt')
)

Write-Host "[SOVEREIGN-ID] Seluruh sertifikat berhasil dibuat di: $certsDir"
Get-ChildItem -Path $certsDir | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize
