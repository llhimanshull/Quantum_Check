param(
    [string]$Image = "quantumcheck:milestone-3"
)

# OpenSSL writes normal progress text to stderr. Windows PowerShell can turn
# redirected native stderr into a terminating NativeCommandError under Stop.
# Keep it capturable here and use each native process's exit code below.
$ErrorActionPreference = "Continue"

$versionOutput = & docker run --rm --entrypoint /opt/openssl/bin/openssl $Image version 2>&1
$versionExitCode = $LASTEXITCODE
$versionText = (($versionOutput | ForEach-Object { "$_" }) -join " ") -replace '\s+', ' '
Write-Output $versionText
if ($versionExitCode -ne 0 -or $versionText -notmatch 'OpenSSL 3\.5\.') {
    throw "Expected OpenSSL 3.5.x in the container."
}

# Pass fixed OpenSSL arguments directly to Docker. Avoid sending a shell program
# through PowerShell's native-command argument parser.
$probeOutput = & docker run --rm --entrypoint /opt/openssl/bin/openssl $Image `
    s_client -connect cloudflare.com:443 -servername cloudflare.com `
    -tls1_3 -groups X25519MLKEM768 -brief 2>&1
$probeExitCode = $LASTEXITCODE
$probeText = (($probeOutput | ForEach-Object { "$_" }) -join " ") -replace '\s+', ' '

if ($probeExitCode -ne 0 -or $probeText -notmatch 'Negotiated\s+TLS1\.3\s+group:\s+X25519MLKEM768') {
    Write-Output $probeText
    throw "In-container TLS 1.3 handshake did not negotiate X25519MLKEM768."
}

Write-Output "Negotiated TLS1.3 group: X25519MLKEM768"
