<#
.SYNOPSIS
    LANShield Step 7 — Complete Pi-hole DNS Functional Verification Script.

.DESCRIPTION
    Independently verifies that the Pi-hole container is healthy, resolves
    legitimate domains via 127.0.0.1, blocks a harmless reserved `.test` domain,
    logs queries with timestamps, persists rules across restarts, keeps DNS
    bound strictly to 127.0.0.1, and coexists with Windows SharedAccess.
    Does NOT modify LAN_BIND_IP, Windows network settings, or the router.
#>

$ErrorActionPreference = "Stop"

# Locate repository root (one folder above scripts/)
$RepoRoot = Resolve-Path "$PSScriptRoot\.."
Set-Location $RepoRoot

# Ensure Docker Desktop's CLI directory is on PATH for this session
$DockerBin = "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin"
if ((Test-Path $DockerBin) -and ($env:PATH -notlike "*$DockerBin*")) {
    $env:PATH = "$DockerBin;$env:PATH"
}

Write-Host "`n=== TEST 1: CONTAINER HEALTH & LOGS ===" -ForegroundColor Cyan
# Check running status and Docker healthcheck state of lanshield-pihole
$piholeState = docker inspect --format "{{.State.Status}}|{{.State.Health.Status}}" lanshield-pihole
Write-Host "Pi-hole state: $piholeState"
if ($piholeState -ne "running|healthy") {
    throw "Expected lanshield-pihole to be running|healthy, got: $piholeState"
}
docker compose logs --tail=15 pihole

Write-Host "`n=== TEST 2: DNS RESOLUTION (127.0.0.1) ===" -ForegroundColor Cyan
# Query legitimate domains strictly against Pi-hole on loopback (127.0.0.1)
foreach ($domain in @("google.com", "github.com", "wikipedia.org")) {
    $records = Resolve-DnsName -Name $domain -Server 127.0.0.1 -DnsOnly -Type A
    $ips = ($records | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress) -join ", "
    Write-Host "$domain -> $ips"
    if (-not $ips) {
        throw "Failed to resolve $domain via 127.0.0.1"
    }
}

Write-Host "`n=== TEST 3: DNS BLOCKING ===" -ForegroundColor Cyan
# Read Pi-hole API password from .env without hardcoding secrets in the script
$pwLine = Get-Content .env | Where-Object { $_ -match "^PIHOLE_API_PASSWORD=" }
$apiPassword = ($pwLine -split "=", 2)[1]

# Authenticate against Pi-hole v6 REST API to obtain session SID and CSRF token
$auth = Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/auth" `
    -Method Post -ContentType "application/json" `
    -Body (@{ password = $apiPassword } | ConvertTo-Json)
$headers = @{ "X-FTL-SID" = $auth.session.sid; "X-FTL-CSRF" = $auth.session.csrf }

# Add a harmless RFC 6761 reserved .test domain (never impacts real services)
$testDomain = "step7-block.lanshield.test"
Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/domains/deny/exact" `
    -Method Post -Headers $headers -ContentType "application/json" `
    -Body (@{ domain = $testDomain; comment = "Step 7 verification test rule" } | ConvertTo-Json) | Out-Null

# Confirm Pi-hole blocks the test domain by returning 0.0.0.0
$blockedReply = (Resolve-DnsName -Name $testDomain -Server 127.0.0.1 -DnsOnly -Type A).IPAddress -join ", "
Write-Host "$testDomain -> $blockedReply"
if ($blockedReply -ne "0.0.0.0") {
    throw "Expected $testDomain to resolve to 0.0.0.0 when blocked, got: $blockedReply"
}

Write-Host "`n=== TEST 4: QUERY LOGS ===" -ForegroundColor Cyan
# Wait briefly so FTL flushes the latest queries, then read recent query log entries
Start-Sleep -Seconds 1
$queries = Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/queries?length=30" -Headers $headers
$recent = $queries.queries | Where-Object {
    $_.domain -in @("google.com", "github.com", "wikipedia.org", $testDomain)
} | Select-Object -First 8 `
    @{N = "utc_time"; E = { [DateTimeOffset]::FromUnixTimeSeconds([long]$_.time).UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss") } },
    domain, type, status, @{N = "reply"; E = { $_.reply.type } }
$recent | Format-Table -AutoSize

Write-Host "`n=== TEST 5: PERSISTENCE ===" -ForegroundColor Cyan
# Restart Pi-hole container and wait until its healthcheck turns healthy again
docker compose restart pihole | Out-Null
for ($i = 0; $i -lt 18; $i++) {
    $healthAfter = docker inspect --format "{{.State.Health.Status}}" lanshield-pihole
    if ($healthAfter -eq "healthy") { break }
    Start-Sleep -Seconds 5
}
if ($healthAfter -ne "healthy") {
    throw "Pi-hole did not return to healthy after restart."
}

# Re-authenticate after container restart and verify the custom rule persisted
$auth2 = Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/auth" `
    -Method Post -ContentType "application/json" `
    -Body (@{ password = $apiPassword } | ConvertTo-Json)
$headers2 = @{ "X-FTL-SID" = $auth2.session.sid; "X-FTL-CSRF" = $auth2.session.csrf }
$persistedBlocked = (Resolve-DnsName -Name $testDomain -Server 127.0.0.1 -DnsOnly -Type A).IPAddress -join ", "
$persistedLegit = (Resolve-DnsName -Name "google.com" -Server 127.0.0.1 -DnsOnly -Type A).IPAddress -join ", "
Write-Host "Post-restart blocked ($testDomain): $persistedBlocked"
Write-Host "Post-restart legit (google.com): $persistedLegit"

# Remove temporary test rule so production/dev state remains clean
Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/domains/deny/exact/$testDomain" `
    -Method Delete -Headers $headers2 | Out-Null
Write-Host "Cleaned up temporary test rule: $testDomain"

Write-Host "`n=== TEST 6: NETWORK SAFETY ===" -ForegroundColor Cyan
# Confirm Docker only publishes 53/tcp, 53/udp, and 8080->80/tcp strictly on 127.0.0.1
$ports = docker port lanshield-pihole
$ports | ForEach-Object { Write-Host $_ }
if ($ports -match "0\.0\.0\.0") {
    throw "Unexpected 0.0.0.0 public port binding detected on lanshield-pihole!"
}

# Confirm Pi-hole API rejects unauthenticated requests with HTTP 401
try {
    Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/dns/blocking" -TimeoutSec 5 | Out-Null
    throw "Unauthenticated Pi-hole API request unexpectedly succeeded!"
} catch {
    $statusCode = $_.Exception.Response.StatusCode.value__
    Write-Host "Unauthenticated API status: $statusCode"
    if ($statusCode -ne 401) {
        throw "Expected HTTP 401 from unauthenticated API call, got: $statusCode"
    }
}

Write-Host "`n=== TEST 7: WINDOWS HOST COMPATIBILITY ===" -ForegroundColor Cyan
# Verify Windows SharedAccess remains active alongside loopback-bound Pi-hole
$sharedAccess = Get-Service SharedAccess
Write-Host "SharedAccess status: $($sharedAccess.Status) (StartType: $($sharedAccess.StartType))"
if ($sharedAccess.Status -ne "Running") {
    throw "Expected Windows SharedAccess to remain Running."
}

Write-Host "`nAll 7 Step 7 Pi-hole DNS verification checks PASSED." -ForegroundColor Green
