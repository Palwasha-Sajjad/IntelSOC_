param(
    [string]$Database = 'intelsoc',
    [Parameter(Mandatory = $true)][string]$DbUser
)

$ErrorActionPreference = 'Stop'
if ($Database -notmatch '^[A-Za-z0-9_][A-Za-z0-9_-]*$' -or $DbUser -notmatch '^[A-Za-z0-9_][A-Za-z0-9_-]*$') {
    throw 'Supply the main database and approved read-only role names'
}

try {
    $backend = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/v1/health' -TimeoutSec 5
    [pscustomobject]@{ Backend = $backend.status; Service = $backend.service }
} catch {
    Write-Warning 'FastAPI health probe failed'
}

$worker = @(Get-CimInstance Win32_Process | Where-Object {
    $_.Name -match '^python(?:w)?\.exe$' -and
    $_.CommandLine -match 'app\.workers\.response_worker|[\\/]launch-worker\.py'
})
if ($worker.Count -eq 0) { Write-Warning 'No local response worker Python process matched' }
$worker | Select-Object ProcessId, Name, CreationDate

$redis = Get-Command redis-cli -CommandType Application -ErrorAction SilentlyContinue
if ($redis) {
    & $redis.Source -h 127.0.0.1 -p 6380 PING
    if ($LASTEXITCODE -ne 0) { Write-Warning 'Redis PING failed' }
} else {
    Write-Warning 'redis-cli unavailable. Run PING with the existing Redis client against port 6380.'
}

$psql = Get-Command psql -CommandType Application
foreach ($key in @('PGHOSTADDR', 'PGSERVICE', 'PGSERVICEFILE', 'PGOPTIONS')) {
    if (Test-Path "Env:$key") { throw "Remove inherited $key in this shell before monitoring" }
}
& $psql.Source -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -p 5433 -U $DbUser -d $Database -f (Join-Path $PSScriptRoot 'monitor-main.sql')
if ($LASTEXITCODE -ne 0) { throw 'Read-only PostgreSQL monitoring failed' }
