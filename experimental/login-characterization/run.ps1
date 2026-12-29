$ErrorActionPreference = 'Stop'
$container = $null
$image = 'postgres@sha256:32d89e53fae4fdd5b1dfc4d5b3bab30ddc63bc11828467ac89f80e4fcb9ae585'
try {
    $name = 'entra-login-lab-' + [guid]::NewGuid().ToString('N')
    $container = docker run --detach --rm --pull never --network none --name $name `
        --memory 256m --cpus 0.5 --pids-limit 128 `
        --tmpfs '/var/lib/postgresql/data:rw,nosuid,nodev,size=128m' `
        --env POSTGRES_HOST_AUTH_METHOD=trust $image
    if ($LASTEXITCODE -ne 0 -or -not $container) {
        throw 'Could not create the isolated PostgreSQL container.'
    }
    $ready = $false
    for ($i = 0; $i -lt 60; $i++) {
        docker exec $container pg_isready -U postgres 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) {
            $ready = $true
            break
        }
        Start-Sleep -Seconds 1
    }
    if (-not $ready) {
        throw 'Isolated PostgreSQL did not become ready.'
    }
    Get-Content -Raw (Join-Path $PSScriptRoot 'name-collision.sql') |
        docker exec -i $container psql -X -U postgres -d postgres -v ON_ERROR_STOP=1
    if ($LASTEXITCODE -ne 0) {
        throw 'Login selection characterization failed.'
    }
} finally {
    if ($container) {
        docker rm -f -v $container | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "Could not remove isolated login test container $container"
        }
    }
}
