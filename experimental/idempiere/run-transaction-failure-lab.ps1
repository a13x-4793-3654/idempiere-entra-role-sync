$ErrorActionPreference = 'Stop'
$target = 'idempiereofficial/idempiere@sha256:97c20749aa035dbe7e9091eed1cb77503cf0b4bc641cfa97d72fd95200c9ecda'
$postgres = 'postgres@sha256:32d89e53fae4fdd5b1dfc4d5b3bab30ddc63bc11828467ac89f80e4fcb9ae585'
$prefix = 'copilot-entra-guard-agent-' + [Guid]::NewGuid().ToString('N').Substring(0, 10)
$network = "$prefix-net"
$db = "$prefix-db"
$runner = "$prefix-java"
$networkCreated = $false
$dbCreated = $false
$runnerCreated = $false

function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker command failed: $($args[0])" }
}

try {
    # Refuse missing images rather than downloading a changed tag or touching host services.
    Invoke-Docker image inspect $target --format '{{.Id}}'
    Invoke-Docker image inspect $postgres --format '{{.Id}}'
    Invoke-Docker network create --internal $network
    $networkCreated = $true
    # Trust is confined to this newly-created internal network; no ports or host mounts.
    # PostgreSQL data stays in tmpfs; no persistent/anonymous database volume is created.
    Invoke-Docker create --name $db --network $network --network-alias db `
        --memory 256m --cpus 1 --pids-limit 128 `
        --tmpfs '/var/lib/postgresql/data:rw,nosuid,nodev,size=128m' `
        -e POSTGRES_USER=guard_lab -e POSTGRES_DB=guard_lab `
        -e POSTGRES_HOST_AUTH_METHOD=trust $postgres
    $dbCreated = $true
    Invoke-Docker start $db
    $ready = $false
    for ($attempt = 0; $attempt -lt 30; $attempt++) {
        & docker exec $db pg_isready -U guard_lab -d guard_lab *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $ready) { throw 'Isolated PostgreSQL did not become ready' }

    $command = @'
set -eu
test -f plugins/org.adempiere.base_13.0.0.202603090043.jar
test -f plugins/org.postgresql.jdbc_42.7.8.jar
mkdir -p /opt/idempiere/guard-agent-classes
javac -cp 'plugins/*' -d guard-agent-classes TransactionFailureLab.java
java -cp 'guard-agent-classes:plugins/*' org.idempiere.entrasync.TransactionFailureLab
'@
    $command = $command.Replace("`r", '')
    Invoke-Docker create --name $runner --network $network --memory 512m `
        --cpus 1 --pids-limit 128 --entrypoint sh $target -c $command
    $runnerCreated = $true
    $source = Join-Path $PSScriptRoot 'src\test\java\org\idempiere\entrasync\TransactionFailureLab.java'
    Invoke-Docker cp $source "${runner}:/opt/idempiere/TransactionFailureLab.java"
    Invoke-Docker start $runner
    $finished = $false
    for ($attempt = 0; $attempt -lt 90; $attempt++) {
        $running = & docker inspect $runner --format '{{.State.Running}}'
        if ($LASTEXITCODE -ne 0) { throw 'Unable to inspect isolated runner' }
        if ($running -eq 'false') { $finished = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $finished) { throw 'Isolated lab exceeded 90 seconds' }
    Invoke-Docker logs $runner
    $exitCode = & docker inspect $runner --format '{{.State.ExitCode}}'
    if ($LASTEXITCODE -ne 0 -or $exitCode -ne '0') { throw 'Transaction failure lab failed' }
} finally {
    # Remove only the exact containers and network created by this invocation.
    $cleanupFailed = $false
    if ($runnerCreated) {
        & docker rm -f -v $runner
        if ($LASTEXITCODE -ne 0) { $cleanupFailed = $true }
    }
    if ($dbCreated) {
        & docker rm -f -v $db
        if ($LASTEXITCODE -ne 0) { $cleanupFailed = $true }
    }
    if ($networkCreated) {
        & docker network rm $network
        if ($LASTEXITCODE -ne 0) { $cleanupFailed = $true }
    }
    if ($cleanupFailed) { throw "Lab cleanup failed for resources with prefix $prefix" }
}
