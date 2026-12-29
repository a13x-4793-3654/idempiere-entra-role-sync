$ErrorActionPreference = 'Stop'
$target = 'idempiereofficial/idempiere@sha256:97c20749aa035dbe7e9091eed1cb77503cf0b4bc641cfa97d72fd95200c9ecda'
$postgres = 'postgres@sha256:32d89e53fae4fdd5b1dfc4d5b3bab30ddc63bc11828467ac89f80e4fcb9ae585'
$prefix = 'copilot-actual-login-' + [guid]::NewGuid().ToString('N').Substring(0, 10)
$network = "$prefix-net"
$db = "$prefix-db"
$runner = "$prefix-run"
$networkCreated = $false
$dbCreated = $false
$runnerCreated = $false

function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker command failed: $($args[0])" }
}

try {
    Invoke-Docker image inspect $target --format '{{.Id}}'
    Invoke-Docker image inspect $postgres --format '{{.Id}}'
    Invoke-Docker network create --internal $network
    $networkCreated = $true
    Invoke-Docker create --pull never --name $db --network $network --network-alias db `
        --memory 256m --cpus 1 --pids-limit 128 `
        --tmpfs '/var/lib/postgresql/data:rw,nosuid,nodev,size=128m' `
        -e POSTGRES_USER=guard_lab -e POSTGRES_DB=guard_lab `
        -e POSTGRES_HOST_AUTH_METHOD=trust $postgres
    $dbCreated = $true
    Invoke-Docker start $db
    $ready = $false
    for ($i = 0; $i -lt 30; $i++) {
        & docker exec $db pg_isready -U guard_lab -d guard_lab *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $ready) { throw 'Isolated PostgreSQL did not become ready' }

    $command = 'mkdir -p /tmp/lab /tmp/classes && ' +
        '(cd /tmp/lab && jar xf /opt/idempiere/plugins/org.idempiere.ui.sso.oidc_13.0.0.202603090043.jar lib) && ' +
        'javac -Xlint:all,-path -Werror -cp "plugins/*:plugins/org.adempiere.ui.zk_13.0.0.202603090043:/tmp/lab/lib/*" -d /tmp/classes /tmp/main/*.java /tmp/integration/*.java LoginRoleSelectionLab.java' +
        ' && timeout 40s java -cp "/tmp/classes:plugins/*:plugins/org.adempiere.ui.zk_13.0.0.202603090043:/tmp/lab/lib/*" LoginRoleSelectionLab'
    Invoke-Docker create --pull never --name $runner --network $network --memory 512m `
        --cpus 1 --pids-limit 128 --entrypoint sh $target -c $command
    $runnerCreated = $true
    Invoke-Docker cp (Join-Path $PSScriptRoot 'LoginRoleSelectionLab.java') `
        "${runner}:/opt/idempiere/LoginRoleSelectionLab.java"
    Invoke-Docker cp (Join-Path $PSScriptRoot '..\src\main\java\org\idempiere\entrasync') "${runner}:/tmp/main"
    Invoke-Docker cp (Join-Path $PSScriptRoot '..\idempiere\src\main\java\org\idempiere\entrasync') `
        "${runner}:/tmp/integration"
    Invoke-Docker start -a $runner
    $exitCode = & docker inspect $runner --format '{{.State.ExitCode}}'
    if ($LASTEXITCODE -ne 0 -or $exitCode -ne '0') { throw 'Target login role lab failed' }
} finally {
    $cleanupFailed = $false
    if ($runnerCreated) { & docker rm -f -v $runner; if ($LASTEXITCODE -ne 0) { $cleanupFailed = $true } }
    if ($dbCreated) { & docker rm -f -v $db; if ($LASTEXITCODE -ne 0) { $cleanupFailed = $true } }
    if ($networkCreated) { & docker network rm $network; if ($LASTEXITCODE -ne 0) { $cleanupFailed = $true } }
    if ($cleanupFailed) { throw "Lab cleanup failed for resources with prefix $prefix" }
}
