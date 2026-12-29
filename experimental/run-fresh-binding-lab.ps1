$ErrorActionPreference = 'Stop'
$target = 'idempiereofficial/idempiere@sha256:97c20749aa035dbe7e9091eed1cb77503cf0b4bc641cfa97d72fd95200c9ecda'
$postgres = 'postgres@sha256:32d89e53fae4fdd5b1dfc4d5b3bab30ddc63bc11828467ac89f80e4fcb9ae585'
$prefix = 'copilot-fresh-binding-' + [guid]::NewGuid().ToString('N').Substring(0, 10)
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

    foreach ($database in @('identitylab', 'callbacklab', 'seedlab')) {
        Invoke-Docker exec $db createdb -U guard_lab $database
        if ($database -eq 'seedlab') { continue }
        foreach ($script in @('src\test\sql\identity-binding-fixture.sql',
                'sql\identity-binding.sql', 'sql\oidc-transactions.sql')) {
            Get-Content -Raw (Join-Path $PSScriptRoot $script) |
                & docker exec -i $db psql -X -U guard_lab -d $database -v ON_ERROR_STOP=1
            if ($LASTEXITCODE -ne 0) { throw 'Fixture setup failed' }
        }
    }
    $command = @'
set -eu
mkdir -p /tmp/lab/classes
(cd /tmp/lab && jar xf /opt/idempiere/plugins/org.idempiere.ui.sso.oidc_13.0.0.202603090043.jar lib)
CP='/tmp/lab/classes:/tmp/lab/lib/*:plugins/org.adempiere.ui.zk_13.0.0.202603090043'
for jar in plugins/*.jar; do
    case "$jar" in plugins/org.eclipse.jetty.http.spi_*) ;; *) CP="$CP:$jar" ;; esac
done
javac -Xlint:all,-path -Werror -cp "$CP" -d /tmp/lab/classes /tmp/main/*.java /tmp/integration/*.java /tmp/test/*.java
java -cp "$CP" org.idempiere.entrasync.AdministrativeAccessGateTest
java -cp "$CP" org.idempiere.entrasync.AdministrativeSessionMonitorTest
export LAB_DB_USER=guard_lab LAB_DB_PASSWORD=fixture-only
export LAB_JDBC_URL='jdbc:postgresql://db:5432/identitylab?connectTimeout=5&socketTimeout=10'
java -cp "$CP" org.idempiere.entrasync.IdlePostgresConnectionTest
java -cp "$CP" org.idempiere.entrasync.IdentityBindingRepositoryTest
java -cp "$CP" org.idempiere.entrasync.BackendTerminationLab
keytool -genkeypair -alias fixture -keyalg RSA -keysize 2048 -validity 1 -storetype PKCS12 -keystore /tmp/lab/key.p12 -storepass fixture-only -keypass fixture-only -dname CN=localhost -ext SAN=ip:127.0.0.1 >/dev/null 2>&1
export LAB_KEYSTORE=/tmp/lab/key.p12 LAB_KEYSTORE_PASSWORD=fixture-only
export LAB_JDBC_URL='jdbc:postgresql://db:5432/callbacklab?connectTimeout=5&socketTimeout=10'
java -cp "$CP" org.idempiere.entrasync.OidcTransactionRepositoryTest
java -cp "$CP" org.idempiere.entrasync.EntraAuthorizationCodeClientTest
(cd /tmp/lab && jar xf /opt/idempiere/data/seed/Adempiere_pg.jar)
printf 'CREATE SCHEMA adempiere;\n' > /tmp/lab/seed.sql
awk '/^CREATE TABLE adempiere\.(ad_user|ad_client|ad_role|ad_user_roles|ad_role_orgaccess|ad_user_orgaccess) \($/ { p=1 } p { print } p && /^\);$/ { p=0 }' /tmp/lab/Adempiere_pg.dmp >> /tmp/lab/seed.sql
printf 'ALTER TABLE adempiere.ad_user ADD PRIMARY KEY (ad_user_id);\nALTER TABLE adempiere.ad_client ADD PRIMARY KEY (ad_client_id);\n' >> /tmp/lab/seed.sql
PGPASSWORD=fixture-only psql -X -h db -U guard_lab -d seedlab -v ON_ERROR_STOP=1 -f /tmp/lab/seed.sql
PGPASSWORD=fixture-only psql -X -h db -U guard_lab -d seedlab -v ON_ERROR_STOP=1 -f /tmp/identity-binding.sql
export LAB_JDBC_URL='jdbc:postgresql://db:5432/seedlab?connectTimeout=5&socketTimeout=10'
java -cp "$CP" org.idempiere.entrasync.BoundRoleSeedSchemaTest
'@
    $command = $command.Replace("`r", '')
    Invoke-Docker create --pull never --name $runner --network $network --memory 768m `
        --cpus 2 --pids-limit 128 --entrypoint sh $target -c $command
    $runnerCreated = $true
    Invoke-Docker cp (Join-Path $PSScriptRoot 'src\main\java\org\idempiere\entrasync') "${runner}:/tmp/main"
    Invoke-Docker cp (Join-Path $PSScriptRoot 'src\test\java\org\idempiere\entrasync') "${runner}:/tmp/test"
    Invoke-Docker cp (Join-Path $PSScriptRoot 'idempiere\src\main\java\org\idempiere\entrasync') "${runner}:/tmp/integration"
    Invoke-Docker cp (Join-Path $PSScriptRoot 'sql\identity-binding.sql') "${runner}:/tmp/identity-binding.sql"
    Invoke-Docker start $runner
    $finished = $false
    for ($i = 0; $i -lt 90; $i++) {
        $running = & docker inspect $runner --format '{{.State.Running}}'
        if ($LASTEXITCODE -ne 0) { throw 'Runner inspection failed' }
        if ($running -eq 'false') { $finished = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $finished) { throw 'Isolated lab exceeded 90 seconds' }
    Invoke-Docker logs $runner
    $code = & docker inspect $runner --format '{{.State.ExitCode}}'
    if ($LASTEXITCODE -ne 0 -or $code -ne '0') { throw 'Fresh-binding lab failed' }
} finally {
    $cleanupFailed = $false
    if ($runnerCreated) { & docker rm -f -v $runner; if ($LASTEXITCODE -ne 0) { $cleanupFailed = $true } }
    if ($dbCreated) { & docker rm -f -v $db; if ($LASTEXITCODE -ne 0) { $cleanupFailed = $true } }
    if ($networkCreated) { & docker network rm $network; if ($LASTEXITCODE -ne 0) { $cleanupFailed = $true } }
    if ($cleanupFailed) { throw "Lab cleanup failed for resources with prefix $prefix" }
}
