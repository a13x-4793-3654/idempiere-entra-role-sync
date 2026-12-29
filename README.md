# iDempiere Entra role synchronization

## Status: experimental components only — integration not implemented

**Do not deploy this repository to control access.** No synchronization,
authorization enforcement, or session revocation is integrated into iDempiere.
SSO alone does not satisfy the requirements below. No production iDempiere or
Entra environment was accessed, configured, or changed.

The public repository deliberately contains no actual tenant, application, group,
user, server, or credential values. Backup implementation and creation of an initial
Client or accounting data are out of scope.

## Intended behavior

* Two distinct Entra security groups govern two explicitly configured iDempiere
  roles: system administrator and a particular enterprise Client administrator.
  Membership in either group must not imply membership in the other.
* Verify membership at login and recheck while access is in use every four
  minutes, with a five-minute freshness limit. Group removal must revoke the
  relevant role and stop its use in already-authenticated sessions, not merely
  hide the role at the next login.
* Identity must be bound to the correct iDempiere user and Client using a verified,
  immutable Entra tenant/object identity, not a mutable email or display name.
* Missing identity, invalid configuration, failed or stale checks, and unavailable
  services must fail closed for managed administrative access. Normal access and a
  protected emergency administration path must be considered separately.

The selected four-minute **check interval** and five-minute freshness limit are
not a proven upper bound from group removal to denial. Directory propagation,
check duration, outages, concurrent work, and session enforcement affect the
actual time. Microsoft notes that Graph does not publish latency targets for
transitive membership checks; dynamic groups can take much longer to update.
The product owner must decide whether this risk is acceptable and whether nested
or dynamic group membership is permitted.

## What the upstream code establishes

These observations refer to iDempiere `release-13` at commit
[`c4fceddbd21472217ba6294c6b597922c878f191`](https://github.com/idempiere/idempiere/commit/c4fceddbd21472217ba6294c6b597922c878f191);
the deployed release and patches must be verified separately.

* The standard [OIDC provider](https://github.com/idempiere/idempiere/blob/c4fceddbd21472217ba6294c6b597922c878f191/org.idempiere.ui.sso.oidc/src/org/idempiere/ui/sso/oidc/service/OIDCPrincipalService.java)
  obtains UserInfo and maps the login name to its email or name; this provider
  does not synchronize Entra groups to roles. Its token-response path shown there
  does not establish a validated `tid`/`oid` binding for authorization. It creates
  a nonce, but the examined path does not show ID-token/nonce validation; callback
  state handling also accepts a missing stored state. These observations require
  security review of the complete deployed authentication path, not an assumption
  that adding group lookup makes it safe.
* [Login](https://github.com/idempiere/idempiere/blob/c4fceddbd21472217ba6294c6b597922c878f191/org.adempiere.base/src/org/compiere/util/Login.java)
  finds users by email or `LDAPUser`/name and enumerates active assignments from
  `AD_User_Roles`. Assigning or removing a database row alone does not establish
  that a role already selected in a live session ceases to authorize operations.
* [MSession.invalidateSessionsForUser](https://github.com/idempiere/idempiere/blob/c4fceddbd21472217ba6294c6b597922c878f191/org.adempiere.base/src/org/compiere/model/MSession.java#L324-L355)
  marks session records processed and evicts a local cache; this source alone does
  not prove that every HTTP, ZK, API, background, or multi-node session is
  terminated or blocked. The
  [web SSO filter](https://github.com/idempiere/idempiere/blob/c4fceddbd21472217ba6294c6b597922c878f191/org.adempiere.ui.zk/WEB-INF/src/org/adempiere/webui/sso/filter/SSOWebUIFilter.java#L109-L150)
  has request exclusions and an administrative login path. Its presence does not
  prove complete privileged-operation coverage.

An isolated PostgreSQL characterization of the target revision's relevant
`Login.getRoles` predicates shows that two active users with different home
Clients but the same name or email can contribute roles to the same selected
Client. Selecting by a bound user ID instead yields only that user's role in
the fixture. Run `.\experimental\login-characterization\run.ps1` with the
pinned PostgreSQL image already present in Docker. This models selected SQL
predicates; it does not execute iDempiere login or prove an exploitable login.

`.\experimental\login-characterization\run-target.ps1` additionally executes
the target build's `Login.getRoles` directly against a disposable PostgreSQL
fixture. In name-login mode it returns both users' active roles; disabling the
other user or that user's home Client removes the other role. The test substitutes
connection-provider setup and SQL conversion and does not run OSGi, SSO,
`getClients`, role selection UI, or a full login. The same lab also inserts an
experimental login validator into a synthetic validation engine and invokes
the target `Login.validateLogin`. It rejects a different user, unavailable
principal, wrong Client, missing assignment and removed group; an intentionally
failing sentinel prevents the test from completing an actual login. A Web UI
filter prototype rejects mocked requests and requests dispatched through the
target image's Jetty from a synthetic managed session after a simulated
membership refresh reports removal. In that Jetty fixture, an already-running
synthetic request inserted a row in a disposable PostgreSQL transaction before
removal and committed it after removal, even though the next request was
rejected. The fixture is not the iDempiere Web UI and uses direct JDBC rather
than an iDempiere transaction or business operation. These tests do not prove a
practical login exploit, safe identity
binding, or enforcement in a running Web UI. Both pinned images must already
be available locally; the lab publishes no ports and removes its own resources.

The same fixture also uses an experimental local monitor-controlled commit for
a second transaction. After the simulated refresh detects removal, that commit
is denied and the fixture explicitly rolls back; a separate connection confirms
the row is absent. This is not an iDempiere transaction hook: direct commits,
other sessions and nodes, jobs, external side effects, and rollback failure are
not controlled. A concurrent local commit holds the monitor lock and delays
refresh or close until commit returns, potentially beyond the freshness limit.
Commit failures can have unknown outcomes. Do not use this experiment for access
control or infer a revocation deadline from it.

`VerifiedWebIdentity`, `BoundLoginValidator`, and `ManagedWebSessionFilter`
are experimental components, not installed or registered in iDempiere.
The callback fixture tests a verified mock identity stored in a server-side
session and used by the login validator. The actual SSO provider, trusted
session lookup, validator and filter registration, monitor creation at role
selection, session rotation, and a complete browser login are not connected or
tested. The login validator only accepts the managed roles supplied by its gate
and is unsuitable as a global validator for ordinary access. The filter only
checks requests it receives; it cannot establish complete Web UI coverage,
stop an in-flight request, or control APIs and jobs. Name-based role lookup and
the role-selection UI still run before the validator, so this is not an
implementation of ID-bound role selection.

The experimental `findManagedRoles` query lists only the configured system and
Client role assignments for the bound `AD_User_ID`; it does not check group
membership and is not an authorization decision. An isolated test using the
target seed schema confirms that another user with the same name does not
contribute roles. No iDempiere login or role-selection UI calls this query yet.

## Required design and release gates

1. Establish an authenticated, verified Entra-to-iDempiere mapping: validate the
   issuer, audience, signature, lifetime, state, nonce and other applicable OIDC
   requirements with a maintained implementation; bind trusted `tid` and `oid` to
   one explicitly provisioned `AD_User` and the intended Client. Reject ambiguous,
   missing, cross-tenant, or remapped identities. Do not rely on email, name, or
   unverified request parameters for authorization.
2. Resolve and constrain both distinct group IDs and role/Client IDs in protected
   deployment configuration, validate group security properties, and prevent manual,
   inherited, alternate-login, API, or other role assignments from bypassing the
   policy. Preserve unrelated roles and explicitly exclude emergency identities from
   automation. The actual values must never be committed.
3. Use a fresh, authenticated membership check with bounded timeouts and explicit
   failure handling. Microsoft Graph
   [`checkMemberGroups`](https://learn.microsoft.com/en-us/graph/api/directoryobject-checkmembergroups?view=graph-rest-1.0)
   is a candidate: it is transitive, can evaluate both groups in one call, and has
   specific application/delegated permissions. Hidden membership may be omitted
   without appropriate access; account for this rather than treating an incomplete
   response as authoritative. Choose credentials and least privileges only after
   confirming the deployment model. Do not log tokens, authorization headers,
   credentials, or raw identity claims.
4. Prove a fail-closed enforcement point for **every** enabled privileged operation,
   including login, role switching, active sessions, APIs, background jobs and all
   server nodes. Ensure a five-minute freshness limit is enforced even when polling
   stops, a node restarts, the network fails, or the database/cache is stale. Define
   and test transaction boundaries and in-flight work: stopping future requests is
   not proof that already-running operations were rolled back.
5. Provide an independently authenticated emergency path, protected from normal
   network access and ordinary users, with strong independent authentication,
   restricted authorization, secured credentials, audit alerts, and regular
   recovery exercises. An Entra emergency account by itself is not independent of
   an Entra outage; iDempiere recovery must be designed separately. See Microsoft's
   [emergency access guidance](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/security-emergency-access).
6. In an isolated iDempiere 13 environment, test both groups independently and
   together; add/remove membership while a privileged session is active; exercise
   role switching and all enabled access channels across nodes; verify denial after
   removal and after stale/error checks; test recovery and emergency access.
   Include duplicate mappings, invalid tokens, Graph errors/timeouts, restarts,
   races, partial failures, and unaffected non-admin access. Record observed timings
   and residual risks before approving deployment.

Microsoft recommends immutable tenant/object identifiers for authorization:
[claims validation](https://learn.microsoft.com/en-us/entra/identity-platform/claims-validation).
See also [dynamic group processing](https://learn.microsoft.com/en-us/entra/identity/users/manage-dynamic-group).

## Selected failure-isolation policy

The selected two-stage policy is not implemented by this repository and is
not an instruction to stop a production service.

| Condition | Selected response (not implemented) | Possible impact |
|---|---|---|
| A managed user's membership is removed, a check fails, or the last successful check is at least five minutes old | Deny new managed-role access across all nodes and enabled access paths; prevent new jobs running as that identity. Preserve unrelated access and an independent emergency path only if their separation has been demonstrated. | The affected administrator loses access. Directory propagation can delay detection, and stopping in-flight work is not yet demonstrated. |
| A rollback fails, commit outcome or physical connection termination is uncertain, or comprehensive managed-access enforcement cannot be established | Stop the affected privileged workflow and do not retry. If narrower isolation cannot be proven, fence all iDempiere application nodes, API entry points and related scheduled or external jobs according to an approved runbook. Do not stop a shared database or unrelated services without separate authorization. | All users and Clients of the fenced iDempiere service may be affected. An emergency login inside the stopped application may also be unavailable. |

Recovery requires the responsible operators to keep the affected workflow
isolated, confirm the uncertain connection is no longer able to commit, and
inspect the authoritative database and affected work through an approved
read-only process. Treat the outcome as unknown, not rolled back; reconcile any
changes under DBA control. Resume only after the cause and permissions are
verified, the independent emergency path is exercised, and the affected
access paths and nodes are checked. Do not automatically retry an indeterminate
transaction or assume a restart alone reconciles it.

An existing SSH/Docker management terminal has been confirmed usable separately
from the application. Independence from a host-wide failure, an assigned
stop/recovery decision-maker, and a tested recovery procedure are not confirmed.
The terminal alone does not establish a protected or exercised emergency path.

The owner may choose broader isolation when narrower isolation cannot be
proven, accepting greater disruption. A narrower response requires evidence
covering every enabled path and in-flight operation; it is not established by
these experiments. Continuing privileged operation with monitoring alone
does not satisfy the requested fail-closed behavior.

Before deciding, an authorized operator should use existing configuration
inventories and read-only monitoring to identify the deployed build and
patches, node and routing arrangement, enabled Web/API/job/integration
paths, database and connection-pool product and version, shared-service
boundaries, emergency access, and owners and acceptable downtime. Share only
sanitized component types, counts and enabled/disabled/unknown states: do not
publish actual identifiers, connection strings, URLs, credentials or logs.
Backup implementation remains outside this project.

## Isolated environment check

The official `idempiereofficial/idempiere:13-release` image was started with a
fresh sample PostgreSQL database on an internal Docker network, without host port
publishing or real customer data. The Web UI returned HTTP 200 inside the container.
The image reported build `13.0.0.202603090043` (2026-03-09), which is older than
the upstream commit examined above. In source history near that build,
`MSession.invalidateSessionsForUser` is absent, reinforcing the need to verify the
exact deployed version before relying on that method.

This was a startup check only: no sign-in, membership change, active-session
revocation, integration, or Entra test was performed. It provides no evidence that
the required synchronization or authorization enforcement works.

### Isolated OIDC investigation

The target build was also tested with a loopback-only mock identity provider and
disposable test identities. An unsolicited callback without saved state reached
the upstream token and UserInfo endpoints. This establishes that those endpoints
were reached, not that a complete login succeeded.

An unpublished, experimental replacement of the OIDC provider class was tested
only in the isolated container over HTTPS. In these tests it rejected missing or
incorrect state, callback replay including a concurrent replay, unsigned or
incorrectly signed tokens, expired tokens, incorrect issuer or audience, missing
or incorrect nonce, and a mismatched UserInfo subject. A valid mock token reached
UserInfo. These limited tests do not establish a successful end-to-end login,
complete OIDC security, compatibility with Entra, or safe operation across nodes.
The experimental replacement is not included in this repository and is not
approved for deployment.

`EntraIdTokenVerifier` is a separate, experimental verifier for single-tenant
Entra v2 ID tokens. It uses the target image's bundled Nimbus implementation
for RS256 signature, issuer, audience, expiration and nonce validation, then
checks the tenant/object IDs, token version, `nbf`, `iat` and authorized party.
It returns the tenant and object IDs only after these checks. Tests use
in-memory test keys, not Entra or a live JWKS endpoint. The bundled Nimbus
validator alone did not reject a future `nbf` in this test, so the wrapper
checks it explicitly.

The experimental binding repository can look up an unexpired result from this
verifier. The mock callback-to-session bridge is not connected to an iDempiere
provider or servlet callback. In
particular the verifier does not initiate OIDC or validate UserInfo.
The pinned JWKS retriever rejects redirects and bounds response size and total
request time; tests use a local mock HTTPS endpoint. Actual Entra JWKS responses,
key rotation and interoperability have not been verified. This is not a
complete login implementation and must not be enabled in production.

`OidcTransactionRepository` experimentally generates random state, nonce and
an S256 PKCE verifier, stores only hashes of the state and browser session ID,
and atomically consumes the matching PostgreSQL row before verification. The
nonce and PKCE verifier are stored in the database and must be protected. A replacement login attempt
invalidates the prior unconsumed attempt. Tests covered expiration, replay and
two concurrent callbacks on separate database connections. The SQL statements
set a five-second JDBC query timeout, but this does not bound connection
acquisition or all network failures. If a database operation times out or the
connection fails, its outcome can be uncertain; do not assume the callback
state was preserved or retry it as though nothing happened. This is not wired
to the servlet: a future caller must obtain the session ID from a trusted
cookie-only server session, reject duplicate callback parameters, prevent
session fixation, and protect database permissions, timeouts and transaction
cleanup. A replaced
attempt already consumed by an in-flight callback is not canceled.

`EntraAuthorizationCodeClient` experimentally exchanges the code once at the
fixed tenant-specific Entra endpoint, using the stored redirect and PKCE
verifier. Its client secret must come from protected configuration; the client
does not obtain or persist credentials. A mock HTTPS test joined the exchange,
verified identity binding and role policy using synthetic data, but no real
Entra request or iDempiere login occurred. The confidential-client flow, memory
handling of secrets and deployment-specific credential choice remain subject
to security review.

`EntraLoginCoordinator` composes state consumption, code exchange and verified
identity binding into an immutable principal. The mock HTTPS and disposable
database test covers a successful binding, wrong session, replay, unbound
identity and inactive binding. Its caller must supply a trusted server-side
session ID and protect the principal in that same session. It does not create
or authenticate an iDempiere session, select a role, prevent session fixation,
or enforce access.

The material release blockers remain: immutable identity binding and role
synchronization are not integrated; active-session and other privileged access
paths have not been proven to enforce revocation; and the independent emergency
path has not been established. Until these are addressed, the security risk
remains high and this project must not be used for access control.

### Experimental administrative access policy

`experimental/` contains a standalone policy prototype and focused tests. It
models separate system and Client administrator groups, rejects mismatched
identities and role/Client pairs, and requires a fresh membership result at least
every five minutes when its `authorize` method is called. Membership errors,
unexpected group IDs, and results taking five minutes or longer do not grant
access. Cached results may continue to grant access until the next check; this
interval is not a guarantee of how quickly Entra reports a removal.
The caller can explicitly force a membership recheck using `refresh` after
the identity, binding and requested role pass validation. A failed membership
recheck clears the cached result. This method does not schedule checks or
stop operations itself.
`AdministrativeSessionMonitor` is a separate, unconnected prototype which
schedules refreshes every four minutes, as selected, to leave margin before the
five-minute freshness limit. It denies while checking and latches failures,
expiry or task shutdown until a new monitor is established. Tests use synthetic
sessions and an injected clock and scheduler. The monitor and gate must use the same
monotonic clock. The monitor cannot force callers to check its decision, stop
an operation already running or provide cross-node enforcement.
Each authorization also requires a caller-supplied authoritative binding check
and role-assignment check before and after the membership check. An inactive,
changed or unavailable binding or assignment denies access and clears the
membership cache. These checks are not
atomic with the operation or with a concurrent binding change. The binding
and assignment sources must read a fresh committed view, not a long-lived
transaction snapshot, and must impose appropriate connection and query timeouts.
The experimental verified-identity, current-binding, role-assignment and OIDC
transaction operations require JDBC auto-commit and an idle PostgreSQL driver
connection, including for SQL `BEGIN` with auto-commit enabled. They reject
drivers or wrappers that cannot expose PostgreSQL's `BaseConnection`. This
driver-specific check does not prove freshness for arbitrary wrappers or shared
connections: callers must provide a trustworthy exclusive connection. An
isolated test covers the target image's Hikari wrapper, but OSGi and the
deployed pool's behavior remain unverified.
The low-level `findByVerifiedClaims` lookup does not enforce freshness and is
not an authorization or login API.
Run `.\experimental\run-fresh-binding-lab.ps1` with the pinned Docker images
already present to test these checks, the mock HTTPS callback, and extracted
target-seed table definitions on an internal network. The fixture data and
credentials are synthetic and the script removes its own resources.

This code is **not integrated into iDempiere** and does not update roles, run an
iDempiere background job, authenticate a user, or interrupt an existing session. Its caller
would have to provide a verified, unique
tenant/object/user binding, an authenticated and complete membership source with
bounded network timeouts, and enforce every privileged operation. A missing or
failed check must not fall through to a different authorization path. The code
and its simulated tests do not establish any of these prerequisites or protect
production access.

Run the test with Java 17 or newer from the repository root, for example in
PowerShell:

```powershell
$out = Join-Path $env:TEMP "idempiere-entra-policy-test"
New-Item -ItemType Directory -Force $out | Out-Null
javac --release 17 -Xlint:all -Werror -d $out `
  experimental\src\main\java\org\idempiere\entrasync\AdministrativeAccessGate.java `
  experimental\src\test\java\org\idempiere\entrasync\AdministrativeAccessGateTest.java
if ($LASTEXITCODE -eq 0) { java -cp $out org.idempiere.entrasync.AdministrativeAccessGateTest }
```

The test uses only simulated identities, membership and time; it does not contact
Entra or iDempiere.

### Experimental identity binding

`experimental/sql/identity-binding.sql` and `IdentityBindingRepository` model
an explicit one-to-one binding from Entra tenant/object IDs to an iDempiere
user and managed Client. The schema rejects duplicate bindings, missing users or
Clients, nil IDs, reassignment, and deletion; a binding may instead be
deactivated. The lookup excludes inactive bindings, inactive or locked users,
and inactive home or managed Clients. Binding and role-assignment queries set
a five-second JDBC query timeout; callers must separately bound connection
acquisition and network I/O.

The current lookup, including locked-user and home-Client checks, was tested
with a simulated PostgreSQL schema. A blocked-query test exercised the JDBC
timeouts against PostgreSQL; it does not prove a network timeout. Earlier
versions of the schema and lookup were tested against PostgreSQL using simulated
`AD_User` and `AD_Client` tables, and separately using the two table definitions
extracted from the target image's sample database dump with added primary keys.
The tests used synthetic rows and the JDBC driver bundled with that image.
The original sample-database restore failed on an operator definition in
PostgreSQL 16. In a separate disposable database, a test-only copy of the dump
was adjusted by removing four operator commutator declarations; the modified
sample restored, the binding table was created, and an active sample user's
binding and deactivation were checked within a rolled-back transaction. The
image's migration and build-signing steps were then run against that disposable
database, and the Web UI responded. A database role granted only `SELECT` on
the binding table could read a synthetic binding but could not update it.
These checks do not validate the modified operators, a completed login, or
authorization enforcement in the running application.

The files are not an iDempiere migration or plugin. The caller must supply
claims validated by a trusted authentication flow. No authorization path
currently uses this lookup; the gate only notices changes when called with a
correctly configured live binding source, and does not invalidate an existing
session. Database permissions,
auditing, controlled reprovisioning and lifecycle handling remain undecided.
Do not apply the SQL to production.

In the target revision, [`Login.getClients`](https://github.com/idempiere/idempiere/blob/52f318f308e011b936ac0b12352fc989d8bc03a4/org.adempiere.base/src/org/compiere/util/Login.java#L1028-L1074)
looks up users by name or email, and
[`Login.getRoles`](https://github.com/idempiere/idempiere/blob/52f318f308e011b936ac0b12352fc989d8bc03a4/org.adempiere.base/src/org/compiere/util/Login.java#L1394-L1428)
uses name or email again when loading roles. Passing a bound user's display
name to the existing interface therefore does not pin the login and role
selection to the bound `AD_User_ID`. Both paths must be adapted and tested
before an immutable identity binding can be relied on.
The target
[`RolePanel.setUserID`](https://github.com/idempiere/idempiere/blob/52f318f308e011b936ac0b12352fc989d8bc03a4/org.adempiere.ui.zk/WEB-INF/src/org/adempiere/webui/panel/RolePanel.java#L848-L859)
also resets the user context by name during role selection.

For the same target revision, [`MUserRoles.beforeSave` and `beforeDelete`](https://github.com/idempiere/idempiere/blob/52f318f308e011b936ac0b12352fc989d8bc03a4/org.adempiere.base/src/org/compiere/model/MUserRoles.java#L138-L179)
enforce role-template and advanced-role restrictions. Synchronization must not
bypass these checks and the model lifecycle by directly updating
`AD_User_Roles`; it must also distinguish sync-owned assignments from manual
assignments and emergency access.

[`MRole.get`](https://github.com/idempiere/idempiere/blob/52f318f308e011b936ac0b12352fc989d8bc03a4/org.adempiere.base/src/org/compiere/model/MRole.java#L147-L189)
retains role objects by role and user, and the shown reload path does not check
the current `AD_User_Roles` assignment. Removing an assignment or clearing the
role cache alone is therefore not evidence that an existing session is denied.
The relevant access paths need explicit enforcement and testing, including
in-flight work and multiple nodes.
The target [`SSOWebUIFilter`](https://github.com/idempiere/idempiere/blob/52f318f308e011b936ac0b12352fc989d8bc03a4/org.adempiere.ui.zk/WEB-INF/src/org/adempiere/webui/sso/filter/SSOWebUIFilter.java)
passes ping and resource requests through before consulting the provider. When
`isAuthenticated` returns false, some paths also continue without invalidating
the existing session. Implementing that provider method alone is not session
revocation.

`experimental/idempiere` contains an unconnected target-version role mutation
experiment, not an installable plugin. It uses `MUserRoles.saveEx` in a single
iDempiere transaction, tracks assignments it created in the experimental
ownership table, and refuses to take over existing manual assignments or a
changed group mapping. An unavailable membership lookup disables only owned
assignments; a conflict or transaction failure is reported and may leave
assignments unchanged. A failure during an after-commit callback can instead
occur after the database change committed; callers must reconcile state before
retrying. The caller must be a separately authenticated system actor with an
active advanced-role assignment.

There is an additional unresolved rollback hazard in the target `Trx` cleanup:
after a failed JDBC rollback, `Trx.close()` calls `setAutoCommit(true)`. In a
disposable test using the target `Trx` and PostgreSQL JDBC driver, an injected
rollback exception followed by this cleanup committed an uncommitted insert.
This was a simulated failure, not an observed production incident. Aborting a
direct JDBC connection prevented the commit, but skipping caller cleanup did
not: the target transaction monitor also closed and committed the connection.
In additional tests, simulated abort failure or a no-op left the connection
unresolved after `Trx.close()` reported success; a simulated pool reset then
committed the pending insert. That reset was not an actual pool. A separate
test with the target image's Hikari library and a one-connection pool injected
rollback failures outside the pool: all three abort outcomes left the connection
checked out until explicitly closed. With a healthy underlying connection,
closing it rolled back in the failure/no-op cases; after a real abort, close
reported an error because the connection was closed. This does not model a
failed physical rollback or the deployed pool configuration.

Another synthetic JDBC wrapper injected SQLSTATE `08006` on physical rollback,
and either performed, failed, or ignored physical close. The isolated Hikari
pool discarded its logical connection in all three cases, but PostgreSQL still
showed an idle transaction after pool shutdown when physical close failed or
did nothing. The test cleaned up the underlying connection explicitly. These
are injected driver behaviors, not an observed production failure; logical
eviction alone does not establish physical termination. An injected after-commit
callback failure also left the database change committed despite a subsequent
successful rollback.

The fresh-binding lab also terminates a tagged JDBC backend in its disposable
PostgreSQL database, then waits for that exact backend to disappear. An
uncommitted insert was absent afterward; an insert committed before termination
remained. This is a controlled direct-JDBC test, not a fencing mechanism for
iDempiere, a race against commit, or evidence that all application connections
can be identified and stopped. It must not be used as a production procedure.

The target `Trx` lab also injected rollback failure, terminated the tagged
backend, waited for its disappearance, and then called `Trx.close()`. The
fixture insert did not commit, while cleanup logged a closed-connection error.
This only covers termination completed before cleanup on a direct connection;
it does not prove a safe response to concurrent cleanup, pooling, or a commit
already in progress.

The disposable fourteen-case lab can be rerun on Windows using
`.\experimental\idempiere\run-transaction-failure-lab.ps1` with the pinned
images already present in Docker. It creates a private network and temporary
database, and removes only its own resources. The deployed pool's behavior
under actual failures remains unverified. The experimental synchronizer must
not be used as evidence of atomic failure handling.

The experiment serializes checks for a binding with a database lock, including
the bounded membership request, so delayed checks cannot overwrite a newer
result. This holds database locks during network I/O; source timeouts, lock
contention, monitoring, database permissions and recovery require further
design. The target's `ServerContext` uses an inheritable thread-local: child
threads can share their parent's context. The experiment copies only explicit
string properties into a fresh thread context for each synchronization, checks
the explicit system Client, organization, role, actor and context, and
restores the caller's context afterward. It still relies on the caller to
establish and authenticate the actor before copying; it cannot detect every
transient change, including
changes made by child threads inheriting the new context. These checks do not
establish safe scheduler concurrency or authentication. The ownership table
must not be writable by untrusted users, and neither it nor the Java code
supplies the missing login and per-operation authorization hooks. In
particular, changing or disabling assignments does not stop existing
sessions, API requests, jobs or in-flight transactions. Do not apply the SQL
or enable this experiment in production.

The test bundle in `experimental/idempiere/src/test` is for the disposable
target-build sample database only. It exercises grants, group removal,
membership failure and interruption, inactive bindings, concurrent checks
with distinct actors, context restoration, manual-assignment conflicts and
actor authorization using the target `MUserRoles` model. The isolated sample
seed required compatibility changes to four operator declarations before
migration to build `13.0.0.202603090043`.
These checks do not demonstrate authentication, live session revocation,
emergency access or interoperability with a real Entra tenant.

`BoundRoleRepository` is an experimental Web UI role-assignment lookup scoped
to the binding's tenant/object/user IDs and the exact role and Client. It
checks active records, authentication types, role type and organization access
against the relevant target-version login conditions. It is not connected to
the login screen, does not create or remove assignments, and does not replace
the separate Entra membership check. Tests used synthetic rows in a disposable
database with six unmodified table definitions extracted from the target image's
seed; primary keys were added to the user and Client tables for the binding's
foreign keys. This does not establish compatibility with the complete target
database or any actual authorization path.

### Experimental Graph membership client

`GraphMembershipSource` can issue Graph group-property and `checkMemberGroups`
requests using a bearer token supplied by a caller. It only targets the global
Graph endpoint, rejects redirects, bounds response size and request duration, and
requires an enabled account and two distinct, non-dynamic security groups.
An unavailable, disabled, malformed or mismatched account response fails closed.
Nested membership is
transitive. It rejects hidden-membership and unsupported group types; a missing
or malformed response and HTTP failures do not grant access. A membership omitted
from the response is denied, but Graph can omit groups the application cannot
evaluate, so omission alone is not proof of non-membership.

The client uses Gson from the target image. A mock HTTPS service exercised the
client and simulated an outage at the five-minute recheck; no actual Entra
tenant was contacted. The client does **not** obtain credentials or validate
login claims. Its caller must
provide a bounded, tenant-specific authenticated token provider and establish
the necessary least-privilege Graph permissions, including permission to read
the user's `accountEnabled` property. Neither the client nor the
policy is connected to iDempiere. Do not use it to control production access.

## Decisions and blockers

The production topology and patches, enabled access channels, intended Client
and managed roles, trusted identity provisioning procedure, Graph permission
model, and emergency access controls remain unspecified. An isolated environment
was used for the target 2026-03-09 build, but it does not establish production
compatibility.
No authenticated identity mapping or complete session-enforcement path has been
integrated into iDempiere or demonstrated there. These are release blockers, not
configuration defaults. Obtain
the owner's decisions and verify the complete integration before deployment;
do not expose real values in issues, logs, source control, or examples.
