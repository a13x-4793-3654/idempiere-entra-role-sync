package org.idempiere.entrasync;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import java.util.logging.Logger;

import org.adempiere.util.ServerContext;
import org.compiere.model.MRole;
import org.compiere.model.MUserRoles;
import org.compiere.util.Env;
import org.compiere.util.Ini;
import org.compiere.util.Trx;

/**
 * Experimental target-version role mutation only. This is not a login hook,
 * session revocation mechanism, scheduler, or production-ready plugin.
 */
public final class ManagedRoleSynchronizer {
    private static final Logger LOG = Logger.getLogger(ManagedRoleSynchronizer.class.getName());

    public record ManagedRole(UUID groupId, int roleId, int roleClientId) {
        public ManagedRole {
            Objects.requireNonNull(groupId, "groupId");
            if (groupId.equals(new UUID(0, 0)) || roleId < 0 || roleClientId < 0) {
                throw new IllegalArgumentException("Invalid managed role");
            }
        }
    }

    public enum Result {
        APPLIED,
        MEMBERSHIP_UNAVAILABLE
    }

    private final Properties context;
    private final AdministrativeAccessGate.MembershipSource membership;
    private final ManagedRole systemRole;
    private final ManagedRole clientRole;
    private final int clientId;

    public ManagedRoleSynchronizer(Properties context, AdministrativeAccessGate.MembershipSource membership,
            ManagedRole systemRole, ManagedRole clientRole, int clientId) {
        this.context = Objects.requireNonNull(context, "context");
        this.membership = Objects.requireNonNull(membership, "membership");
        this.systemRole = Objects.requireNonNull(systemRole, "systemRole");
        this.clientRole = Objects.requireNonNull(clientRole, "clientRole");
        if (clientId <= 0 || systemRole.roleClientId() != 0 || clientRole.roleClientId() != clientId
                || clientRole.roleId() == 0 || systemRole.roleId() == clientRole.roleId()
                || systemRole.groupId().equals(clientRole.groupId())) {
            throw new IllegalArgumentException("Invalid managed role configuration");
        }
        this.clientId = clientId;
    }

    /**
     * The caller must run as a separately authenticated, trusted system-client
     * advanced iDempiere role. The membership source must use tenant-specific
     * credentials and bounded timeouts. The caller must establish its own
     * authenticated actor context before invoking this method.
     * An error does not invalidate already-running sessions.
     */
    public Result synchronize(AdministrativeAccessGate.Identity identity) throws SQLException {
        Objects.requireNonNull(identity, "identity");
        if (Ini.isClient() || Env.getCtx() != context) {
            throw new SecurityException("Managed role synchronization requires a server context");
        }
        Properties previous = ServerContext.getCurrentInstance();
        Properties isolated = new Properties();
        // Do not share mutable context objects, including cached roles, with other threads.
        synchronized (previous) {
            for (var entry : previous.entrySet()) {
                if (entry.getKey() instanceof String name && entry.getValue() instanceof String value) {
                    isolated.setProperty(name, value);
                }
            }
        }
        ServerContext.setCurrentInstance(isolated);
        try {
            return synchronizeInCurrentContext(identity, isolated);
        } finally {
            ServerContext.setCurrentInstance(previous);
        }
    }

    private Result synchronizeInCurrentContext(AdministrativeAccessGate.Identity identity, Properties isolated)
            throws SQLException {
        int actorUserId = Env.getAD_User_ID(context);
        if (Env.getCtx() != context || !isSystemContext()
                || Env.getContext(context, Env.AD_ROLE_ID).isEmpty()
                || actorUserId <= 0 || actorUserId == identity.userId()) {
            throw new SecurityException("Managed role synchronization requires a separate system actor");
        }
        MRole actorRole = MRole.getDefault();
        if (actorRole == null || !actorRole.isAccessAdvanced() || actorRole.getAD_Client_ID() != 0) {
            throw new SecurityException("Managed role synchronization requires a separate system actor");
        }

        boolean interrupted = false;
        String transactionName = Trx.createTrxName("EntraRoleSync");
        Trx transaction = Trx.get(transactionName, true);
        try {
            Connection connection = transaction.getConnection();
            try (var statement = connection.createStatement()) {
                statement.setQueryTimeout(5);
                statement.execute("SET LOCAL lock_timeout = '5s'");
                statement.execute("SET LOCAL statement_timeout = '10s'");
                statement.execute("SET LOCAL idle_in_transaction_session_timeout = '60s'");
            }
            lockActor(connection, actorUserId, actorRole.getAD_Role_ID());
            // Serialize the lookup as well as writes so an older result cannot win.
            boolean eligible = lockBinding(connection, identity);
            Set<UUID> groups = Set.of(systemRole.groupId(), clientRole.groupId());
            Set<UUID> memberOf = Set.of();
            Result outcome = Result.APPLIED;
            long started = System.nanoTime();
            if (eligible) {
                try {
                    memberOf = Set.copyOf(membership.check(identity, groups));
                    if (!groups.containsAll(memberOf) || !fresh(started)) {
                        throw new IllegalStateException("Invalid or stale membership response");
                    }
                } catch (InterruptedException e) {
                    interrupted = true;
                    memberOf = Set.of();
                    outcome = Result.MEMBERSHIP_UNAVAILABLE;
                    LOG.warning("Entra membership check interrupted; attempting to disable owned assignments");
                } catch (Exception e) {
                    memberOf = Set.of();
                    outcome = Result.MEMBERSHIP_UNAVAILABLE;
                    LOG.warning("Entra membership unavailable; attempting to disable owned assignments");
                }
            }
            requireContext(isolated, actorUserId, actorRole.getAD_Role_ID());
            apply(connection, transactionName, identity, systemRole,
                    memberOf.contains(systemRole.groupId()));
            requireContext(isolated, actorUserId, actorRole.getAD_Role_ID());
            apply(connection, transactionName, identity, clientRole,
                    memberOf.contains(clientRole.groupId()));
            requireContext(isolated, actorUserId, actorRole.getAD_Role_ID());
            if (outcome == Result.APPLIED && !fresh(started)) {
                throw new SQLException("Membership became stale during synchronization");
            }
            if (!transaction.commit(true)) {
                throw new SQLException("Managed role synchronization did not commit");
            }
            return outcome;
        } catch (SQLException | RuntimeException e) {
            try {
                if (!transaction.rollback(true)) {
                    e.addSuppressed(new SQLException("Managed role synchronization rollback failed"));
                }
            } catch (SQLException rollbackFailure) {
                e.addSuppressed(rollbackFailure);
            }
            throw e;
        } finally {
            try {
                if (!transaction.close()) {
                    LOG.severe("Failed to close managed role synchronization transaction");
                }
            } finally {
                if (interrupted) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }

    private void requireContext(Properties isolated, int userId, int roleId) {
        if (ServerContext.getCurrentInstance() != isolated || Env.getCtx() != context
                || !isSystemContext() || Env.getContext(context, Env.AD_ROLE_ID).isEmpty()
                || Env.getAD_User_ID(context) != userId
                || Env.getAD_Role_ID(context) != roleId) {
            throw new SecurityException("Managed role synchronization context changed");
        }
    }

    private boolean isSystemContext() {
        return "0".equals(Env.getContext(context, Env.AD_CLIENT_ID))
                && "0".equals(Env.getContext(context, Env.AD_ORG_ID));
    }

    private static void lockActor(Connection connection, int userId, int roleId) throws SQLException {
        try (PreparedStatement query = connection.prepareStatement("""
                SELECT 1
                  FROM adempiere.ad_user u
                  JOIN adempiere.ad_client home ON home.ad_client_id = u.ad_client_id
                  JOIN adempiere.ad_user_roles ur ON ur.ad_user_id = u.ad_user_id
                  JOIN adempiere.ad_role r ON r.ad_role_id = ur.ad_role_id
                 WHERE u.ad_user_id = ? AND r.ad_role_id = ?
                   AND u.isactive = 'Y' AND u.islocked = 'N'
                   AND home.isactive = 'Y' AND ur.isactive = 'Y'
                   AND ur.ad_client_id = 0 AND r.ad_client_id = 0
                   AND r.isactive = 'Y' AND r.ismasterrole = 'N' AND r.isaccessadvanced = 'Y'
                 FOR SHARE OF u, home, ur, r
                """)) {
            query.setQueryTimeout(5);
            query.setInt(1, userId);
            query.setInt(2, roleId);
            try (ResultSet rows = query.executeQuery()) {
                if (!rows.next()) {
                    throw new SecurityException("System actor's role assignment is not active");
                }
            }
        }
    }

    private boolean lockBinding(Connection connection, AdministrativeAccessGate.Identity identity)
            throws SQLException {
        try (PreparedStatement query = connection.prepareStatement("""
                SELECT b.is_active, u.isactive, u.islocked, home.isactive, managed.isactive
                  FROM adempiere.x_entra_identity_binding b
                  JOIN adempiere.ad_user u ON u.ad_user_id = b.ad_user_id
                  JOIN adempiere.ad_client home ON home.ad_client_id = u.ad_client_id
                  JOIN adempiere.ad_client managed ON managed.ad_client_id = b.managed_client_id
                 WHERE b.tenant_id = ? AND b.object_id = ? AND b.ad_user_id = ?
                   AND b.managed_client_id = ?
                 FOR UPDATE OF b, u FOR SHARE OF home, managed
                """)) {
            query.setQueryTimeout(5);
            query.setObject(1, identity.tenantId());
            query.setObject(2, identity.objectId());
            query.setInt(3, identity.userId());
            query.setInt(4, clientId);
            try (ResultSet rows = query.executeQuery()) {
                if (!rows.next()) {
                    throw new SQLException("Managed identity binding not found");
                }
                return rows.getBoolean(1) && "Y".equals(rows.getString(2))
                        && "N".equals(rows.getString(3)) && "Y".equals(rows.getString(4))
                        && "Y".equals(rows.getString(5));
            }
        }
    }

    private void apply(Connection connection, String transactionName,
            AdministrativeAccessGate.Identity identity, ManagedRole role, boolean grant) throws SQLException {
        lockRole(connection, role, grant);
        UUID ownedId = null;
        try (PreparedStatement query = connection.prepareStatement("""
                SELECT group_id, ad_user_roles_uu
                  FROM adempiere.x_entra_managed_role_ownership
                 WHERE ad_user_id = ? AND ad_role_id = ? FOR UPDATE
                """)) {
            query.setQueryTimeout(5);
            query.setInt(1, identity.userId());
            query.setInt(2, role.roleId());
            try (ResultSet rows = query.executeQuery()) {
                if (rows.next()) {
                    if (!role.groupId().equals(rows.getObject(1, UUID.class))) {
                        throw new SQLException("Managed role ownership does not match configured group");
                    }
                    ownedId = rows.getObject(2, UUID.class);
                }
            }
        }

        MUserRoles assignment = null;
        try (PreparedStatement query = connection.prepareStatement("""
                SELECT * FROM adempiere.ad_user_roles
                 WHERE ad_user_id = ? AND ad_role_id = ? FOR UPDATE
                """)) {
            query.setQueryTimeout(5);
            query.setInt(1, identity.userId());
            query.setInt(2, role.roleId());
            try (ResultSet rows = query.executeQuery()) {
                if (rows.next()) {
                    assignment = new MUserRoles(context, rows, transactionName);
                }
            }
        }
        if (assignment == null) {
            if (ownedId != null) {
                throw new SQLException("Owned role assignment was removed outside synchronization");
            }
            if (grant) {
                ManagedAssignment created = new ManagedAssignment(
                        context, identity.userId(), role.roleId(), role.roleClientId(), transactionName);
                created.saveEx();
                UUID createdId = UUID.fromString(created.getAD_User_Roles_UU());
                try (PreparedStatement insert = connection.prepareStatement("""
                        INSERT INTO adempiere.x_entra_managed_role_ownership
                            (ad_user_id, ad_role_id, group_id, ad_user_roles_uu)
                        VALUES (?, ?, ?, ?)
                        """)) {
                    insert.setQueryTimeout(5);
                    insert.setInt(1, identity.userId());
                    insert.setInt(2, role.roleId());
                    insert.setObject(3, role.groupId());
                    insert.setObject(4, createdId);
                    insert.executeUpdate();
                }
            }
            return;
        }
        if (ownedId == null || assignment.getAD_Client_ID() != role.roleClientId()
                || !ownedId.toString().equalsIgnoreCase(assignment.getAD_User_Roles_UU())) {
            throw new SQLException("Role assignment is not owned by this synchronizer");
        }
        if (assignment.isActive() != grant) {
            assignment.setIsActive(grant);
            assignment.saveEx();
        }
    }

    private static void lockRole(Connection connection, ManagedRole role, boolean grant) throws SQLException {
        try (PreparedStatement query = connection.prepareStatement("""
                SELECT ad_client_id, isactive, ismasterrole
                  FROM adempiere.ad_role WHERE ad_role_id = ? FOR SHARE
                """)) {
            query.setQueryTimeout(5);
            query.setInt(1, role.roleId());
            try (ResultSet rows = query.executeQuery()) {
                if (!rows.next() || rows.getInt(1) != role.roleClientId()) {
                    throw new SQLException("Managed role is missing or belongs to a different client");
                }
                if (grant && (!"Y".equals(rows.getString(2)) || !"N".equals(rows.getString(3)))) {
                    throw new SQLException("Managed role is not active or is a role template");
                }
            }
        }
    }

    private static boolean fresh(long start) {
        long elapsed = System.nanoTime() - start;
        return elapsed >= 0 && elapsed < AdministrativeAccessGate.MAX_MEMBERSHIP_AGE.toNanos();
    }

    private static final class ManagedAssignment extends MUserRoles {
        private static final long serialVersionUID = 1L;

        ManagedAssignment(Properties ctx, int userId, int roleId, int roleClientId, String transactionName) {
            super(ctx, userId, roleId, transactionName);
            setClientOrg(roleClientId, 0);
        }
    }
}
