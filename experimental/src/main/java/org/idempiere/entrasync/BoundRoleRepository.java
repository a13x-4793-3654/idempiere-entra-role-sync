package org.idempiere.entrasync;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Objects;

/**
 * Experimental Web UI role-assignment check, not an authorization hook.
 * The caller must pass an identity obtained through verified authentication.
 * The connection must be exclusive, in auto-commit mode, and free of any
 * explicitly started transaction.
 */
public final class BoundRoleRepository {
    private static final String ASSIGNED = """
            SELECT 1
              FROM adempiere.x_entra_identity_binding b
              JOIN adempiere.ad_user u ON u.ad_user_id = b.ad_user_id
              JOIN adempiere.ad_client home ON home.ad_client_id = u.ad_client_id
              JOIN adempiere.ad_user_roles ur ON ur.ad_user_id = u.ad_user_id
              JOIN adempiere.ad_role r ON r.ad_role_id = ur.ad_role_id
              JOIN adempiere.ad_client c ON c.ad_client_id = ur.ad_client_id
             WHERE b.tenant_id = ? AND b.object_id = ? AND b.ad_user_id = ?
               AND b.managed_client_id = ? AND b.is_active = true
               AND u.isactive = 'Y' AND u.islocked = 'N' AND u.password IS NOT NULL
               AND home.isactive = 'Y' AND c.isactive = 'Y'
               AND (COALESCE(u.authenticationtype, home.authenticationtype) IN ('SSO', 'AAS')
                    OR COALESCE(u.authenticationtype, home.authenticationtype) IS NULL)
               AND c.authenticationtype IN ('SSO', 'AAS')
               AND ur.isactive = 'Y' AND r.isactive = 'Y' AND r.ismasterrole = 'N'
               AND (r.roletype IS NULL OR r.roletype IN ('ZK', 'SS'))
               AND ur.ad_client_id = ? AND r.ad_client_id = ? AND r.ad_role_id = ?
               AND (r.isaccessallorgs = 'Y'
                    OR EXISTS (SELECT 1 FROM adempiere.ad_role_orgaccess ro
                                WHERE ro.ad_role_id = r.ad_role_id AND ro.isactive = 'Y')
                    OR (r.isuseuserorgaccess = 'Y'
                        AND EXISTS (SELECT 1 FROM adempiere.ad_user_orgaccess uo
                                    WHERE uo.ad_user_id = u.ad_user_id AND uo.isactive = 'Y')))
            """;

    public boolean isAssigned(Connection connection, AdministrativeAccessGate.Identity identity,
            int managedClientId, int roleId, int roleClientId) throws SQLException {
        Objects.requireNonNull(connection, "connection");
        Objects.requireNonNull(identity, "identity");
        if (managedClientId <= 0 || roleId < 0 || roleClientId < 0) {
            throw new IllegalArgumentException("Invalid role or client");
        }
        if (!connection.getAutoCommit()) {
            throw new SQLException("Authorization lookup requires auto-commit");
        }
        try (PreparedStatement statement = connection.prepareStatement(ASSIGNED)) {
            statement.setQueryTimeout(5);
            statement.setObject(1, identity.tenantId());
            statement.setObject(2, identity.objectId());
            statement.setInt(3, identity.userId());
            statement.setInt(4, managedClientId);
            statement.setInt(5, roleClientId);
            statement.setInt(6, roleClientId);
            statement.setInt(7, roleId);
            try (ResultSet result = statement.executeQuery()) {
                return result.next();
            }
        }
    }
}
