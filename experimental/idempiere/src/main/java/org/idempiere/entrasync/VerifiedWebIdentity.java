package org.idempiere.entrasync;

import java.io.IOException;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;

import javax.servlet.http.HttpSession;

/**
 * Experimental bridge from a verified callback to a server-side session.
 * The caller must supply the actual current request's session.
 */
public final class VerifiedWebIdentity {
    private static final String ATTRIBUTE = VerifiedWebIdentity.class.getName() + ".principal";

    private VerifiedWebIdentity() {
    }

    public static EntraLoginCoordinator.Principal complete(HttpSession session, Connection connection,
            EntraLoginCoordinator coordinator, String state, String code)
            throws SQLException, IOException, InterruptedException {
        Objects.requireNonNull(session, "session");
        Objects.requireNonNull(coordinator, "coordinator");
        synchronized (session) {
            ManagedWebSessionFilter.detach(session);
            session.removeAttribute(ATTRIBUTE);
            String sessionId = session.getId();
            var principal = coordinator.complete(connection, sessionId, state, code);
            if (!sessionId.equals(session.getId())) {
                throw new SecurityException("Session changed during authentication");
            }
            session.setAttribute(ATTRIBUTE, principal);
            return principal;
        }
    }

    public static EntraLoginCoordinator.Principal get(HttpSession session) {
        Objects.requireNonNull(session, "session");
        Object principal = session.getAttribute(ATTRIBUTE);
        if (principal == null) return null;
        if (!(principal instanceof EntraLoginCoordinator.Principal verified)) {
            throw new SecurityException("Invalid session principal");
        }
        return verified;
    }
}
