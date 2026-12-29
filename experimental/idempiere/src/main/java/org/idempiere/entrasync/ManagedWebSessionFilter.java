package org.idempiere.entrasync;

import java.io.IOException;
import java.util.Objects;
import java.util.Properties;
import java.util.logging.Logger;

import javax.servlet.Filter;
import javax.servlet.FilterChain;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import javax.servlet.http.HttpSessionBindingEvent;
import javax.servlet.http.HttpSessionBindingListener;

import org.adempiere.webui.session.SessionContextListener;
import org.compiere.util.Env;

/**
 * Experimental request guard; not registered with the Web UI.
 * It does not guard background work, other services or in-flight requests.
 */
public final class ManagedWebSessionFilter implements Filter {
    private static final Logger LOG = Logger.getLogger(ManagedWebSessionFilter.class.getName());
    private static final String ATTRIBUTE = ManagedWebSessionFilter.class.getName() + ".guard";
    private final int systemRole;
    private final int clientRole;

    public ManagedWebSessionFilter(int systemRole, int clientRole) {
        if (systemRole < 0 || clientRole <= 0 || systemRole == clientRole) {
            throw new IllegalArgumentException("Distinct managed roles are required");
        }
        this.systemRole = systemRole;
        this.clientRole = clientRole;
    }

    public static void attach(HttpSession session, EntraLoginCoordinator.Principal principal,
            AdministrativeSessionMonitor monitor, int role, int client) {
        Objects.requireNonNull(session, "session");
        Objects.requireNonNull(principal, "principal");
        Objects.requireNonNull(monitor, "monitor");
        synchronized (session) {
            if (VerifiedWebIdentity.get(session) != principal
                    || !monitor.matches(principal.identity(), role, client)) {
                throw new IllegalArgumentException("Monitor does not match the authenticated session");
            }
            session.setAttribute(ATTRIBUTE, new Guard(principal, monitor, role, client));
        }
    }

    static void detach(HttpSession session) {
        session.removeAttribute(ATTRIBUTE);
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        if (!(request instanceof HttpServletRequest http)
                || !(response instanceof HttpServletResponse output)) {
            throw new ServletException("HTTP request and response required");
        }
        boolean allowed;
        try {
            allowed = allowed(http.getSession(false));
        } catch (IllegalStateException | NumberFormatException | SecurityException failure) {
            LOG.warning("Managed Web UI session validation failed");
            allowed = false;
        }
        if (!allowed) {
            output.sendError(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        chain.doFilter(request, response);
    }

    private boolean allowed(HttpSession session) {
        Object state = session == null ? null : session.getAttribute(ATTRIBUTE);
        Object value = session == null ? null : session.getAttribute(SessionContextListener.SESSION_CTX);
        if (value == null) return state == null;
        if (!(value instanceof Properties context)) return false;
        String roleValue = Env.getContext(context, Env.AD_ROLE_ID);
        if (roleValue.isEmpty()) return state == null;
        int role = Integer.parseInt(roleValue);
        if (role != systemRole && role != clientRole) {
            return state == null || state instanceof Guard guard
                    && guard.principal.identity().userId() == Integer.parseInt(Env.getContext(context, Env.AD_USER_ID));
        }
        return state instanceof Guard guard
                && VerifiedWebIdentity.get(session) == guard.principal
                && session.getId().equals(context.getProperty(SessionContextListener.SERVLET_SESSION_ID))
                && guard.role == role
                && guard.client == Integer.parseInt(Env.getContext(context, Env.AD_CLIENT_ID))
                && guard.principal.identity().userId() == Integer.parseInt(Env.getContext(context, Env.AD_USER_ID))
                && guard.monitor.authorize();
    }

    private static final class Guard implements HttpSessionBindingListener {
        private final EntraLoginCoordinator.Principal principal;
        private final AdministrativeSessionMonitor monitor;
        private final int role;
        private final int client;

        private Guard(EntraLoginCoordinator.Principal principal, AdministrativeSessionMonitor monitor,
                int role, int client) {
            this.principal = principal;
            this.monitor = monitor;
            this.role = role;
            this.client = client;
        }

        @Override
        public void valueUnbound(HttpSessionBindingEvent event) {
            monitor.close();
        }
    }
}
