import java.sql.Connection;
import java.sql.DriverManager;
import java.net.CookieManager;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Delayed;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import javax.servlet.FilterChain;
import javax.servlet.DispatcherType;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import javax.servlet.http.HttpServlet;

import com.zaxxer.hikari.HikariDataSource;
import org.adempiere.util.ServerContext;
import org.adempiere.webui.session.SessionContextListener;
import org.compiere.db.CConnection;
import org.compiere.db.DB_PostgreSQL;
import org.compiere.model.ModelValidationEngine;
import org.compiere.model.ModelValidator;
import org.compiere.util.DB;
import org.compiere.util.Env;
import org.compiere.util.Ini;
import org.compiere.util.KeyNamePair;
import org.compiere.util.Login;
import org.compiere.util.Trx;
import org.compiere.util.TrxEventListener;
import org.idempiere.entrasync.AdministrativeAccessGate;
import org.idempiere.entrasync.AdministrativeSessionMonitor;
import org.idempiere.entrasync.BoundLoginValidator;
import org.idempiere.entrasync.EntraLoginCoordinator;
import org.idempiere.entrasync.ManagedWebSessionFilter;
import org.idempiere.entrasync.ManagedTrxCommit;
import org.idempiere.entrasync.VerifiedWebIdentity;
import org.eclipse.jetty.ee8.servlet.FilterHolder;
import org.eclipse.jetty.ee8.servlet.ServletContextHandler;
import org.eclipse.jetty.ee8.servlet.ServletHolder;
import org.eclipse.jetty.server.Server;
import org.eclipse.jetty.server.ServerConnector;
import org.postgresql.ds.PGSimpleDataSource;

/**
 * Runs the target Login.getRoles method with a synthetic database and mocked
 * connection-provider initialization. This is not a full OSGi or login test.
 */
public final class LoginRoleSelectionLab {
    private static final String URL = "jdbc:postgresql://db:5432/guard_lab"
            + "?currentSchema=adempiere&connectTimeout=5&socketTimeout=10";

    public static void main(String[] args) throws Exception {
        try (Connection connection = open(); var statement = connection.createStatement()) {
            statement.execute("CREATE SCHEMA adempiere");
            statement.execute("ALTER ROLE guard_lab SET search_path = adempiere");
            statement.execute("CREATE TABLE adempiere.ad_sysconfig "
                    + "(ad_sysconfig_id int, name text, value text, isactive char(1),"
                    + " ad_client_id int, ad_org_id int)");
            statement.execute("CREATE TABLE adempiere.ad_client (ad_client_id int, isactive char(1))");
            statement.execute("CREATE TABLE adempiere.ad_user "
                    + "(ad_user_id int, ad_client_id int, name text, ldapuser text, email text,"
                    + " password text, isactive char(1))");
            statement.execute("CREATE TABLE adempiere.ad_role "
                    + "(ad_role_id int, name text, isactive char(1), ismasterrole char(1),"
                    + " isaccessallorgs char(1), isuseuserorgaccess char(1))");
            statement.execute("CREATE TABLE adempiere.ad_user_roles "
                    + "(ad_user_id int, ad_role_id int, ad_client_id int, isactive char(1))");
            statement.execute("CREATE TABLE adempiere.ad_role_orgaccess (ad_role_id int, isactive char(1))");
            statement.execute("CREATE TABLE adempiere.ad_user_orgaccess (ad_user_id int, isactive char(1))");
            statement.execute("CREATE TABLE adempiere.inflight_fixture (id int PRIMARY KEY)");
            statement.execute("INSERT INTO adempiere.ad_client VALUES (40,'Y'),(41,'Y')");
            statement.execute("INSERT INTO adempiere.ad_user VALUES "
                    + "(10,40,'shared',NULL,'shared@example.invalid','fixture','Y'),"
                    + "(11,41,'shared',NULL,'shared@example.invalid','fixture','Y')");
            statement.execute("INSERT INTO adempiere.ad_role VALUES "
                    + "(20,'bound role','Y','N','Y','N'),(30,'other role','Y','N','Y','N'),"
                    + "(31,'inactive assignment','Y','N','Y','N')");
            statement.execute("INSERT INTO adempiere.ad_user_roles VALUES "
                    + "(10,20,40,'Y'),(11,30,40,'Y'),(11,31,40,'N')");
        }

        PGSimpleDataSource source = new PGSimpleDataSource();
        source.setURL(URL);
        source.setUser("guard_lab");
        try (HikariDataSource pool = new HikariDataSource()) {
            pool.setDataSource(source);
            pool.setMaximumPoolSize(2);
            pool.setConnectionTimeout(5000);
            DB_PostgreSQL database = new DB_PostgreSQL() {
                @Override
                public String convertStatement(String sql) {
                    return sql;
                }

                @Override
                public Connection getCachedConnection(CConnection ignored, boolean autoCommit, int isolation)
                        throws Exception {
                    Connection connection = pool.getConnection();
                    connection.setTransactionIsolation(isolation);
                    connection.setAutoCommit(autoCommit);
                    return connection;
                }
            };
            CConnection target = new CConnection("db");
            setField(CConnection.class, target, "m_db", database);
            setField(CConnection.class, target, "m_type", database.getName());
            Ini.setClient(false);
            setField(DB.class, null, "s_cc", target);

            Login login = new Login(new Properties());
            assertRoles(login, Set.of(20, 30));
            execute("UPDATE adempiere.ad_user SET isactive='N' WHERE ad_user_id=11");
            assertRoles(login, Set.of(20));
            execute("UPDATE adempiere.ad_user SET isactive='Y' WHERE ad_user_id=11");
            execute("UPDATE adempiere.ad_client SET isactive='N' WHERE ad_client_id=41");
            assertRoles(login, Set.of(20));
            checkBoundLoginHook();
            System.out.println("TARGET_LOGIN_ROLE_SELECTION_PASS");
        }
    }

    private static void checkBoundLoginHook() throws Exception {
        UUID tenant = UUID.fromString("00000000-0000-0000-0000-000000000001");
        UUID object = UUID.fromString("00000000-0000-0000-0000-000000000003");
        UUID systemGroup = UUID.fromString("00000000-0000-0000-0000-000000000004");
        UUID clientGroup = UUID.fromString("00000000-0000-0000-0000-000000000005");
        var identity = new AdministrativeAccessGate.Identity(tenant, object, 10);
        var constructor = EntraLoginCoordinator.Principal.class.getDeclaredConstructor(
                AdministrativeAccessGate.Identity.class, int.class, Instant.class);
        constructor.setAccessible(true);
        var principal = new AtomicReference<>(constructor.newInstance(identity, 40, Instant.now().plusSeconds(600)));
        var membership = new AtomicReference<>(Set.of(clientGroup));
        var assignment = new AtomicReference<>(true);
        var gate = new AdministrativeAccessGate(identity, systemGroup, clientGroup, 30, 20, 40,
                (person, groups) -> membership.get(), (person, client) -> true,
                (person, managed, role, client) -> assignment.get(), System::nanoTime);
        var sessionAttributes = new HashMap<String, Object>();
        String identityKey = identityAttribute();
        sessionAttributes.put(identityKey, principal.get());
        HttpSession loginSession = session(sessionAttributes);
        var validator = new BoundLoginValidator(() -> loginSession, ignored -> gate);
        ModelValidator sentinel = (ModelValidator) java.lang.reflect.Proxy.newProxyInstance(
                LoginRoleSelectionLab.class.getClassLoader(), new Class<?>[] {ModelValidator.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "login" -> "hook-passed";
                    case "equals" -> proxy == args[0];
                    case "getAD_Client_ID" -> 0;
                    default -> throw new AssertionError("Unexpected method: " + method.getName());
                });

        Class<?> unsafeClass = Class.forName("sun.misc.Unsafe");
        var unsafeField = unsafeClass.getDeclaredField("theUnsafe");
        unsafeField.setAccessible(true);
        Object unsafe = unsafeField.get(null);
        var engine = (ModelValidationEngine) unsafeClass.getMethod("allocateInstance", Class.class)
                .invoke(unsafe, ModelValidationEngine.class);
        var validators = new ArrayList<ModelValidator>();
        validators.add(validator);
        validators.add(sentinel);
        setField(ModelValidationEngine.class, engine, "m_validators", validators);
        setField(ModelValidationEngine.class, engine, "m_globalValidators", validators);
        setField(ModelValidationEngine.class, null, "s_engine", engine);
        Properties context = new Properties();
        ServerContext.setCurrentInstance(context);
        try {
            Env.setContext(context, Env.AD_CLIENT_ID, 40);
            Env.setContext(context, Env.AD_ROLE_ID, 20);
            Env.setContext(context, Env.AD_USER_ID, 11);
            Login login = new Login(context);
            assertLogin(login, "Managed login denied");
            Env.setContext(context, Env.AD_USER_ID, 10);
            assertLogin(login, "hook-passed");
            membership.set(Set.of());
            assertLogin(login, "Managed login denied");
            membership.set(Set.of(clientGroup));
            assignment.set(false);
            assertLogin(login, "Managed login denied");
            assignment.set(true);
            Env.setContext(context, Env.AD_CLIENT_ID, 41);
            assertLogin(login, "Managed login denied");
            Env.setContext(context, Env.AD_CLIENT_ID, 40);
            sessionAttributes.remove(identityKey);
            assertLogin(login, "Managed login denied");
            principal.set(constructor.newInstance(identity, 40, Instant.now().plusSeconds(600)));
            checkWebSessionFilter(principal.get(), gate, membership);
            membership.set(Set.of(clientGroup));
            checkJettySession(principal.get(), gate, membership);
            membership.set(Set.of(clientGroup));
            checkTargetTrxCommit(principal.get(), gate, membership);
            System.out.println("TARGET_LOGIN_VALIDATION_HOOK_PASS");
        } finally {
            ServerContext.dispose();
        }
    }

    @SuppressWarnings("removal")
    private static void checkTargetTrxCommit(EntraLoginCoordinator.Principal principal,
            AdministrativeAccessGate gate, AtomicReference<Set<UUID>> membership) throws Exception {
        var scheduler = new ManualScheduler();
        var events = new AtomicInteger();
        try (var monitor = new AdministrativeSessionMonitor(
                gate, principal.identity(), 20, 40, scheduler, System::nanoTime)) {
            scheduler.runRefresh();
            try (Connection connection = open()) {
                Trx trx = Trx.get("guarded-commit-" + UUID.randomUUID(), true, connection);
                trx.start();
                trx.addTrxEventListener(new TrxEventListener() {
                    @Override public void afterCommit(Trx ignored, boolean success) {
                        if (success) events.incrementAndGet();
                    }
                    @Override public void afterRollback(Trx ignored, boolean success) { }
                    @Override public void afterClose(Trx ignored) { }
                });
                try {
                    try (var statement = connection.createStatement()) {
                        statement.executeUpdate("INSERT INTO adempiere.inflight_fixture VALUES (3)");
                    }
                    ManagedTrxCommit.commit(monitor, trx);
                } finally {
                    trx.close();
                }
            }
            try (Connection connection = open()) {
                Trx trx = Trx.get("guarded-denial-" + UUID.randomUUID(), true, connection);
                trx.start();
                try {
                    try (var statement = connection.createStatement()) {
                        statement.executeUpdate("INSERT INTO adempiere.inflight_fixture VALUES (4)");
                    }
                    membership.set(Set.of());
                    scheduler.runRefresh();
                    try {
                        ManagedTrxCommit.commit(monitor, trx);
                        throw new AssertionError("Revoked target transaction committed");
                    } catch (SecurityException expected) {
                        if (!trx.rollback(true)) throw new AssertionError("Target rollback failed");
                    }
                } finally {
                    trx.close();
                }
            }
            try (Connection connection = open()) {
                Trx trx = Trx.get("guarded-close-bypass-" + UUID.randomUUID(), true, connection);
                trx.start();
                try {
                    try (var statement = connection.createStatement()) {
                        statement.executeUpdate("INSERT INTO adempiere.inflight_fixture VALUES (5)");
                    }
                    try {
                        ManagedTrxCommit.commit(monitor, trx);
                        throw new AssertionError("Revoked target transaction committed");
                    } catch (SecurityException expected) {
                        // Deliberately omit rollback to characterize the target close behavior.
                    }
                } finally {
                    trx.close();
                }
            }
            try (Connection connection = open(); var statement = connection.createStatement();
                    var result = statement.executeQuery(
                            "SELECT count(*) FILTER (WHERE id=3), count(*) FILTER (WHERE id=4),"
                                    + " count(*) FILTER (WHERE id=5)"
                                    + " FROM adempiere.inflight_fixture")) {
                if (!result.next() || result.getInt(1) != 1 || result.getInt(2) != 0
                        || result.getInt(3) != 1 || events.get() != 1) {
                    throw new AssertionError("Unexpected target transaction or event result");
                }
            }
        } finally {
            scheduler.shutdownNow();
        }
        System.out.println("TARGET_TRX_GUARDED_COMMIT_AND_REVOCATION_PASS");
        System.out.println("TARGET_TRX_CLOSE_BYPASSED_GUARD_AND_COMMITTED");
    }

    private static void checkJettySession(EntraLoginCoordinator.Principal principal,
            AdministrativeAccessGate gate, AtomicReference<Set<UUID>> membership) throws Exception {
        var scheduler = new ManualScheduler();
        var monitor = new AdministrativeSessionMonitor(
                gate, principal.identity(), 20, 40, scheduler, System::nanoTime);
        var server = new Server(new InetSocketAddress("127.0.0.1", 0));
        var operationStarted = new CountDownLatch(1);
        var guardedStarted = new CountDownLatch(1);
        var releaseOperation = new CountDownLatch(1);
        var completedAfterRevocation = new AtomicInteger();
        var context = new ServletContextHandler(ServletContextHandler.SESSIONS);
        context.setContextPath("/");
        context.addFilter(new FilterHolder(new ManagedWebSessionFilter(30, 20)),
                "/*", EnumSet.of(DispatcherType.REQUEST));
        String identityKey = identityAttribute();
        context.addServlet(new ServletHolder(new HttpServlet() {
            private static final long serialVersionUID = 1L;
            @Override
            protected void doGet(HttpServletRequest request, HttpServletResponse response) {
                if ("/setup".equals(request.getPathInfo())) {
                    HttpSession session = request.getSession();
                    var properties = new Properties();
                    properties.setProperty(SessionContextListener.SERVLET_SESSION_ID, session.getId());
                    Env.setContext(properties, Env.AD_USER_ID, 10);
                    Env.setContext(properties, Env.AD_CLIENT_ID, 40);
                    Env.setContext(properties, Env.AD_ROLE_ID, 20);
                    session.setAttribute(identityKey, principal);
                    session.setAttribute(SessionContextListener.SESSION_CTX, properties);
                    ManagedWebSessionFilter.attach(session, principal, monitor, 20, 40);
                    scheduler.runRefresh();
                } else if ("/revoke".equals(request.getPathInfo())) {
                    membership.set(Set.of());
                    scheduler.runRefresh();
                } else if ("/inflight".equals(request.getPathInfo())
                        || "/guarded".equals(request.getPathInfo())) {
                    boolean guarded = "/guarded".equals(request.getPathInfo());
                    try (Connection connection = DriverManager.getConnection(URL, "guard_lab", "");
                            var statement = connection.createStatement()) {
                        connection.setAutoCommit(false);
                        statement.executeUpdate("INSERT INTO adempiere.inflight_fixture VALUES ("
                                + (guarded ? 2 : 1) + ")");
                        (guarded ? guardedStarted : operationStarted).countDown();
                        if (!releaseOperation.await(5, TimeUnit.SECONDS)) {
                            throw new IllegalStateException("Fixture operation timed out");
                        }
                        if (guarded) {
                            try {
                                monitor.commitUnderLocalMonitor(connection);
                            } catch (SecurityException denied) {
                                connection.rollback();
                                response.setStatus(403);
                                return;
                            }
                        } else {
                            connection.commit();
                            if (membership.get().isEmpty()) completedAfterRevocation.incrementAndGet();
                        }
                    } catch (InterruptedException failure) {
                        Thread.currentThread().interrupt();
                        throw new IllegalStateException("Fixture operation interrupted", failure);
                    } catch (java.sql.SQLException failure) {
                        throw new IllegalStateException("Fixture transaction failed", failure);
                    }
                }
                response.setStatus(200);
            }
        }), "/*");
        server.setHandler(context);
        try {
            server.start();
            int port = ((ServerConnector) server.getConnectors()[0]).getLocalPort();
            var client = HttpClient.newBuilder().cookieHandler(new CookieManager()).build();
            for (String path : new String[] {"/setup", "/work"}) {
                var response = client.send(HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + port + path)).GET().build(),
                        HttpResponse.BodyHandlers.discarding());
                if (response.statusCode() != 200) {
                    throw new AssertionError("Unexpected Jetty status: " + response.statusCode());
                }
            }
            var pending = client.sendAsync(HttpRequest.newBuilder(
                    URI.create("http://127.0.0.1:" + port + "/inflight")).GET().build(),
                    HttpResponse.BodyHandlers.discarding());
            var guarded = client.sendAsync(HttpRequest.newBuilder(
                    URI.create("http://127.0.0.1:" + port + "/guarded")).GET().build(),
                    HttpResponse.BodyHandlers.discarding());
            if (!operationStarted.await(5, TimeUnit.SECONDS) || !guardedStarted.await(5, TimeUnit.SECONDS)) {
                throw new AssertionError("Operations did not start, HTTP status "
                        + (pending.isDone() ? pending.get(1, TimeUnit.SECONDS).statusCode() : "pending"));
            }
            var revoked = client.send(HttpRequest.newBuilder(
                    URI.create("http://127.0.0.1:" + port + "/revoke")).GET().build(),
                    HttpResponse.BodyHandlers.discarding());
            var denied = client.send(HttpRequest.newBuilder(
                    URI.create("http://127.0.0.1:" + port + "/work")).GET().build(),
                    HttpResponse.BodyHandlers.discarding());
            releaseOperation.countDown();
            if (revoked.statusCode() != 200 || denied.statusCode() != 403
                    || pending.get(5, TimeUnit.SECONDS).statusCode() != 200
                    || guarded.get(5, TimeUnit.SECONDS).statusCode() != 403
                    || completedAfterRevocation.get() != 1) {
                throw new AssertionError("Unexpected revocation or in-flight behavior");
            }
            try (Connection connection = open(); var statement = connection.createStatement();
                    var result = statement.executeQuery(
                            "SELECT count(*) FROM adempiere.inflight_fixture WHERE id=1")) {
                if (!result.next() || result.getInt(1) != 1) {
                    throw new AssertionError("In-flight fixture transaction did not commit");
                }
            }
            try (Connection connection = open(); var statement = connection.createStatement();
                    var result = statement.executeQuery(
                            "SELECT count(*) FROM adempiere.inflight_fixture WHERE id=2")) {
                if (!result.next() || result.getInt(1) != 0) {
                    throw new AssertionError("Denied fixture transaction was committed");
                }
            }
            System.out.println("TARGET_JETTY_SESSION_GUARD_PASS");
            System.out.println("TARGET_JETTY_INFLIGHT_TRANSACTION_COMMITTED_AFTER_REVOCATION");
            System.out.println("TARGET_JETTY_GUARDED_TRANSACTION_ROLLED_BACK_AFTER_REVOCATION");
        } finally {
            releaseOperation.countDown();
            server.stop();
            monitor.close();
            scheduler.shutdownNow();
        }
    }

    private static void checkWebSessionFilter(EntraLoginCoordinator.Principal principal,
            AdministrativeAccessGate gate, AtomicReference<Set<UUID>> membership) throws Exception {
        var attributes = new HashMap<String, Object>();
        var context = new Properties();
        context.setProperty(SessionContextListener.SERVLET_SESSION_ID, "fixture-session");
        Env.setContext(context, Env.AD_USER_ID, 10);
        Env.setContext(context, Env.AD_CLIENT_ID, 40);
        Env.setContext(context, Env.AD_ROLE_ID, 20);
        attributes.put(SessionContextListener.SESSION_CTX, context);
        attributes.put(identityAttribute(), principal);
        HttpSession session = session(attributes);
        HttpServletRequest request = (HttpServletRequest) java.lang.reflect.Proxy.newProxyInstance(
                LoginRoleSelectionLab.class.getClassLoader(), new Class<?>[] {HttpServletRequest.class},
                (proxy, method, args) -> {
                    if ("getSession".equals(method.getName())) return session;
                    throw new AssertionError("Unexpected request call: " + method.getName());
                });
        var status = new AtomicInteger();
        HttpServletResponse response = (HttpServletResponse) java.lang.reflect.Proxy.newProxyInstance(
                LoginRoleSelectionLab.class.getClassLoader(), new Class<?>[] {HttpServletResponse.class},
                (proxy, method, args) -> {
                    if ("sendError".equals(method.getName())) { status.set((int) args[0]); return null; }
                    throw new AssertionError("Unexpected response call: " + method.getName());
                });
        var passed = new AtomicInteger();
        FilterChain chain = (req, res) -> passed.incrementAndGet();
        var filter = new ManagedWebSessionFilter(30, 20);
        filter.doFilter(request, response, chain);
        if (status.get() != 403 || passed.get() != 0) throw new AssertionError("Missing monitor allowed");
        var scheduler = new ManualScheduler();
        try (var monitor = new AdministrativeSessionMonitor(
                gate, principal.identity(), 20, 40, scheduler, System::nanoTime)) {
            ManagedWebSessionFilter.attach(session, principal, monitor, 20, 40);
            scheduler.runRefresh();
            status.set(0);
            filter.doFilter(request, response, chain);
            if (status.get() != 0 || passed.get() != 1) throw new AssertionError("Valid session denied");
            Env.setContext(context, Env.AD_USER_ID, 11);
            filter.doFilter(request, response, chain);
            if (status.get() != 403 || passed.get() != 1) throw new AssertionError("Wrong user allowed");
            Env.setContext(context, Env.AD_USER_ID, 10);
            Env.setContext(context, Env.AD_CLIENT_ID, 41);
            status.set(0);
            filter.doFilter(request, response, chain);
            if (status.get() != 403 || passed.get() != 1) throw new AssertionError("Wrong client allowed");
            Env.setContext(context, Env.AD_CLIENT_ID, 40);
            attributes.remove(identityAttribute());
            status.set(0);
            filter.doFilter(request, response, chain);
            if (status.get() != 403 || passed.get() != 1) throw new AssertionError("Missing identity allowed");
            attributes.put(identityAttribute(), principal);
            attributes.remove(SessionContextListener.SESSION_CTX);
            status.set(0);
            filter.doFilter(request, response, chain);
            if (status.get() != 403 || passed.get() != 1) throw new AssertionError("Missing context allowed");
            attributes.put(SessionContextListener.SESSION_CTX, context);
            membership.set(Set.of());
            scheduler.runRefresh();
            status.set(0);
            filter.doFilter(request, response, chain);
            if (status.get() != 403 || passed.get() != 1) throw new AssertionError("Revoked session allowed");
        } finally {
            scheduler.shutdownNow();
        }
        System.out.println("TARGET_WEB_SESSION_FILTER_PASS");
    }

    private static String identityAttribute() throws Exception {
        var field = VerifiedWebIdentity.class.getDeclaredField("ATTRIBUTE");
        field.setAccessible(true);
        return (String) field.get(null);
    }

    private static HttpSession session(HashMap<String, Object> attributes) {
        return (HttpSession) java.lang.reflect.Proxy.newProxyInstance(
                LoginRoleSelectionLab.class.getClassLoader(), new Class<?>[] {HttpSession.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "getId" -> "fixture-session";
                    case "getAttribute" -> attributes.get((String) args[0]);
                    case "setAttribute" -> { attributes.put((String) args[0], args[1]); yield null; }
                    case "removeAttribute" -> { attributes.remove((String) args[0]); yield null; }
                    default -> throw new AssertionError("Unexpected session call: " + method.getName());
                });
    }

    private static final class ManualScheduler extends ScheduledThreadPoolExecutor {
        private final ManualFuture future = new ManualFuture();
        private Runnable action;
        ManualScheduler() { super(1); }
        @Override public ScheduledFuture<?> scheduleAtFixedRate(Runnable command, long delay,
                long period, TimeUnit unit) { action = command; return future; }
        void runRefresh() { action.run(); }
    }

    private static final class ManualFuture implements ScheduledFuture<Object> {
        private boolean cancelled;
        @Override public boolean cancel(boolean interrupt) { cancelled = true; return true; }
        @Override public boolean isCancelled() { return cancelled; }
        @Override public boolean isDone() { return cancelled; }
        @Override public Object get() { throw new UnsupportedOperationException(); }
        @Override public Object get(long timeout, TimeUnit unit) { throw new UnsupportedOperationException(); }
        @Override public long getDelay(TimeUnit unit) { return 0; }
        @Override public int compareTo(Delayed other) { return 0; }
    }

    private static void assertLogin(Login login, String expected) {
        String actual = login.validateLogin(new KeyNamePair(0, "fixture"));
        if (!expected.equals(actual)) {
            throw new AssertionError("Unexpected login validation result: " + actual);
        }
    }

    private static void setField(Class<?> owner, Object instance, String name, Object value) throws Exception {
        var field = owner.getDeclaredField(name);
        field.setAccessible(true);
        field.set(instance, value);
    }

    private static Connection open() throws Exception {
        return DriverManager.getConnection(URL, "guard_lab", "");
    }

    private static void execute(String sql) throws Exception {
        try (Connection connection = open(); var statement = connection.createStatement()) {
            statement.executeUpdate(sql);
        }
    }

    private static void assertRoles(Login login, Set<Integer> expected) {
        KeyNamePair[] roles = login.getRoles("shared", new KeyNamePair(40, "fixture"));
        if (roles == null || roles.length != expected.size()
                || !Arrays.stream(roles).map(KeyNamePair::getKey).collect(Collectors.toSet()).equals(expected)) {
            throw new AssertionError("Unexpected target login role selection");
        }
    }
}
