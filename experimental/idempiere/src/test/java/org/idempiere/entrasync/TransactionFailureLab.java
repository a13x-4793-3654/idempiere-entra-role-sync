package org.idempiere.entrasync;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import javax.sql.DataSource;

import com.zaxxer.hikari.HikariDataSource;
import org.compiere.util.Trx;
import org.compiere.util.TrxEventListener;
import org.postgresql.ds.PGSimpleDataSource;

/**
 * Destructive, disposable-DB characterization of the target Trx, not a production
 * mitigation or a test of a deployed pool. Run with run-transaction-failure-lab.ps1.
 * The proxy's pool-reset behavior is deliberately a counterexample, not a claim
 * about any particular pool implementation.
 */
public final class TransactionFailureLab {
    private static final String URL = "jdbc:postgresql://db:5432/guard_lab"
            + "?connectTimeout=5&socketTimeout=10";
    private static int sequence;

    public static void main(String[] args) throws Exception {
        try (Connection setup = open(); var statement = setup.createStatement()) {
            statement.execute("CREATE TABLE transaction_failure_lab (id int PRIMARY KEY)");
        }
        successfulRollback();
        rollbackFailureClosesWithCommit();
        terminateBeforeCleanup();
        guardedAbort(AbortMode.REAL);
        guardedAbort(AbortMode.THROW);
        guardedAbort(AbortMode.NOOP);
        guardedPoolAbort(AbortMode.REAL);
        guardedPoolAbort(AbortMode.THROW);
        guardedPoolAbort(AbortMode.NOOP);
        physicalPoolFailure(AbortMode.REAL);
        physicalPoolFailure(AbortMode.THROW);
        physicalPoolFailure(AbortMode.NOOP);
        timeoutMonitorClosesWithCommit();
        afterCommitFailureCannotBeRolledBack();
        System.out.println("TRANSACTION_FAILURE_LAB_PASS cases=14; no production safety claim");
    }

    private static Connection open() throws SQLException {
        return DriverManager.getConnection(URL, "guard_lab", "");
    }

    @SuppressWarnings("removal")
    private static Trx transaction(Connection connection) {
        Trx trx = Trx.get("copilot-entra-guard-agent-" + new UUID(0, ++sequence), true, connection);
        trx.start();
        return trx;
    }

    private static void insert(Connection connection, int id) throws SQLException {
        try (var statement = connection.prepareStatement("INSERT INTO transaction_failure_lab VALUES (?)")) {
            statement.setInt(1, id);
            statement.executeUpdate();
        }
    }

    private static void rows(int id, int expected) throws SQLException {
        try (Connection observer = open();
                var statement = observer.prepareStatement(
                        "SELECT count(*) FROM transaction_failure_lab WHERE id=?")) {
            statement.setInt(1, id);
            try (var result = statement.executeQuery()) {
                require(result.next() && result.getInt(1) == expected, "Unexpected committed row count");
            }
        }
    }

    private static int backendPid(Connection connection) throws SQLException {
        try (var statement = connection.createStatement();
                var result = statement.executeQuery("SELECT pg_backend_pid()")) {
            require(result.next(), "Backend PID missing");
            return result.getInt(1);
        }
    }

    private static void requireIdleTransaction(int backend) throws SQLException {
        try (Connection observer = open();
                var statement = observer.prepareStatement(
                        "SELECT state FROM pg_stat_activity WHERE pid=?")) {
            statement.setInt(1, backend);
            try (var result = statement.executeQuery()) {
                require(result.next() && "idle in transaction".equals(result.getString(1)),
                        "Failed close did not leave an unresolved backend");
            }
        }
    }

    private static void successfulRollback() throws Exception {
        try (Connection raw = open()) {
            Trx trx = transaction(raw);
            try {
                insert(raw, 1);
                require(trx.rollback(true), "Control rollback failed");
            } finally {
                trx.close();
            }
            rows(1, 0);
        }
        System.out.println("PASS successful_rollback_not_committed");
    }

    private static void failedRollback(Trx trx) throws SQLException {
        try {
            trx.rollback(true);
            throw new AssertionError("Rollback failure was not injected");
        } catch (SQLException expected) {
            require("injected rollback failure".equals(expected.getMessage()), "Unexpected rollback failure");
        }
    }

    private static void rollbackFailureClosesWithCommit() throws Exception {
        try (Connection raw = open()) {
            Faults faults = new Faults(raw, false, AbortMode.REAL);
            Trx trx = transaction(faults.connection());
            try {
                insert(raw, 2);
                failedRollback(trx);
            } finally {
                trx.close();
            }
            rows(2, 1);
        }
        System.out.println("PASS rollback_failure_close_committed (hazard reproduced)");
    }

    private static void terminateBeforeCleanup() throws Exception {
        int id = 21;
        try (Connection raw = open(); Connection controller = open()) {
            String tag = "trx-fence-lab-" + UUID.randomUUID();
            raw.setClientInfo("ApplicationName", tag);
            int backend = backendPid(raw);
            Timestamp start;
            try (var statement = controller.prepareStatement("""
                    SELECT backend_start FROM pg_stat_activity
                     WHERE pid=? AND application_name=? AND datname=current_database()
                       AND usename=current_user
                    """)) {
                statement.setInt(1, backend);
                statement.setString(2, tag);
                try (var result = statement.executeQuery()) {
                    require(result.next(), "Fixture backend not found");
                    start = result.getTimestamp(1);
                    require(!result.next(), "Ambiguous fixture backend");
                }
            }
            Faults faults = new Faults(raw, false, AbortMode.REAL);
            Trx trx = transaction(faults.connection());
            try {
                insert(raw, id);
                failedRollback(trx);
                try (var statement = controller.prepareStatement("""
                        SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                         WHERE pid=? AND backend_start=? AND application_name=?
                           AND datname=current_database() AND usename=current_user
                           AND pid <> pg_backend_pid()
                        """)) {
                    statement.setQueryTimeout(5);
                    statement.setInt(1, backend);
                    statement.setTimestamp(2, start);
                    statement.setString(3, tag);
                    try (var result = statement.executeQuery()) {
                        require(result.next() && result.getBoolean(1) && !result.next(),
                                "Fixture termination not confirmed");
                    }
                }
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                try (var statement = controller.prepareStatement(
                        "SELECT 1 FROM pg_stat_activity WHERE pid=? AND backend_start=?")) {
                    statement.setInt(1, backend);
                    statement.setTimestamp(2, start);
                    while (true) {
                        try (var result = statement.executeQuery()) {
                            if (!result.next()) break;
                        }
                        require(System.nanoTime() - deadline < 0, "Fixture backend did not stop");
                        Thread.sleep(25);
                    }
                }
            } finally {
                trx.close();
            }
            require(Trx.get(trx.getTrxName(), false) == null, "Target retained the closed Trx");
            rows(id, 0);
        }
        System.out.println("PASS terminated_backend_before_target_close_not_committed (isolated fixture only)");
    }

    private static void guardedAbort(AbortMode mode) throws Exception {
        int id = 3 + mode.ordinal();
        try (Connection raw = open()) {
            int backend = backendPid(raw);
            Faults faults = new Faults(raw, true, mode);
            Trx trx = transaction(faults.connection());
            try {
                insert(raw, id);
                failedRollback(trx);
            } finally {
                require(trx.close(), "Target close did not report success");
            }
            require(faults.abortAttempted && faults.blockedAutoCommit,
                    "Guard did not intercept cleanup");
            require(Trx.get(trx.getTrxName(), false) == null, "Target retained the closed Trx");
            rows(id, 0);
            if (mode == AbortMode.REAL) {
                require(raw.isClosed(), "Direct JDBC abort did not close the connection");
            } else {
                require(!raw.isClosed(), "Injected abort failure unexpectedly closed the connection");
                requireIdleTransaction(backend);
                // Model an underlying pool retaining/resetting the physical connection.
                // This bypasses the outer proxy; no deployed pool is exercised here.
                raw.setAutoCommit(true);
                rows(id, 1);
            }
        }
        System.out.println("PASS guarded_abort_" + mode
                + (mode == AbortMode.REAL ? "_not_committed"
                        : "_unresolved_then_modeled_pool_reset_committed (not a deployed-pool test)"));
    }

    private static void timeoutMonitorClosesWithCommit() throws Exception {
        try (Connection raw = open()) {
            Faults faults = new Faults(raw, false, AbortMode.REAL);
            Trx trx = transaction(faults.connection());
            try {
                insert(raw, 6);
                failedRollback(trx);
                // Deliberately skip caller cleanup: the real target monitor still closes it.
                trx.setTimeout(-1);
                AtomicReference<Throwable> failure = new AtomicReference<>();
                Thread monitor = new Thread(() -> {
                    try {
                        new Trx.TrxMonitor().run();
                    } catch (Throwable problem) {
                        failure.set(problem);
                    }

                }, "copilot-entra-guard-agent-monitor");
                monitor.setDaemon(true);
                monitor.start();
                monitor.join(15000);
                require(!monitor.isAlive() && failure.get() == null, "Target monitor failed or hung");
                require(faults.rollbacks >= 2 && raw.isClosed(), "Monitor did not roll back and close");
                rows(6, 1);
            } finally {
                trx.close();
            }
        }
        System.out.println("PASS target_timeout_monitor_committed_despite_skipped_caller_close (hazard reproduced)");
    }

    private static void guardedPoolAbort(AbortMode mode) throws Exception {
        int id = 8 + mode.ordinal();
        try (HikariDataSource pool = new HikariDataSource()) {
            pool.setJdbcUrl(URL);
            pool.setUsername("guard_lab");
            pool.setMaximumPoolSize(1);
            pool.setConnectionTimeout(500);
            pool.setInitializationFailTimeout(5000);
            try (Connection pooled = pool.getConnection()) {
                Faults faults = new Faults(pooled, true, mode);
                Trx trx = transaction(faults.connection());
                try {
                    insert(pooled, id);
                    failedRollback(trx);
                } finally {
                    require(trx.close(), "Target close did not report success");
                }
                require(faults.abortAttempted && faults.blockedAutoCommit,
                        "Guard did not intercept pooled cleanup");
                require(pool.getHikariPoolMXBean().getActiveConnections() == 1,
                        "Guard unexpectedly returned the pooled connection");
                try (Connection ignored = pool.getConnection()) {
                    throw new AssertionError("Guard unexpectedly freed the pool");
                } catch (SQLException expected) {
                    // This test injects failures outside the pool, not in its physical connection.
                }
                rows(id, 0);
                try {
                    pooled.close();
                    require(mode != AbortMode.REAL, "Expected close failure after physical abort");
                } catch (SQLException failure) {
                    if (mode != AbortMode.REAL || !"08003".equals(failure.getSQLState())) {
                        throw failure;
                    }
                }
            }
            rows(id, 0);
        }
        System.out.println("PASS guarded_hikari_" + mode
                + "_held_until_caller_close (injected outer rollback failure only)");
    }

    private static void physicalPoolFailure(AbortMode mode) throws Exception {
        int id = 11 + mode.ordinal();
        int backend = -1;
        var physical = new AtomicReference<Connection>();
        var armed = new AtomicBoolean();
        var closeAttempted = new CountDownLatch(1);
        PGSimpleDataSource source = new PGSimpleDataSource();
        source.setURL(URL);
        source.setUser("guard_lab");
        DataSource faultySource = (DataSource) Proxy.newProxyInstance(
                TransactionFailureLab.class.getClassLoader(), new Class<?>[] { DataSource.class },
                (proxy, method, args) -> {
                    Object value = invoke(source, method, args);
                    if (!(value instanceof Connection connection)) {
                        return value;
                    }
                    physical.compareAndSet(null, connection);
                    return Proxy.newProxyInstance(TransactionFailureLab.class.getClassLoader(),
                            new Class<?>[] { Connection.class }, (p, called, arguments) -> {
                                if (armed.get() && connection == physical.get()) {
                                    if ("rollback".equals(called.getName())) {
                                        throw new SQLException("injected physical rollback failure", "08006");
                                    }
                                    if ("close".equals(called.getName())) {
                                        try {
                                            if (mode == AbortMode.THROW) {
                                                throw new SQLException("injected physical close failure");
                                            }
                                            if (mode == AbortMode.NOOP) {
                                                return null;
                                            }
                                            return invoke(connection, called, arguments);
                                        } finally {
                                            closeAttempted.countDown();
                                        }
                                    }
                                }
                                return invoke(connection, called, arguments);
                            });
                });
        try {
            try (HikariDataSource pool = new HikariDataSource()) {
                pool.setDataSource(faultySource);
                pool.setMaximumPoolSize(1);
                pool.setConnectionTimeout(500);
                pool.setInitializationFailTimeout(5000);
                try (Connection pooled = pool.getConnection()) {
                    backend = backendPid(pooled);
                    pooled.setAutoCommit(false);
                    insert(pooled, id);
                    armed.set(true);
                    try {
                        pooled.rollback();
                        throw new AssertionError("Physical rollback failure was not injected");
                    } catch (SQLException expected) {
                        require("08006".equals(expected.getSQLState()), "Unexpected rollback failure");
                    }
                    require(closeAttempted.await(5, TimeUnit.SECONDS), "Pool did not close broken connection");
                    require(pooled.isClosed(), "Pool did not discard broken logical connection");
                    rows(id, 0);
                    if (mode == AbortMode.REAL) {
                        require(physical.get().isClosed(), "Physical close did not complete");
                    } else {
                        require(!physical.get().isClosed(), "Failed close unexpectedly ended physical session");
                    }
                }
            }
            if (mode != AbortMode.REAL) {
                requireIdleTransaction(backend);
            }
        } finally {
            Connection connection = physical.get();
            if (connection != null && !connection.isClosed()) {
                connection.rollback();
                connection.close();
            }
        }
        rows(id, 0);
        System.out.println("PASS physical_hikari_" + mode
                + "_logical_eviction (synthetic driver failure)");
    }

    private static Object invoke(Object target, Method method, Object[] arguments) throws Throwable {
        try {
            return method.invoke(target, arguments);
        } catch (InvocationTargetException problem) {
            throw problem.getCause();
        }
    }

    private static void afterCommitFailureCannotBeRolledBack() throws Exception {
        try (Connection raw = open()) {
            Trx trx = transaction(raw);
            trx.addTrxEventListener(new TrxEventListener() {
                @Override
                public void afterCommit(Trx ignored, boolean success) {
                    require(success, "Expected successful database commit");
                    throw new IllegalStateException("injected after-commit failure");
                }

                @Override
                public void afterRollback(Trx ignored, boolean success) {
                }

                @Override
                public void afterClose(Trx ignored) {
                }
            });
            try {
                insert(raw, 7);
                try {
                    trx.commit(true);
                    throw new AssertionError("After-commit callback did not fail");
                } catch (IllegalStateException expected) {
                    require("injected after-commit failure".equals(expected.getMessage()),
                            "Unexpected callback exception");
                    require(trx.rollback(true), "Cleanup rollback failed");
                }
            } finally {
                trx.close();
            }
            rows(7, 1);
        }
        System.out.println("PASS callback_exception_and_successful_cleanup_rollback_still_committed (hazard reproduced)");
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private enum AbortMode { REAL, THROW, NOOP }

    private static final class Faults {
        private final Connection raw;
        private final boolean guard;
        private final AbortMode abort;
        private boolean poisoned;
        private boolean abortAttempted;
        private boolean blockedAutoCommit;
        private int rollbacks;

        Faults(Connection raw, boolean guard, AbortMode abort) {
            this.raw = raw;
            this.guard = guard;
            this.abort = abort;
        }

        Connection connection() {
            return (Connection) Proxy.newProxyInstance(TransactionFailureLab.class.getClassLoader(),
                    new Class<?>[] { Connection.class }, this::invoke);
        }

        private Object invoke(Object proxy, Method method, Object[] arguments) throws Throwable {
            if (method.getName().equals("rollback")) {
                poisoned = true;
                rollbacks++;
                throw new SQLException("injected rollback failure");
            }
            if (guard && poisoned) {
                if (method.getName().equals("commit")) {
                    throw new SQLException("guard refused commit");
                }
                if (method.getName().equals("setAutoCommit") && Boolean.TRUE.equals(arguments[0])) {
                    blockedAutoCommit = true;
                    throw new SQLException("guard refused autocommit reset");
                }
                if (method.getName().equals("close")) {
                    abortAttempted = true;
                    switch (abort) {
                        case REAL -> raw.abort(Runnable::run);
                        case THROW -> throw new SQLException("injected pooled abort failure");
                        case NOOP -> { }
                    }
                    return null;
                }
            }
            try {
                return method.invoke(raw, arguments);
            } catch (InvocationTargetException problem) {
                throw problem.getCause();
            }
        }
    }
}
