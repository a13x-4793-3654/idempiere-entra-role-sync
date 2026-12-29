package org.idempiere.entrasync;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/**
 * Characterizes PostgreSQL backend termination in a disposable database.
 * It is not a production fencing implementation.
 */
public final class BackendTerminationLab {
    public static void main(String[] args) throws Exception {
        try (Connection controller = open(); Connection worker = open()) {
            try (var sql = controller.createStatement()) {
                sql.execute("CREATE TABLE adempiere.x_backend_fence_lab (id int PRIMARY KEY)");
            }
            String tag = "fence-lab-" + UUID.randomUUID();
            worker.setClientInfo("ApplicationName", tag);
            int pid;
            Timestamp started;
            try (var statement = worker.createStatement();
                    var result = statement.executeQuery("""
                            SELECT pid, backend_start FROM pg_stat_activity WHERE pid=pg_backend_pid()
                            """)) {
                if (!result.next()) throw new AssertionError("Worker backend not found");
                pid = result.getInt(1);
                started = result.getTimestamp(2);
            }
            worker.setAutoCommit(false);
            try (var statement = worker.createStatement()) {
                statement.executeUpdate("INSERT INTO adempiere.x_backend_fence_lab VALUES (1)");
            }
            terminate(controller, pid, started, tag);
            awaitGone(controller, pid, started);
            try {
                worker.commit();
                throw new AssertionError("Terminated worker unexpectedly committed");
            } catch (SQLException expected) {
                // The independent read below establishes the fixture outcome.
            }
            if (count(controller) != 0) throw new AssertionError("Uncommitted fixture write survived");
        }

        try (Connection controller = open(); Connection worker = open()) {
            String tag = "fence-lab-" + UUID.randomUUID();
            worker.setClientInfo("ApplicationName", tag);
            int pid;
            Timestamp started;
            try (var statement = worker.createStatement();
                    var result = statement.executeQuery("""
                            SELECT pid, backend_start FROM pg_stat_activity WHERE pid=pg_backend_pid()
                            """)) {
                if (!result.next()) throw new AssertionError("Worker backend not found");
                pid = result.getInt(1);
                started = result.getTimestamp(2);
            }
            worker.setAutoCommit(false);
            try (var statement = worker.createStatement()) {
                statement.executeUpdate("INSERT INTO adempiere.x_backend_fence_lab VALUES (2)");
            }
            worker.commit();
            terminate(controller, pid, started, tag);
            awaitGone(controller, pid, started);
            if (count(controller) != 1) throw new AssertionError("Committed fixture write did not persist");
        }
        System.out.println("BACKEND_TERMINATION_UNCOMMITTED_ROLLED_BACK");
        System.out.println("BACKEND_TERMINATION_CANNOT_UNDO_COMMIT");
    }

    private static void terminate(Connection controller, int pid, Timestamp started, String tag)
            throws SQLException {
        try (var statement = controller.prepareStatement("""
                SELECT pg_terminate_backend(pid)
                  FROM pg_stat_activity
                 WHERE pid = ? AND backend_start = ? AND application_name = ?
                   AND datname = current_database() AND usename = current_user
                   AND pid <> pg_backend_pid()
                """)) {
            statement.setQueryTimeout(5);
            statement.setInt(1, pid);
            statement.setTimestamp(2, started);
            statement.setString(3, tag);
            try (var result = statement.executeQuery()) {
                if (!result.next() || !result.getBoolean(1) || result.next()) {
                    throw new AssertionError("Fixture backend termination was not confirmed");
                }
            }
        }
    }

    private static void awaitGone(Connection controller, int pid, Timestamp started) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        try (var statement = controller.prepareStatement(
                "SELECT 1 FROM pg_stat_activity WHERE pid=? AND backend_start=?")) {
            statement.setQueryTimeout(5);
            statement.setInt(1, pid);
            statement.setTimestamp(2, started);
            while (true) {
                try (var result = statement.executeQuery()) {
                    if (!result.next()) return;
                }
                if (System.nanoTime() - deadline >= 0) throw new AssertionError("Backend did not terminate");
                Thread.sleep(25);
            }
        }
    }

    private static int count(Connection controller) throws SQLException {
        try (var statement = controller.createStatement();
                var result = statement.executeQuery("SELECT count(*) FROM adempiere.x_backend_fence_lab")) {
            if (!result.next()) throw new AssertionError("Fixture count unavailable");
            return result.getInt(1);
        }
    }

    private static Connection open() throws SQLException {
        return DriverManager.getConnection(required("LAB_JDBC_URL"),
                required("LAB_DB_USER"), required("LAB_DB_PASSWORD"));
    }

    private static String required(String name) {
        String value = System.getenv(name);
        if (value == null || value.isBlank()) throw new IllegalStateException(name + " is required");
        return value;
    }
}
