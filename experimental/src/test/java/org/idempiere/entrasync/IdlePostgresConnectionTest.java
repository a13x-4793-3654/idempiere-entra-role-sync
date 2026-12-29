package org.idempiere.entrasync;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;

import com.zaxxer.hikari.HikariConfig;
import com.zaxxer.hikari.HikariDataSource;

public final class IdlePostgresConnectionTest {
    public static void main(String[] args) throws Exception {
        var config = new HikariConfig();
        config.setJdbcUrl(System.getenv("LAB_JDBC_URL"));
        config.setUsername(System.getenv("LAB_DB_USER"));
        config.setPassword(System.getenv("LAB_DB_PASSWORD"));
        config.setMaximumPoolSize(1);
        try (var pool = new HikariDataSource(config); var connection = pool.getConnection();
                var sql = connection.createStatement()) {
            IdlePostgresConnection.require(connection, "Test");
            sql.execute("BEGIN");
            expectRejected(connection);
            try {
                sql.execute("SELECT 1 / 0");
                throw new AssertionError("Expected transaction failure");
            } catch (SQLException expected) {
                // The failed transaction must also be rejected.
            }
            expectRejected(connection);
            sql.execute("ROLLBACK");
            IdlePostgresConnection.require(connection, "Test");
        }
        Connection unsupported = (Connection) Proxy.newProxyInstance(
                IdlePostgresConnectionTest.class.getClassLoader(), new Class<?>[] {Connection.class},
                (proxy, method, arguments) -> {
                    if ("getAutoCommit".equals(method.getName())) return true;
                    if ("unwrap".equals(method.getName())) throw new SQLFeatureNotSupportedException();
                    throw new AssertionError("Unexpected call: " + method.getName());
                });
        expectRejected(unsupported);
        System.out.println("IdlePostgresConnection: all tests passed");
    }

    private static void expectRejected(Connection connection) throws SQLException {
        try {
            IdlePostgresConnection.require(connection, "Test");
        } catch (SQLException expected) {
            return;
        }
        throw new AssertionError("Expected connection to be rejected");
    }
}
