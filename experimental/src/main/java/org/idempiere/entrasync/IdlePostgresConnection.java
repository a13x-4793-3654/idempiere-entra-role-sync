package org.idempiere.entrasync;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.Objects;

import org.postgresql.core.BaseConnection;
import org.postgresql.core.TransactionState;

final class IdlePostgresConnection {
    private IdlePostgresConnection() {
    }

    static void require(Connection connection, String operation) throws SQLException {
        Objects.requireNonNull(connection, "connection");
        if (!connection.getAutoCommit()) {
            throw new SQLException(operation + " requires auto-commit");
        }
        BaseConnection postgres = connection.unwrap(BaseConnection.class);
        if (postgres == null || postgres.getTransactionState() != TransactionState.IDLE) {
            throw new SQLException(operation + " requires an idle PostgreSQL connection");
        }
    }
}
