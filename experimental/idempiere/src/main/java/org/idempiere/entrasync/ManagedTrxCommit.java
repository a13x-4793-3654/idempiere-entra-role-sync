package org.idempiere.entrasync;

import java.sql.SQLException;
import java.util.Objects;

import org.compiere.util.Trx;

/**
 * Experimental commit boundary for a caller-owned target-version transaction.
 * It is not registered with iDempiere and does not intercept other commits.
 */
public final class ManagedTrxCommit {
    private ManagedTrxCommit() {
    }

    /**
     * The caller must exclusively own the transaction, roll it back if denied,
     * and treat failed commit or rollback as an uncertain outcome. Trx.close()
     * may itself commit and must not be used as a substitute for safe rollback.
     */
    public static void commit(AdministrativeSessionMonitor monitor, Trx transaction) throws SQLException {
        Objects.requireNonNull(monitor, "monitor");
        Objects.requireNonNull(transaction, "transaction");
        monitor.runCommitUnderLocalMonitor(() -> {
            if (!transaction.isActive()) {
                throw new SQLException("An active iDempiere transaction is required");
            }
            if (!transaction.commit(true)) {
                throw new SQLException("iDempiere transaction commit failed");
            }
        });
    }
}
