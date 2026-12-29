package org.idempiere.entrasync;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.logging.Logger;

/**
 * Experimental, unconnected per-session/per-role guard. Never enable in
 * production without integration and security validation. The identity and
 * role must come from the server's authenticated session, not a request.
 * Every privileged operation must consult this guard; it cannot stop work
 * already in progress or enforce a decision on its own.
 */
public final class AdministrativeSessionMonitor implements AutoCloseable {
    private static final Logger LOG = Logger.getLogger(AdministrativeSessionMonitor.class.getName());
    // Leave time for scheduler jitter before the five-minute lease expires.
    static final long REFRESH_INTERVAL_NANOS = Duration.ofMinutes(4).toNanos();
    private static final long MAX_AGE_NANOS = AdministrativeAccessGate.MAX_MEMBERSHIP_AGE.toNanos();

    private final AdministrativeAccessGate gate;
    private final AdministrativeAccessGate.Identity identity;
    private final int role;
    private final int client;
    private final ScheduledExecutorService scheduler;
    private final LongSupplier clock;
    private final ScheduledFuture<?> task;
    private boolean failed;
    private boolean checking = true;
    private boolean verified;
    private long checkedAt;
    private long generation;

    public AdministrativeSessionMonitor(AdministrativeAccessGate gate,
            AdministrativeAccessGate.Identity authenticatedIdentity, int role, int client,
            ScheduledExecutorService scheduler, LongSupplier monotonicNanos) {
        this.gate = Objects.requireNonNull(gate, "gate");
        this.identity = Objects.requireNonNull(authenticatedIdentity, "authenticatedIdentity");
        this.role = role;
        this.client = client;
        this.scheduler = Objects.requireNonNull(scheduler, "scheduler");
        this.clock = Objects.requireNonNull(monotonicNanos, "monotonicNanos");
        this.task = scheduler.scheduleAtFixedRate(this::refresh, 0, REFRESH_INTERVAL_NANOS,
                TimeUnit.NANOSECONDS);
    }

    /**
     * Denies unless monitoring is live and a fresh verification exists. A
     * denial caused by a failed check, expired lease or stopped task is
     * terminal; establish a new authenticated session to try again.
     */
    public boolean authorize() {
        long observed;
        synchronized (this) {
            if (!usable()) {
                return false;
            }

            observed = generation;
        }
        AdministrativeAccessGate.Decision decision;
        try {
            decision = gate.authorize(identity, role, client);
        } catch (RuntimeException failure) {
            fail("authorization check failed");
            return false;
        } catch (Error failure) {
            fail("authorization check failed");
            throw failure;
        }
        synchronized (this) {
            if (decision != AdministrativeAccessGate.Decision.ALLOW
                    || Thread.currentThread().isInterrupted()) {
                fail("authorization denied or interrupted");
                return false;
            }
            return observed == generation && usable();
        }
    }

    public boolean matches(AdministrativeAccessGate.Identity authenticatedIdentity, int requestedRole,
            int requestedClient) {
        return identity.equals(authenticatedIdentity) && role == requestedRole && client == requestedClient;
    }

    /**
     * Experimental commit boundary for a caller-owned transaction. This only
     * serializes commit with this monitor's refresh/close; it does not prevent
     * direct commits, cover other nodes or bound a blocked commit. On denial
     * the caller must roll back and handle any failure as an unknown outcome.
     */
    public synchronized void commitUnderLocalMonitor(Connection connection) throws SQLException {
        Objects.requireNonNull(connection, "connection");
        if (connection.isClosed() || connection.getAutoCommit()) {
            throw new SQLException("An open non-autocommit transaction is required");
        }
        runCommitUnderLocalMonitor(connection::commit);
    }

    @FunctionalInterface
    interface CommitAction {
        void commit() throws SQLException;
    }

    synchronized void runCommitUnderLocalMonitor(CommitAction action) throws SQLException {
        Objects.requireNonNull(action, "action");
        if (!authorize()) {
            throw new SecurityException("Managed transaction commit denied");
        }
        action.commit();
    }

    private void refresh() {
        long started;
        synchronized (this) {
            if (failed) {
                return;
            }
            try {
                if (Thread.currentThread().isInterrupted()
                        || (verified && !fresh(clock.getAsLong(), checkedAt))) {
                    fail("monitor interrupted or membership expired");
                    return;
                }
                checking = true;
                generation++;
                started = clock.getAsLong();
            } catch (RuntimeException failure) {
                fail("monitor clock failed");
                return;
            } catch (Error failure) {
                fail("monitor clock failed");
                throw failure;
            }
        }
        AdministrativeAccessGate.Decision decision;
        try {
            decision = gate.refresh(identity, role, client);
        } catch (RuntimeException failure) {
            fail("membership refresh failed");
            return;
        } catch (Error failure) {
            fail("membership refresh failed");
            throw failure;
        }
        synchronized (this) {
            try {
                if (failed || Thread.currentThread().isInterrupted()
                        || decision != AdministrativeAccessGate.Decision.ALLOW
                        || !fresh(clock.getAsLong(), started)
                        || (verified && !fresh(clock.getAsLong(), checkedAt))) {
                    fail("membership refresh denied, interrupted or expired");
                    return;
                }
                checkedAt = started;
                verified = true;
                checking = false;
            } catch (RuntimeException failure) {
                fail("monitor clock failed");
            } catch (Error failure) {
                fail("monitor clock failed");
                throw failure;
            }
        }
    }

    private boolean usable() {
        try {
            if (failed) {
                return false;
            }
            if (Thread.currentThread().isInterrupted() || scheduler.isShutdown()
                    || task.isDone() || task.isCancelled()
                    || (verified && !fresh(clock.getAsLong(), checkedAt))) {
                fail("monitor stopped, interrupted or membership expired");
                return false;
            }
            return verified && !checking;
        } catch (RuntimeException failure) {
            fail("monitor state check failed");
            return false;
        } catch (Error failure) {
            fail("monitor state check failed");
            throw failure;
        }
    }

    private static boolean fresh(long now, long start) {
        long elapsed = now - start;
        return elapsed >= 0 && elapsed < MAX_AGE_NANOS;
    }

    private synchronized void fail(String reason) {
        if (!failed) {
            LOG.warning("Administrative session denied: " + reason);
        }
        failed = true;
        checking = true;
        generation++;
    }

    @Override
    public synchronized void close() {
        failed = true;
        checking = true;
        generation++;
        task.cancel(true);
    }
}
