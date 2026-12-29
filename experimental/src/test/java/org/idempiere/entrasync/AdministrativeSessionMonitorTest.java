package org.idempiere.entrasync;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Delayed;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import org.idempiere.entrasync.AdministrativeAccessGate.Identity;

public final class AdministrativeSessionMonitorTest {
    private static final UUID TENANT = new UUID(0, 1);
    private static final UUID USER = new UUID(0, 2);
    private static final UUID SYSTEM_GROUP = new UUID(0, 3);
    private static final UUID CLIENT_GROUP = new UUID(0, 4);
    private static final Identity IDENTITY = new Identity(TENANT, USER, 10);
    private static final int SYSTEM_ROLE = 20;
    private static final int CLIENT_ROLE = 30;
    private static final int CLIENT = 40;
    private static final long MINUTE = Duration.ofMinutes(1).toNanos();

    public static void main(String[] args) throws Exception {
        singleRoleAndRevocation(SYSTEM_ROLE, 0, SYSTEM_GROUP);
        singleRoleAndRevocation(CLIENT_ROLE, CLIENT, CLIENT_GROUP);
        rejectsForgedIdentityAndInvalidRole();
        handlesExpiryAndStoppedTasks();
        handlesFailureAndInterrupt();
        rejectsSlowAndConcurrentRefresh();
        rejectsInFlightAuthorization();
        serializesLocalCommitAndRevocation();
        startsRealScheduledTask();
        System.out.println("AdministrativeSessionMonitor: all tests passed");
    }

    private static void singleRoleAndRevocation(int role, int client, UUID group) {
        var clock = new AtomicLong();
        var membership = new AtomicReference<>(Set.of(group));
        var calls = new AtomicInteger();
        var scheduler = new ManualScheduler();
        var gate = gate(clock, (identity, groups) -> {
            calls.incrementAndGet();
            return membership.get();
        });
        try (var monitor = new AdministrativeSessionMonitor(
                gate, IDENTITY, role, client, scheduler, clock::get)) {
            check(!monitor.authorize());
            check(scheduler.delay == 0 && scheduler.period == 4 * MINUTE);
            scheduler.run();
            check(monitor.authorize());
            clock.set(4 * MINUTE);
            scheduler.run();
            check(monitor.authorize());
            check(calls.get() == 2);
            membership.set(Set.of());
            clock.set(8 * MINUTE);
            scheduler.run();
            check(!monitor.authorize());
            membership.set(Set.of(group));
            scheduler.run();
            check(!monitor.authorize());
        } finally {
            scheduler.shutdownNow();
        }
    }

    private static void rejectsForgedIdentityAndInvalidRole() {
        var clock = new AtomicLong();
        var scheduler = new ManualScheduler();
        var forged = new Identity(TENANT, new UUID(0, 99), 10);
        try (var monitor = new AdministrativeSessionMonitor(
                gate(clock, (identity, groups) -> Set.of(SYSTEM_GROUP)), forged,
                SYSTEM_ROLE, 0, scheduler, clock::get)) {
            scheduler.run();
            check(!monitor.authorize());
        } finally {
            scheduler.shutdownNow();
        }
        scheduler = new ManualScheduler();
        try (var monitor = new AdministrativeSessionMonitor(
                gate(clock, (identity, groups) -> Set.of(SYSTEM_GROUP)), IDENTITY,
                SYSTEM_ROLE, CLIENT, scheduler, clock::get)) {
            scheduler.run();
            check(!monitor.authorize());
        } finally {
            scheduler.shutdownNow();
        }
    }

    private static void handlesExpiryAndStoppedTasks() {
        for (int mode = 0; mode < 4; mode++) {
            var clock = new AtomicLong();
            var scheduler = new ManualScheduler();
            try (var monitor = new AdministrativeSessionMonitor(
                    gate(clock, (identity, groups) -> Set.of(SYSTEM_GROUP)), IDENTITY,
                    SYSTEM_ROLE, 0, scheduler, clock::get)) {
                scheduler.run();
                check(monitor.authorize());
                if (mode == 0) clock.set(5 * MINUTE);
                if (mode == 1) scheduler.future.cancel(false);
                if (mode == 2) scheduler.shutdown();
                if (mode == 3) clock.set(-1);
                check(!monitor.authorize());
                clock.set(0);
                scheduler.run();
                check(!monitor.authorize());
            } finally {
                scheduler.shutdownNow();
            }
        }
        var clock = new AtomicLong();
        var scheduler = new ManualScheduler();
        try (var monitor = new AdministrativeSessionMonitor(
                gate(clock, (identity, groups) -> Set.of(SYSTEM_GROUP)), IDENTITY,
                SYSTEM_ROLE, 0, scheduler, clock::get)) {
            scheduler.run();
            clock.set(5 * MINUTE);
            scheduler.run();
            clock.set(0);
            check(!monitor.authorize());
        } finally {
            scheduler.shutdownNow();
        }
    }

    private static void handlesFailureAndInterrupt() {
        for (int mode = 0; mode < 3; mode++) {
            final int failureMode = mode;
            var clock = new AtomicLong();
            var calls = new AtomicInteger();
            var scheduler = new ManualScheduler();
            try (var monitor = new AdministrativeSessionMonitor(gate(clock, (identity, groups) -> {
                if (calls.incrementAndGet() > 1) {
                    if (failureMode == 0) throw new IllegalStateException("fixture outage");
                    if (failureMode == 1) throw new InterruptedException("fixture interrupt");
                    throw new AssertionError("fixture error");
                }
                return Set.of(SYSTEM_GROUP);
            }), IDENTITY, SYSTEM_ROLE, 0, scheduler, clock::get)) {
                scheduler.run();
                check(monitor.authorize());
                clock.set(4 * MINUTE);
                try {
                    scheduler.run();
                    if (mode == 2) throw new AssertionError("Expected fixture error");
                } catch (AssertionError expected) {
                    if (mode != 2 || !"fixture error".equals(expected.getMessage())) throw expected;
                }
                if (mode == 1) check(Thread.currentThread().isInterrupted());
                check(!monitor.authorize());
            } finally {
                Thread.interrupted();
                scheduler.shutdownNow();
            }
        }
    }

    private static void rejectsSlowAndConcurrentRefresh() throws Exception {
        var clock = new AtomicLong();
        var scheduler = new ManualScheduler();
        var started = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var calls = new AtomicInteger();
        var worker = Executors.newSingleThreadExecutor();
        try (var monitor = new AdministrativeSessionMonitor(gate(clock, (identity, groups) -> {
            if (calls.incrementAndGet() == 2) {
                started.countDown();
                if (!release.await(5, TimeUnit.SECONDS)) throw new IllegalStateException();
            }
            return Set.of(SYSTEM_GROUP);
        }), IDENTITY, SYSTEM_ROLE, 0, scheduler, clock::get)) {
            scheduler.run();
            check(monitor.authorize());
            clock.set(4 * MINUTE);
            var refresh = worker.submit(scheduler::run);
            check(started.await(5, TimeUnit.SECONDS));
            check(!monitor.authorize());
            clock.set(5 * MINUTE);
            release.countDown();
            refresh.get(5, TimeUnit.SECONDS);
            check(!monitor.authorize());
        } finally {
            release.countDown();
            worker.shutdownNow();
            scheduler.shutdownNow();
        }
    }

    private static void rejectsInFlightAuthorization() throws Exception {
        var clock = new AtomicLong();
        var scheduler = new ManualScheduler();
        var block = new AtomicBoolean();
        var started = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var worker = Executors.newFixedThreadPool(2);
        var gate = new AdministrativeAccessGate(IDENTITY, SYSTEM_GROUP, CLIENT_GROUP,
                SYSTEM_ROLE, CLIENT_ROLE, CLIENT, (identity, groups) -> Set.of(SYSTEM_GROUP),
                (identity, client) -> {
                    if (block.compareAndSet(true, false)) {
                        started.countDown();
                        if (!release.await(5, TimeUnit.SECONDS)) throw new IllegalStateException();
                    }
                    return true;
                }, (identity, managed, role, client) -> true, clock::get);
        try (var monitor = new AdministrativeSessionMonitor(
                gate, IDENTITY, SYSTEM_ROLE, 0, scheduler, clock::get)) {
            scheduler.run();
            block.set(true);
            var authorization = worker.submit(monitor::authorize);
            check(started.await(5, TimeUnit.SECONDS));
            var refresh = new Thread(scheduler::run);
            refresh.start();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (refresh.getState() != Thread.State.BLOCKED) {
                if (System.nanoTime() - deadline >= 0) throw new AssertionError("refresh did not start");
                Thread.yield();
            }
            check(!monitor.authorize());
            release.countDown();
            check(!authorization.get(5, TimeUnit.SECONDS));
            refresh.join(5000);
            check(!refresh.isAlive());
            check(monitor.authorize());
        } finally {
            release.countDown();
            worker.shutdownNow();
            scheduler.shutdownNow();
        }
    }

    private static void serializesLocalCommitAndRevocation() throws Exception {
        var clock = new AtomicLong();
        var scheduler = new ManualScheduler();
        var membership = new AtomicReference<>(Set.of(SYSTEM_GROUP));
        var enteredCommit = new CountDownLatch(1);
        var releaseCommit = new CountDownLatch(1);
        var commits = new AtomicInteger();
        var autoCommit = new AtomicBoolean();
        Connection connection = (Connection) Proxy.newProxyInstance(
                AdministrativeSessionMonitorTest.class.getClassLoader(), new Class<?>[] {Connection.class},
                (proxy, method, args) -> switch (method.getName()) {
                    case "isClosed" -> false;
                    case "getAutoCommit" -> autoCommit.get();
                    case "commit" -> {
                        enteredCommit.countDown();
                        if (!releaseCommit.await(5, TimeUnit.SECONDS)) {
                            throw new SQLException("Fixture commit timed out");
                        }
                        commits.incrementAndGet();
                        yield null;
                    }
                    default -> throw new AssertionError("Unexpected connection method: " + method.getName());
                });
        var worker = Executors.newSingleThreadExecutor();
        Thread refresh = null;
        try (var monitor = new AdministrativeSessionMonitor(
                gate(clock, (identity, groups) -> membership.get()), IDENTITY,
                SYSTEM_ROLE, 0, scheduler, clock::get)) {
            scheduler.run();
            autoCommit.set(true);
            try {
                monitor.commitUnderLocalMonitor(connection);
                throw new AssertionError("Auto-commit must be rejected");
            } catch (SQLException expected) {
                check(commits.get() == 0);
            }
            autoCommit.set(false);
            var pending = worker.submit(() -> {
                monitor.commitUnderLocalMonitor(connection);
                return null;
            });
            check(enteredCommit.await(5, TimeUnit.SECONDS));
            membership.set(Set.of());
            refresh = new Thread(scheduler::run);
            refresh.start();
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (refresh.getState() != Thread.State.BLOCKED) {
                if (System.nanoTime() - deadline >= 0) throw new AssertionError("Refresh did not wait for commit");
                Thread.yield();
            }
            releaseCommit.countDown();
            pending.get(5, TimeUnit.SECONDS);
            refresh.join(5000);
            check(!refresh.isAlive() && commits.get() == 1);
            try {
                monitor.commitUnderLocalMonitor(connection);
                throw new AssertionError("Revoked transaction must not commit");
            } catch (SecurityException expected) {
                check(commits.get() == 1);
            }
        } finally {
            releaseCommit.countDown();
            if (refresh != null) refresh.join(5000);
            worker.shutdownNow();
            scheduler.shutdownNow();
        }
    }

    private static void startsRealScheduledTask() throws Exception {
        var clock = new AtomicLong();
        var scheduler = Executors.newSingleThreadScheduledExecutor();
        var started = new CountDownLatch(1);
        try (var monitor = new AdministrativeSessionMonitor(gate(clock, (identity, groups) -> {
            started.countDown();
            return Set.of(SYSTEM_GROUP);
        }), IDENTITY, SYSTEM_ROLE, 0, scheduler, clock::get)) {
            check(started.await(5, TimeUnit.SECONDS));
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (!monitor.authorize()) {
                if (System.nanoTime() - deadline >= 0) throw new AssertionError("initial refresh did not finish");
                Thread.yield();
            }
        } finally {
            scheduler.shutdownNow();
        }
    }

    private static AdministrativeAccessGate gate(AtomicLong clock,
            AdministrativeAccessGate.MembershipSource source) {
        return new AdministrativeAccessGate(IDENTITY, SYSTEM_GROUP, CLIENT_GROUP,
                SYSTEM_ROLE, CLIENT_ROLE, CLIENT, source,
                (identity, client) -> true, (identity, managed, role, client) -> true, clock::get);
    }

    private static void check(boolean value) {
        if (!value) throw new AssertionError();
    }

    private static final class ManualScheduler extends ScheduledThreadPoolExecutor {
        private final ManualFuture future = new ManualFuture();
        private Runnable action;
        private long delay;
        private long period;

        ManualScheduler() {
            super(1);
        }

        @Override
        public ScheduledFuture<?> scheduleAtFixedRate(Runnable command, long initialDelay,
                long period, TimeUnit unit) {
            this.action = command;
            this.delay = unit.toNanos(initialDelay);
            this.period = unit.toNanos(period);
            return future;
        }

        void run() {
            action.run();
        }
    }

    private static final class ManualFuture implements ScheduledFuture<Object> {
        private volatile boolean cancelled;
        @Override public boolean cancel(boolean interrupt) { cancelled = true; return true; }
        @Override public boolean isCancelled() { return cancelled; }
        @Override public boolean isDone() { return cancelled; }
        @Override public Object get() { throw new UnsupportedOperationException(); }
        @Override public Object get(long timeout, TimeUnit unit) { throw new UnsupportedOperationException(); }
        @Override public long getDelay(TimeUnit unit) { return 0; }
        @Override public int compareTo(Delayed other) { return 0; }
    }
}
