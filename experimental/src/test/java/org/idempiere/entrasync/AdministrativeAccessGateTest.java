package org.idempiere.entrasync;

import java.time.Duration;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import org.idempiere.entrasync.AdministrativeAccessGate.Decision;
import org.idempiere.entrasync.AdministrativeAccessGate.Identity;

public final class AdministrativeAccessGateTest {
    private static final UUID TENANT = UUID.fromString("00000000-0000-0000-0000-000000000001");
    private static final UUID USER = UUID.fromString("00000000-0000-0000-0000-000000000002");
    private static final UUID SYSTEM_GROUP = UUID.fromString("00000000-0000-0000-0000-000000000003");
    private static final UUID CLIENT_GROUP = UUID.fromString("00000000-0000-0000-0000-000000000004");
    private static final UUID OTHER_GROUP = UUID.fromString("00000000-0000-0000-0000-000000000005");
    private static final Identity IDENTITY = new Identity(TENANT, USER, 10);
    private static final int SYSTEM_ROLE = 20;
    private static final int CLIENT_ROLE = 30;
    private static final int CLIENT = 40;
    private static final long FIVE_MINUTES = Duration.ofMinutes(5).toNanos();

    public static void main(String[] args) throws Exception {
        rejectsAmbiguousConfiguration();
        groupsAndClientsAreIndependent();
        rechecksActiveAccessAndFailsClosed();
        forcedRefreshDiscardsCachedMembership();
        rejectsChangedOrUnavailableBinding();
        rejectsChangedOrUnavailableRole();
        rejectsInvalidOrSlowResults();
        concurrentChecksShareOneResult();
        System.out.println("AdministrativeAccessGate: all tests passed");
    }

    private static void rejectsChangedOrUnavailableRole() {
        AtomicInteger membershipChecks = new AtomicInteger();
        AtomicReference<Boolean> assigned = new AtomicReference<>(true);
        var gate = new AdministrativeAccessGate(IDENTITY, SYSTEM_GROUP, CLIENT_GROUP,
                SYSTEM_ROLE, CLIENT_ROLE, CLIENT, (identity, groups) -> {
                    membershipChecks.incrementAndGet();
                    return Set.of(SYSTEM_GROUP);
                }, (identity, client) -> true, (identity, managed, role, client) -> {
                    if (assigned.get() == null) {
                        throw new IllegalStateException("simulated role lookup outage");
                    }
                    return assigned.get();
                }, () -> 0);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        assigned.set(false);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ROLE_NOT_ASSIGNED);
        assigned.set(true);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        equal(membershipChecks.get(), 2);
        assigned.set(null);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ROLE_ASSIGNMENT_UNAVAILABLE);
        assigned.set(true);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        equal(membershipChecks.get(), 3);

        AtomicInteger reads = new AtomicInteger();
        var revokedDuringCheck = new AdministrativeAccessGate(IDENTITY, SYSTEM_GROUP, CLIENT_GROUP,
                SYSTEM_ROLE, CLIENT_ROLE, CLIENT, (identity, groups) -> Set.of(SYSTEM_GROUP),
                (identity, client) -> true,
                (identity, managed, role, client) -> reads.incrementAndGet() == 1, () -> 0);
        equal(revokedDuringCheck.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ROLE_NOT_ASSIGNED);

        var interrupted = new AdministrativeAccessGate(IDENTITY, SYSTEM_GROUP, CLIENT_GROUP,
                SYSTEM_ROLE, CLIENT_ROLE, CLIENT, (identity, groups) -> Set.of(SYSTEM_GROUP),
                (identity, client) -> true,
                (identity, managed, role, client) -> { throw new InterruptedException(); }, () -> 0);
        try {
            equal(interrupted.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ROLE_ASSIGNMENT_UNAVAILABLE);
            equal(Thread.currentThread().isInterrupted(), true);
        } finally {
            Thread.interrupted();
        }
    }

    private static void rejectsChangedOrUnavailableBinding() {
        AtomicInteger membershipChecks = new AtomicInteger();
        AtomicReference<Boolean> active = new AtomicReference<>(true);
        var gate = new AdministrativeAccessGate(IDENTITY, SYSTEM_GROUP, CLIENT_GROUP,
                SYSTEM_ROLE, CLIENT_ROLE, CLIENT, (identity, groups) -> {
                    membershipChecks.incrementAndGet();
                    return Set.of(SYSTEM_GROUP);
                }, (identity, client) -> {
                    if (active.get() == null) {
                        throw new IllegalStateException("simulated binding outage");
                    }
                    return active.get();
                }, (identity, managed, role, client) -> true, () -> 0);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        active.set(false);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.BINDING_INVALID);
        active.set(true);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        equal(membershipChecks.get(), 2);
        active.set(null);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.BINDING_UNAVAILABLE);
        active.set(true);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        equal(membershipChecks.get(), 3);

        AtomicInteger reads = new AtomicInteger();
        var revokedDuringCheck = new AdministrativeAccessGate(IDENTITY, SYSTEM_GROUP, CLIENT_GROUP,
                SYSTEM_ROLE, CLIENT_ROLE, CLIENT, (identity, groups) -> Set.of(SYSTEM_GROUP),
                (identity, client) -> reads.incrementAndGet() == 1,
                (identity, managed, role, client) -> true, () -> 0);
        equal(revokedDuringCheck.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.BINDING_INVALID);

        AtomicLong clock = new AtomicLong();
        AtomicInteger slowReads = new AtomicInteger();
        var slowBinding = new AdministrativeAccessGate(IDENTITY, SYSTEM_GROUP, CLIENT_GROUP,
                SYSTEM_ROLE, CLIENT_ROLE, CLIENT, (identity, groups) -> Set.of(SYSTEM_GROUP),
                (identity, client) -> {
                    if (slowReads.incrementAndGet() == 2) {
                        clock.set(FIVE_MINUTES);
                    }
                    return true;
                }, (identity, managed, role, client) -> true, clock::get);
        equal(slowBinding.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.MEMBERSHIP_UNAVAILABLE);

        var interrupted = new AdministrativeAccessGate(IDENTITY, SYSTEM_GROUP, CLIENT_GROUP,
                SYSTEM_ROLE, CLIENT_ROLE, CLIENT, (identity, groups) -> Set.of(SYSTEM_GROUP),
                (identity, client) -> { throw new InterruptedException(); },
                (identity, managed, role, client) -> true, () -> 0);
        try {
            equal(interrupted.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.BINDING_UNAVAILABLE);
            equal(Thread.currentThread().isInterrupted(), true);
        } finally {
            Thread.interrupted();
        }
    }

    private static void rejectsAmbiguousConfiguration() {
        expectIllegal(() -> gate(SYSTEM_GROUP, SYSTEM_GROUP, SYSTEM_ROLE, CLIENT_ROLE, CLIENT,
                (identity, groups) -> Set.of(), () -> 0));
        expectIllegal(() -> gate(SYSTEM_GROUP, CLIENT_GROUP, SYSTEM_ROLE, SYSTEM_ROLE, CLIENT,
                (identity, groups) -> Set.of(), () -> 0));
        expectIllegal(() -> gate(SYSTEM_GROUP, CLIENT_GROUP, SYSTEM_ROLE, CLIENT_ROLE, 0,
                (identity, groups) -> Set.of(), () -> 0));
        expectIllegal(() -> new Identity(new UUID(0, 0), USER, 10));
        expectIllegal(() -> gate(new UUID(0, 0), CLIENT_GROUP, SYSTEM_ROLE, CLIENT_ROLE, CLIENT,
                (identity, groups) -> Set.of(), () -> 0));
        var standardSystemRole = gate(SYSTEM_GROUP, CLIENT_GROUP, 0, CLIENT_ROLE, CLIENT,
                (identity, groups) -> Set.of(SYSTEM_GROUP), () -> 0);
        equal(standardSystemRole.authorize(IDENTITY, 0, 0), Decision.ALLOW);
    }

    private static void groupsAndClientsAreIndependent() {
        AtomicLong clock = new AtomicLong();
        AtomicReference<Set<UUID>> membership = new AtomicReference<>(Set.of(SYSTEM_GROUP));
        AtomicInteger checks = new AtomicInteger();
        var gate = gate(SYSTEM_GROUP, CLIENT_GROUP, SYSTEM_ROLE, CLIENT_ROLE, CLIENT,
                (identity, groups) -> {
                    equal(groups, Set.of(SYSTEM_GROUP, CLIENT_GROUP));
                    checks.incrementAndGet();
                    return membership.get();
                }, clock::get);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        equal(gate.authorize(IDENTITY, CLIENT_ROLE, CLIENT), Decision.NOT_A_MEMBER);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, CLIENT), Decision.UNMANAGED_ROLE);
        equal(gate.authorize(IDENTITY, CLIENT_ROLE, 0), Decision.UNMANAGED_ROLE);
        equal(gate.authorize(new Identity(TENANT, UUID.randomUUID(), 10), SYSTEM_ROLE, 0),
                Decision.INVALID_IDENTITY);
        equal(gate.authorize(new Identity(UUID.randomUUID(), USER, 10), SYSTEM_ROLE, 0),
                Decision.INVALID_IDENTITY);
        equal(gate.authorize(new Identity(TENANT, USER, 11), SYSTEM_ROLE, 0),
                Decision.INVALID_IDENTITY);
        equal(checks.get(), 1);
        membership.set(Set.of(CLIENT_GROUP));
        clock.set(FIVE_MINUTES);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.NOT_A_MEMBER);
        equal(gate.authorize(IDENTITY, CLIENT_ROLE, CLIENT), Decision.ALLOW);
        membership.set(Set.of(SYSTEM_GROUP, CLIENT_GROUP));
        clock.addAndGet(FIVE_MINUTES);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        equal(gate.authorize(IDENTITY, CLIENT_ROLE, CLIENT), Decision.ALLOW);
        membership.set(Set.of());
        clock.addAndGet(FIVE_MINUTES);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.NOT_A_MEMBER);
        equal(gate.authorize(IDENTITY, CLIENT_ROLE, CLIENT), Decision.NOT_A_MEMBER);
    }

    private static void rechecksActiveAccessAndFailsClosed() {
        AtomicLong clock = new AtomicLong();
        AtomicInteger checks = new AtomicInteger();
        AtomicReference<Set<UUID>> membership = new AtomicReference<>(Set.of(SYSTEM_GROUP));
        var gate = gate(SYSTEM_GROUP, CLIENT_GROUP, SYSTEM_ROLE, CLIENT_ROLE, CLIENT,
                (identity, groups) -> {
                    checks.incrementAndGet();
                    Set<UUID> current = membership.get();
                    if (current == null) {
                        throw new IllegalStateException("simulated outage");
                    }
                    return current;
                }, clock::get);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        membership.set(Set.of());
        clock.set(FIVE_MINUTES - 1);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        equal(checks.get(), 1);
        clock.set(FIVE_MINUTES);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.NOT_A_MEMBER);
        membership.set(null);
        clock.addAndGet(FIVE_MINUTES);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.MEMBERSHIP_UNAVAILABLE);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.MEMBERSHIP_UNAVAILABLE);
        membership.set(Set.of(SYSTEM_GROUP));
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        clock.set(0);
        membership.set(Set.of());
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.NOT_A_MEMBER);
    }

    private static void forcedRefreshDiscardsCachedMembership() {
        AtomicLong clock = new AtomicLong();
        AtomicInteger checks = new AtomicInteger();
        AtomicReference<Set<UUID>> membership =
                new AtomicReference<>(Set.of(SYSTEM_GROUP, CLIENT_GROUP));
        var gate = gate(SYSTEM_GROUP, CLIENT_GROUP, SYSTEM_ROLE, CLIENT_ROLE, CLIENT,
                (identity, groups) -> {
                    checks.incrementAndGet();
                    Set<UUID> current = membership.get();
                    if (current == null) {
                        throw new IllegalStateException("simulated outage");
                    }
                    return current;
                }, clock::get);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        membership.set(Set.of(CLIENT_GROUP));
        clock.set(FIVE_MINUTES - 1);
        equal(gate.refresh(IDENTITY, SYSTEM_ROLE, 0), Decision.NOT_A_MEMBER);
        equal(gate.authorize(IDENTITY, CLIENT_ROLE, CLIENT), Decision.ALLOW);
        equal(checks.get(), 2);
        membership.set(null);
        equal(gate.refresh(IDENTITY, CLIENT_ROLE, CLIENT), Decision.MEMBERSHIP_UNAVAILABLE);
        equal(gate.authorize(IDENTITY, CLIENT_ROLE, CLIENT), Decision.MEMBERSHIP_UNAVAILABLE);
        membership.set(Set.of(CLIENT_GROUP));
        equal(gate.authorize(IDENTITY, CLIENT_ROLE, CLIENT), Decision.ALLOW);
        equal(checks.get(), 5);
    }

    private static void rejectsInvalidOrSlowResults() {
        AtomicLong clock = new AtomicLong();
        AtomicReference<Set<UUID>> membership = new AtomicReference<>(Set.of(OTHER_GROUP));
        var gate = gate(SYSTEM_GROUP, CLIENT_GROUP, SYSTEM_ROLE, CLIENT_ROLE, CLIENT,
                (identity, groups) -> membership.get(), clock::get);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.MEMBERSHIP_UNAVAILABLE);
        membership.set(null);
        equal(gate.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.MEMBERSHIP_UNAVAILABLE);
        var slow = gate(SYSTEM_GROUP, CLIENT_GROUP, SYSTEM_ROLE, CLIENT_ROLE, CLIENT,
                (identity, groups) -> {
                    clock.addAndGet(FIVE_MINUTES);
                    return Set.of(SYSTEM_GROUP);
                }, clock::get);
        equal(slow.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.MEMBERSHIP_UNAVAILABLE);
        var mutableMembership = new HashSet<>(Set.of(SYSTEM_GROUP));
        var defensive = gate(SYSTEM_GROUP, CLIENT_GROUP, SYSTEM_ROLE, CLIENT_ROLE, CLIENT,
                (identity, groups) -> mutableMembership, clock::get);
        equal(defensive.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        mutableMembership.clear();
        mutableMembership.add(CLIENT_GROUP);
        equal(defensive.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.ALLOW);
        equal(defensive.authorize(IDENTITY, CLIENT_ROLE, CLIENT), Decision.NOT_A_MEMBER);
        var interrupted = gate(SYSTEM_GROUP, CLIENT_GROUP, SYSTEM_ROLE, CLIENT_ROLE, CLIENT,
                (identity, groups) -> { throw new InterruptedException(); }, clock::get);
        try {
            equal(interrupted.authorize(IDENTITY, SYSTEM_ROLE, 0), Decision.MEMBERSHIP_UNAVAILABLE);
            equal(Thread.currentThread().isInterrupted(), true);
        } finally {
            Thread.interrupted();
        }
    }

    private static void concurrentChecksShareOneResult() throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger checks = new AtomicInteger();
        var gate = gate(SYSTEM_GROUP, CLIENT_GROUP, SYSTEM_ROLE, CLIENT_ROLE, CLIENT,
                (identity, groups) -> {
                    checks.incrementAndGet();
                    started.countDown();
                    if (!release.await(5, TimeUnit.SECONDS)) {
                        throw new IllegalStateException("test timed out");
                    }
                    return Set.of(CLIENT_GROUP);
                }, () -> 0);
        var executor = Executors.newFixedThreadPool(2);
        try {
            var first = executor.submit(() -> gate.authorize(IDENTITY, SYSTEM_ROLE, 0));
            if (!started.await(5, TimeUnit.SECONDS)) {
                throw new AssertionError("membership check did not start");
            }
            var second = executor.submit(() -> gate.authorize(IDENTITY, CLIENT_ROLE, CLIENT));
            release.countDown();
            equal(first.get(5, TimeUnit.SECONDS), Decision.NOT_A_MEMBER);
            equal(second.get(5, TimeUnit.SECONDS), Decision.ALLOW);
            equal(checks.get(), 1);
        } finally {
            release.countDown();
            executor.shutdownNow();
        }
    }

    private static AdministrativeAccessGate gate(UUID systemGroup, UUID clientGroup,
            int systemRole, int clientRole, int clientId,
            AdministrativeAccessGate.MembershipSource source,
            java.util.function.LongSupplier clock) {
        return new AdministrativeAccessGate(IDENTITY, systemGroup, clientGroup, systemRole,
                clientRole, clientId, source, (identity, client) -> true,
                (identity, managed, role, client) -> true, clock);
    }

    private static void equal(Object actual, Object expected) {
        if (!expected.equals(actual)) {
            throw new AssertionError("Expected " + expected + ", got " + actual);
        }
    }

    private static void expectIllegal(Runnable action) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Expected IllegalArgumentException");
    }
}
