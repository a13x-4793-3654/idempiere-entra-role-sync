package org.idempiere.entrasync;

import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.adempiere.util.ServerContext;
import org.compiere.model.MRole;
import org.compiere.util.DB;
import org.compiere.util.Env;
import org.osgi.framework.BundleActivator;
import org.osgi.framework.BundleContext;

/** Runs only in the disposable target-build sample environment. */
public final class ManagedRoleSynchronizerLab implements BundleActivator {
    private static final UUID TENANT = UUID.fromString("00000000-0000-0000-0000-000000000001");
    private static final UUID USER = UUID.fromString("00000000-0000-0000-0000-000000000002");
    private static final UUID OTHER_USER = UUID.fromString("00000000-0000-0000-0000-000000000003");
    private static final UUID SYSTEM_GROUP = UUID.fromString("00000000-0000-0000-0000-000000000004");
    private static final UUID CLIENT_GROUP = UUID.fromString("00000000-0000-0000-0000-000000000005");

    @Override
    public void start(BundleContext ignored) {
        Thread runner = new Thread(() -> {
            try {
                Thread.sleep(15000);
                runTests();
                System.out.println("MANAGED_ROLE_LAB_CONTEXT_FINAL_PASS");
            } catch (Throwable failure) {
                System.err.println("MANAGED_ROLE_LAB_CONTEXT_FINAL_FAIL");
                failure.printStackTrace();
            }
        }, "managed-role-lab");
        runner.setDaemon(true);
        runner.start();
    }

    @Override
    public void stop(BundleContext ignored) {
    }

    private static void runTests() throws Exception {
        Properties ctx = Env.getCtx();
        Env.setContext(ctx, Env.AD_CLIENT_ID, 0);
        Env.setContext(ctx, Env.AD_ORG_ID, 0);
        Env.setContext(ctx, Env.AD_USER_ID, 100);
        Env.setContext(ctx, Env.AD_ROLE_ID, 0);
        if (MRole.getDefault() == null || !MRole.getDefault().isAccessAdvanced()) {
            throw new AssertionError("Fixture actor does not have the advanced role");
        }

        DB.executeUpdateEx("""
                INSERT INTO adempiere.x_entra_identity_binding
                    (tenant_id, object_id, ad_user_id, managed_client_id)
                VALUES ('00000000-0000-0000-0000-000000000001',
                        '00000000-0000-0000-0000-000000000002', 102, 11),
                       ('00000000-0000-0000-0000-000000000001',
                        '00000000-0000-0000-0000-000000000003', 103, 11)
                """, null);

        var first = new AdministrativeAccessGate.Identity(TENANT, USER, 102);
        var second = new AdministrativeAccessGate.Identity(TENANT, OTHER_USER, 103);
        var system = new ManagedRoleSynchronizer.ManagedRole(SYSTEM_GROUP, 0, 0);
        var client = new ManagedRoleSynchronizer.ManagedRole(CLIENT_GROUP, 102, 11);
        var both = new ManagedRoleSynchronizer(ctx, (identity, groups) -> groups, system, client, 11);
        var clientOnly = new ManagedRoleSynchronizer(ctx, (identity, groups) -> Set.of(CLIENT_GROUP),
                system, client, 11);
        var unavailable = new ManagedRoleSynchronizer(ctx, (identity, groups) -> {
            throw new IllegalStateException("simulated outage");
        }, system, client, 11);

        equal(ManagedRoleSynchronizer.Result.APPLIED, both.synchronize(first), "initial sync");
        equal(2, assignments(102, "Y"), "both roles granted");
        equal(2, ownership(102), "both grants tracked");
        Properties originalContext = ServerContext.getCurrentInstance();
        var isolated = new ManagedRoleSynchronizer(ctx, (identity, groups) -> {
            if (ServerContext.getCurrentInstance() == originalContext) {
                throw new AssertionError("Synchronization reused the caller's context");
            }
            Env.setContext(originalContext, Env.AD_USER_ID, 103);
            return groups;
        }, system, client, 11);
        try {
            equal(ManagedRoleSynchronizer.Result.APPLIED, isolated.synchronize(first), "isolated sync");
            if (ServerContext.getCurrentInstance() != originalContext) {
                throw new AssertionError("Synchronization did not restore the caller's context");
            }
            equal(2, assignments(102, "Y"), "caller context change did not alter synchronized roles");
        } finally {
            Env.setContext(ctx, Env.AD_USER_ID, 100);
        }
        Env.setContext(ctx, Env.AD_CLIENT_ID, "");
        try {
            both.synchronize(first);
            throw new AssertionError("A missing actor client must be rejected");
        } catch (SecurityException expected) {
            equal(2, assignments(102, "Y"), "missing actor client did not modify assignments");
        } finally {
            Env.setContext(ctx, Env.AD_CLIENT_ID, 0);
        }
        Env.setContext(ctx, Env.AD_ROLE_ID, "");
        try {
            both.synchronize(first);
            throw new AssertionError("A missing actor role must be rejected");
        } catch (SecurityException expected) {
            equal(2, assignments(102, "Y"), "missing actor role did not modify assignments");
        } finally {
            Env.setContext(ctx, Env.AD_ROLE_ID, 0);
        }
        equal(ManagedRoleSynchronizer.Result.APPLIED, clientOnly.synchronize(first), "group removal");
        equal(1, assignments(102, "Y"), "only one role remains active");
        equal(ManagedRoleSynchronizer.Result.MEMBERSHIP_UNAVAILABLE, unavailable.synchronize(first), "outage");
        equal(0, assignments(102, "Y"), "outage disables owned roles");
        both.synchronize(first);
        equal(2, assignments(102, "Y"), "owned roles can be restored");

        DB.executeUpdateEx("""
                UPDATE adempiere.x_entra_identity_binding SET is_active=false WHERE ad_user_id=102
                """, null);
        var noLookup = new ManagedRoleSynchronizer(ctx, (identity, groups) -> {
            throw new AssertionError("Inactive binding should not query membership");
        }, system, client, 11);
        noLookup.synchronize(first);
        equal(0, assignments(102, "Y"), "inactive binding disables owned roles");
        DB.executeUpdateEx("""
                UPDATE adempiere.x_entra_identity_binding SET is_active=true WHERE ad_user_id=102
                """, null);

        var interrupted = new ManagedRoleSynchronizer(ctx, (identity, groups) -> {
            throw new InterruptedException("simulated interrupt");
        }, system, client, 11);
        equal(ManagedRoleSynchronizer.Result.MEMBERSHIP_UNAVAILABLE, interrupted.synchronize(first),
                "interrupted membership check");
        if (!Thread.interrupted()) {
            throw new AssertionError("Interrupted status was not restored");
        }

        DB.executeUpdateEx("""
                INSERT INTO adempiere.ad_user_roles
                    (ad_user_id, ad_role_id, ad_client_id, ad_org_id, createdby, updatedby, ad_user_roles_uu)
                VALUES (103, 0, 0, 0, 100, 100, '00000000-0000-0000-0000-000000000009')
                """, null);
        concurrentSync(first, system, client);
        equal(100, Env.getAD_User_ID(ctx), "worker contexts do not change the parent actor");
        DB.executeUpdateEx("DELETE FROM adempiere.ad_user_roles WHERE ad_user_id=103 AND ad_role_id=0", null);
        equal(0, assignments(102, "Y"), "later synchronization wins");
        both.synchronize(first);

        var changedGroup = new ManagedRoleSynchronizer.ManagedRole(
                UUID.fromString("00000000-0000-0000-0000-000000000007"), 0, 0);
        var changedPolicy = new ManagedRoleSynchronizer(ctx, (identity, groups) -> groups,
                changedGroup, client, 11);
        try {
            changedPolicy.synchronize(first);
            throw new AssertionError("Changing ownership policy must fail");
        } catch (java.sql.SQLException expected) {
            equal(2, assignments(102, "Y"), "policy conflict did not modify assignments");
        }

        var changedContext = new ManagedRoleSynchronizer(ctx, (identity, groups) -> {
            Env.setContext(ctx, Env.AD_USER_ID, 103);
            return groups;
        }, system, client, 11);
        try {
            changedContext.synchronize(first);
            throw new AssertionError("A changed actor context must fail");
        } catch (SecurityException expected) {
            equal(2, assignments(102, "Y"), "context change did not modify assignments");
            if (ServerContext.getCurrentInstance() != originalContext) {
                throw new AssertionError("Failure did not restore the caller's context");
            }
        } finally {
            Env.setContext(ctx, Env.AD_USER_ID, 100);
        }

        var swappedContext = new ManagedRoleSynchronizer(ctx, (identity, groups) -> {
            Properties replacement = new Properties();
            replacement.putAll(ServerContext.getCurrentInstance());
            ServerContext.setCurrentInstance(replacement);
            return groups;
        }, system, client, 11);
        try {
            swappedContext.synchronize(first);
            throw new AssertionError("A replaced actor context must fail");
        } catch (SecurityException expected) {
            equal(2, assignments(102, "Y"), "context replacement did not modify assignments");
            if (ServerContext.getCurrentInstance() != originalContext) {
                throw new AssertionError("Context replacement did not restore the caller's context");
            }
        }

        var changedOrganization = new ManagedRoleSynchronizer(ctx, (identity, groups) -> {
            Env.setContext(ctx, Env.AD_ORG_ID, 11);
            return groups;
        }, system, client, 11);
        try {
            changedOrganization.synchronize(first);
            throw new AssertionError("A changed organization must fail");
        } catch (SecurityException expected) {
            equal(2, assignments(102, "Y"), "organization change did not modify assignments");
        }

        DB.executeUpdateEx("""
                INSERT INTO adempiere.ad_user_roles
                    (ad_user_id, ad_role_id, ad_client_id, ad_org_id, createdby, updatedby, ad_user_roles_uu)
                VALUES (103, 102, 11, 0, 100, 100, '00000000-0000-0000-0000-000000000006')
                """, null);
        try {
            both.synchronize(second);
            throw new AssertionError("Unowned manual assignment must fail");
        } catch (java.sql.SQLException expected) {
            equal(1, assignments(103, "Y"), "manual assignment preserved");
            equal(0, ownership(103), "prior grant and marker rolled back");
        }

        Env.setContext(ctx, Env.AD_CLIENT_ID, 11);
        try {
            both.synchronize(first);
            throw new AssertionError("A non-system actor context must be rejected");
        } catch (SecurityException expected) {
            equal(2, assignments(102, "Y"), "non-system actor context did not modify assignments");
        }
        Env.setContext(ctx, Env.AD_USER_ID, 102);
        Env.setContext(ctx, Env.AD_ROLE_ID, 103);
        try {
            both.synchronize(first);
            throw new AssertionError("Non-advanced actor must be rejected");
        } catch (SecurityException expected) {
            equal(2, assignments(102, "Y"), "rejected actor did not modify assignments");
        }
        Env.setContext(ctx, Env.AD_CLIENT_ID, 0);
        Env.setContext(ctx, Env.AD_USER_ID, 103);
        Env.setContext(ctx, Env.AD_ROLE_ID, 0);
        try {
            both.synchronize(first);
            throw new AssertionError("An unassigned system role must be rejected");
        } catch (SecurityException expected) {
            equal(2, assignments(102, "Y"), "unassigned actor did not modify assignments");
        }
        DB.executeUpdateEx("""
                INSERT INTO adempiere.ad_user_roles
                    (ad_user_id, ad_role_id, ad_client_id, ad_org_id, createdby, updatedby, ad_user_roles_uu)
                VALUES (103, 0, 0, 0, 100, 100, '00000000-0000-0000-0000-000000000009')
                """, null);
        DB.executeUpdateEx("UPDATE adempiere.ad_client SET isactive='N' WHERE ad_client_id=11", null);
        try {
            both.synchronize(first);
            throw new AssertionError("An actor in an inactive home client must be rejected");
        } catch (SecurityException expected) {
            equal(2, assignments(102, "Y"), "inactive actor client did not modify assignments");
        } finally {
            DB.executeUpdateEx("UPDATE adempiere.ad_client SET isactive='Y' WHERE ad_client_id=11", null);
        }
    }

    private static void concurrentSync(AdministrativeAccessGate.Identity identity,
            ManagedRoleSynchronizer.ManagedRole system, ManagedRoleSynchronizer.ManagedRole client)
            throws Exception {
        CountDownLatch firstEntered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch secondStarted = new CountDownLatch(1);
        CountDownLatch secondEntered = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread first = worker(identity, system, client, (user, groups) -> {
            firstEntered.countDown();
            if (!release.await(10, TimeUnit.SECONDS)) {
                throw new IllegalStateException("Test did not release first lookup");
            }
            return groups;
        }, failure, 100, null);
        Thread second = worker(identity, system, client, (user, groups) -> {
            secondEntered.countDown();
            return Set.of();
        }, failure, 103, secondStarted);
        first.start();
        try {
            if (!firstEntered.await(5, TimeUnit.SECONDS)) {
                throw new AssertionError("First membership lookup did not start");
            }
            second.start();
            if (!secondStarted.await(3, TimeUnit.SECONDS)) {
                throw new AssertionError("Second synchronization did not start");
            }
            if (secondEntered.await(500, TimeUnit.MILLISECONDS)) {
                throw new AssertionError("Membership lookups for one binding were not serialized");
            }
        } finally {
            release.countDown();
            first.join(5000);
            if (second.getState() != Thread.State.NEW) {
                second.join(5000);
            }
        }
        if (first.isAlive() || second.isAlive() || failure.get() != null) {
            throw new AssertionError("Concurrent sync failed", failure.get());
        }
        if (secondEntered.getCount() != 0) {
            throw new AssertionError("Second membership lookup did not start");
        }
    }

    private static Thread worker(AdministrativeAccessGate.Identity identity,
            ManagedRoleSynchronizer.ManagedRole system, ManagedRoleSynchronizer.ManagedRole client,
            AdministrativeAccessGate.MembershipSource membership, AtomicReference<Throwable> failure,
            int actor, CountDownLatch started) {
        return new Thread(() -> {
            ServerContext.setCurrentInstance(new Properties());
            try {
                Properties ctx = Env.getCtx();
                Env.setContext(ctx, Env.AD_CLIENT_ID, 0);
                Env.setContext(ctx, Env.AD_ORG_ID, 0);
                Env.setContext(ctx, Env.AD_USER_ID, actor);
                Env.setContext(ctx, Env.AD_ROLE_ID, 0);
                if (started != null) {
                    started.countDown();
                }
                new ManagedRoleSynchronizer(ctx, membership, system, client, 11).synchronize(identity);
            } catch (Throwable problem) {
                failure.compareAndSet(null, problem);
            } finally {
                ServerContext.dispose();
            }
        }, "managed-role-lab-worker");
    }

    private static int assignments(int userId, String active) {
        return DB.getSQLValueEx(null, """
                SELECT count(*) FROM adempiere.ad_user_roles
                 WHERE ad_user_id=? AND ad_role_id IN (0,102) AND isactive=?
                """, userId, active);
    }

    private static int ownership(int userId) {
        return DB.getSQLValueEx(null, """
                SELECT count(*) FROM adempiere.x_entra_managed_role_ownership WHERE ad_user_id=?
                """, userId);
    }

    private static void equal(Object expected, Object actual, String message) {
        if (!expected.equals(actual)) {
            throw new AssertionError(message + ": expected " + expected + ", got " + actual);
        }
    }
}
