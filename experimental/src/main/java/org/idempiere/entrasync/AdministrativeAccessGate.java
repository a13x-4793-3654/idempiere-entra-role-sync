package org.idempiere.entrasync;

import java.time.Duration;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.function.LongSupplier;

/**
 * Experimental policy only. The caller must enforce every privileged operation
 * and supply authenticated identities and authoritative membership results.
 */
public final class AdministrativeAccessGate {
    public static final Duration MAX_MEMBERSHIP_AGE = Duration.ofMinutes(5);

    public record Identity(UUID tenantId, UUID objectId, int userId) {
        public Identity {
            requireId(tenantId, "tenantId");
            requireId(objectId, "objectId");
            if (userId <= 0) {
                throw new IllegalArgumentException("userId must be positive");
            }
        }
    }

    /**
     * The source must authenticate to the intended tenant, evaluate both groups
     * completely, and throw if it cannot establish an authoritative result.
     */
    @FunctionalInterface
    public interface MembershipSource {
        Set<UUID> check(Identity identity, Set<UUID> groupIds) throws Exception;
    }

    /**
     * Reads the current active binding, user and client from an authoritative
     * source using a fresh committed view and bounded timeouts. A failed or
     * incomplete lookup must throw rather than return true.
     */
    @FunctionalInterface
    public interface BindingSource {
        boolean isCurrent(Identity identity, int clientId) throws Exception;
    }

    /**
     * Reads the current role assignment from a fresh committed view, with
     * bounded timeouts. Failed or incomplete lookups must throw.
     */
    @FunctionalInterface
    public interface RoleAssignmentSource {
        boolean isAssigned(Identity identity, int managedClientId, int roleId, int roleClientId)
                throws Exception;
    }

    public enum Decision {
        ALLOW,
        NOT_A_MEMBER,
        INVALID_IDENTITY,
        UNMANAGED_ROLE,
        BINDING_INVALID,
        BINDING_UNAVAILABLE,
        ROLE_NOT_ASSIGNED,
        ROLE_ASSIGNMENT_UNAVAILABLE,
        MEMBERSHIP_UNAVAILABLE
    }

    private final Identity identity;
    private final UUID systemGroup;
    private final UUID clientGroup;
    private final int systemRole;
    private final int clientRole;
    private final int clientId;
    private final MembershipSource source;
    private final BindingSource bindingSource;
    private final RoleAssignmentSource roleAssignments;
    private final LongSupplier monotonicNanos;
    private final Set<UUID> groups;
    private Set<UUID> cachedMembership;
    private long checkedAt;

    public AdministrativeAccessGate(Identity identity, UUID systemGroup, UUID clientGroup,
            int systemRole, int clientRole, int clientId, MembershipSource source,
            BindingSource bindingSource, RoleAssignmentSource roleAssignments,
            LongSupplier monotonicNanos) {
        this.identity = Objects.requireNonNull(identity, "identity");
        this.systemGroup = requireId(systemGroup, "systemGroup");
        this.clientGroup = requireId(clientGroup, "clientGroup");
        this.source = Objects.requireNonNull(source, "source");
        this.bindingSource = Objects.requireNonNull(bindingSource, "bindingSource");
        this.roleAssignments = Objects.requireNonNull(roleAssignments, "roleAssignments");
        this.monotonicNanos = Objects.requireNonNull(monotonicNanos, "monotonicNanos");
        if (systemGroup.equals(clientGroup) || systemRole < 0 || clientRole <= 0
                || systemRole == clientRole || clientId <= 0) {
            throw new IllegalArgumentException("Distinct groups and roles and a positive client are required");
        }
        this.systemRole = systemRole;
        this.clientRole = clientRole;
        this.clientId = clientId;
        this.groups = Set.of(systemGroup, clientGroup);
    }

    /**
     * Checks one managed role for the bound user and role's expected client.
     * UNMANAGED_ROLE is not permission to access an unmanaged role.
     */
    public synchronized Decision authorize(Identity presented, int requestedRole, int requestedClient) {
        return authorize(presented, requestedRole, requestedClient, false);
    }

    /**
     * Rechecks membership even when the cache is fresh, after validating the
     * identity, binding and requested role. The caller must schedule and
     * enforce the result.
     */
    public synchronized Decision refresh(Identity presented, int requestedRole, int requestedClient) {
        return authorize(presented, requestedRole, requestedClient, true);
    }

    private Decision authorize(Identity presented, int requestedRole, int requestedClient,
            boolean forceRefresh) {
        if (!identity.equals(presented)) {
            return Decision.INVALID_IDENTITY;
        }
        UUID requiredGroup;
        if (requestedRole == systemRole && requestedClient == 0) {
            requiredGroup = systemGroup;
        } else if (requestedRole == clientRole && requestedClient == clientId) {
            requiredGroup = clientGroup;
        } else {
            return Decision.UNMANAGED_ROLE;
        }

        Decision bindingDecision = checkBinding();
        if (bindingDecision != null) {
            return bindingDecision;
        }
        Decision roleDecision = checkRoleAssignment(requestedRole, requestedClient);
        if (roleDecision != null) {
            return roleDecision;
        }
        long now = monotonicNanos.getAsLong();
        if (forceRefresh || cachedMembership == null || !fresh(now, checkedAt)) {
            cachedMembership = null;
            Set<UUID> result;
            try {
                Set<UUID> response = source.check(identity, groups);
                if (response == null) {
                    return Decision.MEMBERSHIP_UNAVAILABLE;
                }
                result = Set.copyOf(response);
                if (!groups.containsAll(result)) {
                    return Decision.MEMBERSHIP_UNAVAILABLE;
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return Decision.MEMBERSHIP_UNAVAILABLE;
            } catch (Exception e) {
                return Decision.MEMBERSHIP_UNAVAILABLE;
            }
            if (!fresh(monotonicNanos.getAsLong(), now)) {
                return Decision.MEMBERSHIP_UNAVAILABLE;
            }
            checkedAt = now;
            cachedMembership = result;
        }
        bindingDecision = checkBinding();
        if (bindingDecision != null) {
            return bindingDecision;
        }
        roleDecision = checkRoleAssignment(requestedRole, requestedClient);
        if (roleDecision != null) {
            return roleDecision;
        }
        if (!fresh(monotonicNanos.getAsLong(), checkedAt)) {
            cachedMembership = null;
            return Decision.MEMBERSHIP_UNAVAILABLE;
        }
        return cachedMembership.contains(requiredGroup) ? Decision.ALLOW : Decision.NOT_A_MEMBER;
    }

    private Decision checkRoleAssignment(int roleId, int roleClientId) {
        try {
            if (roleAssignments.isAssigned(identity, clientId, roleId, roleClientId)) {
                return null;
            }
            cachedMembership = null;
            return Decision.ROLE_NOT_ASSIGNED;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            cachedMembership = null;
            return Decision.ROLE_ASSIGNMENT_UNAVAILABLE;
        } catch (Exception e) {
            cachedMembership = null;
            return Decision.ROLE_ASSIGNMENT_UNAVAILABLE;
        }
    }

    private Decision checkBinding() {
        try {
            if (bindingSource.isCurrent(identity, clientId)) {
                return null;
            }
            cachedMembership = null;
            return Decision.BINDING_INVALID;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            cachedMembership = null;
            return Decision.BINDING_UNAVAILABLE;
        } catch (Exception e) {
            cachedMembership = null;
            return Decision.BINDING_UNAVAILABLE;
        }
    }

    private static boolean fresh(long now, long start) {
        long elapsed = now - start;
        return elapsed >= 0 && elapsed < MAX_MEMBERSHIP_AGE.toNanos();
    }

    private static UUID requireId(UUID id, String name) {
        Objects.requireNonNull(id, name);
        if (id.getMostSignificantBits() == 0 && id.getLeastSignificantBits() == 0) {
            throw new IllegalArgumentException(name + " must not be nil");
        }
        return id;
    }
}
