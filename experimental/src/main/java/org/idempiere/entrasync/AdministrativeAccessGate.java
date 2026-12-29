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

    public enum Decision {
        ALLOW,
        NOT_A_MEMBER,
        INVALID_IDENTITY,
        UNMANAGED_ROLE,
        MEMBERSHIP_UNAVAILABLE
    }

    private final Identity identity;
    private final UUID systemGroup;
    private final UUID clientGroup;
    private final int systemRole;
    private final int clientRole;
    private final int clientId;
    private final MembershipSource source;
    private final LongSupplier monotonicNanos;
    private final Set<UUID> groups;
    private Set<UUID> cachedMembership;
    private long checkedAt;

    public AdministrativeAccessGate(Identity identity, UUID systemGroup, UUID clientGroup,
            int systemRole, int clientRole, int clientId, MembershipSource source,
            LongSupplier monotonicNanos) {
        this.identity = Objects.requireNonNull(identity, "identity");
        this.systemGroup = requireId(systemGroup, "systemGroup");
        this.clientGroup = requireId(clientGroup, "clientGroup");
        this.source = Objects.requireNonNull(source, "source");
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

        long now = monotonicNanos.getAsLong();
        if (cachedMembership == null || !fresh(now, checkedAt)) {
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
        return cachedMembership.contains(requiredGroup) ? Decision.ALLOW : Decision.NOT_A_MEMBER;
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
