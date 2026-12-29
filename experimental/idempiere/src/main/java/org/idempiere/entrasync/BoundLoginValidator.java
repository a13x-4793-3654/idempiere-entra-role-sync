package org.idempiere.entrasync;

import java.time.Instant;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.Supplier;
import java.util.logging.Logger;

import javax.servlet.http.HttpSession;

import org.compiere.model.MClient;
import org.compiere.model.ModelValidationEngine;
import org.compiere.model.ModelValidator;
import org.compiere.model.PO;
import org.compiere.util.Env;

/**
 * Experimental login validation hook. It is not registered with iDempiere.
 * The supplied values must come from the current server-side session.
 */
public final class BoundLoginValidator implements ModelValidator {
    private static final String DENIED = "Managed login denied";
    private static final Logger LOG = Logger.getLogger(BoundLoginValidator.class.getName());
    private final Supplier<HttpSession> session;
    private final Function<EntraLoginCoordinator.Principal, AdministrativeAccessGate> gate;

    public BoundLoginValidator(Supplier<HttpSession> session,
            Function<EntraLoginCoordinator.Principal, AdministrativeAccessGate> gate) {
        this.session = Objects.requireNonNull(session, "session");
        this.gate = Objects.requireNonNull(gate, "gate");
    }

    @Override
    public String login(int orgId, int roleId, int userId) {
        try {
            HttpSession current = session.get();
            var authenticated = current == null ? null : VerifiedWebIdentity.get(current);
            if (authenticated == null || authenticated.identity().userId() != userId
                    || !authenticated.tokenExpiresAt().isAfter(Instant.now())) {
                return DENIED;
            }
            int clientId = Env.getAD_Client_ID(Env.getCtx());
            var authorization = gate.apply(authenticated);
            if (authorization == null || authorization.refresh(authenticated.identity(), roleId, clientId)
                    != AdministrativeAccessGate.Decision.ALLOW) {
                return DENIED;
            }
            return null;
        } catch (RuntimeException failure) {
            LOG.warning("Managed login validation failed");
            return DENIED;
        }
    }

    @Override
    public void initialize(ModelValidationEngine engine, MClient client) {
    }

    @Override
    public int getAD_Client_ID() {
        return 0;
    }

    @Override
    public String modelChange(PO po, int type) {
        return null;
    }

    @Override
    public String docValidate(PO po, int timing) {
        return null;
    }
}
