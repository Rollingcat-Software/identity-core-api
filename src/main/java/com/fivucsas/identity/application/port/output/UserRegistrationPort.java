package com.fivucsas.identity.application.port.output;

import com.fivucsas.identity.domain.model.user.User;
import com.fivucsas.identity.entity.RefreshToken;

import java.util.UUID;

/**
 * Output port for creating a brand-new user aggregate.
 *
 * <p>Follows the {@code UserDomainRepository} pattern: application code works with
 * {@link User} (the pure domain model) only. The JPA {@code entity.User} is an
 * infrastructure detail — the adapter builds and persists it, then returns the
 * domain model plus the refresh token minted for the new session. This keeps
 * {@code application..} off {@code entity.User} (enforced by
 * {@code UserDomainBoundaryTest}).</p>
 */
public interface UserRegistrationPort {

    /**
     * Creates the user, persists it and mints its initial refresh token.
     */
    RegistrationOutcome register(NewUserRegistration registration);

    /**
     * Value-carrying input for a new registration (no persistence types).
     */
    record NewUserRegistration(
            String email,
            String passwordHash,
            String firstName,
            String lastName,
            UUID tenantId,
            String ipAddress,
            String userAgent) {
    }

    /**
     * Outcome of a registration: the persisted user as a pure domain model and
     * the refresh token minted for the new session.
     */
    record RegistrationOutcome(User user, RefreshToken refreshToken) {
    }
}