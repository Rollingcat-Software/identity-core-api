package com.fivucsas.identity.repository;

import java.util.UUID;

/**
 * Targeted refresh after the native single-statement writes of
 * {@link LoginFactorAttemptRepository}. A native upsert bypasses the JPA
 * persistence context, so an entity already loaded (for example by the
 * factor-lock gate) would otherwise stay stale and report an old attempt count
 * or a zero remaining lock. Refreshing just this row avoids clearing the whole
 * persistence context (which would detach the step's MFA session and user).
 */
public interface LoginFactorAttemptRepositoryCustom {

    /** Reloads the (user, method) row into the persistence context if it is managed. */
    void refreshAttemptCounters(UUID userId, String authMethod);
}
