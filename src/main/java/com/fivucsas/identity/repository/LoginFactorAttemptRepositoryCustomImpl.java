package com.fivucsas.identity.repository;

import com.fivucsas.identity.entity.LoginFactorAttempt;
import com.fivucsas.identity.entity.LoginFactorAttemptId;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.stereotype.Repository;

import java.util.UUID;

/** EntityManager-backed implementation of {@link LoginFactorAttemptRepositoryCustom}. */
@Repository
public class LoginFactorAttemptRepositoryCustomImpl implements LoginFactorAttemptRepositoryCustom {

    @PersistenceContext
    private EntityManager entityManager;

    @Override
    public void refreshAttemptCounters(UUID userId, String authMethod) {
        LoginFactorAttempt attempt = entityManager.find(LoginFactorAttempt.class,
                LoginFactorAttemptId.of(userId, authMethod));
        if (attempt != null) {
            entityManager.refresh(attempt);
        }
    }
}
