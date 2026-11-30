package com.fivucsas.identity.repository;

import com.fivucsas.identity.entity.LoginFactorAttempt;
import com.fivucsas.identity.entity.LoginFactorAttemptId;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.UUID;

/**
 * Repository for the per-(user, auth method) strike counters (defect K3).
 */
@Repository
public interface LoginFactorAttemptRepository extends JpaRepository<LoginFactorAttempt, LoginFactorAttemptId> {

    /** Clears every factor's strikes for a user — only on a fully completed MFA flow. */
    @Modifying
    @Query("DELETE FROM LoginFactorAttempt a WHERE a.id.userId = :userId")
    int deleteAllForUser(@Param("userId") UUID userId);
}
