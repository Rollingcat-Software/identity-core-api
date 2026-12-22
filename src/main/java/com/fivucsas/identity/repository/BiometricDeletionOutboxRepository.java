package com.fivucsas.identity.repository;

import com.fivucsas.identity.entity.BiometricDeletionOutboxEntry;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Repository
public interface BiometricDeletionOutboxRepository extends JpaRepository<BiometricDeletionOutboxEntry, UUID> {

    /**
     * Idempotent enqueue. The tenant is read straight from {@code users} with a
     * native sub-select so it bypasses the Hibernate tenantFilter and the
     * soft-delete {@code @SQLRestriction} (the row may already be soft-deleted
     * in this transaction). Joins the caller's transaction when one is active.
     */
    @Modifying
    @Transactional
    @Query(value = "INSERT INTO biometric_deletion_outbox "
            + "(id, user_id, tenant_id, method, created_at, attempts) "
            + "VALUES (:id, :userId, (SELECT u.tenant_id FROM users u WHERE u.id = :userId), "
            + ":method, CURRENT_TIMESTAMP, 0) "
            + "ON CONFLICT (user_id, method) DO NOTHING",
            nativeQuery = true)
    int insertIfAbsent(@Param("id") UUID id,
                       @Param("userId") UUID userId,
                       @Param("method") String method);

    /**
     * Like {@link #insertIfAbsent}, but an order that is already there starts again from now,
     * whether it was completed, is waiting or gave up.
     */
    @Modifying
    @Transactional
    @Query(value = "INSERT INTO biometric_deletion_outbox "
            + "(id, user_id, tenant_id, method, created_at, attempts) "
            + "VALUES (:id, :userId, (SELECT u.tenant_id FROM users u WHERE u.id = :userId), "
            + ":method, CURRENT_TIMESTAMP, 0) "
            + "ON CONFLICT (user_id, method) DO UPDATE SET created_at = CURRENT_TIMESTAMP, attempts = 0, "
            + "last_error = NULL, next_attempt_at = NULL, completed_at = NULL",
            nativeQuery = true)
    int insertOrRestart(@Param("id") UUID id,
                        @Param("userId") UUID userId,
                        @Param("method") String method);

    /**
     * Due orders. An order waits while a live user has the same method enrolled again since the
     * order was written (see {@code BiometricDeletionOutboxPort#findDue}), or is in the middle of
     * enrolling it; an enrollment left unfinished holds the order back for an hour at most, a
     * deleted account never. Native, so that no Hibernate tenant filter or soft-delete
     * restriction can hide the enrollment that has to be respected.
     */
    @Query(value = "SELECT o.* FROM biometric_deletion_outbox o "
            + "WHERE o.completed_at IS NULL AND o.attempts < :maxAttempts "
            + "AND (o.next_attempt_at IS NULL OR o.next_attempt_at <= :now) "
            + "AND NOT EXISTS (SELECT 1 FROM user_enrollments e JOIN users u ON u.id = e.user_id "
            + "    WHERE e.user_id = o.user_id AND e.auth_method_type = o.method AND u.deleted_at IS NULL "
            + "    AND ((e.status = 'ENROLLED' AND e.enrolled_at > o.created_at) "
            + "      OR (e.status = 'PENDING' AND e.updated_at > o.created_at "
            + "        AND e.updated_at > CAST(:now AS timestamptz) - INTERVAL '1 hour'))) "
            + "ORDER BY o.created_at ASC",
            nativeQuery = true)
    List<BiometricDeletionOutboxEntry> findDue(@Param("now") Instant now,
                                               @Param("maxAttempts") int maxAttempts,
                                               Pageable pageable);

    @Modifying
    @Transactional
    @Query("UPDATE BiometricDeletionOutboxEntry e SET e.completedAt = :completedAt, "
            + "e.attempts = e.attempts + 1, e.lastError = NULL, e.nextAttemptAt = NULL "
            + "WHERE e.id = :id AND e.completedAt IS NULL")
    int markCompleted(@Param("id") UUID id, @Param("completedAt") Instant completedAt);

    @Modifying
    @Transactional
    @Query("UPDATE BiometricDeletionOutboxEntry e SET e.attempts = e.attempts + 1, "
            + "e.lastError = :lastError, e.nextAttemptAt = :nextAttemptAt "
            + "WHERE e.id = :id AND e.completedAt IS NULL")
    int markFailed(@Param("id") UUID id,
                   @Param("lastError") String lastError,
                   @Param("nextAttemptAt") Instant nextAttemptAt);
}
