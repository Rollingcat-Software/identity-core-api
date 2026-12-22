package com.fivucsas.identity.application.service;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.port.output.BiometricDeletionOutboxPort;
import com.fivucsas.identity.application.service.transaction.TransactionRunner;
import com.fivucsas.identity.repository.UserRepository;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import net.javacrumbs.shedlock.spring.annotation.SchedulerLock;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.NestedExceptionUtils;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Scheduled job that permanently deletes users soft-deleted more than 30 days ago
 * (GDPR Art. 17 / KVKK right-to-erasure).
 *
 * <p>Runs daily at 03:30 server time when {@code app.purge.softDelete.enabled=true}.
 * Default is false so the job is idle until an operator flips the flag after
 * validating behaviour via {@code DELETE /api/v1/admin/purge/dry-run}.</p>
 *
 * <p>Cascade strategy:
 * <ul>
 *   <li>Most user-related tables declare {@code ON DELETE CASCADE}, so their rows go with
 *       the account.</li>
 *   <li>Some references have no delete rule (invitations, role grants, auth and verification
 *       sessions, ...). An account that one of them still points at cannot be deleted; it is
 *       reported and tried again on the next run. {@code SoftDeletePurgeIT} holds the full,
 *       checked list of what the schema does with each reference.</li>
 *   <li>Biometric templates (face/voice) live in biometric-processor, outside this DB:
 *       a FACE + VOICE order is written to {@code biometric_deletion_outbox} (V87, no FK so
 *       it survives the purge) and drained by {@code BiometricDeletionOutboxWorker}.</li>
 *   <li>{@code audit_logs} has no foreign key to {@code users} since it was partitioned
 *       (V40): audit history stays, including the id of the purged account.</li>
 * </ul>
 *
 * <p>Safety:
 * <ul>
 *   <li>Feature-flagged ({@code app.purge.softDelete.enabled}, default false).</li>
 *   <li>One transaction per account: the template deletion order, the deletion and the
 *       {@code USER_HARD_PURGED} audit entry are committed together or not at all, and an
 *       account that fails never affects another one.</li>
 *   <li>Whether an account may be purged is checked again, under a row lock, in the
 *       transaction that deletes it; an account restored in the meantime is left alone.</li>
 * </ul>
 */
@Service
@RequiredArgsConstructor
@Slf4j
public class SoftDeletePurgeJob {

    /** 30-day retention window before a soft-deleted user is permanently purged. */
    public static final Duration RETENTION_WINDOW = Duration.ofDays(30);

    /** Most ids a dry run lists, so a large backlog cannot exhaust the caller's memory. */
    private static final int DRY_RUN_LIMIT = 1000;

    private final UserRepository userRepository;
    private final AuditLogPort auditLogPort;
    private final BiometricDeletionOutboxPort biometricDeletionOutbox;
    private final TransactionRunner transactions;

    @PersistenceContext
    private EntityManager entityManager;

    @Value("${app.purge.softDelete.enabled:false}")
    private boolean enabled;

    /**
     * Daily scheduled purge at 03:30 server time.
     * Skips entirely if the feature flag is false.
     */
    @Scheduled(cron = "0 30 3 * * *")
    @SchedulerLock(
            name = "SoftDeletePurgeJob_runScheduled",
            // Hold the lock at most 25 minutes so a stuck instance can't block
            // the next day's run. Hold it at least 1 minute so the lock outlasts
            // a JVM restart that completed the work but couldn't release.
            lockAtMostFor = "PT25M",
            lockAtLeastFor = "PT1M"
    )
    public void runScheduled() {
        if (!enabled) {
            log.debug("Soft-delete purge job skipped — app.purge.softDelete.enabled=false");
            return;
        }
        PurgeResult result = purge();
        log.info("Soft-delete purge complete: purged={}, skipped={}, failed={}, cutoff={}",
                result.purged(), result.skipped(), result.failed(), result.cutoff());
    }

    /**
     * Executes the purge synchronously and returns the result. Callable from admin
     * endpoints or the scheduler. Honours the feature flag — a disabled flag yields
     * a zero-purge {@code PurgeResult} (matches dry-run semantics when disabled).
     */
    public PurgeResult purge() {
        if (!enabled) {
            log.warn("purge() invoked with feature flag disabled — returning 0");
            return new PurgeResult(Instant.now().minus(RETENTION_WINDOW), List.of(), 0, 0);
        }
        Instant cutoff = Instant.now().minus(RETENTION_WINDOW);
        List<UUID> purged = new ArrayList<>();
        int skipped = 0;
        int failed = 0;
        // The ids are read once, so every account is tried exactly once per run and accounts
        // that cannot be purged never keep the later ones from their turn.
        for (UUID userId : userRepository.findPurgeCandidateIds(cutoff, Pageable.unpaged())) {
            try {
                if (transactions.inNewTransaction(effects -> purgeAccount(userId, cutoff))) {
                    purged.add(userId);
                    log.info("Purged account {}", userId);
                } else {
                    skipped++;
                    log.warn("Account {} not purged: it was restored or purged since the run started, is being "
                            + "changed right now, or is marked deleted while its status is ACTIVE", userId);
                }
            } catch (RuntimeException e) {
                failed++;
                log.error("Account {} not purged, nothing of it was changed; the next run tries again: {}",
                        userId, reason(e));
                log.debug("Purge failure of account {}", userId, e);
            }
        }
        return new PurgeResult(cutoff, purged, skipped, failed);
    }

    /**
     * Lists users that are due for {@link #purge()} at the current instant.
     * Does not modify any rows and ignores the feature flag — useful for dry-run
     * verification before operators enable the job in production.
     */
    @Transactional(readOnly = true)
    public DryRunResult dryRun() {
        Instant cutoff = Instant.now().minus(RETENTION_WINDOW);
        return new DryRunResult(cutoff, userRepository.countPurgeCandidates(cutoff),
                userRepository.findPurgeCandidateIds(cutoff, PageRequest.of(0, DRY_RUN_LIMIT)));
    }

    /**
     * Purges one account in the transaction that {@link #purge()} opened for it.
     *
     * @return false when the account may not be purged (any more); nothing was written then
     */
    private boolean purgeAccount(UUID userId, Instant cutoff) {
        Optional<UserRepository.PurgeSnapshot> account = userRepository.lockForPurge(userId, cutoff);
        if (account.isEmpty()) {
            return false;
        }
        for (BiometricDeletionOutboxPort.Method method : BiometricDeletionOutboxPort.Method.values()) {
            biometricDeletionOutbox.enqueueFinal(userId, method);
        }
        // Lets this transaction, and only this one, pass the V53 trigger. SET takes no bind
        // parameters, so the statement is a literal; no input ever flows into it.
        entityManager.createNativeQuery("SET LOCAL app.allow_hard_delete = 'on'").executeUpdate();
        if (userRepository.hardDeleteIfPurgeable(userId, cutoff) != 1) {
            throw new IllegalStateException("the locked account was not deleted");
        }
        auditLogPort.logUserHardPurged(userId.toString(), String.format("userId=%s, email=%s, deletedAt=%s",
                userId, account.get().getEmail(), account.get().getDeletedAt()));
        return true;
    }

    /** The database's own words (they name the blocking table) on one log line. */
    private static String reason(RuntimeException e) {
        return String.valueOf(NestedExceptionUtils.getMostSpecificCause(e).getMessage()).replaceAll("\\s+", " ");
    }

    public boolean isEnabled() {
        return enabled;
    }

    /**
     * Result of a completed purge run.
     *
     * @param purgedIds accounts that are gone
     * @param skipped   candidates that may not be purged (any more)
     * @param failed    candidates whose deletion was rolled back
     */
    public record PurgeResult(Instant cutoff, List<UUID> purgedIds, int skipped, int failed) {
        public int purged() {
            return purgedIds.size();
        }
    }

    /** Result of a dry-run inspection (no rows modified). */
    public record DryRunResult(Instant cutoff, long candidateCount, List<UUID> candidateIds) {}
}
