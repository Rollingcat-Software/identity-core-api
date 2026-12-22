package com.fivucsas.identity.application.service;

import com.fivucsas.identity.application.port.output.AuditLogPort;
import com.fivucsas.identity.application.port.output.BiometricDeletionOutboxPort;
import com.fivucsas.identity.application.port.output.BiometricDeletionOutboxPort.Method;
import com.fivucsas.identity.application.service.transaction.TransactionRunner;
import com.fivucsas.identity.repository.UserRepository;
import com.fivucsas.identity.repository.UserRepository.PurgeSnapshot;
import jakarta.persistence.EntityManager;
import jakarta.persistence.Query;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Pageable;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.SimpleTransactionStatus;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The flow of {@link SoftDeletePurgeJob}: the feature flag, one transaction per account, what
 * is counted, and the dry run. What the database does is proven by {@code SoftDeletePurgeIT}.
 */
@ExtendWith(MockitoExtension.class)
@DisplayName("SoftDeletePurgeJob Tests (GDPR Art. 17)")
class SoftDeletePurgeJobTest {

    private static final Instant DELETED_AT = Instant.parse("2026-01-02T03:04:05Z");

    @Mock private UserRepository userRepository;
    @Mock private AuditLogPort auditLogPort;
    @Mock private BiometricDeletionOutboxPort biometricDeletionOutbox;
    @Mock private PlatformTransactionManager transactionManager;
    @Mock private EntityManager entityManager;
    @Mock private Query query;

    private SoftDeletePurgeJob job;

    @BeforeEach
    void setUp() {
        job = new SoftDeletePurgeJob(userRepository, auditLogPort, biometricDeletionOutbox,
                new TransactionRunner(transactionManager));
        ReflectionTestUtils.setField(job, "entityManager", entityManager);
        ReflectionTestUtils.setField(job, "enabled", true);
        lenient().when(entityManager.createNativeQuery(anyString())).thenReturn(query);
        lenient().when(transactionManager.getTransaction(any())).thenAnswer(i -> new SimpleTransactionStatus());
    }

    @Test
    @DisplayName("the flag is off: neither purge() nor the schedule looks at a single account")
    void purge_WhenDisabled_ShouldDoNothing() {
        ReflectionTestUtils.setField(job, "enabled", false);

        SoftDeletePurgeJob.PurgeResult result = job.purge();
        job.runScheduled();

        assertThat(result.purged()).isZero();
        verifyNoInteractions(userRepository, auditLogPort, biometricDeletionOutbox, transactionManager);
    }

    @Test
    @DisplayName("order, deletion and audit entry of an account happen in this order in its own transaction")
    void purge_WhenAnAccountIsDue_ShouldDeleteItAndAuditItInOneTransaction() {
        UUID account = candidates(1).get(0);

        SoftDeletePurgeJob.PurgeResult result = job.purge();

        assertThat(result.purgedIds()).containsExactly(account);
        var inOrder = inOrder(transactionManager, userRepository, biometricDeletionOutbox, entityManager, auditLogPort);
        inOrder.verify(transactionManager).getTransaction(argThat(d ->
                d.getPropagationBehavior() == TransactionDefinition.PROPAGATION_REQUIRES_NEW));
        inOrder.verify(userRepository).lockForPurge(eq(account), any());
        inOrder.verify(biometricDeletionOutbox).enqueueFinal(account, Method.FACE);
        inOrder.verify(biometricDeletionOutbox).enqueueFinal(account, Method.VOICE);
        inOrder.verify(entityManager).createNativeQuery("SET LOCAL app.allow_hard_delete = 'on'");
        inOrder.verify(userRepository).hardDeleteIfPurgeable(eq(account), any());
        inOrder.verify(auditLogPort).logUserHardPurged(eq(account.toString()),
                eq("userId=" + account + ", email=gone@example.test, deletedAt=" + DELETED_AT));
        inOrder.verify(transactionManager).commit(any());
    }

    @Test
    @DisplayName("the waiting time is 30 days, in the query, the lock and the deletion")
    void purge_WhenItRuns_ShouldUseOneCutoffThirtyDaysAgo() {
        UUID account = candidates(1).get(0);

        Instant cutoff = job.purge().cutoff();

        assertThat(cutoff).isCloseTo(Instant.now().minus(Duration.ofDays(30)), within(1, ChronoUnit.MINUTES));
        verify(userRepository).findPurgeCandidateIds(eq(cutoff), any(Pageable.class));
        verify(userRepository).lockForPurge(account, cutoff);
        verify(userRepository).hardDeleteIfPurgeable(account, cutoff);
    }

    @Test
    @DisplayName("more failing accounts than an old batch held do not keep the later ones from their turn")
    void purge_WhenManyAccountsFail_ShouldRollBackEachAndPurgeTheRest() {
        List<UUID> accounts = candidates(152);
        List<UUID> failing = accounts.subList(0, 150);
        when(userRepository.hardDeleteIfPurgeable(argThat(failing::contains), any()))
                .thenThrow(new DataIntegrityViolationException("still referenced"));

        SoftDeletePurgeJob.PurgeResult result = job.purge();

        assertThat(result.purgedIds()).containsExactlyElementsOf(accounts.subList(150, 152));
        assertThat(result.failed()).isEqualTo(150);
        assertThat(result.skipped()).isZero();
        verify(transactionManager, times(152)).getTransaction(any());
        verify(transactionManager, times(150)).rollback(any());
        verify(transactionManager, times(2)).commit(any());
        verify(auditLogPort, times(2)).logUserHardPurged(anyString(), anyString());
    }

    @Test
    @DisplayName("a commit that fails counts as failed, not as purged")
    void purge_WhenTheCommitFails_ShouldCountItAsFailed() {
        candidates(1);
        org.mockito.Mockito.doThrow(new DataIntegrityViolationException("audit entry refused"))
                .when(transactionManager).commit(any());

        SoftDeletePurgeJob.PurgeResult result = job.purge();

        assertThat(result.purged()).isZero();
        assertThat(result.failed()).isEqualTo(1);
    }

    @Test
    @DisplayName("an account that may not be purged any more is skipped before anything is written")
    void purge_WhenAnAccountIsNoLongerPurgeable_ShouldSkipItWithoutWriting() {
        UUID account = candidates(1).get(0);
        when(userRepository.lockForPurge(eq(account), any())).thenReturn(Optional.empty());

        SoftDeletePurgeJob.PurgeResult result = job.purge();

        assertThat(result.purged()).isZero();
        assertThat(result.skipped()).isEqualTo(1);
        assertThat(result.failed()).isZero();
        verify(userRepository, never()).hardDeleteIfPurgeable(any(), any());
        verifyNoInteractions(biometricDeletionOutbox, auditLogPort);
    }

    @Test
    @DisplayName("a deletion that removes no row is an error and is rolled back")
    void purge_WhenTheDeletionRemovesNoRow_ShouldRollBack() {
        UUID account = candidates(1).get(0);
        when(userRepository.hardDeleteIfPurgeable(eq(account), any())).thenReturn(0);

        assertThat(job.purge().failed()).isEqualTo(1);

        verify(transactionManager).rollback(any());
        verifyNoInteractions(auditLogPort);
    }

    @Test
    @DisplayName("the dry run lists and counts the candidates, ignores the flag and changes nothing")
    void dryRun_WhenDisabled_ShouldListCandidatesWithoutDeleting() {
        ReflectionTestUtils.setField(job, "enabled", false);
        List<UUID> ids = List.of(UUID.randomUUID(), UUID.randomUUID());
        ArgumentCaptor<Pageable> limit = ArgumentCaptor.forClass(Pageable.class);
        when(userRepository.findPurgeCandidateIds(any(), limit.capture())).thenReturn(ids);
        when(userRepository.countPurgeCandidates(any())).thenReturn(1234L);

        SoftDeletePurgeJob.DryRunResult result = job.dryRun();

        assertThat(result.candidateIds()).isEqualTo(ids);
        assertThat(result.candidateCount()).isEqualTo(1234);
        assertThat(limit.getValue().getPageSize()).isEqualTo(1000);
        verify(userRepository, never()).hardDeleteIfPurgeable(any(), any());
        verifyNoInteractions(auditLogPort, biometricDeletionOutbox);
    }

    /** {@code n} accounts that are due and that the database deletes, unless a test says otherwise. */
    private List<UUID> candidates(int n) {
        List<UUID> ids = java.util.stream.Stream.generate(UUID::randomUUID).limit(n).toList();
        when(userRepository.findPurgeCandidateIds(any(), any(Pageable.class))).thenReturn(ids);
        lenient().when(userRepository.lockForPurge(any(), any())).thenReturn(Optional.of(new PurgeSnapshot() {
            @Override
            public String getEmail() {
                return "gone@example.test";
            }

            @Override
            public Instant getDeletedAt() {
                return DELETED_AT;
            }
        }));
        lenient().when(userRepository.hardDeleteIfPurgeable(any(), any())).thenReturn(1);
        return ids;
    }
}
