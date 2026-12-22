package com.fivucsas.identity.application.service.liveness;

import com.fivucsas.identity.application.port.output.FaceLivenessReportPort.Counts;
import com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy.Mode;
import com.fivucsas.identity.application.service.liveness.FaceLivenessReadiness.Advice;
import com.fivucsas.identity.application.service.liveness.FaceLivenessReadiness.Assessment;
import com.fivucsas.identity.application.service.liveness.FaceLivenessReadiness.Reason;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("Rules for enforcing a tenant and for going back")
class FaceLivenessReadinessTest {

    private static Counts counts(long checks, long accepted, long usersOnApps, long unavailable) {
        return new Counts(checks, accepted, accepted, 5, usersOnApps, accepted, 0, 0, unavailable, 0, 0, 0, 0, 0, 0);
    }

    private static Assessment audit(Counts total, long days) {
        return FaceLivenessReadiness.assess(Mode.AUDIT, false, total, days, 0, 0);
    }

    @Test
    void ready_exactlyAtEveryLimit() {
        assertThat(audit(counts(100, 30, 0, 2), 14)).isEqualTo(new Assessment(Advice.READY_TO_ENFORCE, List.of()));
    }

    @Test
    void keepMeasuring_namesEveryMissingRule() {
        Assessment a = audit(counts(100, 29, 1, 3), 13);

        assertThat(a.advice()).isEqualTo(Advice.KEEP_MEASURING);
        assertThat(a.reasons()).containsExactlyInAnyOrder(Reason.TOO_FEW_DAYS, Reason.TOO_FEW_SIGN_INS,
                Reason.APPS_WITHOUT_PROOF, Reason.PROCESSOR_UNRELIABLE);
    }

    @Test
    void noData_isNeverReady() {
        assertThat(audit(Counts.NONE, 0).advice()).isEqualTo(Advice.KEEP_MEASURING);
    }

    @Test
    void notReady_whileTheProcessorDoesNotStateItsPictureCheck() {
        Counts onePictureWithoutStatement = new Counts(100, 90, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1);

        assertThat(audit(onePictureWithoutStatement, 14))
                .isEqualTo(new Assessment(Advice.KEEP_MEASURING, List.of(Reason.PICTURE_CHECK_NOT_STATED)));
    }

    @Test
    void authorTrialTenant_isNeverReady() {
        assertThat(FaceLivenessReadiness.assess(Mode.AUDIT, true, counts(100, 90, 0, 0), 30, 0, 0))
                .isEqualTo(new Assessment(Advice.KEEP_MEASURING, List.of(Reason.AUTHOR_TRIAL_TENANT)));
    }

    @Test
    void enforced_goesBackWhenMoreThanFivePercentDoNotGetIn() {
        assertThat(FaceLivenessReadiness.assess(Mode.ENFORCE, false, counts(100, 90, 0, 0), 3, 100, 5).advice())
                .isEqualTo(Advice.KEEP_ENFORCING);
        assertThat(FaceLivenessReadiness.assess(Mode.ENFORCE, false, counts(100, 90, 0, 0), 3, 100, 6))
                .isEqualTo(new Assessment(Advice.GO_BACK_TO_AUDIT, List.of(Reason.PEOPLE_NOT_SIGNED_IN)));
    }

    @Test
    void enforced_goesBackWhenTheProcessorIsUnreliable() {
        assertThat(FaceLivenessReadiness.assess(Mode.ENFORCE, false, counts(100, 90, 0, 3), 3, 0, 0).reasons())
                .containsExactly(Reason.PROCESSOR_UNRELIABLE);
    }

    @Test
    void off_isNotMeasured() {
        assertThat(FaceLivenessReadiness.assess(Mode.OFF, false, counts(100, 90, 0, 0), 30, 0, 0).advice())
                .isEqualTo(Advice.NOT_MEASURED);
    }
}
