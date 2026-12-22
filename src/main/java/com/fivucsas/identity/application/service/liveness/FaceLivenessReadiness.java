package com.fivucsas.identity.application.service.liveness;

import com.fivucsas.identity.application.port.output.FaceLivenessReportPort.Counts;
import com.fivucsas.identity.application.service.FaceEmbeddingLivenessPolicy.Mode;

import java.util.ArrayList;
import java.util.List;

/**
 * The rules for switching a tenant from measuring to enforcing, and back. This class is
 * the single definition; docs/FACE_EMBEDDING_LIVENESS.md explains it to people. It only
 * advises: the switch stays a deliberate configuration change.
 */
public final class FaceLivenessReadiness {

    /** A tenant is measured for two full weeks, so every weekday is seen twice. */
    public static final int MIN_MEASURED_DAYS = 14;
    /** Fewer accepted sign-ins say nothing about the next hundred. */
    public static final int MIN_ACCEPTED_CHECKS = 30;
    /** Every enforced sign-in needs an answer from the processor. */
    public static final double MAX_UNAVAILABLE_SHARE = 0.02;
    /** Above this share of asked people who did not get in, enforcing hurts more than it helps. */
    public static final double MAX_NOT_SIGNED_IN_SHARE = 0.05;

    private FaceLivenessReadiness() {
    }

    public enum Advice {
        /** The mode is OFF: nothing is recorded, so nothing can be decided. */
        NOT_MEASURED,
        /** Stay in AUDIT; {@link Assessment#reasons()} says what is missing. */
        KEEP_MEASURING,
        /** Every rule is met: the tenant may be put on the enforce list. */
        READY_TO_ENFORCE,
        /** Enforced and healthy. */
        KEEP_ENFORCING,
        /** Enforced, but a limit is broken: take the tenant off the list and look. */
        GO_BACK_TO_AUDIT
    }

    public enum Reason {
        TOO_FEW_DAYS, TOO_FEW_SIGN_INS,
        /** People sign in without a proof from an app that may not answer the picture request. */
        APPS_WITHOUT_PROOF,
        /** The processor does not state its picture check (too old, or degraded): enforcing refuses every picture. */
        PICTURE_CHECK_NOT_STATED,
        PROCESSOR_UNRELIABLE, PEOPLE_NOT_SIGNED_IN,
        /** The authors' trial enrolls from embeddings only; enforcing its tenant stops the trial. */
        AUTHOR_TRIAL_TENANT
    }

    public record Assessment(Advice advice, List<Reason> reasons) {
    }

    /**
     * @param total            the whole period
     * @param measuredDays     days since the first recorded check of the period, both ends included
     * @param askedPerDay      people asked for a picture, summed over the days
     * @param notSignedInPerDay people asked on a day and not accepted on that day, summed
     */
    public static Assessment assess(Mode mode, boolean authorTrialTenant, Counts total, long measuredDays,
                                    long askedPerDay, long notSignedInPerDay) {
        if (mode == Mode.OFF) {
            return new Assessment(Advice.NOT_MEASURED, List.of());
        }
        List<Reason> reasons = new ArrayList<>();
        if (authorTrialTenant) {
            reasons.add(Reason.AUTHOR_TRIAL_TENANT);
        }
        if (share(total.unavailable(), total.checks()) > MAX_UNAVAILABLE_SHARE) {
            reasons.add(Reason.PROCESSOR_UNRELIABLE);
        }
        if (share(notSignedInPerDay, askedPerDay) > MAX_NOT_SIGNED_IN_SHARE) {
            reasons.add(Reason.PEOPLE_NOT_SIGNED_IN);
        }
        if (mode == Mode.ENFORCE) {
            return new Assessment(reasons.isEmpty() ? Advice.KEEP_ENFORCING : Advice.GO_BACK_TO_AUDIT, reasons);
        }
        if (measuredDays < MIN_MEASURED_DAYS) {
            reasons.add(Reason.TOO_FEW_DAYS);
        }
        if (total.accepted() < MIN_ACCEPTED_CHECKS) {
            reasons.add(Reason.TOO_FEW_SIGN_INS);
        }
        if (total.usersWithoutProofOnApps() > 0) {
            reasons.add(Reason.APPS_WITHOUT_PROOF);
        }
        if (total.picturesWithoutProof() > 0) {
            reasons.add(Reason.PICTURE_CHECK_NOT_STATED);
        }
        return new Assessment(reasons.isEmpty() ? Advice.READY_TO_ENFORCE : Advice.KEEP_MEASURING, reasons);
    }

    private static double share(long part, long whole) {
        return whole == 0 ? 0 : (double) part / whole;
    }
}
