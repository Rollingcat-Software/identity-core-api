package com.fivucsas.identity.application.port.output;

import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.util.List;
import java.util.UUID;

/** Reads the recorded {@code FaceLivenessDecision} rows as counts. Never returns a person. */
public interface FaceLivenessReportPort {

    /**
     * Counts per tenant and day, plus one row per tenant with {@code day == null} for the
     * whole period (people are counted once per row, so days do not add up to it).
     *
     * @param tenantId one tenant, or null for all
     */
    List<Row> count(UUID tenantId, Instant from, Instant to, ZoneId zone);

    record Row(UUID tenantId, String tenantName, LocalDate day, Counts counts) {
    }

    /**
     * @param checks                  finished face sign-in checks (picture requests not counted)
     * @param accepted                checks that let the person through
     * @param acceptedWithoutProof    of these, without a proof of a live person
     * @param usersWithoutProof       people behind {@code acceptedWithoutProof}: enforcing would
     *                                have stopped each of them until a picture was checked
     * @param usersWithoutProofOnApps of these, people on a client that is not a browser: it is
     *                                not known to answer the picture request, so enforcing may lock them out
     * @param checksWithoutProof      compared faces without a proof, matched or not
     * @param notMatched              checks where the face was not the enrolled one
     * @param livenessRefused         pictures refused because they did not prove a live person
     * @param unavailable             checks without an answer from the biometric processor
     * @param usersAskedForPicture    people an enforced tenant asked for a picture
     * @param usersNotSignedIn        of these, people with no accepted face check in the same period
     * @param enrollmentsWithoutProof face enrollments let through without a proof
     * @param enrollmentsRefused      face enrollments sent back for a picture
     * @param withoutOutcome          older rows, written before outcomes were recorded; in no other number
     * @param picturesWithoutProof    accepted pictures (a part of {@code acceptedWithoutProof}) for which the
     *                                processor did not state its check: enforcing refuses every one of them
     */
    record Counts(long checks, long accepted, long acceptedWithoutProof, long usersWithoutProof,
                  long usersWithoutProofOnApps, long checksWithoutProof, long notMatched,
                  long livenessRefused, long unavailable, long usersAskedForPicture, long usersNotSignedIn,
                  long enrollmentsWithoutProof, long enrollmentsRefused, long withoutOutcome,
                  long picturesWithoutProof) {

        public static final Counts NONE = new Counts(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }
}
