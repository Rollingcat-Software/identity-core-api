package com.fivucsas.identity.infrastructure.adapter;

import com.fivucsas.identity.application.port.output.FaceLivenessReportPort;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Client;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Event;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Evidence;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Flow;
import com.fivucsas.identity.domain.model.liveness.FaceLivenessDecision.Outcome;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

/**
 * Counts the liveness decision rows of {@code audit_logs} in one aggregate query (no
 * person leaves the database). The time bound prunes the monthly partitions and the
 * (tenant_id, action, created_at) index serves the rest.
 *
 * <p>Inner step: one line per tenant, person and day (and per tenant and person for the
 * whole period), so "people" and "asked but never got in" are exact. {@code created_at}
 * has no time zone, so it is first read in the session's zone, the one it was written in.
 */
@Repository
@RequiredArgsConstructor
public class FaceLivenessReportAdapter implements FaceLivenessReportPort {

    private static final String SQL = """
            WITH decision AS (
                SELECT a.tenant_id,
                       a.action,
                       COALESCE(a.user_id, a.resource_id) AS person,
                       ((a.created_at::timestamptz) AT TIME ZONE :zone)::date AS day,
                       a.metadata->>'%1$s' AS flow,
                       a.metadata->>'%2$s' AS outcome,
                       a.metadata->>'%3$s' AS evidence,
                       a.metadata->>'%4$s' AS client
                  FROM audit_logs a
                 WHERE a.action IN (:actions)
                   AND a.created_at >= :from AND a.created_at < :to
                   AND (:tenant::uuid IS NULL OR a.tenant_id = :tenant::uuid)
            ), sorted AS (
                SELECT d.*,
                       COALESCE(flow = :signIn AND outcome <> :asked, FALSE)               AS is_check,
                       COALESCE(flow = :signIn AND outcome = :accepted, FALSE)             AS is_accepted,
                       COALESCE(evidence = :none, FALSE)                                   AS no_proof
                  FROM decision d
            ), per_person AS (
                SELECT tenant_id, day, person,
                       COUNT(*) FILTER (WHERE is_check)                                    AS checks,
                       COUNT(*) FILTER (WHERE is_accepted)                                 AS accepted,
                       COUNT(*) FILTER (WHERE is_accepted AND no_proof)                    AS accepted_without,
                       COUNT(*) FILTER (WHERE is_accepted AND no_proof AND client IS DISTINCT FROM :browser)
                                                                                           AS accepted_without_app,
                       COUNT(*) FILTER (WHERE is_check AND no_proof
                                          AND outcome IN (:accepted, :notMatched))         AS checks_without,
                       COUNT(*) FILTER (WHERE is_check AND outcome = :notMatched)          AS not_matched,
                       COUNT(*) FILTER (WHERE is_check AND outcome = :livenessRefused)     AS liveness_refused,
                       COUNT(*) FILTER (WHERE is_check AND outcome = :unavailable)         AS unavailable,
                       COUNT(*) FILTER (WHERE flow = :signIn AND outcome = :asked)         AS asked,
                       COUNT(*) FILTER (WHERE flow = :enrollment AND outcome = :accepted AND no_proof)
                                                                                           AS enroll_without,
                       COUNT(*) FILTER (WHERE flow = :enrollment AND outcome = :asked)     AS enroll_refused,
                       COUNT(*) FILTER (WHERE outcome IS NULL)                             AS without_outcome,
                       COUNT(*) FILTER (WHERE is_accepted AND no_proof AND action IN (:pictures))
                                                                                           AS pictures_without
                  FROM sorted
                 GROUP BY GROUPING SETS ((tenant_id, day, person), (tenant_id, person))
            )
            SELECT p.tenant_id, t.name AS tenant_name, p.day,
                   SUM(checks)               AS checks,
                   SUM(accepted)             AS accepted,
                   SUM(accepted_without)     AS accepted_without,
                   COUNT(*) FILTER (WHERE accepted_without > 0)          AS users_without,
                   COUNT(*) FILTER (WHERE accepted_without_app > 0)      AS users_without_app,
                   SUM(checks_without)       AS checks_without,
                   SUM(not_matched)          AS not_matched,
                   SUM(liveness_refused)     AS liveness_refused,
                   SUM(unavailable)          AS unavailable,
                   COUNT(*) FILTER (WHERE asked > 0)                     AS users_asked,
                   COUNT(*) FILTER (WHERE asked > 0 AND accepted = 0)    AS users_not_signed_in,
                   SUM(enroll_without)       AS enroll_without,
                   SUM(enroll_refused)       AS enroll_refused,
                   SUM(without_outcome)      AS without_outcome,
                   SUM(pictures_without)     AS pictures_without
              FROM per_person p
              LEFT JOIN tenants t ON t.id = p.tenant_id
             GROUP BY p.tenant_id, t.name, p.day
             ORDER BY t.name, p.tenant_id, p.day NULLS FIRST
            """.formatted(FaceLivenessDecision.KEY_FLOW, FaceLivenessDecision.KEY_OUTCOME,
            FaceLivenessDecision.KEY_EVIDENCE, FaceLivenessDecision.KEY_CLIENT);

    private static final List<String> ACTIONS = Arrays.stream(Event.values()).map(Enum::name).toList();
    private static final List<String> PICTURES =
            List.of(Event.FACE_IMAGE_CHECKED.name(), Event.FACE_EMBEDDING_REROUTED_TO_IMAGE.name());

    private final NamedParameterJdbcTemplate jdbc;

    @Override
    @Transactional(readOnly = true)
    public List<Row> count(UUID tenantId, Instant from, Instant to, ZoneId zone) {
        MapSqlParameterSource params = new MapSqlParameterSource()
                .addValue("actions", ACTIONS)
                .addValue("pictures", PICTURES)
                .addValue("from", from.atOffset(ZoneOffset.UTC), Types.TIMESTAMP_WITH_TIMEZONE)
                .addValue("to", to.atOffset(ZoneOffset.UTC), Types.TIMESTAMP_WITH_TIMEZONE)
                .addValue("tenant", tenantId != null ? tenantId.toString() : null, Types.VARCHAR)
                .addValue("zone", zone.getId())
                .addValue("signIn", Flow.SIGN_IN.name())
                .addValue("enrollment", Flow.ENROLLMENT.name())
                .addValue("asked", Outcome.IMAGE_REQUESTED.name())
                .addValue("accepted", Outcome.ACCEPTED.name())
                .addValue("notMatched", Outcome.NOT_MATCHED.name())
                .addValue("livenessRefused", Outcome.LIVENESS_REFUSED.name())
                .addValue("unavailable", Outcome.UNAVAILABLE.name())
                .addValue("none", Evidence.NONE.name())
                .addValue("browser", Client.BROWSER.name());
        return jdbc.query(SQL, params, (rs, i) -> row(rs));
    }

    private static Row row(ResultSet rs) throws SQLException {
        return new Row(rs.getObject("tenant_id", UUID.class), rs.getString("tenant_name"),
                rs.getObject("day", LocalDate.class),
                new Counts(rs.getLong("checks"), rs.getLong("accepted"), rs.getLong("accepted_without"),
                        rs.getLong("users_without"), rs.getLong("users_without_app"), rs.getLong("checks_without"),
                        rs.getLong("not_matched"), rs.getLong("liveness_refused"), rs.getLong("unavailable"),
                        rs.getLong("users_asked"), rs.getLong("users_not_signed_in"),
                        rs.getLong("enroll_without"), rs.getLong("enroll_refused"), rs.getLong("without_outcome"),
                        rs.getLong("pictures_without")));
    }
}
