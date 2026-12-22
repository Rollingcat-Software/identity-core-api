package com.fivucsas.identity.infrastructure.adapter;

import com.fivucsas.identity.application.port.output.BiometricErrorCode;
import com.fivucsas.identity.testsupport.ProcessorStub;
import com.fivucsas.identity.testsupport.ProcessorStub.Answer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.mock.web.MockMultipartFile;
import org.springframework.web.client.RestClient;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("BiometricServiceAdapter: one caller's trouble is not everybody's outage")
class BiometricServiceAdapterLanesTest {

    private static final UUID USER_ID = UUID.randomUUID();
    private static final MockMultipartFile PICTURE =
            new MockMultipartFile("file", "face.jpg", "image/jpeg", new byte[]{1, 2, 3});
    private static final MockMultipartFile EMPTY =
            new MockMultipartFile("file", "face.jpg", "image/jpeg", new byte[0]);
    private static final int MINIMUM_CALLS = 3;
    private static final int LANE_CAPACITY = 2;

    private ProcessorStub processor;
    private BiometricServiceAdapter adapter;

    @BeforeEach
    void start() throws IOException {
        processor = new ProcessorStub();
        adapter = new BiometricServiceAdapter(RestClient.builder(), processor.baseUrl(), "", 1000, 8000, 30_000,
                10, MINIMUM_CALLS, 50, 60_000, 1, LANE_CAPACITY, 0);
    }

    @AfterEach
    void stop() {
        processor.close();
    }

    @Test
    @DisplayName("an empty picture is refused here and never sent")
    void emptyPicture_isNeverSent() {
        List<Map<String, Object>> answers = List.of(
                adapter.verifyFace(USER_ID, EMPTY),
                adapter.verifyFace(USER_ID, EMPTY, null, null, null),
                adapter.searchFace(EMPTY, null, null, null),
                adapter.enrollFace(USER_ID, EMPTY, null, null, null, false),
                adapter.enrollFaceMulti(USER_ID, List.of(PICTURE, EMPTY), null, null, null, false));

        assertThat(answers).allSatisfy(answer -> assertThat(answer)
                .containsEntry("success", false)
                .containsEntry("error_code", BiometricErrorCode.EMPTY_IMAGE));
        assertThat(processor.requests()).isEmpty();
    }

    @Test
    @DisplayName("failing searches open their own breaker, a login is still verified")
    void failingSearches_doNotRefuseLogins() {
        processor.answer(request -> request.path().endsWith("/search")
                ? Answer.of(503, "") : Answer.of(200, "{\"verified\":true}"));
        for (int i = 0; i < 2 * MINIMUM_CALLS; i++) {
            adapter.searchFace(PICTURE, null, null, null);
        }
        long searchesSent = processor.requests().size();

        Map<String, Object> login = adapter.verifyFace(USER_ID, PICTURE);

        assertThat(searchesSent).as("the search lane's breaker opened").isEqualTo(MINIMUM_CALLS);
        assertThat(login).containsEntry("verified", true);
    }

    @Test
    @DisplayName("slow searches fill their own lane, a login is still verified")
    void slowSearches_doNotRefuseLogins() throws Exception {
        processor.answer(request -> request.path().endsWith("/search")
                ? new Answer(200, "{\"found\":false}", 1500) : Answer.of(200, "{\"verified\":true}"));
        ExecutorService pool = Executors.newFixedThreadPool(LANE_CAPACITY);
        try {
            List<Future<Map<String, Object>>> searches = new ArrayList<>();
            for (int i = 0; i < LANE_CAPACITY; i++) {
                searches.add(pool.submit(() -> adapter.searchFace(PICTURE, null, null, null)));
            }
            long deadline = System.nanoTime() + 5_000_000_000L;
            while (processor.requests().size() < LANE_CAPACITY && System.nanoTime() < deadline) {
                Thread.onSpinWait();
            }

            assertThat(adapter.searchFace(PICTURE, null, null, null))
                    .as("the search lane is full").containsEntry("error_code", BiometricErrorCode.SERVICE_UNAVAILABLE);
            assertThat(adapter.verifyFace(USER_ID, PICTURE)).containsEntry("verified", true);
            for (Future<Map<String, Object>> search : searches) {
                assertThat(search.get()).containsEntry("found", false);
            }
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    @DisplayName("an error report about one request (HTTP 500 with a body) never opens the breaker")
    void errorReportAboutOneRequest_doesNotOpenTheBreaker() {
        processor.answer(500, "{\"error_code\":\"FILE_STORAGE_ERROR\",\"message\":\"File is empty (0 bytes)\"}");
        for (int i = 0; i < 3 * MINIMUM_CALLS; i++) {
            assertThat(adapter.verifyFace(USER_ID, PICTURE))
                    .containsEntry("error_code", BiometricErrorCode.SERVICE_UNAVAILABLE);
        }
        processor.answer(200, "{\"verified\":true}");

        assertThat(adapter.verifyFace(USER_ID, PICTURE)).containsEntry("verified", true);
    }

    @ParameterizedTest(name = "HTTP {0} {1} -> {2}")
    @DisplayName("a verdict keeps the processor's error code, an outage is SERVICE_UNAVAILABLE")
    @CsvSource(delimiter = '|', quoteCharacter = '~', value = {
            "400|{\"detail\":{\"error_code\":\"LIVENESS_FAILED\",\"message\":\"Liveness check failed\",\"score\":3.1}}|LIVENESS_FAILED",
            "403|{\"detail\":{\"error_code\":\"ANTISPOOF_BLOCKED\",\"reason\":\"HYBRID_FUSION_SPOOF\"}}|ANTISPOOF_BLOCKED",
            "400|{\"error_code\":\"FACE_NOT_DETECTED\",\"message\":\"No face\"}|FACE_NOT_DETECTED",
            "404|{\"error_code\":\"EMBEDDING_NOT_FOUND\",\"message\":\"No embedding\"}|EMBEDDING_NOT_FOUND",
            "422|{\"detail\":[{\"msg\":\"bad\"}]}|",
            "429|{\"error_code\":\"RATE_LIMIT_EXCEEDED\"}|SERVICE_UNAVAILABLE",
            "502|bad gateway|SERVICE_UNAVAILABLE",
            "503||SERVICE_UNAVAILABLE"})
    void errorCode_ofEveryAnswer(int status, String body, String expectedCode) {
        processor.answer(status, body == null ? "" : body);

        Map<String, Object> answer = adapter.verifyFace(USER_ID, PICTURE);

        assertThat(answer).containsEntry("success", false).doesNotContainKey("verified");
        assertThat(answer.get("error_code")).isEqualTo(expectedCode);
    }

    @Test
    @DisplayName("a training puzzle soft-passes the same way with the breaker open as with the processor down")
    void puzzleChallenge_softPassesWithOpenBreaker() {
        processor.answer(503, "");
        List<Map<String, Object>> answers = new ArrayList<>();
        for (int i = 0; i < MINIMUM_CALLS + 2; i++) {
            answers.add(adapter.verifyPuzzleChallenge(Map.of("action", "BLINK")));
        }

        assertThat(processor.requests()).as("the breaker opened").hasSize(MINIMUM_CALLS);
        assertThat(answers).allSatisfy(answer -> assertThat(answer)
                .containsEntry("verified", true)
                .containsEntry("reason_code", "VALIDATION_UNAVAILABLE"));
    }
}
