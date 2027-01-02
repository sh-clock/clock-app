// SPDX-License-Identifier: GPL-3.0-only

package com.best.deskclock.sync;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import com.best.deskclock.sync.V5Client.ApiException;
import com.best.deskclock.sync.V5WritePolicy.DeleteOutcome;
import com.best.deskclock.sync.V5WritePolicy.PutOutcome;

import org.json.JSONObject;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

import java.util.ArrayList;
import java.util.List;

import okhttp3.mockwebserver.MockResponse;
import okhttp3.mockwebserver.MockWebServer;

/**
 * Decision-table tests for the §9 write surface: PUT/DELETE 200-body
 * classification ({@link V5WritePolicy}), 429 pacing (§5/§16), stale_epoch
 * (§5) and the WS reconnect backoff floor (§16). Wire shapes mirror the
 * server (clock-server src/do.ts) and the JS reference (client/lib/sync.js).
 */
public class SyncEngineRebaseTest {

    private static final String NONCE_A = "AAAAAAAAAAAAAAAA";         // b64: 12 zero bytes
    private static final String NONCE_B = "AQICxIAdMzTqyp+9hKDa1A=="; // other writer's
    private static final String CT_A = "YQ==";
    private static final String CT_B = "Yg==";

    private MockWebServer mServer;
    private V5Client mClient;
    private final List<Long> mSleptMs = new ArrayList<>();

    @Before
    public void setUp() throws Exception {
        mServer = new MockWebServer();
        mServer.start();
        // Instant sleeper: records the pacing delay instead of blocking the test,
        // and fails the test if the client ever paces below the 1 s floor.
        mClient = new V5Client(mServer.url("/").toString(), "11".repeat(32),
            millis -> {
                mSleptMs.add(millis);
                if (millis < 1000L) {
                    throw new IllegalStateException("pacing below the 1 s floor: " + millis);
                }
            });
    }

    @After
    public void tearDown() throws Exception {
        mServer.shutdown();
    }

    // ------------------------------------------------------------------
    // PUT 200 classification (§9).
    // ------------------------------------------------------------------

    @Test
    public void putNormalAcceptIsStored() throws Exception {
        // Server echoes our own envelope (accept): ver == submitted, nonce/ct ours.
        assertEquals(PutOutcome.STORED,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A, envelope(4, NONCE_A, CT_A)));
    }

    @Test
    public void putVerFloorRebaseIsRebaseLive() throws Exception {
        // Another writer is far ahead: current envelope at ver 7.
        final JSONObject body = envelope(7, NONCE_B, CT_B);
        assertEquals(PutOutcome.REBASE_LIVE,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A, body));
        assertEquals(7, V5WritePolicy.verOf(body));
    }

    @Test
    public void putEqualVerIdenticalEnvelopeIsStored() throws Exception {
        // Ambiguous equal-ver case: body.ver == submitted ver AND nonce AND ct
        // match => our own stored envelope, never a rebase.
        assertEquals(PutOutcome.STORED,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A, envelope(4, NONCE_A, CT_A)));
    }

    @Test
    public void putEqualVerDifferentCtIsRebaseLive() throws Exception {
        // Equal ver but a DIFFERENT ct: another writer's row sits at the same ver.
        assertEquals(PutOutcome.REBASE_LIVE,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A, envelope(4, NONCE_A, CT_B)));
        // ... and a different nonce likewise.
        assertEquals(PutOutcome.REBASE_LIVE,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A, envelope(4, NONCE_B, CT_A)));
        // A missing nonce/ct at equal ver is not our echo either.
        assertEquals(PutOutcome.REBASE_LIVE,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A, envelope(4, null, null)));
    }

    @Test
    public void putDeletedFloorIsRebaseDeleted() throws Exception {
        // Row absent server-side: {id, ver: maxver, deleted: true}.
        final JSONObject body = new JSONObject();
        body.put("id", "alm:vec1");
        body.put("ver", 9);
        body.put("deleted", true);
        assertEquals(PutOutcome.REBASE_DELETED,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A, body));
        assertEquals(9, V5WritePolicy.verOf(body));
        // "deleted": "true" (string) is NOT the boolean floor marker.
        final JSONObject stringFlag = new JSONObject(body.toString());
        stringFlag.put("deleted", "true");
        assertEquals(PutOutcome.REBASE_LIVE,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A, stringFlag));
    }

    @Test
    public void putUnrecognizedBodyIsNeverSuccess() throws Exception {
        // Missing ver entirely (an error object).
        assertEquals(PutOutcome.BAD_RESPONSE,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A,
                new JSONObject("{\"error\":\"rate\"}")));
        // String ver.
        assertEquals(PutOutcome.BAD_RESPONSE,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A,
                new JSONObject("{\"ver\":\"4\",\"nonce\":\"" + NONCE_A + "\",\"ct\":\"" + CT_A + "\"}")));
        // Fractional ver (JS Number.isInteger parity).
        assertEquals(PutOutcome.BAD_RESPONSE,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A,
                new JSONObject("{\"ver\":4.5,\"nonce\":\"" + NONCE_A + "\",\"ct\":\"" + CT_A + "\"}")));
        // No body at all.
        assertEquals(PutOutcome.BAD_RESPONSE,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A, null));
    }

    // ------------------------------------------------------------------
    // DELETE 200 classification (§9, S52 parity with sync.js deleteRow).
    // ------------------------------------------------------------------

    @Test
    public void deleteEmptyObjectIsDeletedOk() throws Exception {
        assertEquals(DeleteOutcome.DELETED_OK,
            V5WritePolicy.interpretDeleteResponse(new JSONObject()));
    }

    @Test
    public void deleteEnvelopeIsRebase() throws Exception {
        final JSONObject body = envelope(9, NONCE_B, CT_B);
        assertEquals(DeleteOutcome.REBASE, V5WritePolicy.interpretDeleteResponse(body));
        assertEquals(9, V5WritePolicy.verOf(body));
    }

    @Test
    public void deleteAbsentFloorIsFloor() throws Exception {
        final JSONObject body = new JSONObject();
        body.put("id", "alm:vec1");
        body.put("ver", 12);
        body.put("deleted", true);
        assertEquals(DeleteOutcome.ABSENT_FLOOR, V5WritePolicy.interpretDeleteResponse(body));
        assertEquals(12, V5WritePolicy.verOf(body));
    }

    @Test
    public void deleteGarbageIsError() throws Exception {
        // String ver, error objects and anything unrecognized are never success.
        assertEquals(DeleteOutcome.BAD_RESPONSE,
            V5WritePolicy.interpretDeleteResponse(new JSONObject("{\"ver\":\"9\"}")));
        assertEquals(DeleteOutcome.BAD_RESPONSE,
            V5WritePolicy.interpretDeleteResponse(new JSONObject("{\"error\":\"rate\"}")));
        assertEquals(DeleteOutcome.BAD_RESPONSE,
            V5WritePolicy.interpretDeleteResponse(new JSONObject("{\"ver\":9.5}")));
        assertEquals(DeleteOutcome.BAD_RESPONSE,
            V5WritePolicy.interpretDeleteResponse(null));
    }

    // ------------------------------------------------------------------
    // 429 pacing (§5/§16): honor Retry-After, retry the same row, give up cleanly.
    // ------------------------------------------------------------------

    @Test
    public void rateLimitedPacesWithRetryAfterAndThenSucceeds() throws Exception {
        for (int i = 0; i < 3; i++) {
            mServer.enqueue(new MockResponse().setResponseCode(429)
                .setHeader("Retry-After", "2").setBody("{\"error\":\"rate\"}"));
        }
        mServer.enqueue(new MockResponse().setResponseCode(200)
            .setBody(envelope(4, NONCE_A, CT_A).toString()));

        final JSONObject body = mClient.putRow("alm:vec1", 4, 2,
            V5Crypto.fromB64(NONCE_A), V5Crypto.fromB64(CT_A));

        assertEquals(PutOutcome.STORED,
            V5WritePolicy.interpretPutResponse(4, NONCE_A, CT_A, body));
        assertEquals("4 requests: the initial attempt + 3 paced retries",
            4, mServer.getRequestCount());
        assertEquals(List.of(2000L, 2000L, 2000L), mSleptMs);
    }

    @Test
    public void rateLimitedDefaultsToOneSecondWhenHeaderAbsent() throws Exception {
        mServer.enqueue(new MockResponse().setResponseCode(429).setBody("{\"error\":\"rate\"}"));
        mServer.enqueue(new MockResponse().setResponseCode(200).setBody("{}"));

        mClient.getConfig();

        assertEquals(2, mServer.getRequestCount());
        assertEquals(List.of(1000L), mSleptMs);
    }

    @Test
    public void rateLimitedGivesUpAfterThreeRetriesAndFlagsTheRound() throws Exception {
        for (int i = 0; i < 4; i++) {
            mServer.enqueue(new MockResponse().setResponseCode(429)
                .setHeader("Retry-After", "1").setBody("{\"error\":\"rate\"}"));
        }

        try {
            mClient.putRow("alm:vec1", 4, 2, V5Crypto.fromB64(NONCE_A), V5Crypto.fromB64(CT_A));
            fail("expected the paced-out 429 to surface");
        } catch (ApiException e) {
            assertTrue("rate-limited flag must end the round cleanly", e.mRateLimited);
            assertTrue(e.mRetryable);
            assertEquals(429, e.mCode);
        }
        assertEquals("1 attempt + 3 retries, then stop (never hammer)",
            4, mServer.getRequestCount());
        assertEquals(3, mSleptMs.size());
    }

    @Test
    public void retryAfterHeaderParsingClampsToTheMinuteWindow() {
        assertEquals(1, V5Client.retryAfterSeconds(null));
        assertEquals(1, V5Client.retryAfterSeconds(""));
        assertEquals(1, V5Client.retryAfterSeconds("0"));
        assertEquals(1, V5Client.retryAfterSeconds("-5"));
        assertEquals(1, V5Client.retryAfterSeconds("garbage"));
        assertEquals(2, V5Client.retryAfterSeconds("2"));
        assertEquals(60, V5Client.retryAfterSeconds("3600")); // §16 clamp
    }

    // ------------------------------------------------------------------
    // §5 stale_epoch, §5 404s, §16 reconnect floor.
    // ------------------------------------------------------------------

    @Test
    public void staleEpochPutIsSurfacedForConfigRefetch() throws Exception {
        mServer.enqueue(new MockResponse().setResponseCode(400)
            .setBody("{\"error\":\"stale_epoch\"}"));

        try {
            mClient.putRow("alm:vec1", 4, 2, V5Crypto.fromB64(NONCE_A), V5Crypto.fromB64(CT_A));
            fail("expected stale_epoch");
        } catch (ApiException e) {
            assertTrue(e.mStaleEpoch);
            assertTrue(!e.mRateLimited);
        }
    }

    @Test
    public void silent404IsRetryableAndNotFound404IsNotFound() throws Exception {
        mServer.enqueue(new MockResponse().setResponseCode(404)); // empty body: L3 silent drop
        try {
            mClient.getRow("alm:vec1");
            fail("expected silent drop");
        } catch (ApiException e) {
            assertTrue(e.mRetryable);
            assertTrue(!e.mNotFound);
        }

        mServer.enqueue(new MockResponse().setResponseCode(404)
            .setBody("{\"error\":\"not_found\"}"));
        try {
            mClient.getRow("alm:vec1");
            fail("expected not_found");
        } catch (ApiException e) {
            assertTrue(e.mNotFound);
        }
    }

    @Test
    public void reconnectBackoffNeverDropsBelowThirtySeconds() {
        // The pre-fix jittered first-failure delay could reach 15 s; §16 floors it at 30 s.
        assertEquals(30, V5Client.Radar.reconnectDelaySeconds(1, 0.0));
        assertEquals(30, V5Client.Radar.reconnectDelaySeconds(1, 0.25));
        assertEquals(45, V5Client.Radar.reconnectDelaySeconds(1, 1.0));
        assertEquals(90, V5Client.Radar.reconnectDelaySeconds(2, 1.0));
        assertEquals(180, V5Client.Radar.reconnectDelaySeconds(3, 1.0));
        assertEquals(600, V5Client.Radar.reconnectDelaySeconds(50, 1.0)); // cap
        for (int failures = 1; failures <= 8; failures++) {
            for (double jitter = 0.0; jitter <= 1.0; jitter += 0.2) {
                final long delay = V5Client.Radar.reconnectDelaySeconds(failures, jitter);
                assertTrue("delay " + delay + " below the §16 floor",
                    delay >= V5Client.Radar.MIN_BACKOFF_SECONDS);
                assertTrue("delay " + delay + " above the §16 cap",
                    delay <= V5Client.Radar.MAX_BACKOFF_SECONDS);
            }
        }
    }

    // ------------------------------------------------------------------
    // Helpers.
    // ------------------------------------------------------------------

    private static JSONObject envelope(long ver, String nonce, String ct) throws Exception {
        final JSONObject body = new JSONObject();
        body.put("id", "alm:vec1");
        body.put("ver", ver);
        body.put("ep", 2);
        if (nonce != null) {
            body.put("nonce", nonce);
        }
        if (ct != null) {
            body.put("ct", ct);
        }
        return body;
    }
}
