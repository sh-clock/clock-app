// SPDX-License-Identifier: GPL-3.0-only

package com.best.deskclock.sync;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Locale;
import java.util.Random;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.WebSocket;
import okhttp3.WebSocketListener;
import okio.ByteString;

/**
 * HTTP + WebSocket client for the clock-v5 server.
 *
 * <p>Every request carries "Authorization: Bearer &lt;hex64&gt;" (§4) — including the /ws
 * upgrade, which Android can do because OkHttp sets arbitrary headers on the upgrade request
 * (the sub-protocol form of §4a is only needed by browsers). Error handling follows §5:
 * the silent empty 404 and 429 are retryable, 400 {"error":"stale_epoch"} signals a config
 * refetch, 404 {"error":"not_found"} is a normal missing-row signal.</p>
 */
public final class V5Client {

    public static final int HTTP_OK = 200;

    private static final MediaType JSON = MediaType.get("application/json; charset=utf-8");

    /** Protocol-level error mapped from the §5 policy. */
    public static final class ApiException extends Exception {

        /** HTTP status code. */
        public final int mCode;
        /** 400 stale_epoch: the client must refetch /config (§5). */
        public final boolean mStaleEpoch;
        /** Silent 404 or 429: retry later with backoff, never a hard failure. */
        public final boolean mRetryable;
        /** Authenticated 404 {"error":"not_found"}: the resource does not exist. */
        public final boolean mNotFound;

        ApiException(int code, @NonNull String message, boolean staleEpoch, boolean retryable, boolean notFound) {
            super(message);
            mCode = code;
            mStaleEpoch = staleEpoch;
            mRetryable = retryable;
            mNotFound = notFound;
        }

        @NonNull
        @Override
        public String getMessage() {
            return super.getMessage() + " (HTTP " + mCode + ")";
        }
    }

    private final OkHttpClient mHttp;
    private final String mBaseUrl;
    private final String mAuthUiHex;

    public V5Client(@NonNull String baseUrl, @NonNull String authUiHex) {
        String url = baseUrl.trim();
        while (url.endsWith("/")) {
            url = url.substring(0, url.length() - 1);
        }
        mBaseUrl = url;
        mAuthUiHex = authUiHex;
        mHttp = new OkHttpClient.Builder()
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .writeTimeout(30, TimeUnit.SECONDS)
            // RFC 6455 protocol-level pings as a keepalive baseline; the jittered
            // application-level ping required by §10 is driven by {@link Radar}.
            .pingInterval(Radar.PING_INTERVAL_SECONDS, TimeUnit.SECONDS)
            .build();
    }

    @NonNull
    private Request.Builder authed(@NonNull String path) {
        return new Request.Builder()
            .url(mBaseUrl + path)
            .header("Authorization", "Bearer " + mAuthUiHex);
    }

    @NonNull
    private JSONObject execute(@NonNull Request request) throws IOException, ApiException {
        try (Response response = mHttp.newCall(request).execute()) {
            final int code = response.code();
            final String body = response.body() == null ? "" : response.body().string();
            if (code == HTTP_OK) {
                return body.isEmpty() ? new JSONObject() : new JSONObject(body);
            }

            final String error = errorField(body);
            if (code == 400 && "stale_epoch".equals(error)) {
                throw new ApiException(code, "stale epoch", true, false, false);
            }
            if (code == 404 && body.isEmpty()) {
                // L3 silent drop: indistinguishable from an unknown route. Retry later.
                throw new ApiException(code, "silent drop", false, true, false);
            }
            if (code == 429) {
                // §5: rate limited; clients pace and back off, never fail.
                throw new ApiException(code, "rate limited", false, true, false);
            }
            if (code == 404) {
                throw new ApiException(code, "not found", false, false, true);
            }
            throw new ApiException(code, error.isEmpty() ? "request failed" : error, false, false, false);
        } catch (JSONException e) {
            throw new IOException("Malformed server response", e);
        }
    }

    @NonNull
    private static String errorField(@NonNull String body) {
        try {
            final JSONObject json = new JSONObject(body);
            return json.optString("error", "");
        } catch (JSONException e) {
            return "";
        }
    }

    // ------------------------------------------------------------------
    // Endpoints (§8.2, §9).
    // ------------------------------------------------------------------

    /** GET /config — must be read at every unlock and every sync session (§3). */
    @NonNull
    public JSONObject getConfig() throws IOException, ApiException {
        return execute(authed("/config").get().build());
    }

    /** GET /rows — the manifest; the live set per §9a R2. */
    @NonNull
    public JSONObject getRows() throws IOException, ApiException {
        return execute(authed("/rows").get().build());
    }

    /** GET /rows/{id} — the full envelope, or a not_found ApiException. */
    @NonNull
    public JSONObject getRow(@NonNull String id) throws IOException, ApiException {
        return execute(authed("/rows/" + id).get().build());
    }

    /**
     * PUT /rows/{id} (AUTH_UI only). Returns the stored envelope on accept, or the
     * current envelope / deleted marker on silent rebase (§9).
     */
    @NonNull
    public JSONObject putRow(@NonNull String id, long ver, long ep, @NonNull byte[] nonce, @NonNull byte[] ct)
        throws IOException, ApiException {
        final JSONObject body = new JSONObject();
        try {
            body.put("ver", ver);
            body.put("ep", ep);
            body.put("nonce", V5Crypto.toB64(nonce));
            body.put("ct", V5Crypto.toB64(ct));
        } catch (JSONException e) {
            throw new IOException("Failed to serialize row envelope", e);
        }
        return execute(authed("/rows/" + id).put(RequestBody.create(body.toString(), JSON)).build());
    }

    /**
     * DELETE /rows/{id}?ver=N (AUTH_UI only, §9). The ver is the writer's last-seen;
     * a mismatch returns the current envelope for a rebase retry.
     */
    @NonNull
    public JSONObject deleteRow(@NonNull String id, long ver) throws IOException, ApiException {
        return execute(authed("/rows/" + id + "?ver=" + ver).delete().build());
    }

    // ------------------------------------------------------------------
    // WebSocket radar (§10).
    // ------------------------------------------------------------------

    /** Consumer callbacks for the WS radar. Invoked on OkHttp threads. */
    public interface RadarListener {

        /** A decrypted status frame (kind 0x01). Advisory only. */
        void onRadarStatus(@NonNull JSONObject status);

        /** A decrypted event frame (kind 0x02): ring / silenced / snoozed / exit_proof. */
        void onRadarEvent(@NonNull JSONObject event);

        /** Connection state changed (open / reconnected / lost). */
        void onRadarConnected(boolean connected);
    }

    /**
     * Self-healing /ws consumer: Authorization header on the upgrade (§4), AEAD frame
     * verification with the §10 AAD and replay window, jittered 300 s pings, and
     * reconnect with a jittered 30 s -> 600 s backoff.
     */
    public static final class Radar {

        public static final int PING_INTERVAL_SECONDS = 300;
        public static final int PING_JITTER_SECONDS = 60;
        public static final int MIN_BACKOFF_SECONDS = 30;
        public static final int MAX_BACKOFF_SECONDS = 600;
        public static final int EVENT_REPLAY_WINDOW_SECONDS = 120;

        private static final int FRAME_HEADER_LEN = 1 + 4 + V5Crypto.GCM_NONCE_LEN;
        private static final Random sJitter = new Random();

        private final V5Client mClient;
        private final byte[] mKC2u;
        private final RadarListener mListener;
        private final ScheduledExecutorService mScheduler =
            Executors.newSingleThreadScheduledExecutor(runnable -> {
                final Thread thread = new Thread(runnable, "clock-v5-radar");
                thread.setDaemon(true);
                return thread;
            });
        private final AtomicBoolean mClosed = new AtomicBoolean(false);
        private final AtomicInteger mFailures = new AtomicInteger(0);
        private volatile WebSocket mSocket;

        private Radar(@NonNull V5Client client, @NonNull byte[] kC2u, @NonNull RadarListener listener) {
            mClient = client;
            mKC2u = kC2u;
            mListener = listener;
            connect();
        }

        private void connect() {
            if (mClosed.get()) {
                return;
            }
            // §4: the upgrade carries the bearer header; the §4a sub-protocol form is the
            // browser-only equivalent and is unnecessary here.
            final Request request = mClient.authed("/ws").build();
            mSocket = mClient.mHttp.newWebSocket(request, new WebSocketListener() {
                @Override
                public void onOpen(@NonNull WebSocket webSocket, @NonNull Response response) {
                    mFailures.set(0);
                    mListener.onRadarConnected(true);
                    schedulePing(PING_INTERVAL_SECONDS + sJitter.nextInt(2 * PING_JITTER_SECONDS + 1)
                        - PING_JITTER_SECONDS);
                }

                @Override
                public void onMessage(@NonNull WebSocket webSocket, @NonNull ByteString bytes) {
                    handleFrame(bytes);
                }

                @Override
                public void onFailure(@NonNull WebSocket webSocket, @Nullable Throwable t,
                    @Nullable Response response) {
                    mListener.onRadarConnected(false);
                    scheduleReconnect();
                }

                @Override
                public void onClosed(@NonNull WebSocket webSocket, int code, @NonNull String reason) {
                    mListener.onRadarConnected(false);
                    scheduleReconnect();
                }
            });
        }

        private void handleFrame(@NonNull ByteString bytes) {
            final byte[] frame = bytes.toByteArray();
            if (frame.length <= FRAME_HEADER_LEN + V5Crypto.GCM_TAG_LEN) {
                return;
            }
            final int kind = frame[0] & 0xFF;
            if (kind != 0x01 && kind != 0x02) {
                return;
            }
            final long ts = ((frame[1] & 0xFFL) << 24) | ((frame[2] & 0xFFL) << 16)
                | ((frame[3] & 0xFFL) << 8) | (frame[4] & 0xFFL);

            // §10 replay window: reject on the authenticated ts.
            final long now = System.currentTimeMillis() / 1000L;
            if (Math.abs(now - ts) > EVENT_REPLAY_WINDOW_SECONDS) {
                return;
            }

            final byte[] nonce = Arrays.copyOfRange(frame, 5, 5 + V5Crypto.GCM_NONCE_LEN);
            final byte[] ct = Arrays.copyOfRange(frame, 5 + V5Crypto.GCM_NONCE_LEN, frame.length);
            final byte[] plain;
            try {
                plain = V5Crypto.gcmDecrypt(mKC2u, nonce, ct, V5Crypto.wsAad(kind, ts));
            } catch (GeneralSecurityException e) {
                // Not encrypted under our K_c2u: drop.
                return;
            }

            try {
                final JSONObject payload = new JSONObject(new String(plain, "UTF-8"));
                if (kind == 0x01) {
                    mListener.onRadarStatus(payload);
                } else {
                    mListener.onRadarEvent(payload);
                }
            } catch (Exception e) {
                // Undecodable plaintext: drop.
            }
        }

        private void schedulePing(long delaySeconds) {
            if (mClosed.get()) {
                return;
            }
            mScheduler.schedule(() -> {
                final WebSocket socket = mSocket;
                if (socket != null && !mClosed.get()) {
                    // §10: client ping every 300 s +- 60 s jitter. An empty binary frame is a
                    // valid WS frame and counts as connection activity for the server's
                    // WS_IDLE_CLOSE; protocol-level pings come from pingInterval above.
                    try {
                        socket.send(ByteString.EMPTY);
                    } catch (Exception ignored) {
                        // The socket died; onFailure drives the reconnect.
                    }
                    schedulePing(PING_INTERVAL_SECONDS + sJitter.nextInt(2 * PING_JITTER_SECONDS + 1)
                        - PING_JITTER_SECONDS);
                }
            }, delaySeconds, TimeUnit.SECONDS);
        }

        private void scheduleReconnect() {
            if (mClosed.get()) {
                return;
            }
            final int failures = mFailures.incrementAndGet();
            long backoff = MIN_BACKOFF_SECONDS;
            for (int i = 1; i < failures && backoff < MAX_BACKOFF_SECONDS; i++) {
                backoff *= 2;
            }
            backoff = Math.min(backoff, MAX_BACKOFF_SECONDS);
            final long delay = Math.max(1, (long) (backoff * (0.5 + sJitter.nextDouble())));
            mScheduler.schedule(this::connect, delay, TimeUnit.SECONDS);
        }

        /** Stops the radar permanently: no further reconnects are scheduled. */
        public void close() {
            mClosed.set(true);
            mScheduler.shutdownNow();
            final WebSocket socket = mSocket;
            if (socket != null) {
                try {
                    socket.close(1000, "client shutdown");
                } catch (Exception ignored) {
                    // Already closed.
                }
            }
        }
    }

    /** Opens the WS radar consumer for K_c2u frames. */
    @NonNull
    public Radar openRadar(@NonNull byte[] kC2u, @NonNull RadarListener listener) {
        return new Radar(this, kC2u.clone(), listener);
    }
}
