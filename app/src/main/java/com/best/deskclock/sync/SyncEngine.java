// SPDX-License-Identifier: GPL-3.0-only

package com.best.deskclock.sync;

import static com.best.deskclock.DeskClockApplication.getDefaultSharedPreferences;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.best.deskclock.alarms.AlarmStateManager;
import com.best.deskclock.base.AppExecutors;
import com.best.deskclock.provider.Alarm;
import com.best.deskclock.utils.LogUtils;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.text.DateFormat;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Engine for the clock-v5 sync integration.
 *
 * <p>v1 is deliberately one-sided to keep two-way merge hazards out: server rows are
 * upserted/deleted locally (a manifest walk honoring the §9a reader obligations), and local
 * edits to already-mirrored alarms are pushed as §9 PUTs with ver + 1 and a silent-rebase
 * retry (last-writer-wins per row id). Local-only alarms are never pushed, deleted, or
 * otherwise touched by the sync.</p>
 *
 * <p>Session keys live in RAM in this process-wide holder only; storing them in the Android
 * Keystore is deferred. After the process dies the user must re-unlock with the invite.</p>
 */
public final class SyncEngine {

    private static final String SYNC_PREFS_NAME = "clock_sync";

    private static final String PREF_SERVER_URL = "server_url";
    private static final String PREF_LAST_SYNC_AT = "last_sync_at";
    private static final String PREF_LAST_SYNC_RESULT = "last_sync_result";
    private static final String PREF_SERVER_ROW_COUNT = "server_row_count";

    /** Invoked on the main thread when an async operation finishes; null error means success. */
    public interface SyncCallback {
        void onFinished(@Nullable String error);
    }

    /** Unlocked session material. RAM only. */
    private static final class Session {

        final byte[] mAes1;
        final byte[] mKData;
        final byte[] mKC2u;
        final String mAuthUiHex;
        final long mEp;
        final V5Client mClient;
        V5Client.Radar mRadar;
        volatile boolean mStaleEpoch;
        volatile boolean mRadarConnected;
        volatile String mLastRadarStatus = "";

        Session(@NonNull byte[] aes1, @NonNull String authUiHex, long ep, @NonNull V5Client client) {
            mAes1 = aes1;
            mAuthUiHex = authUiHex;
            mEp = ep;
            mClient = client;
            mKData = V5Crypto.deriveSubkey(aes1, V5Crypto.DOMAIN_K_DATA);
            mKC2u = V5Crypto.deriveSubkey(aes1, V5Crypto.DOMAIN_K_C2U);
        }
    }

    private static volatile SyncEngine sInstance;

    private final Context mAppContext;
    private final SharedPreferences mPrefs;
    private final V5AlarmStore mStore;
    private final AtomicBoolean mRunning = new AtomicBoolean(false);
    private final AtomicBoolean mReschedule = new AtomicBoolean(false);

    /** §16: after a paced-out 429, suppress rounds for the remainder of the minute window. */
    private static final long RATE_LIMIT_COOLDOWN_MS = 60_000L;
    private volatile long mRateLimitedUntilMs;

    private Session mSession;

    private SyncEngine(@NonNull Context context) {
        mAppContext = context.getApplicationContext();
        mPrefs = mAppContext.getSharedPreferences(SYNC_PREFS_NAME, Context.MODE_PRIVATE);
        mStore = new V5AlarmStore(mPrefs);
    }

    @NonNull
    public static SyncEngine get(@NonNull Context context) {
        SyncEngine engine = sInstance;
        if (engine == null) {
            synchronized (SyncEngine.class) {
                engine = sInstance;
                if (engine == null) {
                    engine = new SyncEngine(context);
                    sInstance = engine;
                }
            }
        }
        return engine;
    }

    // ------------------------------------------------------------------
    // Configuration and state.
    // ------------------------------------------------------------------

    @NonNull
    public String getBaseUrl() {
        return mPrefs.getString(PREF_SERVER_URL, "");
    }

    public void setBaseUrl(@Nullable String url) {
        final String trimmed = url == null ? "" : url.trim();
        mPrefs.edit().putString(PREF_SERVER_URL, trimmed).apply();
    }

    public synchronized boolean isUnlocked() {
        return mSession != null && !mSession.mStaleEpoch;
    }

    public synchronized boolean isStale() {
        return mSession != null && mSession.mStaleEpoch;
    }

    // ------------------------------------------------------------------
    // Unlock chain (§8.6).
    // ------------------------------------------------------------------

    /**
     * Unlocks a session from an invite: parse + derive (Argon2id runs off the main thread),
     * fetch /config, compare epochs (mismatch = stale invite), then start the WS radar and
     * run an initial sync round.
     */
    public void unlockAsync(@NonNull String inviteJson, @Nullable String password,
        @Nullable SyncCallback callback) {
        AppExecutors.getBackgroundPool().execute(() -> {
            final String error = unlockLocked(inviteJson, password);
            if (callback != null) {
                AppExecutors.getMainThread().post(() -> callback.onFinished(error));
            }
        });
    }

    @Nullable
    private String unlockLocked(@NonNull String inviteJson, @Nullable String password) {
        final String baseUrl = getBaseUrl();
        if (baseUrl.isEmpty()) {
            return "No server URL configured";
        }

        final V5Crypto.Invite invite;
        try {
            invite = V5Crypto.parseInvite(inviteJson, password);
        } catch (V5Crypto.V5CryptoException e) {
            return e.getMessage();
        }

        final V5Client client = new V5Client(baseUrl, invite.mAuthUiHex);
        final long serverEp;
        try {
            final JSONObject config = client.getConfig();
            serverEp = config.optLong("ep", 0);
        } catch (IOException e) {
            return "Network error: " + e.getMessage();
        } catch (V5Client.ApiException e) {
            return "Server error: " + e.getMessage();
        }
        if (serverEp < 1 || serverEp > 0xFFFFFFFFL) {
            return "Server reported an invalid epoch";
        }
        if (serverEp != invite.mEp) {
            // §8.6: ep mismatch = the invite is stale; it must be re-issued.
            return "Invite is stale (epoch " + invite.mEp + " != server " + serverEp + ")";
        }

        synchronized (this) {
            stopRadarLocked();
            final Session session = new Session(invite.mAes1, invite.mAuthUiHex, invite.mEp, client);
            mSession = session;
            startRadarLocked(session);
        }

        // A fresh unlock clears any 429 cooldown: a new session must sync immediately.
        mRateLimitedUntilMs = 0L;
        syncNow(null);
        return null;
    }

    public synchronized void lock() {
        stopRadarLocked();
        mSession = null;
    }

    // ------------------------------------------------------------------
    // WS radar (§10): consume clock -> ui events.
    // ------------------------------------------------------------------

    private void startRadarLocked(@NonNull Session session) {
        session.mRadar = session.mClient.openRadar(session.mKC2u, new V5Client.RadarListener() {
            @Override
            public void onRadarStatus(@NonNull JSONObject status) {
                synchronized (SyncEngine.this) {
                    if (mSession == session) {
                        session.mLastRadarStatus = status.toString();
                    }
                }
            }

            @Override
            public void onRadarEvent(@NonNull JSONObject event) {
                handleRadarEvent(event);
            }

            @Override
            public void onRadarConnected(boolean connected) {
                synchronized (SyncEngine.this) {
                    if (mSession == session) {
                        session.mRadarConnected = connected;
                    }
                }
            }
        });
    }

    private synchronized void stopRadarLocked() {
        if (mSession != null && mSession.mRadar != null) {
            mSession.mRadar.close();
            mSession.mRadar = null;
        }
    }

    private void handleRadarEvent(@NonNull JSONObject event) {
        // §11: the phone sets enabled=false after the ring event for once-kind alarms.
        if (!"ring".equals(event.optString("event", ""))) {
            return;
        }
        final String almId = event.optString("alm", "");
        final String date = event.optString("date", "");
        final String occ = event.optString("occ", "");

        final Session session;
        synchronized (this) {
            session = mSession;
        }
        if (session == null || !V5AlarmStore.isValidRowId(almId) || date.isEmpty()) {
            return;
        }

        // Stateless occ binding (§10): the UI derives occ even without the frame.
        final String expected = V5Crypto.deriveOcc(session.mKC2u, almId, date);
        if (!expected.equals(occ)) {
            return;
        }

        AppExecutors.getDiskIO().execute(() -> suppressOnceAlarm(almId));
    }

    private void suppressOnceAlarm(@NonNull String almId) {
        final V5AlarmStore.SyncedRow row = mStore.find(almId);
        if (row == null) {
            return;
        }
        final Alarm alarm = mStore.loadLocalAlarm(mAppContext, row.mLocalId);
        if (alarm == null) {
            return;
        }
        final boolean once = alarm.daysOfWeek == null || alarm.daysOfWeek.getBits() == 0;
        if (!once || !alarm.enabled) {
            return;
        }

        alarm.enabled = false;
        alarm.updateAlarm(mAppContext.getContentResolver());
        AlarmStateManager.fixAlarmInstances(mAppContext, getDefaultSharedPreferences(mAppContext));
        mStore.markPendingPut(almId);
        requestSync(mAppContext);
    }

    // ------------------------------------------------------------------
    // Sync rounds.
    // ------------------------------------------------------------------

    /** Schedules a sync round if the engine is unlocked. Safe to call from any thread. */
    public static void requestSync(@NonNull Context context) {
        final SyncEngine engine = get(context);
        if (!engine.isUnlocked()) {
            return;
        }
        if (engine.mRunning.get()) {
            // A round is in flight; run another when it finishes to pick up racing edits.
            engine.mReschedule.set(true);
        } else {
            engine.syncNow(null);
        }
    }

    public void syncNow(@Nullable final SyncCallback callback) {
        if (System.currentTimeMillis() < mRateLimitedUntilMs) {
            // §16 cooldown after a paced-out 429: end rounds cleanly, never hammer.
            if (callback != null) {
                AppExecutors.getMainThread().post(
                    () -> callback.onFinished("Rate limited — will retry next sync"));
            }
            return;
        }
        if (!mRunning.compareAndSet(false, true)) {
            // A round is already in flight; request a follow-up round for this call.
            mReschedule.set(true);
            if (callback != null) {
                AppExecutors.getMainThread().post(() -> callback.onFinished("Sync already in progress"));
            }
            return;
        }
        AppExecutors.getBackgroundPool().execute(() -> {
            final String error = runSyncRound();
            if (callback != null) {
                AppExecutors.getMainThread().post(() -> callback.onFinished(error));
            }
        });
    }

    @Nullable
    private String runSyncRound() {
        // Not a blank final: each catch re-assigns after the try's own assignment.
        String error;
        try {
            error = doSync();
        } catch (IOException e) {
            recordResult("Network error: " + e.getMessage());
            error = e.getMessage();
        } catch (V5Client.ApiException e) {
            if (e.mRateLimited) {
                // §5/§16: the 429 survived the in-client pacing (Retry-After honored,
                // same row retried up to 3 times). End the round cleanly instead of
                // hammering: pending rows stay queued and the next sync round — user
                // action or resume — retries them. Drop any pending follow-up round
                // so an immediate re-trigger cannot turn into a request storm.
                mReschedule.set(false);
                mRateLimitedUntilMs = System.currentTimeMillis() + RATE_LIMIT_COOLDOWN_MS;
                recordResult("Rate limited — will retry next sync");
                error = null;
            } else if (e.mStaleEpoch) {
                // §5: a stale_epoch PUT means the config epoch moved; refetch /config and
                // flag the session stale when it truly moved (Type B rotation).
                refetchAfterStaleEpoch(sessionOfRound());
                recordResult("Stale epoch: " + e.getMessage());
                error = "stale epoch";
            } else {
                recordResult("Server error: " + e.getMessage());
                error = e.getMessage();
            }
        } catch (RuntimeException e) {
            LogUtils.e("Sync round crashed", e);
            recordResult("Sync failed: " + e.getMessage());
            error = e.getMessage();
        }

        mRunning.set(false);
        if (error == null && mReschedule.compareAndSet(true, false)) {
            syncNow(null);
        }
        return error;
    }

    @Nullable
    private String doSync() throws IOException, V5Client.ApiException {
        final Session session;
        synchronized (this) {
            session = mSession;
            if (session == null) {
                recordResult("Locked");
                return "Locked";
            }
            if (session.mStaleEpoch) {
                recordResult("Invite stale (epoch moved) — re-unlock required");
                return "stale epoch";
            }
        }

        // §3: clients MUST read /config at every sync session; ep is the write authority.
        final JSONObject config = session.mClient.getConfig();
        final long ep = config.optLong("ep", 0);
        if (ep < 1 || ep > 0xFFFFFFFFL) {
            recordResult("Server reported an invalid epoch");
            return "invalid epoch";
        }
        if (ep != session.mEp) {
            markSessionStale(session);
            recordResult("Server epoch moved to " + ep + " — a new invite is required");
            return "stale epoch";
        }

        // §9 GET /rows: the manifest is the live set (§9a R2).
        final JSONObject manifest = session.mClient.getRows();
        JSONArray rows = manifest.optJSONArray("rows");
        if (rows == null) {
            rows = new JSONArray();
        }

        final Set<String> liveIds = new HashSet<>();
        int serverRowCount = 0;
        for (int i = 0; i < rows.length(); i++) {
            final JSONObject row = rows.optJSONObject(i);
            if (row == null) {
                continue;
            }
            serverRowCount++;
            final String id = row.optString("id", "");
            if (!V5AlarmStore.isValidRowId(id)) {
                continue;
            }
            liveIds.add(id);
        }

        boolean localChanged = false;

        // Push local edits first (last-writer-wins per row id): pending rows already absent
        // from the manifest were deleted server-side and are dropped (§9a R2).
        localChanged |= pushPending(session, ep, liveIds);

        // Ingest newer rows (§9a R1 ver floor; §9a R3 keeps undecryptable caches).
        for (int i = 0; i < rows.length(); i++) {
            final JSONObject row = rows.optJSONObject(i);
            if (row == null) {
                continue;
            }
            final String id = row.optString("id", "");
            if (!liveIds.contains(id)) {
                continue;
            }
            localChanged |= ingestRow(session, id, row.optLong("ver", 0));
        }

        // §9a R2: mirrored ids absent from the manifest were deleted on the server.
        // Local-only alarms have no mapping and are never touched.
        for (V5AlarmStore.SyncedRow mapping : mStore.getSyncedRows()) {
            if (liveIds.contains(mapping.mAlmId)) {
                continue;
            }
            removeLocalMirror(mapping.mAlmId);
            localChanged = true;
            LogUtils.i("Sync: row " + mapping.mAlmId + " deleted on server; local mirror removed");
        }

        if (localChanged) {
            AlarmStateManager.fixAlarmInstances(mAppContext, getDefaultSharedPreferences(mAppContext));
        }

        mPrefs.edit()
            .putInt(PREF_SERVER_ROW_COUNT, serverRowCount)
            .apply();
        recordResult(null);
        return null;
    }

    /** Flags the session stale and stops the radar after a server epoch move (§9a R3). */
    private void markSessionStale(@NonNull Session session) {
        synchronized (this) {
            if (mSession == session) {
                session.mStaleEpoch = true;
                if (session.mRadar != null) {
                    session.mRadar.close();
                    session.mRadar = null;
                }
            }
        }
    }

    @Nullable
    private synchronized Session sessionOfRound() {
        return mSession;
    }

    /** Refetches /config after a stale_epoch error; flags the session when the epoch moved. */
    private void refetchAfterStaleEpoch(@Nullable Session session) {
        if (session == null) {
            return;
        }
        try {
            final long ep = session.mClient.getConfig().optLong("ep", 0);
            if (ep != session.mEp) {
                markSessionStale(session);
            }
        } catch (IOException | V5Client.ApiException e) {
            // Network issue; the next round re-checks the epoch at its start anyway.
            LogUtils.w("Sync: stale-epoch refetch failed: " + e.getMessage());
        }
    }

    /**
     * Ingests one manifest row. Returns true if the local alarm table changed.
     * §9a R1: skip when the manifest ver is not newer; on arrival a stale envelope is
     * re-fetched once, then the cache is kept. §9a R3: rows that fail to decrypt are
     * kept from cache, never purged.
     */
    private boolean ingestRow(@NonNull Session session, @NonNull String id, long manifestVer)
        throws IOException, V5Client.ApiException {
        final V5AlarmStore.SyncedRow cached = mStore.find(id);
        if (cached != null && manifestVer > 0 && manifestVer <= cached.mVer) {
            return false;
        }

        JSONObject envelope = session.mClient.getRow(id);
        long ver = envelope.optLong("ver", 0);
        if (cached != null && ver <= cached.mVer) {
            // The server served a stale envelope under a fresh manifest ver: refetch once,
            // then keep the cache (§9a R1).
            envelope = session.mClient.getRow(id);
            ver = envelope.optLong("ver", 0);
            if (ver <= cached.mVer) {
                LogUtils.w("Sync: stale envelope for " + id + "; keeping the local cache");
                return false;
            }
        }

        final V5AlarmStore.AlarmPayload payload = decryptRow(session, envelope);
        if (payload == null) {
            // §9a R3: keep the last decryptable cache and retry on the next session.
            LogUtils.w("Sync: row " + id + " failed to decrypt; keeping the local cache");
            return false;
        }

        return applyServerRow(session, id, envelope, payload);
    }

    /** Decrypts and validates an envelope; null when it fails to decrypt or is corrupted. */
    @Nullable
    private V5AlarmStore.AlarmPayload decryptRow(@NonNull Session session, @NonNull JSONObject envelope) {
        try {
            final String id = envelope.getString("id");
            final long ver = envelope.getLong("ver");
            final long ep = envelope.getLong("ep");
            final byte[] nonce = V5Crypto.fromB64(envelope.getString("nonce"));
            final byte[] ct = V5Crypto.fromB64(envelope.getString("ct"));
            if (nonce.length != V5Crypto.GCM_NONCE_LEN
                || ct.length <= V5Crypto.GCM_TAG_LEN
                || ct.length > V5Crypto.ROW_CT_MAX) {
                return null;
            }
            final byte[] plain = V5Crypto.gcmDecrypt(session.mKData, nonce, ct, V5Crypto.rowAad(id, ver, ep));
            return V5AlarmStore.payloadFromJson(new String(plain, StandardCharsets.UTF_8));
        } catch (JSONException | GeneralSecurityException | IllegalArgumentException e) {
            return null;
        }
    }

    /** Upserts a decrypted server row into the local alarm table. */
    private boolean applyServerRow(@NonNull Session session, @NonNull String id, @NonNull JSONObject envelope,
        @NonNull V5AlarmStore.AlarmPayload payload) {
        final long ver = envelope.optLong("ver", 0);
        final long ep = envelope.optLong("ep", 0);
        final V5AlarmStore.SyncedRow cached = mStore.find(id);

        if (cached == null) {
            // §11: the phone enforces the cap of 12 alarms by evicting the oldest disabled row.
            if (!makeRoomForServerAlarm(session)) {
                LogUtils.w("Sync: alarm cap reached; ignoring server row " + id);
                return false;
            }
            final long localId = mStore.createLocalAlarm(mAppContext, payload);
            mStore.record(id, localId, ver, ep);
            mStore.clearPending(id);
            return true;
        }

        final boolean updated = mStore.updateLocalAlarm(mAppContext, cached.mLocalId, payload);
        if (updated) {
            mStore.record(id, cached.mLocalId, ver, ep);
        } else {
            // The local mirror vanished (user deleted the provider row directly); recreate it.
            final long localId = mStore.createLocalAlarm(mAppContext, payload);
            mStore.record(id, localId, ver, ep);
        }
        mStore.clearPending(id);
        return true;
    }

    /**
     * Enforces the §11 cap: at most 12 mirrored alarms. Evicts the oldest disabled mirrored
     * row (lowest ver wins the "oldest" tie) locally and server-side. Returns false when
     * every mirror is enabled and no room can be made.
     */
    private boolean makeRoomForServerAlarm(@NonNull Session session) {
        final List<V5AlarmStore.SyncedRow> rows = mStore.getSyncedRows();
        if (rows.size() < V5AlarmStore.ALARM_CAP) {
            return true;
        }

        V5AlarmStore.SyncedRow victim = null;
        for (V5AlarmStore.SyncedRow row : rows) {
            if (!isRowEligibleForEviction(row)) {
                // Enabled mirrors are never evicted; only disabled ones are (§11).
                continue;
            }
            if (victim == null || row.mVer < victim.mVer) {
                victim = row;
            }
        }
        if (victim == null) {
            return false;
        }

        // Evict: delete the server row (ver-conditioned, best effort) and the local mirror.
        try {
            session.mClient.deleteRow(victim.mAlmId, victim.mVer);
        } catch (IOException | V5Client.ApiException e) {
            LogUtils.w("Sync: eviction DELETE failed for " + victim.mAlmId + ": " + e.getMessage());
        }
        removeLocalMirror(victim.mAlmId);
        LogUtils.i("Sync: evicted oldest disabled alarm row " + victim.mAlmId + " (cap "
            + V5AlarmStore.ALARM_CAP + ")");
        return true;
    }

    /** §11: only disabled mirrored rows are eviction candidates. */
    private boolean isRowEligibleForEviction(@NonNull V5AlarmStore.SyncedRow row) {
        final Alarm alarm = mStore.loadLocalAlarm(mAppContext, row.mLocalId);
        return alarm != null && !alarm.enabled;
    }

    /** Removes the local mirror (alarm + mapping + pending op) for a server row id. */
    private void removeLocalMirror(@NonNull String almId) {
        final V5AlarmStore.SyncedRow row = mStore.find(almId);
        if (row != null) {
            mStore.deleteLocalAlarm(mAppContext, row.mLocalId);
        }
        mStore.remove(almId);
        mStore.clearPending(almId);
    }

    // ------------------------------------------------------------------
    // Push path (§9 PUT arbitration, silent rebase, stale_epoch, 429).
    // ------------------------------------------------------------------

    /**
     * Pushes pending local operations. Returns true if the local alarm table changed.
     * Errors (stale_epoch, 429, silent 404) abort the round and are retried later.
     */
    private boolean pushPending(@NonNull Session session, long ep, @NonNull Set<String> liveIds)
        throws IOException, V5Client.ApiException {
        boolean localChanged = false;

        for (String almId : mStore.getPendingIds()) {
            final JSONObject op = mStore.getPendingOp(almId);
            if (op == null) {
                continue;
            }
            final boolean isDelete = "del".equals(op.optString("op", "put"));

            if (!liveIds.contains(almId)) {
                // §9a R2: the row is already gone server-side; drop the mirror, never resurrect.
                removeLocalMirror(almId);
                localChanged = true;
                continue;
            }

            if (isDelete) {
                localChanged |= pushDelete(session, almId, op.optLong("ver", 0));
            } else {
                pushPut(session, almId, ep);
            }
        }

        return localChanged;
    }

    /** DELETE with one rebase retry (§9); 200 bodies are classified strictly (S52 parity). */
    private boolean pushDelete(@NonNull Session session, @NonNull String almId, long ver)
        throws IOException, V5Client.ApiException {
        JSONObject response = session.mClient.deleteRow(almId, ver);
        V5WritePolicy.DeleteOutcome outcome = V5WritePolicy.interpretDeleteResponse(response);
        if (outcome == V5WritePolicy.DeleteOutcome.REBASE) {
            // Rebase: the stored ver differs; re-delete against the returned ver once.
            response = session.mClient.deleteRow(almId, V5WritePolicy.verOf(response));
            outcome = V5WritePolicy.interpretDeleteResponse(response);
            if (outcome == V5WritePolicy.DeleteOutcome.REBASE) {
                // Still conflicting: keep the pending delete with the new base ver.
                mStore.markPendingDelete(almId, V5WritePolicy.verOf(response));
                return false;
            }
        }
        if (outcome == V5WritePolicy.DeleteOutcome.DELETED_OK
            || outcome == V5WritePolicy.DeleteOutcome.ABSENT_FLOOR) {
            // Gone now, already gone (idempotent), or absent with the maxver floor kept (§6).
            removeLocalMirror(almId);
            return true;
        }
        // Unrecognized 200 body (string ver, error object, ...): never success.
        throw new IOException("DELETE " + almId + ": unrecognized 200 body");
    }

    /**
     * PUT a locally edited alarm. The rewrite is based on the current server envelope so
     * that require_exit (payload-only, no local column) survives, and so that a concurrent
     * writer is rebased onto cleanly: ver = returned ver + 1, once (last-writer-wins, §13).
     */
    private void pushPut(@NonNull Session session, @NonNull String almId, long ep)
        throws IOException, V5Client.ApiException {
        final V5AlarmStore.SyncedRow row = mStore.find(almId);
        if (row == null) {
            mStore.clearPending(almId);
            return;
        }
        final Alarm alarm = mStore.loadLocalAlarm(mAppContext, row.mLocalId);
        if (alarm == null) {
            // The local alarm is gone; treat the edit as a delete on the next round.
            mStore.markPendingDelete(almId, row.mVer);
            return;
        }
        if (alarm.hour < V5AlarmStore.MIN_HOUR) {
            // §11: the 05:00 floor is client-enforced; such alarms are never uploaded.
            LogUtils.w("Sync: alarm " + almId + " is before the 05:00 floor; not uploaded");
            mStore.clearPending(almId);
            return;
        }

        long baseVer = 0;
        boolean requireExit = false;
        try {
            final JSONObject envelope = session.mClient.getRow(almId);
            baseVer = envelope.optLong("ver", 0);
            final V5AlarmStore.AlarmPayload server = decryptRow(session, envelope);
            if (server != null) {
                requireExit = server.mRequireExit;
            }
        } catch (V5Client.ApiException e) {
            if (!e.mNotFound) {
                throw e;
            }
            // Absent between manifest and fetch: R2 drops the mirror on the manifest pass.
        }

        final V5AlarmStore.AlarmPayload payload = V5AlarmStore.fromAlarm(alarm, requireExit);
        final boolean accepted = putWithRebase(session, almId, payload, baseVer + 1, ep, row.mLocalId);
        if (!accepted) {
            LogUtils.w("Sync: PUT for " + almId + " rebased twice; retrying on the next sync");
        }
    }

    /** PUT with a single silent-rebase retry; returns true when the row was accepted. */
    private boolean putWithRebase(@NonNull Session session, @NonNull String id,
        @NonNull V5AlarmStore.AlarmPayload payload, long ver, long ep, long localId)
        throws IOException, V5Client.ApiException {
        for (int attempt = 0; attempt < 2; attempt++) {
            final byte[] nonce = V5Crypto.randomBytes(V5Crypto.GCM_NONCE_LEN);
            final byte[] ct;
            try {
                final JSONObject payloadJson = V5AlarmStore.payloadToJson(payload);
                ct = V5Crypto.gcmEncrypt(session.mKData, nonce,
                    payloadJson.toString().getBytes(StandardCharsets.UTF_8), V5Crypto.rowAad(id, ver, ep));
            } catch (JSONException e) {
                throw new IOException("Failed to serialize the alarm payload", e);
            }

            final JSONObject response = session.mClient.putRow(id, ver, ep, nonce, ct);
            final V5WritePolicy.PutOutcome outcome = V5WritePolicy.interpretPutResponse(
                ver, V5Crypto.toB64(nonce), V5Crypto.toB64(ct), response);
            if (outcome == V5WritePolicy.PutOutcome.STORED) {
                // Accepted: the body echoes our ver AND nonce AND ct, so the equal-ver
                // 200 is our own stored envelope, not another writer's row (§9).
                mStore.record(id, localId, ver, ep);
                mStore.clearPending(id);
                return true;
            }
            if (outcome == V5WritePolicy.PutOutcome.REBASE_DELETED) {
                // The row is gone server-side; the manifest pass (§9a R2) drops the mirror.
                return false;
            }
            if (outcome == V5WritePolicy.PutOutcome.REBASE_LIVE) {
                // Silent rebase (§9): another writer's row (or a same-ver different
                // envelope) won; re-apply the local intent once on top of it.
                ver = V5WritePolicy.verOf(response) + 1;
                continue;
            }
            // Unrecognized 200 body: never treat as success.
            throw new IOException("PUT " + id + ": unrecognized 200 body");
        }
        return false;
    }

    // ------------------------------------------------------------------
    // Hooks from the alarm save/delete paths.
    // ------------------------------------------------------------------

    /** Called after a local alarm was added or updated; marks mirrored rows dirty. */
    public void onAlarmSaved(@NonNull Context context, @NonNull Alarm alarm) {
        final V5AlarmStore.SyncedRow row = mStore.findByLocalId(alarm.id);
        if (row != null) {
            mStore.markPendingPut(row.mAlmId);
            requestSync(context);
        }
    }

    /** Called when a local alarm is about to be deleted; queues a ver-conditioned DELETE. */
    public void onAlarmDeleted(@NonNull Context context, @NonNull Alarm alarm) {
        final V5AlarmStore.SyncedRow row = mStore.findByLocalId(alarm.id);
        if (row != null) {
            mStore.markPendingDelete(row.mAlmId, row.mVer);
            requestSync(context);
        }
    }

    // ------------------------------------------------------------------
    // Status.
    // ------------------------------------------------------------------

    private void recordResult(@Nullable String error) {
        mPrefs.edit()
            .putLong(PREF_LAST_SYNC_AT, System.currentTimeMillis())
            .putString(PREF_LAST_SYNC_RESULT, error == null ? "OK" : error)
            .apply();
    }

    /** Human-readable status line for the settings screen. */
    @NonNull
    public String getStatusLine() {
        final StringBuilder builder = new StringBuilder();
        synchronized (this) {
            final Session session = mSession;
            if (session == null) {
                builder.append("Locked — paste an invite and unlock");
            } else if (session.mStaleEpoch) {
                builder.append("Stale epoch — a new invite is required");
            } else {
                builder.append("Unlocked · epoch ").append(session.mEp)
                    .append(" · radar ").append(session.mRadarConnected ? "connected" : "disconnected");
                if (!session.mLastRadarStatus.isEmpty()) {
                    builder.append('\n').append("Clock: ").append(session.mLastRadarStatus);
                }
            }
        }

        final long lastSync = mPrefs.getLong(PREF_LAST_SYNC_AT, 0);
        if (lastSync > 0) {
            builder.append('\n').append("Last sync: ")
                .append(DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
                    .format(new Date(lastSync)))
                .append(" — ")
                .append(mPrefs.getString(PREF_LAST_SYNC_RESULT, ""));
        } else {
            builder.append('\n').append("Last sync: never");
        }

        builder.append('\n').append("Server rows: ").append(mPrefs.getInt(PREF_SERVER_ROW_COUNT, 0))
            .append(" · Mirrored alarms: ").append(mStore.getSyncedRows().size())
            .append('/').append(V5AlarmStore.ALARM_CAP);
        return builder.toString();
    }
}
