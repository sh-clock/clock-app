// SPDX-License-Identifier: GPL-3.0-only

package com.best.deskclock.sync;

import static com.best.deskclock.DeskClockApplication.getDefaultSharedPreferences;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.best.deskclock.alarms.AlarmStateManager;
import com.best.deskclock.data.Weekdays;
import com.best.deskclock.provider.Alarm;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Maps alarms between the local provider and clock-v5 "alm:{uuid4}" rows (protocol §11).
 *
 * <p>Payload mapping: a repeating local alarm becomes kind "weekly" with the days bitmask
 * (the local {@link Weekdays} encoding is bit0=Mon .. bit6=Sun, identical to §11); a
 * non-repeating alarm becomes kind "once" with the date built from the alarm's year/month/day
 * (provider months are zero-based, protocol dates are calendar dates). "require_exit" has no
 * local column and is payload-only: the sync engine carries it across rewrites by reading it
 * from the current server envelope before a PUT.</p>
 *
 * <p>Client-enforced conventions (§11, §16): at most 12 mirrored alarms (the oldest disabled
 * row is evicted) and a 05:00 floor — payloads with hh &lt; 5 are treated as corrupted and
 * ignored, and local alarms before 05:00 are never uploaded.</p>
 */
public final class V5AlarmStore {

    public static final String ROW_PREFIX = "alm:";
    public static final int ALARM_CAP = 12;
    public static final int MIN_HOUR = 5;

    private static final String PREF_MAPPINGS = "sync_row_mappings";
    private static final String PREF_PENDING = "sync_pending_ops";

    /** A decoded and validated §11 alarm payload. */
    public static final class AlarmPayload {

        public String mKind;
        public int mDays;
        public String mDate;
        public int mHour;
        public int mMinute;
        public String mLabel;
        public boolean mEnabled;
        public boolean mRequireExit;
    }

    /** A locally mirrored server row. */
    public static final class SyncedRow {

        public String mAlmId;
        public long mLocalId;
        public long mVer;
        public long mEp;
    }

    private final SharedPreferences mPrefs;

    public V5AlarmStore(@NonNull SharedPreferences prefs) {
        mPrefs = prefs;
    }

    // ------------------------------------------------------------------
    // Row id validation (§6: ASCII, 1..64 chars, charset [a-z0-9:-]).
    // ------------------------------------------------------------------

    public static boolean isValidRowId(@Nullable String id) {
        return id != null && id.startsWith(ROW_PREFIX) && id.length() <= 64
            && id.matches("[a-z0-9:-]+");
    }

    // ------------------------------------------------------------------
    // alm:{uuid} <-> local alarm id mappings (non-secret, prefs-backed).
    // ------------------------------------------------------------------

    @NonNull
    private JSONObject mappingsJson() {
        return readJson(PREF_MAPPINGS);
    }

    @NonNull
    public List<SyncedRow> getSyncedRows() {
        final List<SyncedRow> rows = new ArrayList<>();
        final JSONObject root = mappingsJson();
        final JSONArray keys = root.names();
        if (keys == null) {
            return rows;
        }
        for (int i = 0; i < keys.length(); i++) {
            final String almId = keys.optString(i, null);
            final JSONObject entry = almId == null ? null : root.optJSONObject(almId);
            if (entry == null) {
                continue;
            }
            final SyncedRow row = new SyncedRow();
            row.mAlmId = almId;
            row.mLocalId = entry.optLong("localId", -1);
            row.mVer = entry.optLong("ver", 0);
            row.mEp = entry.optLong("ep", 0);
            rows.add(row);
        }
        return rows;
    }

    @Nullable
    public SyncedRow find(@NonNull String almId) {
        for (SyncedRow row : getSyncedRows()) {
            if (row.mAlmId.equals(almId)) {
                return row;
            }
        }
        return null;
    }

    @Nullable
    public SyncedRow findByLocalId(long localId) {
        for (SyncedRow row : getSyncedRows()) {
            if (row.mLocalId == localId) {
                return row;
            }
        }
        return null;
    }

    public void record(@NonNull String almId, long localId, long ver, long ep) {
        final JSONObject root = mappingsJson();
        final JSONObject entry = new JSONObject();
        try {
            entry.put("localId", localId);
            entry.put("ver", ver);
            entry.put("ep", ep);
            root.put(almId, entry);
            writeJson(PREF_MAPPINGS, root);
        } catch (JSONException e) {
            // Only serializable primitives are stored; this cannot happen.
        }
    }

    public void remove(@NonNull String almId) {
        final JSONObject root = mappingsJson();
        root.remove(almId);
        writeJson(PREF_MAPPINGS, root);
    }

    // ------------------------------------------------------------------
    // Pending local operations ({"op":"put"} or {"op":"del","ver":N}).
    // ------------------------------------------------------------------

    @NonNull
    private JSONObject pendingJson() {
        return readJson(PREF_PENDING);
    }

    @NonNull
    public List<String> getPendingIds() {
        final List<String> ids = new ArrayList<>();
        final JSONArray keys = pendingJson().names();
        if (keys != null) {
            for (int i = 0; i < keys.length(); i++) {
                final String id = keys.optString(i, null);
                if (id != null) {
                    ids.add(id);
                }
            }
        }
        return ids;
    }

    @Nullable
    public JSONObject getPendingOp(@NonNull String almId) {
        return pendingJson().optJSONObject(almId);
    }

    public void markPendingPut(@NonNull String almId) {
        final JSONObject root = pendingJson();
        final JSONObject op = new JSONObject();
        try {
            op.put("op", "put");
            root.put(almId, op);
            writeJson(PREF_PENDING, root);
        } catch (JSONException e) {
            // Cannot happen.
        }
    }

    public void markPendingDelete(@NonNull String almId, long ver) {
        final JSONObject root = pendingJson();
        final JSONObject op = new JSONObject();
        try {
            op.put("op", "del");
            op.put("ver", ver);
            root.put(almId, op);
            writeJson(PREF_PENDING, root);
        } catch (JSONException e) {
            // Cannot happen.
        }
    }

    public void clearPending(@NonNull String almId) {
        final JSONObject root = pendingJson();
        root.remove(almId);
        writeJson(PREF_PENDING, root);
    }

    @NonNull
    private JSONObject readJson(@NonNull String key) {
        try {
            return new JSONObject(mPrefs.getString(key, "{}"));
        } catch (JSONException e) {
            return new JSONObject();
        }
    }

    private void writeJson(@NonNull String key, @NonNull JSONObject value) {
        mPrefs.edit().putString(key, value.toString()).apply();
    }

    // ------------------------------------------------------------------
    // Payload <-> local alarm mapping.
    // ------------------------------------------------------------------

    /** Decodes and validates a §11 payload; returns null when corrupted (incl. hh < 5, §11). */
    @Nullable
    public static AlarmPayload payloadFromJson(@Nullable String json) {
        if (json == null) {
            return null;
        }
        try {
            final JSONObject root = new JSONObject(json);
            final AlarmPayload payload = new AlarmPayload();
            payload.mKind = root.optString("kind", "");
            if (!"weekly".equals(payload.mKind) && !"once".equals(payload.mKind)) {
                return null;
            }
            payload.mHour = root.optInt("hh", -1);
            payload.mMinute = root.optInt("mm", -1);
            if (payload.mHour < 0 || payload.mHour > 23 || payload.mMinute < 0 || payload.mMinute > 59) {
                return null;
            }
            if (payload.mHour < MIN_HOUR) {
                // §11: a decrypted alarm before the 05:00 floor is corrupted and ignored.
                return null;
            }
            payload.mLabel = root.optString("label", "");
            payload.mEnabled = root.optBoolean("enabled", false);
            payload.mRequireExit = root.optBoolean("require_exit", false);
            if ("weekly".equals(payload.mKind)) {
                payload.mDays = root.optInt("days", -1);
                if (payload.mDays < 0 || payload.mDays > 127) {
                    return null;
                }
                payload.mDate = "";
            } else {
                payload.mDays = 0;
                payload.mDate = root.optString("date", "");
                if (!payload.mDate.matches("\\d{4}-\\d{2}-\\d{2}")) {
                    return null;
                }
            }
            return payload;
        } catch (JSONException e) {
            return null;
        }
    }

    @NonNull
    public static JSONObject payloadToJson(@NonNull AlarmPayload payload) throws JSONException {
        final JSONObject root = new JSONObject();
        root.put("kind", payload.mKind);
        root.put("days", payload.mDays);
        if ("once".equals(payload.mKind)) {
            root.put("date", payload.mDate);
        }
        root.put("hh", payload.mHour);
        root.put("mm", payload.mMinute);
        root.put("label", payload.mLabel);
        root.put("enabled", payload.mEnabled);
        root.put("require_exit", payload.mRequireExit);
        return root;
    }

    /** Builds a §11 payload from a local alarm; require_exit is carried by the caller. */
    @NonNull
    public static AlarmPayload fromAlarm(@NonNull Alarm alarm, boolean requireExit) {
        final AlarmPayload payload = new AlarmPayload();
        final int days = alarm.daysOfWeek == null ? 0 : alarm.daysOfWeek.getBits();
        payload.mKind = days != 0 ? "weekly" : "once";
        payload.mDays = days;
        payload.mDate = "";
        if ("once".equals(payload.mKind)) {
            // Provider months are zero-based (Calendar convention).
            payload.mDate = String.format(Locale.US, "%04d-%02d-%02d", alarm.year, alarm.month + 1, alarm.day);
        }
        payload.mHour = alarm.hour;
        payload.mMinute = alarm.minutes;
        payload.mLabel = alarm.label == null ? "" : alarm.label;
        payload.mEnabled = alarm.enabled;
        payload.mRequireExit = requireExit;
        return payload;
    }

    /** Applies a §11 payload onto a local alarm in memory; the caller persists it. */
    public static void applyToAlarm(@NonNull AlarmPayload payload, @NonNull Alarm alarm) {
        alarm.hour = payload.mHour;
        alarm.minutes = payload.mMinute;
        alarm.label = payload.mLabel;
        alarm.enabled = payload.mEnabled;
        if ("weekly".equals(payload.mKind)) {
            alarm.daysOfWeek = Weekdays.fromBits(payload.mDays);
        } else {
            alarm.daysOfWeek = Weekdays.NONE;
            final String[] parts = payload.mDate.split("-");
            if (parts.length == 3) {
                alarm.year = Integer.parseInt(parts[0]);
                alarm.month = Integer.parseInt(parts[1]) - 1;
                alarm.day = Integer.parseInt(parts[2]);
            }
        }
    }

    // ------------------------------------------------------------------
    // Local CRUD against the alarm provider.
    // ------------------------------------------------------------------

    @Nullable
    public Alarm loadLocalAlarm(@NonNull Context context, long localId) {
        return Alarm.getAlarm(context.getContentResolver(), localId);
    }

    public long createLocalAlarm(@NonNull Context context, @NonNull AlarmPayload payload) {
        final Alarm alarm = new Alarm();
        applyToAlarm(payload, alarm);
        alarm.addAlarm(context.getContentResolver());
        return alarm.id;
    }

    public boolean updateLocalAlarm(@NonNull Context context, long localId, @NonNull AlarmPayload payload) {
        final Alarm alarm = loadLocalAlarm(context, localId);
        if (alarm == null) {
            return false;
        }
        applyToAlarm(payload, alarm);
        alarm.updateAlarm(context.getContentResolver());
        return true;
    }

    public void deleteLocalAlarm(@NonNull Context context, long localId) {
        AlarmStateManager.deleteAllInstances(context, getDefaultSharedPreferences(context), localId);
        Alarm.deleteAlarm(context.getContentResolver(), localId);
    }
}
