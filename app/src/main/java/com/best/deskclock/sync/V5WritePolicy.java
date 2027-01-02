// SPDX-License-Identifier: GPL-3.0-only

package com.best.deskclock.sync;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import org.json.JSONObject;

import java.math.BigDecimal;
import java.math.BigInteger;

/**
 * Pure decision tables for the §9 write surface (PUT / DELETE 200-body
 * interpretation), extracted from {@link SyncEngine} so the classification is
 * unit-testable without Android. Behavior mirrors the JS reference client
 * (client/lib/sync.js writeRow / deleteRow).
 */
final class V5WritePolicy {

    private V5WritePolicy() {
    }

    /** Classification of a PUT 200 body (§9). */
    enum PutOutcome {
        /** Our envelope was stored: the body echoes the submitted ver/nonce/ct. */
        STORED,
        /** Another writer's live row won the race: adopt it, re-apply at its ver + 1. */
        REBASE_LIVE,
        /** The row is absent server-side; the body carries the maxver floor (§6). */
        REBASE_DELETED,
        /** 200 with a body that is none of the legal §9 shapes; never success. */
        BAD_RESPONSE
    }

    /** Classification of a DELETE 200 body (§9). */
    enum DeleteOutcome {
        /** 200 {}: the row is gone now or was already absent (idempotent). */
        DELETED_OK,
        /** 200 {id, ver, deleted:true}: absent; ver is the surviving maxver floor. */
        ABSENT_FLOOR,
        /** 200 with a full envelope: stored.ver differs; re-delete against its ver. */
        REBASE,
        /** 200 with a body that is none of the legal §9 shapes; never success. */
        BAD_RESPONSE
    }

    /**
     * Classifies a PUT 200 body.
     *
     * <p>The equal-ver case is ambiguous on the wire: the server returns "the current
     * envelope" both for our own accepted write and for a rebase onto another writer's
     * row that happens to sit at the very same ver. Envelope identity decides:</p>
     *
     * <pre>stored IFF body.ver == submittedVer AND body.deleted != true
     *          AND body.nonce == submittedNonce AND body.ct == submittedCt</pre>
     *
     * <p>Everything else with an integer ver is a rebase onto the live server row
     * (adopt it, re-apply the local intent at ver + 1); a {@code deleted:true} body is
     * the absent-row maxver floor; a missing or non-integer ver is an unrecognized
     * body (never success). Same rule as the JS reference client's writeRow.</p>
     */
    @NonNull
    static PutOutcome interpretPutResponse(long submittedVer, @Nullable String submittedNonceB64,
        @Nullable String submittedCtB64, @Nullable JSONObject body) {
        if (body == null) {
            return PutOutcome.BAD_RESPONSE;
        }
        if (Boolean.TRUE.equals(body.opt("deleted"))) {
            return PutOutcome.REBASE_DELETED;
        }
        final Long ver = jsonInteger(body.opt("ver"));
        if (ver == null) {
            return PutOutcome.BAD_RESPONSE;
        }
        if (ver == submittedVer
            && strEq(body.optString("nonce", null), submittedNonceB64)
            && strEq(body.optString("ct", null), submittedCtB64)) {
            return PutOutcome.STORED;
        }
        return PutOutcome.REBASE_LIVE;
    }

    /**
     * Classifies a DELETE 200 body (S52 parity with the JS reference deleteRow).
     * Legal bodies are exactly: {@code {}} (idempotent delete), a full envelope
     * {@code {id, ver, ep, nonce, ct}} (rebase: re-delete against ver), and the
     * absent-row marker {@code {id, ver, deleted:true}} (maxver floor). String vers,
     * error objects and anything else are bad responses, never success.
     */
    @NonNull
    static DeleteOutcome interpretDeleteResponse(@Nullable JSONObject body) {
        if (body == null) {
            return DeleteOutcome.BAD_RESPONSE;
        }
        if (body.length() == 0) {
            return DeleteOutcome.DELETED_OK;
        }
        final Long ver = jsonInteger(body.opt("ver"));
        if (ver == null) {
            return DeleteOutcome.BAD_RESPONSE;
        }
        if (Boolean.TRUE.equals(body.opt("deleted"))) {
            return DeleteOutcome.ABSENT_FLOOR;
        }
        return DeleteOutcome.REBASE;
    }

    /** The ver carried by a rebase / floor body; 0 when absent (defensive). */
    static long verOf(@Nullable JSONObject body) {
        if (body == null) {
            return 0L;
        }
        final Long ver = jsonInteger(body.opt("ver"));
        return ver == null ? 0L : ver;
    }

    /** The JSON value as an integer, or null when absent / fractional / non-numeric. */
    @Nullable
    private static Long jsonInteger(@Nullable Object value) {
        if (value instanceof Integer || value instanceof Long || value instanceof BigInteger) {
            return ((Number) value).longValue();
        }
        if (value instanceof Double || value instanceof Float || value instanceof BigDecimal) {
            // JS Number.isInteger parity: 5.0 is an integer, 5.5 is not.
            final double d = ((Number) value).doubleValue();
            if (!Double.isNaN(d) && !Double.isInfinite(d) && d == Math.rint(d)
                && d >= Long.MIN_VALUE && d <= Long.MAX_VALUE) {
                return (long) d;
            }
        }
        return null;
    }

    /** Null-safe string equality (a null body field never equals a submitted value). */
    private static boolean strEq(@Nullable String a, @Nullable String b) {
        return a != null && a.equals(b);
    }
}
