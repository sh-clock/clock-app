// SPDX-License-Identifier: GPL-3.0-only

package com.best.deskclock.sync;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Crypto helpers for the clock-v5 encrypted sync protocol (PROTOCOL_v5.1).
 *
 * <p>Implements the key hierarchy of §3: an invite (§8.6) yields the AES1 master key, either
 * directly (passwordless variant) or by unwrapping it with an Argon2id-derived KEK; the subkeys
 * K_data / K_c2u / AUTH_UI are derived with HKDF-SHA256 (ikm = AES1, salt = "", info =
 * "clock-v5/&lt;domain&gt;"). Row envelopes use AES-256-GCM with the AAD of §6, WS radar frames
 * the AAD of §10.</p>
 *
 * <p>All key material handled here is RAM-only and never persisted or logged.</p>
 */
public final class V5Crypto {

    public static final int PASSWORD_LEN_MIN = 40;
    public static final int MASTER_KEY_LEN = 32;
    public static final int AUTH_TOKEN_LEN = 32;
    public static final int GCM_NONCE_LEN = 12;
    public static final int GCM_TAG_LEN = 16;
    public static final int WRAPPED_LEN = GCM_NONCE_LEN + MASTER_KEY_LEN + GCM_TAG_LEN;
    public static final int KDF_SALT_LEN = 16;
    public static final int ROW_CT_MAX = 65536;

    public static final String DOMAIN_K_DATA = "K_data";
    public static final String DOMAIN_K_C2U = "K_c2u";
    public static final String DOMAIN_AUTH_UI = "AUTH_UI";

    private static final String KEY_INFO_PREFIX = "clock-v5/";
    private static final byte[] EMPTY_SALT = new byte[0];
    private static final byte[] BOOT_AAD = "boot".getBytes(StandardCharsets.US_ASCII);

    private static final SecureRandom sRandom = new SecureRandom();

    private V5Crypto() { }

    /** Raised when an invite cannot be parsed or unlocked (bad JSON, wrong password, ep mismatch). */
    public static final class V5CryptoException extends Exception {

        public V5CryptoException(@NonNull String message) {
            super(message);
        }

        public V5CryptoException(@NonNull String message, @NonNull Throwable cause) {
            super(message, cause);
        }
    }

    /** Unlocked session material derived from an invite. The key bytes live in RAM only. */
    public static final class Invite {

        public final long mEp;
        public final byte[] mAes1;
        public final String mAuthUiHex;
        public final boolean mPasswordless;

        private Invite(long ep, @NonNull byte[] aes1, @NonNull String authUiHex, boolean passwordless) {
            mEp = ep;
            mAes1 = aes1;
            mAuthUiHex = authUiHex;
            mPasswordless = passwordless;
        }
    }

    @NonNull
    public static byte[] randomBytes(int length) {
        final byte[] bytes = new byte[length];
        sRandom.nextBytes(bytes);
        return bytes;
    }

    // ------------------------------------------------------------------
    // HKDF-SHA256 (RFC 5869). An empty salt is the all-zero hash-length key.
    // ------------------------------------------------------------------

    @NonNull
    public static byte[] hkdfSha256(@NonNull byte[] ikm, @NonNull byte[] salt, @NonNull byte[] info, int length) {
        try {
            final Mac mac = Mac.getInstance("HmacSHA256");
            final byte[] realSalt = salt.length == 0 ? new byte[32] : salt;
            mac.init(new SecretKeySpec(realSalt, "HmacSHA256"));
            final byte[] prk = mac.doFinal(ikm);

            mac.init(new SecretKeySpec(prk, "HmacSHA256"));
            final ByteArrayOutputStream output = new ByteArrayOutputStream();
            byte[] block = new byte[0];
            for (int counter = 1; output.size() < length; counter++) {
                mac.update(block);
                mac.update(info);
                mac.update((byte) counter);
                block = mac.doFinal();
                output.write(block, 0, block.length);
            }

            final byte[] expanded = output.toByteArray();
            return Arrays.copyOf(expanded, length);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    /** HKDF-SHA256(ikm = AES1, salt = "", info = "clock-v5/&lt;domain&gt;") per §3. */
    @NonNull
    public static byte[] deriveSubkey(@NonNull byte[] aes1, @NonNull String domain) {
        final byte[] info = (KEY_INFO_PREFIX + domain).getBytes(StandardCharsets.US_ASCII);
        return hkdfSha256(aes1, EMPTY_SALT, info, 32);
    }

    // ------------------------------------------------------------------
    // AES-256-GCM (12-byte nonce, 16-byte tag, tag appended to the ciphertext).
    // ------------------------------------------------------------------

    @NonNull
    public static byte[] gcmEncrypt(@NonNull byte[] key, @NonNull byte[] nonce, @NonNull byte[] plaintext,
        @Nullable byte[] aad) {
        try {
            final Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            if (aad != null) {
                cipher.updateAAD(aad);
            }
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("AES-256-GCM encryption failed", e);
        }
    }

    @NonNull
    public static byte[] gcmDecrypt(@NonNull byte[] key, @NonNull byte[] nonce, @NonNull byte[] ciphertextAndTag,
        @Nullable byte[] aad) throws GeneralSecurityException {
        final Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        if (aad != null) {
            cipher.updateAAD(aad);
        }
        return cipher.doFinal(ciphertextAndTag);
    }

    // ------------------------------------------------------------------
    // AAD builders.
    // ------------------------------------------------------------------

    /** Row AAD (§6): u8(len(id)) || ASCII(id) || u32be(ver) || u32be(ep). */
    @NonNull
    public static byte[] rowAad(@NonNull String id, long ver, long ep) {
        final byte[] idBytes = id.getBytes(StandardCharsets.US_ASCII);
        if (idBytes.length < 1 || idBytes.length > 255) {
            throw new IllegalArgumentException("Row id length out of range: " + id);
        }
        final ByteBuffer buffer = ByteBuffer.allocate(1 + idBytes.length + 8);
        buffer.put((byte) idBytes.length);
        buffer.put(idBytes);
        buffer.putInt((int) ver);
        buffer.putInt((int) ep);
        return buffer.array();
    }

    /** WS frame AAD (§10): ASCII("ws") || u8(kind) || u32be(ts). */
    @NonNull
    public static byte[] wsAad(int kind, long ts) {
        final byte[] prefix = "ws".getBytes(StandardCharsets.US_ASCII);
        final ByteBuffer buffer = ByteBuffer.allocate(prefix.length + 5);
        buffer.put(prefix);
        buffer.put((byte) kind);
        buffer.putInt((int) ts);
        return buffer.array();
    }

    // ------------------------------------------------------------------
    // Argon2id (§2 KDF_DEFAULT: m=65536 KiB, t=3, p=1) via BouncyCastle.
    // Runs on phones only, per §2.
    // ------------------------------------------------------------------

    @NonNull
    public static byte[] argon2id(@NonNull char[] password, @NonNull byte[] salt, int mKiB, int iterations,
        int parallelism) {
        final Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(iterations)
            .withMemoryAsKB(mKiB)
            .withParallelism(parallelism)
            .withSalt(salt)
            .build();

        final Argon2BytesGenerator generator = new Argon2BytesGenerator();
        generator.init(params);
        final byte[] output = new byte[32];
        generator.generateBytes(password, output);
        return output;
    }

    // ------------------------------------------------------------------
    // Occurrence binding for WS alarm events (§10): occ = hex16(
    // HMAC-SHA256(K_c2u, ASCII("occ:") || alm_id || ":" || YYYY-MM-DD)[0:8] ).
    // ------------------------------------------------------------------

    @NonNull
    public static String deriveOcc(@NonNull byte[] kC2u, @NonNull String almId, @NonNull String date) {
        try {
            final Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(kC2u, "HmacSHA256"));
            final byte[] digest = mac.doFinal(("occ:" + almId + ":" + date).getBytes(StandardCharsets.US_ASCII));
            return toHex(Arrays.copyOf(digest, 8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    // ------------------------------------------------------------------
    // Encodings: lowercase hex, standard padded base64 (RFC 4648).
    // ------------------------------------------------------------------

    private static final char[] B64_ALPHABET =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();

    @NonNull
    public static String toHex(@NonNull byte[] bytes) {
        final StringBuilder builder = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            builder.append(Character.forDigit((b >> 4) & 0xF, 16));
            builder.append(Character.forDigit(b & 0xF, 16));
        }
        return builder.toString();
    }

    @NonNull
    public static byte[] fromHex(@NonNull String hex) {
        if (hex.length() % 2 != 0) {
            throw new IllegalArgumentException("Odd-length hex string");
        }
        final byte[] bytes = new byte[hex.length() / 2];
        for (int i = 0; i < bytes.length; i++) {
            final int high = Character.digit(hex.charAt(i * 2), 16);
            final int low = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (high < 0 || low < 0) {
                throw new IllegalArgumentException("Invalid hex string");
            }
            bytes[i] = (byte) ((high << 4) | low);
        }
        return bytes;
    }

    /**
     * Standard base64 with padding and no line wraps (RFC 4648). Self-contained so the
     * crypto helpers run identically on-device and in plain JVM unit tests; wire-compatible
     * with the server's btoa() encoding and the JS client's b64encode().
     */
    @NonNull
    public static String toB64(@NonNull byte[] bytes) {
        final StringBuilder out = new StringBuilder((bytes.length + 2) / 3 * 4);
        int i = 0;
        for (; i + 2 < bytes.length; i += 3) {
            final int n = ((bytes[i] & 0xFF) << 16) | ((bytes[i + 1] & 0xFF) << 8) | (bytes[i + 2] & 0xFF);
            out.append(B64_ALPHABET[(n >>> 18) & 0x3F]).append(B64_ALPHABET[(n >>> 12) & 0x3F])
                .append(B64_ALPHABET[(n >>> 6) & 0x3F]).append(B64_ALPHABET[n & 0x3F]);
        }
        final int rem = bytes.length - i;
        if (rem == 1) {
            final int n = (bytes[i] & 0xFF) << 16;
            out.append(B64_ALPHABET[(n >>> 18) & 0x3F]).append(B64_ALPHABET[(n >>> 12) & 0x3F]).append("==");
        } else if (rem == 2) {
            final int n = ((bytes[i] & 0xFF) << 16) | ((bytes[i + 1] & 0xFF) << 8);
            out.append(B64_ALPHABET[(n >>> 18) & 0x3F]).append(B64_ALPHABET[(n >>> 12) & 0x3F])
                .append(B64_ALPHABET[(n >>> 6) & 0x3F]).append('=');
        }
        return out.toString();
    }

    /** Decodes standard padded base64; rejects malformed input. */
    @NonNull
    public static byte[] fromB64(@NonNull String text) {
        final int len = text.length();
        if (len % 4 != 0) {
            throw new IllegalArgumentException("Invalid base64 length");
        }
        // Reject embedded padding and map the alphabet; '=' is only legal at the tail.
        int padding = 0;
        while (padding < 2 && len - 1 - padding >= 0 && text.charAt(len - 1 - padding) == '=') {
            padding++;
        }
        final int outLen = len / 4 * 3 - padding;
        final byte[] out = new byte[outLen];
        int outPos = 0;
        int buffer = 0;
        int bits = 0;
        for (int i = 0; i < len; i++) {
            final char c = text.charAt(i);
            final int sextet;
            if (c >= 'A' && c <= 'Z') {
                sextet = c - 'A';
            } else if (c >= 'a' && c <= 'z') {
                sextet = c - 'a' + 26;
            } else if (c >= '0' && c <= '9') {
                sextet = c - '0' + 52;
            } else if (c == '+') {
                sextet = 62;
            } else if (c == '/') {
                sextet = 63;
            } else if (c == '=' && i >= len - 2) {
                // Padding contributes no bits; the tail must not carry data.
                continue;
            } else {
                throw new IllegalArgumentException("Invalid base64 input");
            }
            buffer = (buffer << 6) | sextet;
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                if (outPos < outLen) {
                    out[outPos++] = (byte) (buffer >> bits);
                } else {
                    throw new IllegalArgumentException("Invalid base64 padding");
                }
            }
        }
        if (outPos != outLen) {
            throw new IllegalArgumentException("Invalid base64 input");
        }
        return out;
    }

    /** Constant-time byte comparison (never plain ==, §2). */
    public static boolean constantTimeEquals(@NonNull byte[] a, @NonNull byte[] b) {
        if (a.length != b.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= a[i] ^ b[i];
        }
        return diff == 0;
    }

    // ------------------------------------------------------------------
    // Invite parse + unlock chain (§8.6).
    // ------------------------------------------------------------------

    /**
     * Parses an invite JSON object and performs the unlock chain.
     *
     * <p>Password path: KEK = Argon2id(password, salt) -> unwrap AES1 from "wrapped"
     * (60B = 12B nonce || 32B ct || 16B tag, AAD "boot"). Passwordless path: AES1 arrives
     * directly in "aes1". In both paths AUTH_UI is re-derived from AES1 and cross-checked
     * against the invite's "auth_ui" (mismatch = corrupted invite).</p>
     *
     * @param inviteJson the invite object as rendered by the CLI (or the clock)
     * @param password   the unlock password; may be null for the passwordless variant
     * @return the unlocked invite material
     * @throws V5CryptoException on any parse, validation, or unlock failure
     */
    @NonNull
    public static Invite parseInvite(@NonNull String inviteJson, @Nullable String password)
        throws V5CryptoException {
        final JSONObject root;
        try {
            root = new JSONObject(inviteJson);
        } catch (JSONException e) {
            throw new V5CryptoException("Malformed invite JSON", e);
        }

        if (root.optInt("v", 0) != 1) {
            throw new V5CryptoException("Unsupported invite version");
        }

        // §9a R4: unauthenticated clear fields are shape-validated before use; ep=0 is invalid.
        final long ep = root.optLong("ep", 0);
        if (ep < 1 || ep > 0xFFFFFFFFL) {
            throw new V5CryptoException("Invite carries an invalid epoch");
        }

        final byte[] authUi;
        try {
            authUi = fromHex(root.optString("auth_ui", ""));
        } catch (IllegalArgumentException e) {
            throw new V5CryptoException("Invite carries a malformed auth_ui");
        }
        if (authUi.length != AUTH_TOKEN_LEN) {
            throw new V5CryptoException("Invite carries a malformed auth_ui");
        }

        final byte[] aes1;
        final boolean passwordless = root.has("aes1");
        if (passwordless) {
            try {
                aes1 = fromB64(root.getString("aes1"));
            } catch (JSONException | IllegalArgumentException e) {
                throw new V5CryptoException("Invite carries a malformed aes1", e);
            }
            if (aes1.length != MASTER_KEY_LEN) {
                throw new V5CryptoException("Invite carries a malformed aes1");
            }
        } else {
            if (!"argon2id".equals(root.optString("kdf", ""))) {
                // KDF_LEGACY (pbkdf2) is read-compat only for migration; new invites are argon2id.
                throw new V5CryptoException("Unsupported invite KDF (argon2id required)");
            }
            final JSONObject kdfParams = root.optJSONObject("kdf_params");
            final int mKiB = kdfParams == null ? -1 : kdfParams.optInt("m_kib", -1);
            final int iterations = kdfParams == null ? -1 : kdfParams.optInt("t", -1);
            final int parallelism = kdfParams == null ? -1 : kdfParams.optInt("p", -1);
            if (mKiB < 8 || mKiB > 1048576 || iterations < 1 || parallelism < 1) {
                throw new V5CryptoException("Invite carries invalid argon2id parameters");
            }

            final byte[] salt;
            final byte[] wrapped;
            try {
                salt = fromHex(root.optString("salt", ""));
                wrapped = fromB64(root.optString("wrapped", ""));
            } catch (IllegalArgumentException e) {
                throw new V5CryptoException("Invite carries a malformed salt or wrapped blob", e);
            }
            if (salt.length != KDF_SALT_LEN) {
                throw new V5CryptoException("Invite carries a malformed salt");
            }
            if (wrapped.length != WRAPPED_LEN) {
                throw new V5CryptoException("Invite carries a malformed wrapped blob");
            }

            if (password == null || password.length() < PASSWORD_LEN_MIN) {
                throw new V5CryptoException("Password must be at least " + PASSWORD_LEN_MIN + " characters");
            }

            final byte[] kek = argon2id(password.toCharArray(), salt, mKiB, iterations, parallelism);
            try {
                final byte[] nonce = Arrays.copyOfRange(wrapped, 0, GCM_NONCE_LEN);
                final byte[] ct = Arrays.copyOfRange(wrapped, GCM_NONCE_LEN, WRAPPED_LEN);
                aes1 = gcmDecrypt(kek, nonce, ct, BOOT_AAD);
            } catch (GeneralSecurityException e) {
                throw new V5CryptoException("Unlock failed (wrong password or corrupted invite)", e);
            }
            if (aes1.length != MASTER_KEY_LEN) {
                throw new V5CryptoException("Unwrapped master key has an invalid length");
            }
        }

        // Cross-check AUTH_UI derived from AES1 against the invite's copy (§8.6).
        final byte[] derivedAuthUi = deriveSubkey(aes1, DOMAIN_AUTH_UI);
        if (!constantTimeEquals(derivedAuthUi, authUi)) {
            throw new V5CryptoException("Invite auth_ui does not match the derived key");
        }

        return new Invite(ep, aes1, toHex(authUi), passwordless);
    }
}
