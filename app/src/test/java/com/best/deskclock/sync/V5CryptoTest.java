// SPDX-License-Identifier: GPL-3.0-only

package com.best.deskclock.sync;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.fail;

import org.json.JSONObject;
import org.junit.Test;

import java.nio.charset.StandardCharsets;

/**
 * Byte-exact vectors for {@link V5Crypto}. Every expected value was produced by
 * the ONE reference implementation, client/lib/crypto.js (WebCrypto), run under
 * node, for the fixed inputs:
 *
 * <pre>AES1  = 32 bytes of 0x11          AES1' = 0x00..0x1f
 * id    = "alm:vec1"  ver = 3  ep = 2   WS kind 0x01/0x02, ts = 1790000000
 * nonce = 12 bytes of 0xaa              date = "2027-01-02"</pre>
 *
 * The test asserts the Java implementation reproduces them byte-for-byte, so any
 * drift in HKDF domains, AAD layout, GCM parameters or encodings breaks the build.
 */
public class V5CryptoTest {

    private static final String AES1_HEX = "11111111111111111111111111111111"
        + "11111111111111111111111111111111";
    private static final String AES1B_HEX = "000102030405060708090a0b0c0d0e0f"
        + "101112131415161718191a1b1c1d1e1f";

    // HKDF-SHA256(ikm=AES1, salt="", info="clock-v5/<domain>") — §3.
    private static final String K_DATA1_HEX = "186cf6522c16592e7fbb1cf567a33c22"
        + "5c50c9d9054ab421ddaa2a7f2dd91864";
    private static final String K_C2U1_HEX = "8dfe36443ffe0fe0a0d06914b6a1089a"
        + "a0b9ca534e29258105df39ec55664493";
    private static final String AUTH_UI1_HEX = "5b8279bad68e8f66b04a400bcad50762"
        + "504276244f2ea33e2a3ebdbf9cb0c028";
    private static final String K_DATA2_HEX = "62850f1b270b3906e86e677cbad8c6d9"
        + "6979c0ffa1afd5e80b8c0d7fa6f1a5d0";
    private static final String K_C2U2_HEX = "3a596daf7102877e258efc1341bf47a1"
        + "d942f23259a0f4eff6343dcbc5d2c585";
    private static final String AUTH_UI2_HEX = "a2fd022c20668c30e27334f2ac0d0f62"
        + "877fb7668f3342d65cee3e99e5eef4f9";

    // §6 row AAD for ("alm:vec1", 3, 2): u8(8) || "alm:vec1" || u32be(3) || u32be(2).
    private static final String ROW_AAD_HEX = "08616c6d3a766563310000000300000002";

    // §10 WS AAD "ws" || u8(kind) || u32be(1790000000).
    private static final String WS_AAD_STATUS_HEX = "7773016ab13b80";
    private static final String WS_AAD_EVENT_HEX = "7773026ab13b80";

    // AES-256-GCM(K_data1, nonce=0xaa*12, plaintext, AAD=rowAad) — ct||tag.
    private static final String GCM_NONCE_HEX = "aaaaaaaaaaaaaaaaaaaaaaaa";
    private static final String GCM_PLAINTEXT =
        "{\"kind\":\"weekly\",\"days\":127,\"hh\":7,\"mm\":30,"
            + "\"label\":\"vec\",\"enabled\":true,\"require_exit\":false}";
    private static final String GCM_CT_HEX = "0a11aa901bbbc4cb7e4e84bab3b01a58"
        + "5efe6dae34152deb52f267c269a9013a"
        + "0f4d4323f2733477023d68fee90cd04b"
        + "4b49c0293831a1c78ca46ac12ce16632"
        + "ed0f50837d4153e9b04bc23041dfd7c4"
        + "3970df3076b2f177b92b6b74a90d85865"
        + "732ff92987fca3e302103b5b3";

    // §10 occ: hex16(HMAC-SHA256(K_c2u1, "occ:alm:vec1:2027-01-02")[0:8]).
    private static final String OCC_VEC = "739207471dbb6d95";

    private static byte[] bytes(String hex) {
        return V5Crypto.fromHex(hex);
    }

    @Test
    public void hkdfSubkeysMatchReferenceVectors() {
        assertArrayEquals(bytes(K_DATA1_HEX),
            V5Crypto.deriveSubkey(bytes(AES1_HEX), V5Crypto.DOMAIN_K_DATA));
        assertArrayEquals(bytes(K_C2U1_HEX),
            V5Crypto.deriveSubkey(bytes(AES1_HEX), V5Crypto.DOMAIN_K_C2U));
        assertArrayEquals(bytes(AUTH_UI1_HEX),
            V5Crypto.deriveSubkey(bytes(AES1_HEX), V5Crypto.DOMAIN_AUTH_UI));

        assertArrayEquals(bytes(K_DATA2_HEX),
            V5Crypto.deriveSubkey(bytes(AES1B_HEX), V5Crypto.DOMAIN_K_DATA));
        assertArrayEquals(bytes(K_C2U2_HEX),
            V5Crypto.deriveSubkey(bytes(AES1B_HEX), V5Crypto.DOMAIN_K_C2U));
        assertArrayEquals(bytes(AUTH_UI2_HEX),
            V5Crypto.deriveSubkey(bytes(AES1B_HEX), V5Crypto.DOMAIN_AUTH_UI));
    }

    @Test
    public void rowAadMatchesReferenceVector() {
        assertArrayEquals(bytes(ROW_AAD_HEX), V5Crypto.rowAad("alm:vec1", 3, 2));
        assertThrows(IllegalArgumentException.class, () -> V5Crypto.rowAad("", 1, 1));
        final StringBuilder longId = new StringBuilder();
        for (int i = 0; i < 256; i++) {
            longId.append('a');
        }
        assertThrows(IllegalArgumentException.class, () -> V5Crypto.rowAad(longId.toString(), 1, 1));
    }

    @Test
    public void wsAadMatchesReferenceVector() {
        assertArrayEquals(bytes(WS_AAD_STATUS_HEX), V5Crypto.wsAad(0x01, 1790000000L));
        assertArrayEquals(bytes(WS_AAD_EVENT_HEX), V5Crypto.wsAad(0x02, 1790000000L));
    }

    @Test
    public void gcmEncryptDecryptMatchesReferenceVector() throws Exception {
        final byte[] key = bytes(K_DATA1_HEX);
        final byte[] nonce = bytes(GCM_NONCE_HEX);
        final byte[] aad = V5Crypto.rowAad("alm:vec1", 3, 2);
        final byte[] ct = V5Crypto.gcmEncrypt(key, nonce,
            GCM_PLAINTEXT.getBytes(StandardCharsets.UTF_8), aad);
        assertArrayEquals(bytes(GCM_CT_HEX), ct);

        final byte[] plain = V5Crypto.gcmDecrypt(key, nonce, ct, aad);
        assertEquals(GCM_PLAINTEXT, new String(plain, StandardCharsets.UTF_8));
    }

    @Test
    public void gcmRejectsTamperedAad() throws Exception {
        final byte[] key = bytes(K_DATA1_HEX);
        final byte[] nonce = bytes(GCM_NONCE_HEX);
        final byte[] ct = bytes(GCM_CT_HEX);
        assertThrows("tampered ver must break the tag",
            Exception.class,
            () -> V5Crypto.gcmDecrypt(key, nonce, ct, V5Crypto.rowAad("alm:vec1", 4, 2)));
    }

    @Test
    public void deriveOccMatchesReferenceVector() {
        assertEquals(OCC_VEC, V5Crypto.deriveOcc(bytes(K_C2U1_HEX), "alm:vec1", "2027-01-02"));
    }

    @Test
    public void base64RoundTripsAndMatchesReferenceVector() {
        assertEquals("AAECAwQFBgcICQoLDA0ODw==",
            V5Crypto.toB64(bytes("000102030405060708090a0b0c0d0e0f")));
        for (int len = 0; len < 40; len++) {
            final byte[] in = new byte[len];
            for (int i = 0; i < len; i++) {
                in[i] = (byte) (i * 37 + 11);
            }
            assertArrayEquals("len " + len, in, V5Crypto.fromB64(V5Crypto.toB64(in)));
        }
        assertThrows(IllegalArgumentException.class, () -> V5Crypto.fromB64("A"));
        assertThrows(IllegalArgumentException.class, () -> V5Crypto.fromB64("===="));
        assertThrows(IllegalArgumentException.class, () -> V5Crypto.fromB64("A!BC"));
    }

    @Test
    public void hexRoundTrips() {
        assertEquals(AES1_HEX, V5Crypto.toHex(bytes(AES1_HEX)));
        assertThrows(IllegalArgumentException.class, () -> V5Crypto.fromHex("abc"));
        assertThrows(IllegalArgumentException.class, () -> V5Crypto.fromHex("zz"));
    }

    @Test
    public void passwordlessInviteParsesAndCrossChecks() throws Exception {
        final JSONObject invite = new JSONObject();
        invite.put("v", 1);
        invite.put("ep", 2);
        invite.put("aes1", V5Crypto.toB64(bytes(AES1_HEX)));
        invite.put("auth_ui", AUTH_UI1_HEX);

        final V5Crypto.Invite parsed = V5Crypto.parseInvite(invite.toString(), null);
        assertEquals(2, parsed.mEp);
        assertArrayEquals(bytes(AES1_HEX), parsed.mAes1);
        assertEquals(AUTH_UI1_HEX, parsed.mAuthUiHex);
    }

    @Test
    public void inviteWithWrongAuthUiIsRejected() throws Exception {
        final JSONObject invite = new JSONObject();
        invite.put("v", 1);
        invite.put("ep", 2);
        invite.put("aes1", V5Crypto.toB64(bytes(AES1_HEX)));
        invite.put("auth_ui", K_DATA1_HEX); // not the derived AUTH_UI

        try {
            V5Crypto.parseInvite(invite.toString(), null);
            fail("auth mismatch must be rejected");
        } catch (V5Crypto.V5CryptoException expected) {
            // Cross-check held: derived AUTH_UI did not match the invite's copy.
        }
    }

    @Test
    public void inviteShapeValidation() throws Exception {
        final JSONObject invite = new JSONObject();
        invite.put("v", 2); // unsupported version
        invite.put("ep", 2);
        invite.put("aes1", V5Crypto.toB64(bytes(AES1_HEX)));
        invite.put("auth_ui", AUTH_UI1_HEX);
        assertThrows(V5Crypto.V5CryptoException.class,
            () -> V5Crypto.parseInvite(invite.toString(), null));

        final JSONObject epZero = new JSONObject(invite.toString());
        epZero.put("v", 1);
        epZero.put("ep", 0); // §9a R4: ep=0 is invalid
        assertThrows(V5Crypto.V5CryptoException.class,
            () -> V5Crypto.parseInvite(epZero.toString(), null));
    }
}
