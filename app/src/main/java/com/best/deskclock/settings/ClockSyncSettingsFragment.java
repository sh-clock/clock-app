// SPDX-License-Identifier: GPL-3.0-only

package com.best.deskclock.settings;

import static com.best.deskclock.settings.PreferencesKeys.KEY_SYNC_INVITE;
import static com.best.deskclock.settings.PreferencesKeys.KEY_SYNC_NOW;
import static com.best.deskclock.settings.PreferencesKeys.KEY_SYNC_SERVER_URL;
import static com.best.deskclock.settings.PreferencesKeys.KEY_SYNC_STATUS;
import static com.best.deskclock.settings.PreferencesKeys.KEY_SYNC_UNLOCK;
import static com.best.deskclock.settings.PreferencesKeys.KEY_SYNC_UNLOCK_PASSWORD;

import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.preference.EditTextPreference;
import androidx.preference.Preference;

import com.best.deskclock.R;
import com.best.deskclock.base.BaseSettingsScreenFragment;
import com.best.deskclock.sync.SyncEngine;
import com.best.deskclock.uicomponents.toast.CustomToast;

/**
 * "Clock sync" settings screen: server URL, invite paste/import, unlock password
 * (>= 40 chars gate), sync-now button, and a status line (last sync, epoch, row counts).
 *
 * <p>The invite and the password are secrets: their preference fields are non-persistent
 * and the derived keys are held in RAM only by the {@link SyncEngine} (Keystore storage is
 * deferred). Only the server URL is stored.</p>
 */
public final class ClockSyncSettingsFragment extends BaseSettingsScreenFragment
    implements Preference.OnPreferenceChangeListener, Preference.OnPreferenceClickListener {

    private EditTextPreference mServerUrlPref;
    private EditTextPreference mInvitePref;
    private EditTextPreference mPasswordPref;
    private Preference mUnlockPref;
    private Preference mSyncNowPref;
    private Preference mStatusPref;

    @Override
    protected String getFragmentTitle() {
        return getString(R.string.clock_sync_settings);
    }

    @Override
    public void onCreate(@Nullable Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        addPreferencesFromResource(R.xml.settings_clock_sync);

        final SyncEngine engine = SyncEngine.get(requireContext().getApplicationContext());

        mServerUrlPref = findPreference(KEY_SYNC_SERVER_URL);
        mInvitePref = findPreference(KEY_SYNC_INVITE);
        mPasswordPref = findPreference(KEY_SYNC_UNLOCK_PASSWORD);
        mUnlockPref = findPreference(KEY_SYNC_UNLOCK);
        mSyncNowPref = findPreference(KEY_SYNC_NOW);
        mStatusPref = findPreference(KEY_SYNC_STATUS);

        // Secrets are never persisted: RAM only.
        mServerUrlPref.setPersistent(false);
        mInvitePref.setPersistent(false);
        mPasswordPref.setPersistent(false);

        mServerUrlPref.setText(engine.getBaseUrl());
        mInvitePref.setText("");
        mPasswordPref.setText("");
        updateServerUrlSummary(engine.getBaseUrl());

        mInvitePref.setOnBindEditTextListener(editText -> {
            editText.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
            editText.setSingleLine(false);
            editText.setMinLines(6);
            editText.setGravity(Gravity.TOP);
        });
        mPasswordPref.setOnBindEditTextListener(editText -> {
            editText.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
            editText.setSingleLine(true);
        });

        mServerUrlPref.setOnPreferenceChangeListener(this);
        mUnlockPref.setOnPreferenceClickListener(this);
        mSyncNowPref.setOnPreferenceClickListener(this);

        refreshStatus();
    }

    @Override
    public void onResume() {
        super.onResume();

        refreshStatus();
    }

    @Override
    public boolean onPreferenceChange(@NonNull Preference preference, @Nullable Object newValue) {
        if (KEY_SYNC_SERVER_URL.equals(preference.getKey())) {
            final String url = newValue == null ? "" : newValue.toString().trim();
            SyncEngine.get(requireContext().getApplicationContext()).setBaseUrl(url);
            updateServerUrlSummary(url);
            return true;
        }

        return true;
    }

    @Override
    public boolean onPreferenceClick(@NonNull Preference preference) {
        final SyncEngine engine = SyncEngine.get(requireContext().getApplicationContext());

        switch (preference.getKey()) {
            case KEY_SYNC_UNLOCK -> {
                final String invite = mInvitePref.getText();
                final String password = mPasswordPref.getText();
                if (invite == null || invite.trim().isEmpty()) {
                    toast(R.string.clock_sync_toast_no_invite);
                    return true;
                }

                mUnlockPref.setEnabled(false);
                mUnlockPref.setSummary(R.string.clock_sync_unlocking_summary);
                engine.unlockAsync(invite.trim(), password, error -> {
                    if (!isAdded()) {
                        return;
                    }
                    mUnlockPref.setEnabled(true);
                    mUnlockPref.setSummary(R.string.clock_sync_unlock_summary);
                    if (error == null) {
                        toast(R.string.clock_sync_toast_unlocked);
                    } else {
                        CustomToast.showLong(requireContext().getApplicationContext(), getAccentStyle(),
                            getGeneralTypeface(), getString(R.string.clock_sync_toast_unlock_failed, error));
                    }
                    refreshStatus();
                });
            }
            case KEY_SYNC_NOW -> {
                if (!engine.isUnlocked()) {
                    toast(R.string.clock_sync_toast_locked);
                    return true;
                }

                mSyncNowPref.setEnabled(false);
                mSyncNowPref.setSummary(R.string.clock_sync_syncing_summary);
                engine.syncNow(error -> {
                    if (!isAdded()) {
                        return;
                    }
                    mSyncNowPref.setEnabled(true);
                    mSyncNowPref.setSummary(R.string.clock_sync_sync_now_summary);
                    if (error == null) {
                        toast(R.string.clock_sync_toast_synced);
                    }
                    refreshStatus();
                });
            }
        }

        return true;
    }

    private void refreshStatus() {
        final SyncEngine engine = SyncEngine.get(requireContext().getApplicationContext());
        mStatusPref.setSummary(engine.getStatusLine());
    }

    private void updateServerUrlSummary(@Nullable String url) {
        mServerUrlPref.setSummary(url == null || url.isEmpty()
            ? getString(R.string.clock_sync_server_url_summary)
            : url);
    }

    private void toast(int messageRes) {
        CustomToast.show(requireContext().getApplicationContext(), getAccentStyle(), getGeneralTypeface(),
            messageRes);
    }
}
