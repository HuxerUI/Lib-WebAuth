package org.huxerui.lib.webauth;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;

import androidx.browser.customtabs.CustomTabsClient;
import androidx.browser.customtabs.CustomTabsIntent;

import java.lang.reflect.Method;
import java.util.Collections;

public final class WebAuthTrampolineActivity extends Activity {
    static final String EXTRA_SESSION_ID = "org.huxerui.lib.webauth.SESSION_ID";
    static final String EXTRA_AUTH_URL = "org.huxerui.lib.webauth.AUTH_URL";
    static final String EXTRA_EPHEMERAL_POLICY = "org.huxerui.lib.webauth.EPHEMERAL_POLICY";
    static final String EXTRA_ALLOW_FALLBACK = "org.huxerui.lib.webauth.ALLOW_FALLBACK";
    static final String EXTRA_SHOW_TITLE = "org.huxerui.lib.webauth.SHOW_TITLE";

    private static final String KEY_LAUNCHED = "huxerui_webauth_launched";
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    private long sessionId = 0L;
    private boolean browserLaunched = false;
    private boolean handledCallback = false;

    public static Intent createLaunchIntent(Context context, long sessionId, String authUrl,
                                            String ephemeralPolicy, boolean allowFallback,
                                            boolean showTitle) {
        final Intent intent = new Intent(context, WebAuthTrampolineActivity.class);
        intent.putExtra(EXTRA_SESSION_ID, sessionId);
        intent.putExtra(EXTRA_AUTH_URL, authUrl);
        intent.putExtra(EXTRA_EPHEMERAL_POLICY, ephemeralPolicy);
        intent.putExtra(EXTRA_ALLOW_FALLBACK, allowFallback);
        intent.putExtra(EXTRA_SHOW_TITLE, showTitle);
        intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        return intent;
    }

    public static Intent createCallbackForwardIntent(Context context, Uri callbackUri) {
        final Intent intent = new Intent(context, WebAuthTrampolineActivity.class);
        intent.setData(callbackUri);
        intent.addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        return intent;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        sessionId = getIntent().getLongExtra(EXTRA_SESSION_ID, 0L);
        if (savedInstanceState != null) {
            browserLaunched = savedInstanceState.getBoolean(KEY_LAUNCHED, false);
        }

        if (getIntent().getData() != null) {
            handleCallbackIntent(getIntent());
            return;
        }

        if (!browserLaunched) {
            launchBrowser();
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        outState.putBoolean(KEY_LAUNCHED, browserLaunched);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (intent != null && intent.getData() != null) {
            handleCallbackIntent(intent);
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (browserLaunched && !handledCallback) {
            MAIN.postDelayed(new Runnable() {
                @Override
                public void run() {
                    if (!handledCallback && !isFinishing()) {
                        WebAuthSessionRegistry.deliverCanceled(sessionId);
                        finish();
                    }
                }
            }, 150L);
        }
    }

    private void handleCallbackIntent(Intent intent) {
        final Uri data = intent.getData();
        if (data != null && WebAuthSessionRegistry.deliverCallback(data.toString())) {
            handledCallback = true;
        }
        finish();
    }

    private void launchBrowser() {
        final String authUrl = getIntent().getStringExtra(EXTRA_AUTH_URL);
        final String ephemeralPolicy = getIntent().getStringExtra(EXTRA_EPHEMERAL_POLICY);
        final boolean allowFallback = getIntent().getBooleanExtra(EXTRA_ALLOW_FALLBACK, true);
        final boolean showTitle = getIntent().getBooleanExtra(EXTRA_SHOW_TITLE, true);

        if (authUrl == null || authUrl.isEmpty()) {
            WebAuthSessionRegistry.deliverFailure(
                    sessionId, "webauth/invalid", "Missing authorization URL");
            finish();
            return;
        }

        final Uri targetUri = Uri.parse(authUrl);
        final String customTabsPkg =
                CustomTabsClient.getPackageName(this, Collections.<String>emptyList(), false);

        if (customTabsPkg != null) {
            final CustomTabsIntent.Builder builder = new CustomTabsIntent.Builder();
            builder.setShowTitle(showTitle);

            final boolean wantEphemeral =
                    "prefer".equals(ephemeralPolicy) || "require".equals(ephemeralPolicy);
            final boolean ephemeralApplied = wantEphemeral && tryEnableEphemeralBrowsing(builder);
            if ("require".equals(ephemeralPolicy) && !ephemeralApplied) {
                WebAuthSessionRegistry.deliverFailure(
                        sessionId,
                        "webauth/unsupported",
                        "Installed Android Custom Tabs provider does not support ephemeral browsing");
                finish();
                return;
            }

            final CustomTabsIntent customTabsIntent = builder.build();
            customTabsIntent.intent.setPackage(customTabsPkg);
            try {
                browserLaunched = true;
                customTabsIntent.launchUrl(this, targetUri);
                return;
            } catch (ActivityNotFoundException ex) {
                browserLaunched = false;
            }
        }

        if ("require".equals(ephemeralPolicy)) {
            WebAuthSessionRegistry.deliverFailure(
                    sessionId,
                    "webauth/unsupported",
                    "Ephemeral browsing requires a compatible Chrome Custom Tabs provider");
            finish();
            return;
        }

        if (!allowFallback) {
            WebAuthSessionRegistry.deliverFailure(
                    sessionId,
                    "webauth/browser_unavailable",
                    "No Chrome Custom Tabs browser is available on this device");
            finish();
            return;
        }

        final Intent fallbackIntent = new Intent(Intent.ACTION_VIEW, targetUri);
        fallbackIntent.addCategory(Intent.CATEGORY_BROWSABLE);
        try {
            browserLaunched = true;
            startActivity(fallbackIntent);
        } catch (ActivityNotFoundException ex) {
            browserLaunched = false;
            WebAuthSessionRegistry.deliverFailure(
                    sessionId,
                    "webauth/browser_unavailable",
                    "No web browser is available on this device");
            finish();
        }
    }

    static boolean tryEnableEphemeralBrowsing(CustomTabsIntent.Builder builder) {
        try {
            final Method setter =
                    CustomTabsIntent.Builder.class.getMethod("setEphemeralBrowsingEnabled", boolean.class);
            setter.invoke(builder, Boolean.TRUE);
            return true;
        } catch (ReflectiveOperationException ignored) {
            return false;
        }
    }
}
