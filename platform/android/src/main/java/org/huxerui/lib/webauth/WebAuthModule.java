package org.huxerui.lib.webauth;

import android.app.Activity;
import android.content.Context;
import android.content.ContextWrapper;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;

import androidx.browser.customtabs.CustomTabsClient;
import androidx.browser.customtabs.CustomTabsIntent;

import org.huxerui.HuxerUIPlatformChannel;
import org.huxerui.HuxerUIPlatformModule;
import org.huxerui.HuxerUIView;
import org.huxerui.PlatformPayload;

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

public final class WebAuthModule implements HuxerUIPlatformModule {
    public static final class WindowFactory implements HuxerUIPlatformModule.WindowFactory {
        @Override
        public HuxerUIPlatformModule create(HuxerUIView view, PlatformPayload options,
                                            HuxerUIPlatformChannel.Events events) {
            return new WebAuthModule(view.getContext(), activityFor(view.getContext()));
        }
    }

    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    private final Context appContext;
    private final Activity activity;
    private long activeSessionId = 0L;

    private WebAuthModule(Context context, Activity activity) {
        this.appContext = context.getApplicationContext();
        this.activity = activity;
    }

    @Override
    public HuxerUIPlatformChannel.Cancellation invoke(String method, PlatformPayload input,
                                                      HuxerUIPlatformChannel.Result result) {
        if ("queryCapabilities".equals(method)) {
            queryCapabilities(result);
            return null;
        }
        if ("authenticate".equals(method)) {
            return authenticate(input, result);
        }
        result.fail("webauth/unsupported", "Unknown WebAuth operation: " + method,
                PlatformPayload.nullValue());
        return null;
    }

    @Override
    public void dispose() {
        if (activeSessionId != 0L) {
            WebAuthSessionRegistry.cancel(activeSessionId);
            activeSessionId = 0L;
        }
    }

    private void queryCapabilities(HuxerUIPlatformChannel.Result result) {
        final String customTabsPkg =
                CustomTabsClient.getPackageName(appContext, Collections.<String>emptyList(), false);
        final boolean hasCustomTabs = customTabsPkg != null;
        final boolean hasDefaultBrowser = hasBrowsableHttpsHandler(appContext);
        final boolean ephemeralSupported = hasCustomTabs && supportsEphemeralMethod();

        final Map<String, PlatformPayload> out = new HashMap<>();
        out.put("available", PlatformPayload.booleanValue(hasCustomTabs || hasDefaultBrowser));
        out.put("hasCustomTabs", PlatformPayload.booleanValue(hasCustomTabs));
        out.put("supportsEphemeral", PlatformPayload.booleanValue(ephemeralSupported));
        result.complete(PlatformPayload.object(out));
    }

    private HuxerUIPlatformChannel.Cancellation authenticate(
            PlatformPayload input, final HuxerUIPlatformChannel.Result result) {
        if (activity == null || activity.isFinishing() || activity.isDestroyed()) {
            result.fail("webauth/closed", "The originating Android Activity is unavailable",
                    PlatformPayload.nullValue());
            return null;
        }

        final Map<String, PlatformPayload> fields = input.fields();
        final String authUrl = requireString(fields, "authUrl");
        final String callbackKind = requireString(fields, "callbackKind");
        final String ephemeralPolicy = optionalString(fields, "ephemeralPolicy", "shared");
        final boolean allowFallback = optionalBoolean(fields, "allowFallback", true);
        final boolean showTitle = optionalBoolean(fields, "showTitle", true);

        final WebAuthCallbackMatcher matcher;
        try {
            if (WebAuthCallbackMatcher.KIND_CUSTOM_SCHEME.equals(callbackKind)) {
                matcher = WebAuthCallbackMatcher.customScheme(
                        requireString(fields, "scheme"),
                        optionalString(fields, "expectedHost", null),
                        optionalString(fields, "expectedPath", null));
            } else if (WebAuthCallbackMatcher.KIND_HTTPS.equals(callbackKind)) {
                matcher = WebAuthCallbackMatcher.httpsRedirect(requireString(fields, "redirectUri"));
            } else {
                result.fail("webauth/unsupported", "Unsupported Android callback kind",
                        PlatformPayload.nullValue());
                return null;
            }
        } catch (IllegalArgumentException ex) {
            result.fail("webauth/invalid", ex.getMessage(), PlatformPayload.nullValue());
            return null;
        }

        final long sessionId = WebAuthSessionRegistry.register(matcher, new WebAuthSessionRegistry.Listener() {
            @Override
            public void onCallback(final String callbackUrl) {
                MAIN.post(new Runnable() {
                    @Override
                    public void run() {
                        activeSessionId = 0L;
                        final Map<String, PlatformPayload> payload = new HashMap<>();
                        payload.put("callbackUrl", PlatformPayload.string(callbackUrl));
                        result.complete(PlatformPayload.object(payload));
                    }
                });
            }

            @Override
            public void onCanceled() {
                MAIN.post(new Runnable() {
                    @Override
                    public void run() {
                        activeSessionId = 0L;
                        result.fail("webauth/user_canceled",
                                "User dismissed the Android authentication browser",
                                PlatformPayload.nullValue());
                    }
                });
            }

            @Override
            public void onFailure(final String code, final String message) {
                MAIN.post(new Runnable() {
                    @Override
                    public void run() {
                        activeSessionId = 0L;
                        result.fail(code, message, PlatformPayload.nullValue());
                    }
                });
            }
        });
        activeSessionId = sessionId;

        final Intent launchIntent = WebAuthTrampolineActivity.createLaunchIntent(
                activity, sessionId, authUrl, ephemeralPolicy, allowFallback, showTitle);
        activity.startActivity(launchIntent);

        return new HuxerUIPlatformChannel.Cancellation() {
            @Override
            public void cancel() {
                WebAuthSessionRegistry.cancel(sessionId);
                if (activeSessionId == sessionId) {
                    activeSessionId = 0L;
                }
            }
        };
    }

    private static boolean hasBrowsableHttpsHandler(Context context) {
        final Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse("https://example.com"));
        intent.addCategory(Intent.CATEGORY_BROWSABLE);
        final PackageManager pm = context.getPackageManager();
        return pm != null && intent.resolveActivity(pm) != null;
    }

    private static boolean supportsEphemeralMethod() {
        try {
            CustomTabsIntent.Builder.class.getMethod("setEphemeralBrowsingEnabled", boolean.class);
            return true;
        } catch (ReflectiveOperationException ignored) {
            return false;
        }
    }

    private static Activity activityFor(Context context) {
        Context current = context;
        while (current instanceof ContextWrapper) {
            if (current instanceof Activity) {
                return (Activity) current;
            }
            current = ((ContextWrapper) current).getBaseContext();
        }
        return null;
    }

    private static String requireString(Map<String, PlatformPayload> fields, String key) {
        final PlatformPayload value = fields.get(key);
        if (value == null || value.isNull()) {
            throw new IllegalArgumentException("Missing required argument: " + key);
        }
        return value.requireString();
    }

    private static String optionalString(Map<String, PlatformPayload> fields, String key, String fallback) {
        final PlatformPayload value = fields.get(key);
        if (value == null || value.isNull()) {
            return fallback;
        }
        return value.requireString();
    }

    private static boolean optionalBoolean(Map<String, PlatformPayload> fields, String key, boolean fallback) {
        final PlatformPayload value = fields.get(key);
        if (value == null || value.isNull()) {
            return fallback;
        }
        return value.requireBoolean();
    }
}
