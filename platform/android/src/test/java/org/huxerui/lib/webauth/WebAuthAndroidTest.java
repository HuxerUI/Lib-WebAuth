package org.huxerui.lib.webauth;

import org.junit.After;
import org.junit.Test;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class WebAuthAndroidTest {
    @After
    public void tearDown() {
        WebAuthSessionRegistry.clearForTesting();
    }

    @Test
    public void customSchemeMatcherValidatesSchemeHostAndPath() {
        final WebAuthCallbackMatcher schemeOnly =
                WebAuthCallbackMatcher.customScheme("com.example.app", null, null);
        assertTrue(schemeOnly.matches("com.example.app://auth/callback?code=123"));
        assertTrue(schemeOnly.matches("COM.EXAMPLE.APP://anything"));
        assertFalse(schemeOnly.matches("other://auth/callback?code=123"));

        final WebAuthCallbackMatcher scoped =
                WebAuthCallbackMatcher.customScheme("myapp", "auth", "/callback");
        assertTrue(scoped.matches("myapp://AUTH/callback?code=ok&state=s1"));
        assertFalse(scoped.matches("myapp://other/callback?code=ok"));
        assertFalse(scoped.matches("myapp://auth/wrong?code=ok"));
    }

    @Test
    public void httpsMatcherValidatesHostPortAndPath() {
        final WebAuthCallbackMatcher matcher =
                WebAuthCallbackMatcher.httpsRedirect("https://app.example.test/auth/cb");
        assertTrue(matcher.matches("https://APP.EXAMPLE.TEST/auth/cb?code=abc&state=xyz"));
        assertTrue(matcher.matches("https://app.example.test:443/auth/cb?code=abc"));
        assertFalse(matcher.matches("http://app.example.test/auth/cb?code=abc"));
        assertFalse(matcher.matches("https://app.example.test:8443/auth/cb?code=abc"));
        assertFalse(matcher.matches("https://evil.example.test/auth/cb?code=abc"));
        assertFalse(matcher.matches("https://app.example.test/other?code=abc"));
    }

    @Test
    public void sessionRegistryRoutesMatchingCallbackAndIgnoresUnrelatedLinks() {
        final AtomicReference<String> delivered = new AtomicReference<>();
        final AtomicBoolean canceled = new AtomicBoolean(false);
        final WebAuthCallbackMatcher matcher =
                WebAuthCallbackMatcher.customScheme("myapp", "auth", "/callback");

        final long sessionId = WebAuthSessionRegistry.register(matcher, new WebAuthSessionRegistry.Listener() {
            @Override
            public void onCallback(String callbackUrl) {
                delivered.set(callbackUrl);
            }

            @Override
            public void onCanceled() {
                canceled.set(true);
            }

            @Override
            public void onFailure(String code, String message) {
            }
        });

        assertTrue(WebAuthSessionRegistry.hasActiveSession());
        assertFalse(WebAuthSessionRegistry.deliverCallback("myapp://other/path?code=1"));
        assertTrue(WebAuthSessionRegistry.hasActiveSession());

        assertTrue(WebAuthSessionRegistry.deliverCallback("myapp://auth/callback?code=ok&state=s"));
        assertEquals("myapp://auth/callback?code=ok&state=s", delivered.get());
        assertFalse(WebAuthSessionRegistry.hasActiveSession());

        WebAuthSessionRegistry.deliverCanceled(sessionId);
        assertFalse(canceled.get());
    }

    @Test
    public void sessionRegistryReportsUserCancelForMatchingSessionIdOnly() {
        final AtomicBoolean canceled = new AtomicBoolean(false);
        final WebAuthCallbackMatcher matcher =
                WebAuthCallbackMatcher.customScheme("myapp", null, null);

        final long sessionId = WebAuthSessionRegistry.register(matcher, new WebAuthSessionRegistry.Listener() {
            @Override
            public void onCallback(String callbackUrl) {
            }

            @Override
            public void onCanceled() {
                canceled.set(true);
            }

            @Override
            public void onFailure(String code, String message) {
            }
        });

        WebAuthSessionRegistry.deliverCanceled(sessionId + 999L);
        assertFalse(canceled.get());
        assertTrue(WebAuthSessionRegistry.hasActiveSession());

        WebAuthSessionRegistry.deliverCanceled(sessionId);
        assertTrue(canceled.get());
        assertFalse(WebAuthSessionRegistry.hasActiveSession());
    }

    @Test
    public void sessionRegistryCancelSuppressesLateDelivery() {
        final AtomicBoolean invoked = new AtomicBoolean(false);
        final WebAuthCallbackMatcher matcher =
                WebAuthCallbackMatcher.customScheme("myapp", null, null);

        final long sessionId = WebAuthSessionRegistry.register(matcher, new WebAuthSessionRegistry.Listener() {
            @Override
            public void onCallback(String callbackUrl) {
                invoked.set(true);
            }

            @Override
            public void onCanceled() {
                invoked.set(true);
            }

            @Override
            public void onFailure(String code, String message) {
                invoked.set(true);
            }
        });

        WebAuthSessionRegistry.cancel(sessionId);
        assertFalse(WebAuthSessionRegistry.hasActiveSession());
        assertFalse(WebAuthSessionRegistry.deliverCallback("myapp://cb?code=1"));
        WebAuthSessionRegistry.deliverCanceled(sessionId);
        assertFalse(invoked.get());
    }
}
