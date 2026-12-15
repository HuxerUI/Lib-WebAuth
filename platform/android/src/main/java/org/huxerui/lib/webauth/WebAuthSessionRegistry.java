package org.huxerui.lib.webauth;

public final class WebAuthSessionRegistry {
    public interface Listener {
        void onCallback(String callbackUrl);
        void onCanceled();
        void onFailure(String code, String message);
    }

    private static final class ActiveEntry {
        final long id;
        final WebAuthCallbackMatcher matcher;
        final Listener listener;

        ActiveEntry(long id, WebAuthCallbackMatcher matcher, Listener listener) {
            this.id = id;
            this.matcher = matcher;
            this.listener = listener;
        }
    }

    private static final Object LOCK = new Object();
    private static long nextId = 1L;
    private static ActiveEntry activeEntry;

    private WebAuthSessionRegistry() {}

    public static long register(WebAuthCallbackMatcher matcher, Listener listener) {
        synchronized (LOCK) {
            final long id = nextId++;
            activeEntry = new ActiveEntry(id, matcher, listener);
            return id;
        }
    }

    public static boolean deliverCallback(String callbackUrl) {
        final ActiveEntry entry;
        synchronized (LOCK) {
            if (activeEntry == null || !activeEntry.matcher.matches(callbackUrl)) {
                return false;
            }
            entry = activeEntry;
            activeEntry = null;
        }
        entry.listener.onCallback(callbackUrl);
        return true;
    }

    public static void deliverCanceled(long sessionId) {
        final ActiveEntry entry;
        synchronized (LOCK) {
            if (activeEntry == null || activeEntry.id != sessionId) {
                return;
            }
            entry = activeEntry;
            activeEntry = null;
        }
        entry.listener.onCanceled();
    }

    public static void deliverFailure(long sessionId, String code, String message) {
        final ActiveEntry entry;
        synchronized (LOCK) {
            if (activeEntry == null || activeEntry.id != sessionId) {
                return;
            }
            entry = activeEntry;
            activeEntry = null;
        }
        entry.listener.onFailure(code, message);
    }

    public static void cancel(long sessionId) {
        synchronized (LOCK) {
            if (activeEntry != null && activeEntry.id == sessionId) {
                activeEntry = null;
            }
        }
    }

    public static boolean hasActiveSession() {
        synchronized (LOCK) {
            return activeEntry != null;
        }
    }

    static void clearForTesting() {
        synchronized (LOCK) {
            activeEntry = null;
        }
    }
}
