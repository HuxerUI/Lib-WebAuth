package org.huxerui.lib.webauth;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;

public final class WebAuthCallbackMatcher {
    public static final String KIND_CUSTOM_SCHEME = "custom_scheme";
    public static final String KIND_HTTPS = "https";

    private final String kind;
    private final String scheme;
    private final String expectedHost;
    private final String expectedPath;
    private final int expectedPort;

    private WebAuthCallbackMatcher(String kind, String scheme, String expectedHost,
                                   String expectedPath, int expectedPort) {
        this.kind = kind;
        this.scheme = scheme;
        this.expectedHost = expectedHost;
        this.expectedPath = expectedPath;
        this.expectedPort = expectedPort;
    }

    public static WebAuthCallbackMatcher customScheme(String scheme, String expectedHost,
                                                      String expectedPath) {
        if (scheme == null || scheme.isEmpty()) {
            throw new IllegalArgumentException("Custom scheme must not be empty");
        }
        return new WebAuthCallbackMatcher(
                KIND_CUSTOM_SCHEME,
                scheme.toLowerCase(Locale.ROOT),
                normalizeOptionalLower(expectedHost),
                expectedPath != null && !expectedPath.isEmpty() ? expectedPath : null,
                -1);
    }

    public static WebAuthCallbackMatcher httpsRedirect(String redirectUri) {
        if (redirectUri == null || redirectUri.isEmpty()) {
            throw new IllegalArgumentException("HTTPS redirect URI must not be empty");
        }
        try {
            final URI parsed = new URI(redirectUri);
            final String parsedScheme = parsed.getScheme();
            final String parsedHost = parsed.getHost();
            if (parsedScheme == null || !"https".equalsIgnoreCase(parsedScheme) ||
                    parsedHost == null || parsedHost.isEmpty()) {
                throw new IllegalArgumentException("Redirect URI must be an absolute https:// URI");
            }
            final int port = parsed.getPort() > 0 ? parsed.getPort() : 443;
            final String path = normalizePath(parsed.getRawPath());
            return new WebAuthCallbackMatcher(
                    KIND_HTTPS,
                    "https",
                    parsedHost.toLowerCase(Locale.ROOT),
                    path,
                    port);
        } catch (URISyntaxException ex) {
            throw new IllegalArgumentException("Invalid HTTPS redirect URI", ex);
        }
    }

    public boolean matches(String candidateUrl) {
        if (candidateUrl == null || candidateUrl.isEmpty()) {
            return false;
        }
        final URI parsed;
        try {
            parsed = new URI(candidateUrl);
        } catch (URISyntaxException ex) {
            return false;
        }

        final String actualScheme = parsed.getScheme();
        if (actualScheme == null || !scheme.equalsIgnoreCase(actualScheme)) {
            return false;
        }

        if (KIND_HTTPS.equals(kind)) {
            final String actualHost = parsed.getHost();
            if (actualHost == null || !expectedHost.equalsIgnoreCase(actualHost)) {
                return false;
            }
            final int actualPort = parsed.getPort() > 0 ? parsed.getPort() : 443;
            if (actualPort != expectedPort) {
                return false;
            }
            return expectedPath.equals(normalizePath(parsed.getRawPath()));
        }

        if (expectedHost != null) {
            final String actualHost = parsed.getHost();
            if (actualHost == null || !expectedHost.equalsIgnoreCase(actualHost)) {
                return false;
            }
        }
        if (expectedPath != null) {
            final String actualPath = parsed.getRawPath() == null ? "" : parsed.getRawPath();
            if (!expectedPath.equals(actualPath)) {
                return false;
            }
        }
        return true;
    }

    private static String normalizeOptionalLower(String value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        return value.toLowerCase(Locale.ROOT);
    }

    private static String normalizePath(String path) {
        return (path == null || path.isEmpty()) ? "/" : path;
    }
}
