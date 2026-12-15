# Lib-WebAuth

Lib-WebAuth is a cross-platform C++20 system browser authentication flow (OAuth 2.0 / [RFC 8252](https://datatracker.ietf.org/doc/html/rfc8252)) and [RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636) PKCE library for [HuxerUI](https://github.com/HuxerUI/HuxerUI) applications. It launches system-trusted browser sessions instead of embedded WebViews so OAuth sign-in flows remain compliant with Google, Apple, GitHub, Microsoft, and RFC 8252 requirements. Applications link `HuxerUI::WebAuth` and use the `huxerui::webauth` namespace.

## Scope

Lib-WebAuth focuses strictly on system-trusted browser authentication sessions and stateless PKCE/URL utilities:

- Launches native system browser authentication flows across iOS, macOS, Android, Windows, Linux, and Web, with capability inspection, single-session concurrency enforcement, CSRF `state` verification, and structured callback parsing.
- Manages desktop `127.0.0.1` loopback HTTP/1.1 callback listeners with ephemeral OS-assigned ports, `Host` header validation, automatic `/favicon.ico` filtering, and deterministic socket cleanup on completion, timeout, or cancellation.
- Provides OS-CSPRNG `PkcePair` (`S256` with secure memory wiping), `GenerateState()`, `GenerateNonce()`, `BuildAuthorizationUrl()`, and `ParseCallbackUrl()`.
- Keeps token exchange and refresh on HuxerUI Core `HttpClient`, credential persistence on `Lib-SecureStorage`, embedded web rendering on `Lib-WebView`, and FIDO2 / Passkeys outside this library.
- Never claims `ApplicationContext::OnActivation()`; applications keep full ownership of deep-link routing and forward matching `UrlActivation` events through `WebAuthService::HandleCallbackUrl()`.

## Integration

Lib-WebAuth targets HuxerUI 0.7.0. CMake consumers require CMake 3.20 or later and C++20. mcpp consumers use C++23.

### CMake

Load the HuxerUI SDK with `find_package(HuxerUI CONFIG REQUIRED)` and create your application target with `huxerui_add_app()`. Then add **one** of the following `huxerui_use_library()` declarations after your application target.

#### Git tag

Set `LIB_WEBAUTH_TAG` to the plain name of an existing [Lib-WebAuth Git tag](https://github.com/HuxerUI/Lib-WebAuth/tags), such as `v0.1.0`, without a `refs/tags/` prefix.

```cmake
huxerui_use_library(my_app
    TARGET HuxerUI::WebAuth
    URL "https://github.com/HuxerUI/Lib-WebAuth.git"
    TAG "${LIB_WEBAUTH_TAG}"
)
```

#### Git commit

Set `LIB_WEBAUTH_COMMIT` to the full 40-character Git SHA of the revision you want to pin.

```cmake
huxerui_use_library(my_app
    TARGET HuxerUI::WebAuth
    URL "https://github.com/HuxerUI/Lib-WebAuth.git"
    COMMIT "${LIB_WEBAUTH_COMMIT}"
)
```

Include `<huxerui/webauth.h>` to access the [public API](include/huxerui/webauth.h).

### mcpp

Add `WebAuth` as a Git dependency in your application's `mcpp.toml` and import the `WebAuth` C++ module:

```toml
[dependencies]
WebAuth = { git = "https://github.com/HuxerUI/Lib-WebAuth.git", tag = "v0.1.0" }
```

```cpp
import huxerui;
import WebAuth;
```

## Quick start

Register `huxerui::webauth::Install` (or `MakeInstallHook()`) once in `AppOptions::application_hooks`. Acquire `WebAuthService` with `UseWebAuth()` or `UseService<WebAuthService>()` and await operations inside a `TaskScope` on the application thread.

```cpp
#include <huxerui/huxerui.h>
#include <huxerui/webauth.h>

using namespace huxerui;
using namespace huxerui::webauth;

[[huxerui::composable]]
View SignInPane() {
  const auto auth = UseWebAuth();
  const auto window = UseWindow();
  const auto tasks = UseTaskScope();
  const auto status = UseState(std::string("Signed out"));

  return Column {
      Button("Sign in with OAuth").OnClick([auth, window, tasks, status] {
        tasks.Launch([auth, window, status]() -> Task<void> {
          auto pkce = PkcePair::Generate();
          auto csrf = GenerateState();
          if (!pkce.Succeeded() || !csrf.Succeeded()) {
            status = "Could not initialize PKCE";
            co_return;
          }

          AuthRequest request{
              .authorization_url =
                  [challenge = std::string(pkce->CodeChallenge()),
                   csrf_val = csrf.Value()](const Uri& redirect_uri) {
                    return BuildAuthorizationUrl({
                        .authorization_endpoint = Uri("https://accounts.example.com/oauth/authorize"),
                        .client_id = "my-client-id",
                        .redirect_uri = redirect_uri,
                        .scopes = {"openid", "profile"},
                        .state = csrf_val,
                        .code_challenge = challenge,
                    }).Value();
                  },
              .callback = LoopbackCallback{.path = "/callback", .port = 0},
              .expected_state = csrf.Value(),
          };

          const auto outcome = co_await auth.AuthenticateAsync(window, std::move(request));
          if (!outcome.Succeeded()) {
            status = outcome.Error().message;
            co_return;
          }
          if (outcome->callback.HasOAuthError()) {
            status = "Provider error: " + outcome->callback.oauth_error->error;
            co_return;
          }

          // Exchange outcome->callback.code with pkce->CodeVerifier() and
          // outcome->resolved_redirect_uri via HuxerUI Core HttpClient.
          status = "Authorization code received";
        });
      }),
      Button("Cancel").OnClick([auth] { auth.CancelActiveSession(); }),
      Text(status),
  };
}

View App() {
  return MaterialTheme {SignInPane()};
}

const Application application{
    App,
    {.application_hooks = {huxerui::webauth::Install}},
};
```

See [examples/preview/src/app.cpp](examples/preview/src/app.cpp) for an interactive preview covering capability queries, PKCE/state generation, loopback/custom-scheme/Web flows, and explicit cancellation.

## Callback configuration by platform

### Desktop (`LoopbackCallback` and `CustomSchemeCallback`)

- **Recommended (`LoopbackCallback`)**: Supported on Windows, Linux, and macOS. Bind `port = 0` so the OS selects an available ephemeral port on `127.0.0.1` and supply an `authorization_url` factory lambda that receives the resolved `http://127.0.0.1:<port><path>` redirect URI. Pass `outcome->resolved_redirect_uri` to your `/token` exchange request.
- **Custom scheme (`CustomSchemeCallback`)**: On desktop platforms, register your custom URL scheme (for example `huxerui::windows::RegisterUrlScheme` on Windows or a `.desktop` handler on Linux) and forward incoming `UrlActivation` events from your `ApplicationContext::OnActivation` handler to `UseService<WebAuthService>()->HandleCallbackUrl(url)`.

### Android (`CustomSchemeCallback` and `HttpsCallback`)

Declare an `<activity>` entry for `org.huxerui.lib.webauth.WebAuthCallbackActivity` in your application's `AndroidManifest.xml` with the `intent-filter` matching your redirect scheme or App Link:

```xml
<activity
    android:name="org.huxerui.lib.webauth.WebAuthCallbackActivity"
    android:exported="true"
    android:launchMode="singleTask">
    <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="myapp" android:host="auth" android:path="/callback" />
    </intent-filter>
</activity>
```

### iOS and macOS

- `CustomSchemeCallback` works automatically with `ASWebAuthenticationSession` without extra URL-type boilerplate.
- `HttpsCallback` uses `ASWebAuthenticationSessionCallback` on iOS 17.4+ and macOS 14.4+ (requires an Associated Domains entitlement for `webcredentials` / `applinks`).
- On macOS, `LoopbackCallback` launches the default browser with the local `127.0.0.1` loopback listener so desktop platforms can share a single loopback OAuth client configuration.

### Web (Emscripten)

- **Popup mode (`WebPresentation::Popup`, default)**: Invoke `AuthenticateAsync()` directly from a user click callback so transient user activation allows `window.open()`. Point `HttpsCallback::redirect_uri` either to a lightweight copy of [platform/web/webauth_callback.html](platform/web/webauth_callback.html) on the same origin or directly to the HuxerUI application URL (the Web backend relays popup callbacks via `BroadcastChannel` and `window.opener.postMessage` automatically).
- **Redirect mode (`WebPresentation::Redirect`)**: Persists pending CSRF state in `sessionStorage` and navigates via `window.location.assign()`. Call `UseService<WebAuthService>()->ConsumeWebRedirectCallback()` during startup (or `UseWebAuth().ConsumeWebRedirectCallback()` inside a composable) to validate `state`, scrub OAuth parameters via `history.replaceState()`, and recover the `AuthOutcome`.

## Platform support matrix

| Platform | Native backend | Custom scheme | HTTPS callback | Loopback (`127.0.0.1`) | Ephemeral session | Detects user cancel | Programmatic UI cancel |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **iOS (15+)** | `ASWebAuthenticationSession` | Yes | iOS 17.4+ | No | Yes | Yes | Yes |
| **macOS (12+)** | `ASWebAuthenticationSession` + Default browser (Loopback) | Yes | macOS 14.4+ | Yes | ASWebAuth only | ASWebAuth only | ASWebAuth only |
| **Android (API 23+)** | Chrome Custom Tabs (`androidx.browser:browser`) + Trampoline Activity | Yes | Yes (App Links) | No | Provider-dependent | Yes | State cleanup only |
| **Windows** | `ShellExecuteW` + Winsock2 Loopback / `HandleCallbackUrl` | Yes | No | Yes | No | No (`timeout` / `CancelActiveSession`) | Socket/state cleanup only |
| **Linux** | `xdg-open` / `gio` + POSIX Loopback / `HandleCallbackUrl` | Yes | No | Yes | No | No (`timeout` / `CancelActiveSession`) | Socket/state cleanup only |
| **Web (Emscripten)** | `window.open` Popup (`BroadcastChannel` + `postMessage`) / Redirect | No | Yes (same-origin) | No | No | Popup only | Popup only |

## Cancellation, errors, and security guarantees

- **User cancel vs. Task cancel**: Dismissing the browser UI or calling `CancelActiveSession()` resumes the awaiting `Task` with `WebAuthErrorCode::UserCanceled`. Canceling the owning `Task` (`TaskHandle::Cancel()`, `TaskScope` destruction, or `Runtime` retirement) suppresses result delivery per the HuxerUI `Task` contract, closes any active `ASWebAuthenticationSession`, Web popup, or desktop loopback socket immediately, and frees the single-session concurrency slot.
- **Transport errors vs. OAuth provider errors**: Network, system, timeout, popup-block, and CSRF `StateMismatch` failures return `WebAuthError`. Valid, CSRF-verified callbacks containing `?error=...` succeed at the transport layer and expose `AuthOutcome::callback.oauth_error`.
- **No silent ephemeral downgrade**: `EphemeralSessionPolicy::RequireEphemeral` fails with `WebAuthErrorCode::Unsupported` on backends that cannot enforce browser session isolation.
- **No secret logging**: `WebAuthError::message` never embeds authorization codes, PKCE verifiers, CSRF states, or raw callback query strings. `PkcePair` wipes its verifier memory on destruction and `Clear()`.

## Testing

Build and run the native test suites from the library root:

```bash
cmake -S . -B build/tests -DHUXERUI_WEBAUTH_BUILD_TESTS=ON
cmake --build build/tests --config Debug
ctest --test-dir build/tests -C Debug --output-on-failure
```

Test suites cover all six platforms:

- Shared contract (`tests/webauth_contract_test.cpp`): RFC 7636 PKCE Appendix B vector, CSPRNG state/nonce generation, URL construction and callback parsing, all six platform capability profiles, CSRF validation, OAuth error handling, `Busy` concurrency, `CancelActiveSession()`, `TaskHandle::Cancel()`, timeout, Runtime retirement, and `127.0.0.1` loopback HTTP security and port cleanup.
- Windows (`tests/windows_backend_test.cpp`): Capabilities, end-to-end loopback flow and window activation, custom scheme handoff, `RequireEphemeral` / `HttpsCallback` rejection, and closed window handling.
- Linux (`tests/linux_backend_test.cpp`): Capabilities, POSIX loopback flow, and option validation.
- macOS (`tests/macos_backend_test.mm`): `ASWebAuthenticationSession` capabilities, macOS 14.4+ HTTPS capability gating, macOS loopback dual-path flow, and window lifecycle checks.
- iOS (`tests/ios_backend_test.mm`): `ASWebAuthenticationSession` capabilities, loopback rejection, and window lifecycle checks.
- Android (`tests/android_backend_test.cpp` and `platform/android/src/test/java/org/huxerui/lib/webauth/WebAuthAndroidTest.java`): Native C++ backend contract plus JVM JUnit tests for `WebAuthCallbackMatcher` and `WebAuthSessionRegistry`.
- Web (`tests/web_backend_test.cpp`): Emscripten WASM suite exercising `QueryCapabilitiesAsync()`, `BroadcastChannel` and `postMessage` popup flows, popup blocking, user close detection, programmatic popup cancellation, `WebPresentation::Redirect` recovery and URL scrubbing, and Web `crypto.getRandomValues` PKCE generation.

## License

[MIT](LICENSE)
