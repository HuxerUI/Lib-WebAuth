#pragma once

/// @file
/// @brief Cross-platform system browser authentication flow (OAuth 2.0 / RFC 8252) and PKCE library for HuxerUI.
///
/// Include `<huxerui/webauth.h>` and link `HuxerUI::WebAuth`, or use `import WebAuth;` with mcpp.
/// Register `Install()` (or `MakeInstallHook()`) once in `AppOptions::application_hooks`, then obtain a
/// `WebAuthService` handle through `UseWebAuth()` or `UseService<WebAuthService>()`.
///
/// Create and await returned `Task` values on the application thread inside a HuxerUI `TaskScope`, launched from a UI
/// event handler or committed `Lifecycle` setup. Every asynchronous operation returns a lazy `Task` that starts when
/// awaited and resumes on the application thread.
///
/// Lib-WebAuth uses system-trusted browser sessions rather than embedded WebViews, in accordance with RFC 8252:
/// - iOS (15+): `ASWebAuthenticationSession` (custom URL scheme and iOS 17.4+ HTTPS Associated Domains).
/// - macOS (12+): `ASWebAuthenticationSession` for custom URL scheme / macOS 14.4+ HTTPS callbacks, and the default
///   system browser with a local `127.0.0.1` loopback HTTP listener for `LoopbackCallback`.
/// - Android (API 23+): Chrome Custom Tabs (`androidx.browser:browser`) with a transparent trampoline `Activity` and
///   optional fallback to the system default browser.
/// - Windows: System default browser (`ShellExecuteW`) with a local `127.0.0.1` loopback HTTP listener or custom URL
///   scheme handoff via `HandleCallbackUrl()`.
/// - Linux: System default browser (`xdg-open`) with a local `127.0.0.1` loopback HTTP listener or custom URL scheme
///   handoff via `HandleCallbackUrl()`.
/// - Web (Emscripten): Browser popup (`window.open` + `BroadcastChannel`/`postMessage`) or full-page redirect
///   (`window.location.assign` + `ConsumeWebRedirectCallback()`).
///
/// Canceling an awaited `Task` (through `TaskHandle::Cancel()`, `TaskScope` retirement, or `Runtime` shutdown) follows
/// the HuxerUI `Task` contract: result delivery is suppressed without producing a `WebAuthError`, and active resources
/// such as `ASWebAuthenticationSession`, Web popups, or local loopback listening sockets are torn down immediately.

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <huxerui/app.h>
#include <huxerui/data.h>
#include <huxerui/task.h>
#include <huxerui/window.h>

namespace huxerui::webauth {

namespace detail {
class Service;
struct Access;
} // namespace detail

/// @brief Informational identifier of the active platform backend for system browser authentication.
///
/// Intended for diagnostics, telemetry, and status display. Base portable application branching on
/// `WebAuthCapabilities` flags rather than switching on backend kind.
enum class WebAuthBackendKind {
  /// No system browser authentication backend is available on this host.
  Unsupported,
  /// Apple `ASWebAuthenticationSession` on iOS 15+ and macOS 12+.
  AppleAuthSession,
  /// Android Chrome Custom Tabs (with optional default browser fallback) and trampoline callback Activity.
  AndroidCustomTabs,
  /// Desktop system default browser paired with a local `127.0.0.1` loopback listener or custom URL scheme handoff.
  DesktopBrowser,
  /// Web browser popup (`window.open`) or full-page redirect (`window.location.assign`).
  WebBrowser,
};

/// @brief Snapshot of system browser authentication capabilities on the current host and runtime context.
///
/// Obtain through `WebAuthService::QueryCapabilitiesAsync()`. Modifying a returned copy does not affect the backend.
/// Capabilities report host support rather than guaranteeing that an individual browser launch or network navigation
/// will succeed.
/// @see WebAuthService::QueryCapabilitiesAsync()
struct WebAuthCapabilities {
  /// True when at least one system browser authentication flow is available on this host.
  bool available = false;
  /// Primary platform backend identifier.
  WebAuthBackendKind backend = WebAuthBackendKind::Unsupported;
  /// True when `CustomSchemeCallback` is supported on this host.
  bool supports_custom_scheme = false;
  /// True when `HttpsCallback` is supported (iOS 17.4+/macOS 14.4+ Associated Domains, Android App Links, or Web
  /// same-origin HTTPS callbacks).
  bool supports_https_callback = false;
  /// True when `LoopbackCallback` (`127.0.0.1` ephemeral HTTP listener) is supported (Windows, Linux, and macOS).
  bool supports_loopback = false;
  /// True when `EphemeralSessionPolicy::RequireEphemeral` can be honored by the active browser backend.
  bool supports_ephemeral_session = false;
  /// True when `WebPresentation::Popup` is supported (Web secure contexts).
  bool supports_web_popup = false;
  /// True when `WebPresentation::Redirect` is supported (Web).
  bool supports_web_redirect = false;
  /// True when the platform can reliably detect that the user dismissed the browser UI and report
  /// `WebAuthErrorCode::UserCanceled` (true for Apple `ASWebAuthenticationSession`, Android Custom Tabs, and Web
  /// popups; false for external desktop browsers where applications should also offer an in-app cancel button).
  bool detects_user_cancel = false;
  /// True when starting a popup session requires direct invocation inside a transient user gesture (true on Web).
  bool requires_user_activation = false;
  /// True when canceling the `Task` or calling `CancelActiveSession()` can programmatically close the presented
  /// browser UI (true for Apple `ASWebAuthenticationSession` and Web popups).
  bool supports_programmatic_cancel = false;

  bool operator==(const WebAuthCapabilities&) const = default;
};

/// @brief Portable failure categories for system browser authentication, callback parsing, and PKCE helpers.
///
/// Protocol-level OAuth errors returned by an identity provider in a valid, CSRF-verified callback URL (such as
/// `?error=access_denied`) are reported in `AuthOutcome::callback.oauth_error` rather than as a `WebAuthErrorCode`.
/// Canceling an awaited `Task` suppresses result delivery and does not produce a `WebAuthErrorCode`.
enum class WebAuthErrorCode {
  /// A URL, scheme, path, state, timeout, PKCE entropy length, or option violated validation rules.
  InvalidArgument,
  /// The current platform or active backend does not support the requested callback target, presentation mode, or
  /// strict `EphemeralSessionPolicy::RequireEphemeral` requirement.
  Unsupported,
  /// Required host integration or runtime configuration is missing (such as a non-secure Web context or a missing
  /// Android host Activity / callback configuration).
  NotConfigured,
  /// Another interactive browser authentication session is already in progress on this service.
  Busy,
  /// The owning HuxerUI application `Runtime` has shut down or the originating `owner` window is closed.
  Closed,
  /// The user dismissed the system browser sheet, Custom Tab, or popup, or the application invoked
  /// `WebAuthService::CancelActiveSession()`.
  UserCanceled,
  /// No matching callback arrived before `AuthRequest::timeout` expired.
  Timeout,
  /// No compatible system browser or Custom Tabs provider could be launched on this device.
  BrowserUnavailable,
  /// The browser blocked opening the authentication popup window on Web.
  PopupBlocked,
  /// Opening a Web authentication popup requires an active transient user gesture.
  UserActivationRequired,
  /// Binding or starting the local `127.0.0.1` loopback HTTP listener failed (for example, port in use or blocked).
  LoopbackBindFailed,
  /// The callback URL's `state` parameter was missing or did not match `AuthRequest::expected_state`.
  StateMismatch,
  /// The system authentication container reported a network or TLS failure before completing navigation.
  NetworkError,
  /// An unclassified operating-system, browser, or cryptographic failure occurred.
  PlatformFailure,
};

/// @brief Structured authentication failure carrying a portable category and non-secret diagnostic text.
struct WebAuthError {
  /// Stable category suitable for application control flow and user-facing recovery decisions.
  WebAuthErrorCode code = WebAuthErrorCode::PlatformFailure;
  /// Human-readable English diagnostic text for logs. Guaranteed never to contain authorization codes, PKCE
  /// verifiers, CSRF state tokens, or full callback query strings.
  std::string message;
  /// Optional native error code formatted as text (such as an Apple `NSError` code, Win32 error, or POSIX `errno`).
  std::optional<std::string> platform_error_code;

  bool operator==(const WebAuthError&) const = default;
};

/// @brief Owned outcome carrying either a success payload or a `WebAuthError`.
///
/// Follows the SDK `Result` contract. Check `Succeeded()` before calling `Value()`, `operator->()`, or `Error()`;
/// accessing the inactive branch throws `std::logic_error`. Use `std::move(result).Value()` to transfer ownership of
/// move-only payloads such as `PkcePair`. A canceled `Task` delivers no result.
/// @tparam T Owned success value type, or `void` when success carries no payload.
template <class T> using WebAuthResult = Result<T, WebAuthError>;

/// @brief Controls whether the authentication browser session shares cookies with the system browser.
///
/// Enforced strictly when `RequireEphemeral` is selected so privacy-sensitive flows never downgrade silently.
enum class EphemeralSessionPolicy {
  /// Share cookies and existing single sign-on sessions with the system browser (RFC 8252 default).
  Shared,
  /// Enable an ephemeral/private browser session when supported by the platform (for example
  /// `ASWebAuthenticationSession.prefersEphemeralWebBrowserSession`), falling back to `Shared` otherwise.
  PreferEphemeral,
  /// Strictly require an ephemeral/private browser session; fail with `WebAuthErrorCode::Unsupported` when the host
  /// backend cannot enforce isolation.
  RequireEphemeral,
};

/// @brief Callback target matching a custom application URL scheme (for example `myapp://callback`).
///
/// Supported natively by `ASWebAuthenticationSession` on iOS/macOS, by the Android trampoline Activity when the host
/// manifest declares a matching `intent-filter`, and on desktop platforms when the application forwards matching
/// `UrlActivation` events to `WebAuthService::HandleCallbackUrl()`.
struct CustomSchemeCallback {
  /// Bare RFC 3986 scheme without `://` (for example `"com.example.app"`). Standard web schemes (`http`, `https`,
  /// `file`, `javascript`, `data`, `about`) are rejected.
  std::string scheme;
  /// Optional case-insensitive host filter used to distinguish authentication callbacks from other deep links.
  std::optional<std::string> expected_host;
  /// Optional exact path filter (for example `"/callback"`).
  std::optional<std::string> expected_path;

  bool operator==(const CustomSchemeCallback&) const = default;
};

/// @brief Callback target matching an HTTPS redirect URI (Associated Domains, Android App Links, or Web same-origin).
struct HttpsCallback {
  /// Absolute `https://` redirect URI with a non-empty host (for example `https://app.example.com/auth/callback`).
  Uri redirect_uri;

  bool operator==(const HttpsCallback&) const = default;
};

/// @brief Callback target starting a local `127.0.0.1` loopback HTTP/1.1 listener on desktop platforms.
///
/// Supported on Windows, Linux, and macOS. The listener binds strictly to IPv4 loopback (`127.0.0.1`, never `0.0.0.0`),
/// verifies the HTTP `Host` header to mitigate DNS rebinding, ignores unrelated browser probes such as `/favicon.ico`,
/// replies with a `Cache-Control: no-store` HTML page, and releases the socket immediately upon completion, timeout,
/// or cancellation.
struct LoopbackCallback {
  /// Exact HTTP request path to accept; must start with `'/'` and contain no whitespace, `'?'`, `'#'`, or NUL bytes.
  std::string path = "/callback";
  /// TCP port to bind on `127.0.0.1`. Zero (recommended per RFC 8252 Section 7.3) lets the OS pick an ephemeral port.
  std::uint16_t port = 0;
  /// When true, formats `resolved_redirect_uri` with host `localhost` instead of `127.0.0.1` (for providers that
  /// whitelist `http://localhost` only). The underlying listening socket still binds strictly to `127.0.0.1`.
  bool use_localhost_in_uri = false;
  /// Optional UTF-8 HTML document returned to the browser when a valid non-error callback arrives. Empty uses a
  /// minimal built-in completion page instructing the user to return to the application.
  std::optional<std::string> success_html;
  /// Optional UTF-8 HTML document returned when the callback carries an OAuth `error` parameter or fails `state`
  /// validation. Empty uses a minimal built-in error page.
  std::optional<std::string> error_html;
  /// When true, attempts to bring the originating desktop window to the foreground after receiving the callback.
  bool activate_owner_window = true;

  bool operator==(const LoopbackCallback&) const = default;
};

/// @brief Selects how the identity provider redirects back into the application.
using CallbackTarget = std::variant<CustomSchemeCallback, HttpsCallback, LoopbackCallback>;

/// @brief Browser presentation mode used on Web (Emscripten).
enum class WebPresentation {
  /// Open a same-origin-coordinated popup window (`window.open`) and await the callback via `BroadcastChannel` /
  /// `window.opener.postMessage` while polling for popup closure.
  Popup,
  /// Persist pending session state into `sessionStorage` and navigate the current browser tab via
  /// `window.location.assign()`; recover the callback on reload with `ConsumeWebRedirectCallback()`.
  Redirect,
};

/// @brief Web-specific presentation and storage hints. Ignored on non-Web platforms.
struct WebAuthWebOptions {
  /// Selects popup or full-page redirect mode on Web. Defaults to `WebPresentation::Popup`.
  WebPresentation presentation = WebPresentation::Popup;
  /// Requested popup width in CSS pixels when `presentation` is `WebPresentation::Popup`. Must be positive.
  int popup_width = 520;
  /// Requested popup height in CSS pixels when `presentation` is `WebPresentation::Popup`. Must be positive.
  int popup_height = 680;
  /// Non-empty key prefix used in `sessionStorage` for `WebPresentation::Redirect` recovery.
  std::string storage_key_prefix = "huxerui.webauth.";

  bool operator==(const WebAuthWebOptions&) const = default;
};

/// @brief Android-specific Chrome Custom Tabs hints. Ignored on non-Android platforms.
struct WebAuthAndroidOptions {
  /// When true, falls back to launching the system default browser (`ACTION_VIEW`) if no browser on the device
  /// supports Chrome Custom Tabs. When false, fails with `WebAuthErrorCode::BrowserUnavailable`.
  bool allow_default_browser_fallback = true;
  /// When true, displays the remote page title in the Custom Tabs toolbar.
  bool show_title = true;

  bool operator==(const WebAuthAndroidOptions&) const = default;
};

/// @brief Complete configuration for one system browser authentication session.
///
/// Options are validated by `WebAuthService::AuthenticateAsync()` when the returned `Task` runs.
///
/// @code{.cpp}
/// using namespace huxerui;
/// using namespace huxerui::webauth;
///
/// auto pkce = PkcePair::Generate().Value();
/// auto csrf_state = GenerateState().Value();
///
/// AuthRequest request{
///     .authorization_url =
///         [&pkce, &csrf_state](const Uri& redirect_uri) {
///           return BuildAuthorizationUrl({
///               .authorization_endpoint = Uri("https://accounts.example.com/oauth/authorize"),
///               .client_id = "my-desktop-client",
///               .redirect_uri = redirect_uri,
///               .scopes = {"openid", "profile"},
///               .state = csrf_state,
///               .code_challenge = std::string(pkce.CodeChallenge()),
///           }).Value();
///         },
///     .callback = LoopbackCallback{.path = "/callback", .port = 0},
///     .expected_state = csrf_state,
/// };
/// @endcode
/// @see WebAuthService::AuthenticateAsync(), CallbackTarget, BuildAuthorizationUrl()
struct AuthRequest {
  /// Authorization URL to open in the system browser.
  ///
  /// Supply either:
  /// - a pre-built absolute `https://` `Uri`, or
  /// - a factory `std::function<Uri(const Uri& resolved_redirect_uri)>` invoked once on the application thread after
  ///   any dynamic loopback port is bound, receiving the resolved redirect URI (such as
  ///   `http://127.0.0.1:54321/callback`).
  ///
  /// The resolved URL must use the `https` scheme with a non-empty host.
  std::variant<Uri, std::function<Uri(const Uri& resolved_redirect_uri)>> authorization_url;
  /// Redirect interception strategy for this session.
  CallbackTarget callback = CustomSchemeCallback{};
  /// Optional CSRF protection token. When set, the callback must contain a matching `state` parameter (compared in
  /// constant time) or the session fails with `WebAuthErrorCode::StateMismatch`.
  std::optional<std::string> expected_state;
  /// Cookie-sharing policy for the system browser session. Defaults to `EphemeralSessionPolicy::Shared`.
  EphemeralSessionPolicy ephemeral_session = EphemeralSessionPolicy::Shared;
  /// Optional deadline waiting for the callback after starting the session. Must be positive when set. Defaults to 5
  /// minutes so orphaned external browser flows release desktop loopback ports automatically.
  std::optional<std::chrono::milliseconds> timeout = std::chrono::minutes(5);
  /// Web-only presentation hints. Ignored on native platforms.
  WebAuthWebOptions web{};
  /// Android-only Custom Tabs hints. Ignored on non-Android platforms.
  WebAuthAndroidOptions android{};
};

/// @brief One decoded key-value parameter extracted from a callback URI query or fragment component.
struct QueryParameter {
  /// Percent-decoded parameter name.
  std::string name;
  /// Percent-decoded parameter value.
  std::string value;

  bool operator==(const QueryParameter&) const = default;
};

/// @brief Standard RFC 6749 OAuth 2.0 protocol error returned by an identity provider in a callback URL.
struct OAuthCallbackError {
  /// Machine-readable error token from the `error` parameter (for example `"access_denied"` or `"invalid_scope"`).
  std::string error;
  /// Optional human-readable explanation from `error_description`.
  std::optional<std::string> description;
  /// Optional documentation URI from `error_uri`.
  std::optional<std::string> uri;

  bool operator==(const OAuthCallbackError&) const = default;
};

/// @brief Decoded parameters and OAuth convenience fields extracted from a callback URL.
///
/// Obtain directly from `AuthOutcome::callback` or via the pure helper `ParseCallbackUrl()`.
struct ParsedCallback {
  /// Exact unnormalized callback URI delivered by the browser or platform shell.
  Uri raw_url;
  /// Ordered decoded parameters from the URI query component (`?...`), preserving duplicates.
  std::vector<QueryParameter> query_parameters;
  /// Ordered decoded parameters from the URI fragment component (`#...`), preserving duplicates.
  std::vector<QueryParameter> fragment_parameters;
  /// Authorization code from `code` (checked in query first, then fragment).
  std::optional<std::string> code;
  /// CSRF correlation token from `state` (checked in query first, then fragment).
  std::optional<std::string> state;
  /// Populated when the callback contains a non-empty `error` parameter (checked in query first, then fragment).
  std::optional<OAuthCallbackError> oauth_error;

  /// @brief Reports whether the identity provider returned an OAuth `error` parameter in the callback URL.
  /// @return True when `oauth_error` is populated; false otherwise.
  bool HasOAuthError() const noexcept { return oauth_error.has_value(); }

  /// @brief Looks up the first query parameter with an exact matching name.
  /// @param name Decoded parameter name to search for.
  /// @return Borrowed view of the parameter value valid while this `ParsedCallback` stays alive, or `std::nullopt`.
  std::optional<std::string_view> FindQueryParameter(std::string_view name) const noexcept;

  /// @brief Looks up the first fragment parameter with an exact matching name.
  /// @param name Decoded parameter name to search for.
  /// @return Borrowed view of the parameter value valid while this `ParsedCallback` stays alive, or `std::nullopt`.
  std::optional<std::string_view> FindFragmentParameter(std::string_view name) const noexcept;

  bool operator==(const ParsedCallback&) const = default;
};

/// @brief Result delivered when a system browser authentication session receives a matching, CSRF-verified callback.
struct AuthOutcome {
  /// Backend that executed the authentication session.
  WebAuthBackendKind backend = WebAuthBackendKind::Unsupported;
  /// Resolved redirect URI used for the authorization request. When using a dynamic loopback port (`port = 0`), pass
  /// `resolved_redirect_uri.ToString()` as the `redirect_uri` field in your subsequent `/token` exchange request.
  Uri resolved_redirect_uri;
  /// Raw callback URI and decoded parameters (already verified against `AuthRequest::expected_state` when supplied).
  ParsedCallback callback;

  bool operator==(const AuthOutcome&) const = default;
};

/// @brief Move-only RFC 7636 PKCE verifier and `S256` challenge pair that wipes its verifier on destruction.
///
/// Only the SHA-256 (`S256`) challenge method is provided; the insecure `plain` method is intentionally omitted.
/// Destruction and move-assignment overwrite `code_verifier` memory using a compiler-barrier wipe before releasing
/// storage.
///
/// @code{.cpp}
/// using namespace huxerui::webauth;
///
/// auto pkce_result = PkcePair::Generate();
/// if (pkce_result.Succeeded()) {
///   PkcePair pkce = std::move(pkce_result).Value();
///   std::string_view challenge = pkce.CodeChallenge(); // Send in /authorize
///   std::string_view verifier = pkce.CodeVerifier();   // Send in /token POST body
/// }
/// @endcode
class PkcePair final {
public:
  PkcePair() noexcept = default;
  ~PkcePair();
  PkcePair(const PkcePair&) = delete;
  PkcePair& operator=(const PkcePair&) = delete;
  PkcePair(PkcePair&& other) noexcept;
  PkcePair& operator=(PkcePair&& other) noexcept;

  /// @brief Generates a fresh PKCE verifier and matching `S256` challenge using the OS cryptographic RNG.
  /// @param entropy_bytes Random byte count before Base64URL encoding, in `[32, 96]` (defaults to 32 bytes, yielding
  /// a 43-character verifier compliant with RFC 7636's 43..128 character range).
  /// @return Owned `PkcePair` on success, `WebAuthErrorCode::InvalidArgument` if `entropy_bytes` is out of range, or
  /// `WebAuthErrorCode::PlatformFailure` if the OS CSPRNG fails.
  static WebAuthResult<PkcePair> Generate(std::size_t entropy_bytes = 32);

  /// @brief Derives the RFC 7636 `S256` Base64URL(SHA-256(verifier)) challenge for an existing verifier string.
  /// @param code_verifier Valid RFC 7636 unreserved ASCII verifier string of length 43..128.
  /// @return Derived Base64URL-encoded SHA-256 challenge without padding, or `WebAuthErrorCode::InvalidArgument` if
  /// `code_verifier` violates RFC 7636 syntax or length constraints.
  static WebAuthResult<std::string> DeriveS256Challenge(std::string_view code_verifier);

  /// @brief Borrows the secret `code_verifier` string without copying.
  /// @return View valid while this `PkcePair` remains alive and unmodified; empty when default-constructed or moved.
  std::string_view CodeVerifier() const noexcept { return verifier_; }

  /// @brief Borrows the derived `S256` `code_challenge` string without copying.
  /// @return View valid while this `PkcePair` remains alive and unmodified; empty when default-constructed or moved.
  std::string_view CodeChallenge() const noexcept { return challenge_; }

  /// @brief Returns the RFC 7636 `code_challenge_method` token (`"S256"`).
  /// @return Constant string view `"S256"`.
  static constexpr std::string_view ChallengeMethod() noexcept { return "S256"; }

  /// @brief Reports whether this pair holds a generated verifier and challenge.
  /// @return True when populated; false when default-constructed, moved from, or cleared.
  bool HasValue() const noexcept { return !verifier_.empty() && !challenge_.empty(); }

  /// @brief Securely wipes the stored `code_verifier` and clears the challenge.
  void Clear() noexcept;

private:
  PkcePair(std::string verifier, std::string challenge) noexcept;
  std::string verifier_;
  std::string challenge_;
};

/// @brief Generates a URL-safe Base64URL CSRF `state` token using the OS cryptographic RNG.
/// @param entropy_bytes Random byte count before Base64URL encoding, in `[16, 128]` (defaults to 32 bytes / 256 bits).
/// @return Base64URL token without padding, `WebAuthErrorCode::InvalidArgument` if out of range, or
/// `WebAuthErrorCode::PlatformFailure` if the OS CSPRNG fails.
WebAuthResult<std::string> GenerateState(std::size_t entropy_bytes = 32);

/// @brief Generates a URL-safe Base64URL OpenID Connect `nonce` token using the OS cryptographic RNG.
/// @param entropy_bytes Random byte count before Base64URL encoding, in `[16, 128]` (defaults to 32 bytes / 256 bits).
/// @return Base64URL token without padding, `WebAuthErrorCode::InvalidArgument` if out of range, or
/// `WebAuthErrorCode::PlatformFailure` if the OS CSPRNG fails.
WebAuthResult<std::string> GenerateNonce(std::size_t entropy_bytes = 32);

/// @brief Parses query and fragment parameters and OAuth 2.0 fields from an absolute callback URI.
/// @param callback_url Valid absolute callback URI received from an identity provider.
/// @return Populated `ParsedCallback` on success, or `WebAuthErrorCode::InvalidArgument` if percent-encoding or UTF-8
/// decoding of parameters is malformed.
WebAuthResult<ParsedCallback> ParseCallbackUrl(const Uri& callback_url);

/// @brief Parameters used by `BuildAuthorizationUrl()` to construct an RFC 6749 / RFC 7636 authorization request URI.
struct AuthorizationUrlParams {
  /// Absolute `https://` authorization endpoint URI with a non-empty host. Existing query parameters are preserved.
  Uri authorization_endpoint;
  /// Non-empty OAuth 2.0 `client_id`.
  std::string client_id;
  /// Redirect URI registered with the identity provider (such as a custom scheme, HTTPS URI, or resolved loopback URI).
  Uri redirect_uri;
  /// OAuth 2.0 `response_type` parameter; defaults to `"code"`.
  std::string response_type = "code";
  /// Optional ordered list of scopes joined with single spaces for the `scope` parameter.
  std::vector<std::string> scopes;
  /// Optional CSRF `state` parameter.
  std::optional<std::string> state;
  /// Optional OpenID Connect `nonce` parameter.
  std::optional<std::string> nonce;
  /// Optional PKCE `code_challenge` (typically from `PkcePair::CodeChallenge()`).
  std::optional<std::string> code_challenge;
  /// Optional PKCE `code_challenge_method`. Defaults to `"S256"` automatically when `code_challenge` is provided.
  std::optional<std::string> code_challenge_method;
  /// Optional OIDC `prompt` hint (for example `"login"`, `"consent"`, or `"select_account"`).
  std::optional<std::string> prompt;
  /// Optional OIDC `login_hint` (for example a pre-filled email address).
  std::optional<std::string> login_hint;
  /// Optional provider-specific extra query parameters appended in order.
  std::vector<QueryParameter> extra_parameters;
};

/// @brief Constructs a properly percent-encoded OAuth 2.0 / OIDC authorization URL.
/// @param params Endpoint, client identifier, redirect URI, scopes, PKCE challenge, CSRF state, and extra parameters.
/// @return Constructed absolute `https://` `Uri` on success, or `WebAuthErrorCode::InvalidArgument` if required fields
/// are empty, the endpoint is not `https://`, or any string contains invalid UTF-8 or embedded NUL characters.
/// @code{.cpp}
/// using namespace huxerui;
/// using namespace huxerui::webauth;
///
/// auto pkce = PkcePair::Generate().Value();
/// auto csrf = GenerateState().Value();
/// auto url = BuildAuthorizationUrl({
///     .authorization_endpoint = Uri("https://github.com/login/oauth/authorize"),
///     .client_id = "Iv1.example",
///     .redirect_uri = Uri("myapp://auth/callback"),
///     .scopes = {"read:user", "user:email"},
///     .state = csrf,
///     .code_challenge = std::string(pkce.CodeChallenge()),
/// });
/// @endcode
WebAuthResult<Uri> BuildAuthorizationUrl(const AuthorizationUrlParams& params);

/// @brief Optional installation defaults supplied to `InstallWithOptions()` or `MakeInstallHook()`.
struct InstallOptions {
  /// Optional default UTF-8 HTML document served by desktop `LoopbackCallback` on success when the per-request
  /// `LoopbackCallback::success_html` is unset.
  std::optional<std::string> default_loopback_success_html;
  /// Optional default UTF-8 HTML document served by desktop `LoopbackCallback` on OAuth error or `state` mismatch when
  /// the per-request `LoopbackCallback::error_html` is unset.
  std::optional<std::string> default_loopback_error_html;
};

/// @brief Lightweight application-thread handle to the installed system browser authentication service.
///
/// Acquire through `UseWebAuth()` or `UseService<WebAuthService>()` after registering `Install()`,
/// `InstallWithOptions()`, or `MakeInstallHook()` in `AppOptions::application_hooks`. Handles retain a weak reference
/// to the application service so calls after `Runtime` shutdown fail safely with `WebAuthErrorCode::Closed`.
///
/// Only one interactive authentication session may run at a time; overlapping `AuthenticateAsync()` calls return
/// `WebAuthErrorCode::Busy`.
///
/// @code{.cpp}
/// #include <huxerui/huxerui.h>
/// #include <huxerui/webauth.h>
///
/// using namespace huxerui;
/// using namespace huxerui::webauth;
///
/// [[huxerui::composable]]
/// View SignInButton() {
///   const auto auth = UseWebAuth();
///   const auto window = UseWindow();
///   const auto tasks = UseTaskScope();
///   const auto status = UseState(std::string("Signed out"));
///
///   return Column {
///       Button("Sign in").OnClick([auth, window, tasks, status] {
///         tasks.Launch([auth, window, status]() -> Task<void> {
///           auto pkce = PkcePair::Generate();
///           auto csrf = GenerateState();
///           if (!pkce.Succeeded() || !csrf.Succeeded()) {
///             status = "Could not initialize PKCE";
///             co_return;
///           }
///           AuthRequest request{
///               .authorization_url =
///                   [challenge = std::string(pkce->CodeChallenge()),
///                    csrf_val = csrf.Value()](const Uri& redirect_uri) {
///                     return BuildAuthorizationUrl({
///                         .authorization_endpoint = Uri("https://auth.example.com/authorize"),
///                         .client_id = "demo-client",
///                         .redirect_uri = redirect_uri,
///                         .scopes = {"openid", "profile"},
///                         .state = csrf_val,
///                         .code_challenge = challenge,
///                     }).Value();
///                   },
///               .callback = LoopbackCallback{.path = "/callback"},
///               .expected_state = csrf.Value(),
///           };
///           auto outcome = co_await auth.AuthenticateAsync(window, std::move(request));
///           if (!outcome.Succeeded()) {
///             status = outcome.Error().message;
///           } else if (outcome->callback.HasOAuthError()) {
///             status = "Provider error: " + outcome->callback.oauth_error->error;
///           } else {
///             status = "Received authorization code";
///           }
///         });
///       }),
///       Text(status),
///   };
/// }
/// @endcode
/// @see Install(), InstallWithOptions(), MakeInstallHook(), UseWebAuth()
class WebAuthService final {
public:
  /// @brief Queries system browser authentication capabilities on the current host without showing UI or binding ports.
  /// @return Lazy `Task` yielding `WebAuthCapabilities` on success, or `WebAuthErrorCode::Closed` after `Runtime`
  /// shutdown. On unsupported hosts, succeeds with `WebAuthCapabilities::available == false`.
  /// @pre Call and await on the application thread inside a live `TaskScope`.
  Task<WebAuthResult<WebAuthCapabilities>> QueryCapabilitiesAsync() const;

  /// @brief Launches a system-trusted browser authentication session anchored to `owner` and awaits the callback URL.
  ///
  /// Validates the request, enforces single-session concurrency (`WebAuthErrorCode::Busy`), prepares any desktop
  /// loopback listener, resolves `authorization_url`, opens the system browser container, waits for a matching
  /// callback or timeout, verifies `expected_state` in constant time, and parses query/fragment parameters.
  ///
  /// Canceling the owning `Task` suppresses result delivery, releases the session slot immediately, tears down any
  /// active loopback socket, and closes the browser UI on platforms where `supports_programmatic_cancel` is true.
  /// @param owner Live originating window obtained from `UseWindow()` used to anchor Apple authentication sheets,
  /// launch Android Custom Tabs, or reactivate desktop windows after loopback completion.
  /// @param request Authorization URL (or factory), callback target, optional CSRF `expected_state`, ephemeral session
  /// policy, timeout, and platform hints.
  /// @return Lazy `Task` yielding `AuthOutcome` when a matching CSRF-verified callback arrives, or a `WebAuthError`
  /// distinguishing user cancellation (`UserCanceled`), CSRF rejection (`StateMismatch`), timeout (`Timeout`),
  /// missing browser/popup block, loopback bind failure, or platform/network errors.
  /// @pre Call and await on the application thread inside a live `TaskScope` while `owner` is open.
  Task<WebAuthResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner, AuthRequest request) const;

  /// @brief Explicitly cancels the currently active authentication session, settling its `Task` with `UserCanceled`.
  ///
  /// Useful on desktop platforms where external browsers do not report tab closure, allowing an in-app "Cancel sign-in"
  /// button to stop the local loopback listener immediately and resume the awaiting coroutine with
  /// `WebAuthErrorCode::UserCanceled`.
  /// @return True if an active session was signaled to cancel; false if no session was active or the service is closed.
  /// @pre Call on the application thread.
  bool CancelActiveSession() const noexcept;

  /// @brief Forwards an external `UrlActivation` URI to an active authentication session waiting on a matching
  /// `CustomSchemeCallback` or `HttpsCallback`.
  ///
  /// Lib-WebAuth intentionally does not register `ApplicationContext::OnActivation()` because HuxerUI permits only one
  /// application-wide activation handler. Call this method from your application's `OnActivation` callback: when it
  /// returns `true`, the URL belonged to the active authentication session and was consumed; when it returns `false`,
  /// route the URL as an ordinary application deep link.
  /// @param url Incoming absolute URI from `UrlActivation::url`.
  /// @return True if the URI matched and completed the active authentication session; false otherwise.
  /// @pre Call on the application thread.
  bool HandleCallbackUrl(const Uri& url) const;

  /// @brief Consumes and validates a pending Web full-page redirect callback (`WebPresentation::Redirect`) after reload.
  ///
  /// Call once during application startup on Web before routing initial UI. When a matching pending redirect record is
  /// present in `sessionStorage`, this method validates `expected_state`, removes sensitive OAuth parameters from the
  /// browser address bar via `history.replaceState`, clears the pending storage entry, and returns the parsed outcome
  /// (or a `WebAuthError` such as `StateMismatch`). Always returns `std::nullopt` on non-Web platforms or when no
  /// pending redirect callback exists.
  /// @param storage_key_prefix Key prefix matching `WebAuthWebOptions::storage_key_prefix` used when launching the
  /// redirect (defaults to `"huxerui.webauth."`).
  /// @return `std::nullopt` when no pending Web redirect callback exists; otherwise a `WebAuthResult<AuthOutcome>`.
  /// @pre Call on the application thread.
  std::optional<WebAuthResult<AuthOutcome>>
  ConsumeWebRedirectCallback(std::string_view storage_key_prefix = "huxerui.webauth.") const;

private:
  explicit WebAuthService(std::weak_ptr<detail::Service> service) noexcept;
  std::weak_ptr<detail::Service> service_;
  friend struct detail::Access;
  friend WebAuthService UseWebAuth();
  friend void InstallWithOptions(ApplicationContext& context, InstallOptions options);
};

/// @brief Installs `WebAuthService` and its platform integrations into the application with default options.
///
/// Register once in `AppOptions::application_hooks`. Installation never launches a browser, binds a socket, or claims
/// `ApplicationContext::OnActivation()`. Application shutdown retires the service cleanly and cancels any active
/// loopback listener or session; lingering handles then report `WebAuthErrorCode::Closed`.
/// @param context Borrowed application installation context; not retained after this call returns.
/// @pre Register once in `AppOptions::application_hooks`.
/// @code{.cpp}
/// const huxerui::Application application{
///     App,
///     {.application_hooks = {huxerui::webauth::Install}},
/// };
/// @endcode
/// @see InstallWithOptions(), MakeInstallHook(), UseWebAuth()
void Install(ApplicationContext& context);

/// @brief Installs `WebAuthService` with explicit default loopback HTML templates.
/// @param context Borrowed application installation context; not retained after this call returns.
/// @param options Default desktop loopback HTML templates validated for UTF-8 without embedded NUL bytes.
/// @throws std::invalid_argument If any supplied HTML template contains invalid UTF-8 or embedded NUL bytes.
/// @pre Register once during `AppOptions::application_hooks`.
/// @see Install(), MakeInstallHook()
void InstallWithOptions(ApplicationContext& context, InstallOptions options);

/// @brief Creates an `ApplicationHook` that installs `WebAuthService` with explicit options.
/// @param options Configuration retained by the returned hook until application startup runs.
/// @return An `ApplicationHook` suitable for `AppOptions::application_hooks`.
/// @code{.cpp}
/// const huxerui::Application application{
///     App,
///     {.application_hooks = {huxerui::webauth::MakeInstallHook({
///          .default_loopback_success_html = "<!doctype html><html><body>Signed in.</body></html>",
///      })}},
/// };
/// @endcode
/// @see Install(), InstallWithOptions()
ApplicationHook MakeInstallHook(InstallOptions options);

/// @brief Acquires a lightweight handle to the installed `WebAuthService` from a composable context.
///
/// Equivalent to dereferencing `UseService<WebAuthService>()`. Use `UseService<WebAuthService>()` directly in
/// non-composable application-thread callbacks such as `ApplicationContext::OnActivation()`.
/// @return Copyable `WebAuthService` handle referencing the current `Runtime`'s service.
/// @throws std::logic_error If `WebAuthService` was not installed or no active application context exists.
/// @see WebAuthService, Install()
WebAuthService UseWebAuth();

} // namespace huxerui::webauth
