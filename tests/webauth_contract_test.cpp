#include "webauth_test_runtime.h"

#include "web_auth_internal.h"
#include "web_auth_loopback.h"

#include <atomic>
#include <chrono>
#include <iostream>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>

namespace {

using namespace huxerui;
using namespace huxerui::webauth;
using namespace huxerui::webauth::testing;

class MockBackend final : public webauth::detail::Backend {
public:
  WebAuthCapabilities capabilities;
  std::function<Task<WebAuthResult<AuthOutcome>>(WindowHandle, webauth::detail::ActiveSessionContext)>
      handler;
  std::function<std::optional<WebAuthResult<AuthOutcome>>(std::string_view)> redirect_consumer;

  Task<WebAuthResult<WebAuthCapabilities>> QueryCapabilitiesAsync() const override {
    co_return WebAuthResult<WebAuthCapabilities>::Success(capabilities);
  }

  Task<WebAuthResult<AuthOutcome>> AuthenticateAsync(
      WindowHandle owner, webauth::detail::ActiveSessionContext session) override {
    if (handler) {
      co_return co_await handler(std::move(owner), std::move(session));
    }
    co_return webauth::detail::Failure<AuthOutcome>(WebAuthErrorCode::Unsupported, "No mock handler");
  }

  std::optional<WebAuthResult<AuthOutcome>> ConsumeWebRedirectCallback(
      std::string_view prefix) const override {
    if (redirect_consumer) {
      return redirect_consumer(prefix);
    }
    return std::nullopt;
  }
};

void TestPkceRfc7636AndRandomHelpers() {
  // RFC 7636 Appendix B test vector.
  const auto derived =
      PkcePair::DeriveS256Challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
  Check(derived.Succeeded(), "RFC 7636 DeriveS256Challenge failed");
  Check(derived.Value() == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        "RFC 7636 S256 test vector mismatch");

  Check(!PkcePair::DeriveS256Challenge("too-short").Succeeded(),
        "Short PKCE verifier must fail");
  Check(!PkcePair::DeriveS256Challenge(std::string(129, 'a')).Succeeded(),
        "Oversized PKCE verifier must fail");
  Check(!PkcePair::DeriveS256Challenge(std::string(43, '+')).Succeeded(),
        "Non-unreserved PKCE character must fail");

  Check(!PkcePair::Generate(31).Succeeded(), "PKCE entropy below 32 must fail");
  Check(!PkcePair::Generate(97).Succeeded(), "PKCE entropy above 96 must fail");

  auto pkce_a = PkcePair::Generate();
  auto pkce_b = PkcePair::Generate(64);
  Check(pkce_a.Succeeded() && pkce_b.Succeeded(), "PkcePair::Generate failed");
  Check(pkce_a->HasValue(), "Generated PkcePair must have value");
  Check(pkce_a->CodeVerifier().size() == 43, "Default 32-byte verifier must be 43 chars");
  Check(pkce_a->CodeChallenge().size() == 43, "SHA-256 Base64URL challenge must be 43 chars");
  Check(PkcePair::ChallengeMethod() == "S256", "Challenge method must be S256");
  Check(pkce_a->CodeVerifier() != pkce_b->CodeVerifier(), "Two verifiers must be distinct");

  const auto recomputed = PkcePair::DeriveS256Challenge(pkce_a->CodeVerifier());
  Check(recomputed.Succeeded() && recomputed.Value() == pkce_a->CodeChallenge(),
        "Generated PKCE challenge must match DeriveS256Challenge");

  PkcePair moved = std::move(pkce_a).Value();
  Check(moved.HasValue(), "Moved-to PkcePair must have value");
  moved.Clear();
  Check(!moved.HasValue() && moved.CodeVerifier().empty() && moved.CodeChallenge().empty(),
        "Cleared PkcePair must be empty");

  Check(!GenerateState(15).Succeeded(), "State entropy below 16 must fail");
  Check(!GenerateNonce(129).Succeeded(), "Nonce entropy above 128 must fail");
  auto s1 = GenerateState();
  auto s2 = GenerateState();
  auto n1 = GenerateNonce();
  Check(s1.Succeeded() && s2.Succeeded() && n1.Succeeded(), "State/Nonce generation failed");
  Check(s1.Value() != s2.Value(), "Generated states must be unique");
  Check(s1->find('=') == std::string::npos && s1->find('+') == std::string::npos &&
            s1->find('/') == std::string::npos,
        "Generated state must be Base64URL without padding");
}

void TestBuildAuthorizationUrlAndCallbackParsing() {
  auto built = BuildAuthorizationUrl({
      .authorization_endpoint = Uri("https://idp.example.test/oauth/authorize?existing=1#frag"),
      .client_id = "client 123",
      .redirect_uri = Uri("myapp://auth/callback"),
      .scopes = {"openid", "profile", "email"},
      .state = "st+1/2=3",
      .nonce = "nonce_abc",
      .code_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      .prompt = "consent",
      .login_hint = "user@example.test",
      .extra_parameters = {{"access_type", "offline"}},
  });
  Check(built.Succeeded(), "BuildAuthorizationUrl failed");
  const auto parsed_auth = ParseCallbackUrl(built.Value());
  Check(parsed_auth.Succeeded(), "ParseCallbackUrl on built authorization URL failed");
  Check(parsed_auth->FindQueryParameter("existing") == "1", "Existing query parameter lost");
  Check(parsed_auth->FindQueryParameter("client_id") == "client 123", "client_id decoding mismatch");
  Check(parsed_auth->FindQueryParameter("redirect_uri") == "myapp://auth/callback",
        "redirect_uri decoding mismatch");
  Check(parsed_auth->FindQueryParameter("scope") == "openid profile email", "scope mismatch");
  Check(parsed_auth->FindQueryParameter("state") == "st+1/2=3", "state roundtrip mismatch");
  Check(parsed_auth->FindQueryParameter("code_challenge_method") == "S256",
        "Default code_challenge_method must be S256");
  Check(parsed_auth->FindQueryParameter("access_type") == "offline", "extra param mismatch");
  Check(built->Fragment() == std::optional<std::string_view>("frag"), "Fragment not preserved");

  auto non_https = BuildAuthorizationUrl({
      .authorization_endpoint = Uri("http://idp.example.test/authorize"),
      .client_id = "cid",
      .redirect_uri = Uri("myapp://cb"),
  });
  Check(!non_https.Succeeded() && non_https.Error().code == WebAuthErrorCode::InvalidArgument,
        "Non-HTTPS authorization_endpoint must be rejected");

  auto oauth_err_cb = ParseCallbackUrl(Uri(
      "myapp://auth/callback?error=access_denied&error_description=User+denied+consent&"
      "error_uri=https%3A%2F%2Fidp.example.test%2Ferr&state=abc"));
  Check(oauth_err_cb.Succeeded(), "ParseCallbackUrl for OAuth error callback failed");
  Check(oauth_err_cb->HasOAuthError(), "Expected oauth_error to be populated");
  Check(oauth_err_cb->oauth_error->error == "access_denied", "OAuth error token mismatch");
  Check(oauth_err_cb->oauth_error->description == "User denied consent",
        "OAuth error description mismatch");
  Check(oauth_err_cb->oauth_error->uri == "https://idp.example.test/err",
        "OAuth error uri mismatch");
  Check(oauth_err_cb->state == "abc", "OAuth error state mismatch");

  auto fragment_cb = ParseCallbackUrl(Uri("https://app.example.test/cb#code=frag_code&state=s9"));
  Check(fragment_cb.Succeeded(), "Fragment callback parsing failed");
  Check(fragment_cb->code == "frag_code" && fragment_cb->state == "s9",
        "Fragment fallback extraction failed");
}

void TestSixPlatformCapabilityProfiles() {
  const std::vector<WebAuthCapabilities> profiles = {
      WebAuthCapabilities{
          .available = true,
          .backend = WebAuthBackendKind::AppleAuthSession,
          .supports_custom_scheme = true,
          .supports_https_callback = true,
          .supports_loopback = false,
          .supports_ephemeral_session = true,
          .detects_user_cancel = true,
          .supports_programmatic_cancel = true,
      },
      WebAuthCapabilities{
          .available = true,
          .backend = WebAuthBackendKind::AppleAuthSession,
          .supports_custom_scheme = true,
          .supports_https_callback = true,
          .supports_loopback = true,
          .supports_ephemeral_session = true,
          .detects_user_cancel = true,
          .supports_programmatic_cancel = true,
      },
      WebAuthCapabilities{
          .available = true,
          .backend = WebAuthBackendKind::AndroidCustomTabs,
          .supports_custom_scheme = true,
          .supports_https_callback = true,
          .supports_loopback = false,
          .supports_ephemeral_session = false,
          .detects_user_cancel = true,
          .supports_programmatic_cancel = false,
      },
      WebAuthCapabilities{
          .available = true,
          .backend = WebAuthBackendKind::DesktopBrowser,
          .supports_custom_scheme = true,
          .supports_https_callback = false,
          .supports_loopback = true,
          .supports_ephemeral_session = false,
          .detects_user_cancel = false,
          .supports_programmatic_cancel = false,
      },
      WebAuthCapabilities{
          .available = true,
          .backend = WebAuthBackendKind::WebBrowser,
          .supports_custom_scheme = false,
          .supports_https_callback = true,
          .supports_loopback = false,
          .supports_ephemeral_session = false,
          .supports_web_popup = true,
          .supports_web_redirect = true,
          .detects_user_cancel = true,
          .requires_user_activation = true,
          .supports_programmatic_cancel = true,
      },
      WebAuthCapabilities{
          .available = false,
          .backend = WebAuthBackendKind::Unsupported,
      },
  };

  for (const auto& expected : profiles) {
    auto mock = std::make_shared<MockBackend>();
    mock->capabilities = expected;
    webauth::detail::SetBackendFactoryForTesting([mock] { return mock; });
    TestRuntime runtime;
    const auto res = runtime.RunTask(runtime.Service()->QueryCapabilitiesAsync());
    Check(res.Succeeded() && res.Value() == expected, "Capability profile roundtrip mismatch");
  }
  webauth::detail::SetBackendFactoryForTesting({});
}

void TestCsrfOAuthErrorBusyCancelTimeoutAndShutdown() {
  auto mock = std::make_shared<MockBackend>();
  mock->capabilities.available = true;
  mock->capabilities.backend = WebAuthBackendKind::AppleAuthSession;
  mock->capabilities.supports_custom_scheme = true;

  std::atomic<int> cancel_callbacks{0};
  mock->handler = [&cancel_callbacks](WindowHandle, webauth::detail::ActiveSessionContext ctx)
      -> Task<WebAuthResult<AuthOutcome>> {
    const Uri resolved = webauth::detail::DefaultRedirectUriForStaticCallback(ctx.request.callback);
    co_return co_await AwaitCallback<WebAuthResult<AuthOutcome>>(
        [&cancel_callbacks, resolved, ctx = std::move(ctx)](
            CallbackCompletion<WebAuthResult<AuthOutcome>> completion) -> std::function<void()> {
          auto settled = std::make_shared<std::atomic<bool>>(false);
          ctx.register_url_waiter([settled, completion, resolved,
                                   expected = ctx.request.expected_state](const Uri& cb) {
            if (settled->exchange(true)) return;
            completion.Complete(webauth::detail::ValidateAndBuildOutcome(
                WebAuthBackendKind::AppleAuthSession, resolved, cb, expected));
          });
          ctx.register_cancel_hook([settled, completion, &cancel_callbacks]() {
            if (settled->exchange(true)) return;
            cancel_callbacks.fetch_add(1);
            completion.Complete(webauth::detail::Failure<AuthOutcome>(
                WebAuthErrorCode::UserCanceled, "Canceled"));
          });
          return [settled, &cancel_callbacks]() {
            if (!settled->exchange(true)) {
              cancel_callbacks.fetch_add(1);
            }
          };
        });
  };

  webauth::detail::SetBackendFactoryForTesting([mock] { return mock; });
  TestRuntime runtime;
  auto window = runtime.OpenTestWindow();
  auto service = runtime.Service();

  // 1. CSRF state match + HandleCallbackUrl ignores non-matching URLs.
  {
    std::optional<WebAuthResult<AuthOutcome>> result;
    runtime.Tasks().Launch([service, window, &result]() -> Task<void> {
      result.emplace(co_await service->AuthenticateAsync(
          window,
          AuthRequest{
              .authorization_url = Uri("https://idp.example.test/authorize"),
              .callback = CustomSchemeCallback{.scheme = "myapp", .expected_host = "auth"},
              .expected_state = "csrf_token_1",
          }));
    });
    runtime.Pump();

    // Concurrent session returns Busy.
    const auto busy = runtime.RunTask(service->AuthenticateAsync(
        window,
        AuthRequest{
            .authorization_url = Uri("https://idp.example.test/authorize"),
            .callback = CustomSchemeCallback{.scheme = "myapp"},
        }));
    Check(!busy.Succeeded() && busy.Error().code == WebAuthErrorCode::Busy,
          "Concurrent AuthenticateAsync must fail with Busy");

    Check(!service->HandleCallbackUrl(Uri("other://auth?code=1")),
          "Non-matching scheme must not be consumed");
    Check(!service->HandleCallbackUrl(Uri("myapp://other?code=1")),
          "Non-matching host must not be consumed");
    Check(service->HandleCallbackUrl(Uri("myapp://auth?code=ok_123&state=csrf_token_1")),
          "Matching callback URL must be consumed");

    runtime.Pump();
    Check(result.has_value() && result->Succeeded(), "Expected successful AuthOutcome");
    Check(result->Value().callback.code == "ok_123", "Authorization code mismatch");
    Check(!result->Value().callback.HasOAuthError(), "Unexpected OAuth error");
  }

  // 2. CSRF state mismatch returns StateMismatch.
  {
    std::optional<WebAuthResult<AuthOutcome>> result;
    runtime.Tasks().Launch([service, window, &result]() -> Task<void> {
      result.emplace(co_await service->AuthenticateAsync(
          window,
          AuthRequest{
              .authorization_url = Uri("https://idp.example.test/authorize"),
              .callback = CustomSchemeCallback{.scheme = "myapp"},
              .expected_state = "expected_state_abc",
          }));
    });
    runtime.Pump();
    Check(service->HandleCallbackUrl(Uri("myapp://cb?code=123&state=wrong_state")),
          "Callback URL with mismatched state should still be consumed by active session");
    runtime.Pump();
    Check(result.has_value() && !result->Succeeded() &&
              result->Error().code == WebAuthErrorCode::StateMismatch,
          "Mismatched state must return StateMismatch");
  }

  // 3. IdP OAuth error with valid state returns Succeeded() with oauth_error populated.
  {
    std::optional<WebAuthResult<AuthOutcome>> result;
    runtime.Tasks().Launch([service, window, &result]() -> Task<void> {
      result.emplace(co_await service->AuthenticateAsync(
          window,
          AuthRequest{
              .authorization_url = Uri("https://idp.example.test/authorize"),
              .callback = CustomSchemeCallback{.scheme = "myapp"},
              .expected_state = "s_err",
          }));
    });
    runtime.Pump();
    Check(service->HandleCallbackUrl(
              Uri("myapp://cb?error=access_denied&error_description=Denied&state=s_err")),
          "OAuth error callback must be consumed");
    runtime.Pump();
    Check(result.has_value() && result->Succeeded(),
          "Valid CSRF-verified OAuth error callback must succeed at transport layer");
    Check(result->Value().callback.HasOAuthError() &&
              result->Value().callback.oauth_error->error == "access_denied",
          "OAuth error must be exposed in AuthOutcome::callback.oauth_error");
  }

  // 4. CancelActiveSession resolves with UserCanceled.
  {
    std::optional<WebAuthResult<AuthOutcome>> result;
    runtime.Tasks().Launch([service, window, &result]() -> Task<void> {
      result.emplace(co_await service->AuthenticateAsync(
          window,
          AuthRequest{
              .authorization_url = Uri("https://idp.example.test/authorize"),
              .callback = CustomSchemeCallback{.scheme = "myapp"},
          }));
    });
    runtime.Pump();
    Check(service->CancelActiveSession(), "CancelActiveSession must return true while active");
    runtime.Pump();
    Check(result.has_value() && !result->Succeeded() &&
              result->Error().code == WebAuthErrorCode::UserCanceled,
          "CancelActiveSession must settle awaiting Task with UserCanceled");
  }

  // 5. TaskHandle::Cancel suppresses result delivery and releases Busy slot immediately.
  {
    bool resumed = false;
    const int before_cancels = cancel_callbacks.load();
    TaskHandle handle = runtime.Tasks().Launch([service, window, &resumed]() -> Task<void> {
      auto outcome = co_await service->AuthenticateAsync(
          window,
          AuthRequest{
              .authorization_url = Uri("https://idp.example.test/authorize"),
              .callback = CustomSchemeCallback{.scheme = "myapp"},
          });
      resumed = outcome.Succeeded() || !outcome.Succeeded();
    });
    runtime.Pump();
    handle.Cancel();
    runtime.Pump();
    Check(!resumed, "Canceled Task must not resume application code");
    Check(cancel_callbacks.load() == before_cancels + 1,
          "Task cancellation must invoke backend cancellation closure");
    Check(!service->CancelActiveSession(), "Busy slot must be released after Task cancellation");
  }

  // 6. Timeout fires WebAuthErrorCode::Timeout.
  {
    const auto timed_out = runtime.RunTask(service->AuthenticateAsync(
        window,
        AuthRequest{
            .authorization_url = Uri("https://idp.example.test/authorize"),
            .callback = CustomSchemeCallback{.scheme = "myapp"},
            .timeout = std::chrono::milliseconds(40),
        }));
    Check(!timed_out.Succeeded() && timed_out.Error().code == WebAuthErrorCode::Timeout,
          "Expired timeout must fail with WebAuthErrorCode::Timeout");
  }

  // 7. Runtime retirement closes lingering handles.
  runtime.RetireNow();
  Check(!service->CancelActiveSession(), "CancelActiveSession after shutdown must return false");
  Check(!service->HandleCallbackUrl(Uri("myapp://cb?code=1")),
        "HandleCallbackUrl after shutdown must return false");
  webauth::detail::SetBackendFactoryForTesting({});
}

#if defined(_WIN32) || (defined(__APPLE__) && !TARGET_OS_IPHONE) || \
    (defined(__linux__) && !defined(__ANDROID__))
void TestLoopbackServerSecurityAndCleanup() {
  LoopbackCallback cfg;
  cfg.path = "/oauth/callback";
  cfg.port = 0;
  cfg.success_html = "<html><body>CUSTOM_OK</body></html>";
  cfg.error_html = "<html><body>CUSTOM_ERR</body></html>";

  auto bound = webauth::detail::LoopbackServer::Bind(cfg, InstallOptions{}, "expected_csrf_42");
  Check(bound.Succeeded(), "LoopbackServer::Bind failed");
  auto server = std::move(bound).Value();
  const std::uint16_t port = server->BoundPort();
  Check(port != 0, "Ephemeral port must be non-zero");

  std::mutex cb_mutex;
  std::optional<Uri> received_uri;
  server->StartListening(
      [&](Uri uri) {
        std::lock_guard lock(cb_mutex);
        received_uri.emplace(std::move(uri));
      },
      [](WebAuthError) {});

  // Non-matching Host header rejected (DNS rebinding protection).
  const std::string bad_host_resp = SendRawLoopbackHttp(
      port,
      "GET /oauth/callback?code=evil&state=expected_csrf_42 HTTP/1.1\r\n"
      "Host: attacker.example:" + std::to_string(port) + "\r\nConnection: close\r\n\r\n");
  Check(bad_host_resp.find("400 Bad Request") != std::string::npos,
        "Mismatched Host header must return 400 Bad Request");

  // Non-GET method rejected.
  const std::string post_resp = SendRawLoopbackHttp(
      port,
      "POST /oauth/callback HTTP/1.1\r\n"
      "Host: 127.0.0.1:" + std::to_string(port) + "\r\nConnection: close\r\n\r\n");
  Check(post_resp.find("405 Method Not Allowed") != std::string::npos,
        "POST to loopback callback must return 405");

  // Unrelated path (/favicon.ico) returns 404 without terminating listener.
  const std::string favicon_resp = SendRawLoopbackHttp(
      port,
      "GET /favicon.ico HTTP/1.1\r\n"
      "Host: 127.0.0.1:" + std::to_string(port) + "\r\nConnection: close\r\n\r\n");
  Check(favicon_resp.find("404 Not Found") != std::string::npos,
        "Favicon request must return 404 Not Found");

  // Matching GET request returns 200 with security headers and custom HTML.
  const std::string ok_resp = SendRawLoopbackHttp(
      port,
      "GET /oauth/callback?code=live_code_77&state=expected_csrf_42 HTTP/1.1\r\n"
      "Host: 127.0.0.1:" + std::to_string(port) + "\r\nConnection: close\r\n\r\n");
  Check(ok_resp.find("200 OK") != std::string::npos, "Valid callback must return 200 OK");
  Check(ok_resp.find("Cache-Control: no-store") != std::string::npos,
        "Loopback response must include Cache-Control: no-store");
  Check(ok_resp.find("CUSTOM_OK") != std::string::npos, "Custom success HTML missing");

  server->Stop();
  {
    std::lock_guard lock(cb_mutex);
    Check(received_uri.has_value(), "Loopback callback handler was not invoked");
    const auto parsed = ParseCallbackUrl(*received_uri);
    Check(parsed.Succeeded() && parsed->code == "live_code_77" &&
              parsed->state == "expected_csrf_42",
          "Loopback callback parameters mismatch");
  }

  // Port must be immediately reusable after completion.
  Check(CanBindLoopbackPort(port), "Loopback port was not released after completion");

  // Verify Stop() releases port immediately even when no HTTP request arrives.
  auto bound2 = webauth::detail::LoopbackServer::Bind(cfg, InstallOptions{}, std::nullopt);
  Check(bound2.Succeeded(), "Second LoopbackServer::Bind failed");
  auto server2 = std::move(bound2).Value();
  const std::uint16_t port2 = server2->BoundPort();
  server2->StartListening([](Uri) {}, [](WebAuthError) {});
  server2->Stop();
  Check(CanBindLoopbackPort(port2), "Loopback port was not released after Stop()");
}
#endif

} // namespace

int main() {
  try {
    TestPkceRfc7636AndRandomHelpers();
    TestBuildAuthorizationUrlAndCallbackParsing();
    TestSixPlatformCapabilityProfiles();
    TestCsrfOAuthErrorBusyCancelTimeoutAndShutdown();
#if defined(_WIN32) || (defined(__APPLE__) && !TARGET_OS_IPHONE) || \
    (defined(__linux__) && !defined(__ANDROID__))
    TestLoopbackServerSecurityAndCleanup();
#endif
    std::cout << "webauth_contract_tests passed.\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "webauth_contract_tests failed: " << ex.what() << "\n";
    return 1;
  }
}
