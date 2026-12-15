#include "webauth_test_runtime.h"

#include "web_auth_internal.h"

#include <chrono>
#include <iostream>
#include <optional>
#include <string>
#include <thread>

namespace {

using namespace huxerui;
using namespace huxerui::webauth;
using namespace huxerui::webauth::testing;

void TestWindowsCapabilities() {
  TestRuntime runtime;
  const auto caps = runtime.RunTask(runtime.Service()->QueryCapabilitiesAsync());
  Check(caps.Succeeded(), "Windows QueryCapabilitiesAsync failed");
  Check(caps->available, "Windows WebAuth must be available");
  Check(caps->backend == WebAuthBackendKind::DesktopBrowser, "Expected DesktopBrowser backend");
  Check(caps->supports_loopback, "Windows must support LoopbackCallback");
  Check(caps->supports_custom_scheme, "Windows must support CustomSchemeCallback");
  Check(!caps->supports_https_callback, "Windows desktop browser does not support HttpsCallback");
  Check(!caps->supports_ephemeral_session, "Windows external browser does not enforce ephemeral");
  Check(!caps->detects_user_cancel, "Windows external browser cannot detect tab close");
}

void TestWindowsLoopbackEndToEnd() {
  TestRuntime runtime;
  auto window = runtime.OpenTestWindow();
  auto service = runtime.Service();

  std::uint16_t observed_port = 0;
  bool window_activated = false;
  std::thread browser_sim;

  webauth::detail::SetDesktopWindowActivatorForTesting(
      [&window_activated](const WindowHandle&) { window_activated = true; });
  webauth::detail::SetDesktopBrowserLauncherForTesting([&](const Uri& auth_url) -> WebAuthResult<void> {
    const auto parsed = ParseCallbackUrl(auth_url);
    Check(parsed.Succeeded(), "Launched authorization URL could not be parsed");
    const auto redirect = parsed->FindQueryParameter("redirect_uri");
    Check(redirect.has_value(), "Launched URL missing redirect_uri");
    const auto redirect_uri = Uri::Parse(*redirect);
    Check(redirect_uri.has_value() && redirect_uri->Authority().has_value(),
          "Invalid redirect_uri in launched URL");
    const std::string_view auth = *redirect_uri->Authority();
    const auto colon = auth.rfind(':');
    Check(colon != std::string_view::npos, "Loopback redirect_uri missing port");
    observed_port = static_cast<std::uint16_t>(std::stoi(std::string(auth.substr(colon + 1))));

    const auto state_val = parsed->FindQueryParameter("state");
    Check(state_val.has_value(), "Launched URL missing state");
    const std::string state_str(*state_val);
    const std::uint16_t port = observed_port;

    browser_sim = std::thread([port, state_str]() {
      const std::string resp = SendRawLoopbackHttp(
          port,
          "GET /win-cb?code=win_auth_code_99&state=" + state_str + " HTTP/1.1\r\n"
          "Host: 127.0.0.1:" + std::to_string(port) + "\r\nConnection: close\r\n\r\n");
      Check(resp.find("200 OK") != std::string::npos, "Windows loopback HTTP 200 expected");
    });
    return WebAuthResult<void>::Success();
  });

  auto pkce = PkcePair::Generate();
  auto csrf = GenerateState();
  Check(pkce.Succeeded() && csrf.Succeeded(), "PKCE/State generation failed on Windows");

  const auto outcome = runtime.RunTask(service->AuthenticateAsync(
      window,
      AuthRequest{
          .authorization_url =
              [challenge = std::string(pkce->CodeChallenge()),
               csrf_val = csrf.Value()](const Uri& redirect_uri) {
                return BuildAuthorizationUrl({
                    .authorization_endpoint = Uri("https://idp.example.test/oauth/authorize"),
                    .client_id = "windows-client",
                    .redirect_uri = redirect_uri,
                    .scopes = {"openid"},
                    .state = csrf_val,
                    .code_challenge = challenge,
                }).Value();
              },
          .callback = LoopbackCallback{.path = "/win-cb", .port = 0},
          .expected_state = csrf.Value(),
      }));

  if (browser_sim.joinable()) {
    browser_sim.join();
  }
  webauth::detail::SetDesktopBrowserLauncherForTesting({});
  webauth::detail::SetDesktopWindowActivatorForTesting({});

  Check(outcome.Succeeded(), "Windows loopback authentication failed");
  Check(outcome->backend == WebAuthBackendKind::DesktopBrowser, "Backend kind mismatch");
  Check(outcome->callback.code == "win_auth_code_99", "Callback code mismatch");
  Check(outcome->resolved_redirect_uri.ToString() ==
            "http://127.0.0.1:" + std::to_string(observed_port) + "/win-cb",
        "resolved_redirect_uri mismatch");
  Check(window_activated, "Expected owner window activation after loopback callback");
  Check(CanBindLoopbackPort(observed_port), "Windows loopback port must be released");
}

void TestWindowsUnsupportedAndErrorPaths() {
  TestRuntime runtime;
  auto window = runtime.OpenTestWindow();
  auto service = runtime.Service();

  const auto req_ephemeral = runtime.RunTask(service->AuthenticateAsync(
      window,
      AuthRequest{
          .authorization_url = Uri("https://idp.example.test/authorize"),
          .callback = LoopbackCallback{.path = "/cb"},
          .ephemeral_session = EphemeralSessionPolicy::RequireEphemeral,
      }));
  Check(!req_ephemeral.Succeeded() && req_ephemeral.Error().code == WebAuthErrorCode::Unsupported,
        "RequireEphemeral must fail with Unsupported on Windows");

  const auto https_cb = runtime.RunTask(service->AuthenticateAsync(
      window,
      AuthRequest{
          .authorization_url = Uri("https://idp.example.test/authorize"),
          .callback = HttpsCallback{.redirect_uri = Uri("https://app.example.test/cb")},
      }));
  Check(!https_cb.Succeeded() && https_cb.Error().code == WebAuthErrorCode::Unsupported,
        "HttpsCallback must fail with Unsupported on Windows");

  // Custom scheme handoff via HandleCallbackUrl.
  webauth::detail::SetDesktopBrowserLauncherForTesting(
      [](const Uri&) { return WebAuthResult<void>::Success(); });
  std::optional<WebAuthResult<AuthOutcome>> scheme_outcome;
  runtime.Tasks().Launch([service, window, &scheme_outcome]() -> Task<void> {
    scheme_outcome.emplace(co_await service->AuthenticateAsync(
        window,
        AuthRequest{
            .authorization_url = Uri("https://idp.example.test/authorize"),
            .callback = CustomSchemeCallback{.scheme = "huxerwin", .expected_host = "cb"},
            .expected_state = "win_scheme_state",
        }));
  });
  runtime.Pump();
  Check(service->HandleCallbackUrl(Uri("huxerwin://cb?code=scheme_ok&state=win_scheme_state")),
        "Windows custom scheme callback must be consumed");
  runtime.Pump();
  webauth::detail::SetDesktopBrowserLauncherForTesting({});
  Check(scheme_outcome.has_value() && scheme_outcome->Succeeded() &&
            scheme_outcome->Value().callback.code == "scheme_ok",
        "Windows custom scheme authentication failed");

  window.Close();
  runtime.Pump();
  const auto closed = runtime.RunTask(service->AuthenticateAsync(
      window,
      AuthRequest{
          .authorization_url = Uri("https://idp.example.test/authorize"),
          .callback = LoopbackCallback{.path = "/cb"},
      }));
  Check(!closed.Succeeded() && closed.Error().code == WebAuthErrorCode::Closed,
        "Closed owner window must fail with Closed");
}

} // namespace

int main() {
  try {
    TestWindowsCapabilities();
    TestWindowsLoopbackEndToEnd();
    TestWindowsUnsupportedAndErrorPaths();
    std::cout << "webauth_windows_tests passed.\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "webauth_windows_tests failed: " << ex.what() << "\n";
    return 1;
  }
}
