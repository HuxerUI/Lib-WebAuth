#import <Foundation/Foundation.h>

#include "webauth_test_runtime.h"

#include "web_auth_internal.h"

#include <iostream>
#include <string>
#include <thread>

namespace {

using namespace huxerui;
using namespace huxerui::webauth;
using namespace huxerui::webauth::testing;

void TestMacOsCapabilities() {
  TestRuntime runtime;
  const auto caps = runtime.RunTask(runtime.Service()->QueryCapabilitiesAsync());
  Check(caps.Succeeded(), "macOS QueryCapabilitiesAsync failed");
  Check(caps->available, "macOS WebAuth must be available");
  Check(caps->backend == WebAuthBackendKind::AppleAuthSession,
        "macOS backend must be AppleAuthSession");
  Check(caps->supports_custom_scheme, "macOS must support CustomSchemeCallback");
  Check(caps->supports_loopback, "macOS must support LoopbackCallback");
  Check(caps->supports_ephemeral_session, "macOS must support ephemeral sessions");
  Check(caps->detects_user_cancel, "macOS ASWebAuthenticationSession detects user cancel");
  Check(caps->supports_programmatic_cancel,
        "macOS ASWebAuthenticationSession supports programmatic cancel");
  if (@available(macOS 14.4, *)) {
    Check(caps->supports_https_callback, "macOS 14.4+ must report supports_https_callback");
  } else {
    Check(!caps->supports_https_callback, "Pre-14.4 macOS must report !supports_https_callback");
  }
}

void TestMacOsLoopbackAndWindowChecks() {
  TestRuntime runtime;
  auto window = runtime.OpenTestWindow();
  auto service = runtime.Service();

  std::uint16_t observed_port = 0;
  std::thread browser_sim;
  webauth::detail::SetDesktopBrowserLauncherForTesting([&](const Uri& auth_url) -> WebAuthResult<void> {
    const auto parsed = ParseCallbackUrl(auth_url);
    Check(parsed.Succeeded(), "macOS launched URL parse failed");
    const auto redirect = Uri::Parse(*parsed->FindQueryParameter("redirect_uri"));
    Check(redirect.has_value() && redirect->Authority().has_value(), "Missing redirect_uri");
    const std::string_view auth = *redirect->Authority();
    const auto colon = auth.rfind(':');
    observed_port = static_cast<std::uint16_t>(std::stoi(std::string(auth.substr(colon + 1))));
    const std::string state_str(*parsed->FindQueryParameter("state"));
    const std::uint16_t port = observed_port;
    browser_sim = std::thread([port, state_str]() {
      const std::string resp = SendRawLoopbackHttp(
          port,
          "GET /mac-cb?code=mac_loop_code&state=" + state_str + " HTTP/1.1\r\n"
          "Host: 127.0.0.1:" + std::to_string(port) + "\r\nConnection: close\r\n\r\n");
      Check(resp.find("200 OK") != std::string::npos, "macOS loopback HTTP 200 expected");
    });
    return WebAuthResult<void>::Success();
  });

  const auto csrf = GenerateState();
  Check(csrf.Succeeded(), "macOS GenerateState failed");

  const auto outcome = runtime.RunTask(service->AuthenticateAsync(
      window,
      AuthRequest{
          .authorization_url =
              [csrf_val = csrf.Value()](const Uri& redirect_uri) {
                return BuildAuthorizationUrl({
                    .authorization_endpoint = Uri("https://idp.example.test/authorize"),
                    .client_id = "mac-client",
                    .redirect_uri = redirect_uri,
                    .state = csrf_val,
                }).Value();
              },
          .callback = LoopbackCallback{.path = "/mac-cb"},
          .expected_state = csrf.Value(),
      }));

  if (browser_sim.joinable()) {
    browser_sim.join();
  }
  webauth::detail::SetDesktopBrowserLauncherForTesting({});

  Check(outcome.Succeeded() && outcome->callback.code == "mac_loop_code",
        "macOS loopback flow failed");
  Check(CanBindLoopbackPort(observed_port), "macOS loopback port was not released");

  const auto req_ephemeral_loopback = runtime.RunTask(service->AuthenticateAsync(
      window,
      AuthRequest{
          .authorization_url = Uri("https://idp.example.test/authorize"),
          .callback = LoopbackCallback{.path = "/mac-cb"},
          .ephemeral_session = EphemeralSessionPolicy::RequireEphemeral,
      }));
  Check(!req_ephemeral_loopback.Succeeded() &&
            req_ephemeral_loopback.Error().code == WebAuthErrorCode::Unsupported,
        "RequireEphemeral with macOS external browser loopback must fail with Unsupported");

  window.Close();
  runtime.Pump();
  const auto closed = runtime.RunTask(service->AuthenticateAsync(
      window,
      AuthRequest{
          .authorization_url = Uri("https://idp.example.test/authorize"),
          .callback = CustomSchemeCallback{.scheme = "huxermac"},
      }));
  Check(!closed.Succeeded() && closed.Error().code == WebAuthErrorCode::Closed,
        "Closed macOS window must fail with Closed");
}

} // namespace

int main() {
  @autoreleasepool {
    try {
      TestMacOsCapabilities();
      TestMacOsLoopbackAndWindowChecks();
      std::cout << "webauth_macos_tests passed.\n";
      return 0;
    } catch (const std::exception& ex) {
      std::cerr << "webauth_macos_tests failed: " << ex.what() << "\n";
      return 1;
    }
  }
}
