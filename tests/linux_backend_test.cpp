#include "webauth_test_runtime.h"

#include "web_auth_internal.h"

#include <iostream>
#include <optional>
#include <string>
#include <thread>

namespace {

using namespace huxerui;
using namespace huxerui::webauth;
using namespace huxerui::webauth::testing;

void TestLinuxCapabilitiesAndValidation() {
  TestRuntime runtime;
  auto window = runtime.OpenTestWindow();
  auto service = runtime.Service();

  const auto caps = runtime.RunTask(service->QueryCapabilitiesAsync());
  Check(caps.Succeeded(), "Linux QueryCapabilitiesAsync failed");
  Check(!caps->supports_https_callback, "Linux external browser does not support HttpsCallback");
  Check(!caps->supports_ephemeral_session, "Linux external browser does not enforce ephemeral");
  Check(!caps->detects_user_cancel, "Linux external browser cannot detect tab close");

  const auto ephemeral = runtime.RunTask(service->AuthenticateAsync(
      window,
      AuthRequest{
          .authorization_url = Uri("https://idp.example.test/authorize"),
          .callback = LoopbackCallback{.path = "/linux-cb"},
          .ephemeral_session = EphemeralSessionPolicy::RequireEphemeral,
      }));
  Check(!ephemeral.Succeeded() && ephemeral.Error().code == WebAuthErrorCode::Unsupported,
        "RequireEphemeral must fail with Unsupported on Linux");

  const auto https_cb = runtime.RunTask(service->AuthenticateAsync(
      window,
      AuthRequest{
          .authorization_url = Uri("https://idp.example.test/authorize"),
          .callback = HttpsCallback{.redirect_uri = Uri("https://app.example.test/cb")},
      }));
  Check(!https_cb.Succeeded() && https_cb.Error().code == WebAuthErrorCode::Unsupported,
        "HttpsCallback must fail with Unsupported on Linux");
}

void TestLinuxLoopbackAndCustomScheme() {
  TestRuntime runtime;
  auto window = runtime.OpenTestWindow();
  auto service = runtime.Service();

  std::uint16_t bound_port = 0;
  std::thread browser_sim;
  webauth::detail::SetDesktopBrowserLauncherForTesting([&](const Uri& auth_url) -> WebAuthResult<void> {
    const auto parsed = ParseCallbackUrl(auth_url);
    Check(parsed.Succeeded(), "Linux launched URL parse failed");
    const auto redirect = Uri::Parse(*parsed->FindQueryParameter("redirect_uri"));
    Check(redirect.has_value() && redirect->Authority().has_value(), "Missing redirect_uri");
    const std::string_view auth = *redirect->Authority();
    const auto colon = auth.rfind(':');
    bound_port = static_cast<std::uint16_t>(std::stoi(std::string(auth.substr(colon + 1))));
    const std::string state_str(*parsed->FindQueryParameter("state"));
    const std::uint16_t port = bound_port;

    browser_sim = std::thread([port, state_str]() {
      const std::string resp = SendRawLoopbackHttp(
          port,
          "GET /linux-cb?code=linux_code_1&state=" + state_str + " HTTP/1.1\r\n"
          "Host: 127.0.0.1:" + std::to_string(port) + "\r\nConnection: close\r\n\r\n");
      Check(resp.find("200 OK") != std::string::npos, "Linux loopback HTTP 200 expected");
    });
    return WebAuthResult<void>::Success();
  });

  const auto csrf = GenerateState();
  Check(csrf.Succeeded(), "Linux GenerateState failed");

  const auto outcome = runtime.RunTask(service->AuthenticateAsync(
      window,
      AuthRequest{
          .authorization_url =
              [csrf_val = csrf.Value()](const Uri& redirect_uri) {
                return BuildAuthorizationUrl({
                    .authorization_endpoint = Uri("https://idp.example.test/authorize"),
                    .client_id = "linux-client",
                    .redirect_uri = redirect_uri,
                    .state = csrf_val,
                }).Value();
              },
          .callback = LoopbackCallback{.path = "/linux-cb"},
          .expected_state = csrf.Value(),
      }));

  if (browser_sim.joinable()) {
    browser_sim.join();
  }
  webauth::detail::SetDesktopBrowserLauncherForTesting({});

  Check(outcome.Succeeded() && outcome->callback.code == "linux_code_1",
        "Linux loopback authentication failed");
  Check(CanBindLoopbackPort(bound_port), "Linux loopback port must be released");
}

} // namespace

int main() {
  try {
    TestLinuxCapabilitiesAndValidation();
    TestLinuxLoopbackAndCustomScheme();
    std::cout << "webauth_linux_tests passed.\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "webauth_linux_tests failed: " << ex.what() << "\n";
    return 1;
  }
}
