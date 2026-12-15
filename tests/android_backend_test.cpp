#include "webauth_test_runtime.h"

#include <iostream>

namespace {

using namespace huxerui;
using namespace huxerui::webauth;
using namespace huxerui::webauth::testing;

void TestAndroidBackendContract() {
  auto pkce = PkcePair::Generate();
  auto csrf = GenerateState();
  Check(pkce.Succeeded() && csrf.Succeeded(), "Android PKCE/State generation failed");

  TestRuntime runtime;
  auto window = runtime.OpenTestWindow();
  auto service = runtime.Service();

  const auto caps = runtime.RunTask(service->QueryCapabilitiesAsync());
  Check(caps.Succeeded(), "Android QueryCapabilitiesAsync failed");
  Check(caps->backend == WebAuthBackendKind::AndroidCustomTabs,
        "Android backend must report AndroidCustomTabs");
  Check(caps->supports_custom_scheme, "Android must support CustomSchemeCallback");
  Check(caps->supports_https_callback, "Android must support HttpsCallback");
  Check(!caps->supports_loopback, "Android must not support LoopbackCallback");
  Check(caps->detects_user_cancel, "Android trampoline Activity detects user cancel");

  const auto loopback = runtime.RunTask(service->AuthenticateAsync(
      window,
      AuthRequest{
          .authorization_url = Uri("https://idp.example.test/authorize"),
          .callback = LoopbackCallback{.path = "/cb"},
      }));
  Check(!loopback.Succeeded() && loopback.Error().code == WebAuthErrorCode::Unsupported,
        "LoopbackCallback must fail with Unsupported on Android");

  window.Close();
  runtime.Pump();
  const auto closed = runtime.RunTask(service->AuthenticateAsync(
      window,
      AuthRequest{
          .authorization_url = Uri("https://idp.example.test/authorize"),
          .callback = CustomSchemeCallback{.scheme = "huxerandroid"},
      }));
  Check(!closed.Succeeded() && closed.Error().code == WebAuthErrorCode::Closed,
        "Closed Android window must fail with Closed");
}

} // namespace

int main() {
  try {
    TestAndroidBackendContract();
    std::cout << "webauth_android_tests passed.\n";
    return 0;
  } catch (const std::exception& ex) {
    std::cerr << "webauth_android_tests failed: " << ex.what() << "\n";
    return 1;
  }
}
