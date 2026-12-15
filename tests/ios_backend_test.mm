#import <Foundation/Foundation.h>

#include "webauth_test_runtime.h"

namespace huxerui::webauth::testing {

void RunIosBackendTests() {
  @autoreleasepool {
    auto pkce = PkcePair::Generate();
    Check(pkce.Succeeded() && pkce->HasValue(), "iOS PkcePair::Generate failed");

    TestRuntime runtime;
    auto window = runtime.OpenTestWindow();
    auto service = runtime.Service();

    const auto caps = runtime.RunTask(service->QueryCapabilitiesAsync());
    Check(caps.Succeeded(), "iOS QueryCapabilitiesAsync failed");
    Check(caps->available, "iOS WebAuth must be available");
    Check(caps->backend == WebAuthBackendKind::AppleAuthSession,
          "iOS backend must be AppleAuthSession");
    Check(caps->supports_custom_scheme, "iOS must support CustomSchemeCallback");
    Check(!caps->supports_loopback, "iOS must not support LoopbackCallback");
    Check(caps->supports_ephemeral_session, "iOS must support ephemeral sessions");
    Check(caps->detects_user_cancel, "iOS ASWebAuthenticationSession detects user cancel");
    Check(caps->supports_programmatic_cancel, "iOS supports programmatic cancel");
    if (@available(iOS 17.4, *)) {
      Check(caps->supports_https_callback, "iOS 17.4+ must report supports_https_callback");
    } else {
      Check(!caps->supports_https_callback, "Pre-17.4 iOS must report !supports_https_callback");
    }

    const auto loopback = runtime.RunTask(service->AuthenticateAsync(
        window,
        AuthRequest{
            .authorization_url = Uri("https://idp.example.test/authorize"),
            .callback = LoopbackCallback{.path = "/cb"},
        }));
    Check(!loopback.Succeeded() && loopback.Error().code == WebAuthErrorCode::Unsupported,
          "LoopbackCallback must fail with Unsupported on iOS");

    window.Close();
    runtime.Pump();
    const auto closed = runtime.RunTask(service->AuthenticateAsync(
        window,
        AuthRequest{
            .authorization_url = Uri("https://idp.example.test/authorize"),
            .callback = CustomSchemeCallback{.scheme = "huxerios"},
        }));
    Check(!closed.Succeeded() && closed.Error().code == WebAuthErrorCode::Closed,
          "Closed iOS window must fail with Closed");
  }
}

} // namespace huxerui::webauth::testing
