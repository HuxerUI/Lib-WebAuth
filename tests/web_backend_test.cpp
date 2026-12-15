#include "webauth_test_runtime.h"

#include <emscripten.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <deque>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace {

using namespace huxerui;
using namespace huxerui::webauth;
using namespace huxerui::webauth::testing;

std::unordered_map<std::uint32_t, std::function<void()>> g_web_test_timers;
std::uint32_t g_next_web_test_timer = 1;

EM_JS(void, ScheduleWebTestPump, (), {
  setTimeout(() => {
    if (typeof Module._huxeruiWebAuthWebTestPump === "function") {
      Module._huxeruiWebAuthWebTestPump();
    }
  }, 0);
});

EM_JS(int, StartWebTestTimerJs, (std::uint32_t id, int delay_ms), {
  return setTimeout(() => {
    if (typeof Module._huxeruiWebAuthWebTestTimerFire === "function") {
      Module._huxeruiWebAuthWebTestTimerFire(id);
    }
  }, Math.max(0, delay_ms));
});

EM_JS(void, CancelWebTestTimerJs, (int js_handle), {
  clearTimeout(js_handle);
});

class WebTestRuntime final : public huxerui::Runtime {
public:
  WebTestRuntime()
      : Runtime([this](std::function<void()> callback) {
          bool schedule = false;
          {
            std::lock_guard lock(mutex_);
            schedule = pending_.empty();
            pending_.push_back(std::move(callback));
          }
          if (schedule) {
            ScheduleWebTestPump();
          }
        }),
        application_(EmptyRoot,
                     huxerui::AppOptions{
                         .quit_on_last_window_closed = false,
                         .application_hooks = {
                             huxerui::webauth::Install,
                             [this](huxerui::ApplicationContext&) {
                               app_handle_.emplace(huxerui::UseApplication());
                               app_tasks_ = huxerui::UseApplicationTaskScope();
                               service_ = huxerui::UseService<huxerui::webauth::WebAuthService>();
                             },
                         },
                     }) {
    InitializeApplication(application_, huxerui::LaunchActivation{},
                          huxerui::ApplicationLifecycleState::Active);
  }

  ~WebTestRuntime() override { Retire(); }

  const std::shared_ptr<huxerui::webauth::WebAuthService>& Service() const noexcept {
    return service_;
  }

  huxerui::TaskScope Tasks() const noexcept { return app_tasks_; }

  huxerui::WindowHandle OpenTestWindow() {
    Check(app_handle_.has_value(), "ApplicationHandle was not captured");
    return app_handle_->OpenWindow(EmptyRoot, {.title = "WebAuthWebTestWindow"});
  }

  void Pump() {
    while (true) {
      std::function<void()> callback;
      {
        std::lock_guard lock(mutex_);
        if (pending_.empty()) break;
        callback = std::move(pending_.front());
        pending_.pop_front();
      }
      callback();
    }
  }

private:
  bool SupportsMultipleWindows() const noexcept override { return true; }

  std::unique_ptr<huxerui::UiWindow> CreateUiWindow(
      huxerui::ViewFactory content, const huxerui::WindowOptions& options) override {
    return std::make_unique<TestUiWindow>(*this, std::move(content), options);
  }

  std::function<void()> ScheduleTimerAt(std::chrono::steady_clock::time_point deadline,
                                        std::function<void()> callback) override {
    const auto now = TimerNow();
    const auto delay_ms = deadline > now
                              ? std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()
                              : 0;
    const std::uint32_t id = g_next_web_test_timer++;
    g_web_test_timers.emplace(id, std::move(callback));
    const int js_handle = StartWebTestTimerJs(id, static_cast<int>(delay_ms));
    return [id, js_handle]() {
      g_web_test_timers.erase(id);
      CancelWebTestTimerJs(js_handle);
    };
  }

  void OnRuntimeStopped() override {}

  mutable std::mutex mutex_;
  std::deque<std::function<void()>> pending_;
  huxerui::Application application_;
  std::optional<huxerui::ApplicationHandle> app_handle_;
  huxerui::TaskScope app_tasks_;
  std::shared_ptr<huxerui::webauth::WebAuthService> service_;
};

std::unique_ptr<WebTestRuntime> g_web_runtime;

EM_JS(void, InstallWebAuthTestMockDom, (), {
  const listeners = new Map();
  const storage = new Map();
  const channels = new Set();

  globalThis._webAuthTestHarness = {
    popupMode: "broadcast",
    lastOpenedUrl: "",
    lastOpenedName: "",
    lastRedirectUrl: "",
    lastReplacedUrl: "",
    popupClosedByCaller: false,
    currentHref: "https://app.example.test/app",
    isSecureContext: true,
    nextCallbackUrl: "https://app.example.test/auth/callback?code=web_code_1&state=web_state_1",
  };

  class MockBroadcastChannel {
    constructor(name) {
      this.name = name;
      this.onmessage = null;
      channels.add(this);
    }
    postMessage(data) {
      for (const ch of channels) {
        if (ch !== this && ch.name === this.name && typeof ch.onmessage === "function") {
          ch.onmessage({ data });
        }
      }
    }
    close() {
      channels.delete(this);
    }
  }

  globalThis.BroadcastChannel = MockBroadcastChannel;

  globalThis.location = {
    get origin() {
      return new URL(globalThis._webAuthTestHarness.currentHref).origin;
    },
    get href() {
      return globalThis._webAuthTestHarness.currentHref;
    },
    get search() {
      return new URL(globalThis._webAuthTestHarness.currentHref).search;
    },
    get hash() {
      return new URL(globalThis._webAuthTestHarness.currentHref).hash;
    },
    assign(url) {
      globalThis._webAuthTestHarness.lastRedirectUrl = String(url);
    },
  };

  globalThis.history = {
    state: null,
    replaceState(_st, _title, url) {
      globalThis._webAuthTestHarness.lastReplacedUrl = String(url);
      globalThis._webAuthTestHarness.currentHref = String(url);
    },
  };

  globalThis.window = {
    get isSecureContext() {
      return globalThis._webAuthTestHarness.isSecureContext;
    },
    screenX: 0,
    screenY: 0,
    outerWidth: 1280,
    outerHeight: 800,
    sessionStorage: {
      getItem(k) {
        return storage.has(k) ? storage.get(k) : null;
      },
      setItem(k, v) {
        storage.set(k, String(v));
      },
      removeItem(k) {
        storage.delete(k);
      },
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      if (listeners.has(type)) listeners.get(type).delete(fn);
    },
    dispatchMessage(origin, data) {
      if (!listeners.has("message")) return;
      for (const fn of Array.from(listeners.get("message"))) {
        fn({ origin, data });
      }
    },
    open(url, name) {
      const harness = globalThis._webAuthTestHarness;
      harness.lastOpenedUrl = String(url);
      harness.lastOpenedName = String(name);
      harness.popupClosedByCaller = false;
      if (harness.popupMode === "blocked") {
        return null;
      }
      const popup = {
        closed: false,
        close() {
          this.closed = true;
          harness.popupClosedByCaller = true;
        },
      };
      if (harness.popupMode === "broadcast") {
        setTimeout(() => {
          const sender = new MockBroadcastChannel("huxerui.webauth.callback");
          sender.postMessage({
            type: "huxerui.webauth.callback",
            url: harness.nextCallbackUrl,
            popupName: name,
          });
          sender.close();
        }, 10);
      } else if (harness.popupMode === "postMessage") {
        setTimeout(() => {
          globalThis.window.dispatchMessage("https://app.example.test", {
            type: "huxerui.webauth.callback",
            url: harness.nextCallbackUrl,
            popupName: name,
          });
        }, 10);
      } else if (harness.popupMode === "userClose") {
        setTimeout(() => {
          popup.closed = true;
        }, 10);
      }
      return popup;
    },
  };
});

EM_JS(void, SetWebMockMode, (const char* mode, const char* callback_url), {
  globalThis._webAuthTestHarness.popupMode = UTF8ToString(mode);
  if (callback_url) {
    globalThis._webAuthTestHarness.nextCallbackUrl = UTF8ToString(callback_url);
  }
});

EM_JS(void, SetWebCurrentHref, (const char* href), {
  globalThis._webAuthTestHarness.currentHref = UTF8ToString(href);
});

EM_JS(int, WasWebPopupClosedByCaller, (), {
  return globalThis._webAuthTestHarness.popupClosedByCaller ? 1 : 0;
});

EM_JS(int, CheckWebReplacedUrlClean, (), {
  const replaced = globalThis._webAuthTestHarness.lastReplacedUrl || "";
  return (replaced.indexOf("code=") === -1 && replaced.indexOf("state=") === -1) ? 1 : 0;
});

Task<void> RunWebTestsAsync(std::shared_ptr<WebAuthService> service, WindowHandle window,
                            TaskScope tasks) {
  try {
    auto pkce = PkcePair::Generate();
    auto csrf = GenerateState();
    Check(pkce.Succeeded() && pkce->HasValue(), "Web PkcePair::Generate failed");
    Check(csrf.Succeeded() && !csrf->empty(), "Web GenerateState failed");

    // 1. Capabilities in secure context.
    {
      const auto caps = co_await service->QueryCapabilitiesAsync();
      Check(caps.Succeeded() && caps->available, "Web capabilities must be available");
      Check(caps->backend == WebAuthBackendKind::WebBrowser, "Expected WebBrowser backend");
      Check(caps->supports_https_callback && caps->supports_web_popup && caps->supports_web_redirect,
            "Expected HTTPS, Popup, and Redirect support on Web");
      Check(!caps->supports_loopback && !caps->supports_custom_scheme,
            "Loopback and custom scheme must be unsupported on Web");
      Check(caps->requires_user_activation && caps->supports_programmatic_cancel,
            "Expected user activation and programmatic cancel flags on Web");
    }

    // 2. Unsupported modes and cross-origin redirect rejection.
    {
      const auto loopback = co_await service->AuthenticateAsync(
          window,
          AuthRequest{
              .authorization_url = Uri("https://idp.example.test/authorize"),
              .callback = LoopbackCallback{.path = "/cb"},
          });
      Check(!loopback.Succeeded() && loopback.Error().code == WebAuthErrorCode::Unsupported,
            "LoopbackCallback must fail with Unsupported on Web");

      const auto ephemeral = co_await service->AuthenticateAsync(
          window,
          AuthRequest{
              .authorization_url = Uri("https://idp.example.test/authorize"),
              .callback = HttpsCallback{.redirect_uri = Uri("https://app.example.test/auth/callback")},
              .ephemeral_session = EphemeralSessionPolicy::RequireEphemeral,
          });
      Check(!ephemeral.Succeeded() && ephemeral.Error().code == WebAuthErrorCode::Unsupported,
            "RequireEphemeral must fail with Unsupported on Web");

      const auto cross_origin = co_await service->AuthenticateAsync(
          window,
          AuthRequest{
              .authorization_url = Uri("https://idp.example.test/authorize"),
              .callback = HttpsCallback{.redirect_uri = Uri("https://other.example.test/auth/callback")},
          });
      Check(!cross_origin.Succeeded() &&
                cross_origin.Error().code == WebAuthErrorCode::InvalidArgument,
            "Cross-origin HttpsCallback must fail with InvalidArgument on Web");
    }

    // 3. Popup mode via BroadcastChannel (COOP-safe).
    {
      SetWebMockMode("broadcast",
                     "https://app.example.test/auth/callback?code=web_bc_code&state=web_state_bc");
      const auto out = co_await service->AuthenticateAsync(
          window,
          AuthRequest{
              .authorization_url = Uri("https://idp.example.test/authorize"),
              .callback = HttpsCallback{.redirect_uri = Uri("https://app.example.test/auth/callback")},
              .expected_state = "web_state_bc",
          });
      Check(out.Succeeded() && out->callback.code == "web_bc_code",
            "Web BroadcastChannel popup callback failed");
    }

    // 4. Popup mode via window.postMessage + CSRF mismatch rejection.
    {
      SetWebMockMode("postMessage",
                     "https://app.example.test/auth/callback?code=web_pm_code&state=wrong");
      const auto out = co_await service->AuthenticateAsync(
          window,
          AuthRequest{
              .authorization_url = Uri("https://idp.example.test/authorize"),
              .callback = HttpsCallback{.redirect_uri = Uri("https://app.example.test/auth/callback")},
              .expected_state = "expected_pm",
          });
      Check(!out.Succeeded() && out.Error().code == WebAuthErrorCode::StateMismatch,
            "Web postMessage CSRF mismatch must return StateMismatch");
    }

    // 5. Popup blocked by browser.
    {
      SetWebMockMode("blocked", "");
      const auto out = co_await service->AuthenticateAsync(
          window,
          AuthRequest{
              .authorization_url = Uri("https://idp.example.test/authorize"),
              .callback = HttpsCallback{.redirect_uri = Uri("https://app.example.test/auth/callback")},
          });
      Check(!out.Succeeded() && out.Error().code == WebAuthErrorCode::PopupBlocked,
            "Blocked popup must return PopupBlocked");
    }

    // 6. User closes popup -> UserCanceled.
    {
      SetWebMockMode("userClose", "");
      const auto out = co_await service->AuthenticateAsync(
          window,
          AuthRequest{
              .authorization_url = Uri("https://idp.example.test/authorize"),
              .callback = HttpsCallback{.redirect_uri = Uri("https://app.example.test/auth/callback")},
          });
      Check(!out.Succeeded() && out.Error().code == WebAuthErrorCode::UserCanceled,
            "Closed popup must return UserCanceled");
    }

    // 7. Task cancellation closes popup programmatically and releases Busy slot.
    {
      SetWebMockMode("hang", "");
      bool resumed = false;
      TaskHandle handle = tasks.Launch([service, window, &resumed]() -> Task<void> {
        auto r = co_await service->AuthenticateAsync(
            window,
            AuthRequest{
                .authorization_url = Uri("https://idp.example.test/authorize"),
                .callback = HttpsCallback{.redirect_uri = Uri("https://app.example.test/auth/callback")},
            });
        resumed = r.Succeeded() || !r.Succeeded();
      });
      co_await Delay(std::chrono::milliseconds(30));
      handle.Cancel();
      co_await Delay(std::chrono::milliseconds(30));
      Check(!resumed, "Canceled Web Task must not resume");
      Check(WasWebPopupClosedByCaller() == 1, "Canceling Web Task must close popup");
    }

    // 8. Redirect mode persistence + ConsumeWebRedirectCallback + URL cleanup.
    {
      TaskHandle handle = tasks.Launch([service, window]() -> Task<void> {
        auto r = co_await service->AuthenticateAsync(
            window,
            AuthRequest{
                .authorization_url = Uri("https://idp.example.test/authorize"),
                .callback = HttpsCallback{.redirect_uri = Uri("https://app.example.test/auth/callback")},
                .expected_state = "redir_state_7",
                .web = {.presentation = WebPresentation::Redirect},
            });
        if (r.Succeeded()) {
        }
      });
      co_await Delay(std::chrono::milliseconds(30));
      handle.Cancel();
      co_await Delay(std::chrono::milliseconds(20));

      SetWebCurrentHref("https://app.example.test/auth/callback?code=redir_code_7&state=redir_state_7");
      const auto consumed = service->ConsumeWebRedirectCallback();
      Check(consumed.has_value() && consumed->Succeeded(),
            "ConsumeWebRedirectCallback must succeed for valid redirect callback");
      Check(consumed->Value().callback.code == "redir_code_7", "Redirect code mismatch");
      Check(CheckWebReplacedUrlClean() == 1,
            "ConsumeWebRedirectCallback must scrub OAuth parameters via history.replaceState");
      Check(!service->ConsumeWebRedirectCallback().has_value(),
            "Second ConsumeWebRedirectCallback call must return std::nullopt");
    }

    std::cout << "webauth_web_tests passed.\n";
    emscripten_force_exit(EXIT_SUCCESS);
  } catch (const std::exception& ex) {
    std::cerr << "webauth_web_tests failed: " << ex.what() << "\n";
    emscripten_force_exit(EXIT_FAILURE);
  }
}

} // namespace

extern "C" {
EMSCRIPTEN_KEEPALIVE
void huxeruiWebAuthWebTestPump() {
  if (g_web_runtime) {
    g_web_runtime->Pump();
  }
}

EMSCRIPTEN_KEEPALIVE
void huxeruiWebAuthWebTestTimerFire(std::uint32_t id) {
  const auto it = g_web_test_timers.find(id);
  if (it == g_web_test_timers.end()) {
    return;
  }
  auto cb = std::move(it->second);
  g_web_test_timers.erase(it);
  cb();
  if (g_web_runtime) {
    g_web_runtime->Pump();
  }
}
} // extern "C"

int main() {
  InstallWebAuthTestMockDom();
  g_web_runtime = std::make_unique<WebTestRuntime>();
  auto service = g_web_runtime->Service();
  auto window = g_web_runtime->OpenTestWindow();
  auto tasks = g_web_runtime->Tasks();
  tasks.Launch([service, window, tasks]() -> Task<void> {
    co_await RunWebTestsAsync(service, window, tasks);
  });
  g_web_runtime->Pump();
  emscripten_exit_with_live_runtime();
  return 0;
}
