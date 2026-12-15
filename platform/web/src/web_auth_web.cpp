#include "../../../src/web_auth_internal.h"

#include <emscripten.h>
#include <emscripten/val.h>

#include <atomic>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace huxerui::webauth::detail {
namespace {

using Outcome = WebAuthResult<AuthOutcome>;

enum WebPopupStatus : int {
  kWebCallbackReceived = 0,
  kWebUserCanceled = 1,
  kWebPopupBlocked = 2,
  kWebPlatformFailure = 3,
};

struct PendingWebPopup {
  CallbackCompletion<Outcome> completion;
  Uri resolved_redirect_uri;
  std::optional<std::string> expected_state;
  std::shared_ptr<std::atomic<bool>> settled;
};

std::unordered_map<std::uint32_t, PendingWebPopup> g_pending_popups;
std::uint32_t g_next_popup_id = 1;

extern "C" {
EMSCRIPTEN_KEEPALIVE
void huxeruiWebAuthWebResolve(std::uint32_t id, int status, const char* payload) {
  const auto it = g_pending_popups.find(id);
  if (it == g_pending_popups.end()) {
    return;
  }
  auto pending = std::move(it->second);
  g_pending_popups.erase(it);
  if (pending.settled->exchange(true)) {
    return;
  }

  const std::string text = payload ? std::string(payload) : std::string{};
  if (status == kWebCallbackReceived) {
    auto callback_uri = Uri::Parse(text);
    if (!callback_uri) {
      pending.completion.Complete(Failure<AuthOutcome>(
          WebAuthErrorCode::PlatformFailure, "Web authentication callback URL was invalid"));
      return;
    }
    pending.completion.Complete(ValidateAndBuildOutcome(
        WebAuthBackendKind::WebBrowser, pending.resolved_redirect_uri, *callback_uri,
        pending.expected_state));
    return;
  }
  if (status == kWebUserCanceled) {
    pending.completion.Complete(Failure<AuthOutcome>(
        WebAuthErrorCode::UserCanceled,
        text.empty() ? "User closed the authentication popup window" : text));
    return;
  }
  if (status == kWebPopupBlocked) {
    pending.completion.Complete(Failure<AuthOutcome>(
        WebAuthErrorCode::PopupBlocked,
        text.empty() ? "The browser blocked opening the authentication popup window" : text));
    return;
  }
  pending.completion.Complete(Failure<AuthOutcome>(
      WebAuthErrorCode::PlatformFailure,
      text.empty() ? "Web authentication popup failed" : text));
}
} // extern "C"

EM_JS(int, QueryWebAuthCapabilityMask, (), {
  if (typeof window === "undefined" || typeof location === "undefined") {
    return 0;
  }
  let mask = 1;
  if (window.isSecureContext !== false && typeof window.open === "function") {
    mask |= 2;
  }
  if (typeof window.sessionStorage !== "undefined") {
    mask |= 4;
  }
  return mask;
});

EM_JS(void, RelaySelfPopupCallbackIfPresent, (), {
  try {
    if (typeof window === "undefined" || typeof location === "undefined") {
      return;
    }
    const isPopup =
        (typeof window.name === "string" && window.name.indexOf("huxerui_webauth_popup_") === 0) ||
        (window.opener && window.opener !== window);
    if (!isPopup) {
      return;
    }
    const href = String(location.href || "");
    const search = String(location.search || "");
    const hash = String(location.hash || "");
    const hasOAuthParam =
        /[?&](code|error|state)=/.test(search) || /[#&](code|error|state)=/.test(hash);
    if (!hasOAuthParam) {
      return;
    }
    const message = {
      type: "huxerui.webauth.callback",
      url: href,
      popupName: String(window.name || ""),
    };
    if (typeof BroadcastChannel === "function") {
      try {
        const channel = new BroadcastChannel("huxerui.webauth.callback");
        channel.postMessage(message);
        channel.close();
      } catch (_) {
      }
    }
    if (window.opener && window.opener !== window && typeof window.opener.postMessage === "function") {
      try {
        window.opener.postMessage(message, location.origin);
      } catch (_) {
      }
    }
    try {
      window.close();
    } catch (_) {
    }
  } catch (_) {
  }
});

EM_JS(int, IsSameOriginUrl, (const char* url_ptr), {
  try {
    if (typeof location === "undefined" || typeof URL !== "function") {
      return 0;
    }
    const target = new URL(UTF8ToString(url_ptr), location.href);
    return target.origin === location.origin ? 1 : 0;
  } catch (_) {
    return 0;
  }
});

EM_JS(void, StartWebAuthPopupJs,
      (std::uint32_t id, const char* auth_url_ptr, const char* redirect_uri_ptr, int width,
       int height),
      {
        const authUrl = UTF8ToString(auth_url_ptr);
        const redirectUri = UTF8ToString(redirect_uri_ptr);
        const report = (status, msg) => {
          const text = msg ? String(msg) : "";
          const len = lengthBytesUTF8(text) + 1;
          const ptr = _malloc(len);
          if (ptr) {
            stringToUTF8(text, ptr, len);
          }
          Module._huxeruiWebAuthWebResolve(id, status, ptr);
          if (ptr) {
            _free(ptr);
          }
        };

        if (!Module._huxeruiWebAuthPopups) {
          Module._huxeruiWebAuthPopups = new Map();
        }

        const popupName = "huxerui_webauth_popup_" + String(id);
        let targetOrigin = "";
        let targetPath = "";
        try {
          const parsedRedirect = new URL(redirectUri, location.href);
          targetOrigin = parsedRedirect.origin;
          targetPath = parsedRedirect.pathname || "/";
        } catch (_) {
          report(3, "Invalid redirect URI");
          return;
        }

        const left = typeof window.screenX === "number" && typeof window.outerWidth === "number"
                         ? Math.max(0, Math.round(window.screenX + (window.outerWidth - width) / 2))
                         : 0;
        const top = typeof window.screenY === "number" && typeof window.outerHeight === "number"
                        ? Math.max(0, Math.round(window.screenY + (window.outerHeight - height) / 2))
                        : 0;
        const features =
            "popup=yes,resizable=yes,scrollbars=yes,width=" + width + ",height=" + height +
            ",left=" + left + ",top=" + top;

        let popup = null;
        try {
          popup = window.open(authUrl, popupName, features);
        } catch (err) {
          report(2, err && err.message ? err.message : "Popup open failed");
          return;
        }
        if (!popup) {
          report(2, "Popup was blocked by the browser");
          return;
        }

        let finished = false;
        let pollTimer = null;
        let graceTimer = null;
        let channel = null;

        const cleanup = (closePopup) => {
          if (pollTimer !== null) {
            clearInterval(pollTimer);
            pollTimer = null;
          }
          if (graceTimer !== null) {
            clearTimeout(graceTimer);
            graceTimer = null;
          }
          if (channel) {
            try {
              channel.close();
            } catch (_) {
            }
            channel = null;
          }
          if (typeof window.removeEventListener === "function") {
            window.removeEventListener("message", onWindowMessage);
          }
          Module._huxeruiWebAuthPopups.delete(id);
          if (closePopup && popup && !popup.closed) {
            try {
              popup.close();
            } catch (_) {
            }
          }
        };

        const matchesRedirect = (candidateUrl) => {
          try {
            const parsed = new URL(candidateUrl, location.href);
            return parsed.origin === targetOrigin && (parsed.pathname || "/") === targetPath;
          } catch (_) {
            return false;
          }
        };

        const acceptCallback = (candidateUrl) => {
          if (finished || typeof candidateUrl !== "string") return;
          if (!matchesRedirect(candidateUrl)) return;
          finished = true;
          cleanup(true);
          report(0, candidateUrl);
        };

        const onWindowMessage = (event) => {
          if (!event || event.origin !== location.origin) return;
          const data = event.data;
          if (!data || data.type !== "huxerui.webauth.callback") return;
          if (data.popupName && data.popupName !== popupName) return;
          acceptCallback(data.url);
        };

        if (typeof window.addEventListener === "function") {
          window.addEventListener("message", onWindowMessage);
        }

        if (typeof BroadcastChannel === "function") {
          try {
            channel = new BroadcastChannel("huxerui.webauth.callback");
            channel.onmessage = (event) => {
              const data = event && event.data;
              if (!data || data.type !== "huxerui.webauth.callback") return;
              if (data.popupName && data.popupName !== popupName) return;
              acceptCallback(data.url);
            };
          } catch (_) {
            channel = null;
          }
        }

        pollTimer = setInterval(() => {
          if (finished) return;
          let closed = false;
          try {
            closed = Boolean(popup.closed);
          } catch (_) {
            closed = false;
          }
          if (closed) {
            if (pollTimer !== null) {
              clearInterval(pollTimer);
              pollTimer = null;
            }
            graceTimer = setTimeout(() => {
              if (finished) return;
              finished = true;
              cleanup(false);
              report(1, "User closed the authentication popup window");
            }, 250);
          }
        }, 200);

        Module._huxeruiWebAuthPopups.set(id, () => {
          if (finished) return;
          finished = true;
          cleanup(true);
        });
      });

EM_JS(void, CancelWebAuthPopupJs, (std::uint32_t id), {
  if (Module._huxeruiWebAuthPopups && Module._huxeruiWebAuthPopups.has(id)) {
    const fn = Module._huxeruiWebAuthPopups.get(id);
    try {
      fn();
    } catch (_) {
    }
  }
});

EM_JS(int, StartWebAuthRedirectJs,
      (const char* storage_key_ptr, const char* auth_url_ptr, const char* redirect_uri_ptr,
       const char* expected_state_ptr),
      {
        try {
          if (typeof window === "undefined" || typeof window.sessionStorage === "undefined" ||
              typeof location === "undefined") {
            return 0;
          }
          const key = UTF8ToString(storage_key_ptr);
          const payload = JSON.stringify({
            redirectUri: UTF8ToString(redirect_uri_ptr),
            expectedState: expected_state_ptr ? UTF8ToString(expected_state_ptr) : "",
          });
          window.sessionStorage.setItem(key, payload);
          location.assign(UTF8ToString(auth_url_ptr));
          return 1;
        } catch (_) {
          return 0;
        }
      });

EM_JS(char*, ConsumeWebRedirectPayloadJs, (const char* storage_key_ptr), {
  try {
    if (typeof window === "undefined" || typeof window.sessionStorage === "undefined" ||
        typeof location === "undefined") {
      return 0;
    }
    const key = UTF8ToString(storage_key_ptr);
    const raw = window.sessionStorage.getItem(key);
    if (!raw) {
      return 0;
    }
    window.sessionStorage.removeItem(key);
    const parsed = JSON.parse(raw);
    const currentUrl = String(location.href || "");

    if (typeof history !== "undefined" && typeof history.replaceState === "function") {
      try {
        const clean = new URL(currentUrl);
        clean.search = "";
        clean.hash = "";
        history.replaceState(history.state, "", clean.toString());
      } catch (_) {
      }
    }

    const out = JSON.stringify({
      callbackUrl: currentUrl,
      redirectUri: parsed && typeof parsed.redirectUri === "string" ? parsed.redirectUri : "",
      expectedState:
          parsed && typeof parsed.expectedState === "string" ? parsed.expectedState : "",
    });
    const len = lengthBytesUTF8(out) + 1;
    const ptr = _malloc(len);
    if (ptr) {
      stringToUTF8(out, ptr, len);
    }
    return ptr;
  } catch (_) {
    return 0;
  }
});

WebAuthCapabilities QueryWebCapabilities() {
  WebAuthCapabilities caps;
  const int mask = QueryWebAuthCapabilityMask();
  if ((mask & 1) == 0) {
    return caps;
  }
  caps.available = true;
  caps.backend = WebAuthBackendKind::WebBrowser;
  caps.supports_custom_scheme = false;
  caps.supports_https_callback = true;
  caps.supports_loopback = false;
  caps.supports_ephemeral_session = false;
  caps.supports_web_popup = (mask & 2) != 0;
  caps.supports_web_redirect = (mask & 4) != 0;
  caps.detects_user_cancel = (mask & 2) != 0;
  caps.requires_user_activation = true;
  caps.supports_programmatic_cancel = (mask & 2) != 0;
  return caps;
}

class WebAuthWebBackend final : public Backend {
public:
  void Register(ApplicationContext&) override {
    RelaySelfPopupCallbackIfPresent();
  }

  Task<WebAuthResult<WebAuthCapabilities>> QueryCapabilitiesAsync() const override {
    co_return WebAuthResult<WebAuthCapabilities>::Success(QueryWebCapabilities());
  }

  Task<WebAuthResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner,
                                                     ActiveSessionContext session) override {
    if (!owner.IsOpen()) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::Closed,
                                     "The originating Web surface is unavailable");
    }
    if (session.request.ephemeral_session == EphemeralSessionPolicy::RequireEphemeral) {
      co_return Failure<AuthOutcome>(
          WebAuthErrorCode::Unsupported,
          "Web browsers do not support enforcing an ephemeral authentication session");
    }

    const auto* https = std::get_if<HttpsCallback>(&session.request.callback);
    if (!https) {
      co_return Failure<AuthOutcome>(
          WebAuthErrorCode::Unsupported,
          "Web authentication requires a same-origin HttpsCallback redirect URI");
    }

    const Uri resolved_redirect = https->redirect_uri;
    if (IsSameOriginUrl(resolved_redirect.ToString().c_str()) == 0) {
      co_return Failure<AuthOutcome>(
          WebAuthErrorCode::InvalidArgument,
          "HttpsCallback::redirect_uri on Web must match window.location.origin");
    }

    auto auth_url_result = ResolveAuthorizationUrl(session.request, resolved_redirect);
    if (!auth_url_result.Succeeded()) {
      co_return WebAuthResult<AuthOutcome>::Failure(std::move(auth_url_result).Error());
    }
    const Uri auth_url = std::move(auth_url_result).Value();

    const auto caps = QueryWebCapabilities();
    if (session.request.web.presentation == WebPresentation::Redirect) {
      if (!caps.supports_web_redirect) {
        co_return Failure<AuthOutcome>(
            WebAuthErrorCode::NotConfigured,
            "sessionStorage is unavailable for WebPresentation::Redirect");
      }
      const std::string storage_key = session.request.web.storage_key_prefix + "pending";
      const char* state_ptr =
          session.request.expected_state ? session.request.expected_state->c_str() : "";
      if (StartWebAuthRedirectJs(storage_key.c_str(), auth_url.ToString().c_str(),
                                 resolved_redirect.ToString().c_str(), state_ptr) == 0) {
        co_return Failure<AuthOutcome>(
            WebAuthErrorCode::PlatformFailure,
            "Failed to initiate full-page Web authentication redirect");
      }
      co_return co_await AwaitCallback<Outcome>(
          [register_cancel = session.register_cancel_hook](
              CallbackCompletion<Outcome> completion) -> std::function<void()> {
            if (register_cancel) {
              register_cancel([completion]() {
                completion.Complete(Failure<AuthOutcome>(
                    WebAuthErrorCode::UserCanceled, "Authentication session was canceled"));
              });
            }
            return {};
          });
    }

    if (!caps.supports_web_popup) {
      co_return Failure<AuthOutcome>(
          WebAuthErrorCode::NotConfigured,
          "Web popup authentication requires a secure browser context with window.open");
    }

    const auto expected_state = session.request.expected_state;
    const int width = session.request.web.popup_width;
    const int height = session.request.web.popup_height;

    co_return co_await AwaitCallback<Outcome>(
        [auth_url, resolved_redirect, expected_state, width, height,
         register_cancel = session.register_cancel_hook](
            CallbackCompletion<Outcome> completion) -> std::function<void()> {
          const std::uint32_t id = g_next_popup_id++;
          auto settled = std::make_shared<std::atomic<bool>>(false);
          g_pending_popups.emplace(
              id, PendingWebPopup{completion, resolved_redirect, expected_state, settled});

          if (register_cancel) {
            register_cancel([id, settled, completion]() {
              if (settled->exchange(true)) return;
              g_pending_popups.erase(id);
              CancelWebAuthPopupJs(id);
              completion.Complete(Failure<AuthOutcome>(
                  WebAuthErrorCode::UserCanceled, "Authentication session was canceled"));
            });
          }

          StartWebAuthPopupJs(id, auth_url.ToString().c_str(),
                              resolved_redirect.ToString().c_str(), width, height);

          return [id, settled]() {
            if (!settled->exchange(true)) {
              g_pending_popups.erase(id);
              CancelWebAuthPopupJs(id);
            }
          };
        });
  }

  std::optional<WebAuthResult<AuthOutcome>> ConsumeWebRedirectCallback(
      std::string_view storage_key_prefix) const override {
    const std::string storage_key = std::string(storage_key_prefix) + "pending";
    char* raw_ptr = ConsumeWebRedirectPayloadJs(storage_key.c_str());
    if (!raw_ptr) {
      return std::nullopt;
    }
    const std::string json_text(raw_ptr);
    std::free(raw_ptr);

    const auto json_global = emscripten::val::global("JSON");
    const auto parsed = json_global.call<emscripten::val>("parse", json_text);
    const std::string callback_str = parsed["callbackUrl"].as<std::string>();
    const std::string redirect_str = parsed["redirectUri"].as<std::string>();
    const std::string expected_state_str = parsed["expectedState"].as<std::string>();

    auto callback_uri = Uri::Parse(callback_str);
    auto redirect_uri = Uri::Parse(redirect_str);
    if (!callback_uri || !redirect_uri) {
      return Failure<AuthOutcome>(WebAuthErrorCode::PlatformFailure,
                                  "Stored Web redirect authentication payload was malformed");
    }

    std::optional<std::string> expected_state;
    if (!expected_state_str.empty()) {
      expected_state = expected_state_str;
    }
    return ValidateAndBuildOutcome(WebAuthBackendKind::WebBrowser, *redirect_uri, *callback_uri,
                                   expected_state);
  }
};

} // namespace

std::shared_ptr<Backend> CreateBackend() {
  return std::make_shared<WebAuthWebBackend>();
}

} // namespace huxerui::webauth::detail
