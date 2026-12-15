#include "../../../../../src/web_auth_internal.h"

#include <huxerui/android/platform_registry.h>

#include <atomic>
#include <memory>
#include <string>
#include <utility>

namespace huxerui::webauth::detail {
namespace {

constexpr char kWindowModuleName[] = "huxerui.webauth.android.window";
using Payload = PlatformPayload;
using Reply = WebAuthResult<Payload>;

struct ChannelLifetime {
  PlatformChannel channel;
  ~ChannelLifetime() { channel.Close(); }
};

WebAuthErrorCode MapAndroidErrorCode(const std::string& code) {
  if (code == "webauth/invalid") return WebAuthErrorCode::InvalidArgument;
  if (code == "webauth/unsupported") return WebAuthErrorCode::Unsupported;
  if (code == "webauth/not_configured") return WebAuthErrorCode::NotConfigured;
  if (code == "webauth/closed") return WebAuthErrorCode::Closed;
  if (code == "webauth/user_canceled") return WebAuthErrorCode::UserCanceled;
  if (code == "webauth/browser_unavailable") return WebAuthErrorCode::BrowserUnavailable;
  if (code == "webauth/network") return WebAuthErrorCode::NetworkError;
  return WebAuthErrorCode::PlatformFailure;
}

Task<Reply> InvokeAndroid(PlatformChannel channel, std::string method, Payload args,
                          std::function<void(std::function<void()>)> register_cancel) {
  co_return co_await AwaitCallback<Reply>(
      [channel, method = std::move(method), args = std::move(args),
       register_cancel = std::move(register_cancel)](
          CallbackCompletion<Reply> completion) -> std::function<void()> {
        if (!channel.IsOpen()) {
          completion.Complete(Failure<Payload>(
              WebAuthErrorCode::Closed, "The Android WebAuth window attachment is unavailable"));
          return {};
        }
        auto settled = std::make_shared<std::atomic<bool>>(false);
        const auto request = channel.Invoke(
            method, args, [settled, completion](PlatformResult<Payload> result) {
              if (settled->exchange(true)) return;
              if (const auto* error = std::get_if<PlatformError>(&result)) {
                completion.Complete(
                    Failure<Payload>(MapAndroidErrorCode(error->code), error->message));
              } else {
                completion.Complete(Reply::Success(std::get<Payload>(std::move(result))));
              }
            });
        if (register_cancel) {
          register_cancel([settled, channel, request, completion]() {
            if (settled->exchange(true)) return;
            channel.Cancel(request);
            completion.Complete(Failure<Payload>(
                WebAuthErrorCode::UserCanceled, "Authentication session was canceled"));
          });
        }
        return [settled, channel, request]() {
          settled->store(true, std::memory_order_release);
          channel.Cancel(request);
        };
      });
}

std::string EphemeralPolicyToken(EphemeralSessionPolicy policy) {
  switch (policy) {
    case EphemeralSessionPolicy::Shared:
      return "shared";
    case EphemeralSessionPolicy::PreferEphemeral:
      return "prefer";
    case EphemeralSessionPolicy::RequireEphemeral:
      return "require";
  }
  return "shared";
}

class AndroidWebAuthBackend final : public Backend {
public:
  void Register(ApplicationContext& context) override {
    android::JavaWindowPlatformModuleFactory<PlatformChannel> factory{
        .class_name = "org.huxerui.lib.webauth.WebAuthModule$WindowFactory",
        .create = [](PlatformChannel channel) { return channel; },
    };
    context.RegisterPlatformModule<PlatformChannel>(kWindowModuleName, std::move(factory));
  }

  Task<WebAuthResult<WebAuthCapabilities>> QueryCapabilitiesAsync() const override {
    WebAuthCapabilities caps;
    caps.available = true;
    caps.backend = WebAuthBackendKind::AndroidCustomTabs;
    caps.supports_custom_scheme = true;
    caps.supports_https_callback = true;
    caps.supports_loopback = false;
    caps.supports_ephemeral_session = false;
    caps.supports_web_popup = false;
    caps.supports_web_redirect = false;
    caps.detects_user_cancel = true;
    caps.requires_user_activation = false;
    caps.supports_programmatic_cancel = false;

    try {
      PlatformChannel channel = OpenPlatformModule<PlatformChannel>(kWindowModuleName);
      ChannelLifetime lifetime{channel};
      auto reply = co_await InvokeAndroid(lifetime.channel, "queryCapabilities", {}, {});
      if (reply.Succeeded() && reply.Value().Kind() == PlatformPayloadKind::Object) {
        const auto& fields = reply.Value().AsObject();
        if (const auto it = fields.find("available");
            it != fields.end() && it->second.Kind() == PlatformPayloadKind::Boolean) {
          caps.available = it->second.AsBoolean();
        }
        if (const auto it = fields.find("supportsEphemeral");
            it != fields.end() && it->second.Kind() == PlatformPayloadKind::Boolean) {
          caps.supports_ephemeral_session = it->second.AsBoolean();
        }
      }
    } catch (...) {
    }

    co_return WebAuthResult<WebAuthCapabilities>::Success(caps);
  }

  Task<WebAuthResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner,
                                                     ActiveSessionContext session) override {
    if (!owner.IsOpen()) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::Closed,
                                     "The originating Android window is unavailable");
    }
    if (std::holds_alternative<LoopbackCallback>(session.request.callback)) {
      co_return Failure<AuthOutcome>(
          WebAuthErrorCode::Unsupported,
          "LoopbackCallback is not supported on Android; use CustomSchemeCallback or HttpsCallback");
    }

    const Uri resolved_redirect = DefaultRedirectUriForStaticCallback(session.request.callback);
    auto auth_url_result = ResolveAuthorizationUrl(session.request, resolved_redirect);
    if (!auth_url_result.Succeeded()) {
      co_return WebAuthResult<AuthOutcome>::Failure(std::move(auth_url_result).Error());
    }

    PlatformChannel channel;
    try {
      channel = OpenPlatformModule<PlatformChannel>(kWindowModuleName);
    } catch (const std::exception& ex) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::NotConfigured, ex.what());
    }
    ChannelLifetime lifetime{channel};

    Payload::Object args;
    args.emplace("authUrl", Payload(auth_url_result->ToString()));
    args.emplace("ephemeralPolicy", Payload(EphemeralPolicyToken(session.request.ephemeral_session)));
    args.emplace("allowFallback", Payload(session.request.android.allow_default_browser_fallback));
    args.emplace("showTitle", Payload(session.request.android.show_title));

    if (const auto* custom = std::get_if<CustomSchemeCallback>(&session.request.callback)) {
      args.emplace("callbackKind", Payload(std::string("custom_scheme")));
      args.emplace("scheme", Payload(custom->scheme));
      if (custom->expected_host) {
        args.emplace("expectedHost", Payload(*custom->expected_host));
      }
      if (custom->expected_path) {
        args.emplace("expectedPath", Payload(*custom->expected_path));
      }
    } else if (const auto* https = std::get_if<HttpsCallback>(&session.request.callback)) {
      args.emplace("callbackKind", Payload(std::string("https")));
      args.emplace("redirectUri", Payload(https->redirect_uri.ToString()));
    }

    auto reply = co_await InvokeAndroid(lifetime.channel, "authenticate", Payload(std::move(args)),
                                        session.register_cancel_hook);
    if (!reply.Succeeded()) {
      co_return WebAuthResult<AuthOutcome>::Failure(std::move(reply).Error());
    }
    if (reply.Value().Kind() != PlatformPayloadKind::Object) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::PlatformFailure,
                                     "Android WebAuth backend returned an unexpected payload");
    }

    const auto& fields = reply.Value().AsObject();
    const auto it = fields.find("callbackUrl");
    if (it == fields.end() || it->second.Kind() != PlatformPayloadKind::String) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::PlatformFailure,
                                     "Android WebAuth backend did not return callbackUrl");
    }

    auto callback_uri = Uri::Parse(it->second.AsString());
    if (!callback_uri) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::PlatformFailure,
                                     "Android WebAuth backend returned an invalid callback URL");
    }

    co_return ValidateAndBuildOutcome(WebAuthBackendKind::AndroidCustomTabs, resolved_redirect,
                                      *callback_uri, session.request.expected_state);
  }
};

} // namespace

std::shared_ptr<Backend> CreateBackend() {
  return std::make_shared<AndroidWebAuthBackend>();
}

} // namespace huxerui::webauth::detail
