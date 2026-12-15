#import <AuthenticationServices/AuthenticationServices.h>
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

#include "../../../src/web_auth_internal.h"

#include <huxerui/ios/platform_registry.h>

#include <atomic>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>

namespace huxerui::webauth::detail {
namespace {

NSString* ToNSString(std::string_view value) {
  return [[NSString alloc] initWithBytes:value.data()
                                  length:value.size()
                                encoding:NSUTF8StringEncoding];
}

std::string FromNSString(NSString* value) {
  if (!value) return {};
  const char* utf8 = [value UTF8String];
  return utf8 ? std::string(utf8) : std::string{};
}

WebAuthError MapIosAuthError(NSError* error) {
  if (!error) {
    return WebAuthError{WebAuthErrorCode::PlatformFailure,
                        "ASWebAuthenticationSession finished without a callback URL",
                        std::nullopt};
  }
  const std::string code_str = std::to_string(static_cast<long long>(error.code));
  if ([error.domain isEqualToString:ASWebAuthenticationSessionErrorDomain]) {
    if (error.code == ASWebAuthenticationSessionErrorCodeCanceledLogin) {
      return WebAuthError{WebAuthErrorCode::UserCanceled,
                          "User canceled the iOS authentication session", code_str};
    }
    if (error.code == ASWebAuthenticationSessionErrorCodePresentationContextInvalid ||
        error.code == ASWebAuthenticationSessionErrorCodePresentationContextNotProvided) {
      return WebAuthError{WebAuthErrorCode::Closed,
                          "The iOS presentation anchor window is unavailable", code_str};
    }
  }
  if ([error.domain isEqualToString:NSURLErrorDomain]) {
    return WebAuthError{WebAuthErrorCode::NetworkError,
                        "Network error during iOS authentication session", code_str};
  }
  return WebAuthError{WebAuthErrorCode::PlatformFailure,
                      "iOS ASWebAuthenticationSession failed", code_str};
}

} // namespace
} // namespace huxerui::webauth::detail

@interface HUXWebAuthIosPresentationProvider
    : NSObject <ASWebAuthenticationPresentationContextProviding>
@property(nonatomic, weak) UIWindow* anchorWindow;
- (instancetype)initWithWindow:(UIWindow*)window;
@end

@implementation HUXWebAuthIosPresentationProvider

- (instancetype)initWithWindow:(UIWindow*)window {
  self = [super init];
  if (self) {
    _anchorWindow = window;
  }
  return self;
}

- (ASPresentationAnchor)presentationAnchorForWebAuthenticationSession:
    (ASWebAuthenticationSession* __unused)session {
  if (self.anchorWindow) {
    return self.anchorWindow;
  }
  return [[UIWindow alloc] init];
}

@end

namespace huxerui::webauth::detail {
namespace {

class IosWebAuthBackend final : public Backend {
public:
  Task<WebAuthResult<WebAuthCapabilities>> QueryCapabilitiesAsync() const override {
    WebAuthCapabilities caps;
    caps.available = true;
    caps.backend = WebAuthBackendKind::AppleAuthSession;
    caps.supports_custom_scheme = true;
    if (@available(iOS 17.4, *)) {
      caps.supports_https_callback = true;
    } else {
      caps.supports_https_callback = false;
    }
    caps.supports_loopback = false;
    caps.supports_ephemeral_session = true;
    caps.supports_web_popup = false;
    caps.supports_web_redirect = false;
    caps.detects_user_cancel = true;
    caps.requires_user_activation = false;
    caps.supports_programmatic_cancel = true;
    co_return WebAuthResult<WebAuthCapabilities>::Success(caps);
  }

  Task<WebAuthResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner,
                                                     ActiveSessionContext session) override {
    if (std::holds_alternative<LoopbackCallback>(session.request.callback)) {
      co_return Failure<AuthOutcome>(
          WebAuthErrorCode::Unsupported,
          "LoopbackCallback is not supported on iOS; use CustomSchemeCallback or HttpsCallback");
    }

    UIWindow* window = nil;
    try {
      window = huxerui::ios::GetPlatformWindow(owner);
    } catch (const std::exception& ex) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::Closed, ex.what());
    }
    if (!window) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::Closed,
                                     "The originating iOS window is unavailable");
    }

    const Uri resolved_redirect = DefaultRedirectUriForStaticCallback(session.request.callback);
    auto auth_url_result = ResolveAuthorizationUrl(session.request, resolved_redirect);
    if (!auth_url_result.Succeeded()) {
      co_return WebAuthResult<AuthOutcome>::Failure(std::move(auth_url_result).Error());
    }
    NSString* authUrlStr = ToNSString(auth_url_result->ToString());
    NSURL* authUrl = authUrlStr ? [NSURL URLWithString:authUrlStr] : nil;
    if (!authUrl) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::InvalidArgument,
                                     "Could not construct NSURL for iOS authentication");
    }

    const bool prefer_ephemeral =
        session.request.ephemeral_session != EphemeralSessionPolicy::Shared;
    const auto expected_state = session.request.expected_state;
    const CallbackTarget callback_target = session.request.callback;

    if (std::holds_alternative<HttpsCallback>(callback_target)) {
      if (@available(iOS 17.4, *)) {
      } else {
        co_return Failure<AuthOutcome>(
            WebAuthErrorCode::Unsupported,
            "HttpsCallback on iOS requires iOS 17.4 or later");
      }
    }

    co_return co_await AwaitCallback<WebAuthResult<AuthOutcome>>(
        [window, authUrl, callback_target, resolved_redirect, expected_state, prefer_ephemeral,
         register_cancel = session.register_cancel_hook](
            CallbackCompletion<WebAuthResult<AuthOutcome>> completion) -> std::function<void()> {
          auto settled = std::make_shared<std::atomic<bool>>(false);
          HUXWebAuthIosPresentationProvider* provider =
              [[HUXWebAuthIosPresentationProvider alloc] initWithWindow:window];

          ASWebAuthenticationSessionCompletionHandler handler =
              ^(NSURL* _Nullable callbackURL, NSError* _Nullable error) {
                if (settled->exchange(true)) return;
                if (error || !callbackURL) {
                  completion.Complete(
                      WebAuthResult<AuthOutcome>::Failure(MapIosAuthError(error)));
                  return;
                }
                const std::string raw = FromNSString(callbackURL.absoluteString);
                auto parsed_uri = Uri::Parse(raw);
                if (!parsed_uri) {
                  completion.Complete(Failure<AuthOutcome>(
                      WebAuthErrorCode::PlatformFailure,
                      "ASWebAuthenticationSession returned an invalid callback URI"));
                  return;
                }
                completion.Complete(ValidateAndBuildOutcome(WebAuthBackendKind::AppleAuthSession,
                                                            resolved_redirect, *parsed_uri,
                                                            expected_state));
              };

          ASWebAuthenticationSession* authSession = nil;
          if (const auto* custom = std::get_if<CustomSchemeCallback>(&callback_target)) {
            NSString* schemeStr = ToNSString(custom->scheme);
            authSession = [[ASWebAuthenticationSession alloc] initWithURL:authUrl
                                                        callbackURLScheme:schemeStr
                                                        completionHandler:handler];
          } else if (const auto* https = std::get_if<HttpsCallback>(&callback_target)) {
            if (@available(iOS 17.4, *)) {
              const auto auth = https->redirect_uri.Authority();
              const auto host = auth ? ExtractHostFromAuthority(*auth) : std::nullopt;
              if (!host || host->empty()) {
                settled->store(true, std::memory_order_release);
                completion.Complete(Failure<AuthOutcome>(
                    WebAuthErrorCode::InvalidArgument, "Invalid HttpsCallback host"));
                return {};
              }
              const std::string path_str = https->redirect_uri.Path().empty()
                                               ? std::string("/")
                                               : std::string(https->redirect_uri.Path());
              ASWebAuthenticationSessionCallback* callbackSpec =
                  [ASWebAuthenticationSessionCallback callbackWithHTTPSHost:ToNSString(*host)
                                                                       path:ToNSString(path_str)];
              authSession = [[ASWebAuthenticationSession alloc] initWithURL:authUrl
                                                                   callback:callbackSpec
                                                          completionHandler:handler];
            }
          }

          if (!authSession) {
            settled->store(true, std::memory_order_release);
            completion.Complete(Failure<AuthOutcome>(
                WebAuthErrorCode::Unsupported,
                "Could not create ASWebAuthenticationSession for callback target"));
            return {};
          }

          authSession.presentationContextProvider = provider;
          authSession.prefersEphemeralWebBrowserSession = prefer_ephemeral ? YES : NO;

          if (register_cancel) {
            register_cancel([settled, authSession, provider, completion]() {
              if (settled->exchange(true)) return;
              [authSession cancel];
              completion.Complete(Failure<AuthOutcome>(
                  WebAuthErrorCode::UserCanceled, "Authentication session was canceled"));
            });
          }

          if (![authSession start]) {
            if (!settled->exchange(true)) {
              completion.Complete(Failure<AuthOutcome>(
                  WebAuthErrorCode::PlatformFailure,
                  "ASWebAuthenticationSession failed to start"));
            }
            return {};
          }

          return [settled, authSession, provider]() {
            if (!settled->exchange(true)) {
              [authSession cancel];
            }
          };
        });
  }
};

} // namespace

std::shared_ptr<Backend> CreateBackend() {
  return std::make_shared<IosWebAuthBackend>();
}

} // namespace huxerui::webauth::detail
