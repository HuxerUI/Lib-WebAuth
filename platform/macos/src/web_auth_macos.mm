#import <AppKit/AppKit.h>
#import <AuthenticationServices/AuthenticationServices.h>
#import <Foundation/Foundation.h>

#include "../../../src/web_auth_internal.h"

#include <huxerui/macos/platform_registry.h>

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

WebAuthResult<void> LaunchMacOsBrowser(const Uri& url) {
  NSString* urlString = ToNSString(url.ToString());
  NSURL* nsUrl = urlString ? [NSURL URLWithString:urlString] : nil;
  if (!nsUrl) {
    return Failure<void>(WebAuthErrorCode::InvalidArgument,
                         "Could not construct NSURL for macOS browser launch");
  }
  const BOOL opened = [[NSWorkspace sharedWorkspace] openURL:nsUrl];
  if (!opened) {
    return Failure<void>(WebAuthErrorCode::BrowserUnavailable,
                         "macOS NSWorkspace could not open the default browser");
  }
  return WebAuthResult<void>::Success();
}

void ActivateMacOsOwner(const WindowHandle& owner) {
  try {
    NSWindow* window = huxerui::macos::GetPlatformWindow(owner);
    if (!window) return;
    [window makeKeyAndOrderFront:nil];
    [[NSApplication sharedApplication] activateIgnoringOtherApps:YES];
  } catch (...) {
  }
}

WebAuthError MapAppleAuthError(NSError* error) {
  if (!error) {
    return WebAuthError{WebAuthErrorCode::PlatformFailure,
                        "ASWebAuthenticationSession finished without a callback URL",
                        std::nullopt};
  }
  const std::string code_str = std::to_string(static_cast<long long>(error.code));
  if ([error.domain isEqualToString:ASWebAuthenticationSessionErrorDomain]) {
    if (error.code == ASWebAuthenticationSessionErrorCodeCanceledLogin) {
      return WebAuthError{WebAuthErrorCode::UserCanceled,
                          "User canceled the macOS authentication session", code_str};
    }
    if (error.code == ASWebAuthenticationSessionErrorCodePresentationContextInvalid ||
        error.code == ASWebAuthenticationSessionErrorCodePresentationContextNotProvided) {
      return WebAuthError{WebAuthErrorCode::Closed,
                          "The macOS presentation anchor window is unavailable", code_str};
    }
  }
  if ([error.domain isEqualToString:NSURLErrorDomain]) {
    return WebAuthError{WebAuthErrorCode::NetworkError,
                        "Network error during macOS authentication session", code_str};
  }
  return WebAuthError{WebAuthErrorCode::PlatformFailure,
                      "macOS ASWebAuthenticationSession failed", code_str};
}

} // namespace
} // namespace huxerui::webauth::detail

@interface HUXWebAuthMacPresentationProvider
    : NSObject <ASWebAuthenticationPresentationContextProviding>
@property(nonatomic, weak) NSWindow* anchorWindow;
- (instancetype)initWithWindow:(NSWindow*)window;
@end

@implementation HUXWebAuthMacPresentationProvider

- (instancetype)initWithWindow:(NSWindow*)window {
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
  return [NSApplication sharedApplication].keyWindow ?: [[NSWindow alloc] init];
}

@end

namespace huxerui::webauth::detail {
namespace {

class MacOsWebAuthBackend final : public Backend {
public:
  Task<WebAuthResult<WebAuthCapabilities>> QueryCapabilitiesAsync() const override {
    WebAuthCapabilities caps;
    caps.available = true;
    caps.backend = WebAuthBackendKind::AppleAuthSession;
    caps.supports_custom_scheme = true;
    if (@available(macOS 14.4, *)) {
      caps.supports_https_callback = true;
    } else {
      caps.supports_https_callback = false;
    }
    caps.supports_loopback = true;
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
      co_return co_await RunDesktopBrowserAuthAsync(
          std::move(owner), std::move(session), LaunchMacOsBrowser, ActivateMacOsOwner);
    }

    NSWindow* window = nil;
    try {
      window = huxerui::macos::GetPlatformWindow(owner);
    } catch (const std::exception& ex) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::Closed, ex.what());
    }
    if (!window) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::Closed,
                                     "The originating macOS window is unavailable");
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
                                     "Could not construct NSURL for macOS authentication");
    }

    const bool prefer_ephemeral =
        session.request.ephemeral_session != EphemeralSessionPolicy::Shared;
    const auto expected_state = session.request.expected_state;
    const CallbackTarget callback_target = session.request.callback;

    if (std::holds_alternative<HttpsCallback>(callback_target)) {
      if (@available(macOS 14.4, *)) {
      } else {
        co_return Failure<AuthOutcome>(
            WebAuthErrorCode::Unsupported,
            "HttpsCallback on macOS requires macOS 14.4 or later");
      }
    }

    co_return co_await AwaitCallback<WebAuthResult<AuthOutcome>>(
        [window, authUrl, callback_target, resolved_redirect, expected_state, prefer_ephemeral,
         register_cancel = session.register_cancel_hook](
            CallbackCompletion<WebAuthResult<AuthOutcome>> completion) -> std::function<void()> {
          auto settled = std::make_shared<std::atomic<bool>>(false);
          HUXWebAuthMacPresentationProvider* provider =
              [[HUXWebAuthMacPresentationProvider alloc] initWithWindow:window];

          ASWebAuthenticationSessionCompletionHandler handler =
              ^(NSURL* _Nullable callbackURL, NSError* _Nullable error) {
                if (settled->exchange(true)) return;
                if (error || !callbackURL) {
                  completion.Complete(
                      WebAuthResult<AuthOutcome>::Failure(MapAppleAuthError(error)));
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
            if (@available(macOS 14.4, *)) {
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
  return std::make_shared<MacOsWebAuthBackend>();
}

} // namespace huxerui::webauth::detail
