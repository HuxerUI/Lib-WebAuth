#pragma once

#include <huxerui/webauth.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace huxerui::webauth::detail {

template <class T>
WebAuthResult<T> Failure(WebAuthErrorCode code, std::string message,
                         std::optional<std::string> platform_error_code = std::nullopt) {
  return WebAuthResult<T>::Failure(
      WebAuthError{code, std::move(message), std::move(platform_error_code)});
}

bool IsValidUtf8(std::string_view value) noexcept;
bool ContainsNulOrControl(std::string_view value) noexcept;
std::string ToLowerAscii(std::string_view value);
bool EqualsIgnoreCaseAscii(std::string_view lhs, std::string_view rhs) noexcept;
bool ConstantTimeEquals(std::string_view lhs, std::string_view rhs) noexcept;
void SecureWipe(std::string& value) noexcept;

WebAuthResult<void> FillRandomBytes(std::span<std::byte> output);
std::string Base64UrlEncode(std::span<const std::byte> data);
std::array<std::byte, 32> Sha256(std::span<const std::byte> data) noexcept;

bool IsValidCustomScheme(std::string_view scheme) noexcept;
bool IsValidHttpsAuthorizationUri(const Uri& uri) noexcept;
bool IsValidHttpsCallbackUri(const Uri& uri) noexcept;
bool IsValidLoopbackPath(std::string_view path) noexcept;
std::string PercentEncodeRfc3986(std::string_view value);
std::optional<std::string> PercentDecodeQueryComponent(std::string_view value);
std::optional<std::string> ExtractHostFromAuthority(std::string_view authority);
bool MatchesCallbackTarget(const Uri& callback_url, const CallbackTarget& target,
                           const Uri& resolved_redirect_uri) noexcept;

WebAuthResult<AuthOutcome> ValidateAndBuildOutcome(WebAuthBackendKind backend,
                                                   const Uri& resolved_redirect_uri,
                                                   const Uri& callback_url,
                                                   const std::optional<std::string>& expected_state);

Uri DefaultRedirectUriForStaticCallback(const CallbackTarget& callback);
WebAuthResult<Uri> ResolveAuthorizationUrl(const AuthRequest& request,
                                           const Uri& resolved_redirect_uri);

std::string DefaultLoopbackSuccessHtml();
std::string DefaultLoopbackErrorHtml();

struct ActiveSessionContext {
  AuthRequest request;
  InstallOptions install_options;
  std::function<void(std::function<void(const Uri&)>)> register_url_waiter;
  std::function<void()> unregister_url_waiter;
  std::function<void(std::function<void()>)> register_cancel_hook;
};

class Backend {
public:
  virtual ~Backend() = default;

  virtual void Register(ApplicationContext&) {}

  virtual Task<WebAuthResult<WebAuthCapabilities>> QueryCapabilitiesAsync() const = 0;

  virtual Task<WebAuthResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner,
                                                             ActiveSessionContext session) = 0;

  virtual std::optional<WebAuthResult<AuthOutcome>>
  ConsumeWebRedirectCallback(std::string_view) const {
    return std::nullopt;
  }
};

using BackendFactory = std::function<std::shared_ptr<Backend>()>;

std::shared_ptr<Backend> CreateBackend();
void SetBackendFactoryForTesting(BackendFactory factory);

using DesktopBrowserLauncher = std::function<WebAuthResult<void>(const Uri&)>;
using DesktopWindowActivator = std::function<void(const WindowHandle&)>;

void SetDesktopBrowserLauncherForTesting(DesktopBrowserLauncher launcher);
void SetDesktopWindowActivatorForTesting(DesktopWindowActivator activator);

Task<WebAuthResult<AuthOutcome>> RunDesktopBrowserAuthAsync(
    WindowHandle owner, ActiveSessionContext session, DesktopBrowserLauncher default_launcher,
    DesktopWindowActivator default_activator);

} // namespace huxerui::webauth::detail
