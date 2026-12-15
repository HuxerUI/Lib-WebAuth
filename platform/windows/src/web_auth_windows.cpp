#include "../../../src/web_auth_internal.h"

#include <huxerui/windows/platform_registry.h>

#include <windows.h>
#include <shellapi.h>

#include <cstdint>
#include <memory>
#include <string>
#include <utility>

namespace huxerui::webauth::detail {
namespace {

std::wstring Utf8ToWide(std::string_view utf8) {
  if (utf8.empty()) {
    return {};
  }
  const int required = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
  if (required <= 0) {
    return {};
  }
  std::wstring wide(static_cast<std::size_t>(required), L'\0');
  ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()),
                        wide.data(), required);
  return wide;
}

WebAuthResult<void> LaunchWindowsBrowser(const Uri& url) {
  const std::wstring wide_url = Utf8ToWide(url.ToString());
  if (wide_url.empty()) {
    return Failure<void>(WebAuthErrorCode::InvalidArgument,
                         "Could not encode authorization URL for Windows ShellExecuteW");
  }
  const HINSTANCE result =
      ::ShellExecuteW(nullptr, L"open", wide_url.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
  const auto code = reinterpret_cast<std::intptr_t>(result);
  if (code <= 32) {
    if (code == SE_ERR_NOASSOC || code == SE_ERR_ASSOCINCOMPLETE || code == ERROR_FILE_NOT_FOUND) {
      return Failure<void>(WebAuthErrorCode::BrowserUnavailable,
                           "No default web browser is registered to open https URLs",
                           std::to_string(code));
    }
    return Failure<void>(WebAuthErrorCode::PlatformFailure,
                         "Windows ShellExecuteW failed to launch the default browser",
                         std::to_string(code));
  }
  return WebAuthResult<void>::Success();
}

void ActivateWindowsOwner(const WindowHandle& owner) {
  try {
    HWND hwnd = huxerui::windows::GetPlatformWindow(owner);
    if (!hwnd) return;
    if (::IsIconic(hwnd)) {
      ::ShowWindow(hwnd, SW_RESTORE);
    }
    ::SetForegroundWindow(hwnd);
  } catch (...) {
  }
}

class WindowsWebAuthBackend final : public Backend {
public:
  Task<WebAuthResult<WebAuthCapabilities>> QueryCapabilitiesAsync() const override {
    WebAuthCapabilities caps;
    caps.available = true;
    caps.backend = WebAuthBackendKind::DesktopBrowser;
    caps.supports_custom_scheme = true;
    caps.supports_https_callback = false;
    caps.supports_loopback = true;
    caps.supports_ephemeral_session = false;
    caps.supports_web_popup = false;
    caps.supports_web_redirect = false;
    caps.detects_user_cancel = false;
    caps.requires_user_activation = false;
    caps.supports_programmatic_cancel = false;
    co_return WebAuthResult<WebAuthCapabilities>::Success(caps);
  }

  Task<WebAuthResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner,
                                                     ActiveSessionContext session) override {
    co_return co_await RunDesktopBrowserAuthAsync(
        std::move(owner), std::move(session), LaunchWindowsBrowser, ActivateWindowsOwner);
  }
};

} // namespace

std::shared_ptr<Backend> CreateBackend() {
  return std::make_shared<WindowsWebAuthBackend>();
}

} // namespace huxerui::webauth::detail
