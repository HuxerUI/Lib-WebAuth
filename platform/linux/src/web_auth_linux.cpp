#include "../../../src/web_auth_internal.h"

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>

namespace huxerui::webauth::detail {
namespace {

bool IsExecutableInPath(std::string_view command) {
  const char* path_env = std::getenv("PATH");
  if (!path_env || *path_env == '\0') {
    return false;
  }
  std::string_view remaining(path_env);
  while (!remaining.empty()) {
    const std::size_t sep = remaining.find(':');
    const std::string_view dir =
        sep == std::string_view::npos ? remaining : remaining.substr(0, sep);
    if (!dir.empty()) {
      std::filesystem::path candidate = std::filesystem::path(dir) / command;
      if (::access(candidate.c_str(), X_OK) == 0) {
        return true;
      }
    }
    if (sep == std::string_view::npos) {
      break;
    }
    remaining.remove_prefix(sep + 1);
  }
  return false;
}

bool HasDesktopDisplay() noexcept {
  const char* display = std::getenv("DISPLAY");
  const char* wayland = std::getenv("WAYLAND_DISPLAY");
  return (display && *display != '\0') || (wayland && *wayland != '\0');
}

WebAuthResult<void> SpawnDetached(const char* executable, const char* arg1, const char* arg2) {
  const pid_t pid = ::fork();
  if (pid < 0) {
    return Failure<void>(WebAuthErrorCode::PlatformFailure,
                         "Failed to fork process to launch Linux browser",
                         std::to_string(errno));
  }
  if (pid == 0) {
    ::setsid();
    if (arg2) {
      char* const argv[] = {const_cast<char*>(executable), const_cast<char*>(arg1),
                            const_cast<char*>(arg2), nullptr};
      ::execvp(executable, argv);
    } else {
      char* const argv[] = {const_cast<char*>(executable), const_cast<char*>(arg1), nullptr};
      ::execvp(executable, argv);
    }
    ::_exit(127);
  }
  int status = 0;
  ::waitpid(pid, &status, WNOHANG);
  return WebAuthResult<void>::Success();
}

WebAuthResult<void> LaunchLinuxBrowser(const Uri& url) {
  if (!HasDesktopDisplay()) {
    return Failure<void>(WebAuthErrorCode::BrowserUnavailable,
                         "No Linux graphical desktop session (DISPLAY/WAYLAND_DISPLAY) is active");
  }
  const std::string url_str = url.ToString();
  if (IsExecutableInPath("xdg-open")) {
    return SpawnDetached("xdg-open", url_str.c_str(), nullptr);
  }
  if (IsExecutableInPath("gio")) {
    return SpawnDetached("gio", "open", url_str.c_str());
  }
  return Failure<void>(WebAuthErrorCode::BrowserUnavailable,
                       "Neither xdg-open nor gio was found in PATH to launch the default browser");
}

void ActivateLinuxOwner(const WindowHandle& owner) {
  try {
    if (owner.IsOpen()) {
      owner.Activate();
    }
  } catch (...) {
  }
}

class LinuxWebAuthBackend final : public Backend {
public:
  Task<WebAuthResult<WebAuthCapabilities>> QueryCapabilitiesAsync() const override {
    WebAuthCapabilities caps;
    const bool has_opener = HasDesktopDisplay() &&
                            (IsExecutableInPath("xdg-open") || IsExecutableInPath("gio"));
    caps.available = has_opener;
    caps.backend = has_opener ? WebAuthBackendKind::DesktopBrowser : WebAuthBackendKind::Unsupported;
    caps.supports_custom_scheme = has_opener;
    caps.supports_https_callback = false;
    caps.supports_loopback = has_opener;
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
        std::move(owner), std::move(session), LaunchLinuxBrowser, ActivateLinuxOwner);
  }
};

} // namespace

std::shared_ptr<Backend> CreateBackend() {
  return std::make_shared<LinuxWebAuthBackend>();
}

} // namespace huxerui::webauth::detail
