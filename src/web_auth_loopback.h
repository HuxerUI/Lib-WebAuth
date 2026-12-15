#pragma once

#include "web_auth_internal.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>

namespace huxerui::webauth::detail {

#if defined(_WIN32) || (defined(__APPLE__) && !TARGET_OS_IPHONE) || \
    (defined(__linux__) && !defined(__ANDROID__))

class LoopbackServer final {
public:
  using CallbackHandler = std::function<void(Uri)>;
  using ErrorHandler = std::function<void(WebAuthError)>;

  static WebAuthResult<std::shared_ptr<LoopbackServer>> Bind(
      const LoopbackCallback& config, const InstallOptions& install_options,
      std::optional<std::string> expected_state);

  ~LoopbackServer();

  LoopbackServer(const LoopbackServer&) = delete;
  LoopbackServer& operator=(const LoopbackServer&) = delete;

  const Uri& RedirectUri() const noexcept { return redirect_uri_; }
  std::uint16_t BoundPort() const noexcept { return bound_port_; }

  void StartListening(CallbackHandler on_callback, ErrorHandler on_error);
  void Stop() noexcept;

private:
  struct SocketStorage;
  LoopbackServer(std::unique_ptr<SocketStorage> storage, Uri redirect_uri, std::uint16_t port,
                 std::string expected_path, std::optional<std::string> expected_state,
                 std::string success_html, std::string error_html);

  void WorkerLoop(CallbackHandler on_callback, ErrorHandler on_error);
  void WakeListener() noexcept;

  std::unique_ptr<SocketStorage> storage_;
  Uri redirect_uri_;
  std::uint16_t bound_port_ = 0;
  std::string expected_path_;
  std::optional<std::string> expected_state_;
  std::string success_html_;
  std::string error_html_;
  std::atomic<bool> stop_requested_{false};
  std::atomic<bool> started_{false};
  std::thread worker_;
};

#endif

} // namespace huxerui::webauth::detail
