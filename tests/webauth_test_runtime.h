#pragma once

#include <huxerui/app.h>
#include <huxerui/file.h>
#include <huxerui/huxerui.h>
#include <huxerui/webauth.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#elif !defined(__EMSCRIPTEN__)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

namespace huxerui::webauth::testing {

inline View EmptyRoot() {
  return Text("WebAuthTest");
}

inline void Check(bool condition, const char* message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

class TestUiWindow final : public huxerui::UiWindow {
public:
  TestUiWindow(huxerui::Runtime& runtime, huxerui::ViewFactory content,
               const huxerui::WindowOptions& options) {
    InitializeWindow(runtime, std::move(content), options, std::nullopt,
                     huxerui::WindowLifecycleState::Active);
  }

  ~TestUiWindow() override { Retire(); }

  void RequestFrameAt(double) override {}

  huxerui::FontMetrics Metrics(const huxerui::Font&) override { return {}; }

  huxerui::TextRunMetrics MeasureRun(std::string_view, const huxerui::TextStyle&,
                                     const huxerui::TextShapingOptions&) override {
    return {};
  }

  huxerui::TextLayoutMetrics MeasureText(const huxerui::AttributedText&, const huxerui::TextStyle&,
                                         float, const huxerui::TextLayoutOptions&) override {
    return {};
  }

  void RequestWindowCommand(huxerui::WindowCommand command) override {
    if (command == huxerui::WindowCommand::Close) {
      CloseWindow();
    }
  }
};

class TestRuntime final : public huxerui::Runtime {
public:
  explicit TestRuntime(InstallOptions options = {})
      : Runtime([this](std::function<void()> callback) {
          std::lock_guard lock(mutex_);
          pending_.push_back(std::move(callback));
        }),
        storage_root_(CreateUniqueTempRoot()),
        application_(EmptyRoot,
                     huxerui::AppOptions{
                         .quit_on_last_window_closed = false,
                         .application_hooks = {
                             huxerui::webauth::MakeInstallHook(std::move(options)),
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

  ~TestRuntime() override {
    Retire();
    std::error_code ec;
    std::filesystem::remove_all(storage_root_, ec);
  }

  const std::shared_ptr<huxerui::webauth::WebAuthService>& Service() const noexcept {
    return service_;
  }

  huxerui::TaskScope Tasks() const noexcept { return app_tasks_; }

  huxerui::WindowHandle OpenTestWindow() {
    Check(app_handle_.has_value(), "ApplicationHandle was not captured during initialization");
    return app_handle_->OpenWindow(EmptyRoot, {.title = "WebAuthTestWindow"});
  }

  std::size_t Pending() const {
    std::lock_guard lock(mutex_);
    return pending_.size();
  }

  void PumpOnce() {
    std::function<void()> callback;
    {
      std::lock_guard lock(mutex_);
      if (pending_.empty()) return;
      callback = std::move(pending_.front());
      pending_.pop_front();
    }
    callback();
  }

  void Pump(std::size_t max_iterations = 500) {
    std::size_t iterations = 0;
    while (Pending() > 0) {
      Check(++iterations < max_iterations, "Application callback queue did not settle");
      PumpOnce();
    }
  }

  void RetireNow() {
    Retire();
  }

  template <class T>
  T RunTask(huxerui::Task<T> task, std::chrono::milliseconds timeout = std::chrono::seconds(10)) {
    std::optional<T> output;
    std::exception_ptr failure;
    bool finished = false;

    app_tasks_.Launch([task = std::move(task), &output, &failure,
                       &finished]() mutable -> huxerui::Task<void> {
      try {
        output.emplace(co_await std::move(task));
      } catch (...) {
        failure = std::current_exception();
      }
      finished = true;
    });

    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (!finished) {
      Pump();
      if (finished) break;
      Check(std::chrono::steady_clock::now() < deadline, "Timed out waiting for HuxerUI Task");
      std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    Pump();

    if (failure) {
      std::rethrow_exception(failure);
    }
    Check(output.has_value(), "Task finished without producing an output value");
    return std::move(*output);
  }

private:
  static std::filesystem::path CreateUniqueTempRoot() {
    static std::atomic<std::uint64_t> counter{0};
    const auto now_ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                            std::chrono::steady_clock::now().time_since_epoch())
                            .count();
    const auto id = counter.fetch_add(1, std::memory_order_relaxed) + 1;
    const auto root = std::filesystem::temp_directory_path() /
                      ("huxerui-webauth-test-" + std::to_string(now_ns) + "-" + std::to_string(id));
    std::filesystem::create_directories(root / "data");
    std::filesystem::create_directories(root / "cache");
    std::filesystem::create_directories(root / "tmp");
    return root;
  }

  bool SupportsMultipleWindows() const noexcept override { return true; }

  std::unique_ptr<huxerui::UiWindow> CreateUiWindow(
      huxerui::ViewFactory content, const huxerui::WindowOptions& options) override {
    return std::make_unique<TestUiWindow>(*this, std::move(content), options);
  }

  std::optional<huxerui::AppDirectories> CreateAppDirectories() override {
    return huxerui::AppDirectories{
        .executable_directory = std::nullopt,
        .data_directory = huxerui::File((storage_root_ / "data").string()),
        .cache_directory = huxerui::File((storage_root_ / "cache").string()),
        .temporary_directory = huxerui::File((storage_root_ / "tmp").string()),
    };
  }

  void OnRuntimeStopped() override {}

  mutable std::mutex mutex_;
  std::deque<std::function<void()>> pending_;
  std::filesystem::path storage_root_;
  huxerui::Application application_;
  std::optional<huxerui::ApplicationHandle> app_handle_;
  huxerui::TaskScope app_tasks_;
  std::shared_ptr<huxerui::webauth::WebAuthService> service_;
};

#if !defined(__EMSCRIPTEN__) && !defined(__ANDROID__)
inline std::string SendRawLoopbackHttp(std::uint16_t port, const std::string& raw_request) {
#if defined(_WIN32)
  WSADATA wsa{};
  ::WSAStartup(MAKEWORD(2, 2), &wsa);
  SOCKET sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  Check(sock != INVALID_SOCKET, "Test client socket() failed");
#else
  int sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  Check(sock >= 0, "Test client socket() failed");
#endif

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);

  const int connected = ::connect(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
  if (connected != 0) {
#if defined(_WIN32)
    ::closesocket(sock);
#else
    ::close(sock);
#endif
    throw std::runtime_error("Test client connect() to loopback server failed");
  }

  std::size_t sent = 0;
  while (sent < raw_request.size()) {
#if defined(_WIN32)
    const int n = ::send(sock, raw_request.data() + sent,
                         static_cast<int>(raw_request.size() - sent), 0);
#else
    const ssize_t n = ::send(sock, raw_request.data() + sent, raw_request.size() - sent, 0);
#endif
    Check(n > 0, "Test client send() failed");
    sent += static_cast<std::size_t>(n);
  }

  std::string response;
  char buf[1024];
  while (true) {
#if defined(_WIN32)
    const int n = ::recv(sock, buf, sizeof(buf), 0);
#else
    const ssize_t n = ::recv(sock, buf, sizeof(buf), 0);
#endif
    if (n <= 0) break;
    response.append(buf, static_cast<std::size_t>(n));
  }

#if defined(_WIN32)
  ::closesocket(sock);
#else
  ::close(sock);
#endif
  return response;
}

inline bool CanBindLoopbackPort(std::uint16_t port) {
#if defined(_WIN32)
  WSADATA wsa{};
  ::WSAStartup(MAKEWORD(2, 2), &wsa);
  SOCKET sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (sock == INVALID_SOCKET) return false;
  const BOOL exclusive = TRUE;
  ::setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
               reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));
#else
  int sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (sock < 0) return false;
#endif
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  const bool ok = (::bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0);
#if defined(_WIN32)
  ::closesocket(sock);
#else
  ::close(sock);
#endif
  return ok;
}
#endif

} // namespace huxerui::webauth::testing
