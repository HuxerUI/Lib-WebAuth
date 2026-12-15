#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#include "web_auth_loopback.h"

#if defined(_WIN32) || (defined(__APPLE__) && !TARGET_OS_IPHONE) || \
    (defined(__linux__) && !defined(__ANDROID__))

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

namespace huxerui::webauth::detail {
namespace {

constexpr std::size_t kMaxHttpRequestBytes = 16 * 1024;
constexpr int kClientIoTimeoutMs = 5000;

#if defined(_WIN32)
using NativeSocket = SOCKET;
constexpr NativeSocket kInvalidSocket = INVALID_SOCKET;

void CloseNativeSocket(NativeSocket sock) noexcept {
  if (sock != kInvalidSocket) {
    ::closesocket(sock);
  }
}

int LastSocketError() noexcept {
  return ::WSAGetLastError();
}

bool EnsureWinsockInitialized() noexcept {
  static std::once_flag flag;
  static bool initialized = false;
  std::call_once(flag, [] {
    WSADATA wsa_data{};
    initialized = (::WSAStartup(MAKEWORD(2, 2), &wsa_data) == 0);
  });
  return initialized;
}
#else
using NativeSocket = int;
constexpr NativeSocket kInvalidSocket = -1;

void CloseNativeSocket(NativeSocket sock) noexcept {
  if (sock != kInvalidSocket) {
    ::close(sock);
  }
}

int LastSocketError() noexcept {
  return errno;
}
#endif

void SetClientSocketTimeouts(NativeSocket client) noexcept {
#if defined(_WIN32)
  const DWORD timeout = static_cast<DWORD>(kClientIoTimeoutMs);
  ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout),
               sizeof(timeout));
  ::setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout),
               sizeof(timeout));
#else
  timeval tv{};
  tv.tv_sec = kClientIoTimeoutMs / 1000;
  tv.tv_usec = (kClientIoTimeoutMs % 1000) * 1000;
  ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  ::setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

std::string_view TrimAsciiWhitespace(std::string_view text) noexcept {
  while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) {
    text.remove_prefix(1);
  }
  while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r')) {
    text.remove_suffix(1);
  }
  return text;
}

bool IsValidLoopbackHostHeader(std::string_view host_header, std::uint16_t port) noexcept {
  const std::string_view trimmed = TrimAsciiWhitespace(host_header);
  const std::string port_str = std::to_string(port);
  const std::string ipv4_expected = "127.0.0.1:" + port_str;
  const std::string localhost_expected = "localhost:" + port_str;
  if (EqualsIgnoreCaseAscii(trimmed, ipv4_expected) ||
      EqualsIgnoreCaseAscii(trimmed, localhost_expected)) {
    return true;
  }
  if (port == 80 &&
      (EqualsIgnoreCaseAscii(trimmed, "127.0.0.1") || EqualsIgnoreCaseAscii(trimmed, "localhost"))) {
    return true;
  }
  return false;
}

void WriteHttpResponse(NativeSocket client, int status_code, std::string_view reason,
                       std::string_view content_type, std::string_view body) noexcept {
  std::string response;
  response.reserve(256 + body.size());
  response.append("HTTP/1.1 ");
  response.append(std::to_string(status_code));
  response.push_back(' ');
  response.append(reason);
  response.append("\r\nContent-Type: ");
  response.append(content_type);
  response.append("\r\nContent-Length: ");
  response.append(std::to_string(body.size()));
  response.append(
      "\r\nCache-Control: no-store"
      "\r\nPragma: no-cache"
      "\r\nReferrer-Policy: no-referrer"
      "\r\nX-Content-Type-Options: nosniff"
      "\r\nConnection: close\r\n\r\n");
  response.append(body);

  std::size_t sent = 0;
  while (sent < response.size()) {
#if defined(_WIN32)
    const int n = ::send(client, response.data() + sent,
                         static_cast<int>(response.size() - sent), 0);
#elif defined(MSG_NOSIGNAL)
    const ssize_t n = ::send(client, response.data() + sent, response.size() - sent, MSG_NOSIGNAL);
#else
    const ssize_t n = ::send(client, response.data() + sent, response.size() - sent, 0);
#endif
    if (n <= 0) {
      break;
    }
    sent += static_cast<std::size_t>(n);
  }
#if defined(_WIN32)
  ::shutdown(client, SD_BOTH);
#else
  ::shutdown(client, SHUT_RDWR);
#endif
}

struct ParsedHttpRequest {
  std::string method;
  std::string target;
  std::optional<std::string> host_header;
};

std::optional<ParsedHttpRequest> ReadAndParseHttpRequest(NativeSocket client) {
  std::string buffer;
  buffer.reserve(2048);
  std::array<char, 1024> chunk{};

  std::size_t header_end = std::string::npos;
  while (buffer.size() < kMaxHttpRequestBytes) {
#if defined(_WIN32)
    const int received = ::recv(client, chunk.data(), static_cast<int>(chunk.size()), 0);
#else
    const ssize_t received = ::recv(client, chunk.data(), chunk.size(), 0);
#endif
    if (received <= 0) {
      break;
    }
    buffer.append(chunk.data(), static_cast<std::size_t>(received));
    header_end = buffer.find("\r\n\r\n");
    if (header_end != std::string::npos) {
      break;
    }
  }

  if (header_end == std::string::npos) {
    return std::nullopt;
  }

  const std::string_view header_block(buffer.data(), header_end);
  const std::size_t first_crlf = header_block.find("\r\n");
  const std::string_view request_line =
      first_crlf == std::string_view::npos ? header_block : header_block.substr(0, first_crlf);

  const std::size_t sp1 = request_line.find(' ');
  if (sp1 == std::string_view::npos || sp1 == 0) {
    return std::nullopt;
  }
  const std::size_t sp2 = request_line.find(' ', sp1 + 1);
  if (sp2 == std::string_view::npos || sp2 <= sp1 + 1) {
    return std::nullopt;
  }

  ParsedHttpRequest parsed;
  parsed.method = std::string(request_line.substr(0, sp1));
  parsed.target = std::string(request_line.substr(sp1 + 1, sp2 - sp1 - 1));

  if (first_crlf != std::string_view::npos) {
    std::size_t pos = first_crlf + 2;
    while (pos < header_block.size()) {
      const std::size_t next = header_block.find("\r\n", pos);
      const std::string_view line = next == std::string_view::npos
                                        ? header_block.substr(pos)
                                        : header_block.substr(pos, next - pos);
      const std::size_t colon = line.find(':');
      if (colon != std::string_view::npos) {
        const std::string_view name = TrimAsciiWhitespace(line.substr(0, colon));
        if (EqualsIgnoreCaseAscii(name, "host")) {
          if (parsed.host_header.has_value()) {
            return std::nullopt;
          }
          parsed.host_header = std::string(TrimAsciiWhitespace(line.substr(colon + 1)));
        }
      }
      if (next == std::string_view::npos) {
        break;
      }
      pos = next + 2;
    }
  }

  return parsed;
}

} // namespace

struct LoopbackServer::SocketStorage {
  std::mutex mutex;
  NativeSocket listen_socket = kInvalidSocket;
#if !defined(_WIN32)
  int wake_read_fd = -1;
  int wake_write_fd = -1;
#endif

  ~SocketStorage() {
    CloseAll();
  }

  void CloseAll() noexcept {
    std::lock_guard lock(mutex);
    CloseNativeSocket(listen_socket);
    listen_socket = kInvalidSocket;
#if !defined(_WIN32)
    if (wake_read_fd >= 0) {
      ::close(wake_read_fd);
      wake_read_fd = -1;
    }
    if (wake_write_fd >= 0) {
      ::close(wake_write_fd);
      wake_write_fd = -1;
    }
#endif
  }
};

LoopbackServer::LoopbackServer(std::unique_ptr<SocketStorage> storage, Uri redirect_uri,
                               std::uint16_t port, std::string expected_path,
                               std::optional<std::string> expected_state,
                               std::string success_html, std::string error_html)
    : storage_(std::move(storage)),
      redirect_uri_(std::move(redirect_uri)),
      bound_port_(port),
      expected_path_(std::move(expected_path)),
      expected_state_(std::move(expected_state)),
      success_html_(std::move(success_html)),
      error_html_(std::move(error_html)) {}

LoopbackServer::~LoopbackServer() {
  Stop();
}

WebAuthResult<std::shared_ptr<LoopbackServer>> LoopbackServer::Bind(
    const LoopbackCallback& config, const InstallOptions& install_options,
    std::optional<std::string> expected_state) {
#if defined(_WIN32)
  if (!EnsureWinsockInitialized()) {
    return Failure<std::shared_ptr<LoopbackServer>>(
        WebAuthErrorCode::LoopbackBindFailed, "Failed to initialize Windows Sockets");
  }
#endif

  auto storage = std::make_unique<SocketStorage>();
#if !defined(_WIN32)
  int pipe_fds[2] = {-1, -1};
  if (::pipe(pipe_fds) != 0) {
    return Failure<std::shared_ptr<LoopbackServer>>(
        WebAuthErrorCode::LoopbackBindFailed, "Failed to create loopback wakeup pipe",
        std::to_string(errno));
  }
  ::fcntl(pipe_fds[0], F_SETFL, O_NONBLOCK);
  ::fcntl(pipe_fds[1], F_SETFL, O_NONBLOCK);
  ::fcntl(pipe_fds[0], F_SETFD, FD_CLOEXEC);
  ::fcntl(pipe_fds[1], F_SETFD, FD_CLOEXEC);
  storage->wake_read_fd = pipe_fds[0];
  storage->wake_write_fd = pipe_fds[1];
#endif

  const NativeSocket sock = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (sock == kInvalidSocket) {
    return Failure<std::shared_ptr<LoopbackServer>>(
        WebAuthErrorCode::LoopbackBindFailed, "Failed to create loopback TCP socket",
        std::to_string(LastSocketError()));
  }

#if defined(_WIN32)
  const BOOL exclusive = TRUE;
  ::setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
               reinterpret_cast<const char*>(&exclusive), sizeof(exclusive));
#else
  ::fcntl(sock, F_SETFD, FD_CLOEXEC);
  if (config.port != 0) {
    const int reuse = 1;
    ::setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
  }
#endif

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(config.port);

  if (::bind(sock, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) != 0) {
    const int err = LastSocketError();
    CloseNativeSocket(sock);
    return Failure<std::shared_ptr<LoopbackServer>>(
        WebAuthErrorCode::LoopbackBindFailed,
        "Failed to bind local 127.0.0.1 loopback callback port", std::to_string(err));
  }

  if (::listen(sock, 8) != 0) {
    const int err = LastSocketError();
    CloseNativeSocket(sock);
    return Failure<std::shared_ptr<LoopbackServer>>(
        WebAuthErrorCode::LoopbackBindFailed,
        "Failed to listen on local 127.0.0.1 loopback callback socket", std::to_string(err));
  }

  sockaddr_in bound{};
#if defined(_WIN32)
  int bound_len = sizeof(bound);
#else
  socklen_t bound_len = sizeof(bound);
#endif
  if (::getsockname(sock, reinterpret_cast<sockaddr*>(&bound), &bound_len) != 0) {
    const int err = LastSocketError();
    CloseNativeSocket(sock);
    return Failure<std::shared_ptr<LoopbackServer>>(
        WebAuthErrorCode::LoopbackBindFailed,
        "Failed to query assigned local loopback callback port", std::to_string(err));
  }

  const std::uint16_t actual_port = ntohs(bound.sin_port);
  storage->listen_socket = sock;

  const std::string host = config.use_localhost_in_uri ? "localhost" : "127.0.0.1";
  const std::string uri_str = "http://" + host + ":" + std::to_string(actual_port) + config.path;
  auto redirect_uri = Uri::Parse(uri_str);
  if (!redirect_uri) {
    return Failure<std::shared_ptr<LoopbackServer>>(
        WebAuthErrorCode::InvalidArgument, "Failed to build valid loopback redirect URI");
  }

  std::string success_html = config.success_html
                                 ? *config.success_html
                                 : (install_options.default_loopback_success_html
                                        ? *install_options.default_loopback_success_html
                                        : DefaultLoopbackSuccessHtml());
  std::string error_html = config.error_html
                               ? *config.error_html
                               : (install_options.default_loopback_error_html
                                      ? *install_options.default_loopback_error_html
                                      : DefaultLoopbackErrorHtml());

  auto server = std::shared_ptr<LoopbackServer>(new LoopbackServer(
      std::move(storage), std::move(*redirect_uri), actual_port, config.path,
      std::move(expected_state), std::move(success_html), std::move(error_html)));
  return WebAuthResult<std::shared_ptr<LoopbackServer>>::Success(std::move(server));
}

void LoopbackServer::StartListening(CallbackHandler on_callback, ErrorHandler on_error) {
  if (started_.exchange(true)) {
    return;
  }
  worker_ = std::thread([this, on_callback = std::move(on_callback),
                         on_error = std::move(on_error)]() mutable {
    WorkerLoop(std::move(on_callback), std::move(on_error));
  });
}

void LoopbackServer::WakeListener() noexcept {
  if (!storage_) return;
  std::lock_guard lock(storage_->mutex);
#if defined(_WIN32)
  if (storage_->listen_socket != kInvalidSocket) {
    CloseNativeSocket(storage_->listen_socket);
    storage_->listen_socket = kInvalidSocket;
  }
#else
  if (storage_->wake_write_fd >= 0) {
    const char byte = 1;
    const ssize_t ignored = ::write(storage_->wake_write_fd, &byte, 1);
    if (ignored < 0) {
    }
  }
#endif
}

void LoopbackServer::Stop() noexcept {
  stop_requested_.store(true, std::memory_order_release);
  WakeListener();
  if (worker_.joinable()) {
    if (worker_.get_id() == std::this_thread::get_id()) {
      worker_.detach();
    } else {
      worker_.join();
    }
  }
  if (storage_) {
    storage_->CloseAll();
  }
}

void LoopbackServer::WorkerLoop(CallbackHandler on_callback, ErrorHandler on_error) {
  while (!stop_requested_.load(std::memory_order_acquire)) {
    NativeSocket listen_sock = kInvalidSocket;
#if !defined(_WIN32)
    int wake_fd = -1;
#endif
    {
      std::lock_guard lock(storage_->mutex);
      listen_sock = storage_->listen_socket;
#if !defined(_WIN32)
      wake_fd = storage_->wake_read_fd;
#endif
    }
    if (listen_sock == kInvalidSocket) {
      break;
    }

#if defined(_WIN32)
    sockaddr_in peer{};
    int peer_len = sizeof(peer);
    const NativeSocket client =
        ::accept(listen_sock, reinterpret_cast<sockaddr*>(&peer), &peer_len);
    if (client == kInvalidSocket) {
      if (stop_requested_.load(std::memory_order_acquire)) {
        break;
      }
      const int err = LastSocketError();
      if (err == WSAEINTR) {
        continue;
      }
      if (on_error) {
        on_error(WebAuthError{WebAuthErrorCode::PlatformFailure,
                              "Loopback listener accept() failed", std::to_string(err)});
      }
      break;
    }
#else
    pollfd fds[2]{};
    fds[0].fd = listen_sock;
    fds[0].events = POLLIN;
    fds[1].fd = wake_fd;
    fds[1].events = POLLIN;

    const int ready = ::poll(fds, 2, -1);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      if (!stop_requested_.load(std::memory_order_acquire) && on_error) {
        on_error(WebAuthError{WebAuthErrorCode::PlatformFailure,
                              "Loopback listener poll() failed", std::to_string(errno)});
      }
      break;
    }
    if (stop_requested_.load(std::memory_order_acquire) || (fds[1].revents & POLLIN) != 0) {
      break;
    }
    if ((fds[0].revents & POLLIN) == 0) {
      continue;
    }

    sockaddr_in peer{};
    socklen_t peer_len = sizeof(peer);
    const NativeSocket client =
        ::accept(listen_sock, reinterpret_cast<sockaddr*>(&peer), &peer_len);
    if (client == kInvalidSocket) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        continue;
      }
      if (!stop_requested_.load(std::memory_order_acquire) && on_error) {
        on_error(WebAuthError{WebAuthErrorCode::PlatformFailure,
                              "Loopback listener accept() failed", std::to_string(errno)});
      }
      break;
    }
#endif

    SetClientSocketTimeouts(client);

    auto request = ReadAndParseHttpRequest(client);
    if (!request) {
      WriteHttpResponse(client, 400, "Bad Request", "text/plain; charset=utf-8", "Bad Request");
      CloseNativeSocket(client);
      continue;
    }

    if (!request->host_header || !IsValidLoopbackHostHeader(*request->host_header, bound_port_)) {
      WriteHttpResponse(client, 400, "Bad Request", "text/plain; charset=utf-8",
                        "Invalid Host header");
      CloseNativeSocket(client);
      continue;
    }

    if (request->method != "GET") {
      WriteHttpResponse(client, 405, "Method Not Allowed", "text/plain; charset=utf-8",
                        "Method Not Allowed");
      CloseNativeSocket(client);
      continue;
    }

    if (request->target.empty() || request->target.front() != '/') {
      WriteHttpResponse(client, 400, "Bad Request", "text/plain; charset=utf-8",
                        "Invalid request target");
      CloseNativeSocket(client);
      continue;
    }

    const std::size_t qpos = request->target.find('?');
    const std::string_view req_path = qpos == std::string::npos
                                          ? std::string_view(request->target)
                                          : std::string_view(request->target).substr(0, qpos);
    if (req_path != expected_path_) {
      WriteHttpResponse(client, 404, "Not Found", "text/plain; charset=utf-8", "Not Found");
      CloseNativeSocket(client);
      continue;
    }

    const std::string base_host = redirect_uri_.Authority()
                                      ? std::string(*redirect_uri_.Authority())
                                      : ("127.0.0.1:" + std::to_string(bound_port_));
    const std::string full_url_str = "http://" + base_host + request->target;
    auto full_uri = Uri::Parse(full_url_str);
    if (!full_uri) {
      WriteHttpResponse(client, 400, "Bad Request", "text/plain; charset=utf-8",
                        "Malformed callback URL");
      CloseNativeSocket(client);
      continue;
    }

    bool show_error_page = false;
    auto parsed = ParseCallbackUrl(*full_uri);
    if (!parsed.Succeeded() || parsed->HasOAuthError()) {
      show_error_page = true;
    } else if (expected_state_ && !expected_state_->empty()) {
      if (!parsed->state || !ConstantTimeEquals(*expected_state_, *parsed->state)) {
        show_error_page = true;
      }
    }

    WriteHttpResponse(client, 200, "OK", "text/html; charset=utf-8",
                      show_error_page ? error_html_ : success_html_);
    CloseNativeSocket(client);

    storage_->CloseAll();
    if (!stop_requested_.load(std::memory_order_acquire) && on_callback) {
      on_callback(std::move(*full_uri));
    }
    break;
  }

  storage_->CloseAll();
}

} // namespace huxerui::webauth::detail

#endif
