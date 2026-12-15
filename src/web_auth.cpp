#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#include "web_auth_internal.h"
#include "web_auth_loopback.h"

#include <atomic>
#include <chrono>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace huxerui::webauth {
namespace detail {
namespace {

std::mutex g_test_hooks_mutex;
BackendFactory g_backend_factory;
DesktopBrowserLauncher g_desktop_browser_launcher;
DesktopWindowActivator g_desktop_window_activator;

WebAuthResult<void> ValidateInstallOptions(const InstallOptions& options) {
  if (options.default_loopback_success_html) {
    if (!IsValidUtf8(*options.default_loopback_success_html) ||
        options.default_loopback_success_html->find('\0') != std::string::npos) {
      return Failure<void>(WebAuthErrorCode::InvalidArgument,
                           "default_loopback_success_html must be valid UTF-8 without NUL bytes");
    }
  }
  if (options.default_loopback_error_html) {
    if (!IsValidUtf8(*options.default_loopback_error_html) ||
        options.default_loopback_error_html->find('\0') != std::string::npos) {
      return Failure<void>(WebAuthErrorCode::InvalidArgument,
                           "default_loopback_error_html must be valid UTF-8 without NUL bytes");
    }
  }
  return WebAuthResult<void>::Success();
}

WebAuthResult<void> ValidateRequestStaticFields(const AuthRequest& request) {
  if (request.timeout && request.timeout->count() <= 0) {
    return Failure<void>(WebAuthErrorCode::InvalidArgument,
                         "AuthRequest::timeout must be positive when specified");
  }
  if (request.expected_state) {
    if (request.expected_state->empty() || !IsValidUtf8(*request.expected_state) ||
        ContainsNulOrControl(*request.expected_state)) {
      return Failure<void>(
          WebAuthErrorCode::InvalidArgument,
          "AuthRequest::expected_state must be non-empty valid UTF-8 without control characters");
    }
  }

  if (const auto* static_url = std::get_if<Uri>(&request.authorization_url)) {
    if (!IsValidHttpsAuthorizationUri(*static_url)) {
      return Failure<void>(
          WebAuthErrorCode::InvalidArgument,
          "AuthRequest::authorization_url must be an absolute https:// URI with a non-empty host");
    }
  } else {
    const auto* factory =
        std::get_if<std::function<Uri(const Uri&)>>(&request.authorization_url);
    if (!factory || !(*factory)) {
      return Failure<void>(WebAuthErrorCode::InvalidArgument,
                           "AuthRequest::authorization_url factory must not be empty");
    }
  }

  if (const auto* custom = std::get_if<CustomSchemeCallback>(&request.callback)) {
    if (!IsValidCustomScheme(custom->scheme)) {
      return Failure<void>(
          WebAuthErrorCode::InvalidArgument,
          "CustomSchemeCallback::scheme must be a valid non-web RFC 3986 scheme");
    }
    if (custom->expected_host &&
        (!IsValidUtf8(*custom->expected_host) || ContainsNulOrControl(*custom->expected_host))) {
      return Failure<void>(WebAuthErrorCode::InvalidArgument,
                           "CustomSchemeCallback::expected_host is invalid");
    }
    if (custom->expected_path &&
        (!IsValidUtf8(*custom->expected_path) || ContainsNulOrControl(*custom->expected_path))) {
      return Failure<void>(WebAuthErrorCode::InvalidArgument,
                           "CustomSchemeCallback::expected_path is invalid");
    }
  } else if (const auto* https = std::get_if<HttpsCallback>(&request.callback)) {
    if (!IsValidHttpsCallbackUri(https->redirect_uri)) {
      return Failure<void>(
          WebAuthErrorCode::InvalidArgument,
          "HttpsCallback::redirect_uri must be an absolute https:// URI with a non-empty host");
    }
  } else if (const auto* loopback = std::get_if<LoopbackCallback>(&request.callback)) {
    if (!IsValidLoopbackPath(loopback->path)) {
      return Failure<void>(
          WebAuthErrorCode::InvalidArgument,
          "LoopbackCallback::path must start with '/' and contain no whitespace, '?', or '#'");
    }
    if (loopback->success_html &&
        (!IsValidUtf8(*loopback->success_html) ||
         loopback->success_html->find('\0') != std::string::npos)) {
      return Failure<void>(WebAuthErrorCode::InvalidArgument,
                           "LoopbackCallback::success_html must be valid UTF-8 without NUL bytes");
    }
    if (loopback->error_html &&
        (!IsValidUtf8(*loopback->error_html) ||
         loopback->error_html->find('\0') != std::string::npos)) {
      return Failure<void>(WebAuthErrorCode::InvalidArgument,
                           "LoopbackCallback::error_html must be valid UTF-8 without NUL bytes");
    }
  }

  if (request.web.popup_width <= 0 || request.web.popup_height <= 0) {
    return Failure<void>(WebAuthErrorCode::InvalidArgument,
                         "WebAuthWebOptions popup dimensions must be positive");
  }
  if (request.web.storage_key_prefix.empty() || !IsValidUtf8(request.web.storage_key_prefix) ||
      ContainsNulOrControl(request.web.storage_key_prefix)) {
    return Failure<void>(WebAuthErrorCode::InvalidArgument,
                         "WebAuthWebOptions::storage_key_prefix must be non-empty valid UTF-8");
  }

  return WebAuthResult<void>::Success();
}

} // namespace

Uri DefaultRedirectUriForStaticCallback(const CallbackTarget& callback) {
  if (const auto* https = std::get_if<HttpsCallback>(&callback)) {
    return https->redirect_uri;
  }
  if (const auto* custom = std::get_if<CustomSchemeCallback>(&callback)) {
    std::string uri = custom->scheme + "://";
    if (custom->expected_host && !custom->expected_host->empty()) {
      uri.append(*custom->expected_host);
    }
    if (custom->expected_path && !custom->expected_path->empty()) {
      uri.append(*custom->expected_path);
    }
    if (auto parsed = Uri::Parse(uri)) {
      return std::move(*parsed);
    }
    return Uri(custom->scheme + "://");
  }
  return Uri("http://127.0.0.1/callback");
}

WebAuthResult<Uri> ResolveAuthorizationUrl(const AuthRequest& request,
                                           const Uri& resolved_redirect_uri) {
  if (const auto* static_url = std::get_if<Uri>(&request.authorization_url)) {
    return WebAuthResult<Uri>::Success(*static_url);
  }
  const auto& factory = std::get<std::function<Uri(const Uri&)>>(request.authorization_url);
  try {
    Uri built = factory(resolved_redirect_uri);
    if (!IsValidHttpsAuthorizationUri(built)) {
      return Failure<Uri>(
          WebAuthErrorCode::InvalidArgument,
          "AuthRequest::authorization_url factory returned a non-https or malformed URI");
    }
    return WebAuthResult<Uri>::Success(std::move(built));
  } catch (const std::exception& ex) {
    return Failure<Uri>(WebAuthErrorCode::InvalidArgument,
                        std::string("authorization_url factory threw: ") + ex.what());
  }
}

void SetBackendFactoryForTesting(BackendFactory factory) {
  std::lock_guard lock(g_test_hooks_mutex);
  g_backend_factory = std::move(factory);
}

void SetDesktopBrowserLauncherForTesting(DesktopBrowserLauncher launcher) {
  std::lock_guard lock(g_test_hooks_mutex);
  g_desktop_browser_launcher = std::move(launcher);
}

void SetDesktopWindowActivatorForTesting(DesktopWindowActivator activator) {
  std::lock_guard lock(g_test_hooks_mutex);
  g_desktop_window_activator = std::move(activator);
}

class Service final : public std::enable_shared_from_this<Service> {
public:
  Service(std::shared_ptr<Backend> backend, InstallOptions options)
      : backend_(std::move(backend)), options_(std::move(options)) {}

  ~Service() {
    Shutdown();
  }

  void Shutdown() noexcept {
    closed_.store(true, std::memory_order_release);
    std::function<void()> cancel_hook;
    {
      std::lock_guard lock(mutex_);
      cancel_hook = std::move(active_cancel_hook_);
      active_url_waiter_ = {};
      active_timeout_hook_ = {};
      active_ = false;
    }
    if (cancel_hook) {
      cancel_hook();
    }
  }

  Task<WebAuthResult<WebAuthCapabilities>> QueryCapabilitiesAsync() const {
    if (closed_.load(std::memory_order_acquire)) {
      co_return Failure<WebAuthCapabilities>(WebAuthErrorCode::Closed,
                                             "WebAuthService is closed");
    }
    co_return co_await backend_->QueryCapabilitiesAsync();
  }

  Task<WebAuthResult<AuthOutcome>> AuthenticateAsync(WindowHandle owner, AuthRequest request) {
    if (closed_.load(std::memory_order_acquire)) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::Closed, "WebAuthService is closed");
    }
    if (!owner.IsOpen()) {
      co_return Failure<AuthOutcome>(WebAuthErrorCode::Closed,
                                     "The originating WindowHandle is closed");
    }

    auto validation = ValidateRequestStaticFields(request);
    if (!validation.Succeeded()) {
      co_return WebAuthResult<AuthOutcome>::Failure(std::move(validation).Error());
    }

    {
      std::lock_guard lock(mutex_);
      if (closed_.load(std::memory_order_acquire)) {
        co_return Failure<AuthOutcome>(WebAuthErrorCode::Closed, "WebAuthService is closed");
      }
      if (active_) {
        co_return Failure<AuthOutcome>(
            WebAuthErrorCode::Busy, "Another browser authentication session is already in progress");
      }
      active_ = true;
    }

    struct SessionSlotGuard {
      std::shared_ptr<Service> service;
      TaskHandle timeout_handle;
      ~SessionSlotGuard() {
        timeout_handle.Cancel();
        std::lock_guard lock(service->mutex_);
        service->active_ = false;
        service->active_url_waiter_ = {};
        service->active_cancel_hook_ = {};
        service->active_timeout_hook_ = {};
      }
    };

    SessionSlotGuard guard{shared_from_this(), {}};

    auto self = shared_from_this();
    ActiveSessionContext ctx{
        .request = std::move(request),
        .install_options = options_,
        .register_url_waiter =
            [self](std::function<void(const Uri&)> waiter) {
              std::lock_guard lock(self->mutex_);
              self->active_url_waiter_ = std::move(waiter);
            },
        .unregister_url_waiter =
            [self]() {
              std::lock_guard lock(self->mutex_);
              self->active_url_waiter_ = {};
            },
        .register_cancel_hook =
            [self](std::function<void()> hook) {
              std::lock_guard lock(self->mutex_);
              self->active_cancel_hook_ = std::move(hook);
            },
    };

    if (ctx.request.timeout) {
      const auto deadline = *ctx.request.timeout;
      try {
        auto app_tasks = UseApplicationTaskScope();
        guard.timeout_handle = app_tasks.Launch([self, deadline]() -> Task<void> {
          co_await Delay(deadline);
          std::function<void()> timeout_hook;
          {
            std::lock_guard lock(self->mutex_);
            timeout_hook = self->active_timeout_hook_;
          }
          if (timeout_hook) {
            timeout_hook();
          } else {
            self->TriggerTimeoutFallback();
          }
        });
      } catch (...) {
      }
    }

    auto outcome = co_await RunWithTimeoutBridge(owner, std::move(ctx));
    co_return outcome;
  }

  bool CancelActiveSession() noexcept {
    std::function<void()> cancel_hook;
    {
      std::lock_guard lock(mutex_);
      if (!active_) {
        return false;
      }
      cancel_hook = std::move(active_cancel_hook_);
    }
    if (cancel_hook) {
      cancel_hook();
      return true;
    }
    return false;
  }

  bool HandleCallbackUrl(const Uri& url) {
    if (closed_.load(std::memory_order_acquire)) {
      return false;
    }
    std::function<void(const Uri&)> waiter;
    {
      std::lock_guard lock(mutex_);
      waiter = active_url_waiter_;
    }
    if (!waiter) {
      return false;
    }
    bool consumed = false;
    {
      std::lock_guard lock(mutex_);
      if (active_url_matcher_ && !active_url_matcher_(url)) {
        return false;
      }
    }
    waiter(url);
    consumed = true;
    return consumed;
  }

  void SetActiveUrlMatcher(std::function<bool(const Uri&)> matcher) {
    std::lock_guard lock(mutex_);
    active_url_matcher_ = std::move(matcher);
  }

  std::optional<WebAuthResult<AuthOutcome>> ConsumeWebRedirectCallback(
      std::string_view storage_key_prefix) const {
    if (closed_.load(std::memory_order_acquire)) {
      return std::nullopt;
    }
    if (storage_key_prefix.empty() || !IsValidUtf8(storage_key_prefix) ||
        ContainsNulOrControl(storage_key_prefix)) {
      return Failure<AuthOutcome>(
          WebAuthErrorCode::InvalidArgument,
          "storage_key_prefix must be non-empty valid UTF-8 without control characters");
    }
    return backend_->ConsumeWebRedirectCallback(storage_key_prefix);
  }

private:
  void TriggerTimeoutFallback() noexcept {
    std::function<void()> cancel_hook;
    {
      std::lock_guard lock(mutex_);
      cancel_hook = std::move(active_cancel_hook_);
    }
    if (cancel_hook) {
      cancel_hook();
    }
  }

  Task<WebAuthResult<AuthOutcome>> RunWithTimeoutBridge(WindowHandle owner,
                                                        ActiveSessionContext ctx) {
    auto self = shared_from_this();
    auto timed_out = std::make_shared<std::atomic<bool>>(false);
    auto user_canceled = std::make_shared<std::atomic<bool>>(false);

    auto inner_cancel = std::make_shared<std::function<void()>>();
    auto original_register_cancel = ctx.register_cancel_hook;
    ctx.register_cancel_hook = [self, inner_cancel, timed_out, user_canceled,
                                original_register_cancel](std::function<void()> hook) {
      {
        std::lock_guard lock(self->mutex_);
        *inner_cancel = hook;
        self->active_cancel_hook_ = [inner_cancel, user_canceled]() {
          user_canceled->store(true, std::memory_order_release);
          if (*inner_cancel) {
            (*inner_cancel)();
          }
        };
        self->active_timeout_hook_ = [inner_cancel, timed_out]() {
          timed_out->store(true, std::memory_order_release);
          if (*inner_cancel) {
            (*inner_cancel)();
          }
        };
      }
      if (original_register_cancel && !hook) {
        original_register_cancel({});
      }
    };

    const CallbackTarget target_copy = ctx.request.callback;
    const Uri fallback_redirect = DefaultRedirectUriForStaticCallback(target_copy);
    SetActiveUrlMatcher([target_copy, fallback_redirect](const Uri& url) {
      return MatchesCallbackTarget(url, target_copy, fallback_redirect);
    });

    struct MatcherResetGuard {
      std::shared_ptr<Service> service;
      ~MatcherResetGuard() {
        service->SetActiveUrlMatcher({});
      }
    } matcher_guard{self};

    auto result = co_await backend_->AuthenticateAsync(owner, std::move(ctx));
    if (timed_out->load(std::memory_order_acquire) && !result.Succeeded() &&
        result.Error().code == WebAuthErrorCode::UserCanceled) {
      co_return Failure<AuthOutcome>(
          WebAuthErrorCode::Timeout,
          "Authentication session timed out waiting for browser callback");
    }
    co_return result;
  }

  std::shared_ptr<Backend> backend_;
  InstallOptions options_;
  std::atomic<bool> closed_{false};
  std::mutex mutex_;
  bool active_ = false;
  std::function<void(const Uri&)> active_url_waiter_;
  std::function<bool(const Uri&)> active_url_matcher_;
  std::function<void()> active_cancel_hook_;
  std::function<void()> active_timeout_hook_;
};

Task<WebAuthResult<AuthOutcome>> RunDesktopBrowserAuthAsync(
    WindowHandle owner, ActiveSessionContext session, DesktopBrowserLauncher default_launcher,
    DesktopWindowActivator default_activator) {
  if (session.request.ephemeral_session == EphemeralSessionPolicy::RequireEphemeral) {
    co_return Failure<AuthOutcome>(
        WebAuthErrorCode::Unsupported,
        "External desktop browsers do not support enforcing an ephemeral authentication session");
  }

  DesktopBrowserLauncher launcher = std::move(default_launcher);
  DesktopWindowActivator activator = std::move(default_activator);
  {
    std::lock_guard lock(g_test_hooks_mutex);
    if (g_desktop_browser_launcher) {
      launcher = g_desktop_browser_launcher;
    }
    if (g_desktop_window_activator) {
      activator = g_desktop_window_activator;
    }
  }

#if defined(_WIN32) || (defined(__APPLE__) && !TARGET_OS_IPHONE) || \
    (defined(__linux__) && !defined(__ANDROID__))
  if (const auto* loopback = std::get_if<LoopbackCallback>(&session.request.callback)) {
    auto server_result = LoopbackServer::Bind(*loopback, session.install_options,
                                              session.request.expected_state);
    if (!server_result.Succeeded()) {
      co_return WebAuthResult<AuthOutcome>::Failure(std::move(server_result).Error());
    }
    auto server = std::move(server_result).Value();
    const Uri resolved_redirect = server->RedirectUri();

    auto auth_url_result = ResolveAuthorizationUrl(session.request, resolved_redirect);
    if (!auth_url_result.Succeeded()) {
      server->Stop();
      co_return WebAuthResult<AuthOutcome>::Failure(std::move(auth_url_result).Error());
    }
    const Uri auth_url = std::move(auth_url_result).Value();
    const auto expected_state = session.request.expected_state;
    const bool should_activate = loopback->activate_owner_window;

    auto result = co_await AwaitCallback<WebAuthResult<AuthOutcome>>(
        [server, auth_url, resolved_redirect, expected_state, launcher = std::move(launcher),
         register_cancel = session.register_cancel_hook](
            CallbackCompletion<WebAuthResult<AuthOutcome>> completion) -> std::function<void()> {
          auto settled = std::make_shared<std::atomic<bool>>(false);

          server->StartListening(
              [settled, completion, resolved_redirect, expected_state](Uri callback_url) {
                if (settled->exchange(true)) return;
                auto outcome = ValidateAndBuildOutcome(WebAuthBackendKind::DesktopBrowser,
                                                       resolved_redirect, callback_url,
                                                       expected_state);
                completion.Complete(std::move(outcome));
              },
              [settled, completion](WebAuthError error) {
                if (settled->exchange(true)) return;
                completion.Complete(WebAuthResult<AuthOutcome>::Failure(std::move(error)));
              });

          if (register_cancel) {
            register_cancel([settled, server, completion]() {
              if (settled->exchange(true)) return;
              server->Stop();
              completion.Complete(Failure<AuthOutcome>(
                  WebAuthErrorCode::UserCanceled, "Authentication session was canceled"));
            });
          }

          auto launched = launcher ? launcher(auth_url)
                                   : Failure<void>(WebAuthErrorCode::BrowserUnavailable,
                                                   "No desktop browser launcher configured");
          if (!launched.Succeeded()) {
            if (!settled->exchange(true)) {
              server->Stop();
              completion.Complete(WebAuthResult<AuthOutcome>::Failure(std::move(launched).Error()));
            }
            return {};
          }

          return [settled, server]() {
            settled->store(true, std::memory_order_release);
            server->Stop();
          };
        });

    server->Stop();
    if (should_activate && activator && owner.IsOpen() && result.Succeeded()) {
      activator(owner);
    }
    co_return result;
  }
#endif

  if (std::holds_alternative<CustomSchemeCallback>(session.request.callback)) {
    const Uri resolved_redirect = DefaultRedirectUriForStaticCallback(session.request.callback);
    auto auth_url_result = ResolveAuthorizationUrl(session.request, resolved_redirect);
    if (!auth_url_result.Succeeded()) {
      co_return WebAuthResult<AuthOutcome>::Failure(std::move(auth_url_result).Error());
    }
    const Uri auth_url = std::move(auth_url_result).Value();
    const auto expected_state = session.request.expected_state;

    co_return co_await AwaitCallback<WebAuthResult<AuthOutcome>>(
        [auth_url, resolved_redirect, expected_state, launcher = std::move(launcher),
         register_waiter = session.register_url_waiter,
         unregister_waiter = session.unregister_url_waiter,
         register_cancel = session.register_cancel_hook](
            CallbackCompletion<WebAuthResult<AuthOutcome>> completion) -> std::function<void()> {
          auto settled = std::make_shared<std::atomic<bool>>(false);

          if (register_waiter) {
            register_waiter([settled, unregister_waiter, completion, resolved_redirect,
                             expected_state](const Uri& callback_url) {
              if (settled->exchange(true)) return;
              if (unregister_waiter) unregister_waiter();
              completion.Complete(ValidateAndBuildOutcome(WebAuthBackendKind::DesktopBrowser,
                                                          resolved_redirect, callback_url,
                                                          expected_state));
            });
          }

          if (register_cancel) {
            register_cancel([settled, unregister_waiter, completion]() {
              if (settled->exchange(true)) return;
              if (unregister_waiter) unregister_waiter();
              completion.Complete(Failure<AuthOutcome>(
                  WebAuthErrorCode::UserCanceled, "Authentication session was canceled"));
            });
          }

          auto launched = launcher ? launcher(auth_url)
                                   : Failure<void>(WebAuthErrorCode::BrowserUnavailable,
                                                   "No desktop browser launcher configured");
          if (!launched.Succeeded()) {
            if (!settled->exchange(true)) {
              if (unregister_waiter) unregister_waiter();
              completion.Complete(WebAuthResult<AuthOutcome>::Failure(std::move(launched).Error()));
            }
            return {};
          }

          return [settled, unregister_waiter]() {
            settled->store(true, std::memory_order_release);
            if (unregister_waiter) unregister_waiter();
          };
        });
  }

  co_return Failure<AuthOutcome>(
      WebAuthErrorCode::Unsupported,
      "External desktop browser backend supports LoopbackCallback and CustomSchemeCallback only");
}

} // namespace detail

WebAuthService::WebAuthService(std::weak_ptr<detail::Service> service) noexcept
    : service_(std::move(service)) {}

Task<WebAuthResult<WebAuthCapabilities>> WebAuthService::QueryCapabilitiesAsync() const {
  auto service = service_.lock();
  if (!service) {
    co_return detail::Failure<WebAuthCapabilities>(WebAuthErrorCode::Closed,
                                                   "WebAuthService is closed");
  }
  co_return co_await service->QueryCapabilitiesAsync();
}

Task<WebAuthResult<AuthOutcome>> WebAuthService::AuthenticateAsync(WindowHandle owner,
                                                                   AuthRequest request) const {
  auto service = service_.lock();
  if (!service) {
    co_return detail::Failure<AuthOutcome>(WebAuthErrorCode::Closed, "WebAuthService is closed");
  }
  co_return co_await service->AuthenticateAsync(std::move(owner), std::move(request));
}

bool WebAuthService::CancelActiveSession() const noexcept {
  auto service = service_.lock();
  if (!service) {
    return false;
  }
  return service->CancelActiveSession();
}

bool WebAuthService::HandleCallbackUrl(const Uri& url) const {
  auto service = service_.lock();
  if (!service) {
    return false;
  }
  return service->HandleCallbackUrl(url);
}

std::optional<WebAuthResult<AuthOutcome>> WebAuthService::ConsumeWebRedirectCallback(
    std::string_view storage_key_prefix) const {
  auto service = service_.lock();
  if (!service) {
    return std::nullopt;
  }
  return service->ConsumeWebRedirectCallback(storage_key_prefix);
}

void Install(ApplicationContext& context) {
  InstallWithOptions(context, InstallOptions{});
}

void InstallWithOptions(ApplicationContext& context, InstallOptions options) {
  auto validated = detail::ValidateInstallOptions(options);
  if (!validated.Succeeded()) {
    throw std::invalid_argument(validated.Error().message);
  }

  std::shared_ptr<detail::Backend> backend;
  {
    std::lock_guard lock(detail::g_test_hooks_mutex);
    if (detail::g_backend_factory) {
      backend = detail::g_backend_factory();
    }
  }
  if (!backend) {
    backend = detail::CreateBackend();
  }
  backend->Register(context);

  auto service_impl = std::make_shared<detail::Service>(std::move(backend), std::move(options));
  auto handle = std::shared_ptr<WebAuthService>(new WebAuthService(service_impl));
  context.Provide(std::move(service_impl));
  context.Provide(std::move(handle));
}

ApplicationHook MakeInstallHook(InstallOptions options) {
  auto validated = detail::ValidateInstallOptions(options);
  if (!validated.Succeeded()) {
    throw std::invalid_argument(validated.Error().message);
  }
  return [options = std::move(options)](ApplicationContext& context) {
    InstallWithOptions(context, options);
  };
}

WebAuthService UseWebAuth() {
  return *UseService<WebAuthService>();
}

} // namespace huxerui::webauth
