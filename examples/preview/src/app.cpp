#include <huxerui/huxerui.h>
#include <huxerui/http.h>
#include <huxerui/webauth.h>

#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace huxerui;
using namespace huxerui::webauth;

namespace {

enum class BannerTone {
  Neutral,
  Active,
  Success,
  Warning,
  Danger,
};

std::string BackendLabel(WebAuthBackendKind kind) {
  switch (kind) {
    case WebAuthBackendKind::AppleAuthSession:
      return "ASWebAuthenticationSession";
    case WebAuthBackendKind::AndroidCustomTabs:
      return "Android Custom Tabs";
    case WebAuthBackendKind::DesktopBrowser:
      return "Desktop Default Browser";
    case WebAuthBackendKind::WebBrowser:
      return "Web Browser";
    case WebAuthBackendKind::Unsupported:
      return "Unsupported";
  }
  return "Unknown";
}

std::string ErrorCodeLabel(WebAuthErrorCode code) {
  switch (code) {
    case WebAuthErrorCode::InvalidArgument:
      return "InvalidArgument";
    case WebAuthErrorCode::Unsupported:
      return "Unsupported";
    case WebAuthErrorCode::NotConfigured:
      return "NotConfigured";
    case WebAuthErrorCode::Busy:
      return "Busy";
    case WebAuthErrorCode::Closed:
      return "Closed";
    case WebAuthErrorCode::UserCanceled:
      return "UserCanceled";
    case WebAuthErrorCode::Timeout:
      return "Timeout";
    case WebAuthErrorCode::BrowserUnavailable:
      return "BrowserUnavailable";
    case WebAuthErrorCode::PopupBlocked:
      return "PopupBlocked";
    case WebAuthErrorCode::UserActivationRequired:
      return "UserActivationRequired";
    case WebAuthErrorCode::LoopbackBindFailed:
      return "LoopbackBindFailed";
    case WebAuthErrorCode::StateMismatch:
      return "StateMismatch";
    case WebAuthErrorCode::NetworkError:
      return "NetworkError";
    case WebAuthErrorCode::PlatformFailure:
      return "PlatformFailure";
  }
  return "Unknown";
}

EphemeralSessionPolicy EphemeralPolicyFromIndex(std::size_t index) {
  switch (index) {
    case 1:
      return EphemeralSessionPolicy::PreferEphemeral;
    case 2:
      return EphemeralSessionPolicy::RequireEphemeral;
    default:
      return EphemeralSessionPolicy::Shared;
  }
}

std::vector<std::string> SplitScopes(std::string_view input) {
  std::vector<std::string> scopes;
  std::istringstream stream{std::string(input)};
  std::string token;
  while (stream >> token) {
    scopes.push_back(std::move(token));
  }
  return scopes;
}

constexpr Color WithAlpha(Color color, float alpha) noexcept {
  color.alpha = alpha;
  return color;
}

std::string MaskSecret(std::string_view value) {
  if (value.size() <= 12) {
    return std::string(value.size(), '*');
  }
  return std::string(value.substr(0, 6)) + "......" + std::string(value.substr(value.size() - 4));
}

struct PreviewModel {
  State<bool> capabilities_loaded{false};
  State<WebAuthCapabilities> capabilities{WebAuthCapabilities{}};
  State<std::string> capability_error{std::string{}};

  State<std::size_t> preset_index{0};
  State<TextEditingValue> endpoint_input{
      TextEditingValue::FromText("https://example.com/oauth/authorize")};
  State<TextEditingValue> client_id_input{TextEditingValue::FromText("huxerui-preview-client")};
  State<TextEditingValue> scopes_input{TextEditingValue::FromText("openid profile email")};
  State<TextEditingValue> scheme_input{TextEditingValue::FromText("huxeruiwebauth")};
  State<std::size_t> callback_mode_index{0};
  State<std::size_t> ephemeral_index{0};

  State<std::string> pkce_challenge{std::string{}};
  State<std::string> pkce_verifier_masked{std::string{}};
  State<std::string> csrf_token{std::string{}};

  State<bool> signing_in{false};
  State<BannerTone> banner_tone{BannerTone::Neutral};
  State<std::string> banner_title{std::string("Ready")};
  State<std::string> banner_detail{std::string(
      "Configure an OAuth endpoint or run the built-in loopback demo, then use the simulator below "
      "to complete the callback without an external IdP.")};

  State<std::string> active_redirect_uri{std::string{}};
  State<std::string> active_state{std::string{}};
  State<bool> active_is_loopback{false};

  State<std::string> last_backend{std::string("-")};
  State<std::string> last_redirect_uri{std::string("-")};
  State<std::string> last_code{std::string("-")};
  State<std::string> last_oauth_error{std::string("-")};

  HttpClient http_client;

  void RegenerateCredentials() {
    auto pkce = PkcePair::Generate();
    auto state_res = GenerateState();
    if (pkce.Succeeded()) {
      pkce_challenge = std::string(pkce->CodeChallenge());
      pkce_verifier_masked = MaskSecret(pkce->CodeVerifier());
    }
    if (state_res.Succeeded()) {
      csrf_token = state_res.Value();
    }
  }

  void ApplyPreset(std::size_t index) {
    preset_index = index;
    if (index == 0) {
      endpoint_input = TextEditingValue::FromText("https://example.com/oauth/authorize");
      client_id_input = TextEditingValue::FromText("huxerui-preview-client");
      scopes_input = TextEditingValue::FromText("openid profile email");
    } else if (index == 1) {
      endpoint_input = TextEditingValue::FromText("https://github.com/login/oauth/authorize");
      client_id_input = TextEditingValue::FromText("YOUR_GITHUB_CLIENT_ID");
      scopes_input = TextEditingValue::FromText("read:user user:email");
    } else if (index == 2) {
      endpoint_input = TextEditingValue::FromText("https://accounts.google.com/o/oauth2/v2/auth");
      client_id_input = TextEditingValue::FromText("YOUR_GOOGLE_CLIENT_ID");
      scopes_input = TextEditingValue::FromText("openid email profile");
    }
  }
};

void InstallPreview(ApplicationContext& context) {
  auto model = std::make_shared<PreviewModel>();
  model->RegenerateCredentials();
  context.Provide(model);

  context.OnActivation([model](ApplicationActivation activation) {
    if (const auto* url_event = std::get_if<UrlActivation>(&activation)) {
      const auto auth = UseService<WebAuthService>();
      if (!auth->HandleCallbackUrl(url_event->url)) {
        model->banner_tone = BannerTone::Neutral;
        model->banner_title = "External URL Received";
        model->banner_detail = "Unmatched UrlActivation: " + url_event->url.ToString();
      }
    }
  });
}

[[huxerui::composable]]
View SectionCard(std::string title, std::string subtitle, std::vector<View> children) {
  const auto& theme = UseTheme();
  std::vector<View> items;
  items.reserve(children.size() + 3);
  items.push_back(
      Text(std::move(title), TextRole::Title)
          .Style(TextStyle{.font = Font::System(16.0F).WithWeight(FontWeight::SemiBold)})
          .With(Foreground(theme.colors.on_surface)));
  if (!subtitle.empty()) {
    items.push_back(Text(std::move(subtitle), TextRole::Label)
                        .With(FontSize(12.5F), Foreground(theme.colors.on_surface_variant)));
  }
  items.push_back(Divider());
  for (auto& child : children) {
    items.push_back(std::move(child));
  }

  return Column(std::move(items))
      .With(
          CrossAlign(CrossAxisAlignment::Stretch),
          Spacing(10.0F),
          Padding(16.0F),
          Background(theme.colors.surface),
          Border{.color = WithAlpha(theme.colors.outline, 0.22F), .width = 1.0F},
          CornerRadius(14.0F));
}

[[huxerui::composable]]
View CapabilityPill(std::string label, bool supported) {
  const auto& theme = UseTheme();
  const Color bg = supported ? Color::Rgb(22, 163, 74, 0.14F) : theme.colors.surface_container_highest;
  const Color fg = supported ? Color::Rgb(21, 128, 61) : theme.colors.on_surface_variant;
  const Color border =
      supported ? Color::Rgb(22, 163, 74, 0.35F) : WithAlpha(theme.colors.outline, 0.18F);

  return Text((supported ? "ON  " : "OFF ") + std::move(label), TextRole::Label)
      .With(
          FontSize(11.5F),
          Foreground(fg),
          Padding(EdgeInsets::Symmetric(10.0F, 5.0F)),
          Background(bg),
          Border{.color = border, .width = 1.0F},
          CornerRadius(999.0F));
}

[[huxerui::composable]]
View KeyValueRow(std::string key, std::string value, bool compact) {
  const auto& theme = UseTheme();
  if (compact) {
    return Column {
        Text(std::move(key), TextRole::Label)
            .With(FontSize(11.5F), Foreground(theme.colors.on_surface_variant)),
        Text(std::move(value), TextRole::Body)
            .With(FontSize(13.0F), Foreground(theme.colors.on_surface)),
    }
        .With(CrossAlign(CrossAxisAlignment::Stretch), Spacing(2.0F));
  }
  return Row {
      Text(std::move(key), TextRole::Label)
          .With(
              FontSize(12.5F),
              Foreground(theme.colors.on_surface_variant),
              Frame{.min_width = 132.0F}),
      Text(std::move(value), TextRole::Body)
          .With(FontSize(13.0F), Foreground(theme.colors.on_surface), Grow(1.0F)),
  }
      .With(CrossAlign(CrossAxisAlignment::Start), Spacing(8.0F));
}

[[huxerui::composable]]
View StatusBanner(const std::shared_ptr<PreviewModel>& model) {
  const auto& theme = UseTheme();
  const BannerTone tone = model->banner_tone.Get();

  Color bg = theme.colors.surface_container_highest;
  Color accent = theme.colors.on_surface;
  Color border = WithAlpha(theme.colors.outline, 0.25F);

  switch (tone) {
    case BannerTone::Active:
      bg = theme.colors.primary_container;
      accent = theme.colors.on_primary_container;
      border = WithAlpha(theme.colors.primary, 0.35F);
      break;
    case BannerTone::Success:
      bg = Color::Rgb(22, 163, 74, 0.14F);
      accent = Color::Rgb(21, 128, 61);
      border = Color::Rgb(22, 163, 74, 0.35F);
      break;
    case BannerTone::Warning:
      bg = Color::Rgb(217, 119, 6, 0.14F);
      accent = Color::Rgb(180, 83, 9);
      border = Color::Rgb(217, 119, 6, 0.35F);
      break;
    case BannerTone::Danger:
      bg = Color::Rgb(220, 38, 38, 0.12F);
      accent = theme.colors.error;
      border = WithAlpha(theme.colors.error, 0.35F);
      break;
    case BannerTone::Neutral:
      break;
  }

  return Column {
      Text(model->banner_title, TextRole::Title)
          .Style(TextStyle{.font = Font::System(14.5F).WithWeight(FontWeight::SemiBold)})
          .With(Foreground(accent)),
      Text(model->banner_detail, TextRole::Body)
          .With(FontSize(12.5F), Foreground(theme.colors.on_surface)),
  }
      .With(
          CrossAlign(CrossAxisAlignment::Stretch),
          Spacing(4.0F),
          Padding(14.0F),
          Background(bg),
          Border{.color = border, .width = 1.0F},
          CornerRadius(12.0F));
}

void TriggerSimulatedCallback(const std::shared_ptr<PreviewModel>& model, WebAuthService auth,
                              TaskScope tasks, std::string query_suffix) {
  const std::string base_uri = model->active_redirect_uri.Get();
  if (base_uri.empty()) {
    return;
  }
  const std::string target_url = base_uri + "?" + query_suffix;

  if (!model->active_is_loopback.Get()) {
    if (auto parsed = Uri::Parse(target_url)) {
      auth.HandleCallbackUrl(*parsed);
    }
    return;
  }

  tasks.Launch([model, target_url]() -> Task<void> {
    auto response = co_await model->http_client.SendAsync(HttpRequest{
        .url = target_url,
        .method = HttpMethod::Get,
        .timeout = std::chrono::seconds(5),
    });
    if (!response.Succeeded()) {
      model->banner_tone = BannerTone::Danger;
      model->banner_title = "Simulator Request Failed";
      model->banner_detail = response.Error().message;
    }
  });
}

[[huxerui::composable]]
View ConfigCard(const std::shared_ptr<PreviewModel>& model, WebAuthService auth,
                WindowHandle window, TaskScope tasks, bool compact) {
  const auto& theme = UseTheme();
  const auto caps = model->capabilities.Get();
  const bool signing_in = model->signing_in.Get();
  const bool show_mode_picker = caps.supports_loopback && caps.supports_custom_scheme;
  const std::size_t current_mode = model->callback_mode_index.Get();
  const bool using_custom_scheme =
      (!caps.supports_loopback && caps.supports_custom_scheme) ||
      (show_mode_picker && current_mode == 1);

  std::vector<View> items;

  items.push_back(
      Column {
          Text("Provider Presets", TextRole::Label)
              .With(FontSize(12.0F), Foreground(theme.colors.on_surface_variant)),
          Flow {
              Chip("Demo (Loopback)", model->preset_index.Get() == 0)
                  .OnChanged([model](bool selected) {
                    if (selected) model->ApplyPreset(0);
                  }),
              Chip("GitHub OAuth", model->preset_index.Get() == 1)
                  .OnChanged([model](bool selected) {
                    if (selected) model->ApplyPreset(1);
                  }),
              Chip("Google OIDC", model->preset_index.Get() == 2)
                  .OnChanged([model](bool selected) {
                    if (selected) model->ApplyPreset(2);
                  }),
          }
              .With(Spacing(8.0F)),
      }
          .With(CrossAlign(CrossAxisAlignment::Stretch), Spacing(6.0F)));

  items.push_back(
      TextField(model->endpoint_input)
          .Label("Authorization Endpoint (https://)")
          .Placeholder("https://accounts.example.com/oauth/authorize")
          .Variant(TextFieldVariant::Outlined)
          .OnChanged([model](const TextEditingValue& next) { model->endpoint_input = next; }));

  if (compact) {
    items.push_back(
        TextField(model->client_id_input)
            .Label("Client ID")
            .Placeholder("your-oauth-client-id")
            .Variant(TextFieldVariant::Outlined)
            .OnChanged([model](const TextEditingValue& next) { model->client_id_input = next; }));
    items.push_back(
        TextField(model->scopes_input)
            .Label("Scopes (space separated)")
            .Placeholder("openid profile email")
            .Variant(TextFieldVariant::Outlined)
            .OnChanged([model](const TextEditingValue& next) { model->scopes_input = next; }));
  } else {
    items.push_back(
        Row {
            TextField(model->client_id_input)
                .Label("Client ID")
                .Placeholder("your-oauth-client-id")
                .Variant(TextFieldVariant::Outlined)
                .OnChanged([model](const TextEditingValue& next) { model->client_id_input = next; })
                .With(Grow(1.0F)),
            TextField(model->scopes_input)
                .Label("Scopes (space separated)")
                .Placeholder("openid profile email")
                .Variant(TextFieldVariant::Outlined)
                .OnChanged([model](const TextEditingValue& next) { model->scopes_input = next; })
                .With(Grow(1.0F)),
        }
            .With(Spacing(10.0F)));
  }

  if (show_mode_picker) {
    items.push_back(
        Column {
            Text("Callback Transport", TextRole::Label)
                .With(FontSize(12.0F), Foreground(theme.colors.on_surface_variant)),
            SegmentedButton({"127.0.0.1 Loopback", "Custom Scheme"}, model->callback_mode_index)
                .OnChanged([model](std::size_t idx) { model->callback_mode_index = idx; }),
        }
            .With(CrossAlign(CrossAxisAlignment::Stretch), Spacing(6.0F)));
  }

  if (using_custom_scheme) {
    items.push_back(
        TextField(model->scheme_input)
            .Label("Custom URL Scheme (without ://)")
            .Placeholder("myapp")
            .Variant(TextFieldVariant::Outlined)
            .OnChanged([model](const TextEditingValue& next) { model->scheme_input = next; }));
  }

  items.push_back(
      Column {
          Text("Ephemeral Browser Session Policy", TextRole::Label)
              .With(FontSize(12.0F), Foreground(theme.colors.on_surface_variant)),
          SegmentedButton({"Shared", "Prefer Ephemeral", "Require Ephemeral"},
                          model->ephemeral_index)
              .OnChanged([model](std::size_t idx) { model->ephemeral_index = idx; }),
      }
          .With(CrossAlign(CrossAxisAlignment::Stretch), Spacing(6.0F)));

  items.push_back(
      Flow {
          Button(signing_in ? "Waiting for Browser..." : "Start Browser Auth")
              .OnClick([model, auth, window, tasks] {
                if (model->signing_in.Get()) {
                  return;
                }
                const auto endpoint_uri = Uri::Parse(model->endpoint_input.Get().text);
                if (!endpoint_uri) {
                  model->banner_tone = BannerTone::Danger;
                  model->banner_title = "Invalid Endpoint";
                  model->banner_detail = "Authorization Endpoint must be a valid https:// URI.";
                  return;
                }

                tasks.Launch([model, auth, window, endpoint_uri = *endpoint_uri]() -> Task<void> {
                  model->signing_in = true;
                  model->active_redirect_uri = std::string{};
                  model->active_state = std::string{};
                  model->banner_tone = BannerTone::Active;
                  model->banner_title = "Waiting for System Browser";
                  model->banner_detail =
                      "Complete sign-in in the browser, or click one of the local simulator "
                      "actions on the right to test the callback immediately.";

                  auto pkce = PkcePair::Generate();
                  auto csrf = GenerateState();
                  if (!pkce.Succeeded() || !csrf.Succeeded()) {
                    model->banner_tone = BannerTone::Danger;
                    model->banner_title = "PKCE Error";
                    model->banner_detail = "Failed to generate PKCE verifier or CSRF state.";
                    model->signing_in = false;
                    co_return;
                  }

                  const std::string challenge(pkce->CodeChallenge());
                  const std::string csrf_val = csrf.Value();
                  model->pkce_challenge = challenge;
                  model->pkce_verifier_masked = MaskSecret(pkce->CodeVerifier());
                  model->csrf_token = csrf_val;
                  model->active_state = csrf_val;

                  const auto live_caps = co_await auth.QueryCapabilitiesAsync();
                  const bool can_loopback = live_caps.Succeeded() && live_caps->supports_loopback;
                  const bool can_scheme =
                      live_caps.Succeeded() && live_caps->supports_custom_scheme;
                  const bool use_loopback =
                      can_loopback && (!can_scheme || model->callback_mode_index.Get() == 0);
                  model->active_is_loopback = use_loopback;

                  CallbackTarget target = LoopbackCallback{.path = "/callback", .port = 0};
                  if (!use_loopback && can_scheme) {
                    std::string scheme = model->scheme_input.Get().text;
                    if (scheme.empty()) scheme = "huxeruiwebauth";
                    target = CustomSchemeCallback{
                        .scheme = std::move(scheme),
                        .expected_host = "auth",
                        .expected_path = "/callback",
                    };
                  } else if (live_caps.Succeeded() &&
                             live_caps->backend == WebAuthBackendKind::WebBrowser) {
                    target = HttpsCallback{.redirect_uri = Uri("https://localhost/callback")};
                  }

                  const std::string client_id = model->client_id_input.Get().text;
                  const std::vector<std::string> scopes =
                      SplitScopes(model->scopes_input.Get().text);

                  AuthRequest request{
                      .authorization_url =
                          [model, endpoint_uri, client_id, scopes, csrf_val,
                           challenge](const Uri& redirect_uri) {
                            model->active_redirect_uri = redirect_uri.ToString();
                            auto built = BuildAuthorizationUrl({
                                .authorization_endpoint = endpoint_uri,
                                .client_id = client_id,
                                .redirect_uri = redirect_uri,
                                .scopes = scopes,
                                .state = csrf_val,
                                .code_challenge = challenge,
                            });
                            if (!built.Succeeded()) {
                              throw std::invalid_argument(built.Error().message);
                            }
                            return std::move(built).Value();
                          },
                      .callback = std::move(target),
                      .expected_state = csrf_val,
                      .ephemeral_session = EphemeralPolicyFromIndex(model->ephemeral_index.Get()),
                  };

                  const auto result = co_await auth.AuthenticateAsync(window, std::move(request));
                  if (!result.Succeeded()) {
                    const bool is_cancel = result.Error().code == WebAuthErrorCode::UserCanceled;
                    model->banner_tone = is_cancel ? BannerTone::Warning : BannerTone::Danger;
                    model->banner_title =
                        "Auth Failed (" + ErrorCodeLabel(result.Error().code) + ")";
                    model->banner_detail = result.Error().message;
                    model->last_code = "-";
                    model->last_oauth_error = ErrorCodeLabel(result.Error().code);
                  } else if (result->callback.HasOAuthError()) {
                    model->banner_tone = BannerTone::Warning;
                    model->banner_title = "Identity Provider Returned Error";
                    model->banner_detail =
                        result->callback.oauth_error->error +
                        (result->callback.oauth_error->description
                             ? (": " + *result->callback.oauth_error->description)
                             : std::string{});
                    model->last_backend = BackendLabel(result->backend);
                    model->last_redirect_uri = result->resolved_redirect_uri.ToString();
                    model->last_code = "-";
                    model->last_oauth_error = result->callback.oauth_error->error;
                  } else {
                    model->banner_tone = BannerTone::Success;
                    model->banner_title = "Authentication Callback Verified";
                    model->banner_detail =
                        "CSRF state matched. Exchange the authorization code with PKCE verifier "
                        "using HuxerUI Core HttpClient.";
                    model->last_backend = BackendLabel(result->backend);
                    model->last_redirect_uri = result->resolved_redirect_uri.ToString();
                    model->last_code = result->callback.code.value_or("(no code parameter)");
                    model->last_oauth_error = "None";
                  }

                  model->active_redirect_uri = std::string{};
                  model->active_state = std::string{};
                  model->signing_in = false;
                });
              })
              .With(Enabled(!signing_in)),
          Button("Cancel Session")
              .OnClick([model, auth] {
                if (auth.CancelActiveSession()) {
                  model->banner_tone = BannerTone::Warning;
                  model->banner_title = "Canceling Session...";
                  model->banner_detail = "Closing local loopback listener and canceling wait.";
                }
              })
              .With(Enabled(signing_in)),
          Button("New PKCE & State").OnClick([model] { model->RegenerateCredentials(); }),
      }
          .With(Spacing(8.0F)));

  return SectionCard(
      "OAuth 2.0 / RFC 8252 Session",
      "Launch a system-trusted browser session with PKCE (S256) and CSRF state validation.",
      std::move(items));
}

[[huxerui::composable]]
View SessionAndSimulatorCard(const std::shared_ptr<PreviewModel>& model, WebAuthService auth,
                             TaskScope tasks, bool compact) {
  const auto& theme = UseTheme();
  const bool signing_in = model->signing_in.Get();
  const std::string active_uri = model->active_redirect_uri.Get();
  const std::string active_state = model->active_state.Get();
  const bool can_simulate = signing_in && !active_uri.empty();

  std::vector<View> items;
  items.push_back(StatusBanner(model));

  if (can_simulate) {
    items.push_back(
        Column {
            Text("Local Callback Simulator (Live Session)", TextRole::Label)
                .Style(TextStyle{.font = Font::System(12.5F).WithWeight(FontWeight::SemiBold)})
                .With(Foreground(theme.colors.primary)),
            Text("Because example.com does not redirect back automatically, trigger a real "
                 "callback to the active listener below:",
                 TextRole::Label)
                .With(FontSize(12.0F), Foreground(theme.colors.on_surface_variant)),
            KeyValueRow("Active Redirect URI", active_uri, compact),
            Flow {
                Button("Simulate Success").OnClick([model, auth, tasks, active_state] {
                  TriggerSimulatedCallback(
                      model, auth, tasks, "code=demo_auth_code_2026&state=" + active_state);
                }),
                Button("Simulate Denied").OnClick([model, auth, tasks, active_state] {
                  TriggerSimulatedCallback(
                      model, auth, tasks,
                      "error=access_denied&error_description=User+denied+consent&state=" +
                          active_state);
                }),
                Button("Simulate Bad State").OnClick([model, auth, tasks] {
                  TriggerSimulatedCallback(model, auth, tasks,
                                           "code=tampered_code&state=invalid_csrf_state");
                }),
                Button("Copy Redirect URI").OnClick([active_uri] {
                  UseApplication().Clipboard()->WriteText(active_uri);
                }),
            }
                .With(Spacing(8.0F)),
        }
            .With(
                CrossAlign(CrossAxisAlignment::Stretch),
                Spacing(8.0F),
                Padding(12.0F),
                Background(theme.colors.surface_container_highest),
                CornerRadius(10.0F)));
  }

  items.push_back(KeyValueRow("Backend", model->last_backend.Get(), compact));
  items.push_back(KeyValueRow("Resolved Redirect", model->last_redirect_uri.Get(), compact));
  items.push_back(KeyValueRow("Authorization Code", model->last_code.Get(), compact));
  items.push_back(KeyValueRow("OAuth / Error", model->last_oauth_error.Get(), compact));

  return SectionCard(
      "Session Outcome & Simulator",
      "Inspect verified callback output or send a local loopback test callback.",
      std::move(items));
}

[[huxerui::composable]]
View CapabilitiesAndPkceCard(const std::shared_ptr<PreviewModel>& model, bool compact) {
  const auto& theme = UseTheme();
  const auto caps = model->capabilities.Get();
  const std::string cap_error = model->capability_error.Get();

  std::vector<View> items;
  if (!cap_error.empty()) {
    items.push_back(Text("Capability query failed: " + cap_error, TextRole::Body)
                        .With(Foreground(theme.colors.error)));
  } else {
    items.push_back(KeyValueRow("Active Backend", BackendLabel(caps.backend), compact));
    items.push_back(
        Flow {
            CapabilityPill("Loopback", caps.supports_loopback),
            CapabilityPill("Custom Scheme", caps.supports_custom_scheme),
            CapabilityPill("HTTPS Callback", caps.supports_https_callback),
            CapabilityPill("Ephemeral", caps.supports_ephemeral_session),
            CapabilityPill("Detect Cancel", caps.detects_user_cancel),
            CapabilityPill("Programmatic Cancel", caps.supports_programmatic_cancel),
            CapabilityPill("Web Popup", caps.supports_web_popup),
            CapabilityPill("Web Redirect", caps.supports_web_redirect),
        }
            .With(Spacing(6.0F)));
  }

  items.push_back(Divider());
  items.push_back(KeyValueRow("PKCE Method", "S256 (RFC 7636)", compact));
  items.push_back(KeyValueRow("Code Challenge", model->pkce_challenge.Get(), compact));
  items.push_back(KeyValueRow("Code Verifier", model->pkce_verifier_masked.Get(), compact));
  items.push_back(KeyValueRow("CSRF State", model->csrf_token.Get(), compact));

  return SectionCard(
      "Host Capabilities & PKCE",
      "Runtime feature matrix reported by QueryCapabilitiesAsync() plus active CSPRNG tokens.",
      std::move(items));
}

[[huxerui::composable]]
View WebAuthPreview() {
  const auto model = UseService<PreviewModel>();
  const auto auth = UseWebAuth();
  const auto window = UseWindow();
  const auto tasks = UseTaskScope();
  const auto& theme = UseTheme();
  const ViewportClass viewport = UseViewportClass();
  const bool expanded = viewport == ViewportClass::Expanded;
  const bool compact = viewport == ViewportClass::Compact;

  Lifecycle([model, auth, tasks] {
    if (auto pending = auth.ConsumeWebRedirectCallback()) {
      if (pending->Succeeded()) {
        model->last_backend = BackendLabel(pending->Value().backend);
        model->last_redirect_uri = pending->Value().resolved_redirect_uri.ToString();
        if (pending->Value().callback.HasOAuthError()) {
          model->banner_tone = BannerTone::Warning;
          model->banner_title = "Web Redirect OAuth Error";
          model->banner_detail = pending->Value().callback.oauth_error->error;
          model->last_oauth_error = pending->Value().callback.oauth_error->error;
        } else {
          model->banner_tone = BannerTone::Success;
          model->banner_title = "Web Redirect Callback Verified";
          model->banner_detail = "Recovered pending WebPresentation::Redirect callback.";
          model->last_code = pending->Value().callback.code.value_or("(no code)");
          model->last_oauth_error = "None";
        }
      } else {
        model->banner_tone = BannerTone::Danger;
        model->banner_title = "Web Redirect Failed";
        model->banner_detail = pending->Error().message;
      }
    }

    TaskHandle probe = tasks.Launch([model, auth]() -> Task<void> {
      const auto caps = co_await auth.QueryCapabilitiesAsync();
      if (!caps.Succeeded()) {
        model->capability_error = caps.Error().message;
      } else {
        model->capabilities = caps.Value();
        model->capabilities_loaded = true;
      }
    });
    return [probe] { probe.Cancel(); };
  });

  const std::string viewport_badge = expanded ? "Wide Layout" : (compact ? "Compact Layout" : "Medium Layout");

  View header = Row {
      Column {
          Text("HuxerUI Lib-WebAuth", TextRole::Title)
              .Style(TextStyle{.font = Font::System(compact ? 20.0F : 24.0F)
                                           .WithWeight(FontWeight::Bold)})
              .With(Foreground(theme.colors.on_surface)),
          Text("System-trusted browser OAuth 2.0 / RFC 8252 & PKCE preview", TextRole::Body)
              .With(FontSize(13.0F), Foreground(theme.colors.on_surface_variant)),
      }
          .With(Grow(1.0F), Spacing(3.0F)),
      Text(viewport_badge, TextRole::Label)
          .With(
              FontSize(11.5F),
              Foreground(theme.colors.on_primary_container),
              Padding(EdgeInsets::Symmetric(10.0F, 5.0F)),
              Background(theme.colors.primary_container),
              CornerRadius(999.0F)),
  }
      .With(CrossAlign(CrossAxisAlignment::Center), Spacing(12.0F));

  View body = expanded
                  ? View(Row {
                        Column {
                            ConfigCard(model, auth, window, tasks, false),
                        }
                            .With(CrossAlign(CrossAxisAlignment::Stretch), Grow(1.12F)),
                        Column {
                            SessionAndSimulatorCard(model, auth, tasks, false),
                            CapabilitiesAndPkceCard(model, false),
                        }
                            .With(CrossAlign(CrossAxisAlignment::Stretch), Spacing(16.0F),
                                  Grow(0.88F)),
                    }
                             .With(CrossAlign(CrossAxisAlignment::Start), Spacing(16.0F)))
                  : View(Column {
                        SessionAndSimulatorCard(model, auth, tasks, compact),
                        ConfigCard(model, auth, window, tasks, compact),
                        CapabilitiesAndPkceCard(model, compact),
                    }
                             .With(CrossAlign(CrossAxisAlignment::Stretch), Spacing(14.0F)));

  View content = Column {
      std::move(header),
      std::move(body),
  }
      .With(
          CrossAlign(CrossAxisAlignment::Stretch),
          Spacing(compact ? 14.0F : 18.0F),
          Padding(compact ? 14.0F : 24.0F),
          Frame{.max_width = 1120.0F});

  return ScrollView(
             Stack {
                 std::move(content),
             }
                 .With(
                     Align(HorizontalAlignment::Center, VerticalAlignment::Start),
                     Background(theme.colors.background)))
      .FillViewport()
      .With(Background(theme.colors.background));
}

} // namespace

View App() {
  if (UseSystemThemeBrightness() == ThemeBrightness::Dark) {
    return MaterialDarkTheme {WebAuthPreview()};
  }
  return MaterialTheme {WebAuthPreview()};
}

const Application application{
    App,
    {
        .window = {
            .title = "Lib-WebAuth Preview",
            .initial_size = {1040.0F, 720.0F},
            .minimum_size = Size{360.0F, 520.0F},
        },
        .application_hooks = {huxerui::webauth::Install, InstallPreview},
    },
};
