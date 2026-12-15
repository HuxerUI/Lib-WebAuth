#include "web_auth_internal.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace huxerui::webauth {
namespace detail {
namespace {

int HexDigitValue(char ch) noexcept {
  if (ch >= '0' && ch <= '9') return ch - '0';
  if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
  if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
  return -1;
}

bool IsUnreservedRfc3986(unsigned char ch) noexcept {
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
         ch == '-' || ch == '.' || ch == '_' || ch == '~';
}

bool IsForbiddenCustomScheme(std::string_view lower_scheme) noexcept {
  return lower_scheme == "http" || lower_scheme == "https" || lower_scheme == "file" ||
         lower_scheme == "javascript" || lower_scheme == "data" || lower_scheme == "about" ||
         lower_scheme == "blob" || lower_scheme == "vbscript";
}

bool ParseFormEncodedList(std::string_view encoded, std::vector<QueryParameter>& out) {
  if (encoded.empty()) {
    return true;
  }
  std::size_t pos = 0;
  while (pos <= encoded.size()) {
    const std::size_t amp = encoded.find('&', pos);
    const std::string_view part =
        amp == std::string_view::npos ? encoded.substr(pos) : encoded.substr(pos, amp - pos);

    if (!part.empty()) {
      const std::size_t eq = part.find('=');
      const std::string_view raw_name = eq == std::string_view::npos ? part : part.substr(0, eq);
      const std::string_view raw_value =
          eq == std::string_view::npos ? std::string_view{} : part.substr(eq + 1);

      auto decoded_name = PercentDecodeQueryComponent(raw_name);
      auto decoded_value = PercentDecodeQueryComponent(raw_value);
      if (!decoded_name || !decoded_value) {
        return false;
      }
      if (!IsValidUtf8(*decoded_name) || !IsValidUtf8(*decoded_value)) {
        return false;
      }
      out.push_back(QueryParameter{std::move(*decoded_name), std::move(*decoded_value)});
    }

    if (amp == std::string_view::npos) {
      break;
    }
    pos = amp + 1;
  }
  return true;
}

std::optional<std::string_view> FindInList(const std::vector<QueryParameter>& params,
                                           std::string_view name) noexcept {
  for (const auto& param : params) {
    if (param.name == name) {
      return param.value;
    }
  }
  return std::nullopt;
}

std::optional<std::string> FindQueryOrFragment(const ParsedCallback& parsed,
                                               std::string_view name) {
  if (auto value = parsed.FindQueryParameter(name)) {
    return std::string(*value);
  }
  if (auto value = parsed.FindFragmentParameter(name)) {
    return std::string(*value);
  }
  return std::nullopt;
}

std::optional<std::uint16_t> ExtractPortOrDefault(const Uri& uri) noexcept {
  const auto authority = uri.Authority();
  if (!authority || authority->empty()) {
    return std::nullopt;
  }
  std::string_view hostport = *authority;
  if (const auto at = hostport.rfind('@'); at != std::string_view::npos) {
    hostport.remove_prefix(at + 1);
  }
  std::size_t colon = std::string_view::npos;
  if (!hostport.empty() && hostport.front() == '[') {
    const auto bracket = hostport.find(']');
    if (bracket == std::string_view::npos) {
      return std::nullopt;
    }
    if (bracket + 1 < hostport.size() && hostport[bracket + 1] == ':') {
      colon = bracket + 1;
    }
  } else {
    colon = hostport.rfind(':');
  }

  if (colon == std::string_view::npos) {
    if (EqualsIgnoreCaseAscii(uri.Scheme(), "https")) return 443;
    if (EqualsIgnoreCaseAscii(uri.Scheme(), "http")) return 80;
    return std::nullopt;
  }
  const std::string_view port_str = hostport.substr(colon + 1);
  if (port_str.empty()) {
    if (EqualsIgnoreCaseAscii(uri.Scheme(), "https")) return 443;
    if (EqualsIgnoreCaseAscii(uri.Scheme(), "http")) return 80;
    return std::nullopt;
  }
  std::uint32_t value = 0;
  for (const char ch : port_str) {
    if (ch < '0' || ch > '9') return std::nullopt;
    value = value * 10 + static_cast<std::uint32_t>(ch - '0');
    if (value > 65535) return std::nullopt;
  }
  return static_cast<std::uint16_t>(value);
}

std::string_view NormalizeEmptyPath(std::string_view path) noexcept {
  return path.empty() ? std::string_view("/") : path;
}

} // namespace

bool IsValidUtf8(std::string_view value) noexcept {
  std::size_t i = 0;
  while (i < value.size()) {
    const unsigned char c0 = static_cast<unsigned char>(value[i]);
    if (c0 <= 0x7F) {
      ++i;
      continue;
    }
    if (c0 >= 0xC2 && c0 <= 0xDF) {
      if (i + 1 >= value.size()) return false;
      const unsigned char c1 = static_cast<unsigned char>(value[i + 1]);
      if ((c1 & 0xC0) != 0x80) return false;
      i += 2;
      continue;
    }
    if (c0 >= 0xE0 && c0 <= 0xEF) {
      if (i + 2 >= value.size()) return false;
      const unsigned char c1 = static_cast<unsigned char>(value[i + 1]);
      const unsigned char c2 = static_cast<unsigned char>(value[i + 2]);
      if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80) return false;
      if (c0 == 0xE0 && c1 < 0xA0) return false;
      if (c0 == 0xED && c1 >= 0xA0) return false;
      i += 3;
      continue;
    }
    if (c0 >= 0xF0 && c0 <= 0xF4) {
      if (i + 3 >= value.size()) return false;
      const unsigned char c1 = static_cast<unsigned char>(value[i + 1]);
      const unsigned char c2 = static_cast<unsigned char>(value[i + 2]);
      const unsigned char c3 = static_cast<unsigned char>(value[i + 3]);
      if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80) return false;
      if (c0 == 0xF0 && c1 < 0x90) return false;
      if (c0 == 0xF4 && c1 >= 0x90) return false;
      i += 4;
      continue;
    }
    return false;
  }
  return true;
}

bool ContainsNulOrControl(std::string_view value) noexcept {
  for (const unsigned char ch : value) {
    if (ch < 0x20 || ch == 0x7F) {
      return true;
    }
  }
  return false;
}

std::string ToLowerAscii(std::string_view value) {
  std::string out;
  out.reserve(value.size());
  for (const unsigned char ch : value) {
    out.push_back(static_cast<char>(std::tolower(ch)));
  }
  return out;
}

bool EqualsIgnoreCaseAscii(std::string_view lhs, std::string_view rhs) noexcept {
  if (lhs.size() != rhs.size()) return false;
  for (std::size_t i = 0; i < lhs.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(lhs[i])) !=
        std::tolower(static_cast<unsigned char>(rhs[i]))) {
      return false;
    }
  }
  return true;
}

bool IsValidCustomScheme(std::string_view scheme) noexcept {
  if (scheme.size() < 2 || scheme.size() > 255) {
    return false;
  }
  const unsigned char first = static_cast<unsigned char>(scheme[0]);
  if (!((first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z'))) {
    return false;
  }
  for (std::size_t i = 1; i < scheme.size(); ++i) {
    const unsigned char ch = static_cast<unsigned char>(scheme[i]);
    const bool valid = (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
                       (ch >= '0' && ch <= '9') || ch == '+' || ch == '-' || ch == '.';
    if (!valid) {
      return false;
    }
  }
  return !IsForbiddenCustomScheme(ToLowerAscii(scheme));
}

std::optional<std::string> ExtractHostFromAuthority(std::string_view authority) {
  if (authority.empty()) {
    return std::nullopt;
  }
  if (const auto at = authority.rfind('@'); at != std::string_view::npos) {
    authority.remove_prefix(at + 1);
  }
  if (authority.empty()) {
    return std::nullopt;
  }
  if (authority.front() == '[') {
    const auto end = authority.find(']');
    if (end == std::string_view::npos || end <= 1) {
      return std::nullopt;
    }
    return ToLowerAscii(authority.substr(0, end + 1));
  }
  const auto colon = authority.rfind(':');
  const std::string_view host =
      colon == std::string_view::npos ? authority : authority.substr(0, colon);
  if (host.empty()) {
    return std::nullopt;
  }
  return ToLowerAscii(host);
}

bool IsValidHttpsAuthorizationUri(const Uri& uri) noexcept {
  if (!EqualsIgnoreCaseAscii(uri.Scheme(), "https")) {
    return false;
  }
  const auto authority = uri.Authority();
  if (!authority || authority->empty()) {
    return false;
  }
  if (authority->find('@') != std::string_view::npos) {
    return false;
  }
  const auto host = ExtractHostFromAuthority(*authority);
  if (!host || host->empty()) {
    return false;
  }
  return !ContainsNulOrControl(uri.ToString());
}

bool IsValidHttpsCallbackUri(const Uri& uri) noexcept {
  return IsValidHttpsAuthorizationUri(uri);
}

bool IsValidLoopbackPath(std::string_view path) noexcept {
  if (path.empty() || path.front() != '/' || path.size() > 1024) {
    return false;
  }
  for (const unsigned char ch : path) {
    if (ch <= 0x20 || ch == 0x7F || ch == '?' || ch == '#' || ch == '\\') {
      return false;
    }
  }
  return true;
}

std::string PercentEncodeRfc3986(std::string_view value) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(value.size());
  for (const unsigned char ch : value) {
    if (IsUnreservedRfc3986(ch)) {
      out.push_back(static_cast<char>(ch));
    } else {
      out.push_back('%');
      out.push_back(kHex[(ch >> 4) & 0x0FU]);
      out.push_back(kHex[ch & 0x0FU]);
    }
  }
  return out;
}

std::optional<std::string> PercentDecodeQueryComponent(std::string_view value) {
  std::string out;
  out.reserve(value.size());
  for (std::size_t i = 0; i < value.size(); ++i) {
    const char ch = value[i];
    if (ch == '+') {
      out.push_back(' ');
    } else if (ch == '%') {
      if (i + 2 >= value.size()) {
        return std::nullopt;
      }
      const int hi = HexDigitValue(value[i + 1]);
      const int lo = HexDigitValue(value[i + 2]);
      if (hi < 0 || lo < 0) {
        return std::nullopt;
      }
      const char decoded = static_cast<char>((hi << 4) | lo);
      if (decoded == '\0') {
        return std::nullopt;
      }
      out.push_back(decoded);
      i += 2;
    } else {
      out.push_back(ch);
    }
  }
  return out;
}

bool MatchesCallbackTarget(const Uri& callback_url, const CallbackTarget& target,
                           const Uri& resolved_redirect_uri) noexcept {
  if (const auto* custom = std::get_if<CustomSchemeCallback>(&target)) {
    if (!EqualsIgnoreCaseAscii(callback_url.Scheme(), custom->scheme)) {
      return false;
    }
    if (custom->expected_host && !custom->expected_host->empty()) {
      const auto auth = callback_url.Authority();
      if (!auth) return false;
      const auto host = ExtractHostFromAuthority(*auth);
      if (!host || !EqualsIgnoreCaseAscii(*host, *custom->expected_host)) {
        return false;
      }
    }
    if (custom->expected_path && !custom->expected_path->empty()) {
      if (callback_url.Path() != *custom->expected_path) {
        return false;
      }
    }
    return true;
  }

  if (const auto* https = std::get_if<HttpsCallback>(&target)) {
    if (!EqualsIgnoreCaseAscii(callback_url.Scheme(), "https")) {
      return false;
    }
    const auto expected_auth = https->redirect_uri.Authority();
    const auto actual_auth = callback_url.Authority();
    if (!expected_auth || !actual_auth) {
      return false;
    }
    const auto expected_host = ExtractHostFromAuthority(*expected_auth);
    const auto actual_host = ExtractHostFromAuthority(*actual_auth);
    if (!expected_host || !actual_host || !EqualsIgnoreCaseAscii(*expected_host, *actual_host)) {
      return false;
    }
    if (ExtractPortOrDefault(https->redirect_uri) != ExtractPortOrDefault(callback_url)) {
      return false;
    }
    return NormalizeEmptyPath(callback_url.Path()) ==
           NormalizeEmptyPath(https->redirect_uri.Path());
  }

  if (const auto* loopback = std::get_if<LoopbackCallback>(&target)) {
    if (!EqualsIgnoreCaseAscii(callback_url.Scheme(), "http")) {
      return false;
    }
    const auto expected_port = ExtractPortOrDefault(resolved_redirect_uri);
    const auto actual_port = ExtractPortOrDefault(callback_url);
    if (!expected_port || !actual_port || *expected_port != *actual_port) {
      return false;
    }
    const auto actual_auth = callback_url.Authority();
    if (!actual_auth) return false;
    const auto actual_host = ExtractHostFromAuthority(*actual_auth);
    if (!actual_host || (*actual_host != "127.0.0.1" && *actual_host != "localhost")) {
      return false;
    }
    return callback_url.Path() == loopback->path;
  }

  return false;
}

WebAuthResult<AuthOutcome> ValidateAndBuildOutcome(
    WebAuthBackendKind backend, const Uri& resolved_redirect_uri, const Uri& callback_url,
    const std::optional<std::string>& expected_state) {
  auto parsed = ParseCallbackUrl(callback_url);
  if (!parsed.Succeeded()) {
    return WebAuthResult<AuthOutcome>::Failure(std::move(parsed).Error());
  }

  if (expected_state && !expected_state->empty()) {
    if (!parsed->state || !ConstantTimeEquals(*expected_state, *parsed->state)) {
      return Failure<AuthOutcome>(
          WebAuthErrorCode::StateMismatch,
          "Authentication callback state parameter was missing or did not match expected_state");
    }
  }

  return WebAuthResult<AuthOutcome>::Success(AuthOutcome{
      .backend = backend,
      .resolved_redirect_uri = resolved_redirect_uri,
      .callback = std::move(parsed).Value(),
  });
}

std::string DefaultLoopbackSuccessHtml() {
  return "<!doctype html>"
         "<html lang=\"en\"><head><meta charset=\"utf-8\">"
         "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
         "<title>Authentication Complete</title>"
         "<style>body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;"
         "display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;"
         "background:#f7f8fa;color:#1f2328}main{max-width:420px;padding:32px;background:#fff;"
         "border-radius:12px;box-shadow:0 4px 20px rgba(0,0,0,.08);text-align:center}"
         "h1{font-size:20px;margin:0 0 8px}p{font-size:14px;color:#57606a;margin:0}</style>"
         "</head><body><main><h1>Authentication complete</h1>"
         "<p>You can close this browser tab and return to the application.</p>"
         "</main></body></html>";
}

std::string DefaultLoopbackErrorHtml() {
  return "<!doctype html>"
         "<html lang=\"en\"><head><meta charset=\"utf-8\">"
         "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
         "<title>Authentication Error</title>"
         "<style>body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;"
         "display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;"
         "background:#f7f8fa;color:#1f2328}main{max-width:420px;padding:32px;background:#fff;"
         "border-radius:12px;box-shadow:0 4px 20px rgba(0,0,0,.08);text-align:center}"
         "h1{font-size:20px;margin:0 0 8px;color:#cf222e}p{font-size:14px;color:#57606a;margin:0}"
         "</style></head><body><main><h1>Authentication did not complete</h1>"
         "<p>Please return to the application for details and try again.</p>"
         "</main></body></html>";
}

} // namespace detail

std::optional<std::string_view> ParsedCallback::FindQueryParameter(
    std::string_view name) const noexcept {
  return detail::FindInList(query_parameters, name);
}

std::optional<std::string_view> ParsedCallback::FindFragmentParameter(
    std::string_view name) const noexcept {
  return detail::FindInList(fragment_parameters, name);
}

WebAuthResult<ParsedCallback> ParseCallbackUrl(const Uri& callback_url) {
  ParsedCallback parsed{
      .raw_url = callback_url,
      .query_parameters = {},
      .fragment_parameters = {},
      .code = std::nullopt,
      .state = std::nullopt,
      .oauth_error = std::nullopt,
  };

  if (const auto query = callback_url.Query()) {
    if (!detail::ParseFormEncodedList(*query, parsed.query_parameters)) {
      return detail::Failure<ParsedCallback>(
          WebAuthErrorCode::InvalidArgument,
          "Callback URI query contains malformed percent-encoding or invalid UTF-8");
    }
  }

  if (const auto fragment = callback_url.Fragment()) {
    if (fragment->find('=') != std::string_view::npos) {
      if (!detail::ParseFormEncodedList(*fragment, parsed.fragment_parameters)) {
        return detail::Failure<ParsedCallback>(
            WebAuthErrorCode::InvalidArgument,
            "Callback URI fragment contains malformed percent-encoding or invalid UTF-8");
      }
    }
  }

  parsed.code = detail::FindQueryOrFragment(parsed, "code");
  parsed.state = detail::FindQueryOrFragment(parsed, "state");

  if (auto error = detail::FindQueryOrFragment(parsed, "error"); error && !error->empty()) {
    OAuthCallbackError oauth_error;
    oauth_error.error = std::move(*error);
    if (auto desc = detail::FindQueryOrFragment(parsed, "error_description");
        desc && !desc->empty()) {
      oauth_error.description = std::move(*desc);
    }
    if (auto uri = detail::FindQueryOrFragment(parsed, "error_uri"); uri && !uri->empty()) {
      oauth_error.uri = std::move(*uri);
    }
    parsed.oauth_error = std::move(oauth_error);
  }

  return WebAuthResult<ParsedCallback>::Success(std::move(parsed));
}

WebAuthResult<Uri> BuildAuthorizationUrl(const AuthorizationUrlParams& params) {
  if (!detail::IsValidHttpsAuthorizationUri(params.authorization_endpoint)) {
    return detail::Failure<Uri>(
        WebAuthErrorCode::InvalidArgument,
        "authorization_endpoint must be an absolute https:// URI with a non-empty host");
  }
  if (params.client_id.empty() || !detail::IsValidUtf8(params.client_id) ||
      detail::ContainsNulOrControl(params.client_id)) {
    return detail::Failure<Uri>(WebAuthErrorCode::InvalidArgument,
                                "client_id must be non-empty valid UTF-8 without control characters");
  }
  if (params.response_type.empty() || !detail::IsValidUtf8(params.response_type) ||
      detail::ContainsNulOrControl(params.response_type)) {
    return detail::Failure<Uri>(
        WebAuthErrorCode::InvalidArgument,
        "response_type must be non-empty valid UTF-8 without control characters");
  }
  if (detail::ContainsNulOrControl(params.redirect_uri.ToString())) {
    return detail::Failure<Uri>(WebAuthErrorCode::InvalidArgument,
                                "redirect_uri contains control characters");
  }

  std::vector<QueryParameter> query_items;
  query_items.reserve(10 + params.extra_parameters.size());
  query_items.push_back({"response_type", params.response_type});
  query_items.push_back({"client_id", params.client_id});
  query_items.push_back({"redirect_uri", params.redirect_uri.ToString()});

  if (!params.scopes.empty()) {
    std::string joined;
    for (std::size_t i = 0; i < params.scopes.size(); ++i) {
      const auto& scope = params.scopes[i];
      if (scope.empty() || !detail::IsValidUtf8(scope) || detail::ContainsNulOrControl(scope) ||
          scope.find(' ') != std::string::npos) {
        return detail::Failure<Uri>(
            WebAuthErrorCode::InvalidArgument,
            "Each scope entry must be non-empty valid UTF-8 without spaces or control characters");
      }
      if (i > 0) joined.push_back(' ');
      joined.append(scope);
    }
    query_items.push_back({"scope", std::move(joined)});
  }

  auto append_optional = [&](const char* name, const std::optional<std::string>& value) -> bool {
    if (!value) return true;
    if (value->empty() || !detail::IsValidUtf8(*value) || detail::ContainsNulOrControl(*value)) {
      return false;
    }
    query_items.push_back({name, *value});
    return true;
  };

  if (!append_optional("state", params.state)) {
    return detail::Failure<Uri>(WebAuthErrorCode::InvalidArgument, "Invalid state parameter");
  }
  if (!append_optional("nonce", params.nonce)) {
    return detail::Failure<Uri>(WebAuthErrorCode::InvalidArgument, "Invalid nonce parameter");
  }
  if (params.code_challenge) {
    if (!append_optional("code_challenge", params.code_challenge)) {
      return detail::Failure<Uri>(WebAuthErrorCode::InvalidArgument,
                                  "Invalid code_challenge parameter");
    }
    const std::string method =
        params.code_challenge_method ? *params.code_challenge_method : std::string("S256");
    if (method.empty() || !detail::IsValidUtf8(method) || detail::ContainsNulOrControl(method)) {
      return detail::Failure<Uri>(WebAuthErrorCode::InvalidArgument,
                                  "Invalid code_challenge_method parameter");
    }
    query_items.push_back({"code_challenge_method", method});
  } else if (params.code_challenge_method) {
    return detail::Failure<Uri>(
        WebAuthErrorCode::InvalidArgument,
        "code_challenge_method cannot be set without code_challenge");
  }

  if (!append_optional("prompt", params.prompt)) {
    return detail::Failure<Uri>(WebAuthErrorCode::InvalidArgument, "Invalid prompt parameter");
  }
  if (!append_optional("login_hint", params.login_hint)) {
    return detail::Failure<Uri>(WebAuthErrorCode::InvalidArgument, "Invalid login_hint parameter");
  }

  for (const auto& extra : params.extra_parameters) {
    if (extra.name.empty() || !detail::IsValidUtf8(extra.name) ||
        detail::ContainsNulOrControl(extra.name) || !detail::IsValidUtf8(extra.value) ||
        detail::ContainsNulOrControl(extra.value)) {
      return detail::Failure<Uri>(WebAuthErrorCode::InvalidArgument,
                                  "Invalid extra_parameters entry");
    }
    query_items.push_back(extra);
  }

  const std::string& base = params.authorization_endpoint.ToString();
  std::string base_without_fragment = base;
  std::optional<std::string> fragment;
  if (const auto hash_pos = base.find('#'); hash_pos != std::string::npos) {
    fragment = base.substr(hash_pos + 1);
    base_without_fragment = base.substr(0, hash_pos);
  }

  std::string result = base_without_fragment;
  bool has_query = base_without_fragment.find('?') != std::string::npos;
  const bool ends_with_sep =
      !result.empty() && (result.back() == '?' || result.back() == '&');

  for (std::size_t i = 0; i < query_items.size(); ++i) {
    if (!has_query) {
      result.push_back('?');
      has_query = true;
    } else if (!(i == 0 && ends_with_sep)) {
      result.push_back('&');
    }
    result.append(detail::PercentEncodeRfc3986(query_items[i].name));
    result.push_back('=');
    result.append(detail::PercentEncodeRfc3986(query_items[i].value));
  }

  if (fragment) {
    result.push_back('#');
    result.append(*fragment);
  }

  auto parsed = Uri::Parse(result);
  if (!parsed) {
    return detail::Failure<Uri>(WebAuthErrorCode::InvalidArgument,
                                "Constructed authorization URL failed URI validation");
  }
  return WebAuthResult<Uri>::Success(std::move(*parsed));
}

} // namespace huxerui::webauth
