// Re-export the public header under the stable WebAuth module name.

module;

#include <typeinfo>
#include <huxerui/webauth.h>

export module huxerui.webauth;

export import huxerui;

export namespace huxerui::webauth {
  using huxerui::webauth::WebAuthBackendKind;
  using huxerui::webauth::WebAuthCapabilities;
  using huxerui::webauth::WebAuthErrorCode;
  using huxerui::webauth::WebAuthError;
  using huxerui::webauth::WebAuthResult;
  using huxerui::webauth::EphemeralSessionPolicy;
  using huxerui::webauth::CustomSchemeCallback;
  using huxerui::webauth::HttpsCallback;
  using huxerui::webauth::LoopbackCallback;
  using huxerui::webauth::CallbackTarget;
  using huxerui::webauth::WebPresentation;
  using huxerui::webauth::WebAuthWebOptions;
  using huxerui::webauth::WebAuthAndroidOptions;
  using huxerui::webauth::AuthRequest;
  using huxerui::webauth::QueryParameter;
  using huxerui::webauth::OAuthCallbackError;
  using huxerui::webauth::ParsedCallback;
  using huxerui::webauth::AuthOutcome;
  using huxerui::webauth::PkcePair;
  using huxerui::webauth::GenerateState;
  using huxerui::webauth::GenerateNonce;
  using huxerui::webauth::ParseCallbackUrl;
  using huxerui::webauth::AuthorizationUrlParams;
  using huxerui::webauth::BuildAuthorizationUrl;
  using huxerui::webauth::InstallOptions;
  using huxerui::webauth::WebAuthService;
  using huxerui::webauth::Install;
  using huxerui::webauth::InstallWithOptions;
  using huxerui::webauth::MakeInstallHook;
  using huxerui::webauth::UseWebAuth;
}
