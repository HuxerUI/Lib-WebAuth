#include "web_auth_internal.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#elif defined(__APPLE__)
#include <Security/SecRandom.h>
#elif defined(__EMSCRIPTEN__)
#include <emscripten.h>
#elif defined(__ANDROID__)
#include <cstdlib>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>
#endif

namespace huxerui::webauth {
namespace detail {
namespace {

constexpr std::string_view kBase64UrlAlphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

constexpr std::array<std::uint32_t, 64> kSha256Constants = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U,
    0x923f82a4U, 0xab1c5ed5U, 0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U, 0xe49b69c1U, 0xefbe4786U,
    0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U,
    0x06ca6351U, 0x14292967U, 0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U, 0xa2bfe8a1U, 0xa81a664bU,
    0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU,
    0x5b9cca4fU, 0x682e6ff3U, 0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U,
};

constexpr std::uint32_t RotateRight32(std::uint32_t value, unsigned int bits) noexcept {
  return (value >> bits) | (value << (32U - bits));
}

void CompressSha256Block(std::array<std::uint32_t, 8>& hash, const std::uint8_t block[64]) noexcept {
  std::array<std::uint32_t, 64> schedule{};
  for (std::size_t i = 0; i < 16; ++i) {
    schedule[i] = (static_cast<std::uint32_t>(block[i * 4]) << 24) |
                  (static_cast<std::uint32_t>(block[i * 4 + 1]) << 16) |
                  (static_cast<std::uint32_t>(block[i * 4 + 2]) << 8) |
                  static_cast<std::uint32_t>(block[i * 4 + 3]);
  }
  for (std::size_t i = 16; i < 64; ++i) {
    const std::uint32_t s0 = RotateRight32(schedule[i - 15], 7) ^
                             RotateRight32(schedule[i - 15], 18) ^ (schedule[i - 15] >> 3);
    const std::uint32_t s1 = RotateRight32(schedule[i - 2], 17) ^
                             RotateRight32(schedule[i - 2], 19) ^ (schedule[i - 2] >> 10);
    schedule[i] = schedule[i - 16] + s0 + schedule[i - 7] + s1;
  }

  std::uint32_t a = hash[0];
  std::uint32_t b = hash[1];
  std::uint32_t c = hash[2];
  std::uint32_t d = hash[3];
  std::uint32_t e = hash[4];
  std::uint32_t f = hash[5];
  std::uint32_t g = hash[6];
  std::uint32_t h = hash[7];

  for (std::size_t i = 0; i < 64; ++i) {
    const std::uint32_t s1 = RotateRight32(e, 6) ^ RotateRight32(e, 11) ^ RotateRight32(e, 25);
    const std::uint32_t ch = (e & f) ^ ((~e) & g);
    const std::uint32_t temp1 = h + s1 + ch + kSha256Constants[i] + schedule[i];
    const std::uint32_t s0 = RotateRight32(a, 2) ^ RotateRight32(a, 13) ^ RotateRight32(a, 22);
    const std::uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    const std::uint32_t temp2 = s0 + maj;

    h = g;
    g = f;
    f = e;
    e = d + temp1;
    d = c;
    c = b;
    b = a;
    a = temp1 + temp2;
  }

  hash[0] += a;
  hash[1] += b;
  hash[2] += c;
  hash[3] += d;
  hash[4] += e;
  hash[5] += f;
  hash[6] += g;
  hash[7] += h;
}

bool IsRfc7636VerifierChar(unsigned char ch) noexcept {
  if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9')) {
    return true;
  }
  return ch == '-' || ch == '.' || ch == '_' || ch == '~';
}

#if defined(__EMSCRIPTEN__)
EM_JS(int, FillWebRandomBytes, (std::uint8_t* buffer, std::size_t length), {
  try {
    if (typeof crypto === "undefined" || typeof crypto.getRandomValues !== "function") {
      return 0;
    }
    const view = new Uint8Array(HEAPU8.buffer, buffer, length);
    const maxChunk = 65536;
    for (let offset = 0; offset < length; offset += maxChunk) {
      const end = Math.min(length, offset + maxChunk);
      crypto.getRandomValues(view.subarray(offset, end));
    }
    return 1;
  } catch (_) {
    return 0;
  }
});
#endif

} // namespace

bool ConstantTimeEquals(std::string_view lhs, std::string_view rhs) noexcept {
  const std::size_t max_len = std::max(lhs.size(), rhs.size());
  std::uint8_t diff = lhs.size() == rhs.size() ? 0U : 1U;
  for (std::size_t i = 0; i < max_len; ++i) {
    const std::uint8_t a = i < lhs.size() ? static_cast<std::uint8_t>(lhs[i]) : 0U;
    const std::uint8_t b = i < rhs.size() ? static_cast<std::uint8_t>(rhs[i]) : 0U;
    diff |= static_cast<std::uint8_t>(a ^ b);
  }
  return diff == 0U;
}

void SecureWipe(std::string& value) noexcept {
  if (!value.empty()) {
    volatile char* ptr = value.data();
    for (std::size_t i = 0; i < value.size(); ++i) {
      ptr[i] = '\0';
    }
  }
  value.clear();
  value.shrink_to_fit();
}

WebAuthResult<void> FillRandomBytes(std::span<std::byte> output) {
  if (output.empty()) {
    return WebAuthResult<void>::Success();
  }

#if defined(_WIN32)
  if (output.size() > static_cast<std::size_t>(std::numeric_limits<ULONG>::max())) {
    return Failure<void>(WebAuthErrorCode::InvalidArgument, "Requested random byte length is too large");
  }
  const NTSTATUS status = BCryptGenRandom(
      nullptr, reinterpret_cast<PUCHAR>(output.data()), static_cast<ULONG>(output.size()),
      BCRYPT_USE_SYSTEM_PREFERRED_RNG);
  if (status < 0) {
    return Failure<void>(WebAuthErrorCode::PlatformFailure, "Windows CSPRNG failed",
                         std::to_string(static_cast<long>(status)));
  }
  return WebAuthResult<void>::Success();
#elif defined(__APPLE__)
  const int status = SecRandomCopyBytes(kSecRandomDefault, output.size(), output.data());
  if (status != errSecSuccess) {
    return Failure<void>(WebAuthErrorCode::PlatformFailure, "Apple SecRandomCopyBytes failed",
                         std::to_string(status));
  }
  return WebAuthResult<void>::Success();
#elif defined(__EMSCRIPTEN__)
  if (FillWebRandomBytes(reinterpret_cast<std::uint8_t*>(output.data()), output.size()) == 0) {
    return Failure<void>(WebAuthErrorCode::PlatformFailure,
                         "Web crypto.getRandomValues is unavailable");
  }
  return WebAuthResult<void>::Success();
#elif defined(__ANDROID__)
  ::arc4random_buf(output.data(), output.size());
  return WebAuthResult<void>::Success();
#else
  std::size_t filled = 0;
  while (filled < output.size()) {
    const ssize_t count =
        ::getrandom(output.data() + filled, output.size() - filled, 0);
    if (count > 0) {
      filled += static_cast<std::size_t>(count);
      continue;
    }
    if (count < 0 && errno == EINTR) {
      continue;
    }
    if (count < 0 && errno == ENOSYS) {
      const int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
      if (fd < 0) {
        return Failure<void>(WebAuthErrorCode::PlatformFailure, "Failed to open /dev/urandom",
                             std::to_string(errno));
      }
      while (filled < output.size()) {
        const ssize_t read_count =
            ::read(fd, output.data() + filled, output.size() - filled);
        if (read_count > 0) {
          filled += static_cast<std::size_t>(read_count);
          continue;
        }
        if (read_count < 0 && errno == EINTR) {
          continue;
        }
        const int err = errno;
        ::close(fd);
        return Failure<void>(WebAuthErrorCode::PlatformFailure, "Failed to read /dev/urandom",
                             std::to_string(err));
      }
      ::close(fd);
      return WebAuthResult<void>::Success();
    }
    return Failure<void>(WebAuthErrorCode::PlatformFailure, "OS getrandom() failed",
                         std::to_string(errno));
  }
  return WebAuthResult<void>::Success();
#endif
}

std::string Base64UrlEncode(std::span<const std::byte> data) {
  std::string out;
  out.reserve(((data.size() + 2) / 3) * 4);

  std::size_t index = 0;
  while (index + 3 <= data.size()) {
    const std::uint32_t triple =
        (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[index])) << 16) |
        (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[index + 1])) << 8) |
        static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(data[index + 2]));
    out.push_back(kBase64UrlAlphabet[(triple >> 18) & 0x3FU]);
    out.push_back(kBase64UrlAlphabet[(triple >> 12) & 0x3FU]);
    out.push_back(kBase64UrlAlphabet[(triple >> 6) & 0x3FU]);
    out.push_back(kBase64UrlAlphabet[triple & 0x3FU]);
    index += 3;
  }

  const std::size_t remaining = data.size() - index;
  if (remaining == 1) {
    const std::uint32_t b0 = std::to_integer<std::uint8_t>(data[index]);
    out.push_back(kBase64UrlAlphabet[(b0 >> 2) & 0x3FU]);
    out.push_back(kBase64UrlAlphabet[(b0 & 0x03U) << 4]);
  } else if (remaining == 2) {
    const std::uint32_t b0 = std::to_integer<std::uint8_t>(data[index]);
    const std::uint32_t b1 = std::to_integer<std::uint8_t>(data[index + 1]);
    out.push_back(kBase64UrlAlphabet[(b0 >> 2) & 0x3FU]);
    out.push_back(kBase64UrlAlphabet[((b0 & 0x03U) << 4) | ((b1 >> 4) & 0x0FU)]);
    out.push_back(kBase64UrlAlphabet[(b1 & 0x0FU) << 2]);
  }

  return out;
}

std::array<std::byte, 32> Sha256(std::span<const std::byte> data) noexcept {
  std::array<std::uint32_t, 8> hash = {
      0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
      0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U,
  };

  const auto* bytes = reinterpret_cast<const std::uint8_t*>(data.data());
  std::size_t offset = 0;
  while (offset + 64 <= data.size()) {
    CompressSha256Block(hash, bytes + offset);
    offset += 64;
  }

  std::uint8_t tail[128]{};
  const std::size_t rem = data.size() - offset;
  if (rem > 0) {
    std::memcpy(tail, bytes + offset, rem);
  }
  tail[rem] = 0x80U;

  const std::size_t total_tail_bytes = (rem + 1 + 8 <= 64) ? 64 : 128;
  const std::uint64_t bit_len = static_cast<std::uint64_t>(data.size()) * 8ULL;
  for (std::size_t i = 0; i < 8; ++i) {
    tail[total_tail_bytes - 8 + i] =
        static_cast<std::uint8_t>((bit_len >> ((7 - i) * 8)) & 0xFFU);
  }

  CompressSha256Block(hash, tail);
  if (total_tail_bytes == 128) {
    CompressSha256Block(hash, tail + 64);
  }

  std::array<std::byte, 32> digest{};
  for (std::size_t i = 0; i < 8; ++i) {
    digest[i * 4] = static_cast<std::byte>((hash[i] >> 24) & 0xFFU);
    digest[i * 4 + 1] = static_cast<std::byte>((hash[i] >> 16) & 0xFFU);
    digest[i * 4 + 2] = static_cast<std::byte>((hash[i] >> 8) & 0xFFU);
    digest[i * 4 + 3] = static_cast<std::byte>(hash[i] & 0xFFU);
  }
  return digest;
}

} // namespace detail

PkcePair::PkcePair(std::string verifier, std::string challenge) noexcept
    : verifier_(std::move(verifier)), challenge_(std::move(challenge)) {}

PkcePair::~PkcePair() {
  Clear();
}

PkcePair::PkcePair(PkcePair&& other) noexcept
    : verifier_(std::move(other.verifier_)), challenge_(std::move(other.challenge_)) {
  other.Clear();
}

PkcePair& PkcePair::operator=(PkcePair&& other) noexcept {
  if (this != &other) {
    Clear();
    verifier_ = std::move(other.verifier_);
    challenge_ = std::move(other.challenge_);
    other.Clear();
  }
  return *this;
}

void PkcePair::Clear() noexcept {
  detail::SecureWipe(verifier_);
  challenge_.clear();
}

WebAuthResult<PkcePair> PkcePair::Generate(std::size_t entropy_bytes) {
  if (entropy_bytes < 32 || entropy_bytes > 96) {
    return detail::Failure<PkcePair>(
        WebAuthErrorCode::InvalidArgument,
        "PKCE entropy_bytes must be between 32 and 96 bytes (RFC 7636)");
  }

  std::vector<std::byte> random_bytes(entropy_bytes);
  auto rng_result = detail::FillRandomBytes(random_bytes);
  if (!rng_result.Succeeded()) {
    return WebAuthResult<PkcePair>::Failure(std::move(rng_result).Error());
  }

  std::string verifier = detail::Base64UrlEncode(random_bytes);
  volatile std::byte* wipe = random_bytes.data();
  for (std::size_t i = 0; i < random_bytes.size(); ++i) {
    wipe[i] = std::byte{0};
  }

  auto challenge = DeriveS256Challenge(verifier);
  if (!challenge.Succeeded()) {
    detail::SecureWipe(verifier);
    return WebAuthResult<PkcePair>::Failure(std::move(challenge).Error());
  }

  return WebAuthResult<PkcePair>::Success(
      PkcePair(std::move(verifier), std::move(challenge).Value()));
}

WebAuthResult<std::string> PkcePair::DeriveS256Challenge(std::string_view code_verifier) {
  if (code_verifier.size() < 43 || code_verifier.size() > 128) {
    return detail::Failure<std::string>(
        WebAuthErrorCode::InvalidArgument,
        "PKCE code_verifier length must be between 43 and 128 characters (RFC 7636)");
  }
  for (const char ch : code_verifier) {
    if (!detail::IsRfc7636VerifierChar(static_cast<unsigned char>(ch))) {
      return detail::Failure<std::string>(
          WebAuthErrorCode::InvalidArgument,
          "PKCE code_verifier contains characters outside RFC 7636 unreserved set");
    }
  }

  const auto bytes = std::span<const std::byte>(
      reinterpret_cast<const std::byte*>(code_verifier.data()), code_verifier.size());
  const auto digest = detail::Sha256(bytes);
  return WebAuthResult<std::string>::Success(detail::Base64UrlEncode(digest));
}

namespace {

WebAuthResult<std::string> GenerateRandomToken(std::size_t entropy_bytes, const char* label) {
  if (entropy_bytes < 16 || entropy_bytes > 128) {
    return detail::Failure<std::string>(
        WebAuthErrorCode::InvalidArgument,
        std::string(label) + " entropy_bytes must be between 16 and 128 bytes");
  }
  std::vector<std::byte> random_bytes(entropy_bytes);
  auto rng_result = detail::FillRandomBytes(random_bytes);
  if (!rng_result.Succeeded()) {
    return WebAuthResult<std::string>::Failure(std::move(rng_result).Error());
  }
  std::string token = detail::Base64UrlEncode(random_bytes);
  volatile std::byte* wipe = random_bytes.data();
  for (std::size_t i = 0; i < random_bytes.size(); ++i) {
    wipe[i] = std::byte{0};
  }
  return WebAuthResult<std::string>::Success(std::move(token));
}

} // namespace

WebAuthResult<std::string> GenerateState(std::size_t entropy_bytes) {
  return GenerateRandomToken(entropy_bytes, "state");
}

WebAuthResult<std::string> GenerateNonce(std::size_t entropy_bytes) {
  return GenerateRandomToken(entropy_bytes, "nonce");
}

} // namespace huxerui::webauth
