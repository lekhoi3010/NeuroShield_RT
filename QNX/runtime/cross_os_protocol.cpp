#include "cross_os_protocol.hpp"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <charconv>
#include <cerrno>
#include <cmath>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <unistd.h>

namespace neuroshield::qnx::wire {
namespace {
constexpr char digits[] = "0123456789abcdef";
int nibble(char ch) {
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    return -1;
}
bool read_exact(int fd, unsigned char *data, std::size_t size) {
    std::size_t done = 0;
    while (done < size) {
        const auto n = read(fd, data + done, size - done);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return false;
        done += static_cast<std::size_t>(n);
    }
    return true;
}
bool mac(std::string_view text, const Key &key, std::array<unsigned char, kMacBytes> &result) {
    unsigned int length = 0;
    return HMAC(EVP_sha256(), key.data(), static_cast<int>(key.size()),
                reinterpret_cast<const unsigned char *>(text.data()), text.size(), result.data(),
                &length) != nullptr &&
           length == result.size();
}
} // namespace

bool load_key(const char *path, Key &key) {
    if (!path || !*path)
        return false;
    int flags = O_RDONLY;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    const int fd = open(path, flags);
    if (fd < 0)
        return false;
    struct stat info{};
    bool ok = fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_uid == geteuid() &&
              (info.st_mode & 077) == 0 && info.st_size == static_cast<off_t>(key.size());
    if (ok)
        ok = read_exact(fd, key.data(), key.size());
    close(fd);
    return ok;
}

bool random_hex(std::string &output) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0)
        return false;
    std::array<unsigned char, kNonceBytes> bytes{};
    const bool ok = read_exact(fd, bytes.data(), bytes.size());
    close(fd);
    if (!ok)
        return false;
    output.clear();
    output.reserve(bytes.size() * 2);
    for (unsigned char byte : bytes) {
        output.push_back(digits[byte >> 4]);
        output.push_back(digits[byte & 15]);
    }
    return true;
}

std::string sign(std::string_view canonical, const Key &key) {
    if (canonical.empty() || canonical.size() + 65 > kMaxDatagram || canonical.back() == ' ')
        return {};
    for (unsigned char ch : canonical)
        if (ch < 32 || ch > 126)
            return {};
    std::array<unsigned char, kMacBytes> digest{};
    if (!mac(canonical, key, digest))
        return {};
    std::string packet(canonical);
    packet.push_back(' ');
    packet.reserve(canonical.size() + 65);
    for (unsigned char byte : digest) {
        packet.push_back(digits[byte >> 4]);
        packet.push_back(digits[byte & 15]);
    }
    return packet;
}

bool verify(std::string_view packet, const Key &key, std::string_view &canonical) {
    if (packet.empty() || packet.size() > kMaxDatagram)
        return false;
    const auto separator = packet.rfind(' ');
    if (separator == std::string_view::npos || packet.size() - separator - 1 != 64)
        return false;
    canonical = packet.substr(0, separator);
    if (canonical.empty() || canonical.back() == ' ')
        return false;
    std::array<unsigned char, kMacBytes> provided{}, expected{};
    const auto encoded = packet.substr(separator + 1);
    for (std::size_t i = 0; i < provided.size(); ++i) {
        const int high = nibble(encoded[i * 2]), low = nibble(encoded[i * 2 + 1]);
        if (high < 0 || low < 0)
            return false;
        provided[i] = static_cast<unsigned char>((high << 4) | low);
    }
    return mac(canonical, key, expected) &&
           CRYPTO_memcmp(provided.data(), expected.data(), expected.size()) == 0;
}

bool split(std::string_view canonical, std::array<std::string_view, 12> &fields,
           std::size_t &count) {
    count = 0;
    if (canonical.empty() || canonical.size() > kMaxDatagram - 65)
        return false;
    for (unsigned char ch : canonical)
        if (ch < 32 || ch > 126)
            return false;
    std::size_t start = 0;
    while (start < canonical.size()) {
        if (canonical[start] == ' ' || count == fields.size())
            return false;
        const auto end = canonical.find(' ', start);
        const auto finish = end == std::string_view::npos ? canonical.size() : end;
        fields[count++] = canonical.substr(start, finish - start);
        if (end == std::string_view::npos)
            return true;
        start = end + 1;
    }
    return false;
}

bool valid_hex(std::string_view text, std::size_t bytes) {
    if (text.size() != bytes * 2)
        return false;
    for (char ch : text)
        if (nibble(ch) < 0)
            return false;
    return true;
}

bool parse_u64(std::string_view text, std::uint64_t &value) {
    if (text.empty() || (text.size() > 1 && text.front() == '0'))
        return false;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size();
}

bool parse_finite(std::string_view text, double &value) {
    if (text.empty())
        return false;
    const auto parsed =
        std::from_chars(text.data(), text.data() + text.size(), value, std::chars_format::general);
    return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() &&
           std::isfinite(value);
}

bool valid_session(std::string_view text) {
    return valid_hex(text, 16);
}

bool valid_fault(std::string_view text) {
    constexpr std::string_view faults[] = {
        "None",         "Version",   "NonFinite",    "LinearVelocity", "AngularVelocity",
        "Acceleration", "Sequence",  "Timeout",      "Clock",          "Recovery",
        "Latched",      "Malformed", "Configuration"};
    for (auto fault : faults)
        if (fault == text)
            return true;
    return false;
}
} // namespace neuroshield::qnx::wire
