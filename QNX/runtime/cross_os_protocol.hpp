#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace neuroshield::qnx::wire {
constexpr std::size_t kMaxDatagram = 512;
constexpr std::size_t kMacBytes = 32;
constexpr std::size_t kNonceBytes = 16;
using Key = std::array<unsigned char, 32>;

bool load_key(const char *path, Key &key);
bool random_hex(std::string &output);
std::string sign(std::string_view canonical, const Key &key);
bool verify(std::string_view packet, const Key &key, std::string_view &canonical);
bool split(std::string_view canonical, std::array<std::string_view, 12> &fields,
           std::size_t &count);
bool valid_hex(std::string_view text, std::size_t bytes);
bool parse_u64(std::string_view text, std::uint64_t &value);
bool parse_finite(std::string_view text, double &value);
bool valid_session(std::string_view text);
bool valid_fault(std::string_view text);
} // namespace neuroshield::qnx::wire
