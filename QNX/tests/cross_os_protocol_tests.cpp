#include "cross_os_protocol.hpp"
#include <array>
#include <cstdlib>
#include <cstdio>
#include <string>
#include <string_view>

using namespace neuroshield::qnx::wire;
namespace {
void require(bool condition, const char *message) {
    if (!condition) {
        std::fprintf(stderr, "FAIL: %s\n", message);
        std::exit(1);
    }
}
} // namespace
int main() {
    Key key{};
    for (std::size_t i = 0; i < key.size(); ++i)
        key[i] = static_cast<unsigned char>(i);
    const std::string canonical =
        "NSR/1 PULL 0123456789abcdef0123456789abcdef 1 00112233445566778899aabbccddeeff";
    const auto packet = sign(canonical, key);
    require(packet ==
                canonical + " 795dca2f75bc7207182d177b7c72db0c9a6127ae2338242420573404eb7247b8",
            "HMAC-SHA256 reference vector");
    std::string_view verified;
    require(verify(packet, key, verified) && verified == canonical,
            "authenticated packet round trip");
    auto changed = packet;
    changed[10] = changed[10] == 'A' ? 'B' : 'A';
    require(!verify(changed, key, verified), "tampered packet rejected");
    Key wrong = key;
    wrong[0] ^= 1;
    require(!verify(packet, wrong, verified), "wrong key rejected");
    require(!verify(std::string(kMaxDatagram + 1, 'x'), key, verified),
            "oversized datagram rejected");
    auto invalid_mac = packet;
    invalid_mac.back() = 'G';
    require(!verify(invalid_mac, key, verified), "non-hex MAC rejected");

    std::array<std::string_view, 12> fields{};
    std::size_t count = 0;
    require(split(canonical, fields, count) && count == 5 && fields[1] == "PULL",
            "strict field split");
    require(!split("NSR/1  PULL x", fields, count), "repeated spaces rejected");
    require(!split("NSR/1 PULL x ", fields, count), "trailing space rejected");
    require(!valid_session("0123456789abcdef0123456789abcdeg"),
            "invalid session alphabet rejected");
    require(valid_session("0123456789abcdef0123456789abcdef"), "valid session accepted");
    require(valid_hex("00112233445566778899aabbccddeeff", 16), "valid one-use nonce accepted");
    require(!valid_hex("001122", 16), "short nonce rejected");

    std::uint64_t integer = 0;
    require(parse_u64("18446744073709551615", integer) && integer == UINT64_MAX,
            "uint64 maximum accepted");
    require(!parse_u64("18446744073709551616", integer), "uint64 overflow rejected");
    require(!parse_u64("01", integer) && !parse_u64("+1", integer),
            "noncanonical integer rejected");
    double number = 0;
    require(parse_finite("-0.125e1", number) && number == -1.25, "finite decimal accepted");
    require(!parse_finite("nan", number) && !parse_finite("inf", number) &&
                !parse_finite("1x", number),
            "non-finite or partial numeric rejected");
    require(valid_fault("Timeout") && !valid_fault("MagicRecovery"), "fault vocabulary allow-list");

    std::string first, second;
    require(random_hex(first) && random_hex(second) && valid_hex(first, kNonceBytes) &&
                first != second,
            "OS random one-use nonce generation");
    std::puts(
        "PASS cross-OS wire primitives: HMAC vector, tamper/key rejection, bounded canonical parsing, sequence/numeric bounds, session/nonce validation");
    return 0;
}
