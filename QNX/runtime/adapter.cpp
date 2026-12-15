#include "adapter.hpp"
#ifdef NEUROSHIELD_SIMULATION_ONLY
#include "simulation_policy.hpp"
#endif
#include <array>
#include <charconv>
#include <limits>

namespace neuroshield::qnx {
namespace {
struct Fields {
    std::array<std::string_view, 8> values{};
    std::size_t size = 0;
    bool valid = true;
    explicit Fields(std::string_view text) {
        if (text.empty() || text.size() > 256) {
            valid = false;
            return;
        }
        for (unsigned char ch : text) {
            if (ch < 32 || ch > 126) {
                valid = false;
                return;
            }
        }
        while (!text.empty()) {
            if (text.front() == ' ') {
                text.remove_prefix(1);
                continue;
            }
            const auto end = text.find(' ');
            if (size == values.size()) {
                valid = false;
                return;
            }
            values[size++] = text.substr(0, end);
            if (end == std::string_view::npos)
                break;
            text.remove_prefix(end);
        }
    }
};
template <class T> bool integer(std::string_view s, T &result) {
    const auto r = std::from_chars(s.data(), s.data() + s.size(), result);
    return r.ec == std::errc{} && r.ptr == s.data() + s.size();
}
bool number(std::string_view s, double &result) {
    const auto r =
        std::from_chars(s.data(), s.data() + s.size(), result, std::chars_format::general);
    return r.ec == std::errc{} && r.ptr == s.data() + s.size();
}
} // namespace
bool valid_session(std::string_view s) {
    return s.size() == 32 && s.find_first_not_of("0123456789abcdef") == std::string_view::npos;
}
Adapter::Adapter(std::string session, std::uint64_t start, SimulationLease *simulation,
                 bool zero_only)
    : simulation_(simulation), zero_only_(zero_only), session_(session), core_(start) {
    if (!valid_session(session_))
        core_.stop(Fault::Configuration);
}
Output Adapter::command(std::string_view text, std::uint64_t now) {
    const Fields f(text);
    if (f.valid && f.size == 1 && f.values[0] == "STOP")
        return core_.stop(Fault::Latched);
    RobotCommand c{};
    c.received_ms = now;
    if (!f.valid || f.size != 6 || f.values[0] != "CMD" || f.values[2] != session_ ||
        !integer(f.values[1], c.version) || !integer(f.values[3], c.sequence) ||
        !number(f.values[4], c.linear) || !number(f.values[5], c.angular))
        return core_.stop(Fault::Malformed);
    auto out = core_.evaluate(c, now);
    return gate(out);
}
Output Adapter::control(std::string_view text, std::uint64_t now) {
    const Fields f(text);
    if (f.valid && f.size == 1 && f.values[0] == "STOP")
        return core_.stop(Fault::Latched);
    RobotCommand c{};
    c.received_ms = now;
    if (!f.valid || f.size != 7 || f.values[0] != "RECOVER" || !integer(f.values[1], c.version) ||
        !integer(f.values[2], c.sequence) || !number(f.values[3], c.linear) ||
        !number(f.values[4], c.angular) || (f.values[5] != "0" && f.values[5] != "1") ||
        (f.values[6] != "0" && f.values[6] != "1"))
        return core_.stop(Fault::Malformed);
    return gate(core_.recover(c, now, f.values[5] == "1", f.values[6] == "1"));
}
Output Adapter::gate(Output out) {
#ifdef NEUROSHIELD_SIMULATION_ONLY
    if (simulation_) {
        if (out.state == State::Stopped) {
            simulation_->close();
            return out;
        }
        const auto fault = simulation_->check(out.linear, out.angular);
        if (fault != Fault::None)
            return core_.stop(fault);
        if (zero_only_ && (out.linear != 0 || out.angular != 0)) {
            simulation_->close();
            return core_.stop(Fault::Recovery);
        }
        return out;
    }
#endif
    if (out.linear != 0 || out.angular != 0)
        return core_.stop(Fault::Recovery);
    return out;
}
Output Adapter::tick(std::uint64_t now) {
    return gate(core_.tick(now));
}

} // namespace neuroshield::qnx
