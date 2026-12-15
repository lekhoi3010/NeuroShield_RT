#include "safety.hpp"

#include <algorithm>
#include <cmath>

namespace neuroshield {

const char *fault_name(Fault fault) noexcept {
    switch (fault) {
    case Fault::None:
        return "None";
    case Fault::Version:
        return "Version";
    case Fault::NonFinite:
        return "NonFinite";
    case Fault::LinearVelocity:
        return "LinearVelocity";
    case Fault::AngularVelocity:
        return "AngularVelocity";
    case Fault::Acceleration:
        return "Acceleration";
    case Fault::Sequence:
        return "Sequence";
    case Fault::Timeout:
        return "Timeout";
    case Fault::Clock:
        return "Clock";
    case Fault::Recovery:
        return "Recovery";
    case Fault::Latched:
        return "Latched";
    case Fault::Malformed:
        return "Malformed";
    case Fault::Configuration:
        return "Configuration";
    }
    return "Unknown";
}

SafetyCore::SafetyCore(std::uint64_t start_ms, Limits limits) noexcept
    : limits_(limits), last_now_(start_ms), last_command_(start_ms), last_evaluation_(start_ms) {
    configured_ =
        std::isfinite(limits.linear) && limits.linear > 0 && std::isfinite(limits.angular) &&
        limits.angular > 0 && std::isfinite(limits.linear_accel) && limits.linear_accel > 0 &&
        std::isfinite(limits.angular_accel) && limits.angular_accel > 0 && limits.timeout_ms > 0;
    if (!configured_) {
        stop(Fault::Configuration);
    }
}

Output SafetyCore::output() const noexcept {
    return {state_, fault_, sequence_, linear_, angular_};
}

Output SafetyCore::stop(Fault reason) noexcept {
    if (state_ != State::Stopped) {
        fault_ = reason == Fault::None ? Fault::Latched : reason;
    }
    state_ = State::Stopped;
    angular_ = 0;
    linear_ = 0;
    return output();
}

bool SafetyCore::advance(std::uint64_t now_ms) noexcept {
    if (now_ms < last_now_) {
        stop(Fault::Clock);
        return false;
    }
    last_now_ = now_ms;
    return true;
}

Fault SafetyCore::check(const RobotCommand &command, std::uint64_t now_ms) const noexcept {
    if (command.version != 1) {
        return Fault::Version;
    }
    if (!std::isfinite(command.linear) || !std::isfinite(command.angular)) {
        return Fault::NonFinite;
    }
    if (command.received_ms > now_ms || command.received_ms < last_command_) {
        return Fault::Clock;
    }
    if (now_ms - command.received_ms >= limits_.timeout_ms) {
        return Fault::Timeout;
    }
    if (command.sequence == 0 || command.sequence <= sequence_) {
        return Fault::Sequence;
    }
    if (std::abs(command.linear) > limits_.linear) {
        return Fault::LinearVelocity;
    }
    if (std::abs(command.angular) > limits_.angular) {
        return Fault::AngularVelocity;
    }
    return Fault::None;
}

Output SafetyCore::tick(std::uint64_t now_ms) noexcept {
    if (!advance(now_ms)) {
        return output();
    }
    if (state_ == State::Ready && now_ms - last_command_ >= limits_.timeout_ms) {
        return stop(Fault::Timeout);
    }
    return output();
}

Output SafetyCore::evaluate(const RobotCommand &command, std::uint64_t now_ms) noexcept {
    tick(now_ms);
    if (state_ == State::Stopped) {
        return output();
    }

    const auto fault = check(command, now_ms);
    if (fault != Fault::None) {
        return stop(fault);
    }

    // Receipt freshness and decision timing are independent. Ticks leave the
    // last accepted decision baseline intact. Long double keeps the rate
    // calculation from overflowing a double intermediate.
    const auto elapsed_ms =
        std::min(command.received_ms - last_command_, now_ms - last_evaluation_);
    if (!accepted_ && (command.linear != 0 || command.angular != 0)) {
        return stop(Fault::Acceleration);
    }
    if (elapsed_ms == 0) {
        if (command.linear != linear_ || command.angular != angular_) {
            return stop(Fault::Acceleration);
        }
    } else {
        const long double elapsed_seconds = static_cast<long double>(elapsed_ms) / 1000.L;
        if (std::abs(static_cast<long double>(command.linear) - linear_) / elapsed_seconds >
                limits_.linear_accel ||
            std::abs(static_cast<long double>(command.angular) - angular_) / elapsed_seconds >
                limits_.angular_accel) {
            return stop(Fault::Acceleration);
        }
    }

    accepted_ = true;
    sequence_ = command.sequence;
    last_command_ = command.received_ms;
    last_evaluation_ = now_ms;
    linear_ = command.linear;
    angular_ = command.angular;
    return output();
}

Output SafetyCore::recover(const RobotCommand &command, std::uint64_t now_ms, bool ack,
                           bool healthy) noexcept {
    if (!advance(now_ms)) {
        return output();
    }
    if (!configured_) {
        return stop(Fault::Configuration);
    }

    const auto fault = check(command, now_ms);
    if (state_ != State::Stopped || !ack || !healthy || command.linear != 0 ||
        command.angular != 0 || fault != Fault::None) {
        return stop(Fault::Recovery);
    }

    state_ = State::Ready;
    fault_ = Fault::None;
    sequence_ = command.sequence;
    last_command_ = command.received_ms;
    last_evaluation_ = now_ms;
    angular_ = 0;
    linear_ = 0;
    accepted_ = true;
    return output();
}

} // namespace neuroshield
