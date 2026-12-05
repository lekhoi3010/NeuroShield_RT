#pragma once
#include <cstdint>

namespace neuroshield {
/// Simulation limits only; finite positive values and a nonzero timeout required.
struct Limits { double linear=0.5, angular=1.0, linear_accel=0.8, angular_accel=1.5; std::uint64_t timeout_ms=250; };
/// received_ms is assigned by the trusted receiver, never by a remote controller.
struct RobotCommand { std::uint32_t version=1; std::uint64_t sequence=0, received_ms=0; double linear=0, angular=0; };
enum class State { Ready, Stopped };
enum class Fault { None, Version, NonFinite, LinearVelocity, AngularVelocity, Acceleration, Sequence, Timeout, Clock, Recovery, Latched, Malformed, Configuration };
/// Effective actuator output: stopped outputs always contain zero velocities.
struct Output { State state; Fault fault; std::uint64_t sequence; double linear, angular; };
const char* fault_name(Fault fault) noexcept;
/// Single-owner, constant-space portable state machine. Caller supplies monotonic ms.
/// First accepted command must be stationary; call tick periodically without input.
/// Slew is bounded over BOTH receipt and accepted evaluation intervals. At zero
/// elapsed time, velocities must be unchanged exactly. Stop-to-zero is exempt.
class SafetyCore {
 public:
 explicit SafetyCore(std::uint64_t start_ms=0, Limits limits={}) noexcept;
 Output evaluate(const RobotCommand&, std::uint64_t now_ms) noexcept;
 Output tick(std::uint64_t now_ms) noexcept;
 /// Recovery never causes motion. ack and healthy are trusted operator assertions.
 Output recover(const RobotCommand&, std::uint64_t now_ms, bool ack, bool healthy) noexcept;
 Output stop(Fault reason) noexcept;
 Output output() const noexcept;
 private:
 Fault check(const RobotCommand&, std::uint64_t now_ms) const noexcept;
 bool advance(std::uint64_t now_ms) noexcept;
 Limits limits_; State state_=State::Ready; Fault fault_=Fault::None;
 std::uint64_t last_now_, last_command_, last_evaluation_, sequence_=0;
 double linear_=0, angular_=0; bool accepted_=false, configured_=true;
};
}
