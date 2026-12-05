#include "safety.hpp"
#include <cmath>
#include <algorithm>
namespace neuroshield {
const char* fault_name(Fault f) noexcept {
 switch(f) {
#define F(x) case Fault::x: return #x;
 F(None) F(Version) F(NonFinite) F(LinearVelocity) F(AngularVelocity) F(Acceleration) F(Sequence) F(Timeout) F(Clock) F(Recovery) F(Latched) F(Malformed) F(Configuration)
#undef F
 } return "Unknown";
}
SafetyCore::SafetyCore(std::uint64_t start, Limits l) noexcept: limits_(l), last_now_(start), last_command_(start), last_evaluation_(start) {
 configured_=std::isfinite(l.linear)&&l.linear>0&&std::isfinite(l.angular)&&l.angular>0&&std::isfinite(l.linear_accel)&&l.linear_accel>0&&std::isfinite(l.angular_accel)&&l.angular_accel>0&&l.timeout_ms>0;
 if(!configured_) stop(Fault::Configuration);
}
Output SafetyCore::output() const noexcept { return {state_,fault_,sequence_,linear_,angular_}; }
Output SafetyCore::stop(Fault reason) noexcept {
 if(state_!=State::Stopped) fault_= reason==Fault::None ? Fault::Latched : reason;
 state_=State::Stopped; linear_=angular_=0; return output();
}
bool SafetyCore::advance(std::uint64_t now) noexcept {
 if(now<last_now_) { stop(Fault::Clock); return false; }
 last_now_=now; return true;
}
Fault SafetyCore::check(const RobotCommand& c,std::uint64_t now) const noexcept {
 if(c.version!=1) return Fault::Version;
 if(!std::isfinite(c.linear)||!std::isfinite(c.angular)) return Fault::NonFinite;
 if(c.received_ms>now||c.received_ms<last_command_) return Fault::Clock;
 if(now-c.received_ms>=limits_.timeout_ms) return Fault::Timeout;
 if(c.sequence==0||c.sequence<=sequence_) return Fault::Sequence;
 if(std::abs(c.linear)>limits_.linear) return Fault::LinearVelocity;
 if(std::abs(c.angular)>limits_.angular) return Fault::AngularVelocity;
 return Fault::None;
}
Output SafetyCore::tick(std::uint64_t now) noexcept {
 if(!advance(now)) return output();
 if(state_==State::Ready && now-last_command_>=limits_.timeout_ms) return stop(Fault::Timeout);
 return output();
}
Output SafetyCore::evaluate(const RobotCommand& c,std::uint64_t now) noexcept {
 tick(now);
 if(state_==State::Stopped) return output();
 auto f=check(c,now); if(f!=Fault::None) return stop(f);
 // Receipt freshness and decision timing are independent. Ticks do not reset
 // the last accepted decision baseline. Long double avoids double intermediate
 // overflow; compare divided changes to the finite configured rate.
 auto elapsed=std::min(c.received_ms-last_command_,now-last_evaluation_);
 if(!accepted_&&(c.linear!=0||c.angular!=0)) return stop(Fault::Acceleration);
 if(elapsed==0) {
  if(c.linear!=linear_||c.angular!=angular_) return stop(Fault::Acceleration);
 } else {
  const long double dt=static_cast<long double>(elapsed)/1000.L;
  if(std::abs(static_cast<long double>(c.linear)-linear_)/dt>limits_.linear_accel ||
     std::abs(static_cast<long double>(c.angular)-angular_)/dt>limits_.angular_accel) return stop(Fault::Acceleration);
 }
 accepted_=true; sequence_=c.sequence; last_command_=c.received_ms; last_evaluation_=now; linear_=c.linear; angular_=c.angular; return output();
}
Output SafetyCore::recover(const RobotCommand& c,std::uint64_t now,bool ack,bool healthy) noexcept {
 if(!advance(now)) return output();
 if(!configured_) return stop(Fault::Configuration);
 auto f=check(c,now);
 if(state_!=State::Stopped||!ack||!healthy||c.linear!=0||c.angular!=0||f!=Fault::None) return stop(Fault::Recovery);
 state_=State::Ready; fault_=Fault::None; sequence_=c.sequence; last_command_=c.received_ms; last_evaluation_=now; linear_=angular_=0; accepted_=true; return output();
}
}
