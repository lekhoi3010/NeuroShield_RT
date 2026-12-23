#include "safety.hpp"
#include <cmath>
#include <iostream>
#include <stdexcept>
#include <string>
using namespace neuroshield;
void require(bool b) {
    if (!b)
        throw std::runtime_error("assertion failed");
}
int main(int argc, char **argv) {
    try {
        require(argc == 2);
        std::string t = argv[1];
        SafetyCore s;
        auto c = [](std::uint64_t seq, std::uint64_t ms, double v = 0, double w = 0) {
            return RobotCommand{1, seq, ms, v, w};
        };
        auto stopped = [](Output o, Fault f) {
            require(o.state == State::Stopped && o.fault == f && o.linear == 0 && o.angular == 0);
        };
        require(s.evaluate(c(1, 0), 0).state == State::Ready);
        if (t == "valid") {
            auto o = s.evaluate(c(2, 100, .05, .1), 100);
            require(o.state == State::Ready && o.linear == .05 && o.angular == .1);
        } else if (t == "linear")
            stopped(s.evaluate(c(2, 100, .51), 100), Fault::LinearVelocity);
        else if (t == "angular")
            stopped(s.evaluate(c(2, 100, 0, 1.01), 100), Fault::AngularVelocity);
        else if (t == "accel")
            stopped(s.evaluate(c(2, 100, .09), 100), Fault::Acceleration);
        else if (t == "angular_accel")
            stopped(s.evaluate(c(2, 100, 0, .16), 100), Fault::Acceleration);
        else if (t == "nan")
            stopped(s.evaluate(c(2, 100, NAN), 100), Fault::NonFinite);
        else if (t == "inf") {
            stopped(s.evaluate(c(2, 100, 0, INFINITY), 100), Fault::NonFinite);
            SafetyCore a;
            a.evaluate(c(1, 0), 0);
            stopped(a.evaluate(c(2, 100, -INFINITY), 100), Fault::NonFinite);
        } else if (t == "duplicate")
            stopped(s.evaluate(c(1, 100), 100), Fault::Sequence);
        else if (t == "outdated") {
            s.evaluate(c(5, 100), 100);
            stopped(s.evaluate(c(2, 150), 150), Fault::Sequence);
        } else if (t == "timeout") {
            require(s.tick(249).state == State::Ready);
            stopped(s.tick(250), Fault::Timeout);
        } else if (t == "latch") {
            s.stop(Fault::Malformed);
            stopped(s.evaluate(c(2, 100), 100), Fault::Malformed);
            stopped(s.tick(101), Fault::Malformed);
        } else if (t == "bad_recovery") {
            s.stop(Fault::Malformed);
            require(s.recover(c(2, 100), 100, false, true).state == State::Stopped);
            require(s.recover(c(2, 100), 100, true, false).state == State::Stopped);
            require(s.recover(c(2, 100, .01), 100, true, true).state == State::Stopped);
            require(s.recover(c(1, 100), 100, true, true).state == State::Stopped);
            require(s.recover(c(2, 100), 400, true, true).state == State::Stopped);
        } else if (t == "recovery") {
            s.stop(Fault::Malformed);
            auto o = s.recover(c(2, 100), 100, true, true);
            require(o.state == State::Ready && o.linear == 0 && o.angular == 0);
            require(s.evaluate(c(3, 200, .05), 200).state == State::Ready);
        } else if (t == "version") {
            auto x = c(2, 100);
            x.version = 2;
            stopped(s.evaluate(x, 100), Fault::Version);
        } else if (t == "clock") {
            s.tick(100);
            stopped(s.tick(99), Fault::Clock);
            SafetyCore a;
            stopped(a.evaluate(c(1, 1), 0), Fault::Clock);
        } else if (t == "stale") {
            s.tick(100);
            stopped(s.evaluate(c(2, 0), 250), Fault::Timeout);
        } else if (t == "initial") {
            SafetyCore a;
            stopped(a.evaluate(c(1, 100, .01), 100), Fault::Acceleration);
        } else if (t == "config") {
            Limits l;
            l.linear = NAN;
            SafetyCore a(0, l);
            stopped(a.output(), Fault::Configuration);
            require(a.recover(c(1, 0), 0, true, true).state == State::Stopped);
        } else if (t == "boundary") {
            require(s.evaluate(c(2, 100, .08, .15), 100).state == State::Ready);
            stopped(s.evaluate(c(3, 100, .081, .15), 100), Fault::Acceleration);
        } else
            throw std::runtime_error("unknown test");
        std::cout << t << " PASS\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
