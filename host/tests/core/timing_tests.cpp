#include "safety.hpp"
#include <cmath>
#include <iostream>
#include <stdexcept>
#include <string>
using namespace neuroshield;
void require(bool b) {
    if (!b)
        throw std::runtime_error("timing assertion failed");
}
RobotCommand command(std::uint64_t seq, std::uint64_t received, double v = 0, double w = 0) {
    return {1, seq, received, v, w};
}
void stopped(Output o, Fault fault) {
    require(o.state == State::Stopped && o.fault == fault && o.linear == 0 && o.angular == 0);
}
int main(int argc, char **argv) {
    try {
        require(argc == 2);
        const std::string name = argv[1];
        SafetyCore s;
        require(s.evaluate(command(1, 0), 0).state == State::Ready);
        if (name == "delayed_linear" || name == "delayed_angular") {
            bool linear = name == "delayed_linear";
            auto a = s.evaluate(command(2, 100, linear ? .08 : 0, linear ? 0 : .14), 200);
            require(a.state == State::Ready);
            stopped(s.evaluate(command(3, 200, linear ? .16 : 0, linear ? 0 : .28), 201),
                    Fault::Acceleration);
        } else if (name == "irregular") {
            require(s.evaluate(command(2, 30, .01, .02), 80).state == State::Ready);
            require(s.evaluate(command(3, 100, .04, .07), 140).state == State::Ready);
            stopped(s.evaluate(command(4, 110, .041, .08), 141), Fault::Acceleration);
        } else if (name == "receipt_bound") {
            require(s.evaluate(command(2, 100, .05, .1), 100).state == State::Ready);
            stopped(s.evaluate(command(3, 101, .06, .11), 200), Fault::Acceleration);
        } else if (name == "equal_unchanged") {
            require(s.evaluate(command(2, 100, .05, .1), 100).state == State::Ready);
            require(s.evaluate(command(3, 100, .05, .1), 100).state == State::Ready);
        } else if (name == "equal_linear" || name == "equal_angular") {
            stopped(s.evaluate(command(2, 0, name == "equal_linear" ? 5e-13 : 0,
                                       name == "equal_angular" ? 5e-13 : 0),
                               0),
                    Fault::Acceleration);
        } else if (name == "regressing_now") {
            s.evaluate(command(2, 100, .05, .1), 100);
            stopped(s.evaluate(command(3, 100, .05, .1), 99), Fault::Clock);
        } else if (name == "regressing_receipt") {
            s.evaluate(command(2, 100, .05, .1), 100);
            stopped(s.evaluate(command(3, 99, .05, .1), 101), Fault::Clock);
        } else if (name == "future_receipt") {
            stopped(s.evaluate(command(2, 101), 100), Fault::Clock);
        } else if (name == "rapid_linear" || name == "rapid_angular") {
            s.evaluate(command(2, 100, .05, .1), 100);
            stopped(s.evaluate(command(3, 101, name == "rapid_linear" ? .06 : .05,
                                       name == "rapid_angular" ? .11 : .1),
                               101),
                    Fault::Acceleration);
        } else if (name == "ticks") {
            s.tick(99);
            require(s.evaluate(command(2, 100, .05, .1), 100).state == State::Ready);
        } else if (name == "recovery_baseline") {
            s.stop(Fault::Latched);
            require(s.recover(command(2, 100), 200, true, true).state == State::Ready);
            stopped(s.evaluate(command(3, 200, .01, .02), 201), Fault::Acceleration);
        } else if (name == "negative_limits") {
            require(s.evaluate(command(2, 100, -.05, -.1), 100).state == State::Ready);
            stopped(s.evaluate(command(3, 101, -.06, -.1), 101), Fault::Acceleration);
        } else if (name == "configuration_matrix") {
            for (int field = 0; field < 4; ++field)
                for (double invalid :
                     {0., -1., static_cast<double>(INFINITY), static_cast<double>(NAN)}) {
                    Limits l;
                    double *values[] = {&l.linear, &l.angular, &l.linear_accel, &l.angular_accel};
                    *values[field] = invalid;
                    SafetyCore bad(0, l);
                    stopped(bad.output(), Fault::Configuration);
                    stopped(bad.recover(command(1, 0), 0, true, true), Fault::Configuration);
                }
            Limits l;
            l.timeout_ms = 0;
            SafetyCore bad(0, l);
            stopped(bad.output(), Fault::Configuration);
        } else
            throw std::runtime_error("unknown timing case");
        std::cout << name << " PASS\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
