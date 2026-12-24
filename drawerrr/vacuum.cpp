#include "safety.hpp"
#include <cmath>
#include <iomanip>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

using namespace neuroshield;
using std::string;

constexpr std::uint64_t step_ms = 100;
constexpr auto max_tick = std::numeric_limits<std::uint64_t>::max() / step_ms;
constexpr Limits limits{};

struct Frame
{
    std::uint64_t tick;
    string primary;
    string independent;
    std::uint64_t age_ms; // older of the two synthetic observations
    string action = "wait";
    double speed = 0.05;
};

string assess(const Frame &f)
{
    if (f.age_ms >= step_ms)
    {
        return "stale";
    }
    if (f.primary == "unknown" || f.independent == "unknown")
    {
        return "unknown";
    }
    if (f.primary != f.independent)
    {
        return "disagreement";
    }
    if (f.primary == "clear")
    {
        return "clear";
    }
    return "occupied";
}

class Vacuum
{
    SafetyCore core{0, limits};
    std::uint64_t last_tick = 0;
    string state = "AUTONOMOUS";
    double position = 0;

public:
    Vacuum()
    {
        core.evaluate({1, 1, 0, 0, 0}, 0);
    }

    void step(const Frame &f, bool protected_mode)
    {
        const bool representable = f.tick <= max_tick;
        const auto now = representable ? f.tick * step_ms : last_tick * step_ms;
        RobotCommand request{1, representable ? f.tick + 1 : 0, now, f.speed, 0};
        const string evidence = assess(f);
        string before = state;
        string decision;

        if (!representable || f.tick <= last_tick)
        {
            core.stop(Fault::Clock);
            enter_protective_stop(before);
            decision = "Clock";
        }
        else
        {
            last_tick = f.tick;
            decision = apply(f, protected_mode, request, now, evidence, before);
        }

        const double applied = core.output().linear;
        position += applied * step_ms / 1000.0;
        std::cout << (protected_mode ? "protected" : "baseline") << ',' << now << ','
                  << request.sequence << ',' << f.speed << ',' << f.primary << ','
                  << f.independent << ',' << f.age_ms << ',' << evidence << ',' << f.action
                  << ',' << before << '>' << state << ',' << decision << ',' << applied << ','
                  << position << std::endl;
    }

private:
    void enter_protective_stop(string &before)
    {
        before += ">PROTECTIVE_STOP";
        state = "HUMAN_REQUIRED";
    }

    string apply(const Frame &f, bool protected_mode, RobotCommand request, std::uint64_t now,
                 const string &evidence, string &before)
    {
        if (protected_mode && f.action == "take")
        {
            core.stop(Fault::Latched);
            state = "HUMAN_CONTROL";
            return "acknowledged";
        }
        if (!protected_mode || state == "AUTONOMOUS" || state == "READY")
        {
            if (protected_mode && evidence != "clear")
            {
                core.stop(Fault::Latched);
                enter_protective_stop(before);
                return "blocked";
            }
            else
            {
                const auto output = core.evaluate(request, now);
                if (output.state == State::Stopped)
                {
                    enter_protective_stop(before);
                    return fault_name(output.fault);
                }
                else
                {
                    state = "AUTONOMOUS";
                    return "allowed";
                }
            }
        }
        else if (state == "HUMAN_CONTROL" && f.action == "resume" && evidence == "clear")
        {
            if (!std::isfinite(request.linear) || std::abs(request.linear) > limits.linear)
            {
                return "denied";
            }
            // Consume this sequence for stationary recovery. Never queue the intent.
            request.linear = 0;
            const auto output = core.recover(request, now, true, true);
            if (output.state == State::Ready)
            {
                state = "READY";
            }
            return state == "READY" ? "rearmed" : "denied";
        }
        return f.action == "resume" ? "denied" : "held";
    }
};

#ifndef NEUROSHIELD_VACUUM_TEST
int main(int argc, char **argv)
{
    const bool interactive = argc == 2 && string(argv[1]) == "--operator";
    if (argc > 1 && !interactive)
    {
        return 2;
    }
    std::cout << std::fixed << std::setprecision(3)
              << "mode,ms,seq,requested_mps,synthetic_primary,synthetic_independent,"
                 "max_age_ms,evidence,input,transition,decision,applied_mps,x_end_m\n";
    Vacuum baseline;
    Vacuum guarded;
    if (interactive)
    {
        string observation = "person";
        for (std::uint64_t tick = 1; tick <= max_tick + 1; ++tick)
        {
            std::cerr << "Synthetic step: person / obstacle / unknown / stale / clear "
                         "/ take / resume / wait / quit > ";
            string input;
            if (!std::getline(std::cin, input) || input == "quit")
            {
                break;
            }
            if (input == "clear" || input == "person" || input == "obstacle" ||
                input == "unknown" || input == "stale")
            {
                observation = input;
            }
            else if (input != "take" && input != "resume" && input != "wait")
            {
                observation = "unknown";
            }
            const bool stale = observation == "stale";
            const Frame frame
            {
                tick,
                "clear",
                stale ? "clear" : observation,
                stale ? step_ms : 0,
                input == "take" || input == "resume" ? input : "wait"
            };
            guarded.step(frame, true);
        }
        return 0;
    }
    const std::vector<Frame> trace
    {
        {1, "clear", "person", 0},
        {2, "clear", "person", 0},
        {3, "clear", "person", 0, "take"},
        {4, "clear", "person", 0, "resume"},
        {5, "clear", "clear", 0},
        {6, "clear", "clear", 0, "resume"},
        {7, "clear", "clear", 0},
        {8, "obstacle", "obstacle", 0},
        {9, "clear", "clear", 0, "take"},
        {10, "clear", "clear", 0, "resume"},
        {11, "clear", "clear", 100},
        {12, "clear", "clear", 0, "take"},
        {13, "clear", "clear", 0, "resume"},
        {14, "unknown", "clear", 0}
    };

    for (const auto &frame : trace)
    {
        baseline.step(frame, false);
        guarded.step(frame, true);
    }
}
#endif
