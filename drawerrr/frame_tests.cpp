#define NEUROSHIELD_VACUUM_TEST
#include "vacuum.cpp"

int main()
{
    std::cout << std::fixed << std::setprecision(3);

    Vacuum progression;
    progression.step({1, "clear", "person", 0}, true);
    progression.step({4, "clear", "clear", 0, "take"}, true);
    progression.step({3, "clear", "clear", 0, "resume"}, true);
    progression.step({4, "clear", "clear", 0, "take"}, true);
    progression.step({5, "clear", "clear", 0, "resume"}, true);

    Vacuum wide_clock;
    wide_clock.step({42949672, "clear", "person", 0}, true);
    wide_clock.step({42949673, "clear", "clear", 0, "take"}, true);
    wide_clock.step({42949674, "clear", "clear", 0, "resume"}, true);
    wide_clock.step({42949675, "clear", "clear", 0}, true);
    wide_clock.step({4294967295, "clear", "clear", 0, "take"}, true);
    wide_clock.step({max_tick, "clear", "clear", 0, "resume"}, true);
    wide_clock.step({max_tick + 1, "clear", "clear", 0}, true);
    wide_clock.step({std::numeric_limits<std::uint64_t>::max(), "clear", "clear", 0}, true);

    Vacuum invalid_recovery;
    invalid_recovery.step({1, "clear", "person", 0, "take"}, true);
    const auto nan = std::numeric_limits<double>::quiet_NaN();
    const auto infinity = std::numeric_limits<double>::infinity();

    invalid_recovery.step({2, "clear", "clear", 0, "resume", nan}, true);
    invalid_recovery.step({3, "clear", "clear", 0, "resume", infinity}, true);
    invalid_recovery.step({4, "clear", "clear", 0, "resume", -0.51}, true);
    invalid_recovery.step({5, "clear", "clear", 0}, true);
    invalid_recovery.step({6, "clear", "clear", 0, "resume"}, true);
    invalid_recovery.step({7, "clear", "clear", 0}, true);
}
