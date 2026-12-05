#include <iostream>
#include <string_view>
#include <time.h>
#include <sys/utsname.h>

int main() {
    constexpr std::string_view title = "NeuroShield bootstrap C++17";
    utsname os{};
    timespec now{}, resolution{};
    if (uname(&os) || clock_gettime(CLOCK_MONOTONIC, &now) ||
        clock_getres(CLOCK_MONOTONIC, &resolution)) {
        std::cerr << "bootstrap platform call failed\n";
        return 1;
    }
    std::cout << title << "; OS=" << os.sysname << " release=" << os.release
              << " machine=" << os.machine << "; __cplusplus=" << __cplusplus << '\n'
              << "monotonic_sec=" << now.tv_sec << " monotonic_nsec=" << now.tv_nsec
              << " resolution_sec=" << resolution.tv_sec
              << " resolution_nsec=" << resolution.tv_nsec << '\n';
    return 0;
}
