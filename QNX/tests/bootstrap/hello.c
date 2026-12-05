#include <stdio.h>
#include <time.h>
#include <sys/utsname.h>

int main(void) {
    struct utsname os;
    struct timespec now, resolution;
    if (uname(&os) || clock_gettime(CLOCK_MONOTONIC, &now) ||
        clock_getres(CLOCK_MONOTONIC, &resolution)) {
        perror("bootstrap");
        return 1;
    }
    printf("NeuroShield bootstrap C; OS=%s release=%s machine=%s\n",
           os.sysname, os.release, os.machine);
    printf("monotonic=%lld.%09ld resolution=%lld.%09ld seconds\n",
           (long long)now.tv_sec, now.tv_nsec,
           (long long)resolution.tv_sec, resolution.tv_nsec);
    return 0;
}
