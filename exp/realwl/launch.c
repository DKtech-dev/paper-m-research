/* PREREG-W launcher: give the traced workload a descriptor table the engine knows exactly in every
 * configuration. It closes every inherited fd with close() (enumerated from /proc/self/fd) and reopens
 * 0/1/2 with plain open() (no O_CLOEXEC); close and open are captured in all configurations, so no engine
 * entry predates the trace. Usage: launch <out> <cmd...> */
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int fds[4096], n = 0;
    DIR *d = opendir("/proc/self/fd");
    if (!d) return 111;
    struct dirent *e;
    while ((e = readdir(d)) && n < 4096)
        if (e->d_name[0] != '.') fds[n++] = atoi(e->d_name);
    int dfd = dirfd(d);
    closedir(d);
    for (int i = 0; i < n; i++)
        if (fds[i] != dfd) close(fds[i]);
    if (open("/dev/null", O_RDONLY) != 0) return 112;
    if (open(argv[1], O_WRONLY | O_CREAT | O_APPEND, 0644) != 1) return 113;
    if (open(argv[1], O_WRONLY | O_CREAT | O_APPEND, 0644) != 2) return 114;
    execvp(argv[2], argv + 2);
    return 115;
}
