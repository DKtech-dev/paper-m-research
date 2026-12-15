/* PREREG-W4 launcher. Closes every inherited fd with close(), reopens 0 with open("/dev/null").
 * STDIO=file (default): opens <out> twice with open() for 1 and 2, as in W3.
 * STDIO=pipe: creates a pipe for 1 and 2 (as a container runtime would) and forks a drain process that
 * copies it to <out>; the drain closes its write end once and never execs (launcher bookkeeping). Usage: launch2 <out> <cmd...> */
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    int fds[4096], n = 0; DIR *d = opendir("/proc/self/fd"); if (!d) return 111;
    struct dirent *e; while ((e = readdir(d)) && n < 4096) if (e->d_name[0] != '.') fds[n++] = atoi(e->d_name);
    int dfd = dirfd(d); closedir(d);
    for (int i = 0; i < n; i++) if (fds[i] != dfd) close(fds[i]);
    if (open("/dev/null", O_RDONLY) != 0) return 112;
    const char *m = getenv("STDIO");
    if (m && strcmp(m, "pipe") == 0) {
        int p[2]; if (pipe(p) != 0 || p[0] != 1 || p[1] != 2) return 116;   /* read end 1, write end 2 */
        pid_t c = fork();
        if (c == 0) {                       /* drain: read end (1) -> <out>; closes its copy of the write end, never execs */
            close(2);
            int o = open(argv[1], O_WRONLY | O_CREAT | O_APPEND, 0644); char b[4096]; ssize_t k;
            while ((k = read(1, b, sizeof b)) > 0) if (write(o, b, k) < 0) break;
            _exit(0);
        }
        if (dup2(2, 1) != 1) return 117;    /* parent: 1 and 2 are both the write end */
    } else {
        if (open(argv[1], O_WRONLY | O_CREAT | O_APPEND, 0644) != 1) return 113;
        if (open(argv[1], O_WRONLY | O_CREAT | O_APPEND, 0644) != 2) return 114;
    }
    execvp(argv[2], argv + 2); return 115;
}
