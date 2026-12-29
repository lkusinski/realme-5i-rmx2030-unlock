#define _GNU_SOURCE
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/wait.h>
#include <time.h>

/* UMH runs with no fscrypt keyring, so /data O_CREAT fails with ENOKEY.
 * All control files live on /dev (devtmpfs), where the root helper can
 * create 0666 files.  Shell-side symlinks in /data/local/tmp point here. */
#define DEV_RCMD "/dev/rcmd"
#define DEV_ROUT "/dev/rout"
#define DEV_ROUT_TMP "/dev/rout.tmp"
#define DEV_MARKER "/dev/root_marker"
#define DEV_LOCK "/dev/root_daemon.lock"

static void marker(const char *s) {
  int fd = open(DEV_MARKER, O_WRONLY | O_CREAT | O_APPEND, 0666);
  if (fd >= 0) {
    (void)!write(fd, s, strlen(s));
    close(fd);
  }
  chmod(DEV_MARKER, 0666);
}

static void daemon_loop(void) {
  /* make sure the command inbox exists and is world-writable */
  int cf = open(DEV_RCMD, O_RDWR | O_CREAT, 0666);
  if (cf >= 0) { fchmod(cf, 0666); close(cf); }

  for (;;) {
    struct stat st;
    if (stat(DEV_RCMD, &st) == 0 && st.st_size > 0) {
      usleep(30000);
      int fd = open(DEV_RCMD, O_RDWR);
      if (fd >= 0) {
        char cmd[4096];
        ssize_t n = read(fd, cmd, sizeof(cmd) - 1);
        /* clear the inbox in place (shell cannot unlink/create in /dev) */
        if (ftruncate(fd, 0) != 0) { /* ignore */ }
        close(fd);
        if (n > 0) {
          cmd[n] = 0;
          int ofd = open(DEV_ROUT_TMP, O_WRONLY | O_CREAT | O_TRUNC, 0666);
          if (ofd >= 0) fchmod(ofd, 0666);
          pid_t c = fork();
          if (c == 0) {
            if (ofd >= 0) { dup2(ofd, 1); dup2(ofd, 2); }
            execl("/system/bin/sh", "sh", "-c", cmd, (char *)NULL);
            _exit(127);
          }
          if (ofd >= 0) close(ofd);
          if (c > 0) waitpid(c, NULL, 0);
          rename(DEV_ROUT_TMP, DEV_ROUT);
          chmod(DEV_ROUT, 0666);
        }
      }
    }
    usleep(100000);
  }
}

int main(int argc, char **argv) {
  (void)argc; (void)argv;
  char mb[128];
  snprintf(mb, sizeof(mb), "helper pid=%d uid=%d euid=%d\n",
           getpid(), getuid(), geteuid());
  marker(mb);
  pid_t p = fork();
  if (p == 0) {
    setsid();
    int lfd = open(DEV_LOCK, O_CREAT | O_RDWR, 0666);
    if (lfd < 0 || flock(lfd, LOCK_EX | LOCK_NB) != 0) _exit(0);
    close(0); close(1); close(2);
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
      dup2(devnull, 0); dup2(devnull, 1); dup2(devnull, 2);
      if (devnull > 2) close(devnull);
    }
    daemon_loop();
    _exit(0);
  }
  if (p > 0) {
    usleep(100000);
    snprintf(mb, sizeof(mb), "daemon-start pid=%d\n", p);
    marker(mb);
  }
  return 0;
}
