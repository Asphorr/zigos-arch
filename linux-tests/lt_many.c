// lt_many — a great many tasks at once: threads that all wait on one word,
// each on its own, and on the clock; children by the hundred, in one group,
// stopped, continued and killed together; a storm of short ones; groups that
// fork while they are killed; and the most tasks there may be, twice. All of it again after each, so a slot, a pid or
// a wait that is not given back shows.
// `lt_many N` takes N at a time instead of what the machine is good for.
// Run by boot mode 19 (src/test/linux_selftest.zig); exit 0 = every check
// passed, else the number of the first failed check.

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <linux/futex.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int check_no;

// A line in one write: the kernel log takes each write for a line.
static void say(const char *f, ...) {
    char line[200];
    va_list a;
    va_start(a, f);
    int n = vsnprintf(line, sizeof line, f, a);
    va_end(a);
    if (write(1, line, n) != n) _exit(255);
}

#define CHECK(cond, what)                                                   \
    do {                                                                    \
        check_no++;                                                         \
        if (!(cond)) {                                                      \
            say("lt_many: FAIL %d %s (errno %d)\n", check_no, what, errno); \
            _exit(check_no);                                                \
        }                                                                   \
    } while (0)

#define MOST 40000
static pthread_t th[MOST];
static int tids[MOST];
static pid_t kids[MOST];
static pthread_attr_t small;

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static double since; // the start of the part being timed
static void took(const char *what, long n) {
    double s = now() - since;
    say("lt_many: %-34s %6ld in %6.0f ms, %5.0f us each\n", what, n, s * 1e3, s * 1e6 / n);
    since = now();
}

static long futex(_Atomic int *w, int op, int val) {
    return syscall(SYS_futex, w, op | FUTEX_PRIVATE_FLAG, val, NULL, NULL, 0);
}

static int by_value(const void *a, const void *b) {
    return *(const int *)a - *(const int *)b;
}

static int distinct(int *v, int n) {
    qsort(v, n, sizeof *v, by_value);
    for (int i = 1; i < n; i++)
        if (v[i] == v[i - 1]) return 0;
    return 1;
}

// --- all on one word ---------------------------------------------------------

static _Atomic int gate, in_wait, woken;

static void *at_gate(void *a) {
    tids[(intptr_t)a] = syscall(SYS_gettid);
    atomic_fetch_add(&in_wait, 1);
    while (atomic_load(&gate) == 0) futex(&gate, FUTEX_WAIT, 0);
    atomic_fetch_add(&woken, 1);
    return a;
}

// How many of `n` threads there was room for; why not the next, in errno.
static int make(int n, void *(*f)(void *)) {
    for (int i = 0; i < n; i++) {
        int e = pthread_create(&th[i], &small, f, (void *)(intptr_t)i);
        if (e != 0) {
            errno = e;
            return i;
        }
    }
    return n;
}

static void join(int n) {
    for (int i = 0; i < n; i++) {
        void *r = NULL;
        pthread_join(th[i], &r);
        if ((intptr_t)r != i) CHECK(0, "a thread's result is its own");
    }
}

static int count_dir(const char *path, int *ordered) {
    DIR *d = opendir(path);
    if (!d) return -1;
    int n = 0, last = 0;
    *ordered = 1;
    for (struct dirent *e; (e = readdir(d));) {
        int v = atoi(e->d_name);
        if (v == 0) continue;
        if (v <= last) *ordered = 0;
        last = v;
        n++;
    }
    closedir(d);
    return n;
}

static void one_word(int n) {
    atomic_store(&gate, 0);
    atomic_store(&in_wait, 0);
    atomic_store(&woken, 0);
    CHECK(make(n, at_gate) == n, "threads made");
    while (atomic_load(&in_wait) < n) usleep(1000);
    took("threads made", n);
    CHECK(distinct(tids, n), "no two threads have a tid");
    int st;
    CHECK(waitpid(tids[0], &st, WNOHANG) == -1 && errno == ECHILD, "a thread is no child to wait for");
    int ordered, seen = count_dir("/proc/self/task", &ordered);
    CHECK(seen == n + 1, "/proc/self/task lists them all");
    CHECK(ordered, "/proc/self/task is in order");
    took("listed in /proc", n);
    usleep(20000);
    // The word is as it was: who is woken goes back to sleep.
    CHECK(futex(&gate, FUTEX_WAKE, 3) == 3, "a wake of three wakes three");
    usleep(20000);
    CHECK(atomic_load(&woken) == 0, "nobody got past");
    since = now();
    atomic_store(&gate, 1);
    CHECK(futex(&gate, FUTEX_WAKE, INT_MAX) == n, "a wake of all wakes all");
    join(n);
    CHECK(atomic_load(&woken) == n, "all got past");
    took("woken and joined", n);
}

// --- each on its own ----------------------------------------------------------

static _Atomic int turn[MOST];
static int ring;

static void *in_ring(void *a) {
    int me = (intptr_t)a, next = (me + 1) % ring;
    for (int round = 1; round <= 3; round++) {
        while (atomic_load(&turn[me]) < round) futex(&turn[me], FUTEX_WAIT, round - 1);
        atomic_store(&turn[next], next == 0 ? round + 1 : round);
        futex(&turn[next], FUTEX_WAKE, 1);
    }
    return a;
}

// A token goes round through every thread, each waiting on a word of its own.
static void own_word(int n) {
    ring = n;
    for (int i = 0; i < n; i++) atomic_store(&turn[i], 0);
    CHECK(make(n, in_ring) == n, "threads for the ring");
    since = now();
    atomic_store(&turn[0], 1);
    futex(&turn[0], FUTEX_WAKE, 1);
    join(n);
    took("handed on, one to the next", 3L * n);
}

// --- on files -------------------------------------------------------------------

#define FILES 40
static int efd[FILES];
static _Atomic int served[FILES];

static void *at_file(void *a) {
    int i = (intptr_t)a % FILES;
    uint64_t v;
    // Some read, some poll their one file, some all of them for the end.
    if ((intptr_t)a % 3 == 1) {
        struct pollfd p = {efd[i], POLLIN, 0};
        while (poll(&p, 1, -1) != 1) {}
    }
    if (read(efd[i], &v, 8) != 8 || v != 1) return NULL;
    atomic_fetch_add(&served[i], 1);
    return a;
}

static void on_files(int n) {
    n -= n % FILES;
    for (int i = 0; i < FILES; i++) {
        efd[i] = eventfd(0, EFD_SEMAPHORE);
        if (efd[i] < 0) CHECK(0, "eventfd");
        atomic_store(&served[i], 0);
    }
    CHECK(make(n, at_file) == n, "threads for the files");
    usleep(50000);
    since = now();
    for (int i = 0; i < n; i++) {
        uint64_t one = 1;
        if (write(efd[i % FILES], &one, 8) != 8) CHECK(0, "write to an eventfd");
    }
    join(n);
    int even = 1;
    for (int i = 0; i < FILES; i++) {
        if (atomic_load(&served[i]) != n / FILES) even = 0;
        close(efd[i]);
    }
    CHECK(even, "each event went to one waiter");
    took("woken by files", n);
}

// --- on the clock ----------------------------------------------------------------

static _Atomic int early;
static _Atomic long late_us;

static void *asleep(void *a) {
    long us = 20000 + ((intptr_t)a * 7919) % 200000;
    double t0 = now();
    struct timespec ts = {us / 1000000, us % 1000000 * 1000};
    nanosleep(&ts, NULL);
    long over = (now() - t0) * 1e6 - us;
    if (over < 0) atomic_fetch_add(&early, 1);
    long was = atomic_load(&late_us);
    while (over > was && !atomic_compare_exchange_weak(&late_us, &was, over)) {}
    return a;
}

static void on_clock(int n) {
    CHECK(make(n, asleep) == n, "threads that sleep");
    join(n);
    CHECK(atomic_load(&early) == 0, "no sleep ends early");
    say("lt_many: %d sleeps, the latest %ld us late\n", n, atomic_load(&late_us));
    since = now();
}

// --- children ---------------------------------------------------------------------

static void children(int n) {
    int hold[2];
    CHECK(pipe(hold) == 0, "pipe");
    pid_t group = 0;
    for (int i = 0; i < n; i++) {
        pid_t p = fork();
        if (p == 0) {
            char c;
            close(hold[1]);
            // Till the parent lets go of the other end.
            if (read(hold[0], &c, 1) != 0) _exit(99);
            _exit(i & 63);
        }
        if (p < 0) CHECK(0, "fork");
        if (group == 0) group = p;
        setpgid(p, group);
        kids[i] = p;
    }
    took("children made", n);
    memcpy(tids, kids, n * sizeof *kids);
    CHECK(distinct(tids, n), "no two children have a pid");
    CHECK(kill(-group, 0) == 0, "the group is there");
    // Stopped together, continued together.
    CHECK(kill(-group, SIGSTOP) == 0, "SIGSTOP to the group");
    int st, stopped = 0, went_on = 0;
    while (stopped < n && waitpid(-group, &st, WUNTRACED) > 0) stopped += WIFSTOPPED(st);
    CHECK(stopped == n, "all stopped");
    CHECK(kill(-group, SIGCONT) == 0, "SIGCONT to the group");
    while (went_on < n && waitpid(-group, &st, WCONTINUED) > 0) went_on += WIFCONTINUED(st);
    CHECK(went_on == n, "all went on");
    took("stopped and continued", n);
    // One half leaves by itself, the other is killed.
    for (int i = 0; i < n; i += 2) kill(kids[i], SIGKILL);
    close(hold[1]);
    close(hold[0]);
    int right = 0;
    for (int i = 0; i < n; i++) {
        // By pid from the far end, whatever order they ended in.
        int k = n - 1 - i;
        if (waitpid(kids[k], &st, 0) != kids[k]) continue;
        right += k % 2 ? WIFEXITED(st) && WEXITSTATUS(st) == (k & 63) : WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL;
    }
    CHECK(right == n, "each ended as it was told");
    CHECK(waitpid(-1, &st, 0) == -1 && errno == ECHILD, "no child is left");
    CHECK(kill(-group, 0) == -1 && errno == ESRCH, "nor the group");
    took("ended and reaped", n);
}

// Short ones, `width` at a time; each forks one of its own and is gone before
// it, so orphans end by themselves.
static void storm(int total, int width) {
    int alive = 0, bad = 0, st;
    pid_t last = 0;
    for (int i = 0; i < total; i++) {
        pid_t p = fork();
        if (p == 0) {
            if (i % 4 == 0 && fork() == 0) _exit(0);
            _exit(7);
        }
        if (p < 0) CHECK(0, "fork in the storm");
        if (p == last) bad++;
        last = p;
        if (++alive == width) {
            if (waitpid(-1, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 7) bad++;
            alive--;
        }
    }
    while (alive-- > 0)
        if (waitpid(-1, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 7) bad++;
    CHECK(bad == 0, "every short child ended well");
    took("short children", total);
}

// --- groups ------------------------------------------------------------------------------

// A shell and its child both put the child into its job's group: whoever is
// second must find it there. Then the job is killed as one.
static void jobs(int times) {
    int joined = 0, killed = 0, st;
    for (int t = 0; t < times; t++) {
        pid_t job[3];
        for (int i = 0; i < 3; i++) {
            job[i] = fork();
            if (job[i] < 0) CHECK(0, "fork for a job");
            pid_t group = i == 0 ? job[i] : job[0];
            if (job[i] == 0) {
                setpgid(0, group);
                for (;;) pause();
            }
            joined += setpgid(job[i], group) == 0;
        }
        killed += kill(-job[0], SIGKILL) == 0;
        for (int i = 0; i < 3; i++)
            killed += waitpid(job[i], &st, 0) == job[i] && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL;
    }
    CHECK(joined == 3 * times, "each process of a job got into its group");
    CHECK(killed == 4 * times, "each job was killed as one");
    took("jobs of three", times);
}

// Four chains, each a process that forks the next and ends. All of a group
// are killed at once: the one just forked too. They hold a pipe open.
static void runaways(int times) {
    int gone = 0, st;
    for (int t = 0; t < times; t++) {
        int held[2];
        char c;
        CHECK(pipe(held) == 0, "pipe for the runaways");
        pid_t p = fork();
        if (p < 0) CHECK(0, "fork of the runaways");
        if (p == 0) {
            setpgid(0, 0);
            signal(SIGCHLD, SIG_IGN);
            fork();
            fork();
            for (;;)
                if (fork() > 0) _exit(0);
        }
        setpgid(p, p);
        close(held[1]);
        struct timespec nap = {0, (5 + t % 7) * 1000000L};
        nanosleep(&nap, NULL);
        kill(-p, SIGKILL);
        struct pollfd end = {held[0], POLLIN, 0};
        gone += poll(&end, 1, 3000) == 1 && read(held[0], &c, 1) == 0;
        if (gone != t + 1) kill(-p, SIGKILL);
        close(held[0]);
        waitpid(p, &st, 0);
    }
    CHECK(gone == times, "nobody gets away from a killed group by forking");
    took("groups that fork, killed", times);
}

// --- as many as there may be ---------------------------------------------------------

static long threads_max(void) {
    long v = 0;
    FILE *f = fopen("/proc/sys/kernel/threads-max", "r");
    if (f) {
        if (fscanf(f, "%ld", &v) != 1) v = 0;
        fclose(f);
    }
    return v;
}

static int full(long max) {
    atomic_store(&gate, 0);
    atomic_store(&in_wait, 0);
    int n = make(max < MOST ? max : MOST, at_gate), err = errno;
    CHECK(n < max, "there is an end to it");
    CHECK(err == EAGAIN, "which is EAGAIN");
    // No room for a process either, and nothing breaks.
    pid_t p = fork();
    if (p == 0) _exit(0);
    CHECK(p < 0 && errno == EAGAIN, "nor for a fork");
    atomic_store(&gate, 1);
    futex(&gate, FUTEX_WAKE, INT_MAX);
    join(n);
    return n;
}

int main(int argc, char **argv) {
    long max = threads_max();
    CHECK(max >= 128, "/proc/sys/kernel/threads-max");
    int n = argc > 1 ? atoi(argv[1]) : max / 2 < 1000 ? max / 2 : 1000;
    CHECK(n > 0 && n < max && n < MOST, "a number of tasks that can be had");
    say("lt_many: %d at a time, at most %ld\n", n, max);
    pthread_attr_init(&small);
    pthread_attr_setstacksize(&small, 16384);
    pthread_attr_setguardsize(&small, 0);

    for (int round = 0; round < 2; round++) {
        since = now();
        one_word(n);
        own_word(n);
        on_files(n);
        on_clock(n);
        children(n / 2);
        storm(2 * n, 16);
        jobs(200);
        runaways(20);
    }
    if (max < MOST) {
        int a = full(max);
        took("threads, as many as there may be", a);
        int b = full(max);
        took("and once more", b);
        CHECK(a > max * 3 / 4, "nearly as many as promised");
        CHECK(b > a - 32 && b < a + 32, "the same number again");
    }
    say("lt_many: all %d checks passed\n", check_no);
    return 0;
}
