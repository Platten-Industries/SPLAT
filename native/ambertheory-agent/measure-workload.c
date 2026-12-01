// Per-operation system call loops for probe-overhead.py.
//
// Each loop is timed as ONE batch: two clock reads around `iterations` calls. A clock read per call
// costs about what a hook does, so per-call timing would measure the clock.
//
// Two clocks are kept. Wall time is what a caller waits. Thread CPU time is what the work cost, and
// it is the one the comparison uses: a lease runs under a 50% cpu.max, so a batch that crosses a
// throttle boundary gains 50 ms of wall time that no hook had anything to do with.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

// Mirrored field for field by `Batch` and `Target` in probe-overhead.py.
struct ambertheory_batch {
    uint64_t iterations; // completed
    uint64_t wall_ns;
    uint64_t cpu_ns;
    uint64_t unexpected; // calls whose result was not the one the target names
    int32_t setup_errno; // nonzero: the operation could not be set up, and nothing was timed
    int32_t last_errno;  // of the last unexpected call; 0 when it succeeded where a refusal was due
};

struct ambertheory_target {
    const char *path;     // stat, pread, open, exec
    uint32_t ipv4;        // network byte order
    uint16_t port;        // network byte order
    uint16_t _pad;
    int32_t expect_errno; // 0: every call must succeed. Otherwise every call must fail with this.
};

enum ambertheory_op {
    OP_NULL = 0,        // getppid: enters and leaves the kernel, crosses no LSM hook
    OP_STAT,            // a path walk with no AmberTheory hook on it
    OP_PREAD,           // one byte from an open file: no AmberTheory hook
    OP_OPEN,            // open + close: file_open
    OP_SOCKET_UDP,      // socket + close: socket_create
    OP_SOCKETPAIR_UNIX, // socketpair + two closes: socket_create, twice
    OP_BIND_ANY,        // socket + bind(port 0) + close: socket_create, socket_bind
    OP_UDP_CONNECT,     // connect on a UDP socket: socket_connect, with no handshake to hide it
    OP_UDP_SENDTO,      // a datagram naming its destination: socket_sendmsg, the allow-list lookup
    OP_UDP_SEND,        // a datagram on a connected socket: socket_sendmsg, the early return
    OP_UNIX_SEND,       // send + recv over a socketpair: socket_sendmsg, unix_may_send
    OP_KILL_SELF,       // kill(getpid(), 0): task_kill
    OP_TCP_CONNECT,     // socket + connect + close on loopback: socket_create, socket_connect
    OP_EXEC,            // spawn + wait: bprm_check_security, file_open
    OP_COUNT,
};

struct context {
    const struct ambertheory_target *target;
    struct sockaddr_in address;
    int fd, peer;
    pid_t self;
};

static uint64_t clock_ns(clockid_t clock) {
    struct timespec value;
    if (clock_gettime(clock, &value) != 0) return 0;
    return (uint64_t)value.tv_sec * 1000000000ULL + (uint64_t)value.tv_nsec;
}

// Each step returns 0 when the call succeeded and the errno it failed with otherwise.

static int step_null(struct context *c) {
    (void)c;
    return syscall(SYS_getppid) >= 0 ? 0 : errno;
}

static int step_stat(struct context *c) {
    struct stat value;
    return stat(c->target->path, &value) == 0 ? 0 : errno;
}

static int step_pread(struct context *c) {
    char byte;
    ssize_t got = pread(c->fd, &byte, 1, 0);
    return got == 1 ? 0 : (got < 0 ? errno : EIO);
}

static int step_open(struct context *c) {
    int fd = open(c->target->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return errno;
    close(fd);
    return 0;
}

static int step_socket_udp(struct context *c) {
    (void)c;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return errno;
    close(fd);
    return 0;
}

static int step_socketpair_unix(struct context *c) {
    (void)c;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) return errno;
    close(pair[0]);
    close(pair[1]);
    return 0;
}

static int step_bind_any(struct context *c) {
    (void)c;
    struct sockaddr_in any = {.sin_family = AF_INET, .sin_port = 0, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return errno;
    int failed = bind(fd, (struct sockaddr *)&any, sizeof(any)) == 0 ? 0 : errno;
    close(fd);
    return failed;
}

static int step_udp_connect(struct context *c) {
    return connect(c->fd, (struct sockaddr *)&c->address, sizeof(c->address)) == 0 ? 0 : errno;
}

static int step_udp_sendto(struct context *c) {
    return sendto(c->fd, "x", 1, MSG_DONTWAIT, (struct sockaddr *)&c->address, sizeof(c->address)) == 1 ? 0 : errno;
}

static int step_udp_send(struct context *c) {
    return send(c->fd, "x", 1, MSG_DONTWAIT) == 1 ? 0 : errno;
}

static int step_unix_send(struct context *c) {
    char byte;
    if (send(c->fd, "x", 1, 0) != 1) return errno;
    // Read back, so the queue never fills and every send does the same work.
    return recv(c->peer, &byte, 1, 0) == 1 ? 0 : errno;
}

static int step_kill_self(struct context *c) {
    return kill(c->self, 0) == 0 ? 0 : errno;
}

static int step_tcp_connect(struct context *c) {
    // Closed with a reset: thousands of closes a second would otherwise park every local port in
    // TIME_WAIT, and the loop would end on EADDRNOTAVAIL instead of on its count.
    struct linger reset = {.l_onoff = 1, .l_linger = 0};
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return errno;
    int failed = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof(reset)) != 0 ||
        connect(fd, (struct sockaddr *)&c->address, sizeof(c->address)) != 0)
        failed = errno;
    close(fd);
    return failed;
}

static int step_exec(struct context *c) {
    char *const argv[] = {(char *)c->target->path, NULL};
    char *const envp[] = {NULL};
    pid_t child;
    // posix_spawn, not fork: the caller is a Python process, and copying its page tables per
    // iteration would cost a hundred times what the exec being measured does.
    int failed = posix_spawn(&child, c->target->path, NULL, NULL, argv, envp);
    if (failed != 0) return failed;
    int status = 0;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    if (waited != child) return ECHILD;
    // A libc whose spawn cannot report a refused exec through its return value exits the child
    // with 127 instead; read as the refusal it is, not as a child that ran and failed.
    if (WIFEXITED(status) && WEXITSTATUS(status) == 127) return EPERM;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : EIO;
}

typedef int (*step_fn)(struct context *);

static const step_fn steps[OP_COUNT] = {
    [OP_NULL] = step_null,
    [OP_STAT] = step_stat,
    [OP_PREAD] = step_pread,
    [OP_OPEN] = step_open,
    [OP_SOCKET_UDP] = step_socket_udp,
    [OP_SOCKETPAIR_UNIX] = step_socketpair_unix,
    [OP_BIND_ANY] = step_bind_any,
    [OP_UDP_CONNECT] = step_udp_connect,
    [OP_UDP_SENDTO] = step_udp_sendto,
    [OP_UDP_SEND] = step_udp_send,
    [OP_UNIX_SEND] = step_unix_send,
    [OP_KILL_SELF] = step_kill_self,
    [OP_TCP_CONNECT] = step_tcp_connect,
    [OP_EXEC] = step_exec,
};

// What an operation holds open across its loop. Returns 0 or an errno.
static int prepare(int op, struct context *c) {
    c->fd = c->peer = -1;
    c->self = getpid();
    memset(&c->address, 0, sizeof(c->address));
    c->address.sin_family = AF_INET;
    c->address.sin_addr.s_addr = c->target->ipv4;
    c->address.sin_port = c->target->port;
    switch (op) {
    case OP_PREAD:
        c->fd = open(c->target->path, O_RDONLY | O_CLOEXEC);
        return c->fd >= 0 ? 0 : errno;
    case OP_UDP_CONNECT:
    case OP_UDP_SENDTO:
    case OP_UDP_SEND:
        c->fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (c->fd < 0) return errno;
        if (op == OP_UDP_SEND && connect(c->fd, (struct sockaddr *)&c->address, sizeof(c->address)) != 0) return errno;
        return 0;
    case OP_UNIX_SEND: {
        int pair[2];
        if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) != 0) return errno;
        c->fd = pair[0];
        c->peer = pair[1];
        return 0;
    }
    default:
        return 0;
    }
}

// Runs `iterations` calls of `op` and fills `result`. Returns 0, or -1 for an operation or a target
// that does not exist; a set-up that fails is reported in result->setup_errno.
int ambertheory_measure(int op, const struct ambertheory_target *target, uint64_t iterations, struct ambertheory_batch *result) {
    memset(result, 0, sizeof(*result));
    if (op < 0 || op >= OP_COUNT || target == NULL) return -1;
    struct context c = {.target = target};
    int failed = prepare(op, &c);
    if (failed == 0) {
        step_fn step = steps[op];
        int expected = target->expect_errno;
        uint64_t cpu = clock_ns(CLOCK_THREAD_CPUTIME_ID), wall = clock_ns(CLOCK_MONOTONIC);
        for (uint64_t i = 0; i < iterations; i++) {
            int got = step(&c);
            if (got != expected) {
                result->unexpected++;
                result->last_errno = got;
            }
        }
        result->wall_ns = clock_ns(CLOCK_MONOTONIC) - wall;
        result->cpu_ns = clock_ns(CLOCK_THREAD_CPUTIME_ID) - cpu;
        result->iterations = iterations;
    }
    result->setup_errno = failed;
    if (c.fd >= 0) close(c.fd);
    if (c.peer >= 0) close(c.peer);
    return 0;
}

// The instrument's own positive control, for --self-test: `filters` seccomp filters of `padding`
// loads each, every one allowing everything. A known in-kernel BPF cost on every system call that
// needs no privilege to add, so the harness can show it resolves one before it is trusted to
// measure the hooks. Cannot be undone, so each arm of the self-test is a process of its own.
//
// Each padding instruction loads an argument word. A filter that reads only the call number is one
// the kernel proves constant and then never runs (the action cache), and would cost nothing.
int ambertheory_add_allow_filters(unsigned filters, unsigned padding) {
    if (padding > 4000) return EINVAL;
    struct sock_filter program[4001];
    for (unsigned i = 0; i < padding; i++)
        program[i] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    program[padding] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    struct sock_fprog filter = {.len = (unsigned short)(padding + 1), .filter = program};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return errno;
    for (unsigned i = 0; i < filters; i++)
        if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &filter) != 0) return errno;
    return 0;
}

int ambertheory_operation_count(void) { return OP_COUNT; }
