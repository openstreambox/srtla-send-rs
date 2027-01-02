/* Test-only DNS and send fault injection for the Linux loopback process tests. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static atomic_llong frozen_ns;
static const char *clock_gate;

int clock_gettime(clockid_t clock, struct timespec *time)
{
    int (*next)(clockid_t, struct timespec *) = dlsym(RTLD_NEXT, "clock_gettime");
    long long frozen = atomic_load(&frozen_ns);
    if (clock == CLOCK_MONOTONIC && frozen && access(clock_gate, F_OK) == 0) {
        time->tv_sec = frozen / 1000000000;
        time->tv_nsec = frozen % 1000000000;
        return 0;
    }
    return next(clock, time);
}

/* DATA leaves through sendmmsg and control through sendto; fail both alike. */
static int unplugged(int fd)
{
    const char *gate = getenv("RELOAD_FIXTURE_UNPLUG");
    struct sockaddr_in source;
    socklen_t source_len = sizeof(source);
    if (!gate || access(gate, F_OK) != 0 ||
        getsockname(fd, (struct sockaddr *)&source, &source_len) != 0 ||
        source.sin_family != AF_INET || source.sin_addr.s_addr != htonl(INADDR_LOOPBACK))
        return 0;
    errno = ENODEV;
    return 1;
}

int sendmmsg(int fd, struct mmsghdr *messages, unsigned int count, int flags)
{
    int (*next)(int, struct mmsghdr *, unsigned int, int) = dlsym(RTLD_NEXT, "sendmmsg");
    if (unplugged(fd))
        return -1;
    const char *reject = getenv("RELOAD_FIXTURE_FAIL_REPAIR");
    if (reject && access(reject, F_OK) == 0) {
        for (unsigned int i = 0; i < count; ++i) {
            const struct msghdr *msg = &messages[i].msg_hdr;
            const unsigned char *data = msg->msg_iovlen ? msg->msg_iov[0].iov_base : NULL;
            if (data && msg->msg_iov[0].iov_len >= 16 && !(data[0] & 0x80) &&
                (data[4] & 0x04) && unlink(reject) == 0) {
                errno = ENETUNREACH;
                return -1;
            }
        }
    }
    return next(fd, messages, count, flags);
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
               const struct sockaddr *addr, socklen_t addrlen)
{
    const char *fault = getenv("RELOAD_FIXTURE_FAIL_IPV6_REG2");
    const unsigned char *pkt = buf;
    int reg2 = addr && len == 258 && pkt[0] == 0x92 && pkt[1] == 0x01;
    if (unplugged(fd))
        return -1;
    if (reg2 && addrlen >= sizeof(struct sockaddr_in) && addr->sa_family == AF_INET) {
        const char *hold = getenv("RELOAD_FIXTURE_PENDING_LOOPBACK_REG2");
        struct sockaddr_in local;
        socklen_t size = sizeof(local);
        if (hold && access(hold, F_OK) == 0 &&
            getsockname(fd, (struct sockaddr *)&local, &size) == 0 &&
            local.sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
            static atomic_flag logged = ATOMIC_FLAG_INIT;
            if (!atomic_flag_test_and_set(&logged))
                fputs("fixture made 127.0.0.1 REG2 pending\n", stderr);
            errno = EAGAIN;
            return -1;
        }
    }
    if (reg2 && addrlen >= sizeof(struct sockaddr_in6) && addr->sa_family == AF_INET6) {
        if (fault && unlink(fault) == 0) {
            fputs("fixture rejected one IPv6 REG2 send\n", stderr);
            errno = EACCES;
            return -1;
        }
        const char *hold = getenv("RELOAD_FIXTURE_PENDING_IPV6_REG2");
        // Park only the first IPv6 socket. The real retry on a replacement
        // socket must run without the injected backpressure.
        static in_port_t held_port;
        struct sockaddr_in6 local;
        socklen_t size = sizeof(local);
        if (hold && access(hold, F_OK) == 0 &&
            getsockname(fd, (struct sockaddr *)&local, &size) == 0 &&
            (!held_port || local.sin6_port == held_port)) {
            if (!held_port) {
                held_port = local.sin6_port;
                fprintf(stderr, "fixture made IPv6 REG2 pending on port %u\n", ntohs(held_port));
            }
            errno = EAGAIN;
            return -1;
        }
    }
    ssize_t (*next)(int, const void *, size_t, int, const struct sockaddr *, socklen_t) =
        dlsym(RTLD_NEXT, "sendto");
    const char *freeze = getenv("RELOAD_FIXTURE_FREEZE_AFTER_REG2");
    // A staged socket repeats its REG2, so wait for the incumbent's.
    struct sockaddr_in source;
    socklen_t source_size = sizeof(source);
    if (reg2 && freeze && addr->sa_family == AF_INET && access(freeze, F_OK) == 0 &&
        !atomic_load(&frozen_ns) &&
        getsockname(fd, (struct sockaddr *)&source, &source_size) == 0 &&
        source.sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
            clock_gate = freeze;
            atomic_store(&frozen_ns, (long long)now.tv_sec * 1000000000 + now.tv_nsec);
            fputs("fixture paused the housekeeping clock on incumbent REG2\n", stderr);
        }
    }
    return next(fd, buf, len, flags, addr, addrlen);
}

unsigned int if_nametoindex(const char *name)
{
    const char *gone = getenv("RELOAD_FIXTURE_IFACE_GONE");
    if (gone && access(gone, F_OK) == 0) {
        fprintf(stderr, "fixture reported interface %s gone\n", name);
        errno = ENODEV;
        return 0;
    }
    unsigned int (*next)(const char *) = dlsym(RTLD_NEXT, "if_nametoindex");
    return next(name);
}

int getaddrinfo(const char *name, const char *port, const struct addrinfo *hints,
                struct addrinfo **result)
{
    if (!name || strcmp(name, "reload-fixture.invalid") != 0)
        return EAI_NONAME;
    int (*next)(const char *, const char *, const struct addrinfo *,
                struct addrinfo **) = dlsym(RTLD_NEXT, "getaddrinfo");
    if (!next)
        return EAI_FAIL;
    static atomic_uint calls;
    unsigned call = atomic_fetch_add(&calls, 1) + 1;
    struct addrinfo numeric = *hints;
    numeric.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    fprintf(stderr, "fixture DNS enter %u\n", call);
    if (call == 2) {
        const char *release = getenv("RELOAD_FIXTURE_RELEASE");
        struct timespec step = {0, 2000000};
        /* Fail closed even if a test aborts without releasing the gate. */
        for (unsigned tries = 0; tries < 3500; ++tries) {
            if (release && access(release, F_OK) == 0)
                break;
            nanosleep(&step, NULL);
        }
        if (!release || access(release, F_OK) != 0)
            return EAI_AGAIN;
    }
    const char *v4_only = getenv("RELOAD_FIXTURE_IPV4_ONLY");
    const char *move = getenv("RELOAD_FIXTURE_MOVE");
    const char *address = call == 1 || (v4_only && access(v4_only, F_OK) == 0)
                            ? "127.0.0.1" : "::1";
    if (move && access(move, F_OK) == 0)
        address = "127.0.0.2";
    int rc = next(address, port, &numeric, result);
    fprintf(stderr, "fixture DNS return %u rc=%d\n", call, rc);
    return rc;
}
