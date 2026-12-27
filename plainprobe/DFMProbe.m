// DFMProbe.m — 不依赖 Frida 的探针 dylib（constructor + dyld interpose）
// 适用于未越狱 iOS 17–27：只做数据页/符号绑定层面的 interpose，不改可执行页。
//
// 关键：原函数指针必须取自 __DATA,__interpose 元组的 replacee 槽（dyld 填入的
// 未 interpose 地址）。dlsym(RTLD_NEXT) 对后加载的 dylib 可能返回 NULL，
// 而直接调用 plain symbol 会被 dyld 再次 interpose 成自己 → 无限递归（已踩过）。
//
// 日志：Documents/dfm_probe.log（纯 C，不用 NSLog，避免 CrashSight 的 NSLog hook 引发重入）

#include <arpa/inet.h>
#include <netdb.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static FILE *g_log = NULL;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int g_busy = 0;

static void probe_log(const char *fmt, ...) {
    if (g_busy) return;
    g_busy = 1;
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    pthread_mutex_lock(&g_lock);
    if (g_log) { fprintf(g_log, "%s\n", buf); fflush(g_log); }
    pthread_mutex_unlock(&g_lock);
    g_busy = 0;
}

static int my_getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static int my_connect(int, const struct sockaddr *, socklen_t);
static ssize_t my_send(int, const void *, size_t, int);
static ssize_t my_recv(int, void *, size_t, int);

#define DYLD_INTERPOSE(_replacement, _replacee) \
    __attribute__((used)) static struct { const void *replacement; const void *replacee; } \
    _interpose_##_replacee __attribute__((section("__DATA,__interpose"))) = { \
        (const void *)(unsigned long)&_replacement, \
        (const void *)(unsigned long)&_replacee \
    };

DYLD_INTERPOSE(my_getaddrinfo, getaddrinfo)
DYLD_INTERPOSE(my_connect, connect)
DYLD_INTERPOSE(my_send, send)
DYLD_INTERPOSE(my_recv, recv)

static int (*real_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static int (*real_connect)(int, const struct sockaddr *, socklen_t);
static ssize_t (*real_send)(int, const void *, size_t, int);
static ssize_t (*real_recv)(int, void *, size_t, int);

static void resolve_reals(void) {
    if (!real_getaddrinfo)
        real_getaddrinfo = (int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **))
            _interpose_getaddrinfo.replacee;
    if (!real_connect)
        real_connect = (int (*)(int, const struct sockaddr *, socklen_t))
            _interpose_connect.replacee;
    if (!real_send)
        real_send = (ssize_t (*)(int, const void *, size_t, int))
            _interpose_send.replacee;
    if (!real_recv)
        real_recv = (ssize_t (*)(int, void *, size_t, int))
            _interpose_recv.replacee;
}

static uint32_t be32(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void log_gcp(const char *dir, const unsigned char *p, size_t len) {
    if (len < 21) return;
    if (p[0] != 0x33 || p[1] != 0x66) return;
    uint16_t ver = (uint16_t)((p[2] << 8) | p[3]);
    uint16_t cmd = (uint16_t)((p[6] << 8) | p[7]);
    uint32_t hlen = be32(p + 13), blen = be32(p + 17);
    probe_log("GCP %s cmd=0x%04x ver=%u hlen=%u blen=%u cap=%lu", dir, cmd, ver, hlen, blen, (unsigned long)len);
}

static int my_getaddrinfo(const char *node, const char *service,
                          const struct addrinfo *hints, struct addrinfo **res) {
    resolve_reals();
    if (node) probe_log("DNS %s%s%s", node, service ? " :" : "", service ? service : "");
    return real_getaddrinfo(node, service, hints, res);
}

static int my_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    resolve_reals();
    if (addr) {
        if (addr->sa_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) {
            const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
            char ip[INET_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip));
            probe_log("CONNECT %s:%u fd=%d", ip, ntohs(in->sin_port), fd);
        } else if (addr->sa_family == AF_INET6 && len >= (socklen_t)sizeof(struct sockaddr_in6)) {
            const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;
            char ip[INET6_ADDRSTRLEN] = {0};
            inet_ntop(AF_INET6, &in6->sin6_addr, ip, sizeof(ip));
            probe_log("CONNECT [%s]:%u fd=%d", ip, ntohs(in6->sin6_port), fd);
        }
    }
    return real_connect(fd, addr, len);
}

static ssize_t my_send(int fd, const void *buf, size_t len, int flags) {
    resolve_reals();
    if (buf) log_gcp("OUT", (const unsigned char *)buf, len);
    return real_send(fd, buf, len, flags);
}

static ssize_t my_recv(int fd, void *buf, size_t len, int flags) {
    resolve_reals();
    ssize_t n = real_recv(fd, buf, len, flags);
    if (n > 0 && buf) log_gcp("IN", (const unsigned char *)buf, (size_t)n);
    return n;
}

__attribute__((constructor))
static void dfm_probe_init(void) {
    char path[1024];
    const char *home = getenv("HOME");
    if (home && home[0]) {
        snprintf(path, sizeof(path), "%s/Documents/dfm_probe.log", home);
    } else {
        const char *tmp = getenv("TMPDIR");
        snprintf(path, sizeof(path), "%s/dfm_probe.log", tmp ? tmp : "/tmp");
    }
    g_log = fopen(path, "a");
    resolve_reals();
    probe_log("loaded pid=%d path=%s", getpid(), path);
}
