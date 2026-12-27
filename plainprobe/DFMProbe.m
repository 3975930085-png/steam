// DFMProbe.m — 不依赖 Frida 的探针 dylib（constructor + dyld interpose）
// 适用于越狱/巨魔/自签 iOS 17–27：只做数据页/符号绑定层面的 interpose，
// 不在运行时改可执行页，因此不受 FridaGadget 的 iOS code-signing 限制。
//
// 日志：NSLog 前缀 [DFMProbe]，同时写入 App 的 Documents/dfm_probe.log

#import <Foundation/Foundation.h>
#import <arpa/inet.h>
#import <dlfcn.h>
#import <netdb.h>
#import <pthread.h>
#import <stdarg.h>
#import <stdint.h>
#import <stdio.h>
#import <string.h>
#import <sys/socket.h>
#import <unistd.h>

static FILE *g_log = NULL;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int g_busy = 0;
static int g_ready = 0;   /* ObjC/NSLog only after our constructor has run */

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
    if (g_ready) NSLog(@"[DFMProbe] %s", buf);
    g_busy = 0;
}

static int (*real_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static int (*real_connect)(int, const struct sockaddr *, socklen_t);
static ssize_t (*real_send)(int, const void *, size_t, int);
static ssize_t (*real_recv)(int, void *, size_t, int);

static void resolve_reals(void) {
    /* On Apple platforms dyld does NOT interpose the interposing image itself,
       so the plain symbol is the original. dlsym(RTLD_NEXT) can be NULL under a
       flat namespace; fall back to the plain symbol in that case. */
    if (!real_getaddrinfo) {
        real_getaddrinfo = dlsym(RTLD_NEXT, "getaddrinfo");
        if (!real_getaddrinfo) real_getaddrinfo = getaddrinfo;
    }
    if (!real_connect) {
        real_connect = dlsym(RTLD_NEXT, "connect");
        if (!real_connect) real_connect = connect;
    }
    if (!real_send) {
        real_send = dlsym(RTLD_NEXT, "send");
        if (!real_send) real_send = send;
    }
    if (!real_recv) {
        real_recv = dlsym(RTLD_NEXT, "recv");
        if (!real_recv) real_recv = recv;
    }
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
    probe_log("GCP %s cmd=0x%04x ver=%u hlen=%u blen=%u cap=%zu", dir, cmd, ver, hlen, blen, len);
}

static int my_getaddrinfo(const char *node, const char *service,
                          const struct addrinfo *hints, struct addrinfo **res) {
    resolve_reals();
    if (node) probe_log("DNS %s%s%s", node, service ? " :" : "", service ? service : "");
    return real_getaddrinfo ? real_getaddrinfo(node, service, hints, res) : EAI_FAIL;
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
    return real_connect ? real_connect(fd, addr, len) : -1;
}

static ssize_t my_send(int fd, const void *buf, size_t len, int flags) {
    resolve_reals();
    if (buf) log_gcp("OUT", (const unsigned char *)buf, len);
    return real_send ? real_send(fd, buf, len, flags) : -1;
}

static ssize_t my_recv(int fd, void *buf, size_t len, int flags) {
    resolve_reals();
    ssize_t n = real_recv ? real_recv(fd, buf, len, flags) : -1;
    if (n > 0 && buf) log_gcp("IN", (const unsigned char *)buf, (size_t)n);
    return n;
}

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

__attribute__((constructor))
static void dfm_probe_init(void) {
    @autoreleasepool {
        resolve_reals();
        NSString *home = NSHomeDirectory();
        NSString *docs = home ? [home stringByAppendingPathComponent:@"Documents"] : nil;
        NSString *bid = NSBundle.mainBundle.bundleIdentifier;
        if (docs) {
            NSString *path = [docs stringByAppendingPathComponent:@"dfm_probe.log"];
            g_log = fopen(path.fileSystemRepresentation, "a");
        }
        g_ready = 1;
        probe_log("loaded pid=%d bundle=%s home=%s", getpid(),
                  bid ? bid.UTF8String : "(nil)", home ? home.UTF8String : "(nil)");
    }
}
