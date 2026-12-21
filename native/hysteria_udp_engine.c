/*
 * HysteriaNet Standalone Native High-Precision UDP Engine (Pure C11)
 * Zero third-party dependencies.
 *
 * Subcommands:
 *   1. punch           -- High-density multi-socket NAT4 UDP hole punching
 *   2. dataplane-bench -- Multi-5-tuple anti-blocking loopback throughput benchmark
 *
 * Build:
 *   Windows (MinGW-w64): gcc -O3 -std=c11 hysteria_udp_engine.c -o hysteria_udp.exe -lws2_32 -lwinmm
 *   Linux:               gcc -O3 -std=c11 hysteria_udp_engine.c -o hysteria_udp -lpthread -lm
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <errno.h>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  include <mmsystem.h>
   typedef SOCKET hn_sock_t;
#  define HN_INVALID_SOCK INVALID_SOCKET
#  define hn_close_sock(s) closesocket(s)
#  define hn_poll WSAPoll
   typedef WSAPOLLFD hn_pollfd_t;
#else
#  include <unistd.h>
#  include <fcntl.h>
#  include <poll.h>
#  include <time.h>
#  include <arpa/inet.h>
#  include <netinet/in.h>
#  include <sys/socket.h>
#  include <sys/types.h>
   typedef int hn_sock_t;
#  define HN_INVALID_SOCK (-1)
#  define hn_close_sock(s) close(s)
#  define hn_poll poll
   typedef struct pollfd hn_pollfd_t;
#endif

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#  if defined(__GNUC__) || defined(__clang__)
#    include <cpuid.h>
#    include <tmmintrin.h>
#    define HN_CAN_SSSE3 1
#  else
#    define HN_CAN_SSSE3 0
#  endif
#else
#  define HN_CAN_SSSE3 0
#endif

#if defined(__x86_64__) || defined(__i386__)
static inline void hn_cpu_relax(void) { __asm__ __volatile__("pause" ::: "memory"); }
#elif defined(__aarch64__)
static inline void hn_cpu_relax(void) { __asm__ __volatile__("yield" ::: "memory"); }
#else
static inline void hn_cpu_relax(void) {}
#endif

/* -------------------------------------------------------------------------- */
/* Cross-platform High-Resolution Clock & Socket Helpers                      */
/* -------------------------------------------------------------------------- */

static int64_t g_qpc_freq = 0;

static void hn_platform_init(void) {
#if defined(_WIN32)
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    timeBeginPeriod(1);
    LARGE_INTEGER f;
    QueryPerformanceFrequency(&f);
    g_qpc_freq = (int64_t)f.QuadPart;
#else
    (void)g_qpc_freq;
#endif
}

static void hn_platform_cleanup(void) {
#if defined(_WIN32)
    timeEndPeriod(1);
    WSACleanup();
#endif
}

static inline int64_t hn_now_ns(void) {
#if defined(_WIN32)
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    int64_t sec = (int64_t)(c.QuadPart / g_qpc_freq);
    int64_t rem = (int64_t)(c.QuadPart % g_qpc_freq);
    return sec * 1000000000LL + (rem * 1000000000LL) / g_qpc_freq;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
#endif
}

static inline int64_t hn_epoch_ms(void) {
#if defined(_WIN32)
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
    /* FILETIME is 100ns intervals since 1601-01-01; Unix epoch offset is 11644473600s */
    return (int64_t)((t - 116444736000000000ULL) / 10000ULL);
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
#endif
}

static void hn_sleep_until_ns(int64_t target_ns) {
#if defined(_WIN32)
    for (;;) {
        int64_t rem = target_ns - hn_now_ns();
        if (rem <= 0) break;
        if (rem > 1500000LL) {
            DWORD ms = (DWORD)((rem - 1000000LL) / 1000000LL);
            Sleep(ms < 1 ? 1 : ms);
        } else {
            hn_cpu_relax();
        }
    }
#else
    int64_t sleep_target = target_ns - 250000LL;
    if (sleep_target > hn_now_ns()) {
        struct timespec ts;
        ts.tv_sec = (time_t)(sleep_target / 1000000000LL);
        ts.tv_nsec = (long)(sleep_target % 1000000000LL);
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
    }
    while (hn_now_ns() < target_ns) {
        hn_cpu_relax();
    }
#endif
}

static int hn_set_nonblocking(hn_sock_t s) {
#if defined(_WIN32)
    u_long mode = 1;
    return ioctlsocket(s, FIONBIO, &mode);
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(s, F_SETFL, flags | O_NONBLOCK);
#endif
}

static hn_sock_t hn_open_udp(const char *bind_ip, uint16_t port, uint16_t *out_port, int buf_bytes) {
    hn_sock_t s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == HN_INVALID_SOCK) return HN_INVALID_SOCK;
    hn_set_nonblocking(s);
    if (buf_bytes > 0) {
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&buf_bytes, sizeof(buf_bytes));
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&buf_bytes, sizeof(buf_bytes));
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (!bind_ip || bind_ip[0] == '\0' || strcmp(bind_ip, "0.0.0.0") == 0) {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else {
        if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
            hn_close_sock(s);
            return HN_INVALID_SOCK;
        }
    }
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        hn_close_sock(s);
        return HN_INVALID_SOCK;
    }
    if (out_port) {
        struct sockaddr_in actual;
        socklen_t alen = sizeof(actual);
        if (getsockname(s, (struct sockaddr *)&actual, &alen) == 0) {
            *out_port = ntohs(actual.sin_port);
        } else {
            *out_port = 0;
        }
    }
    return s;
}

static inline void write_u16_be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFF);
}
static inline void write_u32_be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xFF);
}
static inline void write_u64_be(uint8_t *p, uint64_t v) {
    write_u32_be(p, (uint32_t)(v >> 32));
    write_u32_be(p + 4, (uint32_t)(v & 0xFFFFFFFFULL));
}
static inline uint16_t read_u16_be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}
static inline uint32_t read_u32_be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline uint64_t read_u64_be(const uint8_t *p) {
    return ((uint64_t)read_u32_be(p) << 32) | (uint64_t)read_u32_be(p + 4);
}

/* Fast deterministic PRNG (xorshift64*) */
static inline uint64_t rng_next(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 2685821657736338717ULL;
}
static inline double rng_uniform(uint64_t *state) {
    return (double)(rng_next(state) >> 11) * (1.0 / 9007199254740992.0);
}

static void write_json_out(const char *path, const char *json) {
    if (path && path[0] != '\0') {
        FILE *fp = fopen(path, "wb");
        if (fp) {
            fputs(json, fp);
            fclose(fp);
        }
    }
    fputs(json, stdout);
    fflush(stdout);
}

/* -------------------------------------------------------------------------- */
/* Subcommand 1: punch (high-density multi-socket NAT4 UDP hole punching)     */
/* -------------------------------------------------------------------------- */

static int parse_ports_csv(const char *csv, uint16_t *out, int max_ports) {
    int count = 0;
    const char *p = csv;
    while (p && *p && count < max_ports) {
        while (*p == ' ' || *p == ',' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        char *end = NULL;
        long val = strtol(p, &end, 10);
        if (end == p) break;
        if (val >= 1 && val <= 65535) {
            out[count++] = (uint16_t)val;
        }
        p = end;
    }
    return count;
}

static int read_ports_file(const char *path, uint16_t *out, int max_ports) {
    if (!path || path[0] == '\0') return 0;
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0 || sz > 262144) {
        fclose(fp);
        return 0;
    }
    char *buf = (char *)malloc((size_t)sz + 1);
    if (!buf) {
        fclose(fp);
        return 0;
    }
    size_t n = fread(buf, 1, (size_t)sz, fp);
    fclose(fp);
    buf[n] = '\0';
    int count = parse_ports_csv(buf, out, max_ports);
    free(buf);
    return count;
}

static void write_ports_file(const char *path, const uint16_t *ports, int count) {
    if (!path || path[0] == '\0') return;
    FILE *fp = fopen(path, "wb");
    if (!fp) return;
    for (int i = 0; i < count; i++) {
        fprintf(fp, "%u\n", (unsigned)ports[i]);
    }
    fclose(fp);
}

#define HN_MAX_STUN_SERVERS 4
#define HN_PRE_STUN_ANCHOR_N 8
#define HN_PUNCH_MAX_POOL 512
#define HN_PUNCH_MAX_PPS 4000.0
#define HN_PUNCH_MAX_TARGETS 4096

typedef struct {
    struct sockaddr_in addr;
    char host[96];
    uint16_t port;
} hn_stun_srv_t;

static int parse_stun_servers(const char *csv, hn_stun_srv_t *out, int max_srvs) {
    int count = 0;
    const char *p = csv;
    while (p && *p && count < max_srvs) {
        while (*p == ' ' || *p == ',' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
        size_t len = (size_t)(p - start);
        if (len == 0 || len >= 96) continue;
        char tok[96];
        memcpy(tok, start, len);
        tok[len] = '\0';
        char *colon = strrchr(tok, ':');
        if (!colon || colon == tok || !*(colon + 1)) continue;
        *colon = '\0';
        long port = strtol(colon + 1, NULL, 10);
        if (port < 1 || port > 65535) continue;
        struct in_addr ia;
        if (inet_pton(AF_INET, tok, &ia) != 1) continue;
        memset(&out[count], 0, sizeof(out[count]));
        out[count].addr.sin_family = AF_INET;
        out[count].addr.sin_addr = ia;
        out[count].addr.sin_port = htons((uint16_t)port);
        snprintf(out[count].host, sizeof(out[count].host), "%s", tok);
        out[count].port = (uint16_t)port;
        count++;
    }
    return count;
}

/* Parse RFC 5389 STUN Binding Response, return mapped port (0 if invalid). */
static uint16_t parse_stun_mapped_port(const uint8_t *buf, int len,
                                       const uint8_t *expect_txid,
                                       char *out_ip, size_t out_ip_sz) {
    if (len < 20) return 0;
    if (read_u16_be(buf) != 0x0101) return 0; /* Binding Success Response */
    if (read_u32_be(buf + 4) != 0x2112A442U) return 0; /* Magic Cookie */
    if (expect_txid && memcmp(buf + 8, expect_txid, 12) != 0) return 0;
    uint16_t msg_len = read_u16_be(buf + 2);
    if (20 + (int)msg_len > len) msg_len = (uint16_t)(len - 20);

    uint16_t fallback_port = 0;
    char fallback_ip[64] = "";
    int off = 20;
    while (off + 4 <= 20 + (int)msg_len) {
        uint16_t attr_type = read_u16_be(buf + off);
        uint16_t attr_len = read_u16_be(buf + off + 2);
        off += 4;
        if (off + (int)attr_len > len) break;
        if (attr_type == 0x0020 && attr_len >= 8 && buf[off + 1] == 0x01) {
            /* XOR-MAPPED-ADDRESS IPv4 */
            uint16_t xport = read_u16_be(buf + off + 2) ^ 0x2112;
            uint32_t xip = read_u32_be(buf + off + 4) ^ 0x2112A442U;
            if (out_ip && out_ip_sz > 0) {
                struct in_addr ia;
                ia.s_addr = htonl(xip);
                inet_ntop(AF_INET, &ia, out_ip, (socklen_t)out_ip_sz);
            }
            return xport;
        } else if (attr_type == 0x0001 && attr_len >= 8 && buf[off + 1] == 0x01) {
            /* MAPPED-ADDRESS IPv4 fallback */
            fallback_port = read_u16_be(buf + off + 2);
            struct in_addr ia;
            memcpy(&ia.s_addr, buf + off + 4, 4);
            inet_ntop(AF_INET, &ia, fallback_ip, sizeof(fallback_ip));
        }
        off += (int)((attr_len + 3U) & ~3U);
    }
    if (fallback_port && out_ip && out_ip_sz > 0) {
        snprintf(out_ip, out_ip_sz, "%s", fallback_ip);
    }
    return fallback_port;
}

static int run_pre_stun_anchor(hn_sock_t *socks, int actual_pool,
                               const hn_stun_srv_t *srvs, int n_srvs,
                               uint16_t *anchored_ports, int max_anchor) {
    int n_anchor = actual_pool < max_anchor ? actual_pool : max_anchor;
    if (n_anchor <= 0 || n_srvs <= 0) return 0;

    uint8_t txids[HN_PRE_STUN_ANCHOR_N][12];
    uint8_t got[HN_PRE_STUN_ANCHOR_N];
    memset(got, 0, sizeof(got));
    memset(anchored_ports, 0, (size_t)n_anchor * sizeof(uint16_t));

    uint64_t seed = (uint64_t)hn_now_ns() ^ ((uint64_t)hn_epoch_ms() << 17);
    if (seed == 0) seed = 0x9E3779B97F4A7C15ULL;

    hn_pollfd_t pfds[HN_PRE_STUN_ANCHOR_N];
    for (int i = 0; i < n_anchor; i++) {
        uint64_t r1 = rng_next(&seed);
        uint32_t r2 = (uint32_t)rng_next(&seed);
        memcpy(txids[i], &r1, 8);
        memcpy(txids[i] + 8, &r2, 4);
        txids[i][11] = (uint8_t)i;
        pfds[i].fd = socks[i];
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
    }

    int64_t start_ns = hn_now_ns();
    int64_t deadline_ns = start_ns + 450000000LL; /* 450ms total budget */
    int64_t next_tx_ns = start_ns;
    int tx_round = 0;
    int mapped_count = 0;

    uint8_t req[20];
    uint8_t rxbuf[512];

    while (hn_now_ns() < deadline_ns && mapped_count < n_anchor) {
        int64_t now = hn_now_ns();
        if (now >= next_tx_ns && tx_round < 2) {
            for (int i = 0; i < n_anchor; i++) {
                if (got[i]) continue;
                int s_idx = (i + tx_round) % n_srvs;
                write_u16_be(req, 0x0001);       /* Binding Request */
                write_u16_be(req + 2, 0x0000);   /* Length */
                write_u32_be(req + 4, 0x2112A442U);
                memcpy(req + 8, txids[i], 12);
                sendto(socks[i], (const char *)req, sizeof(req), 0,
                       (const struct sockaddr *)&srvs[s_idx].addr,
                       sizeof(srvs[s_idx].addr));
            }
            tx_round++;
            next_tx_ns = now + 180000000LL; /* 180ms retry */
        }

        int pr = hn_poll(pfds, (unsigned long)n_anchor, 10);
        if (pr > 0) {
            for (int i = 0; i < n_anchor; i++) {
                if (!(pfds[i].revents & POLLIN)) continue;
                for (;;) {
                    struct sockaddr_in from;
                    socklen_t flen = sizeof(from);
                    int r = recvfrom(socks[i], (char *)rxbuf, sizeof(rxbuf), 0,
                                     (struct sockaddr *)&from, &flen);
                    if (r <= 0) break;
                    if (!got[i]) {
                        char ipbuf[64];
                        uint16_t mport = parse_stun_mapped_port(rxbuf, r, txids[i], ipbuf, sizeof(ipbuf));
                        if (mport > 0) {
                            got[i] = 1;
                            anchored_ports[i] = mport;
                            mapped_count++;
                        }
                    }
                }
            }
        }
    }
    return mapped_count;
}

static int cmd_punch(int argc, char **argv) {
    const char *peer_ip = NULL;
    const char *targets_csv = NULL;
    const char *targets_file = NULL;
    const char *pre_stun_csv = NULL;
    int pool_size = 256;
    double pps = 2000.0;
    double duration_sec = 15.0;
    int64_t start_at_ms = 0;
    const char *token_hex = "00000000";
    const char *local_ports_file = NULL;
    const char *bind_ip = "0.0.0.0";
    const char *output_path = NULL;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--peer-ip") == 0 && i + 1 < argc) peer_ip = argv[++i];
        else if (strcmp(argv[i], "--targets") == 0 && i + 1 < argc) targets_csv = argv[++i];
        else if (strcmp(argv[i], "--targets-file") == 0 && i + 1 < argc) targets_file = argv[++i];
        else if (strcmp(argv[i], "--pre-stun") == 0 && i + 1 < argc) pre_stun_csv = argv[++i];
        else if (strcmp(argv[i], "--pool-size") == 0 && i + 1 < argc) pool_size = atoi(argv[++i]);
        else if (strcmp(argv[i], "--pps") == 0 && i + 1 < argc) pps = atof(argv[++i]);
        else if (strcmp(argv[i], "--duration-sec") == 0 && i + 1 < argc) duration_sec = atof(argv[++i]);
        else if (strcmp(argv[i], "--start-at-ms") == 0 && i + 1 < argc) start_at_ms = (int64_t)strtoll(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--token") == 0 && i + 1 < argc) token_hex = argv[++i];
        else if (strcmp(argv[i], "--local-ports-file") == 0 && i + 1 < argc) local_ports_file = argv[++i];
        else if (strcmp(argv[i], "--bind-ip") == 0 && i + 1 < argc) bind_ip = argv[++i];
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) output_path = argv[++i];
    }

    if (!peer_ip || (!targets_csv && !targets_file)) {
        fprintf(stderr, "Usage: hysteria_udp punch --peer-ip <ip> (--targets <p1,p2,...> | --targets-file <path>) [options]\n");
        return 2;
    }

    if (pool_size < 1) pool_size = 1;
    if (pool_size > HN_PUNCH_MAX_POOL) pool_size = HN_PUNCH_MAX_POOL;
    if (pps < 1.0) pps = 1.0;
    if (pps > HN_PUNCH_MAX_PPS) pps = HN_PUNCH_MAX_PPS;
    if (duration_sec < 0.1) duration_sec = 0.1;

    uint32_t token = (uint32_t)strtoul(token_hex, NULL, 16);

    uint16_t targets[HN_PUNCH_MAX_TARGETS];
    int n_targets = 0;
    if (targets_file && targets_file[0] != '\0') {
        n_targets = read_ports_file(targets_file, targets, HN_PUNCH_MAX_TARGETS);
    } else {
        n_targets = parse_ports_csv(targets_csv, targets, HN_PUNCH_MAX_TARGETS);
    }
    if (n_targets <= 0) {
        fprintf(stderr, "No valid target ports provided\n");
        return 2;
    }

    struct in_addr peer_addr;
    if (inet_pton(AF_INET, peer_ip, &peer_addr) != 1) {
        fprintf(stderr, "Invalid --peer-ip: %s\n", peer_ip);
        return 2;
    }

    hn_stun_srv_t stun_srvs[HN_MAX_STUN_SERVERS];
    int n_stun = 0;
    if (pre_stun_csv && pre_stun_csv[0] != '\0') {
        n_stun = parse_stun_servers(pre_stun_csv, stun_srvs, HN_MAX_STUN_SERVERS);
    }

    uint16_t preset_ports[HN_PUNCH_MAX_POOL];
    int n_preset = read_ports_file(local_ports_file, preset_ports, HN_PUNCH_MAX_POOL);

    hn_sock_t *socks = (hn_sock_t *)calloc((size_t)pool_size, sizeof(hn_sock_t));
    uint16_t *local_ports = (uint16_t *)calloc((size_t)pool_size, sizeof(uint16_t));
    hn_pollfd_t *pfds = (hn_pollfd_t *)calloc((size_t)pool_size, sizeof(hn_pollfd_t));
    int actual_pool = 0;

    for (int i = 0; i < pool_size; i++) {
        uint16_t want = (i < n_preset) ? preset_ports[i] : 0;
        uint16_t got = 0;
        hn_sock_t s = hn_open_udp(bind_ip, want, &got, 262144);
        if (s == HN_INVALID_SOCK && want != 0) {
            s = hn_open_udp(bind_ip, 0, &got, 262144);
        }
        if (s == HN_INVALID_SOCK) break;
        socks[actual_pool] = s;
        local_ports[actual_pool] = got;
        pfds[actual_pool].fd = s;
        pfds[actual_pool].events = POLLIN;
        actual_pool++;
    }

    if (actual_pool == 0) {
        fprintf(stderr, "Failed to open any UDP sockets\n");
        free(socks); free(local_ports); free(pfds);
        return 1;
    }

    /* Anchor pool[0..7] directly with RFC 5389 STUN Binding Requests */
    uint16_t anchored_ports[HN_PRE_STUN_ANCHOR_N];
    memset(anchored_ports, 0, sizeof(anchored_ports));
    int pre_stun_count = 0;
    if (n_stun > 0) {
        pre_stun_count = run_pre_stun_anchor(socks, actual_pool, stun_srvs, n_stun,
                                             anchored_ports, HN_PRE_STUN_ANCHOR_N);
    }

    if (local_ports_file && local_ports_file[0] != '\0' && n_preset == 0) {
        write_ports_file(local_ports_file, local_ports, actual_pool);
    }

    /* Wait until synchronized start_at_ms if requested */
    if (start_at_ms > 0) {
        for (;;) {
            int64_t diff_ms = start_at_ms - hn_epoch_ms();
            if (diff_ms <= 0) break;
            if (diff_ms > 2) {
                int64_t sleep_ns = hn_now_ns() + (diff_ms - 1) * 1000000LL;
                hn_sleep_until_ns(sleep_ns);
            } else {
                hn_cpu_relax();
            }
        }
    }

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr = peer_addr;

    int64_t start_ns = hn_now_ns();
    int64_t end_ns = start_ns + (int64_t)(duration_sec * 1e9);
    int64_t grace_end_ns = 0;
    double interval_ns = 1e9 / pps;

    uint64_t sent = 0;
    uint64_t hits = 0;
    int punched = 0;
    int got_ack = 0;
    double rtt_ms = 0.0;
    uint16_t win_local_port = 0;
    uint16_t win_remote_port = 0;
    char win_remote_ip[64] = "";

    uint8_t pkt[24];
    uint8_t rxbuf[128];

    int64_t next_send_ns = start_ns;
    int64_t send_loop_end_ns = start_ns;

    while (hn_now_ns() < end_ns) {
        int64_t now = hn_now_ns();
        if (grace_end_ns > 0 && now >= grace_end_ns) break;

        /* Paced sending using lock-free interleave matrix */
        int burst_guard = 0;
        while (now >= next_send_ns && burst_guard < 32) {
            int p_idx = (int)(sent % (uint64_t)actual_pool);
            int t_idx = (int)((p_idx + (int)(sent / (uint64_t)actual_pool)) % n_targets);
            dst.sin_port = htons(targets[t_idx]);

            memcpy(pkt, "HNP1", 4);
            write_u32_be(pkt + 4, token);
            write_u32_be(pkt + 8, (uint32_t)sent);
            write_u64_be(pkt + 12, (uint64_t)(now / 1000LL));
            write_u16_be(pkt + 20, local_ports[p_idx]);
            write_u16_be(pkt + 22, 0);

            sendto(socks[p_idx], (const char *)pkt, sizeof(pkt), 0,
                   (struct sockaddr *)&dst, sizeof(dst));
            sent++;
            send_loop_end_ns = now;
            next_send_ns = start_ns + (int64_t)((double)sent * interval_ns);
            burst_guard++;
        }

        /* Poll all sockets without blocking past next send */
        int pr = hn_poll(pfds, (unsigned long)actual_pool, 0);
        if (pr > 0) {
            for (int i = 0; i < actual_pool; i++) {
                if (!(pfds[i].revents & POLLIN)) continue;
                for (;;) {
                    struct sockaddr_in from;
                    socklen_t flen = sizeof(from);
                    int r = recvfrom(socks[i], (char *)rxbuf, sizeof(rxbuf), 0,
                                     (struct sockaddr *)&from, &flen);
                    if (r < 20) break;
                    uint32_t rx_tok = read_u32_be(rxbuf + 4);
                    if (rx_tok != token) continue;

                    int is_probe = (memcmp(rxbuf, "HNP1", 4) == 0);
                    int is_ack = (memcmp(rxbuf, "HNA1", 4) == 0);
                    if (!is_probe && !is_ack) continue;

                    hits++;
                    char rip[64];
                    inet_ntop(AF_INET, &from.sin_addr, rip, sizeof(rip));
                    uint16_t rport = ntohs(from.sin_port);

                    if (!punched) {
                        punched = 1;
                        win_local_port = local_ports[i];
                        win_remote_port = rport;
                        snprintf(win_remote_ip, sizeof(win_remote_ip), "%s", rip);
                    }

                    if (is_probe) {
                        uint32_t rx_seq = read_u32_be(rxbuf + 8);
                        /* Immediately echo HNA1 with peer's timestamp */
                        uint8_t ack[24];
                        memcpy(ack, "HNA1", 4);
                        write_u32_be(ack + 4, token);
                        memcpy(ack + 8, rxbuf + 8, 12); /* seq + peer ts_us */
                        write_u16_be(ack + 20, local_ports[i]);
                        write_u16_be(ack + 22, 0);
                        sendto(socks[i], (const char *)ack, sizeof(ack), 0,
                               (struct sockaddr *)&from, flen);
                        /* Send a single reverse probe (no ping-pong!) so peer can measure RTT */
                        if (!got_ack && rx_seq != 0xFFFFFFFEU) {
                            uint8_t rp[24];
                            memcpy(rp, "HNP1", 4);
                            write_u32_be(rp + 4, token);
                            write_u32_be(rp + 8, 0xFFFFFFFEU);
                            write_u64_be(rp + 12, (uint64_t)(hn_now_ns() / 1000LL));
                            write_u16_be(rp + 20, local_ports[i]);
                            write_u16_be(rp + 22, 0);
                            sendto(socks[i], (const char *)rp, sizeof(rp), 0,
                                   (struct sockaddr *)&from, flen);
                        }
                        if (grace_end_ns == 0) {
                            grace_end_ns = hn_now_ns() + 150000000LL; /* 150ms handshake grace */
                        }
                    } else if (is_ack) {
                        uint64_t echo_us = read_u64_be(rxbuf + 12);
                        uint64_t now_us = (uint64_t)(hn_now_ns() / 1000LL);
                        double sample = (now_us >= echo_us) ? ((double)(now_us - echo_us) / 1000.0) : 0.0;
                        if (sample > 0.0 && (!got_ack || sample < rtt_ms)) {
                            rtt_ms = sample;
                        }
                        if (!got_ack) {
                            got_ack = 1;
                            win_local_port = local_ports[i];
                            win_remote_port = rport;
                            snprintf(win_remote_ip, sizeof(win_remote_ip), "%s", rip);
                            grace_end_ns = hn_now_ns() + 80000000LL; /* 80ms grace for peer */
                        }
                    }
                }
            }
        } else {
            hn_cpu_relax();
        }
    }

    int64_t finish_ns = hn_now_ns();
    double elapsed_sec = (double)(finish_ns - start_ns) / 1e9;
    double send_elapsed = (double)(send_loop_end_ns - start_ns) / 1e9;
    if (elapsed_sec < 1e-6) elapsed_sec = 1e-6;
    if (send_elapsed < 1e-6) send_elapsed = elapsed_sec;
    double actual_pps = (double)sent / elapsed_sec;

    for (int i = 0; i < actual_pool; i++) hn_close_sock(socks[i]);
    free(socks);
    free(local_ports);
    free(pfds);

    char anchored_json[256];
    size_t apos = 0;
    anchored_json[apos++] = '[';
    int first_ap = 1;
    int n_anchor_out = actual_pool < HN_PRE_STUN_ANCHOR_N ? actual_pool : HN_PRE_STUN_ANCHOR_N;
    for (int i = 0; i < n_anchor_out; i++) {
        if (anchored_ports[i] == 0) continue;
        int w = snprintf(anchored_json + apos, sizeof(anchored_json) - apos - 2,
                         "%s%u", first_ap ? "" : ", ", (unsigned)anchored_ports[i]);
        if (w > 0 && apos + (size_t)w < sizeof(anchored_json) - 2) {
            apos += (size_t)w;
            first_ap = 0;
        }
    }
    anchored_json[apos++] = ']';
    anchored_json[apos] = '\0';

    char json[2048];
    snprintf(json, sizeof(json),
             "{\"punched\": %s, \"packets_sent\": %llu, \"actual_pps\": %.2f, "
             "\"elapsed_sec\": %.4f, \"hits\": %llu, \"pool_size\": %d, "
             "\"targets_count\": %d, \"rtt_ms\": %.3f, \"local_port\": %u, "
             "\"remote_ip\": \"%s\", \"remote_port\": %u, "
             "\"pre_stun_count\": %d, \"anchored_ports\": %s}\n",
             punched ? "true" : "false",
             (unsigned long long)sent,
             actual_pps,
             elapsed_sec,
             (unsigned long long)hits,
             actual_pool,
             n_targets,
             rtt_ms,
             (unsigned)win_local_port,
             win_remote_ip,
             (unsigned)win_remote_port,
             pre_stun_count,
             anchored_json);
    write_json_out(output_path, json);
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Inlined GF(256) Cauchy RS Engine for standalone dataplane-bench            */
/* -------------------------------------------------------------------------- */

#define DB_MAX_K 16
#define DB_MAX_M 16

static uint8_t g_exp[512];
static uint8_t g_log[256];
static uint8_t g_mul[256][256];
static uint8_t g_mul_lo[256][16];
static uint8_t g_mul_hi[256][16];
static uint8_t g_cauchy[DB_MAX_M][DB_MAX_K];
static int g_has_ssse3 = 0;

static void db_init_gf(void) {
    uint16_t x = 1;
    for (int i = 0; i < 255; i++) {
        g_exp[i] = (uint8_t)x;
        g_log[x] = (uint8_t)i;
        x <<= 1;
        if (x & 0x100) x ^= 0x11D;
    }
    for (int i = 255; i < 512; i++) g_exp[i] = g_exp[i - 255];
    for (int a = 0; a < 256; a++) {
        if (a == 0) {
            memset(g_mul[0], 0, 256);
            memset(g_mul_lo[0], 0, 16);
            memset(g_mul_hi[0], 0, 16);
            continue;
        }
        int la = g_log[a];
        for (int b = 1; b < 256; b++) g_mul[a][b] = g_exp[la + g_log[b]];
        for (int n = 0; n < 16; n++) {
            g_mul_lo[a][n] = g_mul[a][n];
            g_mul_hi[a][n] = g_mul[a][n << 4];
        }
    }
    for (int p = 0; p < DB_MAX_M; p++) {
        if (p == 0) {
            for (int s = 0; s < DB_MAX_K; s++) g_cauchy[0][s] = 1;
        } else {
            for (int s = 0; s < DB_MAX_K; s++) {
                uint8_t ys = (uint8_t)(16 + s);
                uint8_t inv = g_exp[255 - g_log[p ^ ys]];
                g_cauchy[p][s] = g_mul[0 ^ ys][inv];
            }
        }
    }
#if HN_CAN_SSSE3
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        g_has_ssse3 = (ecx & bit_SSSE3) ? 1 : 0;
    }
#endif
}

static void db_xor_c(uint8_t * restrict d, const uint8_t * restrict s, int len) {
    int i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t a, b; memcpy(&a, d + i, 8); memcpy(&b, s + i, 8); a ^= b; memcpy(d + i, &a, 8);
    }
    for (; i < len; i++) d[i] ^= s[i];
}

#if HN_CAN_SSSE3
__attribute__((target("ssse3")))
static void db_xor_ssse3(uint8_t * restrict d, const uint8_t * restrict s, int len) {
    int i = 0;
    for (; i + 16 <= len; i += 16) {
        __m128i vd = _mm_loadu_si128((const __m128i *)(d + i));
        __m128i vs = _mm_loadu_si128((const __m128i *)(s + i));
        _mm_storeu_si128((__m128i *)(d + i), _mm_xor_si128(vd, vs));
    }
    for (; i < len; i++) d[i] ^= s[i];
}

__attribute__((target("ssse3")))
static void db_mul_add_ssse3(uint8_t * restrict d, const uint8_t * restrict s, int len, uint8_t c) {
    const __m128i lo_t = _mm_loadu_si128((const __m128i *)g_mul_lo[c]);
    const __m128i hi_t = _mm_loadu_si128((const __m128i *)g_mul_hi[c]);
    const __m128i m = _mm_set1_epi8(0x0F);
    int i = 0;
    for (; i + 16 <= len; i += 16) {
        __m128i vs = _mm_loadu_si128((const __m128i *)(s + i));
        __m128i vd = _mm_loadu_si128((const __m128i *)(d + i));
        __m128i p = _mm_xor_si128(_mm_shuffle_epi8(lo_t, _mm_and_si128(vs, m)),
                                  _mm_shuffle_epi8(hi_t, _mm_and_si128(_mm_srli_epi16(vs, 4), m)));
        _mm_storeu_si128((__m128i *)(d + i), _mm_xor_si128(vd, p));
    }
    const uint8_t *tbl = g_mul[c];
    for (; i < len; i++) d[i] ^= tbl[s[i]];
}
#endif

static inline void db_mul_add(uint8_t *d, const uint8_t *s, int len, uint8_t c) {
    if (c == 0) return;
    if (c == 1) {
#if HN_CAN_SSSE3
        if (g_has_ssse3 && len >= 16) { db_xor_ssse3(d, s, len); return; }
#endif
        db_xor_c(d, s, len);
        return;
    }
#if HN_CAN_SSSE3
    if (g_has_ssse3 && len >= 16) { db_mul_add_ssse3(d, s, len, c); return; }
#endif
    const uint8_t *tbl = g_mul[c];
    for (int i = 0; i < len; i++) d[i] ^= tbl[s[i]];
}

static void db_rs_encode(const uint8_t *src_flat, int k, int m, int pkt_len, uint8_t *par_flat) {
    if (m <= 0) return;
    memcpy(par_flat, src_flat, (size_t)pkt_len);
    for (int s = 1; s < k; s++) db_mul_add(par_flat, src_flat + (size_t)s * (size_t)pkt_len, pkt_len, 1);
    for (int p = 1; p < m; p++) {
        uint8_t *dst = par_flat + (size_t)p * (size_t)pkt_len;
        memset(dst, 0, (size_t)pkt_len);
        for (int s = 0; s < k; s++) {
            db_mul_add(dst, src_flat + (size_t)s * (size_t)pkt_len, pkt_len, g_cauchy[p][s]);
        }
    }
}

static int db_invert_mat(uint8_t in[DB_MAX_K][DB_MAX_K], uint8_t out[DB_MAX_K][DB_MAX_K], int k) {
    uint8_t aug[DB_MAX_K][DB_MAX_K * 2];
    for (int r = 0; r < k; r++) {
        for (int c = 0; c < k; c++) {
            aug[r][c] = in[r][c];
            aug[r][k + c] = (r == c) ? 1 : 0;
        }
    }
    for (int col = 0; col < k; col++) {
        int piv = -1;
        for (int r = col; r < k; r++) if (aug[r][col]) { piv = r; break; }
        if (piv < 0) return -1;
        if (piv != col) {
            for (int c = col; c < 2 * k; c++) {
                uint8_t t = aug[col][c]; aug[col][c] = aug[piv][c]; aug[piv][c] = t;
            }
        }
        uint8_t pv = aug[col][col];
        if (pv != 1) {
            const uint8_t *tbl = g_mul[g_exp[255 - g_log[pv]]];
            for (int c = col; c < 2 * k; c++) aug[col][c] = tbl[aug[col][c]];
        }
        for (int r = 0; r < k; r++) {
            if (r == col || !aug[r][col]) continue;
            const uint8_t *tbl = g_mul[aug[r][col]];
            for (int c = col; c < 2 * k; c++) aug[r][c] ^= tbl[aug[col][c]];
        }
    }
    for (int r = 0; r < k; r++) memcpy(out[r], &aug[r][k], (size_t)k);
    return 0;
}

static int db_rs_decode(uint8_t *src_flat, const uint8_t *src_p,
                        const uint8_t *par_flat, const uint8_t *par_p,
                        int k, int m, int pkt_len) {
    int miss[DB_MAX_K], n_miss = 0;
    for (int s = 0; s < k; s++) if (!src_p[s]) miss[n_miss++] = s;
    if (n_miss == 0) return 0;
    int cp[DB_MAX_M], n_par = 0;
    for (int p = 0; p < m && n_par < n_miss; p++) if (par_p[p]) cp[n_par++] = p;
    if (n_par < n_miss) return -1;

    if (n_miss == 1 && par_p[0]) {
        uint8_t *dst = src_flat + (size_t)miss[0] * (size_t)pkt_len;
        memcpy(dst, par_flat, (size_t)pkt_len);
        for (int s = 0; s < k; s++) if (src_p[s]) db_mul_add(dst, src_flat + (size_t)s * (size_t)pkt_len, pkt_len, 1);
        return 1;
    }

    uint8_t rhs[DB_MAX_K * 1400];
    uint8_t mat[DB_MAX_K][DB_MAX_K], inv[DB_MAX_K][DB_MAX_K];
    for (int r = 0; r < n_miss; r++) {
        int p_idx = cp[r];
        uint8_t *rr = rhs + (size_t)r * (size_t)pkt_len;
        memcpy(rr, par_flat + (size_t)p_idx * (size_t)pkt_len, (size_t)pkt_len);
        for (int s = 0; s < k; s++) {
            if (src_p[s]) db_mul_add(rr, src_flat + (size_t)s * (size_t)pkt_len, pkt_len, g_cauchy[p_idx][s]);
        }
        for (int c = 0; c < n_miss; c++) mat[r][c] = g_cauchy[p_idx][miss[c]];
    }
    if (db_invert_mat(mat, inv, n_miss) != 0) return -1;
    for (int r = 0; r < n_miss; r++) {
        uint8_t *dst = src_flat + (size_t)miss[r] * (size_t)pkt_len;
        memset(dst, 0, (size_t)pkt_len);
        for (int c = 0; c < n_miss; c++) {
            db_mul_add(dst, rhs + (size_t)c * (size_t)pkt_len, pkt_len, inv[r][c]);
        }
    }
    return n_miss;
}

/* -------------------------------------------------------------------------- */
/* Subcommand 2: dataplane-bench (multi-5-tuple anti-blocking loopback)       */
/* -------------------------------------------------------------------------- */

#define DB_MAX_TUPLES 64
#define DB_PKT_PAYLOAD 1200
#define DB_HDR_LEN 24
#define DB_WIRE_LEN (DB_HDR_LEN + DB_PKT_PAYLOAD)
#define DB_DELAY_CAP 8192
#define DB_RX_BLOCKS 256
#define DB_MAX_RTT_SAMPLES 200000

typedef struct {
    hn_sock_t tx_sock;
    hn_sock_t rx_sock;
    uint16_t tx_port;
    uint16_t rx_port;
    struct sockaddr_in rx_addr;
    struct sockaddr_in tx_addr;
    /* 1.0s sliding window: 10 x 100ms buckets */
    uint64_t buckets[10];
    int64_t last_bidx;
    int64_t first_tx_ns;
    int tripped_this_sec;
    int64_t trip_cooldown_ns;
} db_tuple_t;

static double db_tuple_rate_mbps(db_tuple_t *t, int64_t now_ns) {
    int64_t idx = now_ns / 100000000LL; /* 100ms bucket */
    if (t->last_bidx < 0) return 0.0;
    if (idx > t->last_bidx) {
        int64_t delta = idx - t->last_bidx;
        if (delta >= 10) memset(t->buckets, 0, sizeof(t->buckets));
        else {
            for (int64_t i = 1; i <= delta; i++) t->buckets[(t->last_bidx + i) % 10] = 0;
        }
        t->last_bidx = idx;
    }
    uint64_t sum = 0;
    for (int i = 0; i < 10; i++) sum += t->buckets[i];
    return ((double)sum * 8.0) / 1e6;
}

static double db_tuple_record_tx(db_tuple_t *t, uint64_t bytes, int64_t now_ns) {
    int64_t idx = now_ns / 100000000LL;
    if (t->first_tx_ns == 0) t->first_tx_ns = now_ns;
    if (t->last_bidx < 0) {
        memset(t->buckets, 0, sizeof(t->buckets));
        t->last_bidx = idx;
    } else if (idx > t->last_bidx) {
        int64_t delta = idx - t->last_bidx;
        if (delta >= 10) memset(t->buckets, 0, sizeof(t->buckets));
        else {
            for (int64_t i = 1; i <= delta; i++) t->buckets[(t->last_bidx + i) % 10] = 0;
        }
        t->last_bidx = idx;
    }
    t->buckets[idx % 10] += bytes;
    uint64_t sum = 0;
    for (int i = 0; i < 10; i++) sum += t->buckets[i];
    return ((double)sum * 8.0) / 1e6;
}

typedef struct {
    int64_t release_ns;
    int tuple_idx;
    int len;
    uint8_t data[DB_WIRE_LEN];
} db_delayed_pkt_t;

typedef struct {
    db_delayed_pkt_t q[DB_DELAY_CAP];
    uint32_t head;
    uint32_t tail;
} db_delay_queue_t;

static inline int dq_push(db_delay_queue_t *dq, int64_t rel_ns, int tidx, const uint8_t *buf, int len) {
    uint32_t next = (dq->tail + 1) & (DB_DELAY_CAP - 1);
    if (next == dq->head) return -1;
    db_delayed_pkt_t *p = &dq->q[dq->tail];
    p->release_ns = rel_ns;
    p->tuple_idx = tidx;
    p->len = len;
    memcpy(p->data, buf, (size_t)len);
    dq->tail = next;
    return 0;
}

typedef struct {
    uint32_t block_id;
    int valid;
    int recovered_done;
    int src_count;
    int par_count;
    uint8_t src_present[DB_MAX_K];
    uint8_t par_present[DB_MAX_M];
    uint8_t src_flat[DB_MAX_K * DB_PKT_PAYLOAD];
    uint8_t par_flat[DB_MAX_M * DB_PKT_PAYLOAD];
} db_rx_block_t;

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static int cmd_dataplane_bench(int argc, char **argv) {
    const char *mode = "loopback";
    double target_mbps = 55.0;
    int k_active = 20;
    int s_warm = 3;
    double per_tuple_cap = 3.95;
    double block_threshold_mbps = 5.0;
    double blocked_drop_rate = 0.80;
    double base_loss = 0.10;
    double extra_owd_ms = 15.0;
    double duration_sec = 15.0;
    int fec_k = 12;
    int fec_m = 4;
    const char *output_path = NULL;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) mode = argv[++i];
        else if (strcmp(argv[i], "--target-mbps") == 0 && i + 1 < argc) target_mbps = atof(argv[++i]);
        else if (strcmp(argv[i], "--k-active") == 0 && i + 1 < argc) k_active = atoi(argv[++i]);
        else if (strcmp(argv[i], "--s-warm") == 0 && i + 1 < argc) s_warm = atoi(argv[++i]);
        else if (strcmp(argv[i], "--per-tuple-cap") == 0 && i + 1 < argc) per_tuple_cap = atof(argv[++i]);
        else if (strcmp(argv[i], "--block-threshold-mbps") == 0 && i + 1 < argc) block_threshold_mbps = atof(argv[++i]);
        else if (strcmp(argv[i], "--blocked-drop-rate") == 0 && i + 1 < argc) blocked_drop_rate = atof(argv[++i]);
        else if (strcmp(argv[i], "--base-loss") == 0 && i + 1 < argc) base_loss = atof(argv[++i]);
        else if (strcmp(argv[i], "--extra-owd-ms") == 0 && i + 1 < argc) extra_owd_ms = atof(argv[++i]);
        else if (strcmp(argv[i], "--duration-sec") == 0 && i + 1 < argc) duration_sec = atof(argv[++i]);
        else if (strcmp(argv[i], "--fec-k") == 0 && i + 1 < argc) fec_k = atoi(argv[++i]);
        else if (strcmp(argv[i], "--fec-m") == 0 && i + 1 < argc) fec_m = atoi(argv[++i]);
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) output_path = argv[++i];
    }
    (void)mode;

    if (k_active < 1) k_active = 1;
    if (s_warm < 0) s_warm = 0;
    if (k_active + s_warm > DB_MAX_TUPLES) s_warm = DB_MAX_TUPLES - k_active;
    if (fec_k < 1) fec_k = 1;
    if (fec_k > DB_MAX_K) fec_k = DB_MAX_K;
    if (fec_m < 0) fec_m = 0;
    if (fec_m > DB_MAX_M) fec_m = DB_MAX_M;
    if (duration_sec < 0.5) duration_sec = 0.5;

    db_init_gf();

    int total_tuples = k_active + s_warm;
    db_tuple_t *tuples = (db_tuple_t *)calloc((size_t)total_tuples, sizeof(db_tuple_t));
    for (int i = 0; i < total_tuples; i++) {
        tuples[i].last_bidx = -1;
        tuples[i].tx_sock = hn_open_udp("127.0.0.1", 0, &tuples[i].tx_port, 2 * 1024 * 1024);
        tuples[i].rx_sock = hn_open_udp("127.0.0.1", 0, &tuples[i].rx_port, 2 * 1024 * 1024);
        if (tuples[i].tx_sock == HN_INVALID_SOCK || tuples[i].rx_sock == HN_INVALID_SOCK) {
            fprintf(stderr, "Failed to open loopback UDP socket pair %d\n", i);
            free(tuples);
            return 1;
        }
        memset(&tuples[i].rx_addr, 0, sizeof(struct sockaddr_in));
        tuples[i].rx_addr.sin_family = AF_INET;
        tuples[i].rx_addr.sin_port = htons(tuples[i].rx_port);
        inet_pton(AF_INET, "127.0.0.1", &tuples[i].rx_addr.sin_addr);

        memset(&tuples[i].tx_addr, 0, sizeof(struct sockaddr_in));
        tuples[i].tx_addr.sin_family = AF_INET;
        tuples[i].tx_addr.sin_port = htons(tuples[i].tx_port);
        inet_pton(AF_INET, "127.0.0.1", &tuples[i].tx_addr.sin_addr);
    }

    db_delay_queue_t *fwd_q = (db_delay_queue_t *)calloc(1, sizeof(db_delay_queue_t));
    db_delay_queue_t *rev_q = (db_delay_queue_t *)calloc(1, sizeof(db_delay_queue_t));
    db_rx_block_t *rx_blocks = (db_rx_block_t *)calloc(DB_RX_BLOCKS, sizeof(db_rx_block_t));
    double *rtt_samples = (double *)malloc(DB_MAX_RTT_SAMPLES * sizeof(double));
    int n_rtt = 0;

    uint8_t enc_src[DB_MAX_K * DB_PKT_PAYLOAD];
    uint8_t enc_par[DB_MAX_M * DB_PKT_PAYLOAD];
    uint8_t tx_pkt[DB_WIRE_LEN];
    uint8_t rx_pkt[DB_WIRE_LEN + 64];

    /* Fill realistic pseudo-random source pattern */
    uint64_t rng = 0x9E3779B97F4A7C15ULL ^ (uint64_t)hn_now_ns();
    for (int i = 0; i < DB_MAX_K * DB_PKT_PAYLOAD; i++) {
        enc_src[i] = (uint8_t)(rng_next(&rng) & 0xFF);
    }

    /* Effective source pacing rate (strictly respect k_active * per_tuple_cap) */
    double src_rate_mbps = target_mbps;
    double fec_mult = (double)(fec_k + fec_m) / (double)fec_k;
    double max_agg_wire = (double)k_active * per_tuple_cap * 0.992;
    double wire_per_src_bytes = (double)DB_WIRE_LEN / (double)DB_PKT_PAYLOAD;
    double req_wire_mbps = src_rate_mbps * fec_mult * wire_per_src_bytes;
    if (req_wire_mbps > max_agg_wire) {
        src_rate_mbps = max_agg_wire / (fec_mult * wire_per_src_bytes);
        req_wire_mbps = max_agg_wire;
    }

    int64_t owd_ns = (int64_t)(extra_owd_ms * 1e6);
    int64_t start_ns = hn_now_ns();
    int64_t send_end_ns = start_ns + (int64_t)(duration_sec * 1e9);
    int64_t drain_end_ns = send_end_ns + owd_ns * 3 + 50000000LL; /* drain 3*OWD + 50ms */

    /* Exact microsecond GCRA pacing per source packet (emits parity burst spaced across wire rate) */
    double src_interval_ns = ((double)DB_PKT_PAYLOAD * 8.0 * 1000.0) / src_rate_mbps;
    double wire_interval_ns = ((double)DB_WIRE_LEN * 8.0 * 1000.0) / req_wire_mbps;
    (void)src_interval_ns;

    uint64_t tx_src_sent = 0;
    uint64_t tx_par_sent = 0;
    uint64_t tx_wire_bytes = 0;
    uint64_t tx_dropped_sim = 0;
    uint64_t rx_src_raw = 0;
    uint64_t rx_src_recovered = 0;
    uint64_t rx_par_raw = 0;
    uint64_t enc_src_bytes = 0;
    int64_t enc_total_ns = 0;
    uint64_t dec_blk_bytes = 0;
    int64_t dec_total_ns = 0;
    double max_single_tuple_mbps = 0.0;
    int trips = 0;

    uint32_t cur_block_id = 0;
    int cur_shard_idx = 0; /* 0..fec_k-1 source, fec_k..fec_k+fec_m-1 parity */
    int rr_tuple = 0;
    uint64_t wire_pkts_scheduled = 0;
    int64_t next_tx_ns = start_ns;

    while (hn_now_ns() < drain_end_ns) {
        int64_t now = hn_now_ns();

        /* 1. Pace & send next wire shard (source or parity) */
        int send_budget = 0;
        while (now < send_end_ns && now >= next_tx_ns && send_budget < 8) {
            int is_parity = (cur_shard_idx >= fec_k);
            int s_idx = is_parity ? (cur_shard_idx - fec_k) : cur_shard_idx;

            if (cur_shard_idx == fec_k && fec_m > 0) {
                int64_t t0 = hn_now_ns();
                db_rs_encode(enc_src, fec_k, fec_m, DB_PKT_PAYLOAD, enc_par);
                enc_total_ns += (hn_now_ns() - t0);
                enc_src_bytes += (uint64_t)fec_k * DB_PKT_PAYLOAD;
            }

            /* Pick active subflow strictly under per_tuple_cap */
            int chosen = -1;
            double best_rate = 1e9;
            for (int tries = 0; tries < k_active; tries++) {
                int tid = (rr_tuple + tries) % k_active;
                double r = db_tuple_rate_mbps(&tuples[tid], now);
                if (r < per_tuple_cap && r < best_rate) {
                    best_rate = r;
                    chosen = tid;
                }
            }
            if (chosen < 0) {
                /* Wait briefly so no tuple ever exceeds cap */
                next_tx_ns = now + 200000LL;
                break;
            }
            rr_tuple = (chosen + 1) % k_active;

            double r_after = db_tuple_record_tx(&tuples[chosen], DB_WIRE_LEN, now);
            if (r_after > max_single_tuple_mbps) {
                max_single_tuple_mbps = r_after;
            }

            /* Exact 1.0s sliding-window blocker check */
            int blocked = (r_after >= block_threshold_mbps);
            if (blocked) {
                if (now >= tuples[chosen].trip_cooldown_ns) {
                    trips++;
                    tuples[chosen].trip_cooldown_ns = now + 1000000000LL;
                }
            }

            /* Header: type(1), block_id(4), shard_idx(1), k(1), m(1), tuple(2), pad(2), tx_ns(8), seq(4) */
            tx_pkt[0] = is_parity ? 2 : 1;
            write_u32_be(tx_pkt + 1, cur_block_id);
            tx_pkt[5] = (uint8_t)s_idx;
            tx_pkt[6] = (uint8_t)fec_k;
            tx_pkt[7] = (uint8_t)fec_m;
            write_u16_be(tx_pkt + 8, (uint16_t)chosen);
            write_u16_be(tx_pkt + 10, 0);
            write_u64_be(tx_pkt + 12, (uint64_t)now);
            write_u32_be(tx_pkt + 20, (uint32_t)wire_pkts_scheduled);

            if (is_parity) {
                memcpy(tx_pkt + DB_HDR_LEN, enc_par + (size_t)s_idx * DB_PKT_PAYLOAD, DB_PKT_PAYLOAD);
                tx_par_sent++;
            } else {
                memcpy(tx_pkt + DB_HDR_LEN, enc_src + (size_t)s_idx * DB_PKT_PAYLOAD, DB_PKT_PAYLOAD);
                tx_src_sent++;
            }
            tx_wire_bytes += DB_WIRE_LEN;
            wire_pkts_scheduled++;

            /* Apply simulated blocking / base loss before queueing forward delay */
            double drop_p = blocked ? (1.0 - (1.0 - base_loss) * (1.0 - blocked_drop_rate)) : base_loss;
            if (rng_uniform(&rng) < drop_p) {
                tx_dropped_sim++;
            } else {
                dq_push(fwd_q, now + owd_ns, chosen, tx_pkt, DB_WIRE_LEN);
            }

            cur_shard_idx++;
            if (cur_shard_idx >= fec_k + fec_m) {
                cur_shard_idx = 0;
                cur_block_id++;
            }
            next_tx_ns = start_ns + (int64_t)((double)wire_pkts_scheduled * wire_interval_ns);
            send_budget++;
        }

        /* 2. Release matured forward packets over real loopback UDP sockets */
        int rel_guard = 0;
        while (fwd_q->head != fwd_q->tail && rel_guard < 64) {
            db_delayed_pkt_t *p = &fwd_q->q[fwd_q->head];
            if (now < p->release_ns) break;
            db_tuple_t *t = &tuples[p->tuple_idx];
            sendto(t->tx_sock, (const char *)p->data, p->len, 0,
                   (struct sockaddr *)&t->rx_addr, sizeof(t->rx_addr));
            fwd_q->head = (fwd_q->head + 1) & (DB_DELAY_CAP - 1);
            rel_guard++;
        }

        /* 3. Receive on all real RX loopback UDP sockets & run GF(256) RS decode */
        for (int i = 0; i < k_active; i++) {
            for (int rg = 0; rg < 8; rg++) {
                struct sockaddr_in from;
                socklen_t flen = sizeof(from);
                int r = recvfrom(tuples[i].rx_sock, (char *)rx_pkt, sizeof(rx_pkt), 0,
                                 (struct sockaddr *)&from, &flen);
                if (r < DB_HDR_LEN) break;

                uint8_t ptype = rx_pkt[0];
                uint32_t bid = read_u32_be(rx_pkt + 1);
                int sidx = rx_pkt[5];
                int rk = rx_pkt[6];
                int rm = rx_pkt[7];
                uint64_t orig_ts = read_u64_be(rx_pkt + 12);

                db_rx_block_t *blk = &rx_blocks[bid % DB_RX_BLOCKS];
                if (!blk->valid || blk->block_id != bid) {
                    blk->block_id = bid;
                    blk->valid = 1;
                    blk->recovered_done = 0;
                    blk->src_count = 0;
                    blk->par_count = 0;
                    memset(blk->src_present, 0, sizeof(blk->src_present));
                    memset(blk->par_present, 0, sizeof(blk->par_present));
                }

                if (ptype == 1 && sidx < rk && !blk->src_present[sidx]) {
                    blk->src_present[sidx] = 1;
                    blk->src_count++;
                    memcpy(blk->src_flat + (size_t)sidx * DB_PKT_PAYLOAD,
                           rx_pkt + DB_HDR_LEN, DB_PKT_PAYLOAD);
                    rx_src_raw++;
                } else if (ptype == 2 && sidx < rm && !blk->par_present[sidx]) {
                    blk->par_present[sidx] = 1;
                    blk->par_count++;
                    memcpy(blk->par_flat + (size_t)sidx * DB_PKT_PAYLOAD,
                           rx_pkt + DB_HDR_LEN, DB_PKT_PAYLOAD);
                    rx_par_raw++;
                }

                if (!blk->recovered_done && blk->src_count < rk &&
                    (blk->src_count + blk->par_count) >= rk) {
                    int64_t t0 = hn_now_ns();
                    int rec = db_rs_decode(blk->src_flat, blk->src_present,
                                           blk->par_flat, blk->par_present,
                                           rk, rm, DB_PKT_PAYLOAD);
                    dec_total_ns += (hn_now_ns() - t0);
                    if (rec > 0) {
                        rx_src_recovered += (uint64_t)rec;
                        dec_blk_bytes += (uint64_t)rk * DB_PKT_PAYLOAD;
                        for (int s = 0; s < rk; s++) blk->src_present[s] = 1;
                        blk->src_count = rk;
                    }
                    blk->recovered_done = 1;
                }

                /* Echo compact ACK into reverse delay queue (every 4th packet to stay lean) */
                if (ptype == 1 && (sidx % 4 == 0)) {
                    uint8_t ack[24];
                    ack[0] = 3;
                    write_u32_be(ack + 1, bid);
                    ack[5] = (uint8_t)sidx;
                    ack[6] = 0; ack[7] = 0;
                    write_u16_be(ack + 8, (uint16_t)i);
                    write_u16_be(ack + 10, 0);
                    write_u64_be(ack + 12, orig_ts);
                    write_u32_be(ack + 20, 0);
                    dq_push(rev_q, now + owd_ns, i, ack, 24);
                }
            }
        }

        /* 4. Release matured reverse ACKs over real UDP sockets */
        int rev_guard = 0;
        while (rev_q->head != rev_q->tail && rev_guard < 64) {
            db_delayed_pkt_t *p = &rev_q->q[rev_q->head];
            if (now < p->release_ns) break;
            db_tuple_t *t = &tuples[p->tuple_idx];
            sendto(t->rx_sock, (const char *)p->data, p->len, 0,
                   (struct sockaddr *)&t->tx_addr, sizeof(t->tx_addr));
            rev_q->head = (rev_q->head + 1) & (DB_DELAY_CAP - 1);
            rev_guard++;
        }

        /* 5. Receive ACKs on TX sockets and measure real RTT */
        for (int i = 0; i < k_active; i++) {
            for (int rg = 0; rg < 8; rg++) {
                int r = recvfrom(tuples[i].tx_sock, (char *)rx_pkt, 64, 0, NULL, NULL);
                if (r < 24) break;
                if (rx_pkt[0] == 3 && n_rtt < DB_MAX_RTT_SAMPLES) {
                    uint64_t orig_ts = read_u64_be(rx_pkt + 12);
                    int64_t rtt_ns = hn_now_ns() - (int64_t)orig_ts;
                    if (rtt_ns > 0) {
                        rtt_samples[n_rtt++] = (double)rtt_ns / 1e6;
                    }
                }
            }
        }

        if (now < next_tx_ns) {
            hn_cpu_relax();
        }
    }

    double actual_dur = duration_sec;
    double wire_mbps = ((double)tx_wire_bytes * 8.0) / (actual_dur * 1e6);
    uint64_t delivered_src = rx_src_raw + rx_src_recovered;
    double net_goodput_mbps = ((double)delivered_src * DB_PKT_PAYLOAD * 8.0) / (actual_dur * 1e6);
    double pre_fec_loss_pct = tx_src_sent > 0 ?
        100.0 * (1.0 - (double)rx_src_raw / (double)tx_src_sent) : 0.0;
    double post_fec_loss_pct = tx_src_sent > 0 ?
        100.0 * (1.0 - (double)delivered_src / (double)tx_src_sent) : 0.0;
    if (pre_fec_loss_pct < 0.0) pre_fec_loss_pct = 0.0;
    if (post_fec_loss_pct < 0.0) post_fec_loss_pct = 0.0;

    double fec_encode_mbps = enc_total_ns > 0 ?
        ((double)enc_src_bytes * 8.0) / ((double)enc_total_ns / 1e9) / 1e6 : 0.0;
    double fec_decode_mbps = dec_total_ns > 0 ?
        ((double)dec_blk_bytes * 8.0) / ((double)dec_total_ns / 1e9) / 1e6 : 0.0;

    double rtt_p50 = 0.0, rtt_p95 = 0.0, rtt_p99 = 0.0;
    if (n_rtt > 0) {
        qsort(rtt_samples, (size_t)n_rtt, sizeof(double), cmp_double);
        rtt_p50 = rtt_samples[(size_t)(0.50 * (n_rtt - 1))];
        rtt_p95 = rtt_samples[(size_t)(0.95 * (n_rtt - 1))];
        rtt_p99 = rtt_samples[(size_t)(0.99 * (n_rtt - 1))];
    }

    int ok = (trips == 0 && post_fec_loss_pct < 2.0 && rtt_p95 < 45.0 &&
              (target_mbps < 50.0 || net_goodput_mbps >= 50.0));

    for (int i = 0; i < total_tuples; i++) {
        hn_close_sock(tuples[i].tx_sock);
        hn_close_sock(tuples[i].rx_sock);
    }
    free(tuples);
    free(fwd_q);
    free(rev_q);
    free(rx_blocks);
    free(rtt_samples);

    char json[1536];
    snprintf(json, sizeof(json),
             "{\"ok\": %s, \"net_goodput_mbps\": %.3f, \"wire_mbps\": %.3f, "
             "\"max_single_tuple_mbps\": %.3f, \"trips\": %d, "
             "\"pre_fec_loss_pct\": %.3f, \"post_fec_loss_pct\": %.3f, "
             "\"rtt_p50_ms\": %.3f, \"rtt_p95_ms\": %.3f, \"rtt_p99_ms\": %.3f, "
             "\"packets_sent\": %llu, \"packets_received_src\": %llu, "
             "\"packets_recovered\": %llu, \"fec_encode_mbps\": %.1f, "
             "\"fec_decode_mbps\": %.1f, \"duration_sec\": %.3f}\n",
             ok ? "true" : "false",
             net_goodput_mbps,
             wire_mbps,
             max_single_tuple_mbps,
             trips,
             pre_fec_loss_pct,
             post_fec_loss_pct,
             rtt_p50,
             rtt_p95,
             rtt_p99,
             (unsigned long long)tx_src_sent,
             (unsigned long long)rx_src_raw,
             (unsigned long long)rx_src_recovered,
             fec_encode_mbps,
             fec_decode_mbps,
             actual_dur);
    write_json_out(output_path, json);
    return 0;
}

int main(int argc, char **argv) {
    hn_platform_init();
    int rc = 2;
    if (argc >= 2 && strcmp(argv[1], "punch") == 0) {
        rc = cmd_punch(argc - 2, argv + 2);
    } else if (argc >= 2 && strcmp(argv[1], "dataplane-bench") == 0) {
        rc = cmd_dataplane_bench(argc - 2, argv + 2);
    } else {
        fprintf(stderr, "Usage: %s <punch|dataplane-bench> [options]\n",
                argc > 0 ? argv[0] : "hysteria_udp");
    }
    hn_platform_cleanup();
    return rc;
}
