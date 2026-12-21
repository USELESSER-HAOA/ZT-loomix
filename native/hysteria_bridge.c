/*
 * HysteriaNet Pure C11 Cross-Platform Resident Sunshine-Moonlight Bridge
 * Zero third-party dependencies. Reuses hysteria_fec_pacer.c directly.
 *
 * Subcommands:
 *   hysteria_bridge host   [options]
 *   hysteria_bridge client [options]
 *
 * Build:
 *   Windows (MinGW-w64): gcc -O3 -std=c11 -Wall -Wextra hysteria_bridge.c hysteria_fec_pacer.c -o hysteria_bridge.exe -lws2_32 -lwinmm -lm
 *   Linux:               gcc -O3 -std=c11 -Wall -Wextra hysteria_bridge.c hysteria_fec_pacer.c -o hysteria_bridge -lpthread -lm
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif

#include <errno.h>
#include <math.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#  include <windows.h>
#  include <mmsystem.h>
   typedef SOCKET hb_sock_t;
#  define HB_INVALID_SOCK INVALID_SOCKET
#  define hb_close_sock(s) closesocket(s)
#  define hb_poll WSAPoll
   typedef WSAPOLLFD hb_pollfd_t;
   typedef HANDLE hb_thread_t;
   typedef CRITICAL_SECTION hb_mutex_t;
#  define hb_mutex_init(m) InitializeCriticalSection(m)
#  define hb_mutex_lock(m) EnterCriticalSection(m)
#  define hb_mutex_unlock(m) LeaveCriticalSection(m)
#  define hb_mutex_destroy(m) DeleteCriticalSection(m)
#else
#  include <arpa/inet.h>
#  include <fcntl.h>
#  include <netdb.h>
#  include <netinet/in.h>
#  include <netinet/tcp.h>
#  include <poll.h>
#  include <pthread.h>
#  include <sched.h>
#  include <sys/socket.h>
#  include <sys/types.h>
#  include <time.h>
#  include <unistd.h>
   typedef int hb_sock_t;
#  define HB_INVALID_SOCK (-1)
#  define hb_close_sock(s) close(s)
#  define hb_poll poll
   typedef struct pollfd hb_pollfd_t;
   typedef pthread_t hb_thread_t;
   typedef pthread_mutex_t hb_mutex_t;
#  define hb_mutex_init(m) pthread_mutex_init((m), NULL)
#  define hb_mutex_lock(m) pthread_mutex_lock(m)
#  define hb_mutex_unlock(m) pthread_mutex_unlock(m)
#  define hb_mutex_destroy(m) pthread_mutex_destroy(m)
#endif

/* Extern API from hysteria_fec_pacer.c */
extern int hn_rs_encode(const uint8_t *src_flat, int k, int m, int pkt_len,
                        uint8_t *parity_flat);
extern int hn_rs_decode(uint8_t *src_flat, const uint8_t *src_present,
                        const uint8_t *par_flat, const uint8_t *par_present,
                        int k, int m, int pkt_len);
extern void *hn_pacer_create(double rate_mbps, int burst_pkts, int ref_bytes);
extern void hn_pacer_set_rate(void *h, double rate_mbps);
extern double hn_pacer_reserve(void *h, int pkt_bytes);
extern double hn_pacer_pace(void *h, int pkt_bytes);
extern void hn_pacer_destroy(void *h);

/* -------------------------------------------------------------------------- */
/* Constants & Wire Protocol                                                  */
/* -------------------------------------------------------------------------- */

#define HB_HDR_LEN 32
#define HB_MAGIC "HNB1"
#define HB_MAX_K 16
#define HB_MAX_M 16
#define HB_MAX_SHARD_LEN 2048
#define HB_MAX_WIRE_PKT (HB_HDR_LEN + HB_MAX_SHARD_LEN)
#define HB_MAX_TUPLES 48
#define HB_MAX_K_ACTIVE_CAP 24
#define HB_DELAY_CAP 16384
#define HB_TXQ_CAP 1024
#define HB_RX_BLOCKS 256
#define HB_MAX_RTT_SAMPLES 16384
#define HB_MAX_OWD_BUCKETS 128
#define HB_DEDUP_CAP 64

/* Packet types */
#define HB_PKT_DATA_VIDEO    1
#define HB_PKT_DATA_AUDIO    2
#define HB_PKT_DATA_CTRL     3
#define HB_PKT_FEC_PARITY    4
#define HB_PKT_INPUT_FAST    5
#define HB_PKT_PROBE_PING    6
#define HB_PKT_PROBE_PONG    7
#define HB_PKT_TWCC_FB       8
#define HB_PKT_HANDSHAKE     9
#define HB_PKT_HANDSHAKE_ACK 10

/* Track IDs */
#define HB_TRACK_VIDEO 0
#define HB_TRACK_AUDIO 1
#define HB_TRACK_CTRL  2

/* Modes */
#define HB_MODE_HYSTERIA 0
#define HB_MODE_BASELINE 1

/* Tuple states */
#define HB_T_UNUSED   0
#define HB_T_ACTIVE   1
#define HB_T_STANDBY  2
#define HB_T_COOLDOWN 3

/* BW Phases */
#define HB_BW_STARTUP  0
#define HB_BW_DRAIN    1
#define HB_BW_CRUISE   2
#define HB_BW_PROBE_BW 3

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

/* -------------------------------------------------------------------------- */
/* Platform Timing, Threading, Socket & Endian Helpers                        */
/* -------------------------------------------------------------------------- */

static int64_t g_qpc_freq = 0;

#if defined(__x86_64__) || defined(__i386__)
static inline void hb_cpu_relax(void) { __asm__ __volatile__("pause" ::: "memory"); }
#elif defined(__aarch64__)
static inline void hb_cpu_relax(void) { __asm__ __volatile__("yield" ::: "memory"); }
#else
static inline void hb_cpu_relax(void) {}
#endif

static void hb_platform_init(void) {
#if defined(_WIN32)
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    timeBeginPeriod(1);
    LARGE_INTEGER f;
    QueryPerformanceFrequency(&f);
    g_qpc_freq = (int64_t)f.QuadPart;
#else
    (void)g_qpc_freq;
    signal(SIGPIPE, SIG_IGN);
#endif
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
}

static void hb_platform_cleanup(void) {
#if defined(_WIN32)
    timeEndPeriod(1);
    WSACleanup();
#endif
}

static inline int64_t hb_now_ns(void) {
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

static void hb_sleep_ms(int ms) {
    if (ms <= 0) return;
#if defined(_WIN32)
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
#endif
}

typedef void *(*hb_thread_fn)(void *);

typedef struct {
    hb_thread_fn fn;
    void *arg;
} hb_thr_wrap_t;

#if defined(_WIN32)
static DWORD WINAPI hb_win_thr_entry(LPVOID p) {
    hb_thr_wrap_t *w = (hb_thr_wrap_t *)p;
    hb_thread_fn fn = w->fn;
    void *arg = w->arg;
    free(w);
    fn(arg);
    return 0;
}
static int hb_thread_start(hb_thread_t *t, hb_thread_fn fn, void *arg) {
    hb_thr_wrap_t *w = (hb_thr_wrap_t *)malloc(sizeof(hb_thr_wrap_t));
    if (!w) return -1;
    w->fn = fn;
    w->arg = arg;
    *t = CreateThread(NULL, 0, hb_win_thr_entry, w, 0, NULL);
    if (!*t) { free(w); return -1; }
    return 0;
}
static void hb_thread_join(hb_thread_t t) {
    if (t) {
        WaitForSingleObject(t, 5000);
        CloseHandle(t);
    }
}
static void hb_thread_detach(hb_thread_t t) {
    if (t) CloseHandle(t);
}
#else
static void *hb_posix_thr_entry(void *p) {
    hb_thr_wrap_t *w = (hb_thr_wrap_t *)p;
    hb_thread_fn fn = w->fn;
    void *arg = w->arg;
    free(w);
    return fn(arg);
}
static int hb_thread_start(hb_thread_t *t, hb_thread_fn fn, void *arg) {
    hb_thr_wrap_t *w = (hb_thr_wrap_t *)malloc(sizeof(hb_thr_wrap_t));
    if (!w) return -1;
    w->fn = fn;
    w->arg = arg;
    if (pthread_create(t, NULL, hb_posix_thr_entry, w) != 0) {
        free(w);
        return -1;
    }
    return 0;
}
static void hb_thread_join(hb_thread_t t) {
    pthread_join(t, NULL);
}
static void hb_thread_detach(hb_thread_t t) {
    pthread_detach(t);
}
#endif

static int hb_set_nonblocking(hb_sock_t s) {
#if defined(_WIN32)
    u_long mode = 1;
    return ioctlsocket(s, FIONBIO, &mode);
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(s, F_SETFL, flags | O_NONBLOCK);
#endif
}

static int hb_set_blocking(hb_sock_t s) {
#if defined(_WIN32)
    u_long mode = 0;
    return ioctlsocket(s, FIONBIO, &mode);
#else
    int flags = fcntl(s, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(s, F_SETFL, flags & ~O_NONBLOCK);
#endif
}

static hb_sock_t hb_open_udp(const char *bind_ip, uint16_t port, uint16_t *out_port, int buf_bytes) {
    hb_sock_t s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == HB_INVALID_SOCK) return HB_INVALID_SOCK;
    hb_set_nonblocking(s);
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
    } else if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
        hb_close_sock(s);
        return HB_INVALID_SOCK;
    }
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        hb_close_sock(s);
        return HB_INVALID_SOCK;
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

static hb_sock_t hb_listen_tcp(const char *bind_ip, uint16_t port, uint16_t *out_port) {
    hb_sock_t s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == HB_INVALID_SOCK) return HB_INVALID_SOCK;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (!bind_ip || bind_ip[0] == '\0' || strcmp(bind_ip, "0.0.0.0") == 0) {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, bind_ip, &addr.sin_addr) != 1) {
        hb_close_sock(s);
        return HB_INVALID_SOCK;
    }
    if (bind(s, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        hb_close_sock(s);
        return HB_INVALID_SOCK;
    }
    if (listen(s, 32) != 0) {
        hb_close_sock(s);
        return HB_INVALID_SOCK;
    }
    hb_set_nonblocking(s);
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

static hb_sock_t hb_connect_tcp(const char *host, uint16_t port, int timeout_ms) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        char pstr[16];
        snprintf(pstr, sizeof(pstr), "%u", (unsigned)port);
        if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) {
            return HB_INVALID_SOCK;
        }
        memcpy(&addr, res->ai_addr, sizeof(addr));
        freeaddrinfo(res);
    }

    hb_sock_t s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == HB_INVALID_SOCK) return HB_INVALID_SOCK;
    int one = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    hb_set_nonblocking(s);

    int rc = connect(s, (struct sockaddr *)&addr, sizeof(addr));
    if (rc != 0) {
        hb_pollfd_t pfd;
        pfd.fd = s;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int pr = hb_poll(&pfd, 1, timeout_ms);
        if (pr <= 0 || !(pfd.revents & (POLLOUT))) {
            hb_close_sock(s);
            return HB_INVALID_SOCK;
        }
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &elen) != 0 || err != 0) {
            hb_close_sock(s);
            return HB_INVALID_SOCK;
        }
    }
    return s;
}

static inline void w16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xFF);
}
static inline void w32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)(v & 0xFF);
}
static inline void w64(uint8_t *p, uint64_t v) {
    w32(p, (uint32_t)(v >> 32));
    w32(p + 4, (uint32_t)(v & 0xFFFFFFFFULL));
}
static inline uint16_t r16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}
static inline uint32_t r32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}
static inline uint64_t r64(const uint8_t *p) {
    return ((uint64_t)r32(p) << 32) | (uint64_t)r32(p + 4);
}
static inline void wf32(uint8_t *p, float f) {
    uint32_t u = 0; memcpy(&u, &f, 4); w32(p, u);
}
static inline float rf32(const uint8_t *p) {
    uint32_t u = r32(p); float f = 0.0f; memcpy(&f, &u, 4); return f;
}

static inline uint64_t hb_rng_next(uint64_t *state) {
    uint64_t x = *state;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 2685821657736338717ULL;
}
static inline double hb_rng_uniform(uint64_t *state) {
    return (double)(hb_rng_next(state) >> 11) * (1.0 / 9007199254740992.0);
}

static int dbl_cmp(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static double percentile_sorted(const double *arr, int n, double p) {
    if (n <= 0) return 0.0;
    if (n == 1) return arr[0];
    double idx = (p / 100.0) * (double)(n - 1);
    int lo = (int)idx;
    int hi = (lo + 1 < n) ? lo + 1 : lo;
    double frac = idx - (double)lo;
    return arr[lo] * (1.0 - frac) + arr[hi] * frac;
}

static void write_file_str(const char *path, const char *data) {
    if (!path || path[0] == '\0' || !data) return;
    FILE *fp = fopen(path, "wb");
    if (fp) {
        fputs(data, fp);
        fclose(fp);
    }
}

/* Case-insensitive substring search */
static const char *hb_strcasestr(const char *hay, const char *needle) {
    if (!hay || !needle || !*needle) return hay;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i]) {
            char a = p[i];
            char b = needle[i];
            if (a >= 'A' && a <= 'Z') a = (char)(a + 32);
            if (b >= 'A' && b <= 'Z') b = (char)(b + 32);
            if (a != b) break;
            i++;
        }
        if (i == nlen) return p;
    }
    return NULL;
}

/* -------------------------------------------------------------------------- */
/* Wire Header Helper                                                         */
/* -------------------------------------------------------------------------- */

typedef struct {
    uint8_t type;
    uint8_t flags;
    uint8_t tuple_id;
    uint8_t sub_id;
    uint32_t block_id;
    uint32_t seq;
    uint64_t tx_ts_us;
    uint8_t fec_k;
    uint8_t fec_m;
    uint16_t payload_len;
    uint32_t meta;
} hb_hdr_t;

static void hb_pack_hdr(uint8_t *buf, const hb_hdr_t *h) {
    memcpy(buf, HB_MAGIC, 4);
    buf[4] = h->type;
    buf[5] = h->flags;
    buf[6] = h->tuple_id;
    buf[7] = h->sub_id;
    w32(buf + 8, h->block_id);
    w32(buf + 12, h->seq);
    w64(buf + 16, h->tx_ts_us);
    buf[24] = h->fec_k;
    buf[25] = h->fec_m;
    w16(buf + 26, h->payload_len);
    w32(buf + 28, h->meta);
}

static int hb_unpack_hdr(const uint8_t *buf, int len, hb_hdr_t *h) {
    if (len < HB_HDR_LEN || memcmp(buf, HB_MAGIC, 4) != 0) return -1;
    h->type = buf[4];
    h->flags = buf[5];
    h->tuple_id = buf[6];
    h->sub_id = buf[7];
    h->block_id = r32(buf + 8);
    h->seq = r32(buf + 12);
    h->tx_ts_us = r64(buf + 16);
    h->fec_k = buf[24];
    h->fec_m = buf[25];
    h->payload_len = r16(buf + 26);
    h->meta = r32(buf + 28);
    if (HB_HDR_LEN + (int)h->payload_len > len) return -1;
    return 0;
}

/* -------------------------------------------------------------------------- */
/* FEC Level Table (matches src/hysterianet/fec.py L0-L4)                     */
/* -------------------------------------------------------------------------- */

static const int g_fec_k[5] = {16, 16, 12, 8, 8};
static const int g_fec_m[5] = {2, 4, 4, 4, 8};

static double fec_redundancy_for_level(int lvl) {
    if (lvl < 0) lvl = 0;
    if (lvl > 4) lvl = 4;
    return (double)g_fec_m[lvl] / (double)g_fec_k[lvl];
}

/* -------------------------------------------------------------------------- */
/* Delay Min-Heap (for exact extra_owd_ms emulation)                          */
/* -------------------------------------------------------------------------- */

typedef struct {
    int64_t release_ns;
    int tuple_idx;
    hb_sock_t sock;
    struct sockaddr_in dst;
    uint16_t len;
    uint8_t data[HB_MAX_WIRE_PKT];
} hb_delay_item_t;

typedef struct {
    hb_delay_item_t *items;
    int cap;
    int count;
} hb_delay_heap_t;

static int hb_dheap_init(hb_delay_heap_t *h, int cap) {
    h->items = (hb_delay_item_t *)calloc((size_t)cap, sizeof(hb_delay_item_t));
    h->cap = h->items ? cap : 0;
    h->count = 0;
    return h->items ? 0 : -1;
}

static void hb_dheap_free(hb_delay_heap_t *h) {
    free(h->items);
    h->items = NULL;
    h->cap = 0;
    h->count = 0;
}

static void hb_dheap_push(hb_delay_heap_t *h, int64_t release_ns, int tuple_idx,
                          hb_sock_t sock, const struct sockaddr_in *dst,
                          const uint8_t *data, int len) {
    if (h->count >= h->cap || len <= 0 || len > HB_MAX_WIRE_PKT) return;
    int i = h->count++;
    while (i > 0) {
        int parent = (i - 1) >> 1;
        if (h->items[parent].release_ns <= release_ns) break;
        h->items[i] = h->items[parent];
        i = parent;
    }
    h->items[i].release_ns = release_ns;
    h->items[i].tuple_idx = tuple_idx;
    h->items[i].sock = sock;
    h->items[i].dst = *dst;
    h->items[i].len = (uint16_t)len;
    memcpy(h->items[i].data, data, (size_t)len);
}

static int hb_dheap_drain(hb_delay_heap_t *h, int64_t now_ns) {
    int sent = 0;
    while (h->count > 0 && h->items[0].release_ns <= now_ns) {
        hb_delay_item_t top = h->items[0];
        h->count--;
        if (h->count > 0) {
            hb_delay_item_t last = h->items[h->count];
            int i = 0;
            for (;;) {
                int left = 2 * i + 1;
                if (left >= h->count) break;
                int right = left + 1;
                int sm = (right < h->count && h->items[right].release_ns < h->items[left].release_ns) ? right : left;
                if (last.release_ns <= h->items[sm].release_ns) break;
                h->items[i] = h->items[sm];
                i = sm;
            }
            h->items[i] = last;
        }
        sendto(top.sock, (const char *)top.data, (int)top.len, 0,
               (const struct sockaddr *)&top.dst, sizeof(top.dst));
        sent++;
    }
    return sent;
}

/* -------------------------------------------------------------------------- */
/* Auditable Per-5-Tuple QoS Simulator (10x100ms sliding window)              */
/* -------------------------------------------------------------------------- */

typedef struct {
    int used;
    char key[160];
    uint64_t tx_packets;
    uint64_t tx_bytes;
    uint64_t passed_packets;
    uint64_t passed_bytes;
    uint64_t dropped_blocked;
    uint64_t dropped_base;
    uint64_t dropped_forced;
    uint64_t trip_count;
    double max_mbps;
    double blocked_seconds;
    uint64_t buckets[10];
    int64_t last_bidx;
    int is_blocked;
    double blocked_until_s;
    double blocked_started_s;
} hb_qos_tuple_t;

typedef struct {
    int enabled;
    double block_threshold_mbps;
    double blocked_drop_rate;
    double cooldown_sec;
    double base_loss_rate;
    double extra_owd_ms;
    double blackhole_at_sec;
    double blackhole_dur_sec;
    double blackhole_drop_rate;
    int blackhole_tuple_idx;
    uint64_t rng_state;
    double start_s;
    hb_qos_tuple_t tuples[HB_MAX_TUPLES];
    int tuple_count;
    int total_trips;
    uint64_t total_tx_pkts;
    uint64_t total_tx_bytes;
    uint64_t total_passed_pkts;
    uint64_t total_dropped_blocked;
    uint64_t total_dropped_base;
    uint64_t total_dropped_forced;
} hb_qos_t;

static void hb_qos_init(hb_qos_t *q, double now_s) {
    memset(q, 0, sizeof(*q));
    q->enabled = 1;
    q->block_threshold_mbps = 5.0;
    q->blocked_drop_rate = 0.80;
    q->cooldown_sec = 60.0;
    q->blackhole_drop_rate = 0.80;
    q->blackhole_tuple_idx = -1;
    q->rng_state = 0x517CC1B727220A95ULL;
    q->start_s = now_s;
}

static double hb_qos_advance_bucket(hb_qos_tuple_t *qt, int64_t bidx, int add_bytes) {
    if (qt->last_bidx < 0) {
        memset(qt->buckets, 0, sizeof(qt->buckets));
        qt->last_bidx = bidx;
    } else if (bidx > qt->last_bidx) {
        int64_t delta = bidx - qt->last_bidx;
        if (delta >= 10) memset(qt->buckets, 0, sizeof(qt->buckets));
        else {
            for (int64_t i = 1; i <= delta; i++) {
                qt->buckets[(qt->last_bidx + i) % 10] = 0;
            }
        }
        qt->last_bidx = bidx;
    }
    if (add_bytes > 0) {
        qt->buckets[bidx % 10] += (uint64_t)add_bytes;
    }
    uint64_t sum = 0;
    for (int i = 0; i < 10; i++) sum += qt->buckets[i];
    return ((double)sum * 8.0) / 1e6;
}

/* Returns 1 if packet passes, 0 if dropped */
static int hb_qos_admit(hb_qos_t *q, int tuple_idx, const char *key,
                        int wire_bytes, double now_s, int64_t now_ns) {
    if (tuple_idx < 0 || tuple_idx >= HB_MAX_TUPLES) return 1;
    hb_qos_tuple_t *qt = &q->tuples[tuple_idx];
    if (!qt->used) {
        qt->used = 1;
        qt->last_bidx = -1;
        snprintf(qt->key, sizeof(qt->key), "%s", key ? key : "tuple");
        q->tuple_count++;
    }
    int64_t bidx = now_ns / 100000000LL; /* 100 ms buckets */
    double rate_mbps = hb_qos_advance_bucket(qt, bidx, wire_bytes);
    if (rate_mbps > qt->max_mbps) qt->max_mbps = rate_mbps;

    qt->tx_packets++;
    qt->tx_bytes += (uint64_t)wire_bytes;
    q->total_tx_pkts++;
    q->total_tx_bytes += (uint64_t)wire_bytes;

    if (!q->enabled) {
        qt->passed_packets++;
        qt->passed_bytes += (uint64_t)wire_bytes;
        q->total_passed_pkts++;
        return 1;
    }

    /* Release expired block */
    if (qt->is_blocked && now_s >= qt->blocked_until_s) {
        qt->blocked_seconds += (qt->blocked_until_s - qt->blocked_started_s);
        qt->is_blocked = 0;
    }

    /* Check > block_threshold_mbps */
    if (rate_mbps > q->block_threshold_mbps) {
        if (!qt->is_blocked) {
            qt->is_blocked = 1;
            qt->blocked_started_s = now_s;
            qt->trip_count++;
            q->total_trips++;
        }
        qt->blocked_until_s = now_s + q->cooldown_sec;
    }

    /* Drop if blocked */
    if (qt->is_blocked && hb_rng_uniform(&q->rng_state) < q->blocked_drop_rate) {
        qt->dropped_blocked++;
        q->total_dropped_blocked++;
        return 0;
    }

    /* Scheduled forced blackhole on target tuple */
    if (q->blackhole_dur_sec > 0.0 && q->blackhole_at_sec > 0.0) {
        double rel = now_s - q->start_s;
        if (rel >= q->blackhole_at_sec && rel < (q->blackhole_at_sec + q->blackhole_dur_sec)) {
            if (q->blackhole_tuple_idx < 0) q->blackhole_tuple_idx = tuple_idx;
            if (tuple_idx == q->blackhole_tuple_idx) {
                if (hb_rng_uniform(&q->rng_state) < q->blackhole_drop_rate) {
                    qt->dropped_forced++;
                    q->total_dropped_forced++;
                    return 0;
                }
            }
        }
    }

    /* Baseline random loss */
    if (q->base_loss_rate > 0.0 && hb_rng_uniform(&q->rng_state) < q->base_loss_rate) {
        qt->dropped_base++;
        q->total_dropped_base++;
        return 0;
    }

    qt->passed_packets++;
    qt->passed_bytes += (uint64_t)wire_bytes;
    q->total_passed_pkts++;
    return 1;
}

/* -------------------------------------------------------------------------- */
/* Phase-5 Inlined Adaptive Bandwidth Controller                              */
/* -------------------------------------------------------------------------- */

typedef struct {
    int bucket;
    double min_owd;
} hb_owd_bkt_t;

typedef struct {
    double initial_mbps;
    double min_mbps;
    double max_mbps;
    double encap_overhead;
    double per_tuple_cap;
    int k_min;
    int k_max;
    double drain_dq_ms;
    double backoff_dq_ms;
    double probe_interval_sec;
    double min_owd_window_sec;
    double owd_bucket_sec;
    double drain_timeout_sec;
    double clamp_cooldown_sec;
    double fec_gate_hold_sec;
    double probe_duration_sec;
    double dq_ewma_alpha;
    double startup_gain;

    int phase;
    double c_est_mbps;
    double wire_budget_mbps;
    double video_target_mbps;
    double probe_rate_mbps;
    int max_allowed_fec_level;
    int recommended_k;
    int is_congested;
    double min_owd_ms;
    int has_min_owd;
    double last_dq_ms;
    int dq_init;

    double phase_entered_at;
    double last_probe_at;
    double probe_started_at;
    double probe_base_c_est;
    double probe_base_delivery;
    double probe_peak_delivery;
    double startup_best_delivery;
    double startup_max_clean_delivery;
    double startup_last_offered;
    double startup_last_step_ts;
    int has_startup_step;
    int plateau_rounds;
    double last_clamp_ts;
    int has_clamp_ts;
    double policer_ignore_until;
    double fec_gate_until;
    int congestion_events;
    int probe_success_events;
    uint64_t updates;

    /* Peak tracking for audit JSON */
    double startup_peak_wire_budget_mbps;
    double startup_peak_offered_mbps;

    hb_owd_bkt_t owd_bkts[HB_MAX_OWD_BUCKETS];
    int owd_head;
    int owd_count;
} hb_bw_t;

static inline double hb_clamp(double v, double lo, double hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static void hb_bw_init(hb_bw_t *b, double initial_mbps, double max_mbps,
                       double per_tuple_cap, int k_max, double now_s) {
    memset(b, 0, sizeof(*b));
    b->min_mbps = 2.0;
    b->max_mbps = max_mbps > b->min_mbps ? max_mbps : b->min_mbps;
    b->initial_mbps = hb_clamp(initial_mbps, b->min_mbps, b->max_mbps);
    b->encap_overhead = 1.12;
    b->per_tuple_cap = per_tuple_cap > 0.1 ? per_tuple_cap : 3.8;
    b->k_min = 4;
    b->k_max = k_max > 4 ? k_max : 24;
    b->drain_dq_ms = 3.5;
    b->backoff_dq_ms = 6.0;
    b->probe_interval_sec = 5.0;
    b->min_owd_window_sec = 15.0;
    b->owd_bucket_sec = 0.25;
    b->drain_timeout_sec = 0.45;
    b->clamp_cooldown_sec = 0.50;
    b->fec_gate_hold_sec = 3.0;
    b->probe_duration_sec = 0.40;
    b->dq_ewma_alpha = 0.50;
    b->startup_gain = 1.28;

    b->phase = HB_BW_STARTUP;
    b->c_est_mbps = b->initial_mbps;
    b->wire_budget_mbps = b->initial_mbps;
    b->video_target_mbps = b->initial_mbps / b->encap_overhead;
    b->probe_rate_mbps = b->initial_mbps;
    b->max_allowed_fec_level = 4;
    b->recommended_k = 8;
    b->phase_entered_at = now_s;
    b->last_probe_at = now_s;
    b->policer_ignore_until = -1e18;
    b->fec_gate_until = -1e18;
    b->startup_peak_wire_budget_mbps = b->initial_mbps;
}

static double hb_bw_update_owd(hb_bw_t *b, double owd_ms, double ts, double *out_raw_dq) {
    if (owd_ms < 0.0) owd_ms = 0.0;
    int bucket = (int)(ts / b->owd_bucket_sec);
    int max_age = (int)ceil(b->min_owd_window_sec / b->owd_bucket_sec);
    if (max_age < 1) max_age = 1;
    int cutoff = bucket - max_age;

    while (b->owd_count > 0 && b->owd_bkts[b->owd_head].bucket < cutoff) {
        b->owd_head = (b->owd_head + 1) % HB_MAX_OWD_BUCKETS;
        b->owd_count--;
    }

    if (b->owd_count > 0) {
        int last_idx = (b->owd_head + b->owd_count - 1) % HB_MAX_OWD_BUCKETS;
        if (bucket == b->owd_bkts[last_idx].bucket) {
            if (owd_ms < b->owd_bkts[last_idx].min_owd) {
                b->owd_bkts[last_idx].min_owd = owd_ms;
            }
        } else if (bucket > b->owd_bkts[last_idx].bucket) {
            if (b->owd_count == HB_MAX_OWD_BUCKETS) {
                b->owd_head = (b->owd_head + 1) % HB_MAX_OWD_BUCKETS;
                b->owd_count--;
            }
            int ni = (b->owd_head + b->owd_count) % HB_MAX_OWD_BUCKETS;
            b->owd_bkts[ni].bucket = bucket;
            b->owd_bkts[ni].min_owd = owd_ms;
            b->owd_count++;
        }
    } else {
        b->owd_head = 0;
        b->owd_count = 1;
        b->owd_bkts[0].bucket = bucket;
        b->owd_bkts[0].min_owd = owd_ms;
    }

    double min_v = b->owd_bkts[b->owd_head].min_owd;
    for (int i = 1; i < b->owd_count; i++) {
        double v = b->owd_bkts[(b->owd_head + i) % HB_MAX_OWD_BUCKETS].min_owd;
        if (v < min_v) min_v = v;
    }
    b->min_owd_ms = min_v;
    b->has_min_owd = 1;

    double raw_dq = owd_ms - min_v;
    if (raw_dq < 0.0) raw_dq = 0.0;
    *out_raw_dq = raw_dq;

    if (!b->dq_init) {
        b->last_dq_ms = raw_dq;
        b->dq_init = 1;
    } else {
        b->last_dq_ms = b->dq_ewma_alpha * raw_dq + (1.0 - b->dq_ewma_alpha) * b->last_dq_ms;
    }
    return b->last_dq_ms;
}

static int hb_bw_clamp_cong(hb_bw_t *b, double delivery, double ts, int severe, int policer) {
    if (b->has_clamp_ts && (ts - b->last_clamp_ts) < (b->clamp_cooldown_sec - 1e-6)) {
        return 0;
    }
    double deliv_cap, decay_floor;
    if (policer) {
        deliv_cap = delivery * 0.92;
        decay_floor = b->c_est_mbps * 0.72;
    } else {
        deliv_cap = delivery * (severe ? 0.94 : 0.96);
        decay_floor = b->c_est_mbps * (severe ? 0.75 : 0.80);
    }
    double target = deliv_cap > decay_floor ? deliv_cap : decay_floor;
    if (target < b->c_est_mbps) b->c_est_mbps = target;
    if (b->c_est_mbps < b->min_mbps) b->c_est_mbps = b->min_mbps;
    b->last_clamp_ts = ts;
    b->has_clamp_ts = 1;
    return 1;
}

static void hb_bw_on_feedback(hb_bw_t *b, double delivery, double offered,
                              double owd_ms, double loss, int corr,
                              double fec_r, int cur_fec_lvl, double ts) {
    b->updates++;
    if (delivery < 0.0) delivery = 0.0;
    if (offered < 0.0) offered = 0.0;
    loss = hb_clamp(loss, 0.0, 1.0);

    if (b->phase == HB_BW_STARTUP && offered > b->startup_peak_offered_mbps) {
        b->startup_peak_offered_mbps = offered;
    }

    double raw_dq = 0.0;
    double dq_ms = hb_bw_update_owd(b, owd_ms, ts, &raw_dq);

    double eff_drain_dq = b->drain_dq_ms;
    double eff_backoff_dq = b->backoff_dq_ms;
    if (b->has_min_owd && b->min_owd_ms > 16.0) {
        double scaled_d = b->min_owd_ms * 0.25;
        double scaled_b = b->min_owd_ms * 0.45;
        if (scaled_d > eff_drain_dq) eff_drain_dq = scaled_d;
        if (scaled_b > eff_backoff_dq) eff_backoff_dq = scaled_b;
    }

    int stale_ignored = (ts < b->policer_ignore_until);
    int active_load = (offered >= 0.50);
    int policer_by_loss = active_load && (!stale_ignored) && loss >= 0.40 &&
                          offered >= 0.85 * b->c_est_mbps && delivery < 0.75 * offered;
    int early_policer = active_load && (!stale_ignored) && loss >= 0.25 &&
                        offered >= 0.85 * b->c_est_mbps && delivery < 0.80 * offered;
    int corr_cong = active_load && corr && (offered >= b->c_est_mbps * 0.50);
    int policer_cong = corr_cong || policer_by_loss;
    int queue_cong = (active_load && (dq_ms >= eff_drain_dq)) || policer_cong;
    int severe_cong = (active_load && (dq_ms >= eff_backoff_dq)) || (corr_cong && dq_ms >= eff_drain_dq);

    double sat_denom = (loss < 0.35 ? (1.0 - loss) : 0.65);
    double est_wire = delivery / sat_denom;
    int tp_sat = active_load && (est_wire < 0.92 * offered ||
                 (offered >= b->c_est_mbps * 0.80 && est_wire < 0.96 * offered));
    int dq_sat = (offered >= b->c_est_mbps * 0.80) &&
                 (dq_ms >= (eff_backoff_dq * 2.0 > 12.0 ? eff_backoff_dq * 2.0 : 12.0));
    int saturated = tp_sat || dq_sat;

    double clean_delivery = delivery;
    if (dq_ms < 2.0 && raw_dq < 2.0 && !corr && loss < 0.40) {
        double ld = 1.0 - (loss < 0.35 ? loss : 0.35);
        if (ld < 0.50) ld = 0.50;
        clean_delivery = delivery / ld;
        if (offered > 0.0 && clean_delivery > offered * 1.15) clean_delivery = offered * 1.15;
    }

    int early_trig = 0;
    if (b->phase == HB_BW_STARTUP) {
        if (queue_cong) {
            b->congestion_events++;
            if (policer_by_loss || (corr_cong && (saturated || loss >= 0.20))) {
                if (hb_bw_clamp_cong(b, delivery, ts, 0, 1) && policer_by_loss) {
                    b->policer_ignore_until = ts + 2.0 * b->drain_timeout_sec;
                }
            } else if (saturated) {
                hb_bw_clamp_cong(b, delivery, ts, severe_cong, 0);
            }
            b->phase = HB_BW_DRAIN;
            b->phase_entered_at = ts;
        } else if (early_policer) {
            b->congestion_events++;
            b->c_est_mbps = delivery * 0.95;
            if (b->c_est_mbps < b->min_mbps) b->c_est_mbps = b->min_mbps;
            b->last_clamp_ts = ts;
            b->has_clamp_ts = 1;
            b->policer_ignore_until = ts + 2.0 * b->drain_timeout_sec;
            early_trig = 1;
            b->phase = HB_BW_DRAIN;
            b->phase_entered_at = ts;
        } else {
            if (!corr && dq_ms < 2.0 && raw_dq < 2.0 && loss < 0.25) {
                double anchor = (loss < 0.15) ? clean_delivery : delivery;
                if (anchor > b->startup_max_clean_delivery) {
                    b->startup_max_clean_delivery = anchor;
                }
            }
            int offered_rose = (b->startup_last_offered > 0.0 &&
                                offered >= b->startup_last_offered * 1.05);
            if (b->startup_best_delivery <= 0.0) {
                b->startup_best_delivery = clean_delivery;
                b->plateau_rounds = 0;
            } else if (clean_delivery >= b->startup_best_delivery * 1.12) {
                b->startup_best_delivery = clean_delivery;
                b->plateau_rounds = 0;
            } else if (offered_rose || offered > b->startup_best_delivery * 1.25) {
                b->plateau_rounds++;
            }
            if (offered > b->startup_last_offered) b->startup_last_offered = offered;

            if (b->plateau_rounds >= 3) {
                double est = b->startup_best_delivery > delivery ? b->startup_best_delivery : delivery;
                if (est > 0.0 && est < b->c_est_mbps) b->c_est_mbps = est;
                b->c_est_mbps = hb_clamp(b->c_est_mbps, b->min_mbps, b->max_mbps);
                b->phase = HB_BW_DRAIN;
                b->phase_entered_at = ts;
            } else if (b->c_est_mbps >= b->max_mbps * 0.999) {
                b->c_est_mbps = b->max_mbps;
                b->phase = HB_BW_DRAIN;
                b->phase_entered_at = ts;
            } else {
                double rtt_est = 2.0 * (b->has_min_owd ? b->min_owd_ms : 0.0) / 1000.0;
                double step_iv = 1.5 * rtt_est;
                if (step_iv < 0.12) step_iv = 0.12;
                int can_step = !b->has_startup_step || (ts - b->startup_last_step_ts) >= (step_iv - 1e-6);
                if (can_step && (offered >= b->c_est_mbps * 0.80 || clean_delivery >= b->c_est_mbps * 0.80)) {
                    double base_e = b->c_est_mbps > clean_delivery ? b->c_est_mbps : clean_delivery;
                    b->c_est_mbps = base_e * b->startup_gain;
                    if (b->c_est_mbps > b->max_mbps) b->c_est_mbps = b->max_mbps;
                    b->startup_last_step_ts = ts;
                    b->has_startup_step = 1;
                }
                if (b->c_est_mbps >= b->max_mbps * 0.999) {
                    b->c_est_mbps = b->max_mbps;
                    b->phase = HB_BW_DRAIN;
                    b->phase_entered_at = ts;
                }
            }
        }
    } else if (b->phase == HB_BW_DRAIN) {
        if ((dq_ms < 1.5 && !corr) || (ts - b->phase_entered_at) >= b->drain_timeout_sec) {
            b->phase = HB_BW_CRUISE;
            b->phase_entered_at = ts;
            b->last_probe_at = ts;
        }
    } else if (b->phase == HB_BW_CRUISE) {
        if (queue_cong) {
            b->congestion_events++;
            if (policer_by_loss || (corr_cong && (saturated || loss >= 0.20))) {
                if (hb_bw_clamp_cong(b, delivery, ts, 0, 1) && policer_by_loss) {
                    b->policer_ignore_until = ts + 2.0 * b->drain_timeout_sec;
                }
            } else if (saturated) {
                hb_bw_clamp_cong(b, delivery, ts, severe_cong, 0);
            }
            b->phase = HB_BW_DRAIN;
            b->phase_entered_at = ts;
        } else if ((ts - b->last_probe_at) >= b->probe_interval_sec &&
                   b->c_est_mbps < b->max_mbps * 0.99) {
            b->phase = HB_BW_PROBE_BW;
            b->phase_entered_at = ts;
            b->probe_started_at = ts;
            b->probe_base_c_est = b->c_est_mbps;
            b->probe_base_delivery = clean_delivery > 0.0 ? clean_delivery : 0.0;
            b->probe_peak_delivery = 0.0;
            b->probe_rate_mbps = b->c_est_mbps * 1.25;
            if (b->probe_rate_mbps > b->max_mbps) b->probe_rate_mbps = b->max_mbps;
        }
    } else { /* PROBE_BW */
        if (queue_cong) {
            b->congestion_events++;
            if (policer_by_loss || (corr_cong && (saturated || loss >= 0.20))) {
                if (hb_bw_clamp_cong(b, delivery, ts, 0, 1) && policer_by_loss) {
                    b->policer_ignore_until = ts + 2.0 * b->drain_timeout_sec;
                }
            } else if (saturated) {
                hb_bw_clamp_cong(b, delivery, ts, severe_cong, 0);
            }
            b->phase = HB_BW_DRAIN;
            b->phase_entered_at = ts;
        } else {
            if (dq_ms < 3.0 && clean_delivery > b->probe_peak_delivery) {
                b->probe_peak_delivery = clean_delivery;
            }
            if ((ts - b->probe_started_at) >= b->probe_duration_sec) {
                double ref = b->probe_base_c_est > b->probe_base_delivery ? b->probe_base_c_est : b->probe_base_delivery;
                int pushed = offered >= b->probe_rate_mbps * 0.80;
                if (dq_ms < 3.0 && pushed && ref > 0.0 && b->probe_peak_delivery >= ref * 1.08) {
                    if (b->probe_peak_delivery > b->c_est_mbps) b->c_est_mbps = b->probe_peak_delivery;
                    if (b->c_est_mbps > b->max_mbps) b->c_est_mbps = b->max_mbps;
                    b->probe_success_events++;
                    if (b->c_est_mbps >= b->max_mbps * 0.999) {
                        b->c_est_mbps = b->max_mbps;
                        b->phase = HB_BW_CRUISE;
                        b->phase_entered_at = ts;
                        b->last_probe_at = ts;
                    } else {
                        b->probe_base_c_est = b->c_est_mbps;
                        b->probe_base_delivery = b->probe_peak_delivery;
                        b->probe_peak_delivery = 0.0;
                        b->probe_rate_mbps = b->c_est_mbps * 1.35;
                        if (b->probe_rate_mbps > b->max_mbps) b->probe_rate_mbps = b->max_mbps;
                        b->probe_started_at = ts;
                    }
                } else {
                    b->phase = HB_BW_CRUISE;
                    b->phase_entered_at = ts;
                    b->last_probe_at = ts;
                }
            }
        }
    }

    double wire_b, pr;
    if (b->phase == HB_BW_STARTUP) {
        pr = b->c_est_mbps * b->startup_gain;
        if (pr > b->max_mbps) pr = b->max_mbps;
        double scap = b->initial_mbps * 1.35;
        if (b->startup_max_clean_delivery * 1.35 > scap) scap = b->startup_max_clean_delivery * 1.35;
        wire_b = b->c_est_mbps;
        if (pr < wire_b) wire_b = pr;
        if (scap < wire_b) wire_b = scap;
    } else if (b->phase == HB_BW_DRAIN) {
        wire_b = 0.75 * b->c_est_mbps;
        if (wire_b < b->min_mbps) wire_b = b->min_mbps;
        pr = wire_b;
    } else if (b->phase == HB_BW_PROBE_BW) {
        wire_b = b->probe_rate_mbps;
        pr = b->probe_rate_mbps;
    } else {
        wire_b = 0.88 * b->c_est_mbps;
        if (wire_b < b->min_mbps) wire_b = b->min_mbps;
        pr = 1.25 * b->c_est_mbps;
        if (pr > b->max_mbps) pr = b->max_mbps;
    }

    wire_b = hb_clamp(wire_b, b->min_mbps, b->max_mbps);
    pr = hb_clamp(pr, b->min_mbps, b->max_mbps);

    if (b->phase == HB_BW_STARTUP && wire_b > b->startup_peak_wire_budget_mbps) {
        b->startup_peak_wire_budget_mbps = wire_b;
    }

    int is_cong = queue_cong || early_trig || (b->phase == HB_BW_DRAIN && dq_ms >= 1.5);
    if (is_cong) {
        double hold_to = ts + b->fec_gate_hold_sec;
        if (hold_to > b->fec_gate_until) b->fec_gate_until = hold_to;
    }
    (void)cur_fec_lvl;
    int fec_gated = is_cong || (ts < b->fec_gate_until);
    /* Cap at L2 (12,4) during congestion/hysteresis; never lock permanently at L0! */
    b->max_allowed_fec_level = fec_gated ? 2 : 4;

    double denom = b->encap_overhead * (1.0 + (fec_r > 0.0 ? fec_r : 0.0));
    b->video_target_mbps = hb_clamp(wire_b / denom, 0.5, b->max_mbps);
    if (b->video_target_mbps * denom > wire_b) {
        b->video_target_mbps = wire_b / denom;
    }

    int rk = (int)ceil(wire_b / b->per_tuple_cap);
    if (rk < b->k_min) rk = b->k_min;
    if (rk > b->k_max) rk = b->k_max;
    b->recommended_k = rk;

    b->wire_budget_mbps = wire_b;
    b->probe_rate_mbps = pr;
    b->is_congested = is_cong;
}

/* -------------------------------------------------------------------------- */
/* Transparent TCP Proxy (+ RTSP SETUP server_port sniffer / rewriter)        */
/* -------------------------------------------------------------------------- */

typedef void (*hb_rtsp_port_cb)(void *ctx, int track, uint16_t port);

typedef struct {
    char name[32];
    const char *listen_ip;
    uint16_t listen_port;
    uint16_t actual_port;
    char target_host[128];
    uint16_t target_port;
    int is_rtsp;
    int rewrite_rtsp;
    uint16_t rewrite_ports[3]; /* video, audio, control */
    hb_rtsp_port_cb on_port;
    void *cb_ctx;
    hb_sock_t listen_sock;
    hb_thread_t thread;
    int running;
} hb_tcp_proxy_t;

typedef struct {
    hb_tcp_proxy_t *proxy;
    hb_sock_t cli_sock;
} hb_tcp_conn_arg_t;

static int parse_rtsp_track(const char *req_hdr) {
    if (hb_strcasestr(req_hdr, "streamid=audio")) return HB_TRACK_AUDIO;
    if (hb_strcasestr(req_hdr, "streamid=control")) return HB_TRACK_CTRL;
    if (hb_strcasestr(req_hdr, "streamid=video")) return HB_TRACK_VIDEO;
    return HB_TRACK_VIDEO;
}

static void *hb_tcp_relay_thread(void *arg) {
    hb_tcp_conn_arg_t *ca = (hb_tcp_conn_arg_t *)arg;
    hb_tcp_proxy_t *p = ca->proxy;
    hb_sock_t cs = ca->cli_sock;
    free(ca);

    hb_sock_t us = hb_connect_tcp(p->target_host, p->target_port, 5000);
    if (us == HB_INVALID_SOCK) {
        hb_close_sock(cs);
        return NULL;
    }

    int one = 1;
    setsockopt(cs, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    setsockopt(us, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof(one));
    hb_set_nonblocking(cs);
    hb_set_nonblocking(us);

    int pending_tracks[16];
    int pt_head = 0, pt_tail = 0;

    char c2s_buf[8192];
    int c2s_len = 0;
    char s2c_buf[16384];
    int s2c_len = 0;
    uint8_t raw[16384];

    while (!g_stop) {
        hb_pollfd_t pfds[2];
        pfds[0].fd = cs; pfds[0].events = POLLIN; pfds[0].revents = 0;
        pfds[1].fd = us; pfds[1].events = POLLIN; pfds[1].revents = 0;
        int pr = hb_poll(pfds, 2, 50);
        if (pr < 0) break;
        if (pr == 0) continue;

        /* Client -> Target */
        if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
            int n = recv(cs, (char *)raw, sizeof(raw), 0);
            if (n <= 0) break;
            if (p->is_rtsp) {
                int copy = n < (int)sizeof(c2s_buf) - 1 - c2s_len ? n : (int)sizeof(c2s_buf) - 1 - c2s_len;
                if (copy > 0) {
                    memcpy(c2s_buf + c2s_len, raw, (size_t)copy);
                    c2s_len += copy;
                    c2s_buf[c2s_len] = '\0';
                }
                char *sep;
                while ((sep = strstr(c2s_buf, "\r\n\r\n")) != NULL) {
                    size_t hlen = (size_t)(sep - c2s_buf) + 4;
                    char save = c2s_buf[hlen];
                    c2s_buf[hlen] = '\0';
                    if (strncmp(c2s_buf, "SETUP ", 6) == 0) {
                        int tr = parse_rtsp_track(c2s_buf);
                        if (((pt_tail + 1) % 16) != pt_head) {
                            pending_tracks[pt_tail] = tr;
                            pt_tail = (pt_tail + 1) % 16;
                        }
                    }
                    c2s_buf[hlen] = save;
                    int rem = c2s_len - (int)hlen;
                    memmove(c2s_buf, c2s_buf + hlen, (size_t)rem);
                    c2s_len = rem;
                    c2s_buf[c2s_len] = '\0';
                }
            }
            /* Forward all bytes untouched */
            int off = 0;
            while (off < n && !g_stop) {
                int w = send(us, (const char *)(raw + off), n - off, 0);
                if (w > 0) off += w;
                else if (w == 0) goto done;
                else {
                    hb_pollfd_t wf = {us, POLLOUT, 0};
                    if (hb_poll(&wf, 1, 200) <= 0) goto done;
                }
            }
        }

        /* Target -> Client */
        if (pfds[1].revents & (POLLIN | POLLHUP | POLLERR)) {
            int n = recv(us, (char *)raw, sizeof(raw), 0);
            if (n <= 0) break;
            if (!p->is_rtsp) {
                /* Pure byte-stream passthrough (HTTP/mTLS HTTPS untouched!) */
                int off = 0;
                while (off < n && !g_stop) {
                    int w = send(cs, (const char *)(raw + off), n - off, 0);
                    if (w > 0) off += w;
                    else if (w == 0) goto done;
                    else {
                        hb_pollfd_t wf = {cs, POLLOUT, 0};
                        if (hb_poll(&wf, 1, 200) <= 0) goto done;
                    }
                }
            } else if (!p->rewrite_rtsp) {
                /* Host sniff-only mode: parse server_port= and forward raw bytes */
                int copy = n < (int)sizeof(s2c_buf) - 1 - s2c_len ? n : (int)sizeof(s2c_buf) - 1 - s2c_len;
                if (copy > 0) {
                    memcpy(s2c_buf + s2c_len, raw, (size_t)copy);
                    s2c_len += copy;
                    s2c_buf[s2c_len] = '\0';
                }
                char *sep;
                while ((sep = strstr(s2c_buf, "\r\n\r\n")) != NULL) {
                    size_t hlen = (size_t)(sep - s2c_buf) + 4;
                    char save = s2c_buf[hlen];
                    s2c_buf[hlen] = '\0';
                    const char *sp = hb_strcasestr(s2c_buf, "server_port=");
                    if (sp) {
                        long port = strtol(sp + 12, NULL, 10);
                        int tr = HB_TRACK_VIDEO;
                        if (pt_head != pt_tail) {
                            tr = pending_tracks[pt_head];
                            pt_head = (pt_head + 1) % 16;
                        }
                        if (port > 0 && port <= 65535 && p->on_port) {
                            p->on_port(p->cb_ctx, tr, (uint16_t)port);
                        }
                    }
                    s2c_buf[hlen] = save;
                    int rem = s2c_len - (int)hlen;
                    memmove(s2c_buf, s2c_buf + hlen, (size_t)rem);
                    s2c_len = rem;
                    s2c_buf[s2c_len] = '\0';
                }
                int off = 0;
                while (off < n && !g_stop) {
                    int w = send(cs, (const char *)(raw + off), n - off, 0);
                    if (w > 0) off += w;
                    else if (w == 0) goto done;
                    else {
                        hb_pollfd_t wf = {cs, POLLOUT, 0};
                        if (hb_poll(&wf, 1, 200) <= 0) goto done;
                    }
                }
            } else {
                /* Client rewrite mode: buffer RTSP response headers and rewrite server_port= */
                int copy = n < (int)sizeof(s2c_buf) - 1 - s2c_len ? n : (int)sizeof(s2c_buf) - 1 - s2c_len;
                if (copy > 0) {
                    memcpy(s2c_buf + s2c_len, raw, (size_t)copy);
                    s2c_len += copy;
                    s2c_buf[s2c_len] = '\0';
                }
                char outbuf[16384];
                int out_len = 0;
                for (;;) {
                    char *sep = strstr(s2c_buf, "\r\n\r\n");
                    if (!sep) {
                        if (strncmp(s2c_buf, "RTSP/", 5) == 0 && s2c_len < 4096) break;
                        if (s2c_len > 0 && out_len + s2c_len < (int)sizeof(outbuf)) {
                            memcpy(outbuf + out_len, s2c_buf, (size_t)s2c_len);
                            out_len += s2c_len;
                            s2c_len = 0;
                            s2c_buf[0] = '\0';
                        }
                        break;
                    }
                    size_t hlen = (size_t)(sep - s2c_buf) + 4;
                    char hdr[8192];
                    if (hlen >= sizeof(hdr)) hlen = sizeof(hdr) - 1;
                    memcpy(hdr, s2c_buf, hlen);
                    hdr[hlen] = '\0';

                    const char *sp = hb_strcasestr(hdr, "server_port=");
                    if (sp) {
                        char *endp = NULL;
                        long orig_port = strtol(sp + 12, &endp, 10);
                        int tr = HB_TRACK_VIDEO;
                        if (pt_head != pt_tail) {
                            tr = pending_tracks[pt_head];
                            pt_head = (pt_head + 1) % 16;
                        }
                        if (orig_port > 0 && orig_port <= 65535 && p->on_port) {
                            p->on_port(p->cb_ctx, tr, (uint16_t)orig_port);
                        }
                        uint16_t new_port = p->rewrite_ports[tr];
                        if (new_port > 0 && endp) {
                            char rew[8192];
                            size_t pre = (size_t)((sp + 12) - hdr);
                            int wn = snprintf(rew, sizeof(rew), "%.*s%u%s",
                                              (int)pre, hdr, (unsigned)new_port, endp);
                            if (wn > 0 && out_len + wn < (int)sizeof(outbuf)) {
                                memcpy(outbuf + out_len, rew, (size_t)wn);
                                out_len += wn;
                            }
                        } else if (out_len + (int)hlen < (int)sizeof(outbuf)) {
                            memcpy(outbuf + out_len, hdr, hlen);
                            out_len += (int)hlen;
                        }
                    } else if (out_len + (int)hlen < (int)sizeof(outbuf)) {
                        memcpy(outbuf + out_len, hdr, hlen);
                        out_len += (int)hlen;
                    }

                    int rem = s2c_len - (int)hlen;
                    memmove(s2c_buf, s2c_buf + hlen, (size_t)rem);
                    s2c_len = rem;
                    s2c_buf[s2c_len] = '\0';
                }
                int off = 0;
                while (off < out_len && !g_stop) {
                    int w = send(cs, outbuf + off, out_len - off, 0);
                    if (w > 0) off += w;
                    else if (w == 0) goto done;
                    else {
                        hb_pollfd_t wf = {cs, POLLOUT, 0};
                        if (hb_poll(&wf, 1, 200) <= 0) goto done;
                    }
                }
            }
        }
    }

done:
    hb_close_sock(us);
    hb_close_sock(cs);
    return NULL;
}

static void *hb_tcp_accept_thread(void *arg) {
    hb_tcp_proxy_t *p = (hb_tcp_proxy_t *)arg;
    while (p->running && !g_stop) {
        hb_pollfd_t pfd = {p->listen_sock, POLLIN, 0};
        int pr = hb_poll(&pfd, 1, 50);
        if (pr <= 0) continue;
        if (!(pfd.revents & POLLIN)) continue;
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        hb_sock_t cs = accept(p->listen_sock, (struct sockaddr *)&cli, &clen);
        if (cs == HB_INVALID_SOCK) continue;
        hb_tcp_conn_arg_t *ca = (hb_tcp_conn_arg_t *)malloc(sizeof(hb_tcp_conn_arg_t));
        if (!ca) { hb_close_sock(cs); continue; }
        ca->proxy = p;
        ca->cli_sock = cs;
        hb_thread_t t;
        if (hb_thread_start(&t, hb_tcp_relay_thread, ca) == 0) {
            hb_thread_detach(t);
        } else {
            free(ca);
            hb_close_sock(cs);
        }
    }
    return NULL;
}

static int hb_tcp_proxy_start(hb_tcp_proxy_t *p) {
    p->listen_sock = hb_listen_tcp(p->listen_ip, p->listen_port, &p->actual_port);
    if (p->listen_sock == HB_INVALID_SOCK) return -1;
    p->running = 1;
    if (hb_thread_start(&p->thread, hb_tcp_accept_thread, p) != 0) {
        p->running = 0;
        hb_close_sock(p->listen_sock);
        p->listen_sock = HB_INVALID_SOCK;
        return -1;
    }
    return 0;
}

static void hb_tcp_proxy_stop(hb_tcp_proxy_t *p) {
    if (!p->running) return;
    p->running = 0;
    hb_thread_join(p->thread);
    if (p->listen_sock != HB_INVALID_SOCK) {
        hb_close_sock(p->listen_sock);
        p->listen_sock = HB_INVALID_SOCK;
    }
}

/* -------------------------------------------------------------------------- */
/* Lightweight HTTP Helper (Client POST/GET + Stats Server)                   */
/* -------------------------------------------------------------------------- */

static int hb_parse_http_url(const char *url, char *host, size_t hsz,
                             uint16_t *port, char *path, size_t psz) {
    if (!url || !*url) return -1;
    const char *p = url;
    if (strncmp(p, "http://", 7) == 0) p += 7;
    else if (strncmp(p, "https://", 8) == 0) return -1;
    const char *slash = strchr(p, '/');
    size_t hostlen = slash ? (size_t)(slash - p) : strlen(p);
    if (hostlen == 0 || hostlen >= hsz + 10) return -1;
    char hp[256];
    if (hostlen >= sizeof(hp)) return -1;
    memcpy(hp, p, hostlen);
    hp[hostlen] = '\0';
    char *colon = strrchr(hp, ':');
    if (colon) {
        *colon = '\0';
        *port = (uint16_t)atoi(colon + 1);
    } else {
        *port = 80;
    }
    size_t hlen = strlen(hp);
    if (hlen == 0 || hlen >= hsz) return -1;
    memcpy(host, hp, hlen + 1);
    if (slash) snprintf(path, psz, "%s", slash);
    else snprintf(path, psz, "/");
    return 0;
}

static int hb_http_request(const char *method, const char *url,
                           const char *body, char *resp_buf, size_t resp_sz) {
    char host[128], path[256];
    uint16_t port = 80;
    if (hb_parse_http_url(url, host, sizeof(host), &port, path, sizeof(path)) != 0) return -1;
    hb_sock_t s = hb_connect_tcp(host, port, 1500);
    if (s == HB_INVALID_SOCK) return -1;
    hb_set_blocking(s);

    size_t blen = body ? strlen(body) : 0;
    char req[1024];
    int rn;
    if (blen > 0) {
        rn = snprintf(req, sizeof(req),
                      "%s %s HTTP/1.1\r\nHost: %s:%u\r\nContent-Type: application/json\r\n"
                      "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                      method, path, host, (unsigned)port, blen, body);
    } else {
        rn = snprintf(req, sizeof(req),
                      "%s %s HTTP/1.1\r\nHost: %s:%u\r\nConnection: close\r\n\r\n",
                      method, path, host, (unsigned)port);
    }
    if (rn <= 0 || send(s, req, rn, 0) <= 0) {
        hb_close_sock(s);
        return -1;
    }

    size_t total = 0;
    if (resp_buf && resp_sz > 1) {
        hb_pollfd_t pfd = {s, POLLIN, 0};
        while (total < resp_sz - 1) {
            if (hb_poll(&pfd, 1, 1500) <= 0) break;
            int n = recv(s, resp_buf + total, (int)(resp_sz - 1 - total), 0);
            if (n <= 0) break;
            total += (size_t)n;
        }
        resp_buf[total] = '\0';
    }
    hb_close_sock(s);
    return (int)total;
}

typedef void (*hb_stats_fmt_fn)(void *ctx, char *buf, size_t sz);

typedef struct {
    const char *bind_ip;
    uint16_t port;
    hb_sock_t listen_sock;
    hb_thread_t thread;
    int running;
    hb_stats_fmt_fn fmt_fn;
    void *ctx;
} hb_stats_srv_t;

static void *hb_stats_srv_thread(void *arg) {
    hb_stats_srv_t *ss = (hb_stats_srv_t *)arg;
    char req[2048];
    char *body = (char *)malloc(65536);
    if (!body) return NULL;

    while (ss->running && !g_stop) {
        hb_pollfd_t pfd = {ss->listen_sock, POLLIN, 0};
        int pr = hb_poll(&pfd, 1, 50);
        if (pr <= 0 || !(pfd.revents & POLLIN)) continue;
        struct sockaddr_in cli;
        socklen_t clen = sizeof(cli);
        hb_sock_t cs = accept(ss->listen_sock, (struct sockaddr *)&cli, &clen);
        if (cs == HB_INVALID_SOCK) continue;
        hb_set_blocking(cs);
        int n = recv(cs, req, sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = '\0';
            if (strncmp(req, "POST /stop", 10) == 0) {
                const char *ok = "{\"ok\": true, \"stopping\": true}\n";
                char hdr[256];
                int hn = snprintf(hdr, sizeof(hdr),
                                  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                  "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                                  strlen(ok), ok);
                send(cs, hdr, hn, 0);
                g_stop = 1;
            } else if (strncmp(req, "GET /health", 11) == 0) {
                const char *ok = "{\"ok\": true}\n";
                char hdr[256];
                int hn = snprintf(hdr, sizeof(hdr),
                                  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                  "Content-Length: %zu\r\nConnection: close\r\n\r\n%s",
                                  strlen(ok), ok);
                send(cs, hdr, hn, 0);
            } else if (strncmp(req, "GET /stats", 10) == 0) {
                body[0] = '\0';
                ss->fmt_fn(ss->ctx, body, 65536);
                char hdr[256];
                int hn = snprintf(hdr, sizeof(hdr),
                                  "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                                  "Content-Length: %zu\r\nConnection: close\r\n\r\n",
                                  strlen(body));
                send(cs, hdr, hn, 0);
                send(cs, body, (int)strlen(body), 0);
            } else {
                const char *nf = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                send(cs, nf, (int)strlen(nf), 0);
            }
        }
        hb_close_sock(cs);
    }
    free(body);
    return NULL;
}

static int hb_stats_srv_start(hb_stats_srv_t *ss) {
    if (ss->port == 0) return 0;
    ss->listen_sock = hb_listen_tcp(ss->bind_ip, ss->port, NULL);
    if (ss->listen_sock == HB_INVALID_SOCK) return -1;
    ss->running = 1;
    if (hb_thread_start(&ss->thread, hb_stats_srv_thread, ss) != 0) {
        ss->running = 0;
        hb_close_sock(ss->listen_sock);
        ss->listen_sock = HB_INVALID_SOCK;
        return -1;
    }
    return 0;
}

static void hb_stats_srv_stop(hb_stats_srv_t *ss) {
    if (!ss->running) return;
    ss->running = 0;
    hb_thread_join(ss->thread);
    if (ss->listen_sock != HB_INVALID_SOCK) {
        hb_close_sock(ss->listen_sock);
        ss->listen_sock = HB_INVALID_SOCK;
    }
}

/* -------------------------------------------------------------------------- */
/* Minimal JSON Field Extractor (for /mesh/hosts discovery)                   */
/* -------------------------------------------------------------------------- */

static int hb_json_get_str(const char *json, const char *key, char *out, size_t out_sz) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    if (*p != '"') return -1;
    p++;
    size_t i = 0;
    while (*p && *p != '"' && i < out_sz - 1) {
        out[i++] = *p++;
    }
    out[i] = '\0';
    return (i > 0) ? 0 : -1;
}

static int hb_json_get_int(const char *json, const char *key, int *out) {
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    char *end = NULL;
    long v = strtol(p, &end, 10);
    if (end == p) return -1;
    *out = (int)v;
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Host Bridge                                                                */
/* -------------------------------------------------------------------------- */

typedef struct {
    hb_sock_t sock;
    uint16_t local_port;
    int state;
    uint64_t tx_buckets[10];
    int64_t last_bidx;
    int64_t activated_ns;
    int64_t cooldown_until_ns;
    int64_t last_probe_tx_ns;
    int64_t last_pong_rx_ns;
    uint32_t last_probe_seq;
    int probe_miss;
    double rtt_ms;
    double max_tx_mbps;
    uint64_t tx_pkts;
    uint64_t tx_bytes;
} hb_tuple_t;

typedef struct {
    int valid;
    uint8_t type;
    uint8_t sub_id;
    uint32_t block_id;
    uint32_t seq;
    uint8_t fec_k;
    uint8_t fec_m;
    uint32_t meta;
    uint16_t payload_len;
    uint8_t payload[HB_MAX_SHARD_LEN];
} hb_txq_item_t;

typedef struct {
    uint32_t block_id;
    int fec_k;
    int fec_m;
    int count;
    int max_len;
    int64_t first_ns;
    uint8_t src_flat[HB_MAX_K * HB_MAX_SHARD_LEN];
    int src_lens[HB_MAX_K];
} hb_tx_blk_t;

typedef struct {
    char bind_ip[64];
    char sunshine_host[128];
    uint16_t sunshine_http_port;
    uint16_t sunshine_https_port;
    uint16_t sunshine_rtsp_port;
    uint16_t bridge_http_port;
    uint16_t bridge_https_port;
    uint16_t bridge_rtsp_port;
    uint16_t ctrl_port;
    int mode;
    int k_active_init;
    int k_active_cap;
    int s_warm;
    double per_tuple_cap;
    double initial_mbps;
    double max_mbps;
    double t_hop_sec;
    double block_threshold_mbps;
    double blocked_drop_rate;
    double base_loss;
    double extra_owd_ms;
    double blackhole_at_sec;
    double blackhole_dur_sec;
    int no_qos;
    char bitrate_url[256];
    uint16_t stats_port;
    char output_path[512];

    hb_mutex_t mu;
    uint16_t discovered_ports[3];
    int ports_ready[3];

    hb_sock_t local_socks[3];
    hb_sock_t ctrl_sock;
    hb_tuple_t tuples[HB_MAX_TUPLES];
    int rr_cursor;

    int has_client;
    struct sockaddr_in client_addr;
    char client_ip[64];
    uint16_t client_port;

    hb_delay_heap_t dheap;
    hb_qos_t qos;
    hb_bw_t bw;
    void *pacer;
    int64_t pacer_tat_ns;

    hb_txq_item_t *txq;
    int txq_head;
    int txq_tail;
    int txq_count;

    hb_tx_blk_t tx_blk;
    uint32_t next_block_id;
    uint32_t next_seq;
    uint32_t probe_seq;

    int fec_level;
    int loss_ewma_init;
    double loss_ewma;
    double last_twcc_delivery_mbps;
    double last_twcc_loss;
    double last_twcc_owd_ms;
    int64_t last_twcc_rx_ns;
    uint64_t client_fec_recovered;
    uint64_t client_rx_src_raw;
    uint64_t client_expected_pkts;
    uint64_t client_delivered_video;
    uint64_t client_delivered_bytes;
    double client_pre_fec_loss;
    double client_post_fec_loss;

    /* Uplink INPUT_FAST dedup ring */
    uint32_t dedup_seq[HB_DEDUP_CAP];
    uint8_t dedup_sub[HB_DEDUP_CAP];
    int dedup_pos;

    /* Telemetry & stats */
    double start_s;
    int64_t start_ns;
    int64_t first_video_ns;
    int64_t last_video_ns;
    uint64_t in_video_pkts;
    uint64_t in_video_bytes;
    uint64_t in_audio_pkts;
    uint64_t in_ctrl_pkts;
    uint64_t tx_parity_pkts;
    uint64_t proactive_hops;
    uint64_t failover_switches;
    uint64_t input_fast_forwarded;
    int64_t last_hop_ns;
    int64_t last_probe_ns;
    int64_t last_bw_tick_ns;
    int64_t last_bitrate_post_ns;
    double last_posted_bitrate;

    /* Offered bytes rate window (250ms buckets? use 10x100ms) */
    uint64_t off_buckets[10];
    int64_t off_last_bidx;
    uint64_t in_wire_buckets[10];
    int64_t in_wire_last_bidx;

    double *rtt_samples;
    int rtt_count;
    int rtt_idx;
    double last_rtt_ms;

    hb_tcp_proxy_t http_proxy;
    hb_tcp_proxy_t https_proxy;
    hb_tcp_proxy_t rtsp_proxy;
    hb_stats_srv_t stats_srv;
} hb_host_t;

static void hb_host_on_rtsp_port(void *ctx, int track, uint16_t port) {
    hb_host_t *h = (hb_host_t *)ctx;
    if (track < 0 || track > 2) return;
    hb_mutex_lock(&h->mu);
    h->discovered_ports[track] = port;
    h->ports_ready[track] = 1;
    hb_mutex_unlock(&h->mu);
}

static double hb_tuple_tx_rate(hb_tuple_t *t, int64_t now_ns, int add_bytes) {
    int64_t bidx = now_ns / 100000000LL;
    if (t->last_bidx < 0) {
        memset(t->tx_buckets, 0, sizeof(t->tx_buckets));
        t->last_bidx = bidx;
    } else if (bidx > t->last_bidx) {
        int64_t d = bidx - t->last_bidx;
        if (d >= 10) memset(t->tx_buckets, 0, sizeof(t->tx_buckets));
        else {
            for (int64_t i = 1; i <= d; i++) t->tx_buckets[(t->last_bidx + i) % 10] = 0;
        }
        t->last_bidx = bidx;
    }
    if (add_bytes > 0) t->tx_buckets[bidx % 10] += (uint64_t)add_bytes;
    uint64_t sum = 0;
    for (int i = 0; i < 10; i++) sum += t->tx_buckets[i];
    double r = ((double)sum * 8.0) / 1e6;
    if (r > t->max_tx_mbps) t->max_tx_mbps = r;
    return r;
}

static double hb_sliding_mbps(uint64_t bkts[10], int64_t *last_bidx, int64_t now_ns, int add_bytes) {
    int64_t bidx = now_ns / 100000000LL;
    if (*last_bidx < 0) {
        memset(bkts, 0, sizeof(uint64_t) * 10);
        *last_bidx = bidx;
    } else if (bidx > *last_bidx) {
        int64_t d = bidx - *last_bidx;
        if (d >= 10) memset(bkts, 0, sizeof(uint64_t) * 10);
        else {
            for (int64_t i = 1; i <= d; i++) bkts[(*last_bidx + i) % 10] = 0;
        }
        *last_bidx = bidx;
    }
    if (add_bytes > 0) bkts[bidx % 10] += (uint64_t)add_bytes;
    uint64_t sum = 0;
    for (int i = 0; i < 10; i++) sum += bkts[i];
    return ((double)sum * 8.0) / 1e6;
}

static int hb_host_open_tuple(hb_host_t *h, int idx, int state, int64_t now_ns) {
    if (idx < 0 || idx >= HB_MAX_TUPLES) return -1;
    hb_tuple_t *t = &h->tuples[idx];
    if (t->sock != HB_INVALID_SOCK) hb_close_sock(t->sock);
    memset(t, 0, sizeof(*t));
    t->sock = hb_open_udp(h->bind_ip, 0, &t->local_port, 2 * 1024 * 1024);
    if (t->sock == HB_INVALID_SOCK) return -1;
    t->state = state;
    t->last_bidx = -1;
    t->activated_ns = now_ns;
    t->last_pong_rx_ns = now_ns;
    t->rtt_ms = h->extra_owd_ms * 2.0 + 1.0;
    return 0;
}

static int hb_host_find_free_tuple_slot(hb_host_t *h, int64_t now_ns) {
    /* Prefer unused slot first */
    for (int i = 0; i < HB_MAX_TUPLES; i++) {
        if (h->tuples[i].state == HB_T_UNUSED) return i;
    }
    /* Otherwise recycle expired cooldown slot */
    for (int i = 0; i < HB_MAX_TUPLES; i++) {
        if (h->tuples[i].state == HB_T_COOLDOWN && now_ns >= h->tuples[i].cooldown_until_ns) {
            return i;
        }
    }
    /* Otherwise oldest cooldown slot */
    int oldest = -1;
    int64_t old_t = 0;
    for (int i = 0; i < HB_MAX_TUPLES; i++) {
        if (h->tuples[i].state == HB_T_COOLDOWN) {
            if (oldest < 0 || h->tuples[i].cooldown_until_ns < old_t) {
                oldest = i;
                old_t = h->tuples[i].cooldown_until_ns;
            }
        }
    }
    return oldest;
}

static int hb_host_active_count(const hb_host_t *h) {
    int c = 0;
    for (int i = 0; i < HB_MAX_TUPLES; i++) {
        if (h->tuples[i].state == HB_T_ACTIVE) c++;
    }
    return c;
}

static int hb_host_standby_count(const hb_host_t *h) {
    int c = 0;
    for (int i = 0; i < HB_MAX_TUPLES; i++) {
        if (h->tuples[i].state == HB_T_STANDBY) c++;
    }
    return c;
}

static int hb_host_promote_standby(hb_host_t *h, int64_t now_ns) {
    for (int i = 0; i < HB_MAX_TUPLES; i++) {
        if (h->tuples[i].state == HB_T_STANDBY) {
            h->tuples[i].state = HB_T_ACTIVE;
            h->tuples[i].activated_ns = now_ns;
            h->tuples[i].probe_miss = 0;
            h->tuples[i].last_pong_rx_ns = now_ns;
            /* Refill standby pool */
            int slot = hb_host_find_free_tuple_slot(h, now_ns);
            if (slot >= 0) hb_host_open_tuple(h, slot, HB_T_STANDBY, now_ns);
            return i;
        }
    }
    int slot = hb_host_find_free_tuple_slot(h, now_ns);
    if (slot >= 0 && hb_host_open_tuple(h, slot, HB_T_ACTIVE, now_ns) == 0) {
        return slot;
    }
    return -1;
}

static void hb_host_demote_tuple(hb_host_t *h, int idx, int64_t now_ns) {
    if (idx < 0 || idx >= HB_MAX_TUPLES) return;
    h->tuples[idx].state = HB_T_COOLDOWN;
    h->tuples[idx].cooldown_until_ns = now_ns + 62000000000LL; /* 62s */
}

static int hb_host_pick_tuple(hb_host_t *h, int wire_len, int64_t now_ns) {
    if (h->mode == HB_MODE_BASELINE) return 0;

    int active_n = 0;
    int best_idx = -1;
    double best_rate = 1e18;
    double pkt_mbps = ((double)wire_len * 8.0) / 1e6;

    for (int step = 0; step < HB_MAX_TUPLES; step++) {
        int i = (h->rr_cursor + step) % HB_MAX_TUPLES;
        hb_tuple_t *t = &h->tuples[i];
        if (t->state != HB_T_ACTIVE || t->sock == HB_INVALID_SOCK) continue;
        active_n++;
        double r = hb_tuple_tx_rate(t, now_ns, 0);
        if (r + pkt_mbps <= h->per_tuple_cap) {
            h->rr_cursor = (i + 1) % HB_MAX_TUPLES;
            return i;
        }
        if (r < best_rate) {
            best_rate = r;
            best_idx = i;
        }
    }

    /* All active tuples near per_tuple_cap: dynamically scale K up to 24! */
    if (active_n < h->k_active_cap) {
        int promoted = hb_host_promote_standby(h, now_ns);
        if (promoted >= 0) {
            h->rr_cursor = (promoted + 1) % HB_MAX_TUPLES;
            return promoted;
        }
    }
    return best_idx >= 0 ? best_idx : 0;
}

static void hb_host_send_wire(hb_host_t *h, int tuple_idx, const uint8_t *pkt,
                              int wire_len, int64_t now_ns, double now_s) {
    if (!h->has_client || tuple_idx < 0 || tuple_idx >= HB_MAX_TUPLES) return;
    hb_tuple_t *t = &h->tuples[tuple_idx];
    if (t->sock == HB_INVALID_SOCK) return;

    hb_tuple_tx_rate(t, now_ns, wire_len);
    hb_sliding_mbps(h->off_buckets, &h->off_last_bidx, now_ns, wire_len);
    t->tx_pkts++;
    t->tx_bytes += (uint64_t)wire_len;

    char key[160];
    snprintf(key, sizeof(key), "%s:%u->%s:%u",
             h->bind_ip[0] ? h->bind_ip : "0.0.0.0", (unsigned)t->local_port,
             h->client_ip, (unsigned)h->client_port);

    if (!hb_qos_admit(&h->qos, tuple_idx, key, wire_len, now_s, now_ns)) {
        return;
    }

    if (h->extra_owd_ms > 0.0) {
        int64_t release_ns = now_ns + (int64_t)(h->extra_owd_ms * 1e6);
        hb_dheap_push(&h->dheap, release_ns, tuple_idx, t->sock, &h->client_addr, pkt, wire_len);
    } else {
        sendto(t->sock, (const char *)pkt, wire_len, 0,
               (const struct sockaddr *)&h->client_addr, sizeof(h->client_addr));
    }
}

static void hb_host_txq_push(hb_host_t *h, uint8_t type, uint8_t sub_id,
                             uint32_t block_id, uint32_t seq,
                             uint8_t fec_k, uint8_t fec_m, uint32_t meta,
                             const uint8_t *payload, int len) {
    if (len < 0 || len > HB_MAX_SHARD_LEN) return;
    if (h->txq_count >= HB_TXQ_CAP) {
        /* Drop oldest packet to bound tail latency */
        h->txq_head = (h->txq_head + 1) % HB_TXQ_CAP;
        h->txq_count--;
    }
    hb_txq_item_t *it = &h->txq[h->txq_tail];
    it->valid = 1;
    it->type = type;
    it->sub_id = sub_id;
    it->block_id = block_id;
    it->seq = seq;
    it->fec_k = fec_k;
    it->fec_m = fec_m;
    it->meta = meta;
    it->payload_len = (uint16_t)len;
    if (len > 0 && payload) memcpy(it->payload, payload, (size_t)len);
    h->txq_tail = (h->txq_tail + 1) % HB_TXQ_CAP;
    h->txq_count++;
}

static void hb_host_flush_fec_block(hb_host_t *h) {
    hb_tx_blk_t *blk = &h->tx_blk;
    if (blk->count <= 0 || blk->fec_m <= 0 || blk->max_len <= 0) {
        blk->count = 0;
        blk->max_len = 0;
        return;
    }
    int k = blk->fec_k;
    int m = blk->fec_m;
    int plen = blk->max_len;
    if (k < 1 || k > HB_MAX_K || m < 1 || m > HB_MAX_M || plen > HB_MAX_SHARD_LEN) {
        blk->count = 0;
        blk->max_len = 0;
        return;
    }

    /* Zero-pad present shards and any unused partial slots up to plen */
    uint8_t src_packed[HB_MAX_K * HB_MAX_SHARD_LEN];
    for (int s = 0; s < k; s++) {
        uint8_t *dst = src_packed + (size_t)s * (size_t)plen;
        int slen = (s < blk->count) ? blk->src_lens[s] : 0;
        if (slen > plen) slen = plen;
        if (slen > 0) memcpy(dst, blk->src_flat + (size_t)s * HB_MAX_SHARD_LEN, (size_t)slen);
        if (slen < plen) memset(dst + slen, 0, (size_t)(plen - slen));
    }

    uint8_t par_packed[HB_MAX_M * HB_MAX_SHARD_LEN];
    if (hn_rs_encode(src_packed, k, m, plen, par_packed) == 0) {
        for (int p = 0; p < m; p++) {
            hb_host_txq_push(h, HB_PKT_FEC_PARITY, (uint8_t)p,
                             blk->block_id, h->next_seq++,
                             (uint8_t)k, (uint8_t)m, (uint32_t)blk->count,
                             par_packed + (size_t)p * (size_t)plen, plen);
            h->tx_parity_pkts++;
        }
    }

    blk->count = 0;
    blk->max_len = 0;
}

static void hb_host_enqueue_video(hb_host_t *h, const uint8_t *rtp, int len, int64_t now_ns) {
    if (len <= 0 || len + 2 > HB_MAX_SHARD_LEN) return;
    if (h->first_video_ns == 0) h->first_video_ns = now_ns;
    h->last_video_ns = now_ns;
    h->in_video_pkts++;
    h->in_video_bytes += (uint64_t)len;
    hb_sliding_mbps(h->in_wire_buckets, &h->in_wire_last_bidx, now_ns, HB_HDR_LEN + 2 + len);

    /* 2-byte length prefix matching src/hysterianet/fec.py */
    uint8_t shard[HB_MAX_SHARD_LEN];
    w16(shard, (uint16_t)len);
    memcpy(shard + 2, rtp, (size_t)len);
    int slen = len + 2;

    if (h->mode == HB_MODE_BASELINE) {
        hb_host_txq_push(h, HB_PKT_DATA_VIDEO, 0, h->next_block_id++, h->next_seq++,
                         1, 0, 1, shard, slen);
        return;
    }

    hb_tx_blk_t *blk = &h->tx_blk;
    if (blk->count == 0) {
        blk->block_id = h->next_block_id++;
        blk->fec_k = g_fec_k[h->fec_level];
        blk->fec_m = g_fec_m[h->fec_level];
        blk->max_len = 0;
        blk->first_ns = now_ns;
    }
    int idx = blk->count;
    memcpy(blk->src_flat + (size_t)idx * HB_MAX_SHARD_LEN, shard, (size_t)slen);
    blk->src_lens[idx] = slen;
    if (slen > blk->max_len) blk->max_len = slen;
    blk->count++;

    hb_host_txq_push(h, HB_PKT_DATA_VIDEO, (uint8_t)idx, blk->block_id, h->next_seq++,
                     (uint8_t)blk->fec_k, (uint8_t)blk->fec_m, (uint32_t)blk->fec_k,
                     shard, slen);

    if (blk->count >= blk->fec_k) {
        hb_host_flush_fec_block(h);
    }
}

static void hb_host_send_probes(hb_host_t *h, int64_t now_ns, double now_s) {
    if (!h->has_client) return;
    uint32_t pseq = ++h->probe_seq;
    uint8_t pkt[HB_HDR_LEN];
    int active_n = 0;
    int degraded_n = 0;

    for (int i = 0; i < HB_MAX_TUPLES; i++) {
        hb_tuple_t *t = &h->tuples[i];
        if (t->state != HB_T_ACTIVE && t->state != HB_T_STANDBY) continue;
        if (t->sock == HB_INVALID_SOCK) continue;

        if (t->state == HB_T_ACTIVE) {
            active_n++;
            if (t->last_probe_tx_ns > t->last_pong_rx_ns) {
                int64_t age_ns = now_ns - t->last_pong_rx_ns;
                int64_t thresh_ns = (int64_t)(fmax(120.0, t->rtt_ms * 3.0) * 1e6);
                if (age_ns > thresh_ns) t->probe_miss++;
            }
            if (t->probe_miss >= 2) degraded_n++;
        }

        hb_hdr_t hdr;
        memset(&hdr, 0, sizeof(hdr));
        hdr.type = HB_PKT_PROBE_PING;
        hdr.tuple_id = (uint8_t)i;
        hdr.block_id = pseq;
        hdr.tx_ts_us = (uint64_t)(now_ns / 1000LL);
        hb_pack_hdr(pkt, &hdr);

        t->last_probe_tx_ns = now_ns;
        t->last_probe_seq = pseq;
        hb_host_send_wire(h, i, pkt, HB_HDR_LEN, now_ns, now_s);
    }

    /* Correlated loss guard: if >=50% active tuples degraded, freeze failover */
    if (h->mode == HB_MODE_HYSTERIA && active_n > 0) {
        double deg_frac = (double)degraded_n / (double)active_n;
        if (deg_frac < 0.50 && degraded_n > 0) {
            for (int i = 0; i < HB_MAX_TUPLES; i++) {
                hb_tuple_t *t = &h->tuples[i];
                if (t->state == HB_T_ACTIVE && t->probe_miss >= 3) {
                    int promoted = hb_host_promote_standby(h, now_ns);
                    if (promoted >= 0) {
                        hb_host_demote_tuple(h, i, now_ns);
                        h->failover_switches++;
                    }
                }
            }
        }
    }

    /* Make-Before-Break proactive hop */
    if (h->mode == HB_MODE_HYSTERIA && h->t_hop_sec > 0.0 && active_n > 0) {
        if (now_ns - h->last_hop_ns >= (int64_t)(h->t_hop_sec * 1e9)) {
            int oldest = -1;
            int64_t old_act = 0;
            for (int i = 0; i < HB_MAX_TUPLES; i++) {
                if (h->tuples[i].state == HB_T_ACTIVE) {
                    if (oldest < 0 || h->tuples[i].activated_ns < old_act) {
                        oldest = i;
                        old_act = h->tuples[i].activated_ns;
                    }
                }
            }
            if (oldest >= 0) {
                int promoted = hb_host_promote_standby(h, now_ns);
                if (promoted >= 0) {
                    hb_host_demote_tuple(h, oldest, now_ns);
                    h->proactive_hops++;
                }
            }
            h->last_hop_ns = now_ns;
        }
    }
}

static void hb_host_update_fec_level(hb_host_t *h) {
    if (h->mode == HB_MODE_BASELINE) {
        h->fec_level = 0;
        return;
    }
    double l = h->loss_ewma;
    int want = 0;
    if (l >= 0.18) want = 4;
    else if (l >= 0.075) want = 3;
    else if (l >= 0.045) want = 2;
    else if (l >= 0.015) want = 1;
    else want = 0;

    if (want > h->bw.max_allowed_fec_level) {
        want = h->bw.max_allowed_fec_level;
    }
    h->fec_level = want;
}

static void hb_host_format_stats(void *ctx, char *buf, size_t sz) {
    hb_host_t *h = (hb_host_t *)ctx;
    hb_mutex_lock(&h->mu);

    double max_tuple_mbps = 0.0;
    char tjson[4096];
    size_t tp = 0;
    tjson[tp++] = '[';
    int first = 1;
    double now_s = (double)hb_now_ns() / 1e9;
    for (int i = 0; i < h->qos.tuple_count && i < HB_MAX_TUPLES; i++) {
        hb_qos_tuple_t *qt = &h->qos.tuples[i];
        if (!qt->used) continue;
        if (qt->max_mbps > max_tuple_mbps) max_tuple_mbps = qt->max_mbps;
        double blk_s = qt->blocked_seconds;
        if (qt->is_blocked && now_s > qt->blocked_started_s) {
            blk_s += (now_s - qt->blocked_started_s);
        }
        int w = snprintf(tjson + tp, sizeof(tjson) - tp - 2,
                         "%s{\"five_tuple\":\"%s\",\"tx_packets\":%llu,\"tx_bytes\":%llu,"
                         "\"passed_packets\":%llu,\"dropped_blocked\":%llu,\"dropped_base\":%llu,"
                         "\"dropped_forced\":%llu,\"max_mbps\":%.4f,\"trip_count\":%llu,\"blocked_seconds\":%.3f}",
                         first ? "" : ",", qt->key,
                         (unsigned long long)qt->tx_packets,
                         (unsigned long long)qt->tx_bytes,
                         (unsigned long long)qt->passed_packets,
                         (unsigned long long)qt->dropped_blocked,
                         (unsigned long long)qt->dropped_base,
                         (unsigned long long)qt->dropped_forced,
                         qt->max_mbps,
                         (unsigned long long)qt->trip_count,
                         blk_s);
        if (w > 0 && tp + (size_t)w < sizeof(tjson) - 2) {
            tp += (size_t)w;
            first = 0;
        }
    }
    tjson[tp++] = ']';
    tjson[tp] = '\0';

    double p50 = 0.0, p95 = 0.0, p99 = 0.0;
    if (h->rtt_count > 0) {
        double *copy = (double *)malloc((size_t)h->rtt_count * sizeof(double));
        if (copy) {
            memcpy(copy, h->rtt_samples, (size_t)h->rtt_count * sizeof(double));
            qsort(copy, (size_t)h->rtt_count, sizeof(double), dbl_cmp);
            p50 = percentile_sorted(copy, h->rtt_count, 50.0);
            p95 = percentile_sorted(copy, h->rtt_count, 95.0);
            p99 = percentile_sorted(copy, h->rtt_count, 99.0);
            free(copy);
        }
    }

    double dur = 0.001;
    if (h->first_video_ns > 0 && h->last_video_ns > h->first_video_ns) {
        dur = (double)(h->last_video_ns - h->first_video_ns) / 1e9;
    }
    double in_mbps = ((double)h->in_video_bytes * 8.0 / 1e6) / dur;

    snprintf(buf, sz,
             "{\n"
             "  \"role\": \"host\",\n"
             "  \"mode\": \"%s\",\n"
             "  \"active_subflows\": %d,\n"
             "  \"standby_subflows\": %d,\n"
             "  \"discovered_udp_ports\": {\"video\": %u, \"audio\": %u, \"control\": %u},\n"
             "  \"in_video_packets\": %llu,\n"
             "  \"in_video_bytes\": %llu,\n"
             "  \"in_video_mbps\": %.3f,\n"
             "  \"tx_parity_packets\": %llu,\n"
             "  \"fec_level\": %d,\n"
             "  \"fec_k\": %d,\n"
             "  \"fec_m\": %d,\n"
             "  \"max_single_tuple_mbps\": %.4f,\n"
             "  \"trips\": %d,\n"
             "  \"failover_switches\": %llu,\n"
             "  \"proactive_hops\": %llu,\n"
             "  \"input_fast_forwarded\": %llu,\n"
             "  \"startup_peak_wire_budget_mbps\": %.3f,\n"
             "  \"startup_peak_offered_mbps\": %.3f,\n"
             "  \"bw_c_est_mbps\": %.3f,\n"
             "  \"bw_wire_budget_mbps\": %.3f,\n"
             "  \"bw_phase\": %d,\n"
             "  \"bw_max_allowed_fec_level\": %d,\n"
             "  \"rtt_samples\": %d,\n"
             "  \"rtt_p50_ms\": %.3f,\n"
             "  \"rtt_p95_ms\": %.3f,\n"
             "  \"rtt_p99_ms\": %.3f,\n"
             "  \"pre_fec_loss_rate\": %.6f,\n"
             "  \"post_fec_loss_rate\": %.6f,\n"
             "  \"fec_recovered_packets\": %llu,\n"
             "  \"qos\": {\n"
             "    \"enabled\": %s,\n"
             "    \"block_threshold_mbps\": %.3f,\n"
             "    \"blocked_drop_rate\": %.3f,\n"
             "    \"base_loss_rate\": %.3f,\n"
             "    \"extra_owd_ms\": %.3f,\n"
             "    \"total_trips\": %d,\n"
             "    \"total_tx_packets\": %llu,\n"
             "    \"total_passed_packets\": %llu,\n"
             "    \"total_dropped_blocked\": %llu,\n"
             "    \"total_dropped_base\": %llu,\n"
             "    \"total_dropped_forced\": %llu,\n"
             "    \"tuples\": %s\n"
             "  }\n"
             "}\n",
             h->mode == HB_MODE_BASELINE ? "baseline-single-tuple" : "hysteria",
             hb_host_active_count(h),
             hb_host_standby_count(h),
             (unsigned)h->discovered_ports[0],
             (unsigned)h->discovered_ports[1],
             (unsigned)h->discovered_ports[2],
             (unsigned long long)h->in_video_pkts,
             (unsigned long long)h->in_video_bytes,
             in_mbps,
             (unsigned long long)h->tx_parity_pkts,
             h->fec_level,
             g_fec_k[h->fec_level],
             h->mode == HB_MODE_BASELINE ? 0 : g_fec_m[h->fec_level],
             max_tuple_mbps,
             h->qos.total_trips,
             (unsigned long long)h->failover_switches,
             (unsigned long long)h->proactive_hops,
             (unsigned long long)h->input_fast_forwarded,
             h->bw.startup_peak_wire_budget_mbps,
             h->bw.startup_peak_offered_mbps,
             h->bw.c_est_mbps,
             h->bw.wire_budget_mbps,
             h->bw.phase,
             h->bw.max_allowed_fec_level,
             h->rtt_count,
             p50, p95, p99,
             h->client_pre_fec_loss,
             h->client_post_fec_loss,
             (unsigned long long)h->client_fec_recovered,
             h->qos.enabled ? "true" : "false",
             h->qos.block_threshold_mbps,
             h->qos.blocked_drop_rate,
             h->qos.base_loss_rate,
             h->qos.extra_owd_ms,
             h->qos.total_trips,
             (unsigned long long)h->qos.total_tx_pkts,
             (unsigned long long)h->qos.total_passed_pkts,
             (unsigned long long)h->qos.total_dropped_blocked,
             (unsigned long long)h->qos.total_dropped_base,
             (unsigned long long)h->qos.total_dropped_forced,
             tjson);

    hb_mutex_unlock(&h->mu);
}

static int cmd_host(int argc, char **argv) {
    hb_host_t *h = (hb_host_t *)calloc(1, sizeof(hb_host_t));
    if (!h) return 1;
    hb_mutex_init(&h->mu);
    for (int i = 0; i < HB_MAX_TUPLES; i++) h->tuples[i].sock = HB_INVALID_SOCK;
    for (int i = 0; i < 3; i++) h->local_socks[i] = HB_INVALID_SOCK;
    h->ctrl_sock = HB_INVALID_SOCK;

    /* Defaults */
    snprintf(h->bind_ip, sizeof(h->bind_ip), "0.0.0.0");
    snprintf(h->sunshine_host, sizeof(h->sunshine_host), "127.0.0.1");
    h->sunshine_http_port = 47989;
    h->sunshine_https_port = 47984;
    h->sunshine_rtsp_port = 48010;
    h->bridge_http_port = 37989;
    h->bridge_https_port = 37984;
    h->bridge_rtsp_port = 38010;
    h->ctrl_port = 36000;
    h->mode = HB_MODE_HYSTERIA;
    h->k_active_init = 8;
    h->k_active_cap = HB_MAX_K_ACTIVE_CAP;
    h->s_warm = 2;
    h->per_tuple_cap = 3.8;
    h->initial_mbps = 10.0;
    h->max_mbps = 1000.0;
    h->t_hop_sec = 15.0;
    h->block_threshold_mbps = 5.0;
    h->blocked_drop_rate = 0.80;
    h->base_loss = 0.0;
    h->extra_owd_ms = 0.0;
    h->off_last_bidx = -1;
    h->in_wire_last_bidx = -1;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--bind-ip") == 0 && i + 1 < argc) snprintf(h->bind_ip, sizeof(h->bind_ip), "%s", argv[++i]);
        else if (strcmp(argv[i], "--sunshine-host") == 0 && i + 1 < argc) snprintf(h->sunshine_host, sizeof(h->sunshine_host), "%s", argv[++i]);
        else if (strcmp(argv[i], "--sunshine-http-port") == 0 && i + 1 < argc) h->sunshine_http_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--sunshine-https-port") == 0 && i + 1 < argc) h->sunshine_https_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--sunshine-rtsp-port") == 0 && i + 1 < argc) h->sunshine_rtsp_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--bridge-http-port") == 0 && i + 1 < argc) h->bridge_http_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--bridge-https-port") == 0 && i + 1 < argc) h->bridge_https_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--bridge-rtsp-port") == 0 && i + 1 < argc) h->bridge_rtsp_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--ctrl-port") == 0 && i + 1 < argc) h->ctrl_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            h->mode = (strcmp(m, "baseline-single-tuple") == 0 || strcmp(m, "baseline") == 0) ? HB_MODE_BASELINE : HB_MODE_HYSTERIA;
        }
        else if (strcmp(argv[i], "--k-active") == 0 && i + 1 < argc) h->k_active_init = atoi(argv[++i]);
        else if (strcmp(argv[i], "--s-warm") == 0 && i + 1 < argc) h->s_warm = atoi(argv[++i]);
        else if (strcmp(argv[i], "--per-tuple-cap") == 0 && i + 1 < argc) h->per_tuple_cap = atof(argv[++i]);
        else if (strcmp(argv[i], "--initial-mbps") == 0 && i + 1 < argc) h->initial_mbps = atof(argv[++i]);
        else if (strcmp(argv[i], "--max-mbps") == 0 && i + 1 < argc) h->max_mbps = atof(argv[++i]);
        else if (strcmp(argv[i], "--t-hop-sec") == 0 && i + 1 < argc) h->t_hop_sec = atof(argv[++i]);
        else if (strcmp(argv[i], "--block-threshold-mbps") == 0 && i + 1 < argc) h->block_threshold_mbps = atof(argv[++i]);
        else if (strcmp(argv[i], "--blocked-drop-rate") == 0 && i + 1 < argc) h->blocked_drop_rate = atof(argv[++i]);
        else if (strcmp(argv[i], "--base-loss") == 0 && i + 1 < argc) h->base_loss = atof(argv[++i]);
        else if (strcmp(argv[i], "--extra-owd-ms") == 0 && i + 1 < argc) h->extra_owd_ms = atof(argv[++i]);
        else if (strcmp(argv[i], "--blackhole-at-sec") == 0 && i + 1 < argc) h->blackhole_at_sec = atof(argv[++i]);
        else if (strcmp(argv[i], "--blackhole-dur-sec") == 0 && i + 1 < argc) h->blackhole_dur_sec = atof(argv[++i]);
        else if (strcmp(argv[i], "--no-qos") == 0) h->no_qos = 1;
        else if (strcmp(argv[i], "--bitrate-control-url") == 0 && i + 1 < argc) snprintf(h->bitrate_url, sizeof(h->bitrate_url), "%s", argv[++i]);
        else if (strcmp(argv[i], "--stats-port") == 0 && i + 1 < argc) h->stats_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) snprintf(h->output_path, sizeof(h->output_path), "%s", argv[++i]);
    }

    if (h->k_active_init < 1) h->k_active_init = 1;
    if (h->k_active_init > HB_MAX_K_ACTIVE_CAP) h->k_active_init = HB_MAX_K_ACTIVE_CAP;
    if (h->s_warm < 0) h->s_warm = 0;
    if (h->s_warm > 8) h->s_warm = 8;

    h->txq = (hb_txq_item_t *)calloc(HB_TXQ_CAP, sizeof(hb_txq_item_t));
    h->rtt_samples = (double *)calloc(HB_MAX_RTT_SAMPLES, sizeof(double));
    if (!h->txq || !h->rtt_samples || hb_dheap_init(&h->dheap, HB_DELAY_CAP) != 0) {
        fprintf(stderr, "[host] allocation failed\n");
        free(h->txq); free(h->rtt_samples); hb_dheap_free(&h->dheap);
        hb_mutex_destroy(&h->mu); free(h);
        return 1;
    }

    int64_t now_ns = hb_now_ns();
    double now_s = (double)now_ns / 1e9;
    h->start_ns = now_ns;
    h->start_s = now_s;
    h->last_hop_ns = now_ns;
    h->last_probe_ns = now_ns;
    h->last_bw_tick_ns = now_ns;

    hb_qos_init(&h->qos, now_s);
    h->qos.enabled = !h->no_qos;
    h->qos.block_threshold_mbps = h->block_threshold_mbps;
    h->qos.blocked_drop_rate = h->blocked_drop_rate;
    h->qos.base_loss_rate = h->base_loss;
    h->qos.extra_owd_ms = h->extra_owd_ms;
    h->qos.blackhole_at_sec = h->blackhole_at_sec;
    h->qos.blackhole_dur_sec = h->blackhole_dur_sec;
    h->qos.rng_state = (uint64_t)now_ns ^ 0xA5A55A5A12345678ULL;

    hb_bw_init(&h->bw, h->initial_mbps, h->max_mbps, h->per_tuple_cap, h->k_active_cap, now_s);
    h->pacer = hn_pacer_create(h->initial_mbps, 4, 1250);
    h->pacer_tat_ns = now_ns;
    h->fec_level = (h->mode == HB_MODE_BASELINE) ? 0 : 1;

    /* Open local sockets talking to Sunshine */
    for (int i = 0; i < 3; i++) {
        h->local_socks[i] = hb_open_udp("127.0.0.1", 0, NULL, 4 * 1024 * 1024);
        if (h->local_socks[i] == HB_INVALID_SOCK) {
            fprintf(stderr, "[host] failed to open local UDP socket %d\n", i);
            goto cleanup;
        }
    }

    /* Open control socket (client handshake + INPUT_FAST + TWCC_FB) */
    h->ctrl_sock = hb_open_udp(h->bind_ip, h->ctrl_port, &h->ctrl_port, 2 * 1024 * 1024);
    if (h->ctrl_sock == HB_INVALID_SOCK) {
        fprintf(stderr, "[host] failed to bind ctrl port %u\n", (unsigned)h->ctrl_port);
        goto cleanup;
    }

    /* Open initial tuple pool */
    if (h->mode == HB_MODE_BASELINE) {
        hb_host_open_tuple(h, 0, HB_T_ACTIVE, now_ns);
    } else {
        for (int i = 0; i < h->k_active_init; i++) {
            hb_host_open_tuple(h, i, HB_T_ACTIVE, now_ns);
        }
        for (int i = 0; i < h->s_warm; i++) {
            hb_host_open_tuple(h, h->k_active_init + i, HB_T_STANDBY, now_ns);
        }
    }

    /* Start transparent TCP proxies */
    h->http_proxy.listen_ip = h->bind_ip;
    h->http_proxy.listen_port = h->bridge_http_port;
    snprintf(h->http_proxy.target_host, sizeof(h->http_proxy.target_host), "%s", h->sunshine_host);
    h->http_proxy.target_port = h->sunshine_http_port;
    h->http_proxy.is_rtsp = 0;
    if (hb_tcp_proxy_start(&h->http_proxy) != 0) {
        fprintf(stderr, "[host] failed to bind HTTP proxy port %u\n", (unsigned)h->bridge_http_port);
        goto cleanup;
    }

    h->https_proxy.listen_ip = h->bind_ip;
    h->https_proxy.listen_port = h->bridge_https_port;
    snprintf(h->https_proxy.target_host, sizeof(h->https_proxy.target_host), "%s", h->sunshine_host);
    h->https_proxy.target_port = h->sunshine_https_port;
    h->https_proxy.is_rtsp = 0;
    if (hb_tcp_proxy_start(&h->https_proxy) != 0) {
        fprintf(stderr, "[host] failed to bind HTTPS proxy port %u\n", (unsigned)h->bridge_https_port);
        goto cleanup;
    }

    h->rtsp_proxy.listen_ip = h->bind_ip;
    h->rtsp_proxy.listen_port = h->bridge_rtsp_port;
    snprintf(h->rtsp_proxy.target_host, sizeof(h->rtsp_proxy.target_host), "%s", h->sunshine_host);
    h->rtsp_proxy.target_port = h->sunshine_rtsp_port;
    h->rtsp_proxy.is_rtsp = 1;
    h->rtsp_proxy.rewrite_rtsp = 0;
    h->rtsp_proxy.on_port = hb_host_on_rtsp_port;
    h->rtsp_proxy.cb_ctx = h;
    if (hb_tcp_proxy_start(&h->rtsp_proxy) != 0) {
        fprintf(stderr, "[host] failed to bind RTSP proxy port %u\n", (unsigned)h->bridge_rtsp_port);
        goto cleanup;
    }

    if (h->stats_port > 0) {
        h->stats_srv.bind_ip = "127.0.0.1";
        h->stats_srv.port = h->stats_port;
        h->stats_srv.fmt_fn = hb_host_format_stats;
        h->stats_srv.ctx = h;
        hb_stats_srv_start(&h->stats_srv);
    }

    printf("[host-bridge] ready mode=%s http=%u https=%u rtsp=%u ctrl=%u k=%d s=%d\n",
           h->mode == HB_MODE_BASELINE ? "baseline-single-tuple" : "hysteria",
           (unsigned)h->http_proxy.actual_port,
           (unsigned)h->https_proxy.actual_port,
           (unsigned)h->rtsp_proxy.actual_port,
           (unsigned)h->ctrl_port,
           hb_host_active_count(h),
           hb_host_standby_count(h));
    fflush(stdout);

    struct in_addr sunshine_ia;
    inet_pton(AF_INET, h->sunshine_host, &sunshine_ia);

    uint8_t rxbuf[4096];
    uint8_t wire_pkt[HB_MAX_WIRE_PKT];

    while (!g_stop) {
        now_ns = hb_now_ns();
        now_s = (double)now_ns / 1e9;

        /* 1. Drain delayed wire packets */
        hb_dheap_drain(&h->dheap, now_ns);

        /* 2. Build pollfd set: 3 local sockets + ctrl + active/standby tuples */
        hb_pollfd_t pfds[3 + 1 + HB_MAX_TUPLES];
        int pfd_map[3 + 1 + HB_MAX_TUPLES]; /* -10=vid,-11=aud,-12=ctl,-1=ctrl_sock,>=0=tuple */
        int np = 0;
        for (int i = 0; i < 3; i++) {
            pfds[np].fd = h->local_socks[i];
            pfds[np].events = POLLIN;
            pfds[np].revents = 0;
            pfd_map[np++] = -10 - i;
        }
        pfds[np].fd = h->ctrl_sock;
        pfds[np].events = POLLIN;
        pfds[np].revents = 0;
        pfd_map[np++] = -1;
        for (int i = 0; i < HB_MAX_TUPLES; i++) {
            if (h->tuples[i].state == HB_T_ACTIVE || h->tuples[i].state == HB_T_STANDBY) {
                pfds[np].fd = h->tuples[i].sock;
                pfds[np].events = POLLIN;
                pfds[np].revents = 0;
                pfd_map[np++] = i;
            }
        }

        int wait_ms = (h->txq_count > 0 || h->dheap.count > 0) ? 0 : 1;
        int pr = hb_poll(pfds, (unsigned long)np, wait_ms);
        if (pr > 0) {
            for (int pi = 0; pi < np; pi++) {
                if (!(pfds[pi].revents & POLLIN)) continue;
                int tag = pfd_map[pi];
                for (;;) {
                    struct sockaddr_in from;
                    socklen_t flen = sizeof(from);
                    int r = recvfrom(pfds[pi].fd, (char *)rxbuf, sizeof(rxbuf), 0,
                                     (struct sockaddr *)&from, &flen);
                    if (r <= 0) break;

                    if (tag == -10) {
                        /* Video RTP from Sunshine */
                        hb_host_enqueue_video(h, rxbuf, r, now_ns);
                    } else if (tag == -11) {
                        /* Audio RTP from Sunshine */
                        h->in_audio_pkts++;
                        if (r <= HB_MAX_SHARD_LEN) {
                            hb_host_txq_push(h, HB_PKT_DATA_AUDIO, 0, 0, h->next_seq++,
                                             1, 0, 0, rxbuf, r);
                        }
                    } else if (tag == -12) {
                        /* Control UDP from Sunshine */
                        h->in_ctrl_pkts++;
                        if (r <= HB_MAX_SHARD_LEN) {
                            hb_host_txq_push(h, HB_PKT_DATA_CTRL, 0, 0, h->next_seq++,
                                             1, 0, 0, rxbuf, r);
                        }
                    } else {
                        /* Packet from client (ctrl or tuple socket) */
                        hb_hdr_t hdr;
                        if (hb_unpack_hdr(rxbuf, r, &hdr) != 0) continue;
                        const uint8_t *pl = rxbuf + HB_HDR_LEN;

                        if (hdr.type == HB_PKT_HANDSHAKE) {
                            h->has_client = 1;
                            h->client_addr = from;
                            inet_ntop(AF_INET, &from.sin_addr, h->client_ip, sizeof(h->client_ip));
                            h->client_port = ntohs(from.sin_port);
                            /* Send HANDSHAKE_ACK with host mode */
                            hb_hdr_t ack;
                            memset(&ack, 0, sizeof(ack));
                            ack.type = HB_PKT_HANDSHAKE_ACK;
                            ack.meta = (uint32_t)h->mode;
                            ack.fec_k = (uint8_t)hb_host_active_count(h);
                            uint8_t apkt[HB_HDR_LEN];
                            hb_pack_hdr(apkt, &ack);
                            sendto(h->ctrl_sock, (const char *)apkt, HB_HDR_LEN, 0,
                                   (const struct sockaddr *)&from, flen);
                        } else if (hdr.type == HB_PKT_INPUT_FAST) {
                            /* Deduplicate dual-sent INPUT_FAST */
                            int dup = 0;
                            for (int di = 0; di < HB_DEDUP_CAP; di++) {
                                if (h->dedup_seq[di] == hdr.seq && h->dedup_sub[di] == hdr.sub_id) {
                                    dup = 1;
                                    break;
                                }
                            }
                            if (dup) continue;
                            h->dedup_seq[h->dedup_pos] = hdr.seq;
                            h->dedup_sub[h->dedup_pos] = hdr.sub_id;
                            h->dedup_pos = (h->dedup_pos + 1) % HB_DEDUP_CAP;

                            int tr = hdr.sub_id <= 2 ? hdr.sub_id : HB_TRACK_VIDEO;
                            hb_mutex_lock(&h->mu);
                            uint16_t dport = h->discovered_ports[tr];
                            hb_mutex_unlock(&h->mu);
                            if (dport > 0) {
                                struct sockaddr_in sdst;
                                memset(&sdst, 0, sizeof(sdst));
                                sdst.sin_family = AF_INET;
                                sdst.sin_addr = sunshine_ia;
                                sdst.sin_port = htons(dport);
                                sendto(h->local_socks[tr], (const char *)pl, (int)hdr.payload_len, 0,
                                       (const struct sockaddr *)&sdst, sizeof(sdst));
                                h->input_fast_forwarded++;
                            }
                        } else if (hdr.type == HB_PKT_PROBE_PONG) {
                            int tid = hdr.tuple_id;
                            uint64_t now_us = (uint64_t)(now_ns / 1000LL);
                            if (now_us >= hdr.tx_ts_us) {
                                double rtt = (double)(now_us - hdr.tx_ts_us) / 1000.0;
                                if (rtt >= 0.0 && rtt < 5000.0) {
                                    h->last_rtt_ms = rtt;
                                    hb_mutex_lock(&h->mu);
                                    if (h->rtt_count < HB_MAX_RTT_SAMPLES) {
                                        h->rtt_samples[h->rtt_count++] = rtt;
                                    } else {
                                        h->rtt_samples[h->rtt_idx] = rtt;
                                        h->rtt_idx = (h->rtt_idx + 1) % HB_MAX_RTT_SAMPLES;
                                    }
                                    hb_mutex_unlock(&h->mu);
                                    if (tid >= 0 && tid < HB_MAX_TUPLES) {
                                        h->tuples[tid].rtt_ms = rtt;
                                        h->tuples[tid].last_pong_rx_ns = now_ns;
                                        h->tuples[tid].probe_miss = 0;
                                    }
                                }
                            }
                        } else if (hdr.type == HB_PKT_TWCC_FB && hdr.payload_len >= 40) {
                            double deliv = (double)rf32(pl);
                            double loss = (double)rf32(pl + 4);
                            double owd = (double)rf32(pl + 8);
                            h->client_fec_recovered = r64(pl + 12);
                            h->client_rx_src_raw = r64(pl + 20);
                            h->client_expected_pkts = r64(pl + 28);
                            h->client_pre_fec_loss = (double)rf32(pl + 36);
                            if (hdr.payload_len >= 44) {
                                h->client_post_fec_loss = (double)rf32(pl + 40);
                            }
                            h->last_twcc_delivery_mbps = deliv;
                            h->last_twcc_loss = loss;
                            h->last_twcc_owd_ms = owd;
                            h->last_twcc_rx_ns = now_ns;

                            /* Fast-init smoothed loss EWMA for responsive FEC adaptation */
                            if (loss >= 0.0 && loss <= 1.0) {
                                if (!h->loss_ewma_init) {
                                    h->loss_ewma = loss;
                                    h->loss_ewma_init = 1;
                                } else {
                                    h->loss_ewma = 0.35 * loss + 0.65 * h->loss_ewma;
                                }
                            }

                            /* Check correlated congestion across active tuples */
                            int act = 0, deg = 0;
                            for (int ti = 0; ti < HB_MAX_TUPLES; ti++) {
                                if (h->tuples[ti].state == HB_T_ACTIVE) {
                                    act++;
                                    if (h->tuples[ti].probe_miss >= 2) deg++;
                                }
                            }
                            int corr = (act >= 2 && (double)deg / (double)act >= 0.50);
                            double offered = hb_sliding_mbps(h->off_buckets, &h->off_last_bidx, now_ns, 0);
                            double owd_in = h->last_rtt_ms > 0.0 ? (h->last_rtt_ms * 0.5) : owd;

                            /* Guard BW controller against idle/pre-stream probes */
                            if (h->first_video_ns > 0 && offered >= 0.50) {
                                hb_bw_on_feedback(&h->bw, deliv, offered, owd_in, loss, corr,
                                                  fec_redundancy_for_level(h->fec_level),
                                                  h->fec_level, now_s);
                            }
                            hb_host_update_fec_level(h);

                            /* Optional automatic HTTP POST /control/bitrate */
                            if (h->bitrate_url[0] != '\0' && h->first_video_ns > 0 && offered >= 0.50 &&
                                (now_ns - h->last_bitrate_post_ns) >= 500000000LL) {
                                double target = h->bw.video_target_mbps;
                                if (h->last_posted_bitrate <= 0.0 ||
                                    fabs(target - h->last_posted_bitrate) >= fmax(1.5, h->last_posted_bitrate * 0.08)) {
                                    char jbody[128];
                                    snprintf(jbody, sizeof(jbody), "{\"bitrate_mbps\": %.3f}", target);
                                    hb_http_request("POST", h->bitrate_url, jbody, NULL, 0);
                                    h->last_posted_bitrate = target;
                                    h->last_bitrate_post_ns = now_ns;
                                }
                            }
                        }
                    }
                }
            }
        }

        /* 3. Flush partial FEC block after 6ms idle to keep tail latency low */
        if (h->mode == HB_MODE_HYSTERIA && h->tx_blk.count > 0 &&
            (now_ns - h->tx_blk.first_ns) >= 6000000LL) {
            hb_host_flush_fec_block(h);
        }

        /* 4. Periodic probes (every 50ms) */
        if (h->has_client && (now_ns - h->last_probe_ns) >= 50000000LL) {
            hb_host_send_probes(h, now_ns, now_s);
            h->last_probe_ns = now_ns;
        }

        /* 5. Drain TX queue with non-blocking, non-mutating GCRA pacing */
        if (h->txq_count > 0 && h->has_client) {
            double pace_mbps = h->bw.wire_budget_mbps;
            if (h->bitrate_url[0] == '\0') {
                /* Uncontrolled source: pace smoothly at least at source wire rate to avoid self-drop */
                double in_wire = hb_sliding_mbps(h->in_wire_buckets, &h->in_wire_last_bidx, now_ns, 0);
                double need = in_wire * (1.0 + (h->mode == HB_MODE_BASELINE ? 0.0 : fec_redundancy_for_level(h->fec_level))) * 1.25;
                if (need < 20.0 && h->mode == HB_MODE_HYSTERIA && h->in_video_pkts < 300) need = 20.0;
                if (need > pace_mbps) pace_mbps = need;
                if (pace_mbps > h->max_mbps) pace_mbps = h->max_mbps;
            }
            if (pace_mbps < 2.0) pace_mbps = 2.0;
            hn_pacer_set_rate(h->pacer, pace_mbps);

            int64_t ref_em_ns = (int64_t)((1250.0 * 8.0 * 1000.0) / pace_mbps);
            int64_t burst_off_ns = ref_em_ns * 4;
            int burst = 0;
            while (h->txq_count > 0 && burst < 32 && !g_stop) {
                int64_t cur_ns = hb_now_ns();
                hb_dheap_drain(&h->dheap, cur_ns);

                hb_txq_item_t *it = &h->txq[h->txq_head];
                int wire_len = HB_HDR_LEN + (int)it->payload_len;
                int64_t em_ns = (int64_t)(((double)wire_len * 8.0 * 1000.0) / pace_mbps + 0.5);
                int64_t base_ns = (h->pacer_tat_ns > cur_ns) ? h->pacer_tat_ns : cur_ns;
                int64_t allow_at = base_ns + em_ns - burst_off_ns;
                if (cur_ns < allow_at) {
                    /* Yield without mutating TAT or starving dheap/poll! */
                    break;
                }
                h->pacer_tat_ns = base_ns + em_ns;

                int tid = hb_host_pick_tuple(h, wire_len, cur_ns);
                hb_hdr_t hdr;
                hdr.type = it->type;
                hdr.flags = 0;
                hdr.tuple_id = (uint8_t)tid;
                hdr.sub_id = it->sub_id;
                hdr.block_id = it->block_id;
                hdr.seq = it->seq;
                hdr.tx_ts_us = (uint64_t)(cur_ns / 1000LL);
                hdr.fec_k = it->fec_k;
                hdr.fec_m = it->fec_m;
                hdr.payload_len = it->payload_len;
                hdr.meta = it->meta;
                hb_pack_hdr(wire_pkt, &hdr);
                if (it->payload_len > 0) memcpy(wire_pkt + HB_HDR_LEN, it->payload, it->payload_len);

                hb_host_send_wire(h, tid, wire_pkt, wire_len, cur_ns, (double)cur_ns / 1e9);

                h->txq_head = (h->txq_head + 1) % HB_TXQ_CAP;
                h->txq_count--;
                burst++;
            }
        }
    }

cleanup:
    hb_stats_srv_stop(&h->stats_srv);
    hb_tcp_proxy_stop(&h->rtsp_proxy);
    hb_tcp_proxy_stop(&h->https_proxy);
    hb_tcp_proxy_stop(&h->http_proxy);

    if (h->output_path[0] != '\0') {
        char *jbuf = (char *)malloc(65536);
        if (jbuf) {
            hb_host_format_stats(h, jbuf, 65536);
            write_file_str(h->output_path, jbuf);
            free(jbuf);
        }
    }

    if (h->pacer) hn_pacer_destroy(h->pacer);
    for (int i = 0; i < HB_MAX_TUPLES; i++) {
        if (h->tuples[i].sock != HB_INVALID_SOCK) hb_close_sock(h->tuples[i].sock);
    }
    if (h->ctrl_sock != HB_INVALID_SOCK) hb_close_sock(h->ctrl_sock);
    for (int i = 0; i < 3; i++) {
        if (h->local_socks[i] != HB_INVALID_SOCK) hb_close_sock(h->local_socks[i]);
    }
    hb_dheap_free(&h->dheap);
    free(h->txq);
    free(h->rtt_samples);
    hb_mutex_destroy(&h->mu);
    free(h);
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Client Bridge                                                              */
/* -------------------------------------------------------------------------- */

typedef struct {
    int used;
    uint32_t block_id;
    int fec_k;
    int fec_m;
    int max_len;
    int actual_k;
    int src_count;
    int par_count;
    int decoded;
    int accounted;
    int64_t first_ns;
    int64_t last_ns;
    uint8_t src_present[HB_MAX_K];
    uint8_t src_delivered[HB_MAX_K];
    uint8_t par_present[HB_MAX_M];
    int src_lens[HB_MAX_K];
    int par_lens[HB_MAX_M];
    uint8_t src_flat[HB_MAX_K * HB_MAX_SHARD_LEN];
    uint8_t par_flat[HB_MAX_M * HB_MAX_SHARD_LEN];
} hb_rx_blk_t;

typedef struct {
    char host_ip[128];
    char mesh_api_url[256];
    uint16_t host_http_port;
    uint16_t host_https_port;
    uint16_t host_rtsp_port;
    uint16_t host_ctrl_port;
    char bind_ip[64];
    char local_bind_ip[64];
    uint16_t local_http_port;
    uint16_t local_https_port;
    uint16_t local_rtsp_port;
    uint16_t local_video_port;
    uint16_t local_audio_port;
    uint16_t local_control_port;
    uint16_t data_port;
    int mode;
    double extra_owd_ms;
    uint16_t stats_port;
    char output_path[512];

    hb_mutex_t mu;
    hb_sock_t local_socks[3];
    struct sockaddr_in consumer_addrs[3];
    int consumer_ready[3];
    hb_sock_t data_sock;
    struct sockaddr_in host_ctrl_addr;
    struct sockaddr_in host_last_tuple_addr;
    int has_host_tuple;
    int handshake_done;

    hb_delay_heap_t dheap;
    hb_rx_blk_t *blocks;

    uint32_t uplink_seq;
    uint64_t rx_src_raw;
    uint64_t rx_par_raw;
    uint64_t expected_src_pkts;
    uint64_t fec_recovered_packets;
    uint64_t delivered_video_packets;
    uint64_t delivered_video_bytes;
    uint64_t delivered_audio_packets;
    uint64_t delivered_ctrl_packets;

    /* Window counters for TWCC_FB */
    uint64_t win_bytes;
    uint64_t win_rx_pkts;
    uint64_t win_expected_pkts;
    uint32_t win_last_seq;
    int has_win_seq;
    int64_t win_start_ns;
    int64_t last_twcc_ns;
    int64_t last_hs_ns;
    int64_t first_video_ns;
    int64_t last_video_ns;

    double last_owd_ms;
    double last_rtt_ms;
    double *rtt_samples;
    int rtt_count;
    int rtt_idx;

    hb_tcp_proxy_t http_proxy;
    hb_tcp_proxy_t https_proxy;
    hb_tcp_proxy_t rtsp_proxy;
    hb_stats_srv_t stats_srv;
} hb_client_t;

static void hb_client_deliver_shard(hb_client_t *c, int track, const uint8_t *shard, int slen) {
    if (slen < 2) return;
    uint16_t orig_len = r16(shard);
    if (orig_len == 0 || 2 + (int)orig_len > slen) return;
    if (track < 0 || track > 2) return;
    if (!c->consumer_ready[track]) return;
    sendto(c->local_socks[track], (const char *)(shard + 2), (int)orig_len, 0,
           (const struct sockaddr *)&c->consumer_addrs[track],
           sizeof(c->consumer_addrs[track]));
    if (track == HB_TRACK_VIDEO) {
        int64_t now_ns = hb_now_ns();
        if (c->first_video_ns == 0) c->first_video_ns = now_ns;
        c->last_video_ns = now_ns;
        c->delivered_video_packets++;
        c->delivered_video_bytes += (uint64_t)orig_len;
    } else if (track == HB_TRACK_AUDIO) {
        c->delivered_audio_packets++;
    } else {
        c->delivered_ctrl_packets++;
    }
}

static void hb_client_account_block(hb_client_t *c, hb_rx_blk_t *b) {
    if (!b->used || b->accounted) return;
    int eff_k = (b->actual_k > 0 && b->actual_k <= b->fec_k) ? b->actual_k : b->fec_k;
    c->expected_src_pkts += (uint64_t)eff_k;
    b->accounted = 1;
}

static void hb_client_try_decode(hb_client_t *c, hb_rx_blk_t *b) {
    if (!b->used || b->decoded || b->fec_m <= 0) return;
    int k = b->fec_k;
    int m = b->fec_m;
    int plen = b->max_len;
    if (k < 1 || k > HB_MAX_K || m < 1 || m > HB_MAX_M || plen <= 0 || plen > HB_MAX_SHARD_LEN) return;
    int eff_k = (b->actual_k > 0 && b->actual_k <= k) ? b->actual_k : k;
    int pad_zero = k - eff_k;
    if (b->src_count >= eff_k) {
        b->decoded = 1;
        return;
    }
    if (b->src_count + pad_zero + b->par_count < k) return;

    /* Ensure all present rows are zero-padded up to plen */
    uint8_t src_packed[HB_MAX_K * HB_MAX_SHARD_LEN];
    uint8_t par_packed[HB_MAX_M * HB_MAX_SHARD_LEN];
    uint8_t src_pres[HB_MAX_K];
    uint8_t par_pres[HB_MAX_M];
    memset(src_pres, 0, sizeof(src_pres));
    memset(par_pres, 0, sizeof(par_pres));

    for (int s = 0; s < k; s++) {
        uint8_t *dst = src_packed + (size_t)s * (size_t)plen;
        if (b->src_present[s]) {
            int sl = b->src_lens[s] <= plen ? b->src_lens[s] : plen;
            memcpy(dst, b->src_flat + (size_t)s * HB_MAX_SHARD_LEN, (size_t)sl);
            if (sl < plen) memset(dst + sl, 0, (size_t)(plen - sl));
            src_pres[s] = 1;
        } else if (s >= eff_k) {
            /* Partial-flush unused trailing slots are known zero */
            memset(dst, 0, (size_t)plen);
            src_pres[s] = 1;
        } else {
            memset(dst, 0, (size_t)plen);
        }
    }
    for (int p = 0; p < m; p++) {
        uint8_t *dst = par_packed + (size_t)p * (size_t)plen;
        if (b->par_present[p]) {
            int pl = b->par_lens[p] <= plen ? b->par_lens[p] : plen;
            memcpy(dst, b->par_flat + (size_t)p * HB_MAX_SHARD_LEN, (size_t)pl);
            if (pl < plen) memset(dst + pl, 0, (size_t)(plen - pl));
            par_pres[p] = 1;
        }
    }

    int rec = hn_rs_decode(src_packed, src_pres, par_packed, par_pres, k, m, plen);
    if (rec >= 0) {
        b->decoded = 1;
        for (int s = 0; s < eff_k; s++) {
            if (!b->src_delivered[s]) {
                hb_client_deliver_shard(c, HB_TRACK_VIDEO,
                                        src_packed + (size_t)s * (size_t)plen, plen);
                b->src_delivered[s] = 1;
                b->src_present[s] = 1;
                b->src_count++;
                c->fec_recovered_packets++;
            }
        }
    }
}

static void hb_client_send_host(hb_client_t *c, const struct sockaddr_in *dst,
                                const uint8_t *pkt, int len, int64_t now_ns) {
    if (c->extra_owd_ms > 0.0) {
        int64_t rel = now_ns + (int64_t)(c->extra_owd_ms * 1e6);
        hb_dheap_push(&c->dheap, rel, 0, c->data_sock, dst, pkt, len);
    } else {
        sendto(c->data_sock, (const char *)pkt, len, 0,
               (const struct sockaddr *)dst, sizeof(*dst));
    }
}

static int hb_client_discover_mesh(hb_client_t *c) {
    if (c->host_ip[0] != '\0') return 0;
    if (c->mesh_api_url[0] == '\0') return -1;

    char url[320];
    snprintf(url, sizeof(url), "%s/mesh/hosts?exclude_self=1", c->mesh_api_url);
    char resp[16384];
    int64_t deadline = hb_now_ns() + 15000000000LL;
    while (!g_stop && hb_now_ns() < deadline) {
        int n = hb_http_request("GET", url, NULL, resp, sizeof(resp));
        if (n > 0) {
            char ztip[64];
            if (hb_json_get_str(resp, "zt_ip", ztip, sizeof(ztip)) == 0) {
                snprintf(c->host_ip, sizeof(c->host_ip), "%s", ztip);
                int p = 0;
                const char *bp = strstr(resp, "\"bridge_ports\"");
                if (bp) {
                    if (hb_json_get_int(bp, "http", &p) == 0 && p > 0) c->host_http_port = (uint16_t)p;
                    if (hb_json_get_int(bp, "https", &p) == 0 && p > 0) c->host_https_port = (uint16_t)p;
                    if (hb_json_get_int(bp, "rtsp", &p) == 0 && p > 0) c->host_rtsp_port = (uint16_t)p;
                    if (hb_json_get_int(bp, "ctrl", &p) == 0 && p > 0) c->host_ctrl_port = (uint16_t)p;
                }
                printf("[client-bridge] discovered host=%s via mesh API\n", c->host_ip);
                fflush(stdout);
                return 0;
            }
        }
        hb_sleep_ms(150);
    }
    return -1;
}

static void hb_client_format_stats(void *ctx, char *buf, size_t sz) {
    hb_client_t *c = (hb_client_t *)ctx;
    hb_mutex_lock(&c->mu);

    double dur = 0.001;
    if (c->first_video_ns > 0 && c->last_video_ns > c->first_video_ns) {
        dur = (double)(c->last_video_ns - c->first_video_ns) / 1e9;
    }
    double goodput = ((double)c->delivered_video_bytes * 8.0 / 1e6) / dur;

    /* Flush unaccounted active blocks for accurate end-of-run loss accounting */
    uint64_t exp_total = c->expected_src_pkts;
    for (int i = 0; i < HB_RX_BLOCKS; i++) {
        if (c->blocks[i].used && !c->blocks[i].accounted) {
            int eff_k = (c->blocks[i].actual_k > 0 && c->blocks[i].actual_k <= c->blocks[i].fec_k)
                        ? c->blocks[i].actual_k : c->blocks[i].fec_k;
            exp_total += (uint64_t)eff_k;
        }
    }
    if (exp_total < c->rx_src_raw) exp_total = c->rx_src_raw;
    double pre_loss = (exp_total > 0) ? ((double)(exp_total - c->rx_src_raw) / (double)exp_total) : 0.0;
    uint64_t post_ok = c->rx_src_raw + c->fec_recovered_packets;
    if (post_ok > exp_total) post_ok = exp_total;
    double post_loss = (exp_total > 0) ? ((double)(exp_total - post_ok) / (double)exp_total) : 0.0;

    snprintf(buf, sz,
             "{\n"
             "  \"role\": \"client\",\n"
             "  \"mode\": \"%s\",\n"
             "  \"host_ip\": \"%s\",\n"
             "  \"local_ports\": {\"http\": %u, \"https\": %u, \"rtsp\": %u, \"video\": %u, \"audio\": %u, \"control\": %u},\n"
             "  \"delivered_video_packets\": %llu,\n"
             "  \"delivered_video_bytes\": %llu,\n"
             "  \"delivered_audio_packets\": %llu,\n"
             "  \"delivered_ctrl_packets\": %llu,\n"
             "  \"goodput_mbps\": %.3f,\n"
             "  \"rx_src_raw\": %llu,\n"
             "  \"rx_par_raw\": %llu,\n"
             "  \"expected_src_packets\": %llu,\n"
             "  \"fec_recovered_packets\": %llu,\n"
             "  \"pre_fec_loss_rate\": %.6f,\n"
             "  \"post_fec_loss_rate\": %.6f,\n"
             "  \"last_owd_ms\": %.3f\n"
             "}\n",
             c->mode == HB_MODE_BASELINE ? "baseline-single-tuple" : "hysteria",
             c->host_ip,
             (unsigned)c->http_proxy.actual_port,
             (unsigned)c->https_proxy.actual_port,
             (unsigned)c->rtsp_proxy.actual_port,
             (unsigned)c->local_video_port,
             (unsigned)c->local_audio_port,
             (unsigned)c->local_control_port,
             (unsigned long long)c->delivered_video_packets,
             (unsigned long long)c->delivered_video_bytes,
             (unsigned long long)c->delivered_audio_packets,
             (unsigned long long)c->delivered_ctrl_packets,
             goodput,
             (unsigned long long)c->rx_src_raw,
             (unsigned long long)c->rx_par_raw,
             (unsigned long long)exp_total,
             (unsigned long long)c->fec_recovered_packets,
             pre_loss,
             post_loss,
             c->last_owd_ms);

    hb_mutex_unlock(&c->mu);
}

static int cmd_client(int argc, char **argv) {
    hb_client_t *c = (hb_client_t *)calloc(1, sizeof(hb_client_t));
    if (!c) return 1;
    hb_mutex_init(&c->mu);
    for (int i = 0; i < 3; i++) c->local_socks[i] = HB_INVALID_SOCK;
    c->data_sock = HB_INVALID_SOCK;

    snprintf(c->bind_ip, sizeof(c->bind_ip), "0.0.0.0");
    snprintf(c->local_bind_ip, sizeof(c->local_bind_ip), "127.0.0.1");
    c->host_http_port = 37989;
    c->host_https_port = 37984;
    c->host_rtsp_port = 38010;
    c->host_ctrl_port = 36000;
    c->local_http_port = 47989;
    c->local_https_port = 47984;
    c->local_rtsp_port = 48010;
    c->local_video_port = 47998;
    c->local_audio_port = 48000;
    c->local_control_port = 47999;
    c->data_port = 36100;
    c->mode = HB_MODE_HYSTERIA;

    for (int i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--host-ip") == 0 && i + 1 < argc) snprintf(c->host_ip, sizeof(c->host_ip), "%s", argv[++i]);
        else if (strcmp(argv[i], "--mesh-api-url") == 0 && i + 1 < argc) snprintf(c->mesh_api_url, sizeof(c->mesh_api_url), "%s", argv[++i]);
        else if (strcmp(argv[i], "--host-http-port") == 0 && i + 1 < argc) c->host_http_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--host-https-port") == 0 && i + 1 < argc) c->host_https_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--host-rtsp-port") == 0 && i + 1 < argc) c->host_rtsp_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--host-ctrl-port") == 0 && i + 1 < argc) c->host_ctrl_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--bind-ip") == 0 && i + 1 < argc) snprintf(c->bind_ip, sizeof(c->bind_ip), "%s", argv[++i]);
        else if (strcmp(argv[i], "--local-bind-ip") == 0 && i + 1 < argc) snprintf(c->local_bind_ip, sizeof(c->local_bind_ip), "%s", argv[++i]);
        else if (strcmp(argv[i], "--local-http-port") == 0 && i + 1 < argc) c->local_http_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--local-https-port") == 0 && i + 1 < argc) c->local_https_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--local-rtsp-port") == 0 && i + 1 < argc) c->local_rtsp_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--local-video-port") == 0 && i + 1 < argc) c->local_video_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--local-audio-port") == 0 && i + 1 < argc) c->local_audio_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--local-control-port") == 0 && i + 1 < argc) c->local_control_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--data-port") == 0 && i + 1 < argc) c->data_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            const char *m = argv[++i];
            c->mode = (strcmp(m, "baseline-single-tuple") == 0 || strcmp(m, "baseline") == 0) ? HB_MODE_BASELINE : HB_MODE_HYSTERIA;
        }
        else if (strcmp(argv[i], "--extra-owd-ms") == 0 && i + 1 < argc) c->extra_owd_ms = atof(argv[++i]);
        else if (strcmp(argv[i], "--stats-port") == 0 && i + 1 < argc) c->stats_port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) snprintf(c->output_path, sizeof(c->output_path), "%s", argv[++i]);
    }

    if (hb_client_discover_mesh(c) != 0) {
        fprintf(stderr, "[client] no --host-ip provided and mesh discovery failed\n");
        hb_mutex_destroy(&c->mu); free(c);
        return 1;
    }

    c->blocks = (hb_rx_blk_t *)calloc(HB_RX_BLOCKS, sizeof(hb_rx_blk_t));
    c->rtt_samples = (double *)calloc(HB_MAX_RTT_SAMPLES, sizeof(double));
    if (!c->blocks || !c->rtt_samples || hb_dheap_init(&c->dheap, HB_DELAY_CAP) != 0) {
        fprintf(stderr, "[client] allocation failed\n");
        free(c->blocks); free(c->rtt_samples); hb_dheap_free(&c->dheap);
        hb_mutex_destroy(&c->mu); free(c);
        return 1;
    }

    memset(&c->host_ctrl_addr, 0, sizeof(c->host_ctrl_addr));
    c->host_ctrl_addr.sin_family = AF_INET;
    c->host_ctrl_addr.sin_port = htons(c->host_ctrl_port);
    inet_pton(AF_INET, c->host_ip, &c->host_ctrl_addr.sin_addr);

    /* Open local virtual Moonlight UDP ports */
    uint16_t want_ports[3] = {c->local_video_port, c->local_audio_port, c->local_control_port};
    uint16_t got_ports[3] = {0, 0, 0};
    for (int i = 0; i < 3; i++) {
        c->local_socks[i] = hb_open_udp(c->local_bind_ip, want_ports[i], &got_ports[i], 4 * 1024 * 1024);
        if (c->local_socks[i] == HB_INVALID_SOCK) {
            fprintf(stderr, "[client] failed to bind local UDP port %u\n", (unsigned)want_ports[i]);
            goto cleanup;
        }
    }
    c->local_video_port = got_ports[0];
    c->local_audio_port = got_ports[1];
    c->local_control_port = got_ports[2];

    c->data_sock = hb_open_udp(c->bind_ip, c->data_port, &c->data_port, 4 * 1024 * 1024);
    if (c->data_sock == HB_INVALID_SOCK) {
        fprintf(stderr, "[client] failed to bind data port %u\n", (unsigned)c->data_port);
        goto cleanup;
    }

    /* Start local transparent TCP proxies */
    c->http_proxy.listen_ip = c->local_bind_ip;
    c->http_proxy.listen_port = c->local_http_port;
    snprintf(c->http_proxy.target_host, sizeof(c->http_proxy.target_host), "%s", c->host_ip);
    c->http_proxy.target_port = c->host_http_port;
    c->http_proxy.is_rtsp = 0;
    if (hb_tcp_proxy_start(&c->http_proxy) != 0) {
        fprintf(stderr, "[client] failed to bind local HTTP port %u\n", (unsigned)c->local_http_port);
        goto cleanup;
    }

    c->https_proxy.listen_ip = c->local_bind_ip;
    c->https_proxy.listen_port = c->local_https_port;
    snprintf(c->https_proxy.target_host, sizeof(c->https_proxy.target_host), "%s", c->host_ip);
    c->https_proxy.target_port = c->host_https_port;
    c->https_proxy.is_rtsp = 0;
    if (hb_tcp_proxy_start(&c->https_proxy) != 0) {
        fprintf(stderr, "[client] failed to bind local HTTPS port %u\n", (unsigned)c->local_https_port);
        goto cleanup;
    }

    c->rtsp_proxy.listen_ip = c->local_bind_ip;
    c->rtsp_proxy.listen_port = c->local_rtsp_port;
    snprintf(c->rtsp_proxy.target_host, sizeof(c->rtsp_proxy.target_host), "%s", c->host_ip);
    c->rtsp_proxy.target_port = c->host_rtsp_port;
    c->rtsp_proxy.is_rtsp = 1;
    c->rtsp_proxy.rewrite_rtsp = 1;
    c->rtsp_proxy.rewrite_ports[0] = c->local_video_port;
    c->rtsp_proxy.rewrite_ports[1] = c->local_audio_port;
    c->rtsp_proxy.rewrite_ports[2] = c->local_control_port;
    if (hb_tcp_proxy_start(&c->rtsp_proxy) != 0) {
        fprintf(stderr, "[client] failed to bind local RTSP port %u\n", (unsigned)c->local_rtsp_port);
        goto cleanup;
    }

    if (c->stats_port > 0) {
        c->stats_srv.bind_ip = "127.0.0.1";
        c->stats_srv.port = c->stats_port;
        c->stats_srv.fmt_fn = hb_client_format_stats;
        c->stats_srv.ctx = c;
        hb_stats_srv_start(&c->stats_srv);
    }

    printf("[client-bridge] ready host=%s http=%u https=%u rtsp=%u vid=%u aud=%u ctl=%u data=%u\n",
           c->host_ip,
           (unsigned)c->http_proxy.actual_port,
           (unsigned)c->https_proxy.actual_port,
           (unsigned)c->rtsp_proxy.actual_port,
           (unsigned)c->local_video_port,
           (unsigned)c->local_audio_port,
           (unsigned)c->local_control_port,
           (unsigned)c->data_port);
    fflush(stdout);

    int64_t now_ns = hb_now_ns();
    c->win_start_ns = now_ns;
    c->last_twcc_ns = now_ns;
    c->last_hs_ns = 0;

    uint8_t rxbuf[4096];
    uint8_t txpkt[HB_MAX_WIRE_PKT];

    while (!g_stop) {
        now_ns = hb_now_ns();
        hb_dheap_drain(&c->dheap, now_ns);

        /* Send HANDSHAKE until acked */
        if (!c->handshake_done && (now_ns - c->last_hs_ns) >= 100000000LL) {
            hb_hdr_t hs;
            memset(&hs, 0, sizeof(hs));
            hs.type = HB_PKT_HANDSHAKE;
            hs.tx_ts_us = (uint64_t)(now_ns / 1000LL);
            hb_pack_hdr(txpkt, &hs);
            sendto(c->data_sock, (const char *)txpkt, HB_HDR_LEN, 0,
                   (const struct sockaddr *)&c->host_ctrl_addr, sizeof(c->host_ctrl_addr));
            c->last_hs_ns = now_ns;
        }

        hb_pollfd_t pfds[4];
        pfds[0].fd = c->local_socks[0]; pfds[0].events = POLLIN; pfds[0].revents = 0;
        pfds[1].fd = c->local_socks[1]; pfds[1].events = POLLIN; pfds[1].revents = 0;
        pfds[2].fd = c->local_socks[2]; pfds[2].events = POLLIN; pfds[2].revents = 0;
        pfds[3].fd = c->data_sock;      pfds[3].events = POLLIN; pfds[3].revents = 0;

        int wait_ms = (c->dheap.count > 0) ? 0 : 1;
        int pr = hb_poll(pfds, 4, wait_ms);
        if (pr > 0) {
            /* Uplink local consumer -> Host via INPUT_FAST (dual-send) */
            for (int tr = 0; tr < 3; tr++) {
                if (!(pfds[tr].revents & POLLIN)) continue;
                for (;;) {
                    struct sockaddr_in from;
                    socklen_t flen = sizeof(from);
                    int r = recvfrom(c->local_socks[tr], (char *)rxbuf, sizeof(rxbuf), 0,
                                     (struct sockaddr *)&from, &flen);
                    if (r <= 0) break;
                    c->consumer_addrs[tr] = from;
                    c->consumer_ready[tr] = 1;
                    if (r <= HB_MAX_SHARD_LEN) {
                        hb_hdr_t ih;
                        memset(&ih, 0, sizeof(ih));
                        ih.type = HB_PKT_INPUT_FAST;
                        ih.sub_id = (uint8_t)tr;
                        ih.seq = ++c->uplink_seq;
                        ih.tx_ts_us = (uint64_t)(now_ns / 1000LL);
                        ih.payload_len = (uint16_t)r;
                        hb_pack_hdr(txpkt, &ih);
                        memcpy(txpkt + HB_HDR_LEN, rxbuf, (size_t)r);
                        int wlen = HB_HDR_LEN + r;
                        hb_client_send_host(c, &c->host_ctrl_addr, txpkt, wlen, now_ns);
                        if (c->mode == HB_MODE_HYSTERIA) {
                            /* Dual-send immediately for zero-loss control/ping */
                            hb_client_send_host(c, &c->host_ctrl_addr, txpkt, wlen, now_ns);
                        }
                    }
                }
            }

            /* Downlink Host -> Client */
            if (pfds[3].revents & POLLIN) {
                for (;;) {
                    struct sockaddr_in from;
                    socklen_t flen = sizeof(from);
                    int r = recvfrom(c->data_sock, (char *)rxbuf, sizeof(rxbuf), 0,
                                     (struct sockaddr *)&from, &flen);
                    if (r <= 0) break;
                    hb_hdr_t hdr;
                    if (hb_unpack_hdr(rxbuf, r, &hdr) != 0) continue;
                    const uint8_t *pl = rxbuf + HB_HDR_LEN;

                    c->host_last_tuple_addr = from;
                    c->has_host_tuple = 1;

                    if (hdr.type == HB_PKT_HANDSHAKE_ACK) {
                        c->handshake_done = 1;
                        continue;
                    }
                    if (hdr.type == HB_PKT_PROBE_PING) {
                        /* Immediately echo PROBE_PONG to ctrl_port (or sender) */
                        hb_hdr_t pong;
                        memset(&pong, 0, sizeof(pong));
                        pong.type = HB_PKT_PROBE_PONG;
                        pong.tuple_id = hdr.tuple_id;
                        pong.block_id = hdr.block_id;
                        pong.tx_ts_us = hdr.tx_ts_us;
                        hb_pack_hdr(txpkt, &pong);
                        hb_client_send_host(c, &c->host_ctrl_addr, txpkt, HB_HDR_LEN, now_ns);
                        uint64_t now_us = (uint64_t)(now_ns / 1000LL);
                        if (now_us >= hdr.tx_ts_us) {
                            double owd = (double)(now_us - hdr.tx_ts_us) / 1000.0;
                            if (owd >= 0.0 && owd < 2000.0) c->last_owd_ms = owd;
                        }
                        continue;
                    }

                    /* Update TWCC window counters */
                    c->win_bytes += (uint64_t)r;
                    c->win_rx_pkts++;
                    if (hdr.type == HB_PKT_DATA_VIDEO || hdr.type == HB_PKT_FEC_PARITY) {
                        if (!c->has_win_seq) {
                            c->win_last_seq = hdr.seq;
                            c->has_win_seq = 1;
                            c->win_expected_pkts++;
                        } else {
                            int32_t diff = (int32_t)(hdr.seq - c->win_last_seq);
                            if (diff > 0 && diff < 10000) {
                                c->win_expected_pkts += (uint64_t)diff;
                                c->win_last_seq = hdr.seq;
                            } else if (diff <= 0 && diff > -2000) {
                                /* Out-of-order late arrival */
                            }
                        }
                    }

                    if (hdr.type == HB_PKT_DATA_AUDIO) {
                        if (c->consumer_ready[HB_TRACK_AUDIO]) {
                            sendto(c->local_socks[HB_TRACK_AUDIO], (const char *)pl, (int)hdr.payload_len, 0,
                                   (const struct sockaddr *)&c->consumer_addrs[HB_TRACK_AUDIO],
                                   sizeof(c->consumer_addrs[HB_TRACK_AUDIO]));
                            c->delivered_audio_packets++;
                        }
                        continue;
                    }
                    if (hdr.type == HB_PKT_DATA_CTRL) {
                        if (c->consumer_ready[HB_TRACK_CTRL]) {
                            sendto(c->local_socks[HB_TRACK_CTRL], (const char *)pl, (int)hdr.payload_len, 0,
                                   (const struct sockaddr *)&c->consumer_addrs[HB_TRACK_CTRL],
                                   sizeof(c->consumer_addrs[HB_TRACK_CTRL]));
                            c->delivered_ctrl_packets++;
                        }
                        continue;
                    }
                    if (hdr.type == HB_PKT_DATA_VIDEO) {
                        c->rx_src_raw++;
                        if (c->mode == HB_MODE_BASELINE || hdr.fec_m == 0) {
                            c->expected_src_pkts++;
                            hb_client_deliver_shard(c, HB_TRACK_VIDEO, pl, (int)hdr.payload_len);
                            continue;
                        }
                        int bidx = (int)(hdr.block_id % HB_RX_BLOCKS);
                        hb_rx_blk_t *b = &c->blocks[bidx];
                        if (!b->used || b->block_id != hdr.block_id) {
                            if (b->used) hb_client_account_block(c, b);
                            memset(b, 0, sizeof(*b));
                            b->used = 1;
                            b->block_id = hdr.block_id;
                            b->fec_k = hdr.fec_k;
                            b->fec_m = hdr.fec_m;
                            b->actual_k = (int)hdr.meta > 0 && (int)hdr.meta <= hdr.fec_k ? (int)hdr.meta : hdr.fec_k;
                            b->first_ns = now_ns;
                        }
                        b->last_ns = now_ns;
                        int sidx = hdr.sub_id;
                        if (sidx >= 0 && sidx < HB_MAX_K && !b->src_present[sidx]) {
                            int sl = hdr.payload_len <= HB_MAX_SHARD_LEN ? hdr.payload_len : HB_MAX_SHARD_LEN;
                            memcpy(b->src_flat + (size_t)sidx * HB_MAX_SHARD_LEN, pl, (size_t)sl);
                            b->src_lens[sidx] = sl;
                            if (sl > b->max_len) b->max_len = sl;
                            b->src_present[sidx] = 1;
                            b->src_count++;
                            /* Zero-delay delivery of received source shard! */
                            hb_client_deliver_shard(c, HB_TRACK_VIDEO, pl, sl);
                            b->src_delivered[sidx] = 1;
                            hb_client_try_decode(c, b);
                        }
                    } else if (hdr.type == HB_PKT_FEC_PARITY) {
                        c->rx_par_raw++;
                        if (c->mode == HB_MODE_BASELINE) continue;
                        int bidx = (int)(hdr.block_id % HB_RX_BLOCKS);
                        hb_rx_blk_t *b = &c->blocks[bidx];
                        if (!b->used || b->block_id != hdr.block_id) {
                            if (b->used) hb_client_account_block(c, b);
                            memset(b, 0, sizeof(*b));
                            b->used = 1;
                            b->block_id = hdr.block_id;
                            b->fec_k = hdr.fec_k;
                            b->fec_m = hdr.fec_m;
                            b->actual_k = (int)hdr.meta > 0 && (int)hdr.meta <= hdr.fec_k ? (int)hdr.meta : hdr.fec_k;
                            b->first_ns = now_ns;
                        }
                        b->last_ns = now_ns;
                        if ((int)hdr.meta > 0 && (int)hdr.meta <= b->fec_k) b->actual_k = (int)hdr.meta;
                        int pidx = hdr.sub_id;
                        if (pidx >= 0 && pidx < HB_MAX_M && !b->par_present[pidx]) {
                            int pl_len = hdr.payload_len <= HB_MAX_SHARD_LEN ? hdr.payload_len : HB_MAX_SHARD_LEN;
                            memcpy(b->par_flat + (size_t)pidx * HB_MAX_SHARD_LEN, pl, (size_t)pl_len);
                            b->par_lens[pidx] = pl_len;
                            if (pl_len > b->max_len) b->max_len = pl_len;
                            b->par_present[pidx] = 1;
                            b->par_count++;
                            hb_client_try_decode(c, b);
                        }
                    }
                }
            }
        }

        /* Account & retire stale FEC blocks (bounded reorder window T_reorder = min(3ms, 0.10*RTT)) */
        if (now_ns - c->last_twcc_ns >= 40000000LL) {
            double win_s = (double)(now_ns - c->win_start_ns) / 1e9;
            if (win_s < 0.001) win_s = 0.001;
            double deliv_mbps = ((double)c->win_bytes * 8.0 / 1e6) / win_s;
            double loss_rate = 0.0;
            if (c->win_expected_pkts > 0) {
                uint64_t ok = c->win_rx_pkts <= c->win_expected_pkts ? c->win_rx_pkts : c->win_expected_pkts;
                loss_rate = (double)(c->win_expected_pkts - ok) / (double)c->win_expected_pkts;
            }

            /* Cumulative loss rates for host telemetry */
            uint64_t exp_total = c->expected_src_pkts;
            for (int i = 0; i < HB_RX_BLOCKS; i++) {
                if (c->blocks[i].used && !c->blocks[i].accounted) {
                    int eff_k = (c->blocks[i].actual_k > 0 && c->blocks[i].actual_k <= c->blocks[i].fec_k)
                                ? c->blocks[i].actual_k : c->blocks[i].fec_k;
                    exp_total += (uint64_t)eff_k;
                }
            }
            if (exp_total < c->rx_src_raw) exp_total = c->rx_src_raw;
            double pre_l = exp_total > 0 ? ((double)(exp_total - c->rx_src_raw) / (double)exp_total) : 0.0;
            uint64_t post_ok = c->rx_src_raw + c->fec_recovered_packets;
            if (post_ok > exp_total) post_ok = exp_total;
            double post_l = exp_total > 0 ? ((double)(exp_total - post_ok) / (double)exp_total) : 0.0;

            uint8_t fb[44];
            wf32(fb, (float)deliv_mbps);
            wf32(fb + 4, (float)loss_rate);
            wf32(fb + 8, (float)c->last_owd_ms);
            w64(fb + 12, c->fec_recovered_packets);
            w64(fb + 20, c->rx_src_raw);
            w64(fb + 28, exp_total);
            wf32(fb + 36, (float)pre_l);
            wf32(fb + 40, (float)post_l);

            hb_hdr_t fbh;
            memset(&fbh, 0, sizeof(fbh));
            fbh.type = HB_PKT_TWCC_FB;
            fbh.tx_ts_us = (uint64_t)(now_ns / 1000LL);
            fbh.payload_len = 44;
            hb_pack_hdr(txpkt, &fbh);
            memcpy(txpkt + HB_HDR_LEN, fb, 44);
            hb_client_send_host(c, &c->host_ctrl_addr, txpkt, HB_HDR_LEN + 44, now_ns);

            c->win_bytes = 0;
            c->win_rx_pkts = 0;
            c->win_expected_pkts = 0;
            c->win_start_ns = now_ns;
            c->last_twcc_ns = now_ns;
        }
    }

cleanup:
    hb_stats_srv_stop(&c->stats_srv);
    hb_tcp_proxy_stop(&c->rtsp_proxy);
    hb_tcp_proxy_stop(&c->https_proxy);
    hb_tcp_proxy_stop(&c->http_proxy);

    if (c->output_path[0] != '\0') {
        char *jbuf = (char *)malloc(32768);
        if (jbuf) {
            hb_client_format_stats(c, jbuf, 32768);
            write_file_str(c->output_path, jbuf);
            free(jbuf);
        }
    }

    if (c->data_sock != HB_INVALID_SOCK) hb_close_sock(c->data_sock);
    for (int i = 0; i < 3; i++) {
        if (c->local_socks[i] != HB_INVALID_SOCK) hb_close_sock(c->local_socks[i]);
    }
    hb_dheap_free(&c->dheap);
    free(c->blocks);
    free(c->rtt_samples);
    hb_mutex_destroy(&c->mu);
    free(c);
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Entry Point                                                                */
/* -------------------------------------------------------------------------- */

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: hysteria_bridge <host|client> [options]\n");
        return 2;
    }
    hb_platform_init();
    int rc = 2;
    if (strcmp(argv[1], "host") == 0) {
        rc = cmd_host(argc - 2, argv + 2);
    } else if (strcmp(argv[1], "client") == 0) {
        rc = cmd_client(argc - 2, argv + 2);
    } else {
        fprintf(stderr, "Unknown subcommand: %s (expected host|client)\n", argv[1]);
    }
    hb_platform_cleanup();
    return rc;
}
