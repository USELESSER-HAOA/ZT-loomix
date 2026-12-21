/*
 * HysteriaNet Native Data-Plane Acceleration Library
 * - Exact GF(256) Cauchy Reed-Solomon encoder/decoder (primitive poly 0x11d)
 *   matching src/hysterianet/fec.py byte-for-byte:
 *     - Row 0: pure XOR (all 1s)
 *     - Row p >= 1: c[p][s] = mul(0 ^ (16 + s), inv(p ^ (16 + s)))
 * - 48-byte stream XOR mask helper
 * - Microsecond GCRA pacer (QPC + timeBeginPeriod(1) + <=300us spin on Windows,
 *   clock_gettime + clock_nanosleep + <=300us spin on Linux)
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>

#if defined(_WIN32)
#  define WIN32_LEAN_AND_MEAN
#  include <windows.h>
#  include <mmsystem.h>
#  define HN_EXPORT __declspec(dllexport)
#else
#  include <time.h>
#  include <sched.h>
#  define HN_EXPORT __attribute__((visibility("default")))
#endif

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#  define HN_X86 1
#  if defined(__GNUC__) || defined(__clang__)
#    include <cpuid.h>
#    include <tmmintrin.h>
#    define HN_CAN_SSSE3_DISPATCH 1
#  else
#    define HN_CAN_SSSE3_DISPATCH 0
#  endif
#else
#  define HN_X86 0
#  define HN_CAN_SSSE3_DISPATCH 0
#endif

#if defined(__x86_64__) || defined(__i386__)
static inline void hn_cpu_relax(void) {
    __asm__ __volatile__("pause" ::: "memory");
}
#elif defined(__aarch64__)
static inline void hn_cpu_relax(void) {
    __asm__ __volatile__("yield" ::: "memory");
}
#else
static inline void hn_cpu_relax(void) {
}
#endif

/* -------------------------------------------------------------------------- */
/* GF(256) Tables (primitive polynomial 0x11d)                                */
/* -------------------------------------------------------------------------- */

#define HN_MAX_K 16
#define HN_MAX_M 16

static uint8_t g_gf_exp[512];
static uint8_t g_gf_log[256];
static uint8_t g_gf_mul[256][256];
static uint8_t g_gf_mul_lo[256][16];
static uint8_t g_gf_mul_hi[256][16];
static uint8_t g_cauchy[HN_MAX_M][HN_MAX_K];

static atomic_int g_init_state = 0; /* 0 = uninit, 1 = initializing, 2 = ready */
static int g_has_ssse3 = 0;

static inline uint8_t gf_mul_scalar(uint8_t a, uint8_t b) {
    if (a == 0 || b == 0) return 0;
    return g_gf_mul[a][b];
}

static inline uint8_t gf_inv_scalar(uint8_t a) {
    if (a == 0) return 0;
    return g_gf_exp[255 - g_gf_log[a]];
}

static int detect_ssse3(void) {
#if HN_CAN_SSSE3_DISPATCH
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        return (ecx & bit_SSSE3) ? 1 : 0;
    }
#endif
    return 0;
}

static void hn_ensure_init(void) {
    int st = atomic_load_explicit(&g_init_state, memory_order_acquire);
    if (st == 2) return;

    int expected = 0;
    if (atomic_compare_exchange_strong_explicit(
            &g_init_state, &expected, 1,
            memory_order_acq_rel, memory_order_acquire)) {
        uint16_t x = 1;
        for (int i = 0; i < 255; i++) {
            g_gf_exp[i] = (uint8_t)x;
            g_gf_log[x] = (uint8_t)i;
            x <<= 1;
            if (x & 0x100) x ^= 0x11D;
        }
        for (int i = 255; i < 512; i++) {
            g_gf_exp[i] = g_gf_exp[i - 255];
        }

        for (int a = 0; a < 256; a++) {
            if (a == 0) {
                memset(g_gf_mul[0], 0, 256);
                memset(g_gf_mul_lo[0], 0, 16);
                memset(g_gf_mul_hi[0], 0, 16);
                continue;
            }
            int la = g_gf_log[a];
            g_gf_mul[a][0] = 0;
            for (int b = 1; b < 256; b++) {
                g_gf_mul[a][b] = g_gf_exp[la + g_gf_log[b]];
            }
            for (int n = 0; n < 16; n++) {
                g_gf_mul_lo[a][n] = g_gf_mul[a][n];
                g_gf_mul_hi[a][n] = g_gf_mul[a][n << 4];
            }
        }

        /* Exact column-scaled Cauchy matrix matching src/hysterianet/fec.py */
        for (int p = 0; p < HN_MAX_M; p++) {
            if (p == 0) {
                for (int s = 0; s < HN_MAX_K; s++) {
                    g_cauchy[0][s] = 1;
                }
            } else {
                for (int s = 0; s < HN_MAX_K; s++) {
                    uint8_t ys = (uint8_t)(16 + s);
                    uint8_t num = (uint8_t)(0 ^ ys);
                    uint8_t den = (uint8_t)(p ^ ys);
                    g_cauchy[p][s] = gf_mul_scalar(num, gf_inv_scalar(den));
                }
            }
        }

        g_has_ssse3 = detect_ssse3();
        atomic_store_explicit(&g_init_state, 2, memory_order_release);
    } else {
        while (atomic_load_explicit(&g_init_state, memory_order_acquire) != 2) {
            hn_cpu_relax();
        }
    }
}

/* -------------------------------------------------------------------------- */
/* Vectorized XOR and GF(256) multiply-accumulate kernels                     */
/* -------------------------------------------------------------------------- */

static void xor_buf(uint8_t * restrict dst, const uint8_t * restrict src, int len) {
    int i = 0;
    for (; i + 8 <= len; i += 8) {
        uint64_t a, b;
        memcpy(&a, dst + i, 8);
        memcpy(&b, src + i, 8);
        a ^= b;
        memcpy(dst + i, &a, 8);
    }
    for (; i < len; i++) {
        dst[i] ^= src[i];
    }
}

#if HN_CAN_SSSE3_DISPATCH
__attribute__((target("ssse3")))
static void gf_mul_add_ssse3(uint8_t * restrict dst, const uint8_t * restrict src,
                             int len, uint8_t coeff) {
    const __m128i lo_tbl = _mm_loadu_si128((const __m128i *)g_gf_mul_lo[coeff]);
    const __m128i hi_tbl = _mm_loadu_si128((const __m128i *)g_gf_mul_hi[coeff]);
    const __m128i mask = _mm_set1_epi8(0x0F);

    int i = 0;
    for (; i + 16 <= len; i += 16) {
        __m128i s = _mm_loadu_si128((const __m128i *)(src + i));
        __m128i d = _mm_loadu_si128((const __m128i *)(dst + i));
        __m128i lo = _mm_and_si128(s, mask);
        __m128i hi = _mm_and_si128(_mm_srli_epi16(s, 4), mask);
        __m128i prod = _mm_xor_si128(_mm_shuffle_epi8(lo_tbl, lo),
                                     _mm_shuffle_epi8(hi_tbl, hi));
        _mm_storeu_si128((__m128i *)(dst + i), _mm_xor_si128(d, prod));
    }
    const uint8_t *tbl = g_gf_mul[coeff];
    for (; i < len; i++) {
        dst[i] ^= tbl[src[i]];
    }
}

__attribute__((target("ssse3")))
static void xor_buf_ssse3(uint8_t * restrict dst, const uint8_t * restrict src, int len) {
    int i = 0;
    for (; i + 16 <= len; i += 16) {
        __m128i d = _mm_loadu_si128((const __m128i *)(dst + i));
        __m128i s = _mm_loadu_si128((const __m128i *)(src + i));
        _mm_storeu_si128((__m128i *)(dst + i), _mm_xor_si128(d, s));
    }
    for (; i < len; i++) {
        dst[i] ^= src[i];
    }
}
#endif

static inline void hn_xor_into(uint8_t *dst, const uint8_t *src, int len) {
#if HN_CAN_SSSE3_DISPATCH
    if (g_has_ssse3 && len >= 16) {
        xor_buf_ssse3(dst, src, len);
        return;
    }
#endif
    xor_buf(dst, src, len);
}

static inline void hn_mul_add(uint8_t *dst, const uint8_t *src, int len, uint8_t coeff) {
    if (coeff == 0) return;
    if (coeff == 1) {
        hn_xor_into(dst, src, len);
        return;
    }
#if HN_CAN_SSSE3_DISPATCH
    if (g_has_ssse3 && len >= 16) {
        gf_mul_add_ssse3(dst, src, len, coeff);
        return;
    }
#endif
    const uint8_t *tbl = g_gf_mul[coeff];
    for (int i = 0; i < len; i++) {
        dst[i] ^= tbl[src[i]];
    }
}

/* Gaussian-Jordan inversion over GF(256) for square k x k matrix (k <= 16). */
static int gf_invert_matrix(const uint8_t in[HN_MAX_K][HN_MAX_K],
                            uint8_t out[HN_MAX_K][HN_MAX_K], int k) {
    uint8_t aug[HN_MAX_K][HN_MAX_K * 2];
    for (int r = 0; r < k; r++) {
        for (int c = 0; c < k; c++) {
            aug[r][c] = in[r][c];
            aug[r][k + c] = (r == c) ? 1 : 0;
        }
    }
    for (int col = 0; col < k; col++) {
        int pivot = -1;
        for (int r = col; r < k; r++) {
            if (aug[r][col] != 0) {
                pivot = r;
                break;
            }
        }
        if (pivot < 0) return -1;
        if (pivot != col) {
            for (int c = col; c < 2 * k; c++) {
                uint8_t tmp = aug[col][c];
                aug[col][c] = aug[pivot][c];
                aug[pivot][c] = tmp;
            }
        }
        uint8_t pv = aug[col][col];
        if (pv != 1) {
            uint8_t inv_pv = gf_inv_scalar(pv);
            const uint8_t *tbl = g_gf_mul[inv_pv];
            for (int c = col; c < 2 * k; c++) {
                aug[col][c] = tbl[aug[col][c]];
            }
        }
        for (int r = 0; r < k; r++) {
            if (r == col) continue;
            uint8_t factor = aug[r][col];
            if (factor != 0) {
                const uint8_t *tbl = g_gf_mul[factor];
                for (int c = col; c < 2 * k; c++) {
                    aug[r][c] ^= tbl[aug[col][c]];
                }
            }
        }
    }
    for (int r = 0; r < k; r++) {
        memcpy(out[r], &aug[r][k], (size_t)k);
    }
    return 0;
}

/* -------------------------------------------------------------------------- */
/* Exported FEC & Mask API                                                    */
/* -------------------------------------------------------------------------- */

HN_EXPORT int hn_rs_encode(const uint8_t *src_flat, int k, int m, int pkt_len,
                           uint8_t *parity_flat) {
    if (!src_flat || k < 1 || k > HN_MAX_K || m < 0 || m > HN_MAX_M || pkt_len < 0) {
        return -1;
    }
    if (m == 0 || pkt_len == 0) return 0;
    if (!parity_flat) return -1;

    hn_ensure_init();

    /* Row 0: pure XOR fast path */
    uint8_t *p0 = parity_flat;
    memcpy(p0, src_flat, (size_t)pkt_len);
    for (int s = 1; s < k; s++) {
        hn_xor_into(p0, src_flat + (size_t)s * (size_t)pkt_len, pkt_len);
    }

    /* Rows 1..m-1: column-scaled Cauchy GF(256) */
    for (int p = 1; p < m; p++) {
        uint8_t *dst = parity_flat + (size_t)p * (size_t)pkt_len;
        const uint8_t *coeffs = g_cauchy[p];
        memset(dst, 0, (size_t)pkt_len);
        for (int s = 0; s < k; s++) {
            hn_mul_add(dst, src_flat + (size_t)s * (size_t)pkt_len, pkt_len, coeffs[s]);
        }
    }
    return 0;
}

HN_EXPORT int hn_rs_decode(uint8_t *src_flat, const uint8_t *src_present,
                           const uint8_t *par_flat, const uint8_t *par_present,
                           int k, int m, int pkt_len) {
    if (!src_flat || !src_present || k < 1 || k > HN_MAX_K ||
        m < 0 || m > HN_MAX_M || pkt_len < 0) {
        return -1;
    }

    hn_ensure_init();

    int missing[HN_MAX_K];
    int num_miss = 0;
    for (int s = 0; s < k; s++) {
        if (!src_present[s]) {
            missing[num_miss++] = s;
        }
    }
    if (num_miss == 0) return 0;
    if (m == 0 || !par_flat || !par_present) return -1;

    int chosen_p[HN_MAX_M];
    int num_par = 0;
    for (int p = 0; p < m && num_par < num_miss; p++) {
        if (par_present[p]) {
            chosen_p[num_par++] = p;
        }
    }
    if (num_par < num_miss) return -1;

    if (pkt_len == 0) return num_miss;

    /* Single-erasure XOR fast path when parity row 0 is present */
    if (num_miss == 1 && par_present[0]) {
        int miss_idx = missing[0];
        uint8_t *dst = src_flat + (size_t)miss_idx * (size_t)pkt_len;
        memcpy(dst, par_flat, (size_t)pkt_len);
        for (int s = 0; s < k; s++) {
            if (src_present[s]) {
                hn_xor_into(dst, src_flat + (size_t)s * (size_t)pkt_len, pkt_len);
            }
        }
        return 1;
    }

    /* General Cauchy RS erasure recovery */
    if (k <= 0 || k > 16 || pkt_len <= 0 || pkt_len > 65536) return -1;
    if (num_miss <= 0 || num_miss > HN_MAX_K) return -1;
    size_t rhs_bytes = (size_t)num_miss * (size_t)pkt_len;
    if (rhs_bytes == 0 || rhs_bytes > (size_t)HN_MAX_K * 65536U) return -1;
    uint8_t stack_rhs[32768];
    uint8_t *rhs = (rhs_bytes <= sizeof(stack_rhs)) ? stack_rhs : (uint8_t *)malloc(rhs_bytes);
    if (!rhs) return -1;

    uint8_t mat[HN_MAX_K][HN_MAX_K];
    uint8_t inv[HN_MAX_K][HN_MAX_K];

    for (int r = 0; r < num_miss; r++) {
        int p_idx = chosen_p[r];
        const uint8_t *coeffs = g_cauchy[p_idx];
        uint8_t *rhs_row = rhs + (size_t)r * (size_t)pkt_len;
        memcpy(rhs_row, par_flat + (size_t)p_idx * (size_t)pkt_len, (size_t)pkt_len);
        for (int s = 0; s < k; s++) {
            if (src_present[s]) {
                hn_mul_add(rhs_row, src_flat + (size_t)s * (size_t)pkt_len,
                           pkt_len, coeffs[s]);
            }
        }
        for (int c = 0; c < num_miss; c++) {
            mat[r][c] = coeffs[missing[c]];
        }
    }

    if (gf_invert_matrix(mat, inv, num_miss) != 0) {
        if (rhs != stack_rhs) free(rhs);
        return -1;
    }

    for (int r = 0; r < num_miss; r++) {
        uint8_t *dst = src_flat + (size_t)missing[r] * (size_t)pkt_len;
        memset(dst, 0, (size_t)pkt_len);
        for (int c = 0; c < num_miss; c++) {
            hn_mul_add(dst, rhs + (size_t)c * (size_t)pkt_len, pkt_len, inv[r][c]);
        }
    }

    if (rhs != stack_rhs) free(rhs);
    return num_miss;
}

HN_EXPORT void hn_xor_mask_48(uint8_t *buf, int len, const uint8_t *keystream) {
    if (!buf || !keystream || len <= 0) return;
    int n = (len < 48) ? len : 48;
    int i = 0;
    for (; i + 8 <= n; i += 8) {
        uint64_t a, b;
        memcpy(&a, buf + i, 8);
        memcpy(&b, keystream + i, 8);
        a ^= b;
        memcpy(buf + i, &a, 8);
    }
    for (; i < n; i++) {
        buf[i] ^= keystream[i];
    }
}

/* -------------------------------------------------------------------------- */
/* Native Microsecond GCRA Pacer                                              */
/* -------------------------------------------------------------------------- */

#if defined(_WIN32)
static atomic_int g_win_timer_refs = 0;
static atomic_int_fast64_t g_qpc_freq = 0;

static void hn_timer_acquire(void) {
    if (atomic_fetch_add_explicit(&g_win_timer_refs, 1, memory_order_acq_rel) == 0) {
        timeBeginPeriod(1);
    }
}

static void hn_timer_release(void) {
    if (atomic_fetch_sub_explicit(&g_win_timer_refs, 1, memory_order_acq_rel) == 1) {
        timeEndPeriod(1);
    }
}

static inline int64_t hn_now_ns(void) {
    int64_t freq = atomic_load_explicit(&g_qpc_freq, memory_order_relaxed);
    if (freq == 0) {
        LARGE_INTEGER f;
        QueryPerformanceFrequency(&f);
        freq = (int64_t)f.QuadPart;
        atomic_store_explicit(&g_qpc_freq, freq, memory_order_relaxed);
    }
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    /* Avoid 64-bit overflow for long uptimes */
    int64_t sec = (int64_t)(c.QuadPart / freq);
    int64_t rem = (int64_t)(c.QuadPart % freq);
    return sec * 1000000000LL + (rem * 1000000000LL) / freq;
}

static void hn_sleep_until_ns(int64_t target_ns) {
    /* Coarse sleep while > 1.5 ms away, spin tail for last <= 300 us (or <1.5 ms) */
    for (;;) {
        int64_t now = hn_now_ns();
        int64_t rem = target_ns - now;
        if (rem <= 0) break;
        if (rem > 1500000LL) {
            DWORD ms = (DWORD)((rem - 1000000LL) / 1000000LL);
            if (ms < 1) ms = 1;
            Sleep(ms);
        } else if (rem > 300000LL) {
            SwitchToThread();
        } else {
            hn_cpu_relax();
        }
    }
}
#else
static void hn_timer_acquire(void) {}
static void hn_timer_release(void) {}

static inline int64_t hn_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

static void hn_sleep_until_ns(int64_t target_ns) {
    int64_t sleep_target = target_ns - 250000LL; /* leave <= 250 us spin tail */
    int64_t now = hn_now_ns();
    if (sleep_target > now) {
        struct timespec ts;
        ts.tv_sec = (time_t)(sleep_target / 1000000000LL);
        ts.tv_nsec = (long)(sleep_target % 1000000000LL);
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
    }
    while (hn_now_ns() < target_ns) {
        hn_cpu_relax();
    }
}
#endif

typedef struct hn_pacer {
    double rate_mbps;
    int burst_pkts;
    int ref_bytes;
    int64_t burst_offset_ns;
    int64_t tat_ns;
} hn_pacer_t;

static void hn_pacer_recalc(hn_pacer_t *p) {
    if (p->rate_mbps < 0.01) p->rate_mbps = 0.01;
    if (p->burst_pkts < 1) p->burst_pkts = 1;
    if (p->ref_bytes < 64) p->ref_bytes = 64;
    double ref_emission_ns = ((double)p->ref_bytes * 8.0 * 1000.0) / p->rate_mbps;
    p->burst_offset_ns = (int64_t)(ref_emission_ns * (double)p->burst_pkts);
}

HN_EXPORT void *hn_pacer_create(double rate_mbps, int burst_pkts, int ref_bytes) {
    hn_pacer_t *p = (hn_pacer_t *)calloc(1, sizeof(hn_pacer_t));
    if (!p) return NULL;
    hn_timer_acquire();
    p->rate_mbps = (rate_mbps < 0.01) ? 0.01 : rate_mbps;
    p->burst_pkts = (burst_pkts < 1) ? 1 : burst_pkts;
    p->ref_bytes = (ref_bytes < 64) ? 64 : ref_bytes;
    hn_pacer_recalc(p);
    p->tat_ns = hn_now_ns();
    return p;
}

HN_EXPORT void hn_pacer_set_rate(void *h, double rate_mbps) {
    if (!h) return;
    hn_pacer_t *p = (hn_pacer_t *)h;
    p->rate_mbps = (rate_mbps < 0.01) ? 0.01 : rate_mbps;
    hn_pacer_recalc(p);
    int64_t now = hn_now_ns();
    int64_t ref_em = (int64_t)(((double)p->ref_bytes * 8.0 * 1000.0) / p->rate_mbps);
    int64_t max_tat = now + p->burst_offset_ns + ref_em;
    if (p->tat_ns > max_tat) {
        p->tat_ns = max_tat;
    }
}

HN_EXPORT double hn_pacer_reserve(void *h, int pkt_bytes) {
    if (!h || pkt_bytes <= 0) return 0.0;
    hn_pacer_t *p = (hn_pacer_t *)h;
    int64_t now = hn_now_ns();
    int64_t emission_ns = (int64_t)(((double)pkt_bytes * 8.0 * 1000.0) / p->rate_mbps + 0.5);
    int64_t base = (p->tat_ns > now) ? p->tat_ns : now;
    int64_t new_tat = base + emission_ns;
    int64_t allow_at = new_tat - p->burst_offset_ns;
    int64_t wait_ns = allow_at - now;
    p->tat_ns = new_tat;
    return (wait_ns > 0) ? ((double)wait_ns * 1e-9) : 0.0;
}

HN_EXPORT double hn_pacer_pace(void *h, int pkt_bytes) {
    if (!h || pkt_bytes <= 0) return 0.0;
    hn_pacer_t *p = (hn_pacer_t *)h;
    int64_t now = hn_now_ns();
    int64_t emission_ns = (int64_t)(((double)pkt_bytes * 8.0 * 1000.0) / p->rate_mbps + 0.5);
    int64_t base = (p->tat_ns > now) ? p->tat_ns : now;
    int64_t new_tat = base + emission_ns;
    int64_t allow_at = new_tat - p->burst_offset_ns;
    int64_t wait_ns = allow_at - now;
    p->tat_ns = new_tat;
    if (wait_ns > 0) {
        hn_sleep_until_ns(allow_at);
        return (double)wait_ns * 1e-9;
    }
    return 0.0;
}

HN_EXPORT void hn_pacer_destroy(void *h) {
    if (!h) return;
    free(h);
    hn_timer_release();
}
