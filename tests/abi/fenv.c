/* Compare the API contract and the guest-visible layout with each SDK's definitions. */
#include <dlfcn.h>
#include <fenv.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <math.h>
#include <pthread.h>

static void* round_in_worker(void* ignored) {
    if (fesetround(FE_DOWNWARD) || fegetround() != FE_DOWNWARD) return (void*)1;
    return NULL;
}

#ifdef __arm64__
static int32_t cvtns_ws(float v) {
    int32_t r;
    __asm__ volatile("fcvtns %w0, %s1" : "=r"(r) : "w"(v));
    return r;
}
static int64_t cvtns_xs(float v) {
    int64_t r;
    __asm__ volatile("fcvtns %x0, %s1" : "=r"(r) : "w"(v));
    return r;
}
static int32_t cvtns_wd(double v) {
    int32_t r;
    __asm__ volatile("fcvtns %w0, %d1" : "=r"(r) : "w"(v));
    return r;
}
static int64_t cvtns_xd(double v) {
    int64_t r;
    __asm__ volatile("fcvtns %x0, %d1" : "=r"(r) : "w"(v));
    return r;
}
static int32_t cvtns_ss(float v) {
    int32_t r;
    float tmp;
    __asm__ volatile("fcvtns %s1, %s2\n\tfmov %w0, %s1" : "=r"(r), "=&w"(tmp) : "w"(v));
    return r;
}
static int64_t cvtns_dd(double v) {
    int64_t r;
    double tmp;
    __asm__ volatile("fcvtns %d1, %d2\n\tfmov %x0, %d1" : "=r"(r), "=&w"(tmp) : "w"(v));
    return r;
}
static uint32_t cvtnu_ws(float v) {
    uint32_t r;
    __asm__ volatile("fcvtnu %w0, %s1" : "=r"(r) : "w"(v));
    return r;
}
static uint64_t cvtnu_xs(float v) {
    uint64_t r;
    __asm__ volatile("fcvtnu %x0, %s1" : "=r"(r) : "w"(v));
    return r;
}
static uint32_t cvtnu_wd(double v) {
    uint32_t r;
    __asm__ volatile("fcvtnu %w0, %d1" : "=r"(r) : "w"(v));
    return r;
}
static uint64_t cvtnu_xd(double v) {
    uint64_t r;
    __asm__ volatile("fcvtnu %x0, %d1" : "=r"(r) : "w"(v));
    return r;
}
static uint32_t cvtnu_ss(float v) {
    uint32_t r;
    float tmp;
    __asm__ volatile("fcvtnu %s1, %s2\n\tfmov %w0, %s1" : "=r"(r), "=&w"(tmp) : "w"(v));
    return r;
}
static uint64_t cvtnu_dd(double v) {
    uint64_t r;
    double tmp;
    __asm__ volatile("fcvtnu %d1, %d2\n\tfmov %x0, %d1" : "=r"(r), "=&w"(tmp) : "w"(v));
    return r;
}
#else
/* Independent exact IEEE-754 binary64 bit-level ties-to-even conversion (no libm rounding ops). */
static int64_t ref_cvtns(double v, int bits) {
    uint64_t u;
    memcpy(&u, &v, sizeof u);
    int neg = (int)(u >> 63);
    int exp = (int)((u >> 52) & 0x7ffu);
    uint64_t frac = u & 0xfffffffffffffull;
    int64_t hi = bits == 64 ? INT64_MAX : INT32_MAX;
    int64_t lo = bits == 64 ? INT64_MIN : INT32_MIN;
    if (exp == 0x7ff) return frac ? 0 : (neg ? lo : hi);
    int e = exp - 1023;
    if (exp == 0 || e < -1) return 0;
    if (e >= bits - 1) {
        if (neg && e == bits - 1 && frac == 0) return lo;
        return neg ? lo : hi;
    }
    uint64_t sig = (1ULL << 52) | frac, mag;
    if (e >= 52) {
        mag = sig << (e - 52);
    } else {
        int sh = 52 - e;
        mag = sh == 53 ? 0 : (sig >> sh);
        uint64_t rem = sh == 53 ? sig : (sig & ((1ULL << sh) - 1));
        uint64_t half = 1ULL << (sh - 1);
        if (rem > half || (rem == half && (mag & 1))) ++mag;
    }
    uint64_t lim = 1ULL << (bits - 1);
    if (neg) return mag >= lim ? lo : -(int64_t)mag;
    return mag >= lim ? hi : (int64_t)mag;
}
static uint64_t ref_cvtnu(double v, int bits) {
    uint64_t u;
    memcpy(&u, &v, sizeof u);
    int neg = (int)(u >> 63);
    int exp = (int)((u >> 52) & 0x7ffu);
    uint64_t frac = u & 0xfffffffffffffull;
    uint64_t hi = bits == 64 ? UINT64_MAX : UINT32_MAX;
    if (exp == 0x7ff) return frac ? 0 : (neg ? 0 : hi);
    int e = exp - 1023;
    if (neg || exp == 0 || e < -1) return 0;
    if (e >= bits) return hi;
    uint64_t sig = (1ULL << 52) | frac, mag;
    if (e >= 52) {
        mag = sig << (e - 52);
    } else {
        int sh = 52 - e;
        mag = sh == 53 ? 0 : (sig >> sh);
        uint64_t rem = sh == 53 ? sig : (sig & ((1ULL << sh) - 1));
        uint64_t half = 1ULL << (sh - 1);
        if (rem > half || (rem == half && (mag & 1))) ++mag;
    }
    if (bits < 64 && mag >= (1ULL << bits)) return hi;
    return mag;
}
static int32_t cvtns_ws(float v) { return (int32_t)ref_cvtns((double)v, 32); }
static int64_t cvtns_xs(float v) { return ref_cvtns((double)v, 64); }
static int32_t cvtns_wd(double v) { return (int32_t)ref_cvtns(v, 32); }
static int64_t cvtns_xd(double v) { return ref_cvtns(v, 64); }
static int32_t cvtns_ss(float v) { return (int32_t)ref_cvtns((double)v, 32); }
static int64_t cvtns_dd(double v) { return ref_cvtns(v, 64); }
static uint32_t cvtnu_ws(float v) { return (uint32_t)ref_cvtnu((double)v, 32); }
static uint64_t cvtnu_xs(float v) { return ref_cvtnu((double)v, 64); }
static uint32_t cvtnu_wd(double v) { return (uint32_t)ref_cvtnu(v, 32); }
static uint64_t cvtnu_xd(double v) { return ref_cvtnu(v, 64); }
static uint32_t cvtnu_ss(float v) { return (uint32_t)ref_cvtnu((double)v, 32); }
static uint64_t cvtnu_dd(double v) { return ref_cvtnu(v, 64); }
#endif

static int check_fcvtn(void) {
    static const struct { double v; int64_t s; } signed_cases[] = {
        { 0.5, 0 }, { -0.5, 0 }, { 1.5, 2 }, { -1.5, -2 },
        { 2.5, 2 }, { -2.5, -2 }, { 3.5, 4 }, { -3.5, -4 },
        { 1.25, 1 }, { 1.75, 2 }, { -1.25, -1 }, { -1.75, -2 },
        { 8388606.5, 8388606 }, { -8388606.5, -8388606 },
        { 8388607.5, 8388608 }, { -8388607.5, -8388608 },
    };
    for (unsigned i = 0; i < sizeof(signed_cases) / sizeof(signed_cases[0]); ++i) {
        volatile float vf = (float)signed_cases[i].v;
        volatile double vd = signed_cases[i].v;
        int32_t s32 = (int32_t)signed_cases[i].s;
        int64_t s64 = signed_cases[i].s;
        if (cvtns_ws(vf) != s32 || cvtns_xs(vf) != s64) return 1;
        if (cvtns_wd(vd) != s32 || cvtns_xd(vd) != s64) return 2;
        if (cvtns_ss(vf) != s32 || cvtns_dd(vd) != s64) return 3;
    }
    static const struct { double v; uint64_t u; } unsigned_cases[] = {
        { 0.5, 0 }, { 1.5, 2 }, { 2.5, 2 }, { 3.5, 4 },
        { 0.25, 0 }, { 0.75, 1 }, { 1.25, 1 }, { 1.75, 2 },
        { -0.25, 0 }, { -0.5, 0 }, { -1.75, 0 },
        { 8388606.5, 8388606 }, { 8388607.5, 8388608 },
    };
    for (unsigned i = 0; i < sizeof(unsigned_cases) / sizeof(unsigned_cases[0]); ++i) {
        volatile float vf = (float)unsigned_cases[i].v;
        volatile double vd = unsigned_cases[i].v;
        uint32_t u32 = (uint32_t)unsigned_cases[i].u;
        uint64_t u64 = unsigned_cases[i].u;
        if (cvtnu_ws(vf) != u32 || cvtnu_xs(vf) != u64) return 4;
        if (cvtnu_wd(vd) != u32 || cvtnu_xd(vd) != u64) return 5;
        if (cvtnu_ss(vf) != u32 || cvtnu_dd(vd) != u64) return 6;
    }
    /* Large double-precision integral and tie boundaries around 2^52 and 2^53. */
    static const struct { double v; int64_t s; uint64_t u; } large_double_cases[] = {
        { 4503599627370494.5, 4503599627370494LL, 4503599627370494ULL },
        { -4503599627370494.5, -4503599627370494LL, 0ULL },
        { 4503599627370495.5, 4503599627370496LL, 4503599627370496ULL },
        { -4503599627370495.5, -4503599627370496LL, 0ULL },
        { 4503599627370496.0, 4503599627370496LL, 4503599627370496ULL },
        { -4503599627370496.0, -4503599627370496LL, 0ULL },
        { 4503599627370497.0, 4503599627370497LL, 4503599627370497ULL },
        { -4503599627370497.0, -4503599627370497LL, 0ULL },
        { 9007199254740992.0, 9007199254740992LL, 9007199254740992ULL },
    };
    for (unsigned i = 0; i < sizeof(large_double_cases) / sizeof(large_double_cases[0]); ++i) {
        volatile double vd = large_double_cases[i].v;
        int64_t s64 = large_double_cases[i].s;
        uint64_t u64 = large_double_cases[i].u;
        if (cvtns_xd(vd) != s64 || cvtns_dd(vd) != s64) return 16;
        if (cvtnu_xd(vd) != u64 || cvtnu_dd(vd) != u64) return 17;
    }
    /* Immediately adjacent representable values on either side of +-0.5 (double and float). */
    static const struct { double v; int64_t s; uint64_t u; } adj_double_cases[] = {
        { 0x1.fffffffffffffp-2, 0, 0 }, { 0x1.0000000000001p-1, 1, 1 },
        { -0x1.fffffffffffffp-2, 0, 0 }, { -0x1.0000000000001p-1, -1, 0 },
    };
    for (unsigned i = 0; i < sizeof(adj_double_cases) / sizeof(adj_double_cases[0]); ++i) {
        volatile double vd = adj_double_cases[i].v;
        int32_t s32 = (int32_t)adj_double_cases[i].s;
        int64_t s64 = adj_double_cases[i].s;
        uint32_t u32 = (uint32_t)adj_double_cases[i].u;
        uint64_t u64 = adj_double_cases[i].u;
        if (cvtns_wd(vd) != s32 || cvtns_xd(vd) != s64 || cvtns_dd(vd) != s64) return 18;
        if (cvtnu_wd(vd) != u32 || cvtnu_xd(vd) != u64 || cvtnu_dd(vd) != u64) return 19;
    }
    static const struct { float v; int64_t s; uint64_t u; } adj_float_cases[] = {
        { 0x1.fffffep-2f, 0, 0 }, { 0x1.000002p-1f, 1, 1 },
        { -0x1.fffffep-2f, 0, 0 }, { -0x1.000002p-1f, -1, 0 },
    };
    for (unsigned i = 0; i < sizeof(adj_float_cases) / sizeof(adj_float_cases[0]); ++i) {
        volatile float vf = adj_float_cases[i].v;
        int32_t s32 = (int32_t)adj_float_cases[i].s;
        int64_t s64 = adj_float_cases[i].s;
        uint32_t u32 = (uint32_t)adj_float_cases[i].u;
        uint64_t u64 = adj_float_cases[i].u;
        if (cvtns_ws(vf) != s32 || cvtns_xs(vf) != s64 || cvtns_ss(vf) != s32) return 20;
        if (cvtnu_ws(vf) != u32 || cvtnu_xs(vf) != u64 || cvtnu_ss(vf) != u32) return 21;
    }
    volatile double hi_s = 2147483647.5, lo_s = -2147483648.5, hi_u = 4294967295.5;
    if (cvtns_wd(hi_s) != INT32_MAX || cvtns_xd(hi_s) != 2147483648LL || cvtns_dd(hi_s) != 2147483648LL) return 7;
    if (cvtns_wd(lo_s) != INT32_MIN || cvtns_xd(lo_s) != -2147483648LL || cvtns_dd(lo_s) != -2147483648LL) return 8;
    if (cvtnu_wd(hi_u) != UINT32_MAX || cvtnu_xd(hi_u) != 4294967296ULL || cvtnu_dd(hi_u) != 4294967296ULL) return 9;
    volatile float fnan = NAN, fpinf = INFINITY, fninf = -INFINITY;
    volatile double dnan = NAN, dpinf = INFINITY, dninf = -INFINITY;
    if (cvtns_ws(fnan) != 0 || cvtns_xs(fnan) != 0 || cvtns_wd(dnan) != 0 || cvtns_xd(dnan) != 0 ||
        cvtns_ss(fnan) != 0 || cvtns_dd(dnan) != 0) return 10;
    if (cvtnu_ws(fnan) != 0 || cvtnu_xs(fnan) != 0 || cvtnu_wd(dnan) != 0 || cvtnu_xd(dnan) != 0 ||
        cvtnu_ss(fnan) != 0 || cvtnu_dd(dnan) != 0) return 11;
    if (cvtns_ws(fpinf) != INT32_MAX || cvtns_xs(fpinf) != INT64_MAX || cvtns_wd(dpinf) != INT32_MAX ||
        cvtns_xd(dpinf) != INT64_MAX || cvtns_ss(fpinf) != INT32_MAX || cvtns_dd(dpinf) != INT64_MAX) return 12;
    if (cvtns_ws(fninf) != INT32_MIN || cvtns_xs(fninf) != INT64_MIN || cvtns_wd(dninf) != INT32_MIN ||
        cvtns_xd(dninf) != INT64_MIN || cvtns_ss(fninf) != INT32_MIN || cvtns_dd(dninf) != INT64_MIN) return 13;
    if (cvtnu_ws(fpinf) != UINT32_MAX || cvtnu_xs(fpinf) != UINT64_MAX || cvtnu_wd(dpinf) != UINT32_MAX ||
        cvtnu_xd(dpinf) != UINT64_MAX || cvtnu_ss(fpinf) != UINT32_MAX || cvtnu_dd(dpinf) != UINT64_MAX) return 14;
    if (cvtnu_ws(fninf) != 0 || cvtnu_xs(fninf) != 0 || cvtnu_wd(dninf) != 0 ||
        cvtnu_xd(dninf) != 0 || cvtnu_ss(fninf) != 0 || cvtnu_dd(dninf) != 0) return 15;
    return 0;
}

int main(int argc, char **argv) {
#ifdef __arm64__
    if (argc == 2) {
        uint64_t unsupported = 1ULL << 25;
        __asm__ volatile("msr fpcr,%0" :: "r"(unsupported));
        return 15;
    }
#endif
    int (*snapshot)(fenv_t *) = dlsym(RTLD_DEFAULT, "fegetenv");
    if (!snapshot) return 1;
    fenv_t original;
    if (snapshot(&original)) return 2;
    if (fesetround(FE_UPWARD)) return 19;
    pthread_t worker;
    void *worker_status = NULL;
    if (pthread_create(&worker, NULL, round_in_worker, NULL) ||
        pthread_join(worker, &worker_status) || worker_status || fegetround() != FE_UPWARD) return 20;
    int modes[] = { FE_TONEAREST, FE_DOWNWARD, FE_UPWARD, FE_TOWARDZERO };
    int flags[] = { FE_INVALID, FE_DIVBYZERO, FE_OVERFLOW, FE_UNDERFLOW, FE_INEXACT };
    for (unsigned i = 0; i < 4; ++i) {
        fenv_t env;
        if (fesetround(modes[i]) || fegetround() != modes[i] || snapshot(&env)) return 3;
        volatile double input = 1.25;
        if (rint(input) != (modes[i] == FE_UPWARD ? 2.0 : 1.0)) return 21;
        if (check_fcvtn()) return 22;
#ifdef __arm64__
        if ((env.__fpcr & 0xc00000) != (unsigned)modes[i]) return 4;
        uint64_t fpcr;
        __asm__ volatile("mrs %0,fpcr" : "=r"(fpcr));
        if (fpcr != env.__fpcr) return 16;
        uint64_t target = modes[(i+1)%4] | (1ULL << 24);
        __asm__ volatile("msr fpcr,%0" :: "r"(target) : "memory");
        if (fegetround() != modes[(i+1)%4]) return 17;
        __asm__ volatile("mrs %0,fpcr" : "=r"(fpcr));
        if (fpcr != target) return 18;
        if (check_fcvtn()) return 23;
#endif
        if (fesetenv(FE_DFL_ENV) || fegetround() != FE_TONEAREST) return 5;
        if (fesetenv(&env) || fegetround() != modes[i]) return 6;
    }
    for (unsigned i = 0; i < 5; ++i) {
        fenv_t held;
        fexcept_t flag;
        if (feclearexcept(FE_ALL_EXCEPT) || feraiseexcept(flags[i])) return 7;
        if (fegetexceptflag(&flag, flags[i]) || !(flag & flags[i])) return 8;
        if (feholdexcept(&held) || fetestexcept(FE_ALL_EXCEPT)) return 9;
#ifdef __arm64__
        if (!(held.__fpsr & flags[i])) return 10;
#endif
        if (fesetexceptflag(&flag, flags[i]) || !(fetestexcept(flags[i]) & flags[i])) return 11;
        if (feraiseexcept(FE_INVALID) || feupdateenv(&held)) return 12;
        if (!(fetestexcept(FE_INVALID) && fetestexcept(flags[i]))) return 13;
    }
    if (fesetenv(&original)) return 14;
    puts("fenv: four rounding modes and five exception flags match");
    return 0;
}
