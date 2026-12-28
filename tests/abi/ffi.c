/* libffi as ctypes uses it: calls into the program's own functions, imports and dlsym results with every argument class in
   registers and on the stack, struct and complex results, variadic calls, and closures called by native code and by the
   program. With an argument: a call that must stop loudly in the translation. */
#include <complex.h>
#include <dlfcn.h>
#include <ffi/ffi.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { double x, y; } P2;
typedef struct { float a, b, c, d; } F4;
typedef struct { int8_t a; int32_t b; } S8;
typedef struct { int64_t a, b, c; } B24;
typedef struct { float f; int32_t i; double d; } M16;
typedef struct { P2 p; double z; } P3;
#define T(...) (ffi_type*[]){__VA_ARGS__}
#define A(...) (void*[]){__VA_ARGS__}

static ffi_type* st(ffi_type** e) { ffi_type* t = calloc(1, sizeof *t); t->type = FFI_TYPE_STRUCT; t->elements = e; return t; }
static ffi_cif cif_of(unsigned n, ffi_type* r, ffi_type** t) {
    ffi_cif c; int s = ffi_prep_cif(&c, FFI_DEFAULT_ABI, n, r, t);
    if (s) { printf("prep_cif %d\n", s); exit(1); }
    return c;
}
static long many(int8_t a, uint8_t b, int16_t c, uint16_t d, int32_t e, uint32_t f, int64_t g, uint64_t h, int8_t i, int16_t j, int32_t k, int64_t l, uint8_t m) {
    printf("many %d %u %d %u %d %u %lld %llu | %d %d %d %lld %u\n", a, b, c, d, e, f, (long long)g, (unsigned long long)h, i, j, k, (long long)l, m);
    return a + b + c + d + e + (long)f + g + (long)h + i + j + k + l + m;
}
static double fps(double a, float b, double c, float d, double e, float f, double g, float h, float i, double j, float k) {
    printf("fps %g %g %g %g %g %g %g %g | %g %g %g\n", a, b, c, d, e, f, g, h, i, j, k);
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8 + i * 9 + j * 10 + k * 11;
}
static P2 swap2(P2 p, F4 f, S8 s, B24 b, M16 m, P3 q) {
    printf("agg %g %g | %g %g %g %g | %d %d | %lld %lld %lld | %g %d %g | %g %g %g\n", p.x, p.y, f.a, f.b, f.c, f.d, s.a, s.b,
           (long long)b.a, (long long)b.b, (long long)b.c, m.f, m.i, m.d, q.p.x, q.p.y, q.z);
    b.a = 0;                                                  /* the callee owns its copy */
    return (P2){p.y + f.d, p.x + (double)b.c};
}
static B24 big(int64_t a) { return (B24){a, a * a, -a}; }
static F4 f4(float a) { return (F4){a, a * 2, a * 3, a * 4}; }
static M16 m16(float a) { return (M16){a, (int)a * 2, a / 2}; }
static P3 p3(double a) { return (P3){{a, a + 1}, a + 2}; }
static S8 s8(int a) { return (S8){(int8_t)a, a * 1000}; }
static int8_t neg8(int8_t a) { return (int8_t)-a; }
static uint16_t u16(uint16_t a) { return (uint16_t)~a; }
static float half(float a) { return a / 2; }
static int sum(int n, ...) { va_list v; va_start(v, n); double d = 0; for (int i = 0; i < n; i++) d += i % 2 ? va_arg(v, double) : va_arg(v, int); va_end(v); return (int)(d * 100); }
static void* same(void* p) { return p; }

static int ncmp;
static void cmp_clo(ffi_cif* c, void* ret, void** a, void* ud) {
    (void)c; const int *x = **(const int***)&a[0], *y = **(const int***)&a[1];
    ncmp++; *(ffi_arg*)ret = (ffi_arg)(ffi_sarg)((*x > *y) - (*x < *y)) * (ffi_arg)*(long*)ud;
}
static void mix_clo(ffi_cif* c, void* ret, void** a, void* ud) {
    printf("closure %u args ud %s: %d %g %g/%g %lld %d %g\n", c->nargs, (char*)ud, *(int8_t*)a[0], *(float*)a[1], ((P2*)a[2])->x, ((P2*)a[2])->y,
           (long long)((B24*)a[3])->b, ((S8*)a[4])->b, *(double*)a[5]);
    *(B24*)ret = (B24){*(int8_t*)a[0], ((B24*)a[3])->c, (int64_t)*(double*)a[5]};
}
static void p2_clo(ffi_cif* c, void* ret, void** a, void* ud) { (void)c; (void)ud; P2 p = *(P2*)a[0]; *(P2*)ret = (P2){p.y, -p.x}; }
static void long_clo(ffi_cif* c, void* ret, void** a, void* ud) {
    (void)ud; long s = 0; for (unsigned i = 0; i < c->nargs; i++) s = s * 3 + *(int*)a[i];
    *(ffi_sarg*)ret = s;
}

int main(int argc, char** argv) {
    ffi_type *i8 = &ffi_type_sint8, *u8 = &ffi_type_uint8, *i16 = &ffi_type_sint16, *U16 = &ffi_type_uint16, *i32 = &ffi_type_sint32,
             *u32 = &ffi_type_uint32, *i64 = &ffi_type_sint64, *u64 = &ffi_type_uint64, *f = &ffi_type_float, *d = &ffi_type_double, *p = &ffi_type_pointer;
    ffi_type *tp2 = st(T(d, d, NULL)), *tf4 = st(T(f, f, f, f, NULL)), *ts8 = st(T(i8, i32, NULL)), *tb = st(T(i64, i64, i64, NULL)),
             *tm = st(T(f, i32, d, NULL)), *tp3 = st(T(tp2, d, NULL));
    if (argc > 1 && !strcmp(argv[1], "ldbl")) {
        char name[] = "xinl"; name[0] = 's';
        void* fn = dlsym(RTLD_DEFAULT, name); double x = 1, r = 0;
        ffi_cif c = cif_of(1, d, T(d)); ffi_call(&c, FFI_FN(fn), &r, A(&x)); printf("sinl %g\n", r); return 0;
    }
    if (argc > 1) {                                           /* the program's own code as an untyped pointer to native code */
        char name[] = "xt_quick_exit"; name[0] = 'a';
        void *fn = dlsym(RTLD_DEFAULT, name), *q = (void*)same; int r = 0;
        ffi_cif c = cif_of(1, i32, T(p)); ffi_call(&c, FFI_FN(fn), &r, A(&q)); printf("%s %d\n", name, r); return 0;
    }
    int8_t a = -5, i = -9; uint8_t b = 250, m = 201; int16_t c = -300, j = 31000; uint16_t D = 65000; int32_t e = -70000, k = 1 << 30;
    uint32_t F = 4000000000u; int64_t g = -(1LL << 40), l = 1LL << 50; uint64_t h = 1ULL << 63; long rl = 0;
    ffi_cif cm = cif_of(13, &ffi_type_sint64, T(i8, u8, i16, U16, i32, u32, i64, u64, i8, i16, i32, i64, u8));
    ffi_call(&cm, FFI_FN(many), &rl, A(&a, &b, &c, &D, &e, &F, &g, &h, &i, &j, &k, &l, &m)); printf("= %ld\n", rl);
    double x[6] = {1.5, 2.5, 3.5, 4.5, 5.5}, rd = 0; float y[6] = {.25f, .5f, .75f, 1.25f, 1.75f, 2.25f};
    ffi_cif cf = cif_of(11, d, T(d, f, d, f, d, f, d, f, f, d, f));
    ffi_call(&cf, FFI_FN(fps), &rd, A(&x[0], &y[0], &x[1], &y[1], &x[2], &y[2], &x[3], &y[3], &y[4], &x[4], &y[5])); printf("= %g\n", rd);
    P2 P = {1, 2}, rp = {0, 0}; F4 Q = {3, 4, 5, 6}; S8 s = {-7, 8}; B24 B = {9, 10, 11}; M16 M = {12, 13, 14}; P3 R = {{15, 16}, 17};
    ffi_cif ca = cif_of(6, tp2, T(tp2, tf4, ts8, tb, tm, tp3));
    ffi_call(&ca, FFI_FN(swap2), &rp, A(&P, &Q, &s, &B, &M, &R)); printf("= %g %g, size %zu align %d\n", rp.x, rp.y, tm->size, tm->alignment);
    B24 rb; F4 rf; M16 rm; P3 r3; S8 rs; ffi_cif t1 = cif_of(1, tb, T(i64)), t2 = cif_of(1, tf4, T(f)), t3 = cif_of(1, tm, T(f)), t4 = cif_of(1, tp3, T(d)), t5 = cif_of(1, ts8, T(i32));
    ffi_call(&t1, FFI_FN(big), &rb, A(&B.b)); ffi_call(&t2, FFI_FN(f4), &rf, A(&y[2])); ffi_call(&t3, FFI_FN(m16), &rm, A(&Q.a)); ffi_call(&t4, FFI_FN(p3), &r3, A(&x[1])); ffi_call(&t5, FFI_FN(s8), &rs, A(&s.b));
    printf("results %lld %lld %lld | %g %g %g %g | %g %d %g | %g %g %g | %d %d\n", (long long)rb.a, (long long)rb.b, (long long)rb.c, rf.a, rf.b, rf.c, rf.d, rm.f, rm.i, rm.d, r3.p.x, r3.p.y, r3.z, rs.a, rs.b);
    ffi_arg w[3] = {~0ul, ~0ul, 0}; float rh = 0; ffi_cif n1 = cif_of(1, i8, T(i8)), n2 = cif_of(1, U16, T(U16)), n3 = cif_of(1, f, T(f));
    ffi_call(&n1, FFI_FN(neg8), &w[0], A(&s.a)); ffi_call(&n2, FFI_FN(u16), &w[1], A(&D)); ffi_call(&n3, FFI_FN(half), &rh, A(&y[5]));
    printf("small results %ld %lu %g\n", (long)w[0], (unsigned long)w[1], rh);
    /* imports, by address and by a name found at run time */
    const char *text = "seven77", *fmt = "%s %d %.2f %s\n"; ffi_arg n = 0; ffi_cif cs = cif_of(1, u64, T(p));
    ffi_call(&cs, FFI_FN(strlen), &n, A(&text)); printf("strlen %lu\n", (unsigned long)n);
    char dyn[] = "xtrspn"; dyn[0] = 's'; const char* set = "vens"; ffi_cif c2 = cif_of(2, u64, T(p, p));
    ffi_call(&c2, FFI_FN(dlsym(RTLD_DEFAULT, dyn)), &n, A(&text, &set)); printf("strspn by name %lu\n", (unsigned long)n);
    ffi_cif cv; int count = 4, three = 3; double pi = 3.14159; printf("var %d\n", ffi_prep_cif_var(&cv, FFI_DEFAULT_ABI, 1, 5, i32, T(i32, i32, d, i32, d)));
    ffi_call(&cv, FFI_FN(sum), &n, A(&count, &three, &pi, &e, &x[1])); printf("sum %d\n", (int)n);
    char out[64]; char* o = out; size_t z = sizeof out;
    ffi_prep_cif_var(&cv, FFI_DEFAULT_ABI, 3, 7, i32, T(p, u64, p, p, i32, d, p));
    ffi_call(&cv, FFI_FN(snprintf), &n, A(&o, &z, &fmt, &text, &e, &pi, &set)); printf("snprintf %d %s", (int)n, out);
    void* sn = dlsym(RTLD_DEFAULT, "snprintf"); out[0] = 0; ffi_call(&cv, FFI_FN(sn), &n, A(&o, &z, &fmt, &text, &e, &pi, &set)); printf("by dlsym %d %s", (int)n, out);
    printf("bad abi %d\n", ffi_prep_cif(&cv, (ffi_abi)77, 0, i32, NULL));
    /* closures */
    void* code; long dir = -1; int v[7] = {4, 1, 7, 3, 9, 2, 8}; ffi_cif cc = cif_of(2, i32, T(p, p)), cq = cif_of(4, &ffi_type_void, T(p, u64, u64, p));
    ffi_closure* cl = ffi_closure_alloc(sizeof(ffi_closure), &code); printf("prep closure %d\n", ffi_prep_closure_loc(cl, &cc, cmp_clo, &dir, code));
    qsort(v, 7, sizeof(int), (int (*)(const void*, const void*))code); printf("qsort closure %d %d %d %d %d %d %d calls %d\n", v[0], v[1], v[2], v[3], v[4], v[5], v[6], ncmp > 5);
    dir = 1; void* pv = v; size_t seven = 7, four = 4; ffi_call(&cq, FFI_FN(qsort), NULL, A(&pv, &seven, &four, &code)); printf("qsort through ffi %d %d %d\n", v[0], v[1], v[6]);
    printf("own call %d\n", ((int (*)(const int*, const int*))code)(&v[6], &v[0])); ffi_closure_free(cl);
    ffi_cif cx = cif_of(6, tb, T(i8, f, tp2, tb, ts8, d)); cl = ffi_closure_alloc(sizeof(ffi_closure), &code); ffi_prep_closure_loc(cl, &cx, mix_clo, "hello", code);
    rb = ((B24 (*)(int8_t, float, P2, B24, S8, double))code)(-3, 1.5f, P, B, s, 42.5); printf("own mixed %lld %lld %lld\n", (long long)rb.a, (long long)rb.b, (long long)rb.c);
    memset(&rb, 0, sizeof rb); ffi_call(&cx, FFI_FN(code), &rb, A(&a, &y[0], &P, &B, &s, &pi)); printf("ffi mixed %lld %lld %lld\n", (long long)rb.a, (long long)rb.b, (long long)rb.c); ffi_closure_free(cl);
    ffi_cif cp = cif_of(1, tp2, T(tp2)); cl = ffi_closure_alloc(sizeof(ffi_closure), &code); ffi_prep_closure_loc(cl, &cp, p2_clo, NULL, code);
    rp = ((P2 (*)(P2))code)(P); printf("own hfa %g %g\n", rp.x, rp.y); ffi_closure_free(cl);
    ffi_type* ints[12]; for (int q = 0; q < 12; q++) ints[q] = i32;
    ffi_cif cl12 = cif_of(12, i64, ints); cl = ffi_closure_alloc(sizeof(ffi_closure), &code); ffi_prep_closure_loc(cl, &cl12, long_clo, NULL, code);
    printf("stack ints %ld\n", ((long (*)(int, int, int, int, int, int, int, int, int, int, int, int))code)(1, -2, 3, -4, 5, -6, 7, -8, 9, -10, 11, -12));
    void *back = NULL, *hello = (void*)"hello"; ffi_cif cr = cif_of(1, p, T(p)); ffi_call(&cr, FFI_FN(same), &back, A(&hello)); printf("pointer %s\n", (char*)back);
    return 0;
}
