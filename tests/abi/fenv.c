/* Compare the API contract and the guest-visible layout with each SDK's definitions. */
#include <dlfcn.h>
#include <fenv.h>
#include <stdint.h>
#include <stdio.h>
#include <math.h>
#include <pthread.h>

static void* round_in_worker(void* ignored) {
    if (fesetround(FE_DOWNWARD) || fegetround() != FE_DOWNWARD) return (void*)1;
    return NULL;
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
