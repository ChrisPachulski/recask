// Darwin arm64 exposes FPSR followed by FPCR. Intel fenv_t contains x87 and SSE fields.
#pragma once
#include <fenv.h>

struct GDArmEnv { uint64_t status, control; };
static_assert(sizeof(GDArmEnv) == 16 && sizeof(fexcept_t) == 2);
static constexpr GDArmEnv gd_default_env = {0, 0};
static constexpr GDArmEnv gd_flush_env = {0, 1u << 24};
static constexpr unsigned gd_modes[] = {FE_TONEAREST, FE_UPWARD, FE_DOWNWARD, FE_TOWARDZERO};

static inline int gd_host_flags(int f) {
  if (f & ~0x9f) die("invalid arm64 floating exception mask", f);
  return (f & 1) | ((f & 0x1e) << 1) | ((f & 0x80) >> 6);
}
static inline int gd_arm_flags(int f) {
  return (f & 1) | ((f & 0x3c) >> 1) | ((f & 2) << 6);
}
static inline int gd_arm_round(unsigned mode) {
  for (int i=0; i<4; ++i) if (gd_modes[i] == mode) return i << 22;
  die("unknown Intel rounding mode", mode);
}
static inline uint64_t gd_control(const fenv_t& env) {
  unsigned mx = env.__mxcsr;
  if ((mx & 0x1f80u) != 0x1f80u || (env.__control & 0x3f) != 0x3f)
    die("unmasked Intel floating exceptions", mx);
  if ((mx & 0x8040u) && (mx & 0x8040u) != 0x8040u) die("inconsistent Intel denormal mode", mx);
  if ((env.__control & 0xc00) != ((mx >> 3) & 0xc00)) die("inconsistent Intel rounding modes", mx);
  return gd_arm_round(env.__control & 0xc00) | ((mx & 0x8000u) ? (1u << 24) : 0);
}
static inline void gd_set_control(fenv_t& env, uint64_t value) {
  if (value & ~0x1c00000ULL) die("unsupported arm64 FPCR bits", value);
  unsigned mode = gd_modes[(value >> 22) & 3];
  env.__control = (env.__control & ~0xc00u) | mode;
  env.__mxcsr = (env.__mxcsr & ~0xe040u) | (mode << 3) | ((value & (1u << 24)) ? 0x8040u : 0);
}
extern "C" uint64_t gd_fpcr_read() {
  fenv_t env;
  if (fegetenv(&env)) die("cannot read floating environment", 0);
  return gd_control(env);
}
extern "C" void gd_fpcr_write(uint64_t value) {
  fenv_t env;
  if (fegetenv(&env)) die("cannot read floating environment", 0);
  gd_control(env);
  gd_set_control(env, value);
  if (fesetenv(&env)) die("cannot set floating environment", value);
}
static int gd_fegetround() { return gd_arm_round(fegetround()); }
static int gd_fesetround(int mode) {
  return (mode & ~0xc00000) ? 1 : fesetround(gd_modes[mode >> 22]);
}
static int gd_feclearexcept(int f) { return feclearexcept(gd_host_flags(f)); }
static int gd_feraiseexcept(int f) { return feraiseexcept(gd_host_flags(f)); }
static int gd_fetestexcept(int f) { return gd_arm_flags(fetestexcept(gd_host_flags(f))); }
static int gd_fegetexceptflag(fexcept_t* dst, int f) {
  fexcept_t flags = 0;
  int rc = fegetexceptflag(&flags, gd_host_flags(f));
  if (!rc) *dst = gd_arm_flags(flags);
  return rc;
}
static int gd_fesetexceptflag(const fexcept_t* src, int f) {
  fexcept_t flags = gd_host_flags(*src & f);
  return fesetexceptflag(&flags, gd_host_flags(f));
}
static int gd_save_env(GDArmEnv* dst, bool hold) {
  fenv_t env;
  int rc = hold ? feholdexcept(&env) : fegetenv(&env);
  if (!rc) *dst = {static_cast<uint64_t>(gd_arm_flags(env.__status | env.__mxcsr)), gd_control(env)};
  return rc;
}
static int gd_restore_env(const GDArmEnv* src, bool update) {
  if ((const void*)src == FE_DFL_ENV) src = &gd_default_env;
  if (src->status & ~0x9fULL) die("unsupported arm64 FPSR bits", src->status);
  fenv_t env = *FE_DFL_ENV;
  gd_set_control(env, src->control);
  unsigned flags = gd_host_flags((int)src->status);
  env.__status = (env.__status & ~0x3fu) | flags;
  env.__mxcsr = (env.__mxcsr & ~0x3fu) | flags;
  return update ? feupdateenv(&env) : fesetenv(&env);
}
static int gd_fegetenv(GDArmEnv* dst) { return gd_save_env(dst, false); }
static int gd_feholdexcept(GDArmEnv* dst) { return gd_save_env(dst, true); }
static int gd_fesetenv(const GDArmEnv* src) { return gd_restore_env(src, false); }
static int gd_feupdateenv(const GDArmEnv* src) { return gd_restore_env(src, true); }
