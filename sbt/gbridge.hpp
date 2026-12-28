/* gdyld host runtime (C++17 without libc++). host.cpp includes it after the SDK headers, the CPU typedef and
   the GD_* constants; the generated bridge.hpp and layout.hpp follow it. Each host import gets an
   Apple-AAPCS64 -> SysV bridge derived at compile time from its real header prototype (Gen<&::name>).
   Function pointers cross in both directions: guest code handed to the host becomes a typed closure (Pool<F>) that
   re-enters translated code and maps back to the guest address when the host returns it; a host function returned
   with a known function-pointer type becomes a typed handle the guest can call (dispatch); an untyped host code
   pointer (dlsym, void(*)(void)) becomes a handle that refuses to be called. Struct and union layouts are read with
   __builtin_dump_struct at compile time (HFA/HVA classification, code-pointer fields, long double fields).
   V8 (C++ imports): non-literal classes are classified at run time, C++ references and non-trivial-for-calls values cross
   as the caller's own object, callbacks inside structs and callback outputs are converted (Fix/After from
   gen/v8_marshal.inc), guest vtables implementing host interfaces are patched to native closures (GD_VTABS) and native
   vtable slots of host objects the guest calls get typed bridges (GD_NSLOTS). A V8 build includes gen/v8_bridges.inc and
   gen/v8_marshal.inc after this file; any other build gets empty tables from gdyld. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <syslog.h>
#include <xlocale.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach-o/fat.h>
#include <mach-o/dyld.h>
#include <libkern/OSByteOrder.h>
#include <limits.h>
#include <malloc/malloc.h>
#include <mach/mach.h>
#include <fts.h>
#include <semaphore.h>
#include <CommonCrypto/CommonDigest.h>

typedef void (*gfn)(CPU*);
#if __OBJC__
using gd_id = id;                                             /* ObjC's id is its own type, not struct objc_object* */
#else
struct objc_object; using gd_id = objc_object*;               /* a plain C++ embedder (no gdyld build) */
#endif
extern "C" void dispatch(CPU* c, uint64_t a);
extern "C" int __cxa_atexit(void (*)(void *), void *, void *);
static void (*gd_die_hook)();                                 /* GDYLD_TRACE_IMPORTS: lists the imports called before a loud stop */
static bool gd_stop_trace;                                    /* GDYLD_CRASH_TRACE: a loud stop prints the host backtrace too */
[[noreturn]] static void stop70() {
  if (gd_stop_trace) { void* f[64]; fprintf(stderr, "host backtrace:\n"); fflush(stderr); backtrace_symbols_fd(f, backtrace(f, 64), 2); }
  if (gd_die_hook) gd_die_hook();
  _exit(70);
}
[[noreturn]] static void die(const char* what, uint64_t a) {
  fprintf(stderr, "FATAL: %s 0x%llx\n", what, (unsigned long long)a); fflush(stderr);
  stop70();
}
[[noreturn]] static void die_name(const char* what, const char* name) {
  fprintf(stderr, "FATAL: %s: %s\n", what, name); fflush(stderr);
  stop70();
}
#define GD_ASSERT(cond, msg) do { if (__builtin_expect(!(cond), 0)) die_name("internal invariant failed", msg); } while (0)
extern "C" void gd_die(const char* what, uint64_t a) { die(what, a); }
extern "C" void unsupported(CPU* c, uint64_t a) { (void)c; die("unsupported instruction at", a); }
#include "gvarargs.h"

/* tables emitted by gdyld.py into bridge.hpp / layout.hpp */
/* kind: EK_FN prototype bridge (addr = the host function, null when a weak import is absent), EK_DATA host data,
   EK_DYN undeclared (resolved by name at start), EK_SPECIAL hand-written bridge, EK_QUAL a name that several host
   libraries export: resolved in `lib` alone at start (two-level namespace), EK_QDATA the same for data */
struct Ent { void (*call)(CPU*, int); uint64_t data; void* hostfn; const char* name; int kind; const void* addr; const char* lib; };
enum { EK_FN, EK_DATA, EK_DYN, EK_SPECIAL, EK_QUAL, EK_QDATA };
struct Img { uint64_t lo, size, slide; const char* file; gfn (*lookup)(uint64_t); const char* path;
             uint64_t ehf, ehf_len, cu, cu_len; unsigned char digest[CC_SHA256_DIGEST_LENGTH]; };
struct HBind { uint64_t addr; int k; int64_t addend; int weak; };
struct TlvImg { uint64_t start, init, size, align; };
struct GExp { int img; const char* name; uint64_t addr; };    /* guest export, C name (no leading underscore) */
extern const Ent ENT[]; extern const int NIMP;
/* bridge.hpp GD_DLTYPED: a dlsym result's typed caller, by name */
struct DlTyped { const char* name; void (*call)(CPU*, void*); };
extern const DlTyped GD_DLTYPED[]; extern const int GD_NDLTYPED;
extern const Img IMG[]; extern const int NIMG;
extern const HBind HB[]; extern const int NHB;
extern const uint64_t INITS[]; extern const int NINIT;
extern const TlvImg TLVI[]; extern const int NTLV;
extern const uint64_t TLVD[]; extern const int TLVD_IMG[]; extern const int NTLVD;
extern const GExp GEXP[]; extern const int NGEXP;
extern const uint64_t GD_MAIN_ADDR;
extern const int ORDER[]; extern const int NORDER; extern const int INIT_IMG[];   /* image init order; image of INITS[i] */
extern const uint64_t OCI[];                                  /* per image: (address, count) of each gdyld.OBJC_SECTS list */
/* variadic / va_list methods of host classes from the SDK headers, sorted by selector: kind VK_* (gobjc.hpp), fmt and va
   are 1-based parameter indexes; cls "" for a protocol */
struct VMeth { const char* cls; const char* sel; int cmeth, kind, fmt, va; };
extern const VMeth GD_VMETH[]; extern const int GD_NVMETH;
/* guest vtables implementing host interfaces: slot -> closure maker; the image is found by content (slot chk holds the
   unslid guest address chk_target) */
struct VSlot { int slot; uint64_t (*mk)(uint64_t); const char* sig; };
struct VTab { const char* iface; uint64_t vptr; int chk; uint64_t chk_target; int n; const VSlot* s; };
extern const VTab GD_VTABS[]; extern const int GD_NVTAB;
/* native vtable slots of host classes implementing an interface whose objects reach the guest: the slot at `addr` in
   library `lib` (unslid x86-64 vmaddr) holds the function the guest calls through it; `target` is its unslid address
   (a rebase) or 0 for a bind to `sym` */
struct NSlot { const char* lib; const char* anchor; uint64_t anchor_addr, addr, target; const char* sym;
               void (*call)(CPU*, void*); const char* sig; };
extern const NSlot GD_NSLOTS[]; extern const int GD_NNSLOT;
static void** QFN;                                           /* EK_QUAL: host address resolved in its own library */

static __thread CPU* tls_cur;                                 /* innermost guest CPU of this thread (running or in a host call) */
/* A stack address the guest computed (a V8 stack limit: &local - N) handed to native code that compares it with its own
   stack pointer: the same distance below the host sp. A value farther than 1 GB from the guest sp (a constant such as
   0x8000, a host address) is not a guest-stack address and passes unchanged. */
static uint64_t stack_to_host(uint64_t a) {
  const CPU* c = tls_cur;
  const uint64_t span = 1ULL << 30;
  if (!c || a - (c->SP - span) >= 2 * span) return a;
  return (uint64_t)(uintptr_t)__builtin_frame_address(0) - (c->SP - a);
}

/* ---- non-local transfers (C++ exceptions via guest libunwind, longjmp) ----
   The guest's only non-local jump is a host exception carrying the register file to install. Every translated function
   with resume points (landing pads, setjmp return sites) runs its body under gd_eh_run; the innermost such frame whose
   entry SP lies above the target SP (for an extra entry point, which may enter a frame an earlier call allocated, also
   equal to it when the pc is one of its resume points) owns the target: it asserts the pc is one of its resume points, installs the
   registers and re-enters its body there. No cost unless something is thrown. */
struct GuestResume { uint64_t sp, pc; CPU regs; };
extern "C" void gd_eh_run_at(CPU* c, void (*body)(CPU*, int), const uint64_t* rp, int n, int e0);
extern "C" void gd_eh_run(CPU* c, void (*body)(CPU*, int), const uint64_t* rp, int n) { gd_eh_run_at(c, body, rp, n, -1); }
/* e0: the body's entry index (-1 the function start; an extra entry point of a function with resume points sits past rp[n-1]) */
extern "C" void gd_eh_run_at(CPU* c, void (*body)(CPU*, int), const uint64_t* rp, int n, int e0) {
  uint64_t sp0 = c->SP; int e = e0;
  for (;;) {
    try { body(c, e); return; }
    catch (GuestResume& r) {
      /* a function start's frame lies below its entry sp (equal sp: the caller's frame, maybe a recursive caller with the
         same resume points); an extra entry may run in a frame made before it, so equal sp is its own at its own pc */
      if (r.sp > sp0 || (r.sp == sp0 && e0 < 0)) throw;
      e = -1;
      for (int i = 0; i < n; i++) if (rp[i] == r.pc) e = i;
      if (e < 0 && r.sp == sp0) throw;
      if (e < 0) die("non-local transfer: target pc is not a resume point of the frame that owns the target SP", r.pc);
      *c = r.regs;
    }
  }
}
extern "C" void gd_jumpto(CPU* c) {                           /* __libunwind_Registers_arm64_jumpto(Registers_arm64*) */
  const uint64_t* g = (const uint64_t*)(uintptr_t)c->X[0];    /* x0..x28 @0, fp @0xe8, lr @0xf0, sp @0xf8, pc @0x100, d0..d31 @0x110 */
  GuestResume r; r.regs = *c;
  for (int i = 0; i < 30; i++) if (i != 16 && i != 17) r.regs.X[i] = g[i];
  r.regs.X[16] = g[31]; r.regs.X[30] = g[32]; r.regs.SP = g[31];   /* the asm restores sp through x16 and returns to lr=pc */
  for (int i = 0; i < 32; i++) { r.regs.V[i].u64[0] = g[34 + i]; r.regs.V[i].u64[1] = 0; }
  r.sp = g[31]; r.pc = g[32];
  throw r;
}
struct TlsRestore { CPU* p; ~TlsRestore() { tls_cur = p; } };   /* a longjmp leaves through the bridge */

/* guest stacks: mmap with a PROT_NONE guard page below (overflow faults instead of corrupting the heap) and a
   pad above the top (variadic bridges read slots past the last argument) */
static size_t gd_page_size;                                   /* cached once at startup (cstubs_init) for signal-safe bounds */
static size_t page_size() { return gd_page_size ? gd_page_size : (gd_page_size = (size_t)getpagesize()); }
struct GStack { void* base; size_t len; uint64_t top; int busy; };
static GStack gstack(size_t sz) {
  size_t pg = page_size(); sz = (sz + pg - 1) & ~(pg - 1);
  if (!sz) die("guest stack size must be non-zero", 0);
  size_t len = pg + sz + GD_STACK_PAD;
  void* b = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (b == MAP_FAILED) die("guest stack mmap failed", sz);
  mprotect(b, pg, PROT_NONE);
  return GStack{b, len, ((uint64_t)(uintptr_t)b + pg + sz) & ~15ULL, 0};
}
static void gstack_free(GStack s) { if (s.base) munmap(s.base, s.len); }
static pthread_key_t cb_key; static pthread_once_t cb_once = PTHREAD_ONCE_INIT;
static void cb_dtor(void* p) { gstack_free(*(GStack*)p); free(p); }
static void cb_make_key() { pthread_key_create(&cb_key, cb_dtor); }
static GStack* cb_stack() {                                  /* per-thread callback stack for host-owned threads */
  pthread_once(&cb_once, cb_make_key);
  GStack* s = (GStack*)pthread_getspecific(cb_key);
  if (!s) { s = (GStack*)calloc(1, sizeof(GStack)); *s = gstack(GD_CB_STACK); pthread_setspecific(cb_key, s); }
  return s;
}

/* ---- headless UI guard by image: AppKit, Metal, MetalKit, MetalFX, MetalPerformanceShaders (gobjc's class guard and
   gdyld's UI_LIB_RE name the same frameworks) ---- */
#define GD_UI_MARK "blocked window-server / AppKit-UI / GPU entry point (headless translation)"
#ifdef GD_NO_UI_GUARD                                         /* gdyld translate(ui_guard=False): a windowed/GPU test run only */
static const bool GD_UI_GUARD = false;
#else
static const bool GD_UI_GUARD = true;
#endif
static bool ui_image(const char* im) {
  return GD_UI_GUARD && im && (strstr(im, "/AppKit.framework/") || strstr(im, "/Metal.framework/") || strstr(im, "/MetalKit.framework/")
                || strstr(im, "/MetalFX.framework/") || strstr(im, "/MetalPerformanceShaders"));
}
static const char* ui_code(const void* p) {                   /* the UI framework image holding host code p, else null */
  Dl_info di;
  return p && dladdr(p, &di) && ui_image(di.dli_fname) ? di.dli_fname : nullptr;
}

/* ---- address classes the guest can hold as a function pointer ---- */
/* ui: a UI framework's code: never called, never handed on; decl: call is the function's own declared type, every pointer to it
   reuses this handle */
struct Hnd { void* fn; void (*call)(CPU*, void*); const char* ui; bool decl; };
static Hnd HND[GD_MAX_HANDLES]; static int nhnd;              /* handle i lives at GD_HANDLE_BASE + i*GD_HANDLE_SLOT */
static pthread_mutex_t reg_mu = PTHREAD_MUTEX_INITIALIZER;

/* closures: guest code handed to native code as a typed function pointer. Closure i is a machine-code stub made at
   start (movabs r11, &CSLOT[i]; movabs r10, gd_ctramp; jmp r10); gd_ctramp keeps every argument register, pushes the slot
   on a per-thread LIFO and jumps to the slot's typed entry (Pool<F>::entry), which pops it before anything else runs. A
   signal handler running a closure in between pushes and pops its own slot, so the LIFO stays matched. The table is
   shared by every signature: no per-signature cap. Lock-free: a signal handler converts its own handler again
   (signal/sigaction) while it may have interrupted a conversion. */
struct CSlot { void* entry; uint64_t guest; };
static CSlot CSLOT[GD_MAX_CLOSURES]; static int ncslot;
static unsigned char* CSTUB;                                  /* GD_MAX_CLOSURES stubs of CSTUB_SZ bytes, read+execute */
enum { CSTUB_SZ = 32, CLIFO_N = 16 };
static __thread const CSlot* clifo[CLIFO_N]; static __thread int nclifo;
extern "C" void gd_ctramp();
extern "C" void gd_cpush(const CSlot* s) {                    /* reserve, then fill: a nested push lands above */
  int i = nclifo; nclifo = i + 1; __atomic_signal_fence(__ATOMIC_SEQ_CST);
  if (i >= CLIFO_N) die("closure entries nested too deeply on one thread", s->guest);
  clifo[i] = s;
}
static const CSlot* cpop() {
  int i = nclifo - 1; const CSlot* s = clifo[i]; __atomic_signal_fence(__ATOMIC_SEQ_CST); nclifo = i; return s;
}
/* entry rsp = 8 mod 16; 8 pushes + 136 bytes of xmm0-7 -> 0 mod 16 at the call */
asm(R"(
  .text
  .globl _gd_ctramp
  .p2align 4
_gd_ctramp:
  pushq %rdi
  pushq %rsi
  pushq %rdx
  pushq %rcx
  pushq %r8
  pushq %r9
  pushq %rax
  pushq %r11
  subq $136, %rsp
  movaps %xmm0, 0(%rsp)
  movaps %xmm1, 16(%rsp)
  movaps %xmm2, 32(%rsp)
  movaps %xmm3, 48(%rsp)
  movaps %xmm4, 64(%rsp)
  movaps %xmm5, 80(%rsp)
  movaps %xmm6, 96(%rsp)
  movaps %xmm7, 112(%rsp)
  movq %r11, %rdi
  callq _gd_cpush
  movaps 0(%rsp), %xmm0
  movaps 16(%rsp), %xmm1
  movaps 32(%rsp), %xmm2
  movaps 48(%rsp), %xmm3
  movaps 64(%rsp), %xmm4
  movaps 80(%rsp), %xmm5
  movaps 96(%rsp), %xmm6
  movaps 112(%rsp), %xmm7
  addq $136, %rsp
  popq %r11
  popq %rax
  popq %r9
  popq %r8
  popq %rcx
  popq %rdx
  popq %rsi
  popq %rdi
  jmpq *(%r11)
)");
__attribute__((constructor)) static void cstubs_init() {   /* before main and before any embedder of this runtime */
  gd_page_size = (size_t)getpagesize();
  size_t len = (size_t)GD_MAX_CLOSURES * CSTUB_SZ;
  void* m = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (m == MAP_FAILED) die("closure stub mmap failed", len);
  unsigned char* p = (unsigned char*)m;
  for (int i = 0; i < GD_MAX_CLOSURES; i++, p += CSTUB_SZ) {
    uint64_t s = (uint64_t)(uintptr_t)&CSLOT[i], t = (uint64_t)(uintptr_t)&gd_ctramp;
    p[0] = 0x49; p[1] = 0xBB; memcpy(p + 2, &s, 8);           /* movabs r11, slot */
    p[10] = 0x49; p[11] = 0xBA; memcpy(p + 12, &t, 8);        /* movabs r10, gd_ctramp */
    p[20] = 0x41; p[21] = 0xFF; p[22] = 0xE2;                 /* jmp r10 */
    memset(p + 23, 0xCC, CSTUB_SZ - 23);
  }
  if (mprotect(m, len, PROT_READ | PROT_EXEC)) die("closure stub mprotect failed", len);
  CSTUB = (unsigned char*)m;
}
static uint64_t rev_find(uint64_t host) {                     /* closure stub -> its guest target, 0 if not a stub */
  uint64_t o = host - (uint64_t)(uintptr_t)CSTUB;
  if (!CSTUB || o >= (uint64_t)GD_MAX_CLOSURES * CSTUB_SZ || o % CSTUB_SZ) return 0;
  return __atomic_load_n(&CSLOT[o / CSTUB_SZ].guest, __ATOMIC_ACQUIRE);
}
static bool in_guest(uint64_t a) {
  for (int k = 0; k < NIMG; k++) if (a - IMG[k].lo < IMG[k].size) return true;
  return false;
}
static bool guest_fn_start(uint64_t a) {
  for (int k = 0; k < NIMG; k++) if (a - IMG[k].lo < IMG[k].size) return IMG[k].lookup(a - IMG[k].slide) != nullptr;
  return false;
}
static int import_slot(uint64_t a) {                          /* import index or -1 */
  return a >= GD_IMPORT_BASE && a < GD_IMPORT_BASE + (uint64_t)NIMP * GD_IMP_SLOT && (a - GD_IMPORT_BASE) % GD_IMP_SLOT == 0
         ? (int)((a - GD_IMPORT_BASE) / GD_IMP_SLOT) : -1;
}
static int handle_index(uint64_t a) {                         /* handle index or -1 */
  uint64_t i = (a - GD_HANDLE_BASE) / GD_HANDLE_SLOT;
  return a >= GD_HANDLE_BASE && (a - GD_HANDLE_BASE) % GD_HANDLE_SLOT == 0 && i < (uint64_t)__atomic_load_n(&nhnd, __ATOMIC_ACQUIRE)
         ? (int)i : -1;
}
static bool guest_code(uint64_t a) { return guest_fn_start(a) || import_slot(a) >= 0 || handle_index(a) >= 0; }
/* gobjc.hpp: a guest block made callable by native code; decl: the signature of its declared block type, for a block
   without one of its own */
static void gobjc_hostify(uint64_t blk, const char* decl = nullptr);
#if __OBJC__
template <class T> struct gd_benc;                            /* a block type's signature: @encode of its result, the block, each parameter */
template <class R, class... A> struct gd_benc<R (^)(A...)> {
  static const char* get() {
    static const char* s = [] {
      size_t n = strlen(@encode(R)) + 3; ((n += strlen(@encode(A))), ...);
      char* b = (char*)calloc(1, n); strcpy(b, @encode(R)); strcat(b, "@?"); (strcat(b, @encode(A)), ...);
      return (const char*)b;
    }();
    return s;
  }
};
#endif
static bool gobjc_guest_block(uint64_t b);                    /* gobjc.hpp: b is a block whose invoke is guest code */
static uint64_t gobjc_target(uint64_t code);                  /* gobjc.hpp: libffi closure -> its guest code, else 0 */
[[noreturn]] static void gobjc_boundary_throw();              /* gobjc.hpp: a sentinel-claimed exception leaves as a host one */
/* Every guest stack segment (callback, thread, main) starts with lr = GD_SENTINEL, a pc with synthetic unwind info
   (gobjc.hpp sent_init): CFA and return address come from a record at entry sp + GD_ARGS + GD_COPY, so a C++ exception
   walks on into the guest caller's frames, while its personality claims ObjC exceptions for the host side. */
static const uint64_t GD_SENTINEL = GD_HANDLE_BASE - 64;
static void seg_start(CPU* c, uint64_t top, uint64_t cfa, uint64_t ra) {   /* sp below the record, lr = sentinel */
  c->SP = (top - GD_ARGS - GD_COPY) & ~15ULL;
  uint64_t* r = (uint64_t*)(uintptr_t)(c->SP + GD_ARGS + GD_COPY);
  r[0] = cfa ? cfa : c->SP + GD_ARGS + GD_COPY + 16; r[1] = ra;
  c->X[30] = GD_SENTINEL;
}
/* After a segment's guest code returns: c->unw (recompile GD_RC) is a return the guest made past its host call sites; at
   a segment boundary only a return to the segment's own lr (the sentinel) is one. Anything else has no host frame left. */
static void guest_returned(CPU* c) {
  if (c->unw && c->unw != GD_SENTINEL) die("guest returned to an address that is no pending call site on this thread", c->unw);
  c->unw = 0;
}
/* call == nullptr: untyped (refuses to be called); decl: call comes from fn's own declaration (one handle per fn from then on) */
static uint64_t handle_of(void* fn, void (*call)(CPU*, void*), bool decl = false) {
  pthread_mutex_lock(&reg_mu);
  int n = nhnd, i = 0;
  while (i < n && !(HND[i].fn == fn && (!call || !HND[i].call || HND[i].call == call || HND[i].decl || decl))) i++;
  if (i == n) {
    if (n == GD_MAX_HANDLES) die("host function handle table full", (uint64_t)(uintptr_t)fn);
    HND[n].fn = fn; HND[n].ui = ui_code(fn); HND[n].decl = decl && call;
    __atomic_store_n(&HND[n].call, call, __ATOMIC_RELEASE); __atomic_store_n(&nhnd, n + 1, __ATOMIC_RELEASE);
  } else if (call && (!HND[i].call || (decl && !HND[i].decl))) {   /* typed after an untyped dlsym, or by its declaration */
    HND[i].decl = decl;
    __atomic_store_n(&HND[i].call, call, __ATOMIC_RELEASE);
  }
  pthread_mutex_unlock(&reg_mu);
  return GD_HANDLE_BASE + (uint64_t)i * GD_HANDLE_SLOT;
}
static void (*gd_host_fn_override(uint64_t))(CPU*, void*);    /* gbridge_specials.hpp: routed host functions reached via dlsym or fn ptr */
/* host code address -> guest-held value (decl as handle_of) */
static uint64_t code_to_guest(uint64_t v, void (*call)(CPU*, void*), bool decl = false) {
  if (v < 4096 || v > ~4095ULL) return v;                     /* NULL, SIG_DFL/SIG_IGN/SIG_HOLD/SIG_ERR sentinels */
  if (uint64_t g = rev_find(v)) return g;                     /* one of our closures: the original guest address */
  if (uint64_t g = gobjc_target(v)) return g;                 /* a typed ObjC method or block closure */
  for (int k = 0; k < NIMP; k++)                              /* an import: the guest's own pointer to it */
    if (ENT[k].hostfn && (uint64_t)(uintptr_t)ENT[k].hostfn == v) return GD_IMPORT_BASE + (uint64_t)k * GD_IMP_SLOT;
  if (void (*ov)(CPU*, void*) = gd_host_fn_override(v)) return handle_of((void*)(uintptr_t)v, ov, true);
  return handle_of((void*)(uintptr_t)v, call, decl);
}
/* 1 if p lies in an instruction section of a loaded image. By section, not segment: an executable __TEXT segment also
   holds data (__const, __cstring, Swift descriptors such as protocol requirements bases '...TL'). */
static int host_code(const void* p) {
  Dl_info di;
  if (!p || !dladdr(p, &di) || !di.dli_fbase) return 0;
  const mach_header_64* mh = (const mach_header_64*)di.dli_fbase;
  uint64_t slide = 0; const uint8_t* lc = (const uint8_t*)(mh + 1); int code = 0;
  for (uint32_t i = 0; i < mh->ncmds; i++, lc += ((const load_command*)lc)->cmdsize) {
    const segment_command_64* s = (const segment_command_64*)lc;
    if (s->cmd == LC_SEGMENT_64 && !strcmp(s->segname, "__TEXT")) slide = (uint64_t)(uintptr_t)mh - s->vmaddr;
  }
  lc = (const uint8_t*)(mh + 1);
  for (uint32_t i = 0; i < mh->ncmds; i++, lc += ((const load_command*)lc)->cmdsize) {
    const segment_command_64* s = (const segment_command_64*)lc;
    if (s->cmd != LC_SEGMENT_64 || !(s->initprot & VM_PROT_EXECUTE) || (uint64_t)(uintptr_t)p - (s->vmaddr + slide) >= s->vmsize) continue;
    const section_64* sc = (const section_64*)(s + 1);
    for (uint32_t j = 0; j < s->nsects; j++)
      if ((uint64_t)(uintptr_t)p - (sc[j].addr + slide) < sc[j].size)
        code = (sc[j].flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) != 0;
  }
  return code;
}

#include "gbridge_abi.hpp"

/* ---- special imports: Apple varargs, threads, TLV, signals, dlsym, stack probes, traps ---- */
#define VA(x) ((const uint64_t*)(uintptr_t)(x))
#define S(x) ((const char*)(uintptr_t)(x))
#define RET(x) (c->X[0] = (uint64_t)(int64_t)(x))
/* per-build tables from gdyld (gdyld_gen.hpp; a build without one gets empty ones):
   GD_DLI: per guest image its install name, its LC_RPATHs as written ('\n'-separated), what dlsym searches through its
   handle (dyld's order: itself, then its dependencies depth first; `first` for RTLD_FIRST: itself and what it re-exports;
   k >= 0 a guest image, k < 0 the host library GD_DLHOST[-1 - k]) and its guest dependencies in order (an upward link as
   ~k) for running initializers on dlopen; GD_FPARAM: ObjC methods (sorted by selector) with a function-pointer or block
   parameter `arg` (0 = the first after _cmd): mk turns guest code into a closure of the header's function type, benc gives
   the header's block type as a block signature; GD_VECREC: ObjC methods (sorted by selector, encoding as gobjc enc_key)
   whose header type has a record holding a SIMD vector */
struct DlImg { const char* id; const char* rpaths; const int* deps; int ndeps; const int* first; int nfirst; const int* idep; int nidep; };
struct FParam { const char* cls; const char* sel; int cmeth, arg; uint64_t (*mk)(uint64_t); const char* (*benc)(); };
struct VecRec { const char* sel; const char* key; };
#if __has_include("gdyld_gen.hpp")
#include "gdyld_gen.hpp"
#endif
#ifndef GD_HAVE_GEN
static const DlImg GD_DLI[] = {{nullptr, "", nullptr, 0, nullptr, 0, nullptr, 0}}; static const int GD_NDLI = 0;
static const char* const GD_DLHOST[] = {nullptr}; static const int GD_NDLHOST = 0;
static const FParam GD_FPARAM[] = {{nullptr, nullptr, 0, 0, nullptr, nullptr}}; static const int GD_NFPARAM = 0;
static const VecRec GD_VECREC[] = {{nullptr, nullptr}}; static const int GD_NVECREC = 0;
#endif
#include "gobjc.hpp"
#include "gswift.hpp"
#if __has_include("gmedia.hpp")                              /* optional: typed bridges for one host media library */
#include "gmedia.hpp"
#define GD_TYPED(nm, p) gmd::typed(nm, p)
#else
#define GD_TYPED(nm, p) nullptr
#endif
#include "gffi.hpp"
#ifdef GD_NO_UI_GUARD
#include "gmetal.hpp"
#endif
#include "gbridge_specials.hpp"
#include "gbridge_main.hpp"
