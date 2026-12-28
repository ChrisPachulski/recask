/* gbridge_main.hpp: runtime dispatch, import tracing/stops, heap guard, loader and process entry (included by gbridge.hpp). */
/* ---- dispatch, loader, entry ---- */
static unsigned* gd_trace;                                    /* GDYLD_TRACE_IMPORTS=1: calls per import, listed at exit */
static unsigned* gd_first; static unsigned gd_seq;            /* the order of each import's first call (1, 2, ...) */
static void gd_trace_hit(int k) {
  if (__atomic_fetch_add(&gd_trace[k], 1u, __ATOMIC_RELAXED) == 0) __atomic_store_n(&gd_first[k], __atomic_add_fetch(&gd_seq, 1u, __ATOMIC_RELAXED), __ATOMIC_RELAXED);
}
static void gd_trace_dump_as(const char* tag) {
  for (int k = 0; k < NIMP; k++) if (gd_trace[k]) fprintf(stderr, "%s %s %u first %u\n", tag, ENT[k].name, gd_trace[k], gd_first[k]);
  fflush(stderr);
}
static void gd_trace_dump() { gd_trace_dump_as("import-trace"); }
/* GDYLD_STOP_AT_IMPORT=name[,name...] (a runner option, unset by default): a guest call of a named import stops loudly before
   the host call happens, whichever route reaches it (direct, inline cache, dispatch, a dlsym'd pointer, objc_msgSend) */
static unsigned char* gd_stop;
extern "C" { int gd_imp_slow; }                               /* recompile GD_LEAF: set while a diagnostic must see every import call */
[[noreturn]] static void gd_stop_at(int k) {
  die_name("GDYLD_STOP_AT_IMPORT: the guest called this import; stopped before the host call", ENT[k].name);
}
static void gd_stop_arm(const char* list) {
  gd_stop = (unsigned char*)calloc((size_t)NIMP + 1, 1); gd_imp_slow = 1;
  for (const char* p = list; *p;) {
    size_t n = strcspn(p, ",");
    int hit = 0;
    for (int k = 0; k < NIMP; k++)                              /* with or without the C symbol's leading underscore */
      if ((strlen(ENT[k].name) == n && !strncmp(ENT[k].name, p, n)) || (strlen(ENT[k].name) == n + 1 && !strncmp(ENT[k].name + 1, p, n))) gd_stop[k] = 1, hit = 1;
    fprintf(stderr, "gdyld: GDYLD_STOP_AT_IMPORT %.*s: %s\n", (int)n, p, hit ? "armed" : "not an import of this program");
    p += n + (p[n] == ',');
  }
  fflush(stderr);
}
extern "C" void gbridge(CPU* c, int k) {
  if (__builtin_expect(gd_stop != nullptr, 0) && gd_stop[k]) gd_stop_at(k);
  if (gd_trace) gd_trace_hit(k);
  TlsRestore g{tls_cur}; tls_cur = c;
  go::host_side(c, [&] { ENT[k].call(c, k); });
}
/* gbridge for an import gdyld lists in LEAF_IMPORTS (libc memory, string and math functions bridged by prototype): it
   never calls back into guest code, never raises an ObjC exception and never reads tls_cur, and tls_cur already is c
   while translated code runs on c (set before every entry: main, thread start, callbacks), so gbridge's TlsRestore and
   host_side are no-ops for it */
extern "C" void gbridge_leaf(CPU* c, int k) {
  if (__builtin_expect(gd_stop != nullptr, 0) && gd_stop[k]) gd_stop_at(k);
  if (gd_trace) gd_trace_hit(k);
  ENT[k].call(c, k);
}
/* recompile GD_MSGSEND: a send through import slot s, which gdyld bound to objc_msgSend (sup 0), objc_msgSendSuper (1) or
   objc_msgSendSuper2 (2), with the call site's cache (gobjc.hpp msg_fast); a slot bridged otherwise goes through gbridge.
   First, with no import diagnostic armed, an objc_msgSend site's cached guest method (gobjc.hpp msg_guest) is called with no
   slot check: ENT is const, and the entry was cached past that check for this site's slot */
__attribute__((noinline)) static void gd_msgsend_slow(CPU* c, go::MIc* ic, int sup, uint64_t s);
extern "C" void gd_msgsend(CPU* c, go::MIc* ic, int sup, uint64_t s) {
  /* A normal send's fallback has a constant sup, so the lookup need not preserve it. */
  if (__builtin_expect(sup != 0, 0)) {
    gd_msgsend_slow(c, ic, sup, s);
    return;
  }
  if (__builtin_expect(!gd_imp_slow, 1) && go::msg_guest(c, ic)) return;
  gd_msgsend_slow(c, ic, 0, s);
}
static void gd_msgsend_slow(CPU* c, go::MIc* ic, int sup, uint64_t s) {
  int k = (int)((s - GD_IMPORT_BASE) / GD_IMP_SLOT);
  if (ENT[k].call != (sup == 0 ? &sp_objc_msgSend : sup == 1 ? &sp_objc_msgSendSuper : &sp_objc_msgSendSuper2)) { dispatch(c, s); return; }
  if (__builtin_expect(gd_stop != nullptr, 0) && gd_stop[k]) gd_stop_at(k);
  if (gd_trace) gd_trace_hit(k);
  if (go::msg_fast(c, ic, sup)) return;
  TlsRestore g{tls_cur}; tls_cur = c;
  go::host_side(c, [&] { go::send(c, sup, ic); });
}
/* gd_icall_slow (gdyld dispatch_text), before dispatch(): a host function that dispatch() reaches through its typed native
   slot (a malloc zone's size, free, ...) or that it found to be a host value witness gets a GPair of its own, a thunk from a
   fixed pool, so the call site's inline cache serves the next calls without dispatch's search; none when the pool is full
   or dispatch would resolve it otherwise. A value witness is recognised once, from the metadata of its first call (gsw::
   host_vwt_call); that address is the same witness on every later call: a runtime value witness is never also a block's
   invoke or an ObjC IMP (the checks dispatch runs before it), and its slot only decides whether x0 gets 32 bits */
struct NPair { uint64_t a; void (*f)(CPU*); const NSlot* s; int vwt; };   /* a, f: recompile GPair's layout; s null: value witness slot vwt */
enum { NPAIR_MAX = 64 };
static NPair npair[NPAIR_MAX];
static int npair_n;                                           /* entries below it are complete (release store, acquire load) */
static pthread_mutex_t npair_mu = PTHREAD_MUTEX_INITIALIZER;
template<int I> static void nthunk(CPU* c) {
  const NPair& e = npair[I];
  if (!e.s) { go::host_side(c, [&] { gsw::vwt_run(c, e.a, e.vwt); }); return; }
  TlsRestore g{tls_cur}; tls_cur = c;
  go::host_side(c, [&] { e.s->call(c, (void*)(uintptr_t)e.a); });
}
#define GD_NT4(i) &nthunk<i>, &nthunk<i + 1>, &nthunk<i + 2>, &nthunk<i + 3>
#define GD_NT16(i) GD_NT4(i), GD_NT4(i + 4), GD_NT4(i + 8), GD_NT4(i + 12)
static void (*const NTHUNK[NPAIR_MAX])(CPU*) = {GD_NT16(0), GD_NT16(16), GD_NT16(32), GD_NT16(48)};
static const NPair* npair_find(uint64_t a) {                  /* lock-free */
  for (int i = 0, n = __atomic_load_n(&npair_n, __ATOMIC_ACQUIRE); i < n; i++) if (npair[i].a == a) return &npair[i];
  return nullptr;
}
static const NPair* npair_add(uint64_t a, const NSlot* s, int vwt) {
  pthread_mutex_lock(&npair_mu);
  const NPair* r = npair_find(a);
  if (int n = npair_n; !r && n < NPAIR_MAX) { npair[n] = NPair{a, NTHUNK[n], s, vwt}; r = &npair[n]; __atomic_store_n(&npair_n, n + 1, __ATOMIC_RELEASE); }
  pthread_mutex_unlock(&npair_mu);
  return r;
}
extern "C" const void* gd_native_pair(uint64_t a) {
  if (import_slot(a) >= 0 || handle_index(a) >= 0 || gd::host_target(a) || go::clo_target(a) || gsw::tramp_target(a)) return nullptr;
  const NSlot* s = gd::native_slot(a);
  return s ? npair_add(a, s, -1) : npair_find(a);             /* else a value witness dispatch() has already recognised */
}
extern "C" void dispatch(CPU* c, uint64_t a) {
  for (int k = 0; k < NIMG; k++)
    if (a - IMG[k].lo < IMG[k].size) {
      gfn f = IMG[k].lookup(a - IMG[k].slide);
      if (!f) die("indirect branch to a non-function", a);
      f(c); return;
    }
  if (int k = import_slot(a); k >= 0) { gbridge(c, k); return; }
  if (int h = handle_index(a); h >= 0) {
    if (HND[h].ui) die_name(GD_UI_MARK ": the guest called a host function pointer into this framework", HND[h].ui);
    void (*call)(CPU*, void*) = __atomic_load_n(&HND[h].call, __ATOMIC_ACQUIRE);
    Dl_info di;
    bool imp = false;
    if (!call) go::host_side(c, [&] { imp = go::host_imp_call(c, (uint64_t)(uintptr_t)HND[h].fn); });
    if (imp) return;                                          /* an IMP: typed from its method */
    if (!call) die_name("call through an untyped host code pointer (dlsym result or void(*)(void)): no signature to bridge",
                        dladdr(HND[h].fn, &di) && di.dli_sname ? di.dli_sname : "?");
    TlsRestore g{tls_cur}; tls_cur = c;
    go::host_side(c, [&] { call(c, HND[h].fn); });
    return;
  }
  if (uint64_t g = gd::host_target(a)) { dispatch(c, g); return; }   /* closure or import host function: patched vtables */
  if (uint64_t g = go::clo_target(a)) { dispatch(c, g); return; }    /* a typed ObjC/block closure: its guest code */
  if (uint64_t g = gsw::tramp_target(a)) { dispatch(c, g); return; } /* a Swift record trampoline: its guest code */
  if (const NSlot* s = gd::native_slot(a)) { TlsRestore g{tls_cur}; tls_cur = c; go::host_side(c, [&] { s->call(c, (void*)(uintptr_t)a); }); return; }
  if (gffi::live()) {                                         /* a libffi closure the guest made (a ctypes callback) */
    TlsRestore g{tls_cur}; tls_cur = c;
    bool ran = false;
    go::host_side(c, [&] { ran = gffi::call(c, a); });
    if (ran) return;
  }
  if (const NPair* p = npair_find(a)) { p->f(c); return; }    /* a host value witness recognised before (a site the inline cache misses) */
  if (const char* ui = ui_code((const void*)(uintptr_t)a)) die_name(GD_UI_MARK ": the guest branched into this framework's code", ui);
  bool done = false;
  int vs = -1;
  go::host_side(c, [&] { done = go::eh_call(c, a) || go::host_block_call(c, a) || go::host_imp_call(c, a) || (vs = gsw::host_vwt_call(c, a)) >= 0; });
  if (vs >= 0) npair_add(a, nullptr, vs);                     /* the next calls skip the search (gd_native_pair, npair_find) */
  if (done) return;                                           /* a host block's invoke, a host IMP (exact method match), a host value witness, libobjc's EH vtable */
  if (gd::zone_slot(a)) { dispatch(c, a); return; }           /* a malloc zone's function slot, bridged by its type */
  if (host_code((const void*)(uintptr_t)a)) {                 /* native code with no typed bridge: name it */
    Dl_info di;
    bool ok = dladdr((const void*)(uintptr_t)a, &di) && di.dli_sname;
    fprintf(stderr, "FATAL: indirect branch to native code 0x%llx with no typed bridge (nearest host symbol %s+0x%llx in %s)\n",
            (unsigned long long)a, ok ? di.dli_sname : "?", ok ? (unsigned long long)(a - (uint64_t)(uintptr_t)di.dli_saddr) : 0ULL,
            ok && di.dli_fname ? di.dli_fname : "?");
    fflush(stderr); stop70();
  }
  die("indirect branch to an unmapped target", a);
}
static void* map_at(uint64_t addr, size_t len, int prot) {    /* exact address or die; never MAP_FIXED over the host */
  void* p = mmap((void*)(uintptr_t)addr, len, prot, MAP_PRIVATE | MAP_ANON, -1, 0);
  if (p != (void*)(uintptr_t)addr) die("guest region is not free at", addr);
  return p;
}
static uint64_t dyn_resolve(const char* nm, int* code) {     /* undeclared host symbol: code or data, from its segment */
  void* p = dlsym(RTLD_DEFAULT, nm);
  *code = host_code(p);
  return (uint64_t)(uintptr_t)p;
}
extern "C" int backtrace(void**, int); extern "C" void backtrace_symbols_fd(void* const*, int, int);

/* GDYLD_HEAP_GUARD=lo-hi (a diagnostic runner option, unset by default): the guest's malloc, calloc, aligned_alloc and
   default-zone malloc_zone_malloc of lo..hi bytes each get a page of their own that ends at an inaccessible page, and
   free makes the page inaccessible and keeps it out of reuse for the next QCAP frees. A write past a block's end or into
   a freed block then faults at the writing instruction: GDYLD_CRASH_TRACE prints the writer's host backtrace and gh::note
   the block's size and its allocation and free backtraces. The blocks form a registered malloc zone, so free, realloc
   and malloc_size from host or guest code find them. Unset, the gd_heap_* routes (gdyld.py HEAP_ROUTE) are the plain
   system calls. GDYLD_HEAP_GUARD=lo-hi,host also guards host allocations: the zone becomes the default zone (moved to
   the front of the zone list, as Mozilla's allocator does) and hands every other size to the system zone it displaced. */
#include <malloc/malloc.h>
#include <mach/mach.h>
#include <fts.h>
namespace gh {
enum { BT = 10 };
struct Meta { uint32_t size, state; uint64_t user; void* abt[BT]; void* fbt[BT]; };   /* state 0 unused, 1 live, 2 freed */
static bool on;
static size_t lo, hi, pg, slot, nslots, qcap;
static char* arena;                                           /* slot i: [data page][inaccessible page] */
static Meta* meta;
static uint32_t *reuse, *quar;                                /* slots back from quarantine; ring of freed slots */
static size_t next, nreuse, qhead, qlen;
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static malloc_zone_t zone;
static malloc_introspection_t intro;
static malloc_zone_t* sys;                                    /* the system zone every other size and pointer goes to */
static bool in_arena(const void* p) { return on && (const char*)p >= arena && (const char*)p < arena + nslots * slot; }
static void* map_rw(size_t n) {
  void* p = mmap(nullptr, n, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (p == MAP_FAILED) die("GDYLD_HEAP_GUARD: mmap of the guard tables failed; bytes", (uint64_t)n);
  return p;
}
static void* alloc(size_t n, size_t al) {
  pthread_mutex_lock(&mu);
  size_t i = nreuse ? reuse[--nreuse] : next < nslots ? next++ : nslots;
  pthread_mutex_unlock(&mu);
  if (i == nslots) die("GDYLD_HEAP_GUARD: every guarded slot is live or in quarantine; slots", (uint64_t)nslots);
  char* base = arena + i * slot;
  if (mprotect(base, pg, PROT_READ | PROT_WRITE) != 0) die("GDYLD_HEAP_GUARD: mprotect failed; slot", (uint64_t)i);
  size_t r = n ? (n + 15) & ~(size_t)15 : 16;
  Meta& m = meta[i];
  m.size = (uint32_t)n; m.user = (uint64_t)(uintptr_t)(base + pg - r) & ~(uint64_t)(al - 1);
  memset(m.abt, 0, sizeof m.abt); memset(m.fbt, 0, sizeof m.fbt);
  backtrace(m.abt, BT);
  __atomic_store_n(&m.state, 1u, __ATOMIC_RELEASE);
  return (void*)(uintptr_t)m.user;
}
static void say(const char* s) { if (write(2, s, strlen(s)) < 0) {} }
static void bt_out(const char* what, void* const* f) {
  int n = 0; while (n < BT && f[n]) n++;
  say(what); backtrace_symbols_fd(f, n, 2);
}
[[noreturn]] static void misuse(const char* what, const void* p) {
  char b[200]; snprintf(b, sizeof b, "FATAL: GDYLD_HEAP_GUARD: %s: %p\n", what, p); say(b);
  void* f[BT + 1] = {}; backtrace(f, BT); bt_out("called from:\n", f);
  if (in_arena(p)) { const Meta& m = meta[((const char*)p - arena) / slot]; bt_out("block allocated at:\n", m.abt); if (m.state == 2) bt_out("block freed at:\n", m.fbt); }
  _exit(72);
}
static size_t live_index(const void* p) {
  size_t i = (size_t)((const char*)p - arena) / slot;
  const Meta& m = meta[i];
  if (m.user != (uint64_t)(uintptr_t)p) misuse("pointer inside a guarded slot that is not a block start", p);
  if (__atomic_load_n(&m.state, __ATOMIC_ACQUIRE) != 1) misuse("pointer to a guarded block that is already freed (double free or use after free)", p);
  return i;
}
static void release(void* p) {
  size_t i = live_index(p);
  Meta& m = meta[i];
  backtrace(m.fbt, BT);
  __atomic_store_n(&m.state, 2u, __ATOMIC_RELEASE);
  char* base = arena + i * slot;
  if (mmap(base, pg, PROT_NONE, MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0) == MAP_FAILED) die("GDYLD_HEAP_GUARD: page release failed; slot", (uint64_t)i);
  pthread_mutex_lock(&mu);
  if (qlen == qcap) { reuse[nreuse++] = quar[qhead]; qhead = (qhead + 1) % qcap; qlen--; }
  quar[(qhead + qlen) % qcap] = (uint32_t)i; qlen++;
  pthread_mutex_unlock(&mu);
}
static size_t z_size(malloc_zone_t*, const void* p) {        /* 0 for an interior pointer, as malloc_size wants */
  if (!in_arena(p)) return 0;
  const Meta& m = meta[(size_t)((const char*)p - arena) / slot];
  if (m.user != (uint64_t)(uintptr_t)p) return 0;
  return __atomic_load_n(&m.state, __ATOMIC_ACQUIRE) == 1 ? m.size : (misuse("size or free of a guarded block that is already freed", p), 0);
}
static void* z_malloc(malloc_zone_t*, size_t n) { return n >= lo && n <= hi ? alloc(n, 16) : malloc_zone_malloc(sys, n); }
static void* z_calloc(malloc_zone_t*, size_t c, size_t n) {
  size_t t; if (__builtin_mul_overflow(c, n, &t)) return nullptr;
  if (t < lo || t > hi) return malloc_zone_calloc(sys, c, n);
  void* p = alloc(t, 16); memset(p, 0, t); return p;
}
static void* z_valloc(malloc_zone_t*, size_t n) { return malloc_zone_valloc(sys, n); }
static malloc_zone_t* owner(void* p) { malloc_zone_t* o = malloc_zone_from_ptr(p); return o ? o : sys; }
static void z_free(malloc_zone_t*, void* p) {                 /* as the default zone it also gets other zones' pointers */
  if (!p) return;
  if (in_arena(p)) release(p); else malloc_zone_free(owner(p), p);
}
static void* z_realloc(malloc_zone_t*, void* p, size_t n) {
  if (!p) return z_malloc(nullptr, n);
  if (!in_arena(p)) return malloc_zone_realloc(owner(p), p, n);
  size_t old = meta[live_index(p)].size;
  void* q = z_malloc(nullptr, n ? n : 1);
  if (q) { memcpy(q, p, old < n ? old : n); release(p); }
  return q;
}
static void* z_memalign(malloc_zone_t*, size_t a, size_t n) {
  if (n >= lo && n <= hi && a && !(a & (a - 1)) && a <= pg) return alloc(n, a < 16 ? 16 : a);
  return malloc_zone_memalign(sys, a, n);
}
static void z_free_size(malloc_zone_t*, void* p, size_t) { z_free(nullptr, p); }
static void z_destroy(malloc_zone_t*) {}
static unsigned z_batch_malloc(malloc_zone_t*, size_t n, void** v, unsigned k) { return malloc_zone_batch_malloc(sys, n, v, k); }
static void z_batch_free(malloc_zone_t*, void** v, unsigned n) { for (unsigned i = 0; i < n; i++) z_free(nullptr, v[i]); }
static size_t z_pressure(malloc_zone_t*, size_t goal) { return malloc_zone_pressure_relief(sys, goal); }
static boolean_t z_claimed(malloc_zone_t*, void* p) { return in_arena(p); }
static kern_return_t i_enum(task_t, void*, unsigned, vm_address_t, memory_reader_t, vm_range_recorder_t) { return KERN_SUCCESS; }
static size_t i_good(malloc_zone_t*, size_t n) { return n; }
static boolean_t i_check(malloc_zone_t*) { return 1; }
static void i_print(malloc_zone_t*, boolean_t) {}
static void i_log(malloc_zone_t*, void*) {}
static void i_lock(malloc_zone_t*) { pthread_mutex_lock(&mu); }
static void i_unlock(malloc_zone_t*) { pthread_mutex_unlock(&mu); }
static void i_stats(malloc_zone_t*, malloc_statistics_t* s) { memset(s, 0, sizeof *s); }
static boolean_t i_locked(malloc_zone_t*) { return 0; }
static void i_reinit(malloc_zone_t*) { pthread_mutex_init(&mu, nullptr); }
/* the fault report's addition: which guarded block an address hits */
static void note(const void* a) {
  if (!in_arena(a)) return;
  size_t i = (size_t)((const char*)a - arena) / slot;
  const Meta& m = meta[i];
  bool guard = (const char*)a >= arena + i * slot + pg;
  static const char* const st[] = {"never used", "live", "freed"};
  char b[300];
  snprintf(b, sizeof b, "GDYLD_HEAP_GUARD: the fault address %p is %s of guarded slot %zu (%s): block %p, size %u, offset %+lld from the block\n",
           a, guard ? "in the inaccessible page after the data page (a write or read past the end)" : "in the data page", i,
           st[m.state < 3 ? m.state : 0], (void*)(uintptr_t)m.user, m.size, (long long)((const char*)a - (const char*)(uintptr_t)m.user));
  say(b);
  if (m.state) bt_out("block allocated at:\n", m.abt);
  if (m.state == 2) bt_out("block freed at:\n", m.fbt);
}
static malloc_zone_t* front_zone() {
  vm_address_t* zs = nullptr; unsigned nz = 0;
  return malloc_get_all_zones(mach_task_self(), nullptr, &zs, &nz) == KERN_SUCCESS && nz ? (malloc_zone_t*)zs[0] : nullptr;
}
static void init(const char* s) {
  if (!s || !*s) return;
  char mode[16] = "";
  int got = sscanf(s, "%zu-%zu,%15s", &lo, &hi, mode);
  if (got < 2 || lo > hi || hi > 3072 || (got == 3 && strcmp(mode, "host")))
    die_name("GDYLD_HEAP_GUARD wants lo-hi or lo-hi,host in bytes, hi at most 3072", s);
  bool host = got == 3;
  sys = host ? front_zone() : malloc_default_zone();
  if (!sys) die("GDYLD_HEAP_GUARD: no system zone to hand other sizes to", 0);
  malloc_zone_t* purge = host ? malloc_default_purgeable_zone() : nullptr;   /* made before the move, kept behind ours */
  pg = (size_t)getpagesize(); slot = 2 * pg; nslots = (size_t)1 << 22; qcap = (size_t)1 << 20;
  void* a = mmap((void*)(uintptr_t)0x200000000000ULL, nslots * slot, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0);
  if (a == MAP_FAILED) die("GDYLD_HEAP_GUARD: arena reservation failed; bytes", (uint64_t)(nslots * slot));
  arena = (char*)a;
  meta = (Meta*)map_rw(nslots * sizeof(Meta)); reuse = (uint32_t*)map_rw(nslots * 4); quar = (uint32_t*)map_rw(qcap * 4);
  intro.enumerator = i_enum; intro.good_size = i_good; intro.check = i_check; intro.print = i_print; intro.log = i_log;
  intro.force_lock = i_lock; intro.force_unlock = i_unlock; intro.statistics = i_stats; intro.zone_locked = i_locked;
  intro.reinit_lock = i_reinit;
  zone.size = z_size; zone.malloc = z_malloc; zone.calloc = z_calloc; zone.valloc = z_valloc; zone.free = z_free;
  zone.realloc = z_realloc; zone.destroy = z_destroy; zone.zone_name = "GDYLD_HEAP_GUARD"; zone.batch_malloc = z_batch_malloc;
  zone.batch_free = z_batch_free; zone.introspect = &intro; zone.version = 10; zone.memalign = z_memalign;
  zone.free_definite_size = z_free_size; zone.pressure_relief = z_pressure; zone.claimed_address = z_claimed;
  on = true;
  malloc_zone_register(&zone);
  for (int t = 0; host && front_zone() != &zone; t++) {       /* unregister + register moves a zone to the back */
    if (t == 8) die("GDYLD_HEAP_GUARD host: the guard zone did not become the default zone; tries", (uint64_t)t);
    malloc_zone_unregister(sys); malloc_zone_register(sys);
    malloc_zone_unregister(purge); malloc_zone_register(purge);
  }
  fprintf(stderr, "gdyld: GDYLD_HEAP_GUARD %zu-%zu%s: %s blocks of that size are guarded (arena %p, %zu slots, quarantine %zu)\n",
          lo, hi, host ? ",host" : "", host ? "guest and host" : "guest", a, nslots, qcap);
  fflush(stderr);
}
static bool want(size_t n) { return on && n >= lo && n <= hi; }
}  // namespace gh
extern "C" void* gd_heap_malloc(size_t n) { return gh::want(n) ? gh::alloc(n, 16) : malloc(n); }
extern "C" void* gd_heap_calloc(size_t c, size_t n) {
  size_t t;
  return gh::on && !__builtin_mul_overflow(c, n, &t) && gh::want(t) ? gh::z_calloc(nullptr, c, n) : calloc(c, n);
}
extern "C" void* gd_heap_aligned_alloc(size_t a, size_t n) {
  return gh::want(n) && a && !(a & (a - 1)) && a <= gh::pg ? gh::alloc(n, a < 16 ? 16 : a) : aligned_alloc(a, n);
}
extern "C" void* gd_heap_zone_malloc(malloc_zone_t* z, size_t n) {
  return gh::want(n) && z == malloc_default_zone() ? gh::alloc(n, 16) : malloc_zone_malloc(z, n);
}
extern "C" void gd_heap_zone_free(malloc_zone_t* z, void* p) { if (gh::in_arena(p)) gh::release(p); else malloc_zone_free(z, p); }
extern "C" void* gd_heap_zone_realloc(malloc_zone_t* z, void* p, size_t n) {
  return gh::in_arena(p) ? gh::z_realloc(nullptr, p, n) : malloc_zone_realloc(z, p, n);
}

/* GDYLD_PROFILE=path[,hz] (a diagnostic runner option, unset by default): a sampler thread reads the instruction pointer
   of every running thread hz times a second (default 200): thread_suspend, thread_get_state, thread_resume, and nothing
   else while a thread is stopped. Every 4th tick it also records where each waiting thread waits: its stack's return
   addresses (read with vm_read_overwrite, so a bad frame pointer cannot fault), credited at dump time to the first frame
   outside libsystem and libdispatch (usually the import bridge Gen<&fn>::call, which names the blocking call). Every 10 s
   and at exit the counts go to path: the main thread's CPU, other threads' CPU, and the waits, grouped by image and
   symbol. Translated functions (symbols that carry a guest address) count as one group, "translated guest code", with
   the spread over the hottest of them; their names are never written. */
#include <ctype.h>
#include <sys/time.h>
#include <mach-o/dyld.h>
namespace gp {
enum : uint32_t { CAP = 1u << 20, GCAP = 1u << 14, FCAP = 1u << 16, NAMEW = 112, DEPTH = 8 };
struct Grp { char name[NAMEW]; uint64_t n; };
struct Tab { uint64_t* keys; uint32_t* cnt; int32_t* grp; uint64_t (*chain)[DEPTH]; uint64_t total, lost; };   /* grp: -1 until resolved */
static const char* path;
static unsigned hz = 200;
static uint64_t *fkeys, t0, ticks;
static uint32_t* fcnt;
static Tab tabs[4];                                           /* main thread CPU, other threads CPU, waits, CPU in libsystem by caller */
static uint64_t sys_lo[4], sys_hi[4]; static int nsys;        /* __TEXT of libsystem_kernel / libsystem_pthread / libsystem_platform */
struct Last { bool run; uint64_t rip; uint64_t ch[DEPTH]; };
static Last main_last;                                        /* the main thread at the latest sample */
static thread_act_t main_port;
static const void* self_base;                                 /* this image (runtime and translated code): not dyld image 0 under DYLD_INSERT_LIBRARIES */
static Grp* grps; static int32_t* gidx; static uint32_t ngrp;
static pthread_mutex_t dmu = PTHREAD_MUTEX_INITIALIZER;
static uint64_t now_ms() { struct timeval tv; gettimeofday(&tv, nullptr); return (uint64_t)tv.tv_sec * 1000 + (uint64_t)tv.tv_usec / 1000; }
static void add(Tab& t, uint64_t key, const uint64_t* chain) {
  uint32_t h = (uint32_t)((key * 0x9E3779B97F4A7C15ULL) >> 44);
  t.total++;
  for (uint32_t probe = 0; probe < 64; probe++, h = (h + 1) & (CAP - 1)) {
    if (t.keys[h] == key) { t.cnt[h]++; return; }
    if (!t.keys[h]) { t.keys[h] = key; t.cnt[h] = 1; if (chain) memcpy(t.chain[h], chain, sizeof t.chain[h]); return; }
  }
  t.lost++;
}
static uint64_t peek(uint64_t a) {                            /* 8 bytes of our own memory, 0 if unreadable */
  uint64_t v = 0; vm_size_t got = 0;
  if (!a || (a & 7) || vm_read_overwrite(mach_task_self(), (vm_address_t)a, 8, (vm_address_t)&v, &got) != KERN_SUCCESS || got != 8) return 0;
  return v;
}
static bool hexrun(const char* s) { int r = 0; for (; s && *s; s++) { r = isxdigit((unsigned char)*s) ? r + 1 : 0; if (r >= 8) return true; } return false; }
static int32_t group(const char* name) {                     /* name -> group index, made on first use */
  uint32_t h = 2166136261u; for (const char* p = name; *p; p++) h = (h ^ (uint8_t)*p) * 16777619u;
  for (uint32_t i = h & (GCAP - 1);; i = (i + 1) & (GCAP - 1)) {
    if (gidx[i] < 0) {
      if (ngrp + 1 >= GCAP / 2) return 0;                     /* group 0 is the overflow group */
      gidx[i] = (int32_t)ngrp; snprintf(grps[ngrp].name, NAMEW, "%s", name); return (int32_t)ngrp++;
    }
    if (!strcmp(grps[gidx[i]].name, name)) return gidx[i];
  }
}
static void fadd(uint64_t fn, uint32_t n) {                   /* per translated function, for the spread only */
  uint32_t h = (uint32_t)((fn * 0x9E3779B97F4A7C15ULL) >> 48);
  for (uint32_t probe = 0; probe < 64; probe++, h = (h + 1) & (FCAP - 1)) {
    if (fkeys[h] == fn) { fcnt[h] += n; return; }
    if (!fkeys[h]) { fkeys[h] = fn; fcnt[h] = n; return; }
  }
}
static int32_t resolve(uint64_t pc) {
  Dl_info di; char b[NAMEW];
  if (!dladdr((void*)(uintptr_t)pc, &di) || !di.dli_fname) return group("(no image)");
  const char* img = strrchr(di.dli_fname, '/'); img = img ? img + 1 : di.dli_fname;
  if ((const void*)di.dli_fbase == self_base && (!di.dli_sname || hexrun(di.dli_sname)))
    return group("translated guest code");
  snprintf(b, sizeof b, "%s: %s", img, di.dli_sname ? di.dli_sname : "?");
  return group(b);
}
static bool system_image(const char* img) {
  return !strncmp(img, "libsystem_", 10) || !strcmp(img, "libdispatch.dylib") || !strcmp(img, "libc++.1.dylib") ||
         !strcmp(img, "libc++abi.dylib") || !strcmp(img, "libdyld.dylib");
}
static int32_t wait_resolve(const uint64_t* ch, const char* pre) {   /* return addresses -> the first frame outside libsystem */
  char b[NAMEW]; Dl_info di;
  for (uint32_t k = 0; k < DEPTH && ch[k]; k++) {
    if (!dladdr((void*)(uintptr_t)(ch[k] - 1), &di) || !di.dli_fname) continue;
    const char* img = strrchr(di.dli_fname, '/'); img = img ? img + 1 : di.dli_fname;
    if (system_image(img)) continue;
    if ((const void*)di.dli_fbase == self_base && (!di.dli_sname || hexrun(di.dli_sname)))
      { snprintf(b, sizeof b, "%s in translated guest code", pre); return group(b); }
    snprintf(b, sizeof b, "%s %s: %s", pre, img, di.dli_sname ? di.dli_sname : "?");
    return group(b);
  }
  if (ch[0] && dladdr((void*)(uintptr_t)(ch[0] - 1), &di) && di.dli_sname) { snprintf(b, sizeof b, "%s (system frames only) %s", pre, di.dli_sname); return group(b); }
  snprintf(b, sizeof b, "%s (no frames)", pre); return group(b);
}
static void section(FILE* f, Tab& t, const char* title, const char* pre) {   /* pre: null for CPU samples, else a chain label */
  bool waits = pre != nullptr;
  for (uint32_t i = 0; i < ngrp; i++) grps[i].n = 0;
  memset(fcnt, 0, FCAP * sizeof *fcnt); memset(fkeys, 0, FCAP * sizeof *fkeys);
  for (uint32_t h = 0; h < CAP; h++) {
    if (!t.keys[h]) continue;
    if (t.grp[h] < 0) t.grp[h] = waits ? wait_resolve(t.chain[h], pre) : resolve(t.keys[h]);
    grps[t.grp[h]].n += t.cnt[h];
    if (!waits && !strcmp(grps[t.grp[h]].name, "translated guest code")) {
      Dl_info di; if (dladdr((void*)(uintptr_t)t.keys[h], &di)) fadd((uint64_t)(uintptr_t)di.dli_saddr, t.cnt[h]);
    }
  }
  static uint32_t ord[GCAP / 2]; uint32_t m = 0;
  for (uint32_t i = 0; i < ngrp; i++) if (grps[i].n) ord[m++] = i;
  for (uint32_t i = 1; i < m; i++) for (uint32_t j = i; j > 0 && grps[ord[j]].n > grps[ord[j - 1]].n; j--) { uint32_t s = ord[j]; ord[j] = ord[j - 1]; ord[j - 1] = s; }
  uint32_t top[10] = {}; uint32_t nf = 0;                     /* the ten hottest translated functions' counts */
  for (uint32_t h = 0; h < FCAP; h++) {
    if (!fkeys[h] || !fcnt[h]) continue;
    nf++;
    for (int k = 0; k < 10; k++) if (fcnt[h] > top[k]) { memmove(&top[k + 1], &top[k], (9 - k) * sizeof *top); top[k] = fcnt[h]; break; }
  }
  double tot = t.total ? (double)t.total : 1.0;
  fprintf(f, "\n== %s: %llu samples (%llu not counted: table full)\n", title, (unsigned long long)t.total, (unsigned long long)t.lost);
  for (uint32_t i = 0; i < m && i < 45; i++) {
    fprintf(f, "%6.2f%%  %s", 100.0 * grps[ord[i]].n / tot, grps[ord[i]].name);
    if (!strcmp(grps[ord[i]].name, "translated guest code")) {
      fprintf(f, "  (%u functions hit; the hottest ten:", nf);
      for (int k = 0; k < 10 && top[k]; k++) fprintf(f, " %.2f%%", 100.0 * top[k] / tot);
      fprintf(f, ")");
    }
    fprintf(f, "\n");
  }
}
static void dump() {
  pthread_mutex_lock(&dmu);
  char tmp[PATH_MAX]; snprintf(tmp, sizeof tmp, "%s.tmp", path);
  if (FILE* f = fopen(tmp, "w")) {
    fprintf(f, "GDYLD_PROFILE: %.1f s, %llu ticks at %u Hz (waits every 4th tick)\n", (now_ms() - t0) / 1000.0, (unsigned long long)ticks, hz);
    Last ml = main_last;
    if (ml.run) fprintf(f, "\nmain thread at the latest sample: running in %s\n", grps[resolve(ml.rip)].name);
    else {
      fprintf(f, "\nmain thread at the latest sample: waiting; frames:");
      for (uint32_t k = 0; k < DEPTH && ml.ch[k]; k++) fprintf(f, "  [%s]", grps[resolve(ml.ch[k] - 1)].name);
      fprintf(f, "\n");
    }
    section(f, tabs[0], "main thread, running", nullptr);
    section(f, tabs[1], "other threads, running", nullptr);
    section(f, tabs[3], "running inside libsystem (locks, yields, syscalls), by first caller outside it", "in libsystem, called from");
    section(f, tabs[2], "waiting threads (all), by wait site", "wait:");
    fclose(f);
    rename(tmp, path);
  }
  pthread_mutex_unlock(&dmu);
}
static void sample(thread_act_t th, bool waits) {
  thread_basic_info_data_t bi; mach_msg_type_number_t bc = THREAD_BASIC_INFO_COUNT;
  if (thread_info(th, THREAD_BASIC_INFO, (thread_info_t)&bi, &bc) != KERN_SUCCESS || (bi.flags & TH_FLAGS_IDLE)) return;
  bool run = bi.run_state == TH_STATE_RUNNING;
  if (!run && !(waits && (bi.run_state == TH_STATE_WAITING || bi.run_state == TH_STATE_UNINTERRUPTIBLE))) return;
  if (thread_suspend(th) != KERN_SUCCESS) return;
  x86_thread_state64_t st; mach_msg_type_number_t sc = x86_THREAD_STATE64_COUNT;
  bool ok = thread_get_state(th, x86_THREAD_STATE64, (thread_state_t)&st, &sc) == KERN_SUCCESS;
  uint64_t ch[DEPTH] = {}, key = 0;
  bool in_sys = false;
  for (int i = 0; ok && run && i < nsys; i++) in_sys |= st.__rip >= sys_lo[i] && st.__rip < sys_hi[i];
  if (ok && (!run || in_sys || th == main_port)) {            /* [rsp]: a leaf stub's return; then the rbp chain */
    ch[0] = peek(st.__rsp);
    uint64_t bp = st.__rbp;
    for (uint32_t k = 1; k < DEPTH && bp; k++) {
      ch[k] = peek(bp + 8);
      uint64_t up = peek(bp);
      if (!ch[k] || up <= bp) break;
      bp = up;
    }
    for (uint32_t k = 0; k < DEPTH; k++) key = (key ^ ch[k]) * 0x100000001B3ULL;
  }
  thread_resume(th);
  if (!ok) return;
  if (th == main_port) { Last l = {run, st.__rip, {}}; memcpy(l.ch, ch, sizeof ch); main_last = l; }
  if (run) add(tabs[th == main_port ? 0 : 1], st.__rip, nullptr);
  if (run && in_sys) add(tabs[3], key ? key : 1, ch);
  if (!run) add(tabs[2], key ? key : 1, ch);
}
static void* sampler(void*) {
  thread_act_t self = mach_thread_self();
  uint64_t next = now_ms() + 10000;
  for (;;) {
    thread_act_array_t th; mach_msg_type_number_t n;
    if (task_threads(mach_task_self(), &th, &n) == KERN_SUCCESS) {
      for (mach_msg_type_number_t i = 0; i < n; i++) {
        if (th[i] != self) sample(th[i], ticks % 4 == 0);
        mach_port_deallocate(mach_task_self(), th[i]);
      }
      vm_deallocate(mach_task_self(), (vm_address_t)th, n * sizeof(thread_act_t));
    }
    ticks++;
    usleep(1000000 / hz);
    if (now_ms() >= next) { dump(); next += 10000; }
  }
  return nullptr;
}
static void at_exit() { if (path) dump(); }
static Tab table(bool chains) {
  Tab t = {};
  t.keys = (uint64_t*)gh::map_rw(CAP * 8); t.cnt = (uint32_t*)gh::map_rw(CAP * 4); t.grp = (int32_t*)gh::map_rw(CAP * 4);
  for (uint32_t i = 0; i < CAP; i++) t.grp[i] = -1;
  if (chains) t.chain = (uint64_t (*)[DEPTH])gh::map_rw((size_t)CAP * DEPTH * 8);
  return t;
}
static void init(const char* s) {
  if (!s || !*s) return;
  static char p[PATH_MAX]; snprintf(p, sizeof p, "%s", s);
  if (char* c = strrchr(p, ',')) { *c = 0; hz = (unsigned)atoi(c + 1); if (hz < 1 || hz > 2000) die_name("GDYLD_PROFILE wants path[,hz] with hz 1..2000", s); }
  path = p; t0 = now_ms();
  main_port = pthread_mach_thread_np(pthread_self());         /* init runs on the main thread */
  Dl_info me; if (dladdr((const void*)&init, &me)) self_base = me.dli_fbase;
  if (!self_base) die("GDYLD_PROFILE: cannot find the runtime's own image", 0);
  tabs[0] = table(false); tabs[1] = table(false); tabs[2] = table(true); tabs[3] = table(true);
  for (uint32_t i = 0; i < _dyld_image_count() && nsys < 4; i++) {   /* the system images whose running samples get callers */
    const char* nm = _dyld_get_image_name(i);
    if (!nm || !(strstr(nm, "/libsystem_kernel.dylib") || strstr(nm, "/libsystem_pthread.dylib") || strstr(nm, "/libsystem_platform.dylib"))) continue;
    const mach_header_64* h = (const mach_header_64*)_dyld_get_image_header(i);
    const load_command* lc = (const load_command*)(h + 1);
    for (uint32_t c = 0; c < h->ncmds; c++, lc = (const load_command*)((const char*)lc + lc->cmdsize)) {
      const segment_command_64* sg = (const segment_command_64*)lc;
      if (lc->cmd == LC_SEGMENT_64 && !strcmp(sg->segname, "__TEXT")) {
        sys_lo[nsys] = sg->vmaddr + (uint64_t)_dyld_get_image_vmaddr_slide(i); sys_hi[nsys] = sys_lo[nsys] + sg->vmsize; nsys++; break;
      }
    }
  }
  fkeys = (uint64_t*)gh::map_rw(FCAP * 8); fcnt = (uint32_t*)gh::map_rw(FCAP * 4);
  grps = (Grp*)gh::map_rw(GCAP / 2 * sizeof(Grp)); gidx = (int32_t*)gh::map_rw(GCAP * 4);
  for (uint32_t i = 0; i < GCAP; i++) gidx[i] = -1;
  group("(overflow: too many groups)");
  pthread_t t;
  if (pthread_create(&t, nullptr, sampler, nullptr) != 0) die("GDYLD_PROFILE: sampler thread failed", 0);
  pthread_detach(t);
  atexit(at_exit);
  fprintf(stderr, "gdyld: GDYLD_PROFILE %s at %u Hz\n", path, hz); fflush(stderr);
}
}  // namespace gp

static void crash_trace(int s, siginfo_t* si, void* uc) {     /* GDYLD_CRASH_TRACE=1: host backtrace of a fault, then die */
  void* f[64]; int n = backtrace(f, 64);
  const ucontext_t* u = (const ucontext_t*)uc;
  char m[256]; int k = snprintf(m, sizeof m, "FATAL: signal %d at %p (rip %p rsp %p rdi %p rsi %p), host backtrace:\n", s, si ? si->si_addr : nullptr,
                                u ? (void*)u->uc_mcontext->__ss.__rip : nullptr, u ? (void*)u->uc_mcontext->__ss.__rsp : nullptr,
                                u ? (void*)u->uc_mcontext->__ss.__rdi : nullptr, u ? (void*)u->uc_mcontext->__ss.__rsi : nullptr);
  if (write(2, m, (size_t)k) < 0) {}
  backtrace_symbols_fd(f, n, 2);
  gh::note(si ? si->si_addr : nullptr);                       /* GDYLD_HEAP_GUARD: the guarded block it hit, if any */
  if (gd_trace) gd_trace_dump();                              /* GDYLD_TRACE_IMPORTS: what ran before the fault (not async-signal-safe; dying anyway) */
  _exit(71);
}
static bool lazy_slot(uint64_t a) {                           /* a word of a guest image's lazy symbol pointers: dyld binds it at the first call */
  for (int k = 0; k < NIMG; k++) {
    if (a < IMG[k].lo || a - IMG[k].lo >= IMG[k].size) continue;
    const mach_header_64* h = (const mach_header_64*)(uintptr_t)IMG[k].lo;
    if (h->magic != MH_MAGIC_64) return false;
    const load_command* lc = (const load_command*)(h + 1);
    for (uint32_t i = 0; i < h->ncmds; i++, lc = (const load_command*)((const char*)lc + lc->cmdsize)) {
      if (lc->cmd != LC_SEGMENT_64) continue;
      const segment_command_64* sg = (const segment_command_64*)lc;
      const section_64* s = (const section_64*)(sg + 1);
      for (uint32_t j = 0; j < sg->nsects; j++)
        if ((s[j].flags & SECTION_TYPE) == S_LAZY_SYMBOL_POINTERS && a - (s[j].addr + IMG[k].slide) < s[j].size) return true;
    }
    return false;
  }
  return false;
}
int main(int argc, char** argv, char** envp) {
  gd_init_paths();
  size_t pg = (size_t)getpagesize();
  if (!GD_UI_GUARD) { fprintf(stderr, "gdyld: UI guard OFF (built with ui_guard=False): window, AppKit and GPU calls run\n"); fflush(stderr); }
  if (getenv("GDYLD_CRASH_TRACE")) {
    gd_stop_trace = true;
    struct sigaction sa; memset(&sa, 0, sizeof sa); sa.sa_sigaction = crash_trace; sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, nullptr); sigaction(SIGBUS, &sa, nullptr);
  }
  if (getenv("GDYLD_TRACE_IMPORTS")) {
    gd_trace = (unsigned*)calloc((size_t)NIMP + 1, sizeof(unsigned)); gd_first = (unsigned*)calloc((size_t)NIMP + 1, sizeof(unsigned));
    gd_imp_slow = 1;
    atexit(gd_trace_dump); gd_die_hook = gd_trace_dump;
  }
  map_at(GD_IMPORT_BASE, ((size_t)NIMP * GD_IMP_SLOT + pg) & ~(pg - 1), PROT_READ | PROT_WRITE);
  map_at(GD_DLH, 4096 + (((size_t)GD_MAX_HANDLES * GD_HANDLE_SLOT + pg - 1) & ~(pg - 1)), PROT_NONE);   /* dlopen handles, sentinel,
                                                                                                          handles: reserved, never read */
  for (int k = 0; k < NIMG; k++) {
    void* b = map_at(IMG[k].lo, (size_t)IMG[k].size, PROT_READ | PROT_WRITE);
    FILE* f = open_guest_image(IMG[k].file);
    if (!f) die_name("cannot open guest image", IMG[k].file);
    size_t got = fread(b, 1, (size_t)IMG[k].size, f);
    bool exact = fgetc(f) == EOF && !ferror(f);
    fclose(f);
    if (got != IMG[k].size) die_name("short guest image", IMG[k].file);
    CC_SHA256_CTX sha;
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Init(&sha);
    for (size_t off = 0; off < got;) {
      CC_LONG n = (CC_LONG)(got - off > UINT32_MAX ? UINT32_MAX : got - off);
      CC_SHA256_Update(&sha, (unsigned char*)b + off, n);
      off += n;
    }
    CC_SHA256_Final(digest, &sha);
    if (!exact || memcmp(digest, IMG[k].digest, sizeof digest)) die_name("mismatched guest image", IMG[k].file);
  }
  uint64_t* impv = (uint64_t*)calloc((size_t)NIMP + 1, 8);
  QFN = (void**)calloc((size_t)NIMP + 1, sizeof(void*));
  for (int k = 0; k < NIMP; k++) {
    int code = 1;
    uint64_t slot = GD_IMPORT_BASE + (uint64_t)k * GD_IMP_SLOT;
    if (ENT[k].kind == EK_DATA) impv[k] = ENT[k].data;
    else if (ENT[k].kind == EK_FN) impv[k] = ENT[k].addr ? slot : 0;   /* an absent weak host function reads as NULL */
    else if (ENT[k].kind == EK_SPECIAL) impv[k] = slot;
    else {                                                    /* EK_DYN / EK_QUAL / EK_QDATA: code -> slot, data -> host address */
      void* lib = ENT[k].kind != EK_DYN ? dlopen(ENT[k].lib, RTLD_LAZY | RTLD_LOCAL) : nullptr;
      if (ENT[k].kind != EK_DYN && !lib) die_name("host library not loadable", ENT[k].lib);
      uint64_t p = lib ? (uint64_t)(uintptr_t)dlsym(lib, ENT[k].name + 1) : dyn_resolve(ENT[k].name + 1, &code);
      if (lib) { code = ENT[k].kind == EK_QUAL && host_code((const void*)(uintptr_t)p); QFN[k] = (void*)(uintptr_t)p; }
      impv[k] = !p ? 0 : code ? slot : p;
      if (ENT[k].kind == EK_DYN && code && p && ENT[k].call == &sp_undeclared && getenv("GDYLD_INIT_ONLY"))
        fprintf(stderr, "gdyld-init: dynamic import resolved as code (loud if called): %s\n", ENT[k].name);
    }
  }
  for (int i = 0; i < NHB; i++) {
    uint64_t v = impv[HB[i].k];
    if (!v && !HB[i].weak && ENT[HB[i].k].kind == EK_DYN && lazy_slot(HB[i].addr)) v = GD_IMPORT_BASE + (uint64_t)HB[i].k * GD_IMP_SLOT;   /* only a call stops */
    if (!v && !HB[i].weak) die_name("symbol not found in the host", ENT[HB[i].k].name);
    *(uint64_t*)(uintptr_t)HB[i].addr = v ? v + (uint64_t)HB[i].addend : 0;
  }
  if (const char* s = getenv("GDYLD_STOP_AT_IMPORT")) if (*s) gd_stop_arm(s);   /* before any guest code runs */
  gh::init(getenv("GDYLD_HEAP_GUARD"));                       /* likewise: guest allocations are routed from the first */
  gp::init(getenv("GDYLD_PROFILE"));                          /* sampling profile of every running thread */
  gd::vpatch_all();                                           /* once, after the binds: slots may hold import slots */
  gd::nslots_resolve();
  go::objc_map_images();                                      /* selectors, protocols, guest classes, categories */
  go::sent_init();
  gsw::map_images();                                          /* Swift records to the host runtime (needs sent_init's frame) */
  TLVK = (pthread_key_t*)calloc((size_t)NTLV + 1, sizeof(pthread_key_t));
  for (int t = 0; t < NTLV; t++) pthread_key_create(&TLVK[t], tlv_free);
  for (int i = 0; i < NTLVD; i++) ((uint64_t*)(uintptr_t)TLVD[i])[1] = (uint64_t)TLVD_IMG[i];
  GStack st = gstack(GD_MAIN_STACK);
  gd::stk_enter(st);
  CPU* c = (CPU*)calloc(1, sizeof(CPU));
  tls_cur = c;                                                /* a signal handler runs below the live guest sp */
  g_init_only = getenv("GDYLD_INIT_ONLY") != nullptr;         /* run every image's +load and initializers, exit before main */
  g_argc = argc; g_argv = argv; g_envp = envp;
  istate = (unsigned char*)calloc((size_t)NIMG + 1, 1);
  global_image = (unsigned char*)calloc((size_t)NIMG + 1, 1);
  if (!istate || !global_image) die("image state allocation failed", NIMG);
  for (int i = 0; i < NORDER; i++) global_image[ORDER[i]] = 1;
  try {
    init_from(0, c, st.top);                                  /* dependency order: +load methods, then initializers */
    if (g_init_only) {                                        /* no atexit / static destructors: they belong to a finished run */
      fprintf(stderr, "gdyld-init: all %d initializers of %d images ran; exiting before main (GDYLD_INIT_ONLY)\n", NINIT, NORDER);
      fflush(stdout); fflush(stderr); _exit(0);
    }
    if (gd_trace) { fprintf(stderr, "gdyld-trace: initializers done, entering main at first-call order %u\n", gd_seq); gd_trace_dump_as("import-trace-init"); }
    seg_start(c, st.top, 0, 0); c->X[0] = (uint64_t)argc; c->X[1] = (uint64_t)(uintptr_t)argv;
    c->X[2] = (uint64_t)(uintptr_t)envp; c->X[3] = (uint64_t)(uintptr_t)g_apple; c->X[29] = 0;
    dispatch(c, GD_MAIN_ADDR); guest_returned(c);
  } catch (GuestResume& r) {
    if (r.pc == GD_SENTINEL) gobjc_boundary_throw();          /* an uncaught ObjC exception: the host's handler */
    die("non-local transfer found no owning frame on the main thread", r.pc);
  }
  sp_exit(c, -1);                                             /* LC_MAIN: thread_local dtors, then libSystem's exit */
}
