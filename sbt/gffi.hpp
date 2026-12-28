/* gffi.hpp: the guest's calls into the system libffi (Python's ctypes), included by gbridge.hpp after the ObjC and Swift
   runtimes. The guest builds an Apple arm64 ffi_cif (abi 1, one extra field) and its ffi_types: their layout and type codes
   are the host's, except that the guest's long double is ffi_type_double. ffi_call to guest code, to an import or to a host
   function with a known type goes through dispatch() with AAPCS64 arguments built from the cif, so every bridge applies;
   other host code is called by the host's libffi. A guest closure is a host closure whose handler runs the guest's
   fun(cif, ret, args, user_data); guest code that calls the closure's address reaches it through call(). */
namespace gffi {
struct GCif { uint32_t abi, nargs; ffi_type** at; ffi_type* rt; uint32_t bytes, flags, nfixed, pad; };   /* nfixed: 0 = not variadic */
static_assert(__builtin_offsetof(GCif, nfixed) == 32 && sizeof(GCif) == 40, "Apple arm64 ffi_cif layout");
enum { G_SYSV = 1, NARG_MAX = 256 };
using gd::Rd; using gd::Wr; using gd::Hfa;

static bool is_agg(const ffi_type* t) { return t->type == FFI_TYPE_STRUCT || t->type == FFI_TYPE_COMPLEX; }
static bool is_ptr(const ffi_type* t) { return t->type == FFI_TYPE_POINTER; }
static bool is_fp(const ffi_type* t) { return t->type == FFI_TYPE_FLOAT || t->type == FFI_TYPE_DOUBLE; }
static void check(const ffi_type* t) {                        /* every type code the marshaling below knows */
  if (is_agg(t)) { for (ffi_type** e = t->elements; e && *e; e++) check(*e); return; }
  if (t->type > FFI_TYPE_COMPLEX || t->type == FFI_TYPE_LONGDOUBLE)
    die("ffi_type code with no arm64 meaning (4 is the host's 80-bit long double)", t->type);
}
/* the floating-point members of an aggregate: base size and count; false when any member is something else */
static bool fp_members(const ffi_type* t, int& base, int& n) {
  if (is_fp(t)) { if (base && base != (int)t->size) return false; base = (int)t->size; n++; return true; }
  if (t->type == FFI_TYPE_COMPLEX) return fp_members(t->elements[0], base, n) && fp_members(t->elements[0], base, n);
  if (t->type != FFI_TYPE_STRUCT) return false;
  for (ffi_type** e = t->elements; *e; e++) if (!fp_members(*e, base, n)) return false;
  return true;
}
static Hfa hfa(const ffi_type* t) {
  int base = 0, n = 0;
  return fp_members(t, base, n) && n >= 1 && n <= 4 && t->size == (size_t)(n * base) ? Hfa{base, n} : Hfa{0, 0};
}
static uint64_t widen(const ffi_type* t, const void* p) {     /* an integer or pointer as libffi's ffi_arg */
  switch (t->type) {
    case FFI_TYPE_UINT8: return *(const uint8_t*)p;
    case FFI_TYPE_SINT8: return (uint64_t)(int64_t)*(const int8_t*)p;
    case FFI_TYPE_UINT16: return *(const uint16_t*)p;
    case FFI_TYPE_SINT16: return (uint64_t)(int64_t)*(const int16_t*)p;
    case FFI_TYPE_UINT32: return *(const uint32_t*)p;
    case FFI_TYPE_INT: case FFI_TYPE_SINT32: return (uint64_t)(int64_t)*(const int32_t*)p;
    default: return *(const uint64_t*)p;
  }
}
static ffi_status host_cif(const GCif* g, ffi_cif* h) {
  check(g->rt);
  for (uint32_t i = 0; i < g->nargs; i++) check(g->at[i]);
  return g->nfixed ? ffi_prep_cif_var(h, FFI_DEFAULT_ABI, g->nfixed, g->nargs, g->rt, g->at) : ffi_prep_cif(h, FFI_DEFAULT_ABI, g->nargs, g->rt, g->at);
}
static const GCif* known(uint64_t p) {
  const GCif* g = (const GCif*)(uintptr_t)p;
  if (g->abi != G_SYSV) die("ffi_cif with an unknown arm64 abi", g->abi);
  if (g->nargs > NARG_MAX) die("ffi_cif with more than 256 arguments", g->nargs);
  return g;
}
static void prep(CPU* c, uint32_t abi, uint32_t nfixed, uint32_t n, uint64_t rt, uint64_t at) {
  if (abi != G_SYSV) { c->X[0] = FFI_BAD_ABI; return; }
  GCif g{abi, n, (ffi_type**)(uintptr_t)at, (ffi_type*)(uintptr_t)rt, 0, 0, nfixed, 0};
  ffi_cif h;
  ffi_status s = host_cif(&g, &h);
  if (s == FFI_OK) { g.bytes = h.bytes; memcpy((void*)(uintptr_t)c->X[0], &g, __builtin_offsetof(GCif, pad)); }
  c->X[0] = (uint64_t)s;
}
static void sp_prep_cif(CPU* c, int) { prep(c, (uint32_t)c->X[1], 0, (uint32_t)c->X[2], c->X[3], c->X[4]); }
static void sp_prep_cif_var(CPU* c, int) { prep(c, (uint32_t)c->X[1], (uint32_t)c->X[2], (uint32_t)c->X[3], c->X[4], c->X[5]); }

/* ---- calls ---- */
/* one AAPCS64 argument; a variadic one takes 8-byte stack slots only */
static void put(Wr& w, const ffi_type* t, const void* s, bool var) {
  if (var) { w.g = w.v = 8; }
  if (is_agg(t)) {
    if (t->size) gd::wr_agg(w, s, t->size, var && t->alignment < 8 ? 8 : t->alignment, hfa(t));
    if (var) w.sa = (w.sa + 7) & ~7ULL;
  } else if (is_fp(t)) {
    if (w.v < 8) { memset(&w.c->V[w.v], 0, 16); memcpy(&w.c->V[w.v++], s, t->size); }
    else memcpy((void*)(uintptr_t)gd::wr_stk(w, var ? 8 : t->size, var ? 8 : t->size), s, t->size);
  } else {
    uint64_t v = widen(t, s);
    if (w.g < 8) w.c->X[w.g++] = v;
    else memcpy((void*)(uintptr_t)gd::wr_stk(w, var ? 8 : t->size, var ? 8 : t->size), &v, var ? 8 : t->size);
  }
}
static void get(Rd& r, const ffi_type* t, void* d) {
  if (is_agg(t)) { if (t->size) gd::rd_agg(r, d, t->size, t->alignment, hfa(t)); }
  else if (is_fp(t)) {
    if (r.v < 8) memcpy(d, &r.c->V[r.v++], t->size); else memcpy(d, (const void*)(uintptr_t)gd::rd_stk(r, t->size, t->size), t->size);
  } else if (r.g < 8) memcpy(d, &r.c->X[r.g++], t->size);
  else memcpy(d, (const void*)(uintptr_t)gd::rd_stk(r, t->size, t->size), t->size);
}
/* pointers in a value native code is about to read: the guest's address of a host function becomes that function; guest code
   has no signature here, so it stops */
static void to_native(const ffi_type* t, char* p) {
  if (t->type == FFI_TYPE_STRUCT) {
    size_t off = 0;
    for (ffi_type** e = t->elements; *e; e++) {
      off = (off + (*e)->alignment - 1) & ~(size_t)((*e)->alignment - 1);
      to_native(*e, p + off); off += (*e)->size;
    }
    return;
  }
  if (!is_ptr(t)) return;
  uint64_t v; memcpy(&v, p, 8);
  if (!guest_code(v)) return;
  void* f = nullptr;
  if (int k = import_slot(v); k >= 0) f = ENT[k].hostfn;
  else if (int h = handle_index(v); h >= 0 && !HND[h].ui) f = HND[h].fn;
  if (!f) die("guest code passed to native code through libffi as an untyped pointer", v);
  memcpy(p, &f, 8);
}
static bool ldbl_name(const char* n) {                        /* strtold, sinl, ...: the host function takes or returns x87 values */
  static const char* const other[] = {"strtold", "wcstold", "strtold_l", "wcstold_l"};
  for (const char* o : other) if (!strcmp(n, o)) return true;
  size_t len = strlen(n);
  if (len < 4 || len > 30 || n[len - 1] != 'l') return false;
  char b[32]; memcpy(b, n, len + 1); b[len - 1] = 'f';            /* a libm triple: sin, sinf, sinl */
  if (!dlsym(RTLD_DEFAULT, b)) return false;
  b[len - 1] = 0;
  return dlsym(RTLD_DEFAULT, b) != nullptr;
}
static void call_native(const GCif* g, void* fn, void* rv, void** av) {
  if (const char* ui = ui_code(fn)) die_name(GD_UI_MARK ": ffi_call into this framework", ui);
  Dl_info di;
  if (dladdr(fn, &di) && di.dli_sname && di.dli_saddr == fn && ldbl_name(di.dli_sname))
    die_name("ffi_call to a host long double function (guest 64-bit, host 80-bit x87)", di.dli_sname);
  size_t need = 0;
  for (uint32_t i = 0; i < g->nargs; i++) need += (g->at[i]->size + 31) & ~(size_t)15;
  char* buf = (char*)__builtin_alloca_with_align(need + 16, 128);
  void* args[NARG_MAX];
  for (uint32_t i = 0; i < g->nargs; i++) {
    args[i] = buf; memcpy(buf, av[i], g->at[i]->size); to_native(g->at[i], buf);
    buf += (g->at[i]->size + 31) & ~(size_t)15;
  }
  ffi_cif h;
  if (ffi_status s = host_cif(g, &h); s != FFI_OK) die("the host's libffi refused the guest's call interface, status", (uint64_t)s);
  ffi_call(&h, FFI_FN(fn), rv, args);
}
static void call_guest(const GCif* g, uint64_t fn, void* rv, void** av) {
  const ffi_type* t = g->rt;
  const Hfa h = is_agg(t) ? hfa(t) : Hfa{0, 0};
  const bool sret = is_agg(t) && !h.n && t->size > 16;
  void* mem = sret && !rv ? __builtin_alloca_with_align(t->size, 128) : rv;
  CPU nc;
  gd::enter_guest_w(nc, sret ? mem : nullptr, fn, [&](Wr& w) {
    for (uint32_t i = 0; i < g->nargs; i++) put(w, g->at[i], av[i], g->nfixed && i >= g->nfixed);
  });
  if (!rv || sret || t->type == FFI_TYPE_VOID) return;
  if (h.n) for (int i = 0; i < h.n; i++) memcpy((char*)rv + i * h.base, &nc.V[i], (size_t)h.base);
  else if (is_agg(t)) memcpy(rv, &nc.X[0], t->size);
  else if (is_fp(t)) memcpy(rv, &nc.V[0], t->size);
  else { uint64_t v = widen(t, &nc.X[0]); memcpy(rv, &v, 8); }
}

/* ---- closures ---- */
struct Clo { void* w; void* code; const GCif* g; uint64_t fun, ud; ffi_cif h; Clo* next; };   /* w: the writable half, code: what is called */
static pthread_mutex_t clo_mu = PTHREAD_MUTEX_INITIALIZER;
static Clo* clos;                                             /* ponytail: a list, a program holds a few; index by address if hot */
static bool live() { return __atomic_load_n(&clos, __ATOMIC_ACQUIRE) != nullptr; }
static Clo find(uint64_t code) {                              /* a copy; all zero when code is no closure of the guest's */
  pthread_mutex_lock(&clo_mu);
  Clo r{};
  for (Clo* k = clos; k; k = k->next) if (k->g && (uint64_t)(uintptr_t)k->code == code) { r = *k; break; }
  pthread_mutex_unlock(&clo_mu);
  return r;
}
static void run(const Clo& k, void* ret, void** args) {
  uint64_t cif = (uint64_t)(uintptr_t)k.g, r = (uint64_t)(uintptr_t)ret, a = (uint64_t)(uintptr_t)args, ud = k.ud;
  gd::call_guest<void, uint64_t, uint64_t, uint64_t, uint64_t>(k.fun, cif, r, a, ud);
}
static void handler(ffi_cif*, void* ret, void** args, void* ud) {   /* native code called the closure */
  const Clo k = *(const Clo*)ud;
  for (uint32_t i = 0; i < k.g->nargs; i++) if (is_ptr(k.g->at[i])) *(uint64_t*)args[i] = gd::unshadow(*(const uint64_t*)args[i]);
  run(k, ret, args);
  if (is_agg(k.g->rt) || is_ptr(k.g->rt)) to_native(k.g->rt, (char*)ret);
}
static void sp_closure_alloc(CPU* c, int) {                   /* the guest's closure is smaller than the host's */
  void** code = (void**)(uintptr_t)c->X[1];
  if (!code) { c->X[0] = 0; return; }
  Clo* k = (Clo*)calloc(1, sizeof(Clo));
  if (!k) { c->X[0] = 0; return; }
  k->w = ffi_closure_alloc(c->X[0] > sizeof(ffi_closure) ? (size_t)c->X[0] : sizeof(ffi_closure), &k->code);
  if (!k->w) { free(k); c->X[0] = 0; return; }
  *code = k->code; c->X[0] = (uint64_t)(uintptr_t)k->w;
  pthread_mutex_lock(&clo_mu); k->next = clos; __atomic_store_n(&clos, k, __ATOMIC_RELEASE); pthread_mutex_unlock(&clo_mu);
}
static void sp_closure_free(CPU* c, int) {
  pthread_mutex_lock(&clo_mu);
  Clo** p = &clos;
  while (*p && (uint64_t)(uintptr_t)(*p)->w != c->X[0]) p = &(*p)->next;
  Clo* k = *p;
  if (k) *p = k->next;
  pthread_mutex_unlock(&clo_mu);
  if (!k) die("ffi_closure_free of an address ffi_closure_alloc did not return", c->X[0]);
  ffi_closure_free(k->w); free(k);
}
static void sp_prep_closure(CPU* c, int) {                    /* (closure, cif, fun, user_data, code) */
  const GCif* g = known(c->X[1]);
  pthread_mutex_lock(&clo_mu);
  Clo* k = clos;
  while (k && (uint64_t)(uintptr_t)k->w != c->X[0]) k = k->next;
  if (!k || (uint64_t)(uintptr_t)k->code != c->X[4]) die("ffi_prep_closure_loc on memory ffi_closure_alloc did not return", c->X[0]);
  ffi_status s = host_cif(g, &k->h);
  k->fun = c->X[2]; k->ud = c->X[3];
  if (s == FFI_OK) s = ffi_prep_closure_loc((ffi_closure*)k->w, &k->h, handler, k, k->code);
  k->g = s == FFI_OK ? g : nullptr;
  pthread_mutex_unlock(&clo_mu);
  c->X[0] = (uint64_t)s;
}
/* guest code called address a: true when a is a guest closure, now run on the caller's AAPCS64 arguments */
static bool call(CPU* c, uint64_t a) {
  const Clo k = find(a);
  if (!k.g) return false;
  const GCif* g = k.g;
  const ffi_type* t = g->rt;
  size_t need = 16;
  for (uint32_t i = 0; i < g->nargs; i++) need += (g->at[i]->size + 31) & ~(size_t)15;
  char* buf = (char*)__builtin_alloca_with_align(need, 128);
  memset(buf, 0, need);
  void* args[NARG_MAX];
  Rd r{c, 0, 0, c->SP, -1};
  for (uint32_t i = 0; i < g->nargs; i++) { args[i] = buf; get(r, g->at[i], buf); buf += (g->at[i]->size + 31) & ~(size_t)15; }
  alignas(16) unsigned char small[32] = {};                   /* an HFA of four doubles is the largest register result */
  const Hfa h = is_agg(t) ? hfa(t) : Hfa{0, 0};
  const bool sret = is_agg(t) && !h.n && t->size > 16;
  run(k, sret ? (void*)(uintptr_t)c->X[8] : (void*)small, args);
  if (sret || t->type == FFI_TYPE_VOID) return true;
  if (is_agg(t)) gd::ret_agg(c, small, t->size, h);
  else if (is_fp(t)) { memset(&c->V[0], 0, 16); memcpy(&c->V[0], small, t->size); }
  else c->X[0] = widen(t, small);
  return true;
}
static void sp_call(CPU* c, int) {
  const GCif* g = known(c->X[0]);
  uint64_t fn = c->X[1];
  void *rv = (void*)(uintptr_t)c->X[2], **av = (void**)(uintptr_t)c->X[3];
  if (uint64_t t = rev_find(fn) ? rev_find(fn) : gobjc_target(fn)) fn = t;   /* a closure over guest code */
  if (int h = handle_index(fn); h >= 0) {
    void (*typed)(CPU*, void*) = __atomic_load_n(&HND[h].call, __ATOMIC_ACQUIRE);
    if (!typed || typed == &gd::InvVariadic::call_rt) { call_native(g, HND[h].fn, rv, av); return; }   /* the cif is its only type */
  } else if (!in_guest(fn) && import_slot(fn) < 0) {
    void* p = (void*)(uintptr_t)fn;
    if (!host_code(p) && !gobjc_target(fn) && !find(fn).code) die("ffi_call to an address that is not code", fn);
    call_native(g, p, rv, av); return;
  }
  call_guest(g, fn, rv, av);
}
}  // namespace gffi
