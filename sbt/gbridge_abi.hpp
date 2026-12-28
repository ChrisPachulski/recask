/* gbridge_abi.hpp: compile-time struct layout, struct shadows, AAPCS64 <-> SysV marshaling and bridge macros (included by gbridge.hpp). */
namespace gd {
template<class T> T&& declval();
template<int... I> struct Seq {};
template<class T, T... I> struct ISeq { using type = Seq<(int)I...>; };
template<int N> using MakeSeq = typename __make_integer_seq<ISeq, int, N>::type;
template<class T> struct rcv { using t = T; };
template<class T> struct rcv<const T> { using t = T; };
template<class T> struct rcv<volatile T> { using t = T; };
template<class T> struct rcv<const volatile T> { using t = T; };
template<class T> struct rmp { using t = void; };
template<class T> struct rmp<T*> { using t = typename rcv<T>::t; };
template<class T> struct decay_arr { using t = T; };
template<class T, unsigned long N> struct decay_arr<T[N]> { using t = T*; };
using VaPtr = decay_arr<__builtin_va_list>::t;                /* x86-64 va_list as a parameter: never a guest va_list */

template<class F> struct fnp { static constexpr bool v = false, plain = false; };
template<class R, class... A> struct fnp<R (*)(A...)> { static constexpr bool v = true, plain = true; };
template<class R, class... A> struct fnp<R (*)(A...) noexcept> { static constexpr bool v = true, plain = false; };
template<class R, class... A> struct fnp<R (*)(A..., ...)> { static constexpr bool v = true, plain = false; };
template<class R, class... A> struct fnp<R (*)(A..., ...) noexcept> { static constexpr bool v = true, plain = false; };
template<class R, class... A> struct fnp<__attribute__((noreturn)) R (*)(A...)> { static constexpr bool v = true, plain = true; };
template<class R, class... A> struct fnp<__attribute__((noreturn)) R (*)(A..., ...)> { static constexpr bool v = true, plain = false; };
/* fx<T>::t: T without a function effect. Core Audio's CA_REALTIME_API marks render callbacks (AURenderCallback) and realtime
   functions (AudioUnitSetParameter) [[clang::nonblocking]], a distinct function-pointer type that the patterns above miss:
   such a field would reach native code as raw guest code, such an import would refuse to decompose. The effect changes
   no calling convention, so they are bridged as their plain type and cast back. */
template<class T> struct fx { using t = T; };
#if __has_attribute(nonblocking)
template<class R, class... A> struct fx<R (*)(A...) [[clang::nonblocking]]> { using t = R (*)(A...); };
template<class R, class... A> struct fnp<R (*)(A...) [[clang::nonblocking]]> { static constexpr bool v = true, plain = true; };
#endif
template<class T> struct blk { static constexpr bool v = false; };
#if __has_extension(blocks)
template<class R, class... A> struct blk<R (^)(A...)> { static constexpr bool v = true; };
#endif
template<class T> struct arr { static constexpr bool v = false; };
template<class U, unsigned long N> struct arr<U[N]> { static constexpr bool v = true; using e = U; static constexpr int n = (int)N; };
template<class T> struct arrp { static constexpr bool v = false; };    /* dump_struct hands array fields over as E (*)[N] */
template<class E, unsigned long N> struct arrp<E (*)[N]> { static constexpr bool v = true; using e = E; static constexpr int n = (int)N; };
template<class T> struct bptr { static constexpr bool v = false; };    /* and block fields as their address, B* */
template<class B> struct bptr<B*> { static constexpr bool v = blk<typename rcv<B>::t>::v; };
template<class T, class = void> struct subscr { static constexpr bool v = false; };
template<class T> struct subscr<T, decltype((void)declval<T&>()[0])> { static constexpr bool v = true; };
template<class T> constexpr bool is_vec() { return !__is_class(T) && !__is_union(T) && !__is_pointer(T) && !__is_array(T) && subscr<T>::v; }
template<class T, class = void> struct complete { static constexpr bool v = false; };
template<class T> struct complete<T, decltype((void)sizeof(T))> { static constexpr bool v = true; };
template<class T> constexpr bool is_rec() { return __is_class(T) || __is_union(T); }

/* ---- record layout, read through __builtin_dump_struct during constant evaluation ----
   Rec: HFA/HVA base size and member count (vectors flagged), not-homogeneous, holds a code pointer, holds a long
   double. Members add up in a struct and take the maximum in a union; a block is a union when its second member
   starts at its first member's address. A member count that does not fill sizeof(T) means padding: not an HFA. */
struct Rec { int base, n; bool vec, bad, code, ldbl; };
constexpr Rec RBAD{0, 0, false, true, false, false};
constexpr bool streq(const char* a, const char* b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
template<class T> constexpr const void* addr_of(const T& a) { if constexpr (arrp<T>::v) return (const void*)a; else return (const void*)&a; }
template<class T> constexpr const T& lastv(const T& t) { return t; }
template<class T, class... R> constexpr decltype(auto) lastv(const T&, const R&... r) { return lastv(r...); }
template<class T> constexpr Rec rec_calc();
template<class T> inline constexpr Rec REC = rec_calc<T>();
template<class T> constexpr Rec leaf();
template<class T> constexpr bool ct_rec();
template<class T> Rec rec_rt();
template<class E> constexpr Rec elem() {                      /* one array element: a record, a nested array or a leaf */
  if constexpr (arr<E>::v) { Rec e = elem<typename rcv<typename arr<E>::e>::t>(); e.n *= arr<E>::n; return e; }
  else if constexpr (is_rec<E>() && ct_rec<E>()) return REC<E>;
  else if constexpr (is_rec<E>()) {                           /* non-literal element: only the run-time walk can list it */
    if (__builtin_is_constant_evaluated()) return RBAD;
    return rec_rt<E>();
  } else return leaf<E>();
}
template<class T> constexpr Rec leaf() {
  if constexpr (__is_same(T, float)) return Rec{4, 1, false, false, false, false};
  else if constexpr (__is_same(T, double)) return Rec{8, 1, false, false, false, false};
  else if constexpr (__is_same(T, long double)) return Rec{0, 0, false, true, false, true};
  else if constexpr (fnp<T>::v || blk<T>::v || bptr<T>::v) return Rec{0, 0, false, true, true, false};
  else if constexpr (is_vec<T>()) return sizeof(T) == 8 || sizeof(T) == 16 ? Rec{(int)sizeof(T), 1, true, false, false, false} : RBAD;
  else if constexpr (arrp<T>::v) {
    Rec e = elem<typename rcv<typename arrp<T>::e>::t>(); e.n *= arrp<T>::n; e.bad = e.bad || arrp<T>::n == 0; return e;
  } else return RBAD;
}
struct Fr { const void* start; int n, kids; bool uni; Rec r; };
struct Walk {
  Fr st[32]; int d = 0; Rec top = RBAD;
  constexpr void add(Rec r, const void* s) {
    Fr& f = st[d - 1];
    f.r.code = f.r.code || r.code; f.r.ldbl = f.r.ldbl || r.ldbl; f.r.bad = f.r.bad || r.bad;
    if (r.n > 0 && !f.r.base) { f.r.base = r.base; f.r.vec = r.vec; }
    else if (r.n > 0 && (f.r.base != r.base || f.r.vec != r.vec)) f.r.bad = true;
    if (!s) return;                                           /* bit-field or member without storage */
    if (f.kids == 0) { f.start = s; f.n = r.n; }
    else if (f.kids == 1 && s == f.start) { f.uni = true; f.n = f.n > r.n ? f.n : r.n; }
    else f.n = f.uni ? (f.n > r.n ? f.n : r.n) : f.n + r.n;
    f.kids++;
  }
  template<class... A> constexpr int operator()(const char* fmt, const A&... a) {
    if (streq(fmt, " {\n")) { st[d++] = Fr{nullptr, 0, 0, false, Rec{0, 0, false, false, false, false}}; return 0; }
    if (streq(fmt, "%s}\n") || streq(fmt, "}\n")) {
      Fr f = st[--d]; Rec r = f.r; r.n = f.n;
      if (d) add(r, f.start); else top = r;
      return 0;
    }
    if constexpr (sizeof...(A) == 4) add(leaf<typename rcv<__type_pack_element<3, A...>>::t>(), addr_of(lastv(a...)));
    else if constexpr (sizeof...(A) == 5) add(RBAD, nullptr);   /* bit-field: name, width, value */
    return 0;
  }
};
/* a record whose layout can be walked at compile time (`T x{}` in a constant expression); any other one is KCLS */
template<class T> constexpr bool ct_rec() {
  return __is_literal_type(T) && !__is_polymorphic(T) && __is_constructible(T) && __is_destructible(T);
}
template<class T> constexpr Rec rec_calc() {
  if constexpr (!ct_rec<T>()) return RBAD;
  else {
    T x{}; Walk w{};
    __builtin_dump_struct(&x, w);
    Rec r = w.top;
    r.bad = r.bad || r.n < 1 || r.n > 4 || !r.base || (int)sizeof(T) != r.n * r.base;
    return r;
  }
}
/* the same walk at run time for a class that is not a literal type (constructors, e.g. v8::Local): AAPCS64 HFA-ness
   ignores constructors and access, so the fields of raw storage are listed (no constructor runs). Computed once. */
template<class T> Rec rec_rt() {
  static const Rec r = [] {
    alignas(T) unsigned char b[sizeof(T)] = {};
    Walk w{};
    __builtin_dump_struct(reinterpret_cast<T*>(b), w);
    Rec x = w.top;
    x.bad = x.bad || x.n < 1 || x.n > 4 || !x.base || (int)sizeof(T) != x.n * x.base;
    return x;
  }();
  return r;
}

/* C complex: AAPCS64 passes and returns it as an HFA of two members, SysV by the host compiler's own rule */
template<class T> struct cplx { static constexpr bool v = false; };
template<> struct cplx<float _Complex> { static constexpr bool v = true; };
template<> struct cplx<double _Complex> { static constexpr bool v = true; };
struct Hfa { int base, n; };
template<class T> constexpr Hfa hfa() {
  if constexpr (is_vec<T>()) return Hfa{(int)sizeof(T), 1};
  else if constexpr (cplx<T>::v) return Hfa{(int)sizeof(T) / 2, 2};
  else return Hfa{REC<T>.base, REC<T>.n};
}

/* Itanium "non-trivial for the purpose of calls" (unique_ptr, shared_ptr): passed as a pointer to a caller-owned
   temporary, returned through x8 / the hidden pointer, on both arches. Trivial for calls: a trivial destructor, every
   callable copy/move constructor trivial, at least one callable (all deleted: non-trivial). ponytail: "callable" is
   overload resolution, so an inaccessible constructor counts as deleted outside -fno-access-control builds. */
template<class T> constexpr bool trivial_for_calls() {
  constexpr bool cc = __is_constructible(T, const T&), mc = __is_constructible(T, T&&);
  return __is_trivially_destructible(T) && (cc || mc) && (!cc || __is_trivially_constructible(T, const T&))
         && (!mc || __is_trivially_constructible(T, T&&));
}
/* KEMPTY: an empty record, which Apple arm64 ignores as a parameter and as a return value (no register, no slot).
   KCLS: a trivially copyable record that is not a literal type, classified at run time (rec_rt). KNTRIV: non-trivial
   for calls, crosses as the address of the caller's object. */
enum { KVOID, KINT, KF32, KF64, KF80, KHFA, KSMALL, KBIG, KFNPTR, KPTR, KEMPTY, KCLS, KNTRIV, KBLK, KBAD };
template<class T> constexpr int kind() {
  if constexpr (__is_same(T, void)) return KVOID;
  else if constexpr (blk<T>::v) return KBLK;                  /* block pointer: a guest block is made host-callable */
  else if constexpr (__is_same(T, float)) return KF32;
  else if constexpr (__is_same(T, double)) return KF64;
  else if constexpr (__is_same(T, long double)) return KF80;
  else if constexpr (__is_same(T, VaPtr)) return KBAD;
  else if constexpr (fnp<T>::v) return KFNPTR;
  else if constexpr (__is_pointer(T) || __is_same(T, decltype(nullptr))) return KPTR;
  else if constexpr ((__is_integral(T) || __is_enum(T)) && sizeof(T) <= 8) return KINT;
  else if constexpr (is_vec<T>()) return sizeof(T) == 8 || sizeof(T) == 16 ? KHFA : KBAD;   /* short vector: one V register */
  else if constexpr (cplx<T>::v) return KHFA;
  else if constexpr (is_rec<T>() && !trivial_for_calls<T>()) return KNTRIV;
  else if constexpr (is_rec<T>() && __is_empty(T)) return KEMPTY;
  else if constexpr (is_rec<T>() && !ct_rec<T>()) return KCLS;
  else if constexpr (is_rec<T>()) return REC<T>.ldbl ? KBAD : !REC<T>.bad ? KHFA : sizeof(T) <= 16 ? KSMALL : KBIG;
  else return KBAD;                                           /* long vectors, __int128, long double _Complex */
}

template<class T> struct is_ref { static constexpr bool v = false; };
template<class T> struct is_ref<T&> { static constexpr bool v = true; };
template<class T> struct is_ref<T&&> { static constexpr bool v = true; };
template<class T> struct deref { using t = T; };
template<class T> struct deref<T&> { using t = T; };
template<class T> struct deref<T&&> { using t = T; };
template<bool B, class X, class Y> struct cond { using t = X; };
template<class X, class Y> struct cond<false, X, Y> { using t = Y; };
/* link-time check: long double reached through memory (a pointer or a C++ reference) has two layouts (guest 8-byte
   double, host 80-bit x87), also inside the signature of a callback parameter (the host would hand the guest an x87
   value, or read one back). Non-literal classes have no compile-time walk: ldbl_rt checks them on first use. */
template<class F> struct LdSig;
template<class T> constexpr bool ldbl_mem() {
  if constexpr (is_ref<T>::v) return ldbl_mem<typename deref<T>::t*>();   /* a reference is the object's address */
  else {
  using U = typename rcv<T>::t;
  using P = typename rmp<U>::t;
  if constexpr (fnp<U>::v) return LdSig<U>::v;
  else if constexpr (__is_pointer(U) && __is_same(P, long double)) return true;
  else if constexpr (__is_pointer(U) && is_rec<P>() && complete<P>::v) return REC<P>.ldbl;
  else if constexpr (is_rec<U>()) return REC<U>.ldbl;
  else return false;
  }
}
template<class F> struct LdSig { static constexpr bool v = false; };
template<class R, class... A> struct LdSig<R (*)(A...)> { static constexpr bool v = (ldbl_mem<R>() || ... || ldbl_mem<A>()); };
template<class R, class... A> struct LdSig<R (*)(A..., ...)> : LdSig<R (*)(A...)> {};
template<class R, class... A> struct LdSig<R (*)(A...) noexcept> : LdSig<R (*)(A...)> {};
template<class R, class... A> struct LdSig<R (*)(A..., ...) noexcept> : LdSig<R (*)(A...)> {};
template<class R, class... A> struct LdSig<__attribute__((noreturn)) R (*)(A...)> : LdSig<R (*)(A...)> {};
template<class R, class... A> struct LdSig<__attribute__((noreturn)) R (*)(A..., ...)> : LdSig<R (*)(A...)> {};
#if __has_attribute(nonblocking)
template<class R, class... A> struct LdSig<R (*)(A...) [[clang::nonblocking]]> : LdSig<R (*)(A...)> {};
#endif

template<class T> uint64_t to_u64(T v) {
  if constexpr (__is_enum(T)) return to_u64<__underlying_type(T)>((__underlying_type(T))v);
  else if constexpr (__is_same(T, decltype(nullptr))) return 0;
  else if constexpr (__is_pointer(T) || fnp<T>::v) return (uint64_t)reinterpret_cast<uintptr_t>(v);
  else if constexpr (__is_signed(T)) return (uint64_t)(int64_t)v;
  else return (uint64_t)v;
}

/* ---- structs with code-pointer fields handed to the host (CFArrayCallBacks, CFRunLoopTimerContext, FTS, FILE) ----
   Native code cannot run guest code, and the guest's own storage is never converted for it: it may be read-only, shared
   by other threads, or freed by the call. A struct passed by pointer whose code fields hold guest code reaches the host as
   its shadow: a copy with those fields as typed closures of their declared types, one shadow per guest address and type,
   from an arena that is never freed (native free() refuses it loudly). Shadow and guest struct are synchronized at every
   boundary crossing of the calling thread (the call, each guest callback it makes, that callback's return): guest edits
   reach the shadow, and only bytes native code changed in the shadow reach the guest, code fields as the guest's own
   values (a guest address stays one). Any other struct is passed as is (FTS, FILE: host objects); after the call, code
   fields native code changed read as guest values only in memory the call cannot free and the host does not own: a guest
   image or the calling thread's guest stack. A by-value struct is converted in its own copy. A code field sharing storage
   with another member (a union) that holds guest code stops loudly: no single type to convert it with. */
template<class T> T to_host_fn(uint64_t g);
template<class T> uint64_t to_guest_fn(T p);
static const char* imp_name(int k) { return k >= 0 ? ENT[k].name : "(host function pointer)"; }
enum { CODE_MAX = 64, LEAF_MAX = 1024 };
struct CodeF { unsigned off; bool blk, shared; uint64_t (*mk)(uint64_t); uint64_t (*back)(uint64_t); };
struct CodeLay { unsigned size; int n; CodeF f[CODE_MAX]; signed char* cm; };   /* cm[i]: the code field starting at byte i, or -1 */
template<class U> uint64_t mk_fn(uint64_t g) { return to_u64(to_host_fn<U>(g)); }
template<class U> uint64_t back_fn(uint64_t h) { return to_guest_fn<U>(reinterpret_cast<U>((uintptr_t)h)); }
template<class V> constexpr bool code_rec() { if constexpr (is_rec<V>()) return REC<V>.code; else return false; }
template<class V> constexpr bool has_code() {                 /* a code pointer, block, or a record or array holding one */
  if constexpr (arr<V>::v) return has_code<typename rcv<typename arr<V>::e>::t>();
  else return fnp<V>::v || blk<V>::v || code_rec<V>();
}
struct LayW {                                                 /* the leaves of a record, as dump_struct lists them */
  const char* base; CodeLay* lay; unsigned size, lo[LEAF_MAX], hi[LEAF_MAX]; int nl = 0;
  void leaf(const void* p, unsigned sz) {
    if ((const char*)p < base || (const char*)p >= base + size) return;   /* a value dump_struct copied (a vector...): no storage */
    if (nl == LEAF_MAX) die("a struct with code-pointer fields and more than 1024 members reaches the host", sz);
    lo[nl] = (unsigned)((const char*)p - base); hi[nl++] = (unsigned)((const char*)p - base) + sz;
  }
  template<class E> void el(const E& e) {
    using U = typename rcv<E>::t;
    if constexpr (arr<U>::v) {                                /* elements holding code one by one, any other array one leaf */
      if constexpr (has_code<U>()) { for (int i = 0; i < arr<U>::n; i++) el(e[i]); }
      else leaf(&e, sizeof(U));
    }
    else if constexpr (code_rec<U>()) __builtin_dump_struct(&e, *this);
    else if constexpr (fnp<U>::v || blk<U>::v) {
      if (lay->n == CODE_MAX) die("a struct with more than 64 code-pointer fields reaches the host", sizeof(U));
      CodeF& f = lay->f[lay->n++];
      f.off = (unsigned)((const char*)&e - base); f.blk = blk<U>::v; f.shared = false;
      if constexpr (fnp<U>::v) { f.mk = &mk_fn<U>; f.back = &back_fn<U>; } else { f.mk = nullptr; f.back = nullptr; }
      leaf(&e, 8);
    } else leaf(&e, sizeof(U));
  }
  template<class... A> int operator()(const char*, const A&... a) {
    if constexpr (sizeof...(A) == 4) {
      using L = typename rcv<__type_pack_element<3, A...>>::t;
      if constexpr (arrp<L>::v || bptr<L>::v) el(*lastv(a...)); else el(lastv(a...));
    }
    return 0;
  }
};
/* the code fields of Q, walked once over zeroed storage; a code field is shared when any other member overlaps it */
template<class Q> const CodeLay& code_lay() {
  static const CodeLay* lay = [] {
    alignas(Q) static unsigned char raw[sizeof(Q)];
    CodeLay* L = (CodeLay*)calloc(1, sizeof(CodeLay));
    LayW* w = (LayW*)calloc(1, sizeof(LayW));
    w->base = (const char*)raw; w->lay = L; w->size = sizeof(Q);
    __builtin_dump_struct(reinterpret_cast<const Q*>(raw), *w);
    L->size = sizeof(Q);
    L->cm = (signed char*)malloc(sizeof(Q));
    memset(L->cm, -1, sizeof(Q));
    for (int i = L->n - 1; i >= 0; i--) {
      L->cm[L->f[i].off] = (signed char)i;
      int over = 0;
      for (int j = 0; j < w->nl; j++) over += w->lo[j] < L->f[i].off + 8 && L->f[i].off < w->hi[j];
      L->f[i].shared = over > 1;                              /* its own leaf is one */
    }
    free(w);
    return L;
  }();
  return *lay;
}
static uint64_t rd8(const void* p) { uint64_t v; memcpy(&v, p, 8); return v; }
static void wr8(void* p, uint64_t v) { memcpy(p, &v, 8); }  /* one 8-byte store: a racing reader sees the old or the new value */
[[noreturn]] static void union_stop(int k) {
  die_name("a struct handed to the host holds guest code in a function pointer that shares storage (a union): no single type "
           "to convert it with", imp_name(k));
}
static uint64_t code_in(const CodeF& f, uint64_t v, int k) {  /* a guest code-field value as native code may see it */
  if (f.shared) { if (guest_code(v) || (f.blk && gobjc_guest_block(v))) union_stop(k); return v; }
  if (f.blk) { if (v) gobjc_hostify(v); return v; }
  return guest_code(v) ? f.mk(v) : v;
}
static uint64_t code_out(const CodeF& f, uint64_t v) {        /* native's code-field value as the guest's own */
  return f.blk || v < 4096 || in_guest(v) || guest_code(v) ? v : f.back(v);
}
template<class T> void conv_local(T* v, int k) {              /* a by-value struct: its own copy is converted */
  if constexpr (is_rec<T>() && complete<T>::v) {
    if constexpr (__is_literal_type(T) && REC<T>.code) {
      const CodeLay& L = code_lay<T>();
      for (int i = 0; i < L.n; i++) wr8((char*)v + L.f[i].off, code_in(L.f[i], rd8((const char*)v + L.f[i].off), k));
    }
  }
}
struct Shadow { uint64_t g; const CodeLay* lay; unsigned char *s, *r; Shadow* next; };   /* s: native's copy, r: guest bytes last synced */
struct Bind { Shadow* sh; unsigned char* bl; bool out; int k; Bind* next; };   /* a shadow argument of a host call in flight; bl: the
                                                                                 shadow as last synced, a difference is native's write */
static pthread_mutex_t sh_mu = PTHREAD_MUTEX_INITIALIZER;   /* ponytail: one lock for every shadow; per-shadow locks if callbacks contend */
static Shadow* sh_tab[4096];
static unsigned char *sh_next, *sh_end;
static uint64_t sh_lo[256], sh_hi[256]; static int nsh_chunk;   /* the arena's chunks, for unshadow */
static __thread Bind* tls_binds;
static __thread bool tls_bsync;                               /* sh_mu is held on this thread: a signal handler's closure skips the sync */
static __thread uint64_t tls_stk_lo, tls_stk_hi;              /* the calling thread's guest stack */
static unsigned char* sh_alloc(size_t n) {                    /* sh_mu held */
  n = (n + 15) & ~(size_t)15;
  if (!sh_next || sh_next + n > sh_end) {
    size_t len = n > (1u << 20) ? n : (1u << 20);
    void* m = mmap(nullptr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (m == MAP_FAILED || nsh_chunk == 256) die("struct shadow arena exhausted", len);
    sh_next = (unsigned char*)m; sh_end = sh_next + len;
    sh_lo[nsh_chunk] = (uint64_t)(uintptr_t)m; sh_hi[nsh_chunk] = sh_lo[nsh_chunk] + len;
    __atomic_store_n(&nsh_chunk, nsh_chunk + 1, __ATOMIC_RELEASE);
  }
  unsigned char* p = sh_next; sh_next += n; return p;
}
/* units: a code field (8 bytes, converted) or one byte */
static void sync_in(Shadow* sh, unsigned char* bl, bool fresh, int k) {   /* guest -> shadow; sh_mu held */
  const CodeLay& L = *sh->lay; const unsigned char* g = (const unsigned char*)(uintptr_t)sh->g;
  for (unsigned i = 0; i < L.size;) {
    int c = L.cm[i]; unsigned w = c >= 0 ? 8 : 1;
    if (fresh || memcmp(g + i, sh->r + i, w)) {
      memcpy(sh->r + i, g + i, w);
      if (c >= 0) { uint64_t v = code_in(L.f[c], rd8(g + i), k); if (rd8(sh->s + i) != v) wr8(sh->s + i, v); }
      else sh->s[i] = g[i];
      if (bl) memcpy(bl + i, sh->s + i, w);
    }
    i += w;
  }
}
static void write_back(Bind* b) {                             /* shadow -> guest: native's writes only; sh_mu held */
  Shadow* sh = b->sh; const CodeLay& L = *sh->lay; unsigned char* g = (unsigned char*)(uintptr_t)sh->g;
  for (unsigned i = 0; i < L.size;) {
    int c = L.cm[i]; unsigned w = c >= 0 ? 8 : 1;
    if (memcmp(sh->s + i, b->bl + i, w)) {
      memcpy(b->bl + i, sh->s + i, w);
      if (c >= 0) wr8(g + i, code_out(L.f[c], rd8(sh->s + i))); else g[i] = sh->s[i];
      memcpy(sh->r + i, g + i, w);
    }
    i += w;
  }
}
static Shadow* shadow_of(uint64_t g, const CodeLay* lay, bool* fresh) {   /* sh_mu held */
  unsigned h = (unsigned)((g * 0x9E3779B97F4A7C15ULL) >> 52) & 4095;
  for (Shadow* s = sh_tab[h]; s; s = s->next) if (s->g == g && s->lay == lay) { *fresh = false; return s; }
  Shadow* s = (Shadow*)sh_alloc(sizeof(Shadow) + 2 * (size_t)lay->size + 16);
  s->s = (unsigned char*)s + ((sizeof(Shadow) + 15) & ~(size_t)15); s->r = s->s + lay->size;
  s->g = g; s->lay = lay; s->next = sh_tab[h]; sh_tab[h] = s; *fresh = true;
  return s;
}
/* a shadow address native code hands to guest code (a callback's argument, a result) -> the guest's own struct */
static uint64_t unshadow(uint64_t v) {
  for (int i = 0, n = __atomic_load_n(&nsh_chunk, __ATOMIC_ACQUIRE); i < n; i++)
    if (v - sh_lo[i] < sh_hi[i] - sh_lo[i]) {
      pthread_mutex_lock(&sh_mu);
      uint64_t g = v;
      for (int h = 0; h < 4096 && g == v; h++)
        for (Shadow* s = sh_tab[h]; s; s = s->next) if (v - (uint64_t)(uintptr_t)s->s < s->lay->size) { g = s->g + (v - (uint64_t)(uintptr_t)s->s); break; }
      pthread_mutex_unlock(&sh_mu);                           /* ponytail: a table walk per shadow pointer; index by address if hot */
      return g;
    }
  return v;
}
struct ShLock {                                               /* sh_mu for one sync on this thread */
  ShLock() { pthread_mutex_lock(&sh_mu); tls_bsync = true; }
  ~ShLock() { tls_bsync = false; pthread_mutex_unlock(&sh_mu); }
};
static void binds_out() {                                     /* host -> guest crossing: native's writes so far reach the guest */
  if (!tls_binds || tls_bsync) return;
  ShLock l;
  for (Bind* b = tls_binds; b; b = b->next) if (b->out) write_back(b);
}
/* guest -> host crossing: the guest's edits reach the shadows. ponytail: a guest struct the guest itself frees in a callback
   of the very call it was passed to is read once more here; hook the guest's free() if that ever happens */
static void binds_in() {
  if (!tls_binds || tls_bsync) return;
  ShLock l;
  for (Bind* b = tls_binds; b; b = b->next) sync_in(b->sh, b->bl, false, b->k);
}
static bool guest_owned(uint64_t p, unsigned n) {             /* memory a host call cannot free and the host does not own */
  return in_guest(p) || (p >= tls_stk_lo && p + n <= tls_stk_hi);
}
/* ---- guest (AAPCS64, Apple stack packing) -> host: read arguments, write the return value ----
   Apple arm64: a 16-byte-aligned aggregate may start in an odd x register (standard AAPCS64 rounds up to even);
   on the stack it is 16-byte aligned. HFA/HVA records (structs and unions) and short vectors go in v registers. */
struct Rd { CPU* c; int g, v; uint64_t sa; int k; };
static inline uint64_t rd_stk(Rd& r, uint64_t size, uint64_t align) {
  r.sa = (r.sa + align - 1) & ~(align - 1); uint64_t a = r.sa; r.sa += size; return a;
}
static uint64_t rd_x(Rd& r) {
  uint64_t v;
  if (r.g < 8) v = r.c->X[r.g++]; else memcpy(&v, (void*)(uintptr_t)rd_stk(r, 8, 8), 8);
  return v;
}
/* one aggregate: an HFA/HVA (h.n > 0) in v registers, up to 16 bytes in x registers, larger ones by reference */
static void rd_agg(Rd& r, void* d, unsigned long sz, unsigned long al, Hfa h) {
  if (h.n > 0) {
    if (r.v + h.n <= 8) { for (int i = 0; i < h.n; i++) memcpy((char*)d + i * h.base, &r.c->V[r.v + i], h.base); r.v += h.n; }
    else { r.v = 8; memcpy(d, (void*)(uintptr_t)rd_stk(r, sz, al), sz); }
  } else if (sz <= 16) {
    int n = (int)((sz + 7) / 8);
    if (r.g + n <= 8) { memcpy(d, &r.c->X[r.g], sz); r.g += n; }
    else { r.g = 8; memcpy(d, (void*)(uintptr_t)rd_stk(r, n * 8, al > 8 ? 16 : 8), sz); }
  } else memcpy(d, (void*)(uintptr_t)rd_x(r), sz);
}
static Hfa hfa_rt(const Rec& r, unsigned long sz) {          /* run-time class (KCLS) */
  if (r.ldbl) die("a C++ class holding a long double crosses the boundary (guest 64-bit, host 80-bit x87); size", sz);
  return r.bad ? Hfa{0, 0} : Hfa{r.base, r.n};
}
/* run-time half of the long double check (LdSig): a non-literal class reached by address (pointer, reference,
   non-trivial value) is walked once, on its bridge's first call or its closure's creation */
template<class T> void ldbl_rt() {
  using U = typename rcv<typename deref<T>::t>::t;
  using P = typename cond<__is_pointer(U), typename rmp<U>::t, U>::t;
  if constexpr (is_rec<P>() && complete<P>::v)                /* nested: an incomplete P never reaches the traits */
    if constexpr (!ct_rec<P>() && (is_ref<T>::v || __is_pointer(U) || kind<U>() == KNTRIV))
      if (rec_rt<P>().ldbl) die("a C++ class holding a long double crosses the boundary by address (guest 64-bit, host 80-bit x87); size", sizeof(P));
}
/* a guest object of an abstract class (a host interface) handed to native code must already carry a patched vtable
   (GD_VTABS): an unpatched one would make native code jump to a guest address, so stop here instead */
static void chk_vptr(uint64_t o) {
  if (!o) return;
  uint64_t vp = *(const uint64_t*)(uintptr_t)o;
  if (!in_guest(vp)) return;                                  /* native object */
  uint64_t s0 = *(const uint64_t*)(uintptr_t)vp;
  if (in_guest(s0) || s0 - GD_IMPORT_BASE < (uint64_t)NIMP * GD_IMP_SLOT) die("guest object with an unpatched vtable passed to native code; vptr", vp);
}
template<class T, class = void> struct abs_ptr { static constexpr bool v = false; };
template<class T> struct abs_ptr<T*, decltype((void)sizeof(T))> { static constexpr bool v = __is_abstract(T); };
template<class T> T to_host_fn(uint64_t g);
template<class T> uint64_t to_guest_fn(T p);
template<class T> T get(Rd& r) {
  constexpr int k = kind<T>();
  if constexpr (k == KCLS) {                                  /* fill raw storage (no constructor), copy out (trivial) */
    alignas(T) unsigned char b[sizeof(T)];
    rd_agg(r, b, sizeof(T), alignof(T), hfa_rt(rec_rt<T>(), sizeof(T)));
    return *reinterpret_cast<T*>(b);
  } else {
    static_assert(k != KNTRIV, "a non-trivial-for-calls value is read through hold()");
    T v{};
    if constexpr (k == KINT || k == KPTR) {
      if (r.g < 8) memcpy(&v, &r.c->X[r.g++], sizeof(T));
      else memcpy(&v, (void*)(uintptr_t)rd_stk(r, sizeof(T), sizeof(T)), sizeof(T));
      if constexpr (__is_same(T, gd_id)) gobjc_hostify((uint64_t)(uintptr_t)v);   /* a guest block passed as an object */
      if constexpr (abs_ptr<T>::v) chk_vptr((uint64_t)(uintptr_t)v);
    } else if constexpr (k == KF32) {
      if (r.v < 8) v = r.c->V[r.v++].f32[0]; else memcpy(&v, (void*)(uintptr_t)rd_stk(r, 4, 4), 4);
    } else if constexpr (k == KF64) {
      if (r.v < 8) v = r.c->V[r.v++].f64[0]; else memcpy(&v, (void*)(uintptr_t)rd_stk(r, 8, 8), 8);
    } else if constexpr (k == KF80) {
      v = (long double)get<double>(r);
    } else if constexpr (k == KHFA) {
      rd_agg(r, &v, sizeof(T), alignof(T), hfa<T>());
    } else if constexpr (k == KSMALL || k == KBIG) {
      rd_agg(r, &v, sizeof(T), alignof(T), Hfa{0, 0});
      conv_local<T>(&v, r.k);
    } else if constexpr (k == KFNPTR) {
      v = to_host_fn<T>(rd_x(r));
    } else if constexpr (k == KBLK) {
#if __OBJC__
      uint64_t b = rd_x(r); gobjc_hostify(b, gd_benc<T>::get()); memcpy((void*)&v, &b, 8);
#else
      uint64_t b = rd_x(r); gobjc_hostify(b); memcpy((void*)&v, &b, 8);
#endif
    } else if constexpr (k == KEMPTY) {
    } else die("import parameter type has no AAPCS64 mapping (long vector, va_list, int128, long double complex)", sizeof(T));
    return v;
  }
}
static void ret_agg(CPU* c, const void* s, unsigned long sz, Hfa h) {
  if (h.n > 0) for (int i = 0; i < h.n; i++) { memset(&c->V[i], 0, 16); memcpy(&c->V[i], (const char*)s + i * h.base, h.base); }
  else if (sz <= 16) { uint64_t t[2] = {0, 0}; memcpy(t, s, sz); c->X[0] = t[0]; c->X[1] = t[1]; }
  else memcpy((void*)(uintptr_t)c->X[8], s, sz);
}
template<class T> void put_ret(CPU* c, T v) {
  constexpr int k = kind<T>();
  if constexpr (k == KINT) c->X[0] = to_u64(v);
  else if constexpr (k == KPTR) c->X[0] = unshadow(to_u64(v));   /* a shadow handed back is the guest's own struct */
  else if constexpr (k == KBLK) memcpy(&c->X[0], (const void*)&v, 8);   /* a host block: the guest calls it via dispatch */
  else if constexpr (k == KFNPTR) c->X[0] = to_guest_fn<T>(v);
  else if constexpr (k == KF32) { memset(&c->V[0], 0, 16); c->V[0].f32[0] = v; }
  else if constexpr (k == KF64 || k == KF80) { memset(&c->V[0], 0, 16); c->V[0].f64[0] = (double)v; }
  else if constexpr (k == KHFA) ret_agg(c, &v, sizeof(T), hfa<T>());
  else if constexpr (k == KSMALL || k == KBIG) ret_agg(c, &v, sizeof(T), Hfa{0, 0});
  else if constexpr (k == KCLS) ret_agg(c, &v, sizeof(T), hfa_rt(rec_rt<T>(), sizeof(T)));
  else if constexpr (k == KEMPTY) (void)v;
  else die("import return type has no AAPCS64 mapping", sizeof(T));
}

/* ---- host -> guest (closures): write arguments, read the return value ---- */
struct Wr { CPU* c; int g, v; uint64_t sa, lim, copy, copy_lim; };
static inline uint64_t wr_stk(Wr& w, uint64_t size, uint64_t align) {
  w.sa = (w.sa + align - 1) & ~(align - 1); uint64_t a = w.sa; w.sa += size;
  if (w.sa > w.lim) die("closure: stack arguments exceed the reserved area", w.sa);
  return a;
}
static void wr_x(Wr& w, uint64_t x) { if (w.g < 8) w.c->X[w.g++] = x; else memcpy((void*)(uintptr_t)wr_stk(w, 8, 8), &x, 8); }
static void wr_agg(Wr& w, const void* s, unsigned long sz, unsigned long al, Hfa h) {
  if (h.n > 0) {
    if (w.v + h.n <= 8) {
      for (int i = 0; i < h.n; i++) { memset(&w.c->V[w.v + i], 0, 16); memcpy(&w.c->V[w.v + i], (const char*)s + i * h.base, h.base); }
      w.v += h.n;
    } else { w.v = 8; memcpy((void*)(uintptr_t)wr_stk(w, sz, al), s, sz); }
  } else if (sz <= 16) {
    int n = (int)((sz + 7) / 8);
    uint64_t t[2] = {0, 0}; memcpy(t, s, sz);
    if (w.g + n <= 8) { for (int i = 0; i < n; i++) w.c->X[w.g + i] = t[i]; w.g += n; }
    else { w.g = 8; memcpy((void*)(uintptr_t)wr_stk(w, n * 8, al > 8 ? 16 : 8), t, n * 8); }
  } else {                                                    /* a copy the callee owns, passed by address */
    w.copy = (w.copy + 15) & ~15ULL;
    if (w.copy + sz > w.copy_lim) die("closure: by-reference copies exceed the reserved area", sz);
    memcpy((void*)(uintptr_t)w.copy, s, sz); uint64_t p = w.copy; w.copy += sz;
    wr_x(w, p);
  }
}
template<class T> void put(Wr& w, T v) {
  constexpr int k = kind<T>();
  if constexpr (k == KINT || k == KPTR || k == KFNPTR) {
    uint64_t u = 0;
    if constexpr (k == KFNPTR) u = to_guest_fn<T>(v); else if constexpr (k == KPTR) u = unshadow(to_u64(v)); else u = to_u64(v);
    if (w.g < 8) w.c->X[w.g++] = u; else memcpy((void*)(uintptr_t)wr_stk(w, sizeof(T), sizeof(T)), &u, sizeof(T));
  } else if constexpr (k == KBLK) {
    uint64_t u; memcpy(&u, (const void*)&v, 8); wr_x(w, u);
  } else if constexpr (k == KF32) {
    if (w.v < 8) { memset(&w.c->V[w.v], 0, 16); w.c->V[w.v++].f32[0] = v; }
    else memcpy((void*)(uintptr_t)wr_stk(w, 4, 4), &v, 4);
  } else if constexpr (k == KF64) {
    if (w.v < 8) { memset(&w.c->V[w.v], 0, 16); w.c->V[w.v++].f64[0] = v; }
    else memcpy((void*)(uintptr_t)wr_stk(w, 8, 8), &v, 8);
  } else if constexpr (k == KF80) {
    put<double>(w, (double)v);
  } else if constexpr (k == KHFA) {
    wr_agg(w, &v, sizeof(T), alignof(T), hfa<T>());
  } else if constexpr (k == KSMALL || k == KBIG) {
    wr_agg(w, &v, sizeof(T), alignof(T), Hfa{0, 0});
  } else if constexpr (k == KCLS) {
    wr_agg(w, &v, sizeof(T), alignof(T), hfa_rt(rec_rt<T>(), sizeof(T)));
  } else if constexpr (k == KEMPTY) {
  } else die("closure parameter type has no AAPCS64 mapping", sizeof(T));
}
template<class T> void put_arg(Wr& w, T& v) {                 /* references and non-trivial values go by address */
  if constexpr (is_ref<T>::v) wr_x(w, (uint64_t)(uintptr_t)&v);
  else if constexpr (kind<T>() == KNTRIV) wr_x(w, (uint64_t)(uintptr_t)&v);
  else put<typename rcv<T>::t>(w, v);
}
template<class T> T get_ret(CPU* c, const void* sret) {
  constexpr int k = kind<T>();
  if constexpr (k == KCLS) {
    alignas(T) unsigned char b[sizeof(T)];
    Hfa h = hfa_rt(rec_rt<T>(), sizeof(T));
    if (h.n > 0) for (int i = 0; i < h.n; i++) memcpy(b + i * h.base, &c->V[i], h.base);
    else memcpy(b, sizeof(T) <= 16 ? (const void*)&c->X[0] : sret, sizeof(T));
    return *reinterpret_cast<T*>(b);
  } else {
    T v{};
    if constexpr (k == KINT || k == KPTR || k == KSMALL) {
      if constexpr (__is_same(T, gd_id)) gobjc_hostify(c->X[0]);   /* a guest block returned as an object */
      memcpy(&v, &c->X[0], sizeof(T));
    }
    else if constexpr (k == KFNPTR) v = to_host_fn<T>(c->X[0]);
    else if constexpr (k == KBLK) { gobjc_hostify(c->X[0]); memcpy((void*)&v, &c->X[0], 8); }
    else if constexpr (k == KF32) v = c->V[0].f32[0];
    else if constexpr (k == KF64) v = c->V[0].f64[0];
    else if constexpr (k == KF80) v = (long double)c->V[0].f64[0];
    else if constexpr (k == KHFA) { constexpr Hfa h = hfa<T>(); for (int i = 0; i < h.n; i++) memcpy((char*)&v + i * h.base, &c->V[i], h.base); }
    else if constexpr (k == KBIG) memcpy(&v, sret, sizeof(T));
    else if constexpr (k == KEMPTY) {}
    else die("closure return type has no AAPCS64 mapping", sizeof(T));
    return v;
  }
}
template<class T> constexpr unsigned long sret_size() { if constexpr (kind<T>() == KBIG || kind<T>() == KCLS) return sizeof(T); else return 1; }
/* structs carrying function pointers (gen/v8_marshal.inc specializes these): Fix<T>::in turns the guest callback
   addresses of a host-side copy into closures before native code sees them; After<T>::run converts guest callbacks the
   guest wrote into a native argument object during a closure (WeakCallbackInfo::SetSecondPassCallback) */
template<class T> struct Fix { static constexpr bool on = false; static void in(T&) {} };
template<class T> struct After { static void run(const T&) {} };
template<class F> void fix_fn(F& f) { f = to_host_fn<F>((uint64_t)(uintptr_t)f); }
struct CbScope {                                              /* undone on every exit, a C++ exception or longjmp included */
  CPU* prev; GStack st; GStack* own; uint64_t lo = tls_stk_lo, hi = tls_stk_hi;
  ~CbScope() {
    tls_cur = prev;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);                  /* restore CPU before unwinding TLS bounds or releasing stack */
    tls_stk_lo = lo; tls_stk_hi = hi;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (own) own->busy = 0;
    gstack_free(st);
  }
};
static void stk_enter(const GStack& s) {
  tls_stk_lo = (uint64_t)(uintptr_t)s.base; tls_stk_hi = tls_stk_lo + s.len;
  __atomic_signal_fence(__ATOMIC_SEQ_CST);                    /* publish bounds before tls_cur points into this stack */
}
/* run guest code at g on a fresh frame: x8 = indirect result address, `write` places the arguments */
template<class W> void enter_guest_w(CPU& nc, void* x8, uint64_t g, W&& write) {
  memset(&nc, 0, sizeof nc);
  {
    CbScope s{tls_cur, GStack{nullptr, 0, 0, 0}, nullptr};
    CPU* prev = s.prev;
    if (!prev) {                                              /* host-owned thread: cached stack, fresh one if busy */
      s.own = cb_stack();
      if (s.own->busy) { s.own = nullptr; s.st = gstack(GD_CB_STACK); }
      else { s.own->busy = 1; __atomic_signal_fence(__ATOMIC_SEQ_CST); }
      stk_enter(s.own ? *s.own : s.st);
    }
    uint64_t top = prev ? ((prev->SP - GD_REDZONE) & ~15ULL) : s.own ? s.own->top : s.st.top;
    /* To the guest the host frames are one call: callee-saved registers and fp continue from the guest caller, and the
       sentinel frame returns to the caller's lr at its sp, so the guest unwinder walks from the callback on into the
       caller's frames (a C++ exception crosses qsort and the like; an ObjC one goes to the host frames first). */
    if (prev) {
      for (int i = 19; i <= 29; i++) nc.X[i] = prev->X[i];
      for (int i = 8; i < 16; i++) nc.V[i].u64[0] = prev->V[i].u64[0];
    }
    seg_start(&nc, top, prev ? prev->SP : 0, prev ? prev->X[30] : 0);
    const uint64_t entry_sp = nc.SP;
    Wr w{&nc, 0, 0, nc.SP, nc.SP + GD_ARGS, nc.SP + GD_ARGS, nc.SP + GD_ARGS + GD_COPY};
    nc.X[8] = (uint64_t)(uintptr_t)x8;
    write(w);
    tls_cur = &nc;
    binds_out();                                              /* struct shadows of host calls in flight on this thread */
    try { dispatch(&nc, g); guest_returned(&nc); }
    catch (GuestResume& r) {
      if (r.pc == GD_SENTINEL && r.sp == entry_sp) gobjc_boundary_throw();
      throw;
    }
    binds_in();
  }
}
/* the same with typed arguments in order, then After<> on each one */
template<class... A> void enter_guest(CPU& nc, void* x8, uint64_t g, A&... a) {
  enter_guest_w(nc, x8, g, [&](Wr& w) { int order[] = {0, (put_arg<A>(w, a), 0)...}; (void)order; });   /* left-to-right */
  int post[] = {0, (After<typename rcv<typename deref<A>::t>::t>::run(a), 0)...};
  (void)post;
}
template<class R, class... A> R call_guest(uint64_t g, A&... a) {
  using RT = typename rcv<R>::t;
  CPU nc;
  alignas(16) unsigned char sret[sret_size<RT>()];
  enter_guest<A...>(nc, sret, g, a...);
  if constexpr (!__is_same(RT, void)) return get_ret<RT>(&nc, sret);
}

struct Direct { template<class R, class... A> static R run(uint64_t g, A&... a) { return call_guest<R, A...>(g, a...); } };
/* Pool<F, How>: the typed entry of closures of type F (one shared stub table, see CSLOT) */
template<class F, class How = Direct> struct Pool;
template<class R, class... A, class How> struct Pool<R (*)(A...), How> {
  using P = R (*)(A...);
  using RT = typename rcv<R>::t;
  static R entry(A... a) { uint64_t g = cpop()->guest; return How::template run<R, A...>(g, a...); }
  /* a non-trivial result is built by the guest straight into the native caller's result object. SysV: hidden pointer in
     rdi, returned in rax, i.e. the machine signature of RT* (RT*, A...). */
  static RT* entry_sret(RT* ret, A... a) { uint64_t g = cpop()->guest; CPU nc; enter_guest<A...>(nc, ret, g, a...); return ret; }
  static P get(uint64_t g) {
    void* e;
    if constexpr (kind<RT>() == KNTRIV) e = reinterpret_cast<void*>(&entry_sret); else e = reinterpret_cast<void*>(&entry);
    int n = __atomic_load_n(&ncslot, __ATOMIC_ACQUIRE);
    for (int i = 0; i < n && i < GD_MAX_CLOSURES; i++)        /* ponytail: linear scan per conversion; index (entry, guest) if hot */
      if (__atomic_load_n(&CSLOT[i].guest, __ATOMIC_ACQUIRE) == g && CSLOT[i].entry == e) return reinterpret_cast<P>(CSTUB + i * CSTUB_SZ);
    int ld[] = {0, (ldbl_rt<A>(), 0)...}; (void)ld; ldbl_rt<R>();
    int i = __atomic_fetch_add(&ncslot, 1, __ATOMIC_ACQ_REL); /* a racing twin may take a second slot: both are correct */
    if (i >= GD_MAX_CLOSURES) die("closure table full (GD_MAX_CLOSURES)", g);
    CSLOT[i].entry = e; __atomic_store_n(&CSLOT[i].guest, g, __ATOMIC_RELEASE);
    return reinterpret_cast<P>(CSTUB + i * CSTUB_SZ);
  }
};
template<class T> T to_host_fn(uint64_t g) {
  if (!g) return nullptr;
  /* An import without a host function of the guest's type (long double math as double, specials, per-library and
     undeclared names) becomes a closure that calls the import through its own bridge. */
  if (int k = import_slot(g); k >= 0) {
    if (ENT[k].hostfn) return reinterpret_cast<T>(ENT[k].hostfn);
    if constexpr (fnp<T>::plain) return reinterpret_cast<T>(Pool<typename fx<T>::t>::get(g));   /* a function effect (fx) is not part of the closure */
    else die_name("import passed as a variadic or noexcept callback has no plain host function", ENT[k].name);
  }
  if (int h = handle_index(g); h >= 0) {
    if (HND[h].ui) die_name(GD_UI_MARK ": a host function pointer into this framework handed to native code", HND[h].ui);
    return reinterpret_cast<T>(HND[h].fn);
  }
  if (in_guest(g)) {
    if constexpr (fnp<T>::plain) return reinterpret_cast<T>(Pool<typename fx<T>::t>::get(g));   /* a function effect (fx) is not part of the closure */
    else die("guest callback with a variadic or noexcept signature", g);
  }
  return reinterpret_cast<T>((uintptr_t)g);                   /* SIG_IGN-style constant or raw host pointer */
}
/* host code address -> the guest-side address it stands for: a closure -> its guest function, an import's host function
   -> its import slot (patched vtable slots and callbacks that native code hands back); 0 if neither */
static uint64_t host_target(uint64_t a) {
  if (uint64_t g = rev_find(a)) return g;
  for (int k = 0; k < NIMP; k++) if (ENT[k].hostfn && (uint64_t)(uintptr_t)ENT[k].hostfn == a) return GD_IMPORT_BASE + (uint64_t)k * GD_IMP_SLOT;
  return 0;
}

/* C++ parameters. T& / T&& and a non-trivial-for-calls T arrive as a pointer in the next x slot. References bind to the
   guest's own object. A non-trivial by-value T is the guest caller's object itself (Itanium: the caller constructs and
   destroys it): the host function is called through an ABI-identical type with T* in that position (SysV passes such a
   T as an INTEGER-class pointer), so no move or destructor is added. */
template<class T> struct Hold { T v; T&& take() { return static_cast<T&&>(v); } };
template<class T> struct HoldP { T* p; T&& take() { return static_cast<T&&>(*p); } };
template<class T> struct HoldN { T* p; T* take() { return p; } };
template<class T> struct HoldR { T* p; T& take() { return *p; } };
template<class T> struct HoldC { alignas(T) unsigned char b[sizeof(T)]; T& take() { return *reinterpret_cast<T*>(b); } };
template<class T> constexpr bool code_rec_ptr() {             /* a pointer to a struct with code-pointer fields */
  if constexpr (__is_pointer(T)) {
    using Q = typename rmp<T>::t;
    if constexpr (is_rec<Q>() && complete<Q>::v) { if constexpr (__is_literal_type(Q)) return REC<Q>.code; }
  }
  return false;
}
template<class T> struct cptr { static constexpr bool v = false; };
template<class Q> struct cptr<const Q*> { static constexpr bool v = true; };
template<class Q> struct cptr<const volatile Q*> { static constexpr bool v = true; };
/* a pointer to a struct with code fields (see code_lay): st 1, the shadow is what native code gets (bound to this thread
   while the call runs, synced back when it ends); st 2, the guest's own pointer, whose changed code fields read as guest
   values after the call (guest_owned memory); st 0, the guest's own pointer, nothing after the call */
template<class T> struct HoldS {
  using Q = typename rmp<T>::t;
  T v; Bind b; unsigned char st; bool taken;
  uint64_t pre[CODE_MAX];
  alignas(16) unsigned char bl[sizeof(Q)];
  T take() {                                                  /* the call starts: this object no longer moves */
    taken = true;
    if (st == 1) { b.bl = bl; b.next = tls_binds; tls_binds = &b; }
    return v;
  }
  ~HoldS() {
    if (!taken) return;
    if (st == 1) {
      ShLock l;
      if (b.out) write_back(&b);
      for (Bind** p = &tls_binds; *p; p = &(*p)->next) if (*p == &b) { *p = b.next; break; }
    } else if (st == 2) {
      const CodeLay& L = code_lay<Q>();
      unsigned char* g = (unsigned char*)(uintptr_t)to_u64(v);
      for (int i = 0; i < L.n; i++)
        if (uint64_t x = rd8(g + L.f[i].off); x != pre[i])
          if (uint64_t o = code_out(L.f[i], x); o != x) wr8(g + L.f[i].off, o);
    }
  }
};
template<class T> void hold_s(HoldS<T>& h, Rd& r) {
  using Q = typename rmp<T>::t;
  h.st = 0; h.taken = false; h.v = get<T>(r);
  if (!h.v) return;
  const CodeLay& L = code_lay<Q>();
  uint64_t p = to_u64(h.v);
  if constexpr (__is_same(Q, malloc_zone_t)) {                /* libmalloc's default zone (SQLite's malloc_zone_malloc): host */
    static const uint64_t def = to_u64(malloc_default_zone());   /* slots only, nothing to shadow */
    if (p == def) return;
  }
  bool need = false;
  for (int i = 0; i < L.n; i++) {
    uint64_t x = rd8((const char*)(uintptr_t)p + L.f[i].off);
    h.pre[i] = x;
    if (L.f[i].shared || L.f[i].blk) code_in(L.f[i], x, r.k);   /* a union with guest code stops; a block becomes host-callable */
    else need = need || guest_code(x);
  }
  if (need) {
    ShLock l;
    bool fresh;
    Shadow* sh = shadow_of(p, &L, &fresh);
    sync_in(sh, nullptr, fresh, r.k);
    memcpy(h.bl, sh->s, sizeof(Q));
    h.b = Bind{sh, nullptr, !cptr<T>::v, r.k, nullptr};
    h.v = reinterpret_cast<T>((uintptr_t)sh->s); h.st = 1;
  } else if (!cptr<T>::v && guest_owned(p, sizeof(Q))) h.st = 2;
}
template<class T> struct HoldOf {
  using t = typename cond<kind<T>() == KNTRIV, HoldN<T>, typename cond<code_rec_ptr<T>(), HoldS<T>, Hold<T>>::t>::t;
};
template<class T> struct HoldOf<T&> { using t = typename cond<Fix<typename rcv<T>::t>::on, HoldC<typename rcv<T>::t>, HoldR<T>>::t; };
template<class T> struct HoldOf<T&&> { using t = HoldP<T>; };
template<class A, bool = !is_ref<A>::v && kind<A>() == KNTRIV> struct AbiP { using t = A; };  /* as the host call passes it */
template<class A> struct AbiP<A, true> { using t = A*; };
template<class T> typename HoldOf<T>::t hold(Rd& r) {
  using H = typename HoldOf<T>::t;
  using D = typename rcv<typename deref<T>::t>::t;
  if constexpr (Fix<D>::on) {
    static_assert(!is_ref<T>::v || __is_same(typename deref<T>::t, const D), "callback struct by non-const reference");
    static_assert(kind<D>() != KNTRIV || is_ref<T>::v, "callback struct as a non-trivial value");
  }
  if constexpr (is_ref<T>::v && Fix<D>::on) {                 /* byte view of the guest object; no host ctor/dtor runs */
    H h; memcpy(h.b, (const void*)(uintptr_t)rd_x(r), sizeof(D)); Fix<D>::in(h.take()); return h;
  } else if constexpr (is_ref<T>::v || kind<T>() == KNTRIV) return H{(typename deref<T>::t*)(uintptr_t)rd_x(r)};
  else if constexpr (code_rec_ptr<T>()) { H h; hold_s<T>(h, r); return h; }
  else { H h{get<T>(r)}; Fix<D>::in(h.v); return h; }
}

/* ---- generic bridge: decode in order into a tuple, call the host function, encode the result ---- */
template<int I, class T> struct Leaf { T v; };
template<class S, class... A> struct Tup;
template<int... I, class... A> struct Tup<Seq<I...>, A...> : Leaf<I, A>... {};
template<class R, class... A> struct InvImpl {
  template<int... I> static void go(CPU* c, int k, R (*f)(A...), Seq<I...>) {
    int ld[] = {0, (ldbl_rt<A>(), 0)...}; (void)ld; ldbl_rt<R>();
    Rd r{c, 0, 0, c->SP, k};
    Tup<Seq<I...>, typename HoldOf<typename rcv<A>::t>::t...> t{{hold<typename rcv<A>::t>(r)}...};
    using RT = typename rcv<R>::t;
    using FP = R (*)(typename AbiP<A>::t...);
    FP fp = reinterpret_cast<FP>(f);
    /* a struct shadow (HoldS) syncs back when t goes out of scope, after the result is written */
    if constexpr (__is_same(R, void)) fp(static_cast<Leaf<I, typename HoldOf<typename rcv<A>::t>::t>&>(t).v.take()...);
    else if constexpr (is_ref<R>::v) {                        /* a reference result is its address */
      auto&& x = fp(static_cast<Leaf<I, typename HoldOf<typename rcv<A>::t>::t>&>(t).v.take()...);
      c->X[0] = unshadow((uint64_t)(uintptr_t)&x);
    }
    else if constexpr (kind<RT>() == KNTRIV) {                /* built in the guest's x8 buffer. SysV: hidden result */
      using FS = RT* (*)(RT*, typename AbiP<A>::t...);        /* pointer first, returned in rax (RT may be incomplete) */
      reinterpret_cast<FS>(f)((RT*)(uintptr_t)c->X[8], static_cast<Leaf<I, typename HoldOf<typename rcv<A>::t>::t>&>(t).v.take()...);
    }
    else { RT rv = fp(static_cast<Leaf<I, typename HoldOf<typename rcv<A>::t>::t>&>(t).v.take()...); put_ret<RT>(c, rv); }
  }
  template<auto F> static void call(CPU* c, int k) { go(c, k, (R (*)(A...))F, MakeSeq<(int)sizeof...(A)>{}); }
  static void call_rt(CPU* c, void* f) { go(c, -1, reinterpret_cast<R (*)(A...)>(f), MakeSeq<(int)sizeof...(A)>{}); }
};
struct InvVariadic {
  template<auto F> static void call(CPU*, int k) { die_name("variadic import has no bridge", ENT[k].name); }
  static void call_rt(CPU*, void* f) { die("call through a variadic host function pointer (no bridge)", (uint64_t)(uintptr_t)f); }
};
template<class F> struct Inv;
template<class R, class... A> struct Inv<R (*)(A...)> : InvImpl<R, A...> {};
template<class R, class... A> struct Inv<R (*)(A...) noexcept> : InvImpl<R, A...> {};
template<class R, class... A> struct Inv<R (*)(A..., ...)> : InvVariadic {};
template<class R, class... A> struct Inv<R (*)(A..., ...) noexcept> : InvVariadic {};
template<class R, class... A> struct Inv<__attribute__((noreturn)) R (*)(A...)> : InvImpl<R, A...> {};  /* __dead2: exit, abort */
template<class R, class... A> struct Inv<__attribute__((noreturn)) R (*)(A..., ...)> : InvVariadic {};
#if __has_attribute(nonblocking)
template<class R, class... A> struct Inv<R (*)(A...) [[clang::nonblocking]]> : InvImpl<R, A...> {};   /* CA_REALTIME_API imports */
#endif

template<class T> uint64_t to_guest_fn(T p) {                 /* void(*)(void) is the generic code pointer (IMP): untyped */
  if constexpr (!__is_same(typename fx<T>::t, T)) return to_guest_fn<typename fx<T>::t>(reinterpret_cast<typename fx<T>::t>(p));
  else if constexpr (__is_same(T, void (*)(void))) return code_to_guest(to_u64(p), nullptr);
  else return code_to_guest(to_u64(p), &Inv<T>::call_rt);
}

/* guest classes implementing host interfaces (GD_VTABS): each interface slot of the guest vtable is rewritten in place,
   once, to a native closure of that slot's signature, so native code can call through it; the guest's own virtual calls
   then reach the closure address and dispatch() maps it back (host_target). The image is found by content. */
template<class P> uint64_t vmk(uint64_t g) { return (uint64_t)(uintptr_t)to_host_fn<P>(g); }
static void vpatch_all() {
  for (int i = 0; i < GD_NVTAB; i++) {
    const VTab& t = GD_VTABS[i]; uint64_t* hit = nullptr;
    for (int k = 0; k < NIMG; k++) {
      uint64_t a = t.vptr + IMG[k].slide, s = a + 8 * (uint64_t)t.chk;
      if (s - IMG[k].lo < IMG[k].size && *(const uint64_t*)(uintptr_t)s == t.chk_target + IMG[k].slide) {
        if (hit) die_name("vtable patch: more than one guest image matches", t.iface);
        hit = (uint64_t*)(uintptr_t)a;
      }
    }
    if (!hit) die_name("vtable patch: no guest image holds the catalogued vtable", t.iface);
    for (int j = 0; j < t.n; j++) hit[t.s[j].slot] = t.s[j].mk(hit[t.s[j].slot]);
  }
}
/* native vtable slots the guest may call (GD_NSLOTS): native function address -> typed bridge, filled once at start from
   the host libraries' own vtables. A slot that differs from the build-time catalog means another library build: stop. */
enum { NMAP_N = 1 << 15 };
static uint64_t nmap_k[NMAP_N];
static const NSlot* nmap_v[NMAP_N];
static unsigned nmap_h(uint64_t a) { return (unsigned)((a * 0x9E3779B97F4A7C15ULL) >> 49) & (NMAP_N - 1); }
static const NSlot* native_slot(uint64_t a) {                 /* acquire the key, then its value (nslot_add publishes at run time) */
  for (unsigned i = nmap_h(a);; i = (i + 1) & (NMAP_N - 1)) {
    uint64_t k = __atomic_load_n(&nmap_k[i], __ATOMIC_ACQUIRE);
    if (!k) return nullptr;
    if (k == a) return __atomic_load_n(&nmap_v[i], __ATOMIC_RELAXED);
  }
}
static void nslots_resolve() {
  if (GD_NNSLOT > NMAP_N / 2) die("native vtable slot table too large", (uint64_t)GD_NNSLOT);
  const char* hold = getenv("GDYLD_TEST_WITHHOLD_NSLOT");    /* test hook: slots whose signature contains it stay unbridged */
  for (int i = 0; i < GD_NNSLOT; i++) {
    const NSlot& s = GD_NSLOTS[i];
    if (hold && *hold && strstr(s.sig, hold)) continue;
    void* h = dlopen(s.lib, RTLD_LAZY | RTLD_NOLOAD);
    void* an = h ? dlsym(h, s.anchor) : nullptr;
    if (!an) die_name("native vtable catalog: host library or its anchor symbol not loaded", s.lib);
    uint64_t slide = (uint64_t)(uintptr_t)an - s.anchor_addr;
    uint64_t fn = *(const uint64_t*)(uintptr_t)(s.addr + slide);
    uint64_t want = s.target ? s.target + slide : (uint64_t)(uintptr_t)dlsym(RTLD_DEFAULT, s.sym + 1);
    if (fn != want) die_name("native vtable slot differs from the build-time catalog (another host library build)", s.sig);
    unsigned j = nmap_h(fn);
    while (nmap_k[j] && nmap_k[j] != fn) j = (j + 1) & (NMAP_N - 1);
    if (!nmap_k[j]) { nmap_k[j] = fn; nmap_v[j] = &s; }       /* identical-code-folded twins: the first signature wins */
  }
}
/* a native slot learnt at run time (gmedia.hpp: a host library's object the guest got); readers stay lock-free: the value
   is published before its key. The same address with another bridge stops loudly, unless keep: then the first bridge stays. */
static pthread_mutex_t nmap_mu = PTHREAD_MUTEX_INITIALIZER;
static int nmap_used;
static void nslot_add(uint64_t fn, const NSlot* s, bool keep = false) {
  pthread_mutex_lock(&nmap_mu);
  unsigned j = nmap_h(fn);
  while (nmap_k[j] && nmap_k[j] != fn) j = (j + 1) & (NMAP_N - 1);
  if (nmap_k[j] && nmap_v[j]->call != s->call && !keep) die_name("native slot learnt twice with two different bridges", s->sig);
  if (!nmap_k[j]) {
    if (GD_NNSLOT + ++nmap_used > NMAP_N / 2) die("native vtable slot table full", (uint64_t)nmap_used);
    __atomic_store_n(&nmap_v[j], s, __ATOMIC_RELEASE); __atomic_store_n(&nmap_k[j], fn, __ATOMIC_RELEASE);
  }
  pthread_mutex_unlock(&nmap_mu);
}
/* malloc zone function slots (malloc/malloc.h; a zone has the same layout in the arm64 guest and the x86-64 host): the guest
   calls them through a zone pointer the host gave it (SQLite's mem1: malloc_default_zone()->size). The first call through a
   slot of a live zone bridges every slot that zone's version has; one function in two slots keeps its first bridge. */
struct ZSlot { size_t off; unsigned ver; NSlot s; };
template<class T> struct ZArg { using t = T; };
template<> struct ZArg<malloc_zone_t*> { using t = void*; };  /* the zone: a live host zone (zone_bridge), passed as is, its */
template<class F> struct ZOp;                                 /* slots not scanned for guest code at every call (hold_s) */
template<class R, class... A> struct ZOp<R (*)(A...)> { using t = R (*)(typename ZArg<A>::t...); };
#define GD_ZSLOT(f, v) {offsetof(malloc_zone_t, f), v, \
                        {nullptr, nullptr, 0, 0, 0, nullptr, &Inv<typename ZOp<decltype(malloc_zone_t::f)>::t>::call_rt, "malloc_zone_t::" #f}}
static const ZSlot ZSLOTS[] = {
  GD_ZSLOT(size, 0), GD_ZSLOT(malloc, 0), GD_ZSLOT(calloc, 0), GD_ZSLOT(valloc, 0), GD_ZSLOT(free, 0), GD_ZSLOT(realloc, 0),
  GD_ZSLOT(destroy, 0), GD_ZSLOT(batch_malloc, 0), GD_ZSLOT(batch_free, 0), GD_ZSLOT(memalign, 5),
  GD_ZSLOT(free_definite_size, 6), GD_ZSLOT(pressure_relief, 8), GD_ZSLOT(claimed_address, 10),
  GD_ZSLOT(try_free_default, 13), GD_ZSLOT(malloc_with_options, 15), GD_ZSLOT(malloc_type_malloc, 16),
  GD_ZSLOT(malloc_type_calloc, 16), GD_ZSLOT(malloc_type_realloc, 16), GD_ZSLOT(malloc_type_memalign, 16),
  GD_ZSLOT(malloc_type_malloc_with_options, 16),
};
#undef GD_ZSLOT
static uint64_t zslot_fn(const malloc_zone_t* z, const ZSlot& s) {
  return z->version >= s.ver ? *(const uint64_t*)((const char*)z + s.off) : 0;
}
/* a is a slot of z: bridge all of z's slots */
static bool zone_bridge(const malloc_zone_t* z, uint64_t a) {
  bool hit = false;
  for (const ZSlot& s : ZSLOTS) hit = hit || zslot_fn(z, s) == a;
  if (hit)
    for (const ZSlot& s : ZSLOTS)
      if (uint64_t fn = zslot_fn(z, s)) nslot_add(fn, &s.s, true);
  return hit;
}
static bool zone_slot(uint64_t a) {                           /* a: a slot of a live zone, now bridged */
  if (!a) return false;                                       /* an absent slot reads 0 too */
  if (zone_bridge(malloc_default_zone(), a)) return true;     /* libmalloc's virtual default zone is not in the zone list */
  vm_address_t* zs = nullptr;
  unsigned n = 0;
  if (malloc_get_all_zones(mach_task_self(), nullptr, &zs, &n) != KERN_SUCCESS) return false;
  for (unsigned i = 0; i < n; i++)
    if (zone_bridge((const malloc_zone_t*)(uintptr_t)zs[i], a)) return true;
  return false;
}
}  // namespace gd

#define GD_LDBL_MSG "GDYLD_LINK_ERROR: host import passes long double through memory (long double*, long double& or a struct holding " \
                    "one, also in a callback's signature): the guest's long double is a 64-bit double, the host's is 80-bit x87"
template<class PT> constexpr bool is_fn_ptr = gd::fnp<PT>::v || (__is_pointer(PT) && __is_function(typename gd::rmp<PT>::t));
template<class PT> void undecomposable(int k) {
  if constexpr (is_fn_ptr<PT>) die_name("host import's function type has parameter attributes the bridge cannot decompose "
                                        "(e.g. a noescape block)", ENT[k].name);
  else die_name("branch to a data import", ENT[k].name);
}
template<auto P> struct Gen {
  using PT = decltype(P);
  static constexpr bool isfn = is_fn_ptr<PT>;
  static_assert(!gd::LdSig<PT>::v, GD_LDBL_MSG);
  static void call(CPU* c, int k) { if constexpr (gd::fnp<PT>::v) gd::Inv<PT>::template call<P>(c, k); else undecomposable<PT>(k); }
  static uint64_t data() { if constexpr (isfn) return 0; else return (uint64_t)(uintptr_t)P; }
  static void* fnp() { if constexpr (gd::fnp<PT>::plain) return reinterpret_cast<void*>(P); else return nullptr; }
  static const void* addr() { if constexpr (isfn) return reinterpret_cast<const void*>(P); else return nullptr; }
};
template<class PT> struct GenQ {                             /* EK_QUAL: same bridge, host address from QFN at run time */
  static_assert(!gd::LdSig<PT>::v, GD_LDBL_MSG);
  static void call(CPU* c, int k) { if constexpr (gd::fnp<PT>::v) gd::Inv<PT>::call_rt(c, QFN[k]); else undecomposable<PT>(k); }
};
template<auto R, auto Real> struct GenQR {                   /* EK_QUAL + DARWIN_ROUTE: verify resolved symbol, call route */
  static void call(CPU* c, int k) {
    if (QFN[k] != reinterpret_cast<const void*>(Real)) die("unexpected ABI symbol", (uint64_t)(uintptr_t)QFN[k]);
    Gen<R>::call(c, k);
  }
};
template<class PT> struct GenH {                             /* GD_EH: a function whose type the templates cannot match */
  static_assert(!gd::LdSig<PT>::v, GD_LDBL_MSG);
  static void call(CPU* c, int k) { gd::Inv<PT>::call_rt(c, const_cast<void*>(ENT[k].addr)); }
};
/* GD_EH: called through its type with the noescape parameter attribute dropped (gdyld's libclang spelling) */
#define GD_EH(t, n, nm) {&GenH<t*>::call, 0, reinterpret_cast<void*>(&::n), nm, EK_FN, reinterpret_cast<const void*>(&::n), nullptr}
/* GD_E prototype, GD_L long double math as its double twin (no host function of the guest's type), GD_Q per-library,
   GD_QR per-library routed, GD_S special, GD_U undeclared */
#define GD_E(n, nm) {&Gen<&::n>::call, Gen<&::n>::data(), Gen<&::n>::fnp(), nm, Gen<&::n>::isfn ? EK_FN : EK_DATA, Gen<&::n>::addr(), nullptr}
#define GD_L(n, nm) {&Gen<&::n>::call, 0, nullptr, nm, EK_FN, Gen<&::n>::addr(), nullptr}
#define GD_Q(n, nm, lib) {&GenQ<decltype(&::n)>::call, 0, nullptr, nm, EK_QUAL, nullptr, lib}
#define GD_QR(r, real, nm, lib) {&GenQR<&::r, &::real>::call, 0, nullptr, nm, EK_QUAL, nullptr, lib}
#define GD_S(h, nm) {&h, 0, nullptr, nm, EK_SPECIAL, nullptr, nullptr}
/* GD_ER (gdyld HEAP_ROUTE): the guest's calls go through route r; dlsym, dladdr and callbacks see the real function.
   GD_ERP: the same with the route given as a function pointer expression (gdyld ABI_ROUTE's Abi* conversions). */
#define GD_ER(r, real, nm) {&Gen<&::r>::call, 0, reinterpret_cast<void*>(&::real), nm, EK_FN, reinterpret_cast<const void*>(&::real), nullptr}
#define GD_ERP(p, real, nm) {&Gen<p>::call, 0, reinterpret_cast<void*>(&::real), nm, EK_FN, reinterpret_cast<const void*>(&::real), nullptr}
/* gdyld ABI_ROUTE: a type the SDK declares narrower for an arm64 build than for x86_64 (SSLCipherSuite: uint16_t vs
   uint32_t, CipherSuite.h). The guest's arrays hold G; the host function reads or writes H. AbiNarrowGet: the host fills
   a temporary of the guest's capacity, narrowed back (count in/out). AbiWidenSet: the guest's array widened for the call.
   AbiNarrowOne: one value out. The real function is called unchanged. */
template<class G, auto F> struct AbiNarrowGet;
template<class G, class R, class C, class H, class N, R (*F)(C, H*, N*)> struct AbiNarrowGet<G, F> {
  static R fn(C c, G* out, N* n) {
    if (!out || !n) return F(c, reinterpret_cast<H*>(out), n);
    N cap = *n, m = cap;
    H* t = static_cast<H*>(calloc(cap ? cap : 1, sizeof(H)));
    R r = F(c, t, &m);
    for (N i = 0; i < (m < cap ? m : cap); i++) out[i] = static_cast<G>(t[i]);
    *n = m; free(t);
    return r;
  }
};
template<class G, auto F> struct AbiWidenSet;
template<class G, class R, class C, class H, class N, R (*F)(C, const H*, N)> struct AbiWidenSet<G, F> {
  static R fn(C c, const G* in, N n) {
    if (!in) return F(c, nullptr, n);
    H* t = static_cast<H*>(calloc(n ? n : 1, sizeof(H)));
    for (N i = 0; i < n; i++) t[i] = static_cast<H>(in[i]);
    R r = F(c, t, n); free(t);
    return r;
  }
};
template<class G, auto F> struct AbiNarrowOne;
template<class G, class R, class C, class H, R (*F)(C, H*)> struct AbiNarrowOne<G, F> {
  static R fn(C c, G* out) {                                  /* starts from the guest's value: unwritten stays unchanged */
    if (!out) return F(c, nullptr);
    H t = static_cast<H>(*out); R r = F(c, &t); *out = static_cast<G>(t);
    return r;
  }
};
#define GD_U(nm) {&sp_undeclared, 0, nullptr, nm, EK_DYN, nullptr, nullptr}
#define GD_UIU(nm) {&sp_ui_stop, 0, nullptr, nm, EK_DYN, nullptr, nullptr}   /* gdyld ui-guard: data resolves, code stops */
/* V8 builds (libc++ overloads some C names): GD_EP / GD_LP take the C function as a pointer expression cast to its C type,
   GD_QT the C type itself */
#define GD_EP(p, nm) {&Gen<p>::call, Gen<p>::data(), Gen<p>::fnp(), nm, Gen<p>::isfn ? EK_FN : EK_DATA, Gen<p>::addr(), nullptr}
#define GD_LP(p, nm) {&Gen<p>::call, 0, nullptr, nm, EK_FN, Gen<p>::addr(), nullptr}
#define GD_QT(t, nm, lib) {&GenQ<t*>::call, 0, nullptr, nm, EK_QUAL, nullptr, lib}
/* GD_V8: a libv8* import through its generated wrapper v8b::b_k (gen/v8_bridges.inc) */
#define GD_V8(k, nm) {&Gen<v8b::b_##k>::call, 0, Gen<v8b::b_##k>::fnp(), nm, EK_FN, Gen<v8b::b_##k>::addr(), nullptr}
