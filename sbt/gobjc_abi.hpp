/* gobjc_abi.hpp: ObjC tables, headless class guard, type-encoding parser, blocks, libffi closures and format-arg marshaling (included inside namespace go by gobjc.hpp). */
using gd::Rd; using gd::Wr; using gd::Hfa;

static void* gzalloc(size_t n) { void* p = calloc(1, n ? n : 1); if (!p) die("gobjc: out of memory", n); return p; }
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;        /* inserts into the tables below; signature and closure caches */

/* insert-only open addressing, key 0 = empty; a value is published before its key, so readers need no lock */
enum { TAB_N = 1 << 16 };
struct Tab { uint64_t k[TAB_N], v[TAB_N]; int used; };
static unsigned th(uint64_t a) { return (unsigned)((a * 0x9E3779B97F4A7C15ULL) >> 48) & (TAB_N - 1); }
static uint64_t tget(const Tab& t, uint64_t key) {
  if (!key) return 0;
  for (unsigned i = th(key);; i = (i + 1) & (TAB_N - 1)) {
    uint64_t k = __atomic_load_n(&t.k[i], __ATOMIC_ACQUIRE);
    if (!k) return 0;
    if (k == key) return __atomic_load_n(&t.v[i], __ATOMIC_ACQUIRE);
  }
}
static void tput(Tab& t, uint64_t key, uint64_t val) {        /* caller holds mu (or runs before any other thread) */
  GD_ASSERT(key != 0, "gobjc: Tab key must be non-zero");
  GD_ASSERT(val != 0, "gobjc: Tab val must be non-zero");
  unsigned i = th(key);
  while (t.k[i] && t.k[i] != key) i = (i + 1) & (TAB_N - 1);
  if (!t.k[i] && ++t.used > TAB_N / 2) die("gobjc: table full", (uint64_t)t.used);
  __atomic_store_n(&t.v[i], val, __ATOMIC_RELEASE); __atomic_store_n(&t.k[i], key, __ATOMIC_RELEASE);
}
static Tab CODE2G, G2C, REG, PMAP, LOADIMP, LOADED, HBLK, VMT, IMPSIG, IMPSEL, FPT, VRT;   /* see their uses */

/* ---- headless guard: a message to (or objc_alloc etc. of) a class defined in AppKit, Metal, MetalKit, MetalFX or
   MetalPerformanceShaders, a subclass of one (guest classes included), CAMetalLayer or CADisplayLink stops loudly before
   the runtime is asked for an IMP, so no +initialize, window-server connection or GPU device ever starts ---- */
static Tab UICLS;                                             /* class -> 1 clean, 2 blocked */
static const char* ui_class_walk(Class k) {
  for (; k; k = class_getSuperclass(k)) {
    const char* n = class_getName(k);
    if (!strcmp(n, "CAMetalLayer") || !strcmp(n, "CADisplayLink") || !strcmp(n, "CAMetalDisplayLink")) return n;
    if (ui_image(class_getImageName(k))) return n;
  }
  return nullptr;
}
static const char* ui_class(id self) {                        /* the blocked ancestor's name, or null */
  if (!GD_UI_GUARD) return nullptr;
  Class k = object_isClass(self) ? (Class)self : object_getClass(self);
  uint64_t v = tget(UICLS, (uint64_t)(uintptr_t)k);
  if (v == 1) return nullptr;
  const char* n = ui_class_walk(k);
  if (!v) { pthread_mutex_lock(&mu); tput(UICLS, (uint64_t)(uintptr_t)k, n ? 2 : 1); pthread_mutex_unlock(&mu); }
  return n;
}
[[noreturn]] static void ui_stop(id self, const char* blocked, const char* what) {
  bool cls = object_isClass(self);
  fprintf(stderr, "FATAL: blocked window-server / AppKit-UI / GPU entry point (headless translation): %s on %s %s (%s)\n", what,
          cls ? "class" : "an instance of", class_getName(cls ? (Class)self : object_getClass(self)), blocked);
  fflush(stderr); stop70();
}
static void ui_check(uint64_t x0, const char* what) {         /* gdyld UI_RECV imports: the receiver/class in x0 */
  if (const char* n = x0 ? ui_class((id)(uintptr_t)x0) : nullptr) ui_stop((id)(uintptr_t)x0, n, what);
}
/* host-side routes a guest send starts: the host then messages another object (a target, an invocation's target, an
   observer, each element of a collection), so that object is checked before the send runs (the receiver already is) */
static id msg_id(id o, const char* sel);
static bool kind_of(id o, const char* cls) {
  Class k = objc_getClass(cls);
  return k && ((BOOL (*)(id, SEL, Class))objc_msgSend)(o, sel_registerName("isKindOfClass:"), k);
}
template<class F> void ui_elements(id coll, const char* what, F&& each) {   /* NSArray, NSSet, NSOrderedSet, NSHashTable... */
  id arr = coll;
  if (!kind_of(coll, "NSArray"))
    arr = class_respondsToSelector(object_getClass(coll), sel_registerName("allObjects")) ? msg_id(coll, "allObjects")
        : class_respondsToSelector(object_getClass(coll), sel_registerName("array")) ? msg_id(coll, "array") : nil;
  if (!arr) die_name("makeObjectsPerformSelector: on a collection whose elements cannot be listed (headless guard)", what);
  unsigned long n = ((unsigned long (*)(id, SEL))objc_msgSend)(arr, sel_registerName("count"));
  for (unsigned long i = 0; i < n; i++) {
    id el = ((id (*)(id, SEL, unsigned long))objc_msgSend)(arr, sel_registerName("objectAtIndex:"), i);
    ui_check((uint64_t)(uintptr_t)el, what);
    each(el);
  }
}

/* ---- type encodings -> size, alignment, AAPCS64 class (HFA), libffi type ----
   T_VAL: the x86-64 va_list parameter of a host method (an array of one __va_list_tag). co: code-pointer fields of a
   record, (offset << 1) | is-block. ldbl: holds a long double (guest 64-bit, host 80-bit x87). */
enum { T_VOID, T_INT, T_F32, T_F64, T_PTR, T_ID, T_BLK, T_FNP, T_REC, T_VAL, T_BAD };
enum { GSIG_MAX = 32, CO_MAX = 32 };
struct GT { int k, size, align; bool sgn, ldbl; Hfa h; ffi_type* ft; const char* why; int nco; const int* co; };
struct Sig { GT ret; int n; GT a[GSIG_MAX]; ffi_type* at[GSIG_MAX]; ffi_cif cif; const char* bad; char* enc; };
static GT tbad(const char* why, bool ldbl = false) { GT t{}; t.k = T_BAD; t.size = t.align = 8; t.ft = &ffi_type_pointer; t.why = why; t.ldbl = ldbl; return t; }
static GT tsc(int k, int size, bool sgn, ffi_type* ft) { GT t{}; t.k = k; t.size = t.align = size; t.sgn = sgn; t.ft = ft; return t; }
static Hfa hfa_of(const GT& t) { return t.k == T_F32 ? Hfa{4, 1} : t.k == T_F64 ? Hfa{8, 1} : t.k == T_REC ? t.h : Hfa{0, 0}; }
static void skip_digits(const char*& p) { while (*p == '-' || (*p >= '0' && *p <= '9')) p++; }
static long num(const char*& p) {                             /* an encoding's offset, LONG_MIN when absent */
  bool neg = *p == '-', any = false; long v = 0;
  if (neg) p++;
  while (*p >= '0' && *p <= '9') { v = v * 10 + (*p++ - '0'); any = true; }
  return any ? (neg ? -v : v) : LONG_MIN;
}
static void skip_quoted(const char*& p) { if (*p == '"') { p++; while (*p && *p != '"') p++; if (*p) p++; } }
static GT ptype(const char*& p);
static GT agg(GT* m, int nm, int reps) {                      /* a struct of nm members, or an array of reps x m[0] */
  int cnt = nm * reps, off = 0, al = 1, hb = 0, hn = 0, co[CO_MAX], nco = 0; bool hfa = true, ld = false, many = false;
  ffi_type** el = (ffi_type**)gzalloc((size_t)(cnt + 1) * sizeof(ffi_type*));
  for (int i = 0; i < cnt; i++) {
    const GT& e = m[i % nm];
    off = (off + e.align - 1) & ~(e.align - 1);
    if (e.k == T_FNP || e.k == T_BLK) { if (nco < CO_MAX) co[nco++] = off * 2 + (e.k == T_BLK); else many = true; }
    for (int j = 0; j < e.nco; j++) { if (nco < CO_MAX) co[nco++] = off * 2 + e.co[j]; else many = true; }
    ld = ld || e.ldbl;
    off += e.size; al = e.align > al ? e.align : al; el[i] = e.ft;
    Hfa h = hfa_of(e);
    if (!h.n || (hb && hb != h.base)) hfa = false; else { hb = h.base; hn += h.n; }
  }
  if (many) return tbad("struct with more than 32 code-pointer fields", ld);
  GT t{}; t.k = T_REC; t.align = al; t.size = (off + al - 1) & ~(al - 1); t.ldbl = ld;
  t.h = hfa && hn <= 4 && t.size == hn * hb ? Hfa{hb, hn} : Hfa{0, 0};
  ffi_type* ft = (ffi_type*)gzalloc(sizeof(ffi_type)); ft->type = FFI_TYPE_STRUCT; ft->elements = el; t.ft = ft;
  if (nco) { int* c = (int*)gzalloc(sizeof(int) * (size_t)nco); memcpy(c, co, sizeof(int) * (size_t)nco); t.co = c; t.nco = nco; }
  return t;
}
static GT trec(const char*& p, char close) {                  /* after '{' or '(' */
  while (*p && *p != '=' && *p != close) p++;
  if (*p != '=') { if (*p) p++; return tbad("opaque struct or union by value"); }
  p++;
  GT m[64]; int nm = 0; const char* why = nullptr; bool ld = false;
  while (*p && *p != close) {
    skip_quoted(p);
    if (!*p || *p == close) break;
    GT e = ptype(p);
    ld = ld || e.ldbl;
    if (e.k == T_BAD) why = e.why;
    if (nm < 64) m[nm++] = e; else why = "struct with more than 64 members";
  }
  if (*p) p++;
  if (close == ')') return tbad("union by value", ld);
  if (why) return tbad(why, ld);
  if (!nm) return tbad("empty struct by value");
  return agg(m, nm, 1);
}
static GT ptype(const char*& p) {
  while (*p && strchr("rnNoORVA+", *p)) p++;                  /* qualifiers: const, in/out, bycopy, oneway, _Atomic */
  char ch = *p ? *p++ : 0;
  switch (ch) {
    case 'c': return tsc(T_INT, 1, true, &ffi_type_sint8);
    case 'C': case 'B': return tsc(T_INT, 1, false, &ffi_type_uint8);
    case 's': return tsc(T_INT, 2, true, &ffi_type_sint16);
    case 'S': return tsc(T_INT, 2, false, &ffi_type_uint16);
    case 'i': case 'l': return tsc(T_INT, 4, true, &ffi_type_sint32);    /* 'l' is a 32-bit long in LP64 encodings */
    case 'I': case 'L': return tsc(T_INT, 4, false, &ffi_type_uint32);
    case 'q': return tsc(T_INT, 8, true, &ffi_type_sint64);
    case 'Q': return tsc(T_INT, 8, false, &ffi_type_uint64);
    case 'f': return tsc(T_F32, 4, false, &ffi_type_float);
    case 'd': return tsc(T_F64, 8, false, &ffi_type_double);
    case 'v': { GT t = tsc(T_VOID, 0, false, &ffi_type_void); t.align = 1; return t; }
    case '*': case ':': case '%': return tsc(T_PTR, 8, false, &ffi_type_pointer);
    case '#': return tsc(T_ID, 8, false, &ffi_type_pointer);
    case '@':
      if (*p == '?') {
        p++;
        if (*p == '<') for (int d = 0; *p; p++) { d += *p == '<'; d -= *p == '>'; if (!d) { p++; break; } }
        return tsc(T_BLK, 8, false, &ffi_type_pointer);
      }
      skip_quoted(p);
      return tsc(T_ID, 8, false, &ffi_type_pointer);
    case '^': {
      if (*p == '?') { p++; return tsc(T_FNP, 8, false, &ffi_type_pointer); }
      GT pt = ptype(p);                                       /* the pointee's layout must agree on both sides */
      if (pt.ldbl) return tbad("pointer to a long double (guest 64-bit, host 80-bit x87)");
      GT t = tsc(T_PTR, 8, false, &ffi_type_pointer);
      if (pt.k == T_REC) { t.nco = pt.nco; t.co = pt.co; }    /* the pointee's code-pointer fields */
      return t;
    }
    case '{': return trec(p, '}');
    case '(': return trec(p, ')');
    case '[': {
      long n = strtol(p, const_cast<char**>(&p), 10);
      GT e = ptype(p);
      if (*p == ']') p++;
      if (e.k == T_BAD) return e;
      if (n <= 0 || n > 4096) return tbad("array of unsupported length");
      return agg(&e, 1, (int)n);
    }
    case 'b': skip_digits(p); return tbad("bit-field");
    case 'D': return tbad("long double (guest 64-bit, host 80-bit x87)", true);
    case 'j': (void)ptype(p); return tbad("_Complex");
    default: return tbad("unknown type encoding");
  }
}
static GT top_arg(const char*& p) {                           /* a parameter: an array is passed as a pointer to it */
  const char* q = p;
  while (*q && strchr("rnNoORVA+", *q)) q++;
  if (*q != '[') return ptype(p);
  bool va = !strncmp(q, "[1{__va_list_tag", 16);              /* x86-64 va_list */
  GT e = ptype(p);
  if (e.ldbl) return tbad("pointer to a long double array (guest 64-bit, host 80-bit x87)");
  return tsc(va ? T_VAL : T_PTR, 8, false, &ffi_type_pointer);
}
static Sig* sig_parse(const char* enc) {
  Sig* s = (Sig*)gzalloc(sizeof(Sig));
  s->enc = strdup(enc);
  const char* p = enc;
  long off[GSIG_MAX + 1];
  s->ret = ptype(p); long total = num(p);
  if (s->ret.k == T_BAD) s->bad = s->ret.why;
  while (*p) {
    if (s->n == GSIG_MAX) { s->bad = "more than 32 arguments"; break; }
    GT t = top_arg(p); off[s->n] = num(p);
    if (t.k == T_BAD || t.k == T_VOID) s->bad = t.k == T_VOID ? "void argument" : t.why;
    s->at[s->n] = t.ft; s->a[s->n++] = t;
  }
  for (int i = 0; i < s->n && !s->bad; i++) {                 /* a by-value record narrower than its natural layout is packed */
    long nx = i + 1 < s->n ? off[i + 1] : total;
    /* a SIMD vector encodes as nothing ("v36@0:816i32"): its offset fuses with the previous one, so offsets stop rising */
    if (off[i] != LONG_MIN && ((total != LONG_MIN && off[i] > total) || (i && off[i - 1] != LONG_MIN && off[i] < off[i - 1])))
      s->bad = "an argument with an empty type encoding (a SIMD vector): no layout to marshal";
    else if (s->a[i].k == T_REC && off[i] != LONG_MIN && nx != LONG_MIN && nx > off[i] && nx - off[i] < s->a[i].size)
      s->bad = "packed struct by value (the type encoding gives no packed layout)";
    /* a record's offsets step by its exact size ("v20@0:8{?=c}16{?=[3c]}17"); a SIMD member encodes as nothing, so a
       record holding one steps further than its encoded members reach ("v48@0:8{?=i}16") */
    else if (s->a[i].k == T_REC && off[i] != LONG_MIN && nx != LONG_MIN && nx - off[i] > s->a[i].size)
      s->bad = "a record holding a SIMD vector by value (its encoding omits the vector: its offsets give more bytes than its members)";
  }
  if (!s->bad && ffi_prep_cif(&s->cif, FFI_DEFAULT_ABI, (unsigned)s->n, s->ret.ft, s->at) != FFI_OK) s->bad = "libffi refused the signature";
  return s;
}
struct SigNode { Sig* s; SigNode* next; };
enum { SIGB_N = 4096 };
static SigNode* SIGB[SIGB_N];
static Sig* sig_of(const char* enc) {                         /* one parsed signature per distinct encoding string */
  unsigned h = 2166136261u;
  for (const char* q = enc; *q; q++) h = (h ^ (unsigned char)*q) * 16777619u;
  pthread_mutex_lock(&mu);                                    /* ponytail: one lock per host send; per-(class, sel) cache if hot */
  SigNode* n = SIGB[h & (SIGB_N - 1)];
  while (n && strcmp(n->s->enc, enc)) n = n->next;
  if (!n) { n = (SigNode*)gzalloc(sizeof(SigNode)); n->s = sig_parse(enc); n->next = SIGB[h & (SIGB_N - 1)]; SIGB[h & (SIGB_N - 1)] = n; }
  pthread_mutex_unlock(&mu);
  return n->s;
}
/* GD_VECREC (gdyld, from the framework and extra host headers): methods whose header type has a record holding a SIMD
   vector. The encoding drops the vector (struct { simd_float4 v; int tag; } is "{?=i}") and a return carries no offset
   that would show it, so these are matched by selector and encoding (both without offsets or qualifiers, as gdyld
   enc_key) and refused loudly */
static void enc_key(const char* e, char* k, size_t n) {
  size_t o = 0;
  for (; *e && o + 1 < n; e++) if (!(*e >= '0' && *e <= '9') && !strchr("rnNoORV+", *e)) k[o++] = *e;
  k[o] = 0;
}
static bool vec_rec(SEL sel, const char* enc) {
  uint64_t i = sel ? tget(VRT, (uint64_t)(uintptr_t)sel) : 0;
  if (!i) return false;
  char k[4096]; enc_key(enc, k, sizeof k);
  for (int j = (int)i - 1; j < GD_NVECREC && sel_registerName(GD_VECREC[j].sel) == sel; j++) if (!strcmp(GD_VECREC[j].key, k)) return true;
  return false;
}
static Sig* sig_sel(SEL sel, const char* enc) {               /* sig_of for method `sel`, refused when GD_VECREC lists it */
  Sig* s = sig_of(enc);
  if (s->bad || !vec_rec(sel, enc)) return s;
  Sig* b = (Sig*)gzalloc(sizeof(Sig)); *b = *s;               /* a refused copy: its cif is never used */
  b->bad = "a record holding a SIMD vector (its header type; the encoding omits the vector, so no layout to marshal)";
  return b;
}

/* ---- values: guest CPU (AAPCS64) <-> host memory in the encoded type ---- */
static uint64_t ext(const GT& t, const void* p) {             /* an integer of t.size bytes, widened to 64 bits */
  switch (t.size) {
    case 1: return t.sgn ? (uint64_t)(int64_t)*(const int8_t*)p : *(const uint8_t*)p;
    case 2: return t.sgn ? (uint64_t)(int64_t)*(const int16_t*)p : *(const uint16_t*)p;
    case 4: return t.sgn ? (uint64_t)(int64_t)*(const int32_t*)p : *(const uint32_t*)p;
    default: return *(const uint64_t*)p;
  }
}
static void rd_arg(Rd& r, const GT& t, void* d) {
  if (t.k == T_INT) {
    if (r.g < 8) memcpy(d, &r.c->X[r.g++], (size_t)t.size);
    else memcpy(d, (const void*)(uintptr_t)gd::rd_stk(r, (uint64_t)t.size, (uint64_t)t.size), (size_t)t.size);
  } else if (t.k == T_F32 || t.k == T_F64) {
    if (r.v < 8) memcpy(d, &r.c->V[r.v++], (size_t)t.size);
    else memcpy(d, (const void*)(uintptr_t)gd::rd_stk(r, (uint64_t)t.size, (uint64_t)t.size), (size_t)t.size);
  } else if (t.k == T_REC) gd::rd_agg(r, d, (unsigned long)t.size, (unsigned long)t.align, t.h);
  else { uint64_t v = gd::rd_x(r); memcpy(d, &v, 8); }
}
static void wr_arg(Wr& w, const GT& t, const void* s) {
  if (t.k == T_INT) {
    uint64_t u = ext(t, s);
    if (w.g < 8) w.c->X[w.g++] = u; else memcpy((void*)(uintptr_t)gd::wr_stk(w, (uint64_t)t.size, (uint64_t)t.size), &u, (size_t)t.size);
  } else if (t.k == T_F32 || t.k == T_F64) {
    if (w.v < 8) { memset(&w.c->V[w.v], 0, 16); memcpy(&w.c->V[w.v++], s, (size_t)t.size); }
    else memcpy((void*)(uintptr_t)gd::wr_stk(w, (uint64_t)t.size, (uint64_t)t.size), s, (size_t)t.size);
  } else if (t.k == T_REC) gd::wr_agg(w, s, (unsigned long)t.size, (unsigned long)t.align, t.h);
  else gd::wr_x(w, t.k == T_PTR ? gd::unshadow(*(const uint64_t*)s) : *(const uint64_t*)s);   /* a struct shadow: the guest's own */
}
static void ret_to_guest(CPU* c, const GT& t, const void* rv) {
  switch (t.k) {
    case T_VOID: break;
    case T_INT: c->X[0] = ext(t, rv); break;
    case T_F32: case T_F64: memset(&c->V[0], 0, 16); memcpy(&c->V[0], rv, (size_t)t.size); break;
    case T_REC: gd::ret_agg(c, rv, (unsigned long)t.size, t.h); break;
    case T_FNP: {                                             /* a closure of guest code: the guest's own function again */
      uint64_t v = *(const uint64_t*)rv, g = rev_find(v);
      if (!g) g = ::gobjc_target(v);
      c->X[0] = g ? g : v; break;
    }
    case T_PTR: c->X[0] = gd::unshadow(*(const uint64_t*)rv); break;
    default: c->X[0] = *(const uint64_t*)rv;
  }
}
static void nil_ret(CPU* c) { c->X[0] = c->X[1] = 0; for (int i = 0; i < 4; i++) memset(&c->V[i], 0, 16); }

/* ---- blocks ---- */
struct Lit { void* isa; int32_t flags, res; uint64_t invoke; uint64_t* desc; };
struct Byref { void* isa; Byref* fwd; int32_t flags; uint32_t size; uint64_t keep, destroy; };
enum { BF_COPY_DISPOSE = 1 << 25, BF_STRET = 1 << 29, BF_SIG = 1 << 30, FIELD_BLOCK = 7, FIELD_BYREF = 8 };
using CopyH = void (*)(void*, const void*);
using DispH = void (*)(const void*);
static void* BLKCLS[3];                                       /* stack, global, malloc block classes */
static bool blk_isa(const void* isa) { return isa && (isa == BLKCLS[0] || isa == BLKCLS[1] || isa == BLKCLS[2]); }
static bool is_blk(uint64_t p) { return p >= 4096 && !(p & 1) && !(p >> 63) && blk_isa(*(void* const*)(uintptr_t)p); }
static const char* blk_sig(const Lit* b) {
  return b->flags & BF_SIG ? (const char*)(uintptr_t)b->desc[b->flags & BF_COPY_DISPOSE ? 4 : 2] : nullptr;
}
static bool unsigned_guest_blk(uint64_t p) {                  /* a guest block native code could call, with no signature to call it by */
  return is_blk(p) && in_guest(((const Lit*)(uintptr_t)p)->invoke) && !blk_sig((const Lit*)(uintptr_t)p);
}
static void* clo_get(Sig* s, uint64_t g);
static bool x86_stret(const GT& t) { return t.k == T_REC && t.size > 16; }   /* SysV MEMORY class (packed records are refused) */
/* in place: a typed invoke closure and host-callable helpers. call false: a copy only (_Block_copy) needs the helpers;
   decl: the block type the callee's header declares, for a guest block without a signature of its own */
static void hostify_blk(uint64_t p, bool call = true, const char* decl = nullptr) {
  if (!is_blk(p)) return;
  Lit* b = (Lit*)(uintptr_t)p;
  uint64_t inv = __atomic_load_n(&b->invoke, __ATOMIC_ACQUIRE);
  if (!in_guest(inv)) return;
  if (b->flags & BF_COPY_DISPOSE) {
    uint64_t* d = b->desc;
    if (in_guest(d[2])) __atomic_store_n(&d[2], (uint64_t)(uintptr_t)gd::to_host_fn<CopyH>(d[2]), __ATOMIC_RELEASE);
    if (in_guest(d[3])) __atomic_store_n(&d[3], (uint64_t)(uintptr_t)gd::to_host_fn<DispH>(d[3]), __ATOMIC_RELEASE);
  }
  const char* sg = blk_sig(b) ? blk_sig(b) : decl;
  if (!sg && !call) return;                                   /* invoke stays guest code; native code calling it converts it then */
  if (!sg) die("a guest block without a signature reaches native code; invoke", inv);
  Sig* s = sig_of(sg);
  if (s->bad) die_name("a guest block whose signature has no AAPCS64 mapping reaches native code", s->enc);
  /* arm64 never sets BLOCK_USE_STRET (x8 carries the result); the host's imp_implementationWithBlock picks its trampoline by it */
  if (x86_stret(s->ret)) __atomic_fetch_or(&b->flags, (int32_t)BF_STRET, __ATOMIC_RELAXED);
  else __atomic_fetch_and(&b->flags, ~(int32_t)BF_STRET, __ATOMIC_RELAXED);
  __atomic_store_n(&b->invoke, (uint64_t)(uintptr_t)clo_get(s, inv), __ATOMIC_RELEASE);
}
static void hostify_byref(uint64_t p) {                       /* __block variable: keep/destroy helpers */
  Byref* r = (Byref*)(uintptr_t)p;
  Byref* both[2] = {r, r ? r->fwd : nullptr};
  for (Byref* x : both)
    if (x && (x->flags & BF_COPY_DISPOSE)) {
      if (in_guest(x->keep)) x->keep = (uint64_t)(uintptr_t)gd::to_host_fn<CopyH>(x->keep);
      if (in_guest(x->destroy)) x->destroy = (uint64_t)(uintptr_t)gd::to_host_fn<DispH>(x->destroy);
    }
}
/* a value about to reach native code: guest blocks (also inside an id, or a record field) become host-callable; guest code
   in a function-pointer field or parameter would be executed natively, so it stops here */
static void to_native(const GT& t, const void* d) {
  if (t.k == T_ID || t.k == T_BLK) hostify_blk(*(const uint64_t*)d);
  else if (t.k == T_FNP && guest_code(*(const uint64_t*)d)) die("guest code passed to native code as an untyped function pointer (^?)", *(const uint64_t*)d);
  else if (t.k == T_REC || (t.k == T_PTR && t.nco && *(const uint64_t*)d))
    for (int j = 0; j < t.nco; j++) {
      const char* base = t.k == T_REC ? (const char*)d : (const char*)(uintptr_t)*(const uint64_t*)d;
      uint64_t v; memcpy(&v, base + (t.co[j] >> 1), 8);
      if (t.co[j] & 1) hostify_blk(v);
      else if (guest_code(v)) die("guest code passed to native code in a struct's untyped function-pointer field (^?)", v);
    }
}

/* ARC return handoff in the guest, libobjc's arm64 rule: objc_autoreleaseReturnValue whose lr holds the `mov x29, x29`
   marker (the caller will claim the result next) leaves the object +1 in tls_handoff instead of autoreleasing it, and the
   caller's objc_retainAutoreleasedReturnValue takes it. Guest methods (entered directly by send) and C functions alike;
   a segment's first frame returns to GD_SENTINEL (no marker), so a host caller always gets an autoreleased object. */
static __thread uint64_t tls_handoff;
enum : uint32_t { ARC_MARKER = 0xaa1d03fdu };                 /* mov x29, x29 */
static bool arc_marker(uint64_t lr) {
  if (!in_guest(lr)) return false;
  uint32_t ins = *(const uint32_t*)(uintptr_t)lr;
  if (ins == ARC_MARKER) return true;
#ifdef GD_CLAIM_STUBS
  /* A direct BL to objc_claimAutoreleasedReturnValue also claims +1, without a preceding marker. */
  if ((ins >> 26) == 0x25) {
    int64_t displacement = (int64_t)(int32_t)(ins << 6) >> 4;
    static const uint64_t targets[] = GD_CLAIM_STUBS;
    for (uint64_t target : targets) if (target && lr + displacement == target) return true;
  }
#endif
  return false;
}

/* ---- host -> guest: typed closures (methods, block invokes) ---- */
struct Clo { Sig* s; uint64_t g; void* code; };
struct CloNode { Sig* s; void* code; CloNode* next; };
static void clo_handler(ffi_cif*, void* ret, void** args, void* ud) {
  const Clo* k = (const Clo*)ud;
  const Sig* s = k->s;
  const GT& rt = s->ret;
  bool sret = rt.k == T_REC && !rt.h.n && rt.size > 16;       /* the guest builds it at x8: the host's result memory */
  alignas(16) unsigned char tmp[16];
  CPU nc;
  gd::enter_guest_w(nc, sret ? ret : (void*)tmp, k->g, [&](Wr& w) { for (int i = 0; i < s->n; i++) wr_arg(w, s->a[i], args[i]); });
  switch (rt.k) {
    case T_VOID: break;
    case T_INT: { uint64_t v = ext(rt, &nc.X[0]); memcpy(ret, &v, 8); break; }   /* libffi: a full ffi_arg */
    case T_F32: case T_F64: memcpy(ret, &nc.V[0], (size_t)rt.size); break;
    case T_REC:
      if (rt.h.n) for (int i = 0; i < rt.h.n; i++) memcpy((char*)ret + i * rt.h.base, &nc.V[i], (size_t)rt.h.base);
      else if (rt.size <= 16) memcpy(ret, &nc.X[0], (size_t)rt.size);
      to_native(rt, ret);
      break;
    default: to_native(rt, &nc.X[0]); memcpy(ret, &nc.X[0], 8);
  }
}
static void clo_bad(ffi_cif*, void*, void**, void* ud) {      /* host -> guest method with no AAPCS64 mapping */
  const Clo* k = (const Clo*)ud;
  fprintf(stderr, "FATAL: native code called a guest method or block whose type encoding %s has no AAPCS64 mapping: %s\n", k->s->enc, k->s->bad);
  fflush(stderr); stop70();
}
static void* clo_get(Sig* s, uint64_t g) {                    /* one libffi closure per (guest code, signature) */
  static ffi_cif vcif; static bool vready;
  pthread_mutex_lock(&mu);
  if (!vready) { ffi_prep_cif(&vcif, FFI_DEFAULT_ABI, 0, &ffi_type_void, nullptr); vready = true; }
  CloNode* n = (CloNode*)(uintptr_t)tget(G2C, g);
  for (; n; n = n->next) if (n->s == s) break;
  if (!n) {
    void* code = nullptr;
    ffi_closure* cl = (ffi_closure*)ffi_closure_alloc(sizeof(ffi_closure), &code);
    Clo* k = (Clo*)gzalloc(sizeof(Clo)); k->s = s; k->g = g; k->code = code;
    if (!cl || ffi_prep_closure_loc(cl, s->bad ? &vcif : &s->cif, s->bad ? clo_bad : clo_handler, k, code) != FFI_OK)
      die("libffi closure allocation failed", g);
    n = (CloNode*)gzalloc(sizeof(CloNode)); n->s = s; n->code = code; n->next = (CloNode*)(uintptr_t)tget(G2C, g);
    tput(G2C, g, (uint64_t)(uintptr_t)n); tput(CODE2G, (uint64_t)(uintptr_t)code, g);
  }
  pthread_mutex_unlock(&mu);
  return n->code;
}
static uint64_t clo_target(uint64_t a) { return tget(CODE2G, a); }   /* closure code -> its guest code, 0 if not ours */

/* GD_FPARAM (gdyld, from the SDK headers): a method parameter the encoding calls ^? has a function type in its header, so
   guest code there becomes a closure of that type (sortedArrayUsingFunction:context:); without a row it stays a loud stop */
static const FParam* fparam(Class cls, SEL sel, int arg) {
  uint64_t i = cls && sel ? tget(FPT, (uint64_t)(uintptr_t)sel) : 0;
  for (int j = (int)i - 1; i && j < GD_NFPARAM && sel_registerName(GD_FPARAM[j].sel) == sel; j++) {
    const FParam& f = GD_FPARAM[j];
    if (f.arg != arg || f.cmeth != (int)class_isMetaClass(cls)) continue;
    if (!*f.cls) return &f;                                   /* declared by a protocol */
    for (Class k = cls; k; k = class_getSuperclass(k)) if (!strcmp(class_getName(k), f.cls)) return &f;
  }
  return nullptr;
}
static void fn_arg(const GT& t, void* d, Class cls, SEL sel, int i) {   /* i: encoding index (self, _cmd, then parameters) */
  uint64_t v;
  if (t.k != T_FNP || i < 2) return;
  memcpy(&v, d, 8);
  if (!guest_code(v)) return;
  if (const FParam* f = fparam(cls, sel, i - 2)) if (f->mk) { v = f->mk(v); memcpy(d, &v, 8); }
}
static void blk_arg(const GT& t, const void* d, Class cls, SEL sel, int i, const char* what) {   /* i as fn_arg */
  if ((t.k != T_ID && t.k != T_BLK) || !unsigned_guest_blk(*(const uint64_t*)d)) return;
  const FParam* f = i >= 2 ? fparam(cls, sel, i - 2) : nullptr;
  if (!f || !f->benc) die_name("a guest block without a signature is passed to (no block type in its header)", what);
  hostify_blk(*(const uint64_t*)d, true, f->benc());
}

/* ---- guest -> host: one typed call through libffi (cls, sel: the method, when known) ---- */
static void host_call(CPU* c, void* fn, const Sig* s, const char* what, Class cls = Nil, SEL sel = nullptr) {
  if (s->bad) { fprintf(stderr, "FATAL: %s: type encoding %s: %s\n", what, s->enc, s->bad); fflush(stderr); stop70(); }
  Rd r{c, 0, 0, c->SP, -1};
  alignas(16) unsigned char store[GSIG_MAX][32];
  void* av[GSIG_MAX];
  for (int i = 0; i < s->n; i++) {
    const GT& t = s->a[i];
    if (t.k == T_VAL) die_name("a va_list parameter of a method that is not a known format method (no conversion)", what);
    void* d = t.size <= 32 ? (void*)store[i] : __builtin_alloca(((size_t)t.size + 15) & ~(size_t)15);
    rd_arg(r, t, d); av[i] = d;
    fn_arg(t, d, cls, sel, i);
    blk_arg(t, d, cls, sel, i, what);
    to_native(t, d);
  }
  alignas(16) unsigned char rbuf[64];
  void* rv = s->ret.size > 48 ? __builtin_alloca(((size_t)s->ret.size + 15) & ~(size_t)15) : (void*)rbuf;
  ffi_call(const_cast<ffi_cif*>(&s->cif), FFI_FN(fn), rv, av);
  ret_to_guest(c, s->ret, rv);
}
/* the guest branched to native code with no bridge: if x0 is a block whose invoke is that address, call it typed */
static bool host_block_call(CPU* c, uint64_t a) {
  const char* sg = (const char*)(uintptr_t)tget(HBLK, a);
  if (!sg) {
    Lit b; vm_size_t got = 0;
    if (vm_read_overwrite(mach_task_self(), (vm_address_t)c->X[0], sizeof b, (vm_address_t)&b, &got) != KERN_SUCCESS || got != sizeof b) return false;
    if (!blk_isa(b.isa) || b.invoke != a) return false;
    if (!(sg = blk_sig(&b))) die("the guest calls a host block without a signature; invoke", a);
    pthread_mutex_lock(&mu); tput(HBLK, a, (uint64_t)(uintptr_t)sg); pthread_mutex_unlock(&mu);
  }
  TlsRestore g{tls_cur}; tls_cur = c;
  host_call(c, (void*)(uintptr_t)a, sig_of(sg), "host block called by the guest");
  return true;
}

/* ---- variadic host arguments: typed by a format string, passed natively ----
   Apple arm64 gives every variadic argument its own 8-byte stack slot (long double is a double), so argument N is slot N-1
   whatever its type; the format names the type the host callee will va_arg. */
enum { FA_I32 = 1, FA_I64, FA_DBL, FA_LDBL, FA_PTR, FA_MAX = 128 };
struct FArgs { int n; unsigned char ty[FA_MAX]; uint64_t v[FA_MAX]; };
static void fa_set(FArgs& a, int pos, int ty, const char* f) {
  if (pos < 0 || pos >= FA_MAX) die_name("format: argument position out of range", f);
  if (a.ty[pos] && a.ty[pos] != ty) die_name("format: one argument position with two types", f);
  a.ty[pos] = (unsigned char)ty;
  if (pos + 1 > a.n) a.n = pos + 1;
}
static int fa_pos(const char*& f) {                           /* "N$" -> N-1, else -1 (f unchanged) */
  const char* q = f; int v = 0;
  while (*q >= '0' && *q <= '9') v = v * 10 + (*q++ - '0');
  if (*q == '$' && q > f && v) { f = q + 1; return v - 1; }
  return -1;
}
/* NSString / CFString / NSPredicate format conversions -> argument types; the values come from the guest slots */
static void fmt_args(const char* fmt, const uint64_t* va, FArgs& a) {
  memset(&a, 0, sizeof a);
  int next = 0;
  for (const char* f = fmt; f && *f;) {
    if (*f++ != '%') continue;
    if (*f == '%') { f++; continue; }
    int pos = fa_pos(f);
    while (*f && strchr("-+ #0'", *f)) f++;
    for (int wp = 0; wp < 2; wp++) {                          /* width, then precision */
      if (wp) { if (*f != '.') break; f++; }
      if (*f == '*') { f++; int p = fa_pos(f); fa_set(a, p >= 0 ? p : next++, FA_I32, fmt); }
      else while (*f >= '0' && *f <= '9') f++;
    }
    int l = 0; bool L = false;
    while (*f && strchr("hlLqjzt", *f)) { l += *f != 'h'; L = L || *f == 'L'; f++; }
    char cv = *f;
    if (!cv) die_name("format: truncated conversion", fmt);
    f++;
    int ty = strchr("diouxXDOUcC", cv) ? (l && !strchr("cC", cv) ? FA_I64 : FA_I32)
           : strchr("eEfFgGaA", cv) ? (L ? FA_LDBL : FA_DBL)
           : strchr("sSp@Kn", cv) ? FA_PTR : 0;
    if (!ty) die_name("format: unsupported conversion", fmt);
    fa_set(a, pos >= 0 ? pos : next++, ty, fmt);
  }
  for (int i = 0; i < a.n; i++) { if (!a.ty[i]) a.ty[i] = FA_I64; a.v[i] = va[i]; }
}
static ffi_type* fa_ffi(int ty) {
  return ty == FA_I32 ? &ffi_type_sint32 : ty == FA_I64 ? &ffi_type_sint64 : ty == FA_DBL ? &ffi_type_double
       : ty == FA_LDBL ? &ffi_type_longdouble : &ffi_type_pointer;
}
union FaVal { int32_t i; int64_t q; double d; long double ld; void* p; };
static void fa_val(const FArgs& a, int i, FaVal& v) {
  double d; memcpy(&d, &a.v[i], 8);
  switch (a.ty[i]) {
    case FA_I32: v.i = (int32_t)a.v[i]; break;
    case FA_DBL: v.d = d; break;
    case FA_LDBL: v.ld = (long double)d; break;
    default: v.q = (int64_t)a.v[i];
  }
}
/* an x86-64 va_list whose every argument is in the overflow area (gp_offset 48, fp_offset 176: registers used up) */
struct NVa { unsigned gp, fp; void* ovf; void* reg; };
struct NVaBuf { NVa tag; alignas(16) uint64_t area[2 * FA_MAX]; };
static gd::VaPtr fa_valist(const FArgs& a, NVaBuf& b) {
  size_t o = 0;
  for (int i = 0; i < a.n; i++) {
    FaVal v; fa_val(a, i, v);
    if (a.ty[i] == FA_LDBL) { o = (o + 1) & ~(size_t)1; memcpy(&b.area[o], &v.ld, 16); o += 2; }
    else { uint64_t u = a.ty[i] == FA_I32 ? (uint64_t)(int64_t)v.i : (uint64_t)v.q; b.area[o++] = u; }
  }
  b.tag = NVa{48, 176, b.area, b.area};
  return reinterpret_cast<gd::VaPtr>(&b.tag);
}

