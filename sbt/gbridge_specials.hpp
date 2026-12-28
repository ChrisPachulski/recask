/* gbridge_specials.hpp: hand-written host bridges for varargs, setjmp/longjmp, dlopen/dlsym, signals, fts, threads and TLV (included by gbridge.hpp). */
static void sp_undeclared(CPU*, int k) { die_name("call to a host import with no header prototype (no bridge)", ENT[k].name); }
static void sp_ui_stop(CPU*, int k) { die_name("blocked window-server / AppKit-UI / GPU entry point (headless translation)", ENT[k].name); }
/* gdyld translate(no_gpu=True): Metal's device queries answer as on a Mac with no GPU; every other UI and GPU call still stops */
static pthread_once_t no_gpu_once = PTHREAD_ONCE_INIT;
static void no_gpu_note() {
  pthread_once(&no_gpu_once, [] { fprintf(stderr, "gdyld: no GPU (built with no_gpu=True): Metal device queries find no device\n"); fflush(stderr); });
}
static void sp_no_gpu_device(CPU* c, int) { no_gpu_note(); c->X[0] = 0; }
static void sp_no_gpu_devices(CPU* c, int k) {               /* an empty NSArray the caller owns */
  no_gpu_note();
  Class k_array = objc_getClass("NSArray");
  id none = k_array ? ((id (*)(Class, SEL))objc_msgSend)(k_array, sel_registerName("new")) : nullptr;
  if (!none) die_name("no empty NSArray for", ENT[k].name);
  c->X[0] = (uint64_t)(uintptr_t)none;
}
#ifdef GD_NO_UI_GUARD
/* gdyld translate(ui_guard=False): the real devices, watched for shaders that read colour attachments (gmetal.hpp) */
static void* metal_query(int k, const char* name) {
  void* f = dlsym(RTLD_DEFAULT, name);
  if (!f) die_name("Metal is not loaded for", ENT[k].name);
  return f;
}
static void sp_metal_device(CPU* c, int k) {
  id dev = ((id (*)())metal_query(k, "MTLCreateSystemDefaultDevice"))();
  gm::install(dev);
  c->X[0] = (uint64_t)(uintptr_t)dev;
}
static void sp_metal_devices(CPU* c, int k) {
  id all = ((id (*)())metal_query(k, "MTLCopyAllDevices"))();
  for (unsigned long i = 0, n = all ? gm::msg<unsigned long>(all, "count") : 0; i < n; i++) gm::install(gm::msg<id>(all, "objectAtIndex:", i));
  c->X[0] = (uint64_t)(uintptr_t)all;
}
#endif
static void sp_trap(CPU*, int k) { die_name("unsupported control transfer (ucontext, vfork, or C++ EH without the guest runtime)", ENT[k].name); }

/* setjmp family: the guest jmp_buf (192 bytes) holds x19..x29, the return address, sp, d8..d15, the signal mask and
   whether it was saved; longjmp throws a GuestResume to the frame that called setjmp (its return site is a resume point). */
enum { JB_X19 = 0, JB_PC = 11, JB_SP = 12, JB_D8 = 13, JB_MASK = 21, JB_SAVED = 22 };
static void jb_save(CPU* c, int save_mask) {
  uint64_t* jb = (uint64_t*)(uintptr_t)c->X[0];
  for (int i = 0; i < 11; i++) jb[JB_X19 + i] = c->X[19 + i];
  jb[JB_PC] = c->X[30]; jb[JB_SP] = c->SP;
  for (int i = 0; i < 8; i++) jb[JB_D8 + i] = c->V[8 + i].u64[0];
  sigset_t m = 0;
  if (save_mask) sigprocmask(SIG_BLOCK, nullptr, &m);
  jb[JB_MASK] = m; jb[JB_SAVED] = (uint64_t)save_mask;
  c->X[0] = 0;
}
[[noreturn]] static void jb_jump(CPU* c, int restore_mask) {
  const uint64_t* jb = (const uint64_t*)(uintptr_t)c->X[0];
  int v = (int)c->X[1];
  if (restore_mask && jb[JB_SAVED]) { sigset_t m = (sigset_t)jb[JB_MASK]; sigprocmask(SIG_SETMASK, &m, nullptr); }
  GuestResume r; r.regs = *c;
  for (int i = 0; i < 11; i++) r.regs.X[19 + i] = jb[JB_X19 + i];
  for (int i = 0; i < 8; i++) { r.regs.V[8 + i].u64[0] = jb[JB_D8 + i]; r.regs.V[8 + i].u64[1] = 0; }
  r.regs.X[30] = jb[JB_PC]; r.regs.SP = jb[JB_SP]; r.regs.X[0] = (uint64_t)(uint32_t)(v ? v : 1);
  r.sp = jb[JB_SP]; r.pc = jb[JB_PC];
  throw r;
}
static void sp_setjmp(CPU* c, int) { jb_save(c, 1); }
static void sp__setjmp(CPU* c, int) { jb_save(c, 0); }
static void sp_sigsetjmp(CPU* c, int) { jb_save(c, (int)c->X[1] != 0); }
static void sp_longjmp(CPU* c, int) { jb_jump(c, 1); }
static void sp__longjmp(CPU* c, int) { jb_jump(c, 0); }
static void sp_siglongjmp(CPU* c, int) { jb_jump(c, 1); }

/* dyld services the guest unwinder needs, answered with guest addresses */
struct GdUnwindSections { uint64_t mh, dwarf, dwarf_len, cu, cu_len; };   /* struct dyld_unwind_sections */
static void sp_find_unwind(CPU* c, int) {
  GdUnwindSections* o = (GdUnwindSections*)(uintptr_t)c->X[1];
  if (c->X[0] - (GD_SENTINEL - 16) < 32) {                    /* the sentinel frame: synthetic __eh_frame */
    *o = GdUnwindSections{GD_SENTINEL - 16, (uint64_t)(uintptr_t)go::EHF, go::EHF_LEN, 0, 0}; RET(1); return;
  }
  for (int k = 0; k < NIMG; k++)
    if (c->X[0] - IMG[k].lo < IMG[k].size) { *o = GdUnwindSections{IMG[k].lo, IMG[k].ehf, IMG[k].ehf_len, IMG[k].cu, IMG[k].cu_len}; RET(1); return; }
  RET(0);
}
static const char** gd_path;                                  /* each guest image's path as the guest sees it: in the live .app when packaged */
/* a guest address, as dyld answers (APIs::dladdr, MachOLoaded::findClosestSymbol) from the image as mapped: the header is
   __dso_handle; else the closest symbol at or below it among the image's global and local (non-debug) symbols of the
   section that holds it; none (a stripped image, a string literal) leaves the name null rather than naming a neighbour */
static void guest_dladdr(int k, uint64_t a, Dl_info* o) {
  const uint64_t lo = IMG[k].lo, slide = IMG[k].slide, ua = a - slide;
  *o = Dl_info{gd_path[k], (void*)(uintptr_t)lo, nullptr, nullptr};
  if (a == lo) { o->dli_sname = "__dso_handle"; o->dli_saddr = (void*)(uintptr_t)lo; return; }
  const mach_header_64* mh = (const mach_header_64*)(uintptr_t)lo;
  if (mh->magic != MH_MAGIC_64) return;
  const symtab_command* st = nullptr; const dysymtab_command* ds = nullptr;
  uint64_t le_vm = 0, le_off = 0; uint32_t sect = 0; bool hit = false;
  const uint8_t* lc = (const uint8_t*)(mh + 1);
  for (uint32_t i = 0; i < mh->ncmds; i++, lc += ((const load_command*)lc)->cmdsize) {
    const load_command* l = (const load_command*)lc;
    if (l->cmd == LC_SYMTAB) st = (const symtab_command*)lc;
    else if (l->cmd == LC_DYSYMTAB) ds = (const dysymtab_command*)lc;
    else if (l->cmd == LC_SEGMENT_64) {
      const segment_command_64* s = (const segment_command_64*)lc;
      if (!strcmp(s->segname, "__LINKEDIT")) { le_vm = s->vmaddr; le_off = s->fileoff; }
      const section_64* sc = (const section_64*)(s + 1);
      for (uint32_t j = 0; j < s->nsects && !hit; j++) { sect++; hit = ua - sc[j].addr < sc[j].size; }   /* dyld: 1-based, last if none */
    }
  }
  if (!st || !ds || !le_vm) return;
  uint64_t syms = slide + le_vm + st->symoff - le_off, pool = slide + le_vm + st->stroff - le_off;
  if (syms - lo + (uint64_t)st->nsyms * sizeof(nlist_64) > IMG[k].size || pool - lo + st->strsize > IMG[k].size) return;
  const nlist_64* sy = (const nlist_64*)(uintptr_t)syms;
  const nlist_64* best = nullptr;
  const uint32_t from[2] = {ds->iextdefsym, ds->ilocalsym}, cnt[2] = {ds->nextdefsym, ds->nlocalsym};
  for (int pass = 0; pass < 2; pass++)                        /* globals, then locals (debug entries skipped) */
    for (uint32_t i = from[pass]; i < from[pass] + cnt[pass] && i < st->nsyms; i++)
      if ((sy[i].n_type & N_TYPE) == N_SECT && !(pass && (sy[i].n_type & N_STAB)) && sy[i].n_value <= ua && sy[i].n_sect == sect
          && (!best || best->n_value < sy[i].n_value)) best = &sy[i];
  if (!best || best->n_value + slide == lo) return;           /* never the mach header's own symbol */
  const char* n = best->n_un.n_strx < st->strsize ? (const char*)(uintptr_t)pool + best->n_un.n_strx : nullptr;
  o->dli_sname = n && *n == '_' ? n + 1 : n;
  o->dli_saddr = (void*)(uintptr_t)(best->n_value + slide);
}
/* dladdr: a guest address as above; an import slot or host-function handle the guest holds: the host function it stands for,
   with dli_saddr given back as the guest's own pointer when it is that function's start */
static void sp_dladdr(CPU* c, int) {
  Dl_info* o = (Dl_info*)(uintptr_t)c->X[1];
  uint64_t a = c->X[0];
  if (!o) { RET(0); return; }
  for (int k = 0; k < NIMG; k++)
    if (a - IMG[k].lo < IMG[k].size) { guest_dladdr(k, a, o); RET(1); return; }
  const void* h = nullptr;
  if (int k = import_slot(a); k >= 0) h = ENT[k].hostfn ? ENT[k].hostfn : ENT[k].addr;
  else if (int j = handle_index(a); j >= 0) h = HND[j].fn;
  int r = dladdr(h ? h : (const void*)(uintptr_t)a, o);
  if (r && h && o->dli_saddr == h) o->dli_saddr = (void*)(uintptr_t)a;
  RET(r);
}

/* thread_local destructors (_tlv_atexit): per-thread LIFO list run by a key destructor at thread exit, and by exit() on
   the calling thread before atexit handlers and static destructors (Darwin's exit runs _tlv_exit first) */
struct TlvDtor { uint64_t fn, obj; TlvDtor* next; };
static pthread_key_t tlvd_key; static pthread_once_t tlvd_once = PTHREAD_ONCE_INIT;
static void tlvd_drain() {
  for (TlvDtor* d; (d = (TlvDtor*)pthread_getspecific(tlvd_key)); free(d)) {
    pthread_setspecific(tlvd_key, d->next);
    gd::call_guest<void, uint64_t>(d->fn, d->obj);
  }
}
static void tlvd_run(void* p) { pthread_setspecific(tlvd_key, p); tlvd_drain(); }
static void tlvd_make() { pthread_key_create(&tlvd_key, tlvd_run); }
static void sp_tlv_atexit(CPU* c, int) {
  pthread_once(&tlvd_once, tlvd_make);
  TlvDtor* d = (TlvDtor*)malloc(sizeof *d);
  *d = TlvDtor{c->X[0], c->X[1], (TlvDtor*)pthread_getspecific(tlvd_key)};
  pthread_setspecific(tlvd_key, d);
}
static void atexit_thunk(void* p) { TlvDtor* d = (TlvDtor*)p; gd::call_guest<void, uint64_t>(d->fn, d->obj); }
static void sp_cxa_atexit(CPU* c, int) {                      /* one host thunk for every guest dtor: no closure slot each */
  TlvDtor* d = (TlvDtor*)malloc(sizeof *d);                   /* lives until exit */
  *d = TlvDtor{c->X[0], c->X[1], nullptr};
  RET(__cxa_atexit(atexit_thunk, d, (void*)(uintptr_t)c->X[2]));
}
static void sp_exit(CPU* c, int) { pthread_once(&tlvd_once, tlvd_make); tlvd_drain(); exit((int)c->X[0]); }
/* *_l: the varargs core runs under the given locale (NULL is the C locale, LC_GLOBAL_LOCALE the global one) */
struct UseLocale {
  locale_t old;
  explicit UseLocale(uint64_t g) {
    static locale_t c_loc = newlocale(LC_ALL_MASK, "C", (locale_t)0);
    old = uselocale(g ? (locale_t)(uintptr_t)g : c_loc);
  }
  ~UseLocale() { uselocale(old); }
};
static void sp_snprintf_l(CPU* c, int) { UseLocale u(c->X[2]); RET((int)gfmt((char*)c->X[0], (size_t)c->X[1], S(c->X[3]), VA(c->SP))); }
static void sp_asprintf_l(CPU* c, int) { UseLocale u(c->X[1]); RET(gvasprintf((char**)c->X[0], S(c->X[2]), VA(c->SP))); }
static void sp_sscanf_l(CPU* c, int) { UseLocale u(c->X[1]); RET(gscan(S(c->X[0]), nullptr, S(c->X[2]), VA(c->SP))); }
static void sp_nop(CPU*, int) {}
static void sp_chkstk(CPU* c, int) {  // x9 = frame size in bytes (clang darwin arm64): touch every 4 KB page top-down as native
  const volatile char* p = (const char*)(uintptr_t)c->SP;
  uint64_t n = c->X[9];
  for (uint64_t o = 4096; o < n; o += 4096) (void)p[-(int64_t)o];
  if (n) (void)p[-(int64_t)n];
}
/* compiler-rt 128-bit division (no header declares it): AAPCS64 passes each __int128 in an even x pair, returns x0:x1 */
static unsigned __int128 u128(const CPU* c, int i) { return (unsigned __int128)c->X[i + 1] << 64 | c->X[i]; }
static void ret128(CPU* c, unsigned __int128 v) { c->X[0] = (uint64_t)v; c->X[1] = (uint64_t)(v >> 64); }
static void sp_udivti3(CPU* c, int) { ret128(c, u128(c, 0) / u128(c, 2)); }
static void sp_umodti3(CPU* c, int) { ret128(c, u128(c, 0) % u128(c, 2)); }
static void sp_divti3(CPU* c, int) { ret128(c, (unsigned __int128)((__int128)u128(c, 0) / (__int128)u128(c, 2))); }
static void sp_modti3(CPU* c, int) { ret128(c, (unsigned __int128)((__int128)u128(c, 0) % (__int128)u128(c, 2))); }
static void sp_floattidf(CPU* c, int) { memset(&c->V[0], 0, 16); c->V[0].f64[0] = (double)(__int128)u128(c, 0); }
static void sp_stub_binder(CPU*, int) { die("dyld_stub_binder reached: gdyld binds lazy pointers eagerly", 0); }
static void sp_stack_chk_fail(CPU*, int) { die("guest stack smashing detected (__stack_chk_fail)", 0); }
static void sp_printf(CPU* c, int) { RET(gvfprintf(stdout, S(c->X[0]), VA(c->SP))); }
static void sp_fprintf(CPU* c, int) { RET(gvfprintf((FILE*)c->X[0], S(c->X[1]), VA(c->SP))); }
static void sp_vprintf(CPU* c, int) { RET(gvfprintf(stdout, S(c->X[0]), VA(c->X[1]))); }
static void sp_vfprintf(CPU* c, int) { RET(gvfprintf((FILE*)c->X[0], S(c->X[1]), VA(c->X[2]))); }
static void sp_sprintf(CPU* c, int) { RET((int)gfmt((char*)c->X[0], (size_t)-1 >> 1, S(c->X[1]), VA(c->SP))); }
static void sp_vsprintf(CPU* c, int) { RET((int)gfmt((char*)c->X[0], (size_t)-1 >> 1, S(c->X[1]), VA(c->X[2]))); }
static void sp_snprintf(CPU* c, int) { RET((int)gfmt((char*)c->X[0], (size_t)c->X[1], S(c->X[2]), VA(c->SP))); }
static void sp_vsnprintf(CPU* c, int) { RET((int)gfmt((char*)c->X[0], (size_t)c->X[1], S(c->X[2]), VA(c->X[3]))); }
/* fortified variants: (buf, flag, objsize, fmt, ...) and (buf, maxlen, flag, objsize, fmt, ...). Libc's checks: objsize
   below maxlen, or an output that does not fit objsize, ends in libc's own overflow report (reproduced by a failing host
   __snprintf_chk call). */
extern "C" int __snprintf_chk(char*, size_t, int, size_t, const char*, ...);
[[noreturn]] static void chk_fail() {
  char b[1];
  __snprintf_chk(b, 2, 0, 1, "%s", "");                       /* maxlen 2 > objsize 1: libc's __chk_fail_overflow */
  __builtin_trap();
}
static int sprintf_chk(char* d, size_t os, const char* f, const uint64_t* va) {
  if (!os) chk_fail();
  size_t n = gfmt(d, os, f, va);
  if (n >= os) chk_fail();
  return (int)n;
}
static int snprintf_chk(char* d, size_t mx, size_t os, const char* f, const uint64_t* va) {
  if (mx > os) chk_fail();
  return (int)gfmt(d, mx, f, va);
}
static void sp_sprintf_chk(CPU* c, int) { RET(sprintf_chk((char*)c->X[0], (size_t)c->X[2], S(c->X[3]), VA(c->SP))); }
static void sp_vsprintf_chk(CPU* c, int) { RET(sprintf_chk((char*)c->X[0], (size_t)c->X[2], S(c->X[3]), VA(c->X[4]))); }
static void sp_snprintf_chk(CPU* c, int) { RET(snprintf_chk((char*)c->X[0], (size_t)c->X[1], (size_t)c->X[3], S(c->X[4]), VA(c->SP))); }
static void sp_vsnprintf_chk(CPU* c, int) { RET(snprintf_chk((char*)c->X[0], (size_t)c->X[1], (size_t)c->X[3], S(c->X[4]), VA(c->X[5]))); }
static char gd_exe_path[PATH_MAX];                            /* realpath of the running translated executable */
static char gd_exe_dir[PATH_MAX];                             /* directory of gd_exe_path */
static char gd_apple_exe[PATH_MAX + 32];                      /* executable_path=... entry when packaged in a .app */
static char gd_image_dir[PATH_MAX];                           /* the images of a packaged program */
static bool gd_bundle_mode;                                   /* true when gd_image_dir holds image0.bin: <exe_dir>/../Resources/recask, or for a
                                                                 helper program at its original place in the .app, Contents/Resources/recask/<name> */
static void gd_init_paths();                                  /* called at start of main() before guest images load */
static void sp_NSGetExecutablePath(CPU* c, int) {            /* the guest executable's path, or the live .app path when packaged */
  const char* ep = gd_path[0];
  uint32_t* size = (uint32_t*)(uintptr_t)c->X[1];
  size_t n = strlen(ep) + 1;
  if (n > *size) { *size = (uint32_t)n; RET(-1); return; }
  memcpy((void*)(uintptr_t)c->X[0], ep, n); RET(0);
}
static void sp_asprintf(CPU* c, int) { RET(gvasprintf((char**)c->X[0], S(c->X[1]), VA(c->SP))); }
static void sp_vasprintf(CPU* c, int) { RET(gvasprintf((char**)c->X[0], S(c->X[1]), VA(c->X[2]))); }
static int gvdprintf(int fd, const char* f, const uint64_t* va) {
  char* b = nullptr; int n = gvasprintf(&b, f, va);
  if (n > 0 && write(fd, b, (size_t)n) != n) n = -1;
  free(b); return n;
}
static void sp_dprintf(CPU* c, int) { RET(gvdprintf((int)c->X[0], S(c->X[1]), VA(c->SP))); }
static void sp_vdprintf(CPU* c, int) { RET(gvdprintf((int)c->X[0], S(c->X[1]), VA(c->X[2]))); }
static void sp_syslog(CPU* c, int) { char* b = nullptr; gvasprintf(&b, S(c->X[1]), VA(c->SP)); syslog((int)c->X[0], "%s", b ? b : ""); free(b); }
static void sp_sscanf(CPU* c, int) { RET(gscan(S(c->X[0]), nullptr, S(c->X[1]), VA(c->SP))); }
static void sp_vsscanf(CPU* c, int) { RET(gscan(S(c->X[0]), nullptr, S(c->X[1]), VA(c->X[2]))); }
static void sp_fscanf(CPU* c, int) { RET(gscan(nullptr, (FILE*)c->X[0], S(c->X[1]), VA(c->SP))); }
static void sp_vfscanf(CPU* c, int) { RET(gscan(nullptr, (FILE*)c->X[0], S(c->X[1]), VA(c->X[2]))); }
static void sp_scanf(CPU* c, int) { RET(gscan(nullptr, stdin, S(c->X[0]), VA(c->SP))); }
static void sp_vscanf(CPU* c, int) { RET(gscan(nullptr, stdin, S(c->X[0]), VA(c->X[1]))); }
static void sp_open(CPU* c, int) { RET(open(S(c->X[0]), (int)c->X[1], (int)VA(c->SP)[0])); }
static void sp_openat(CPU* c, int) { RET(openat((int)c->X[0], S(c->X[1]), (int)c->X[2], (int)VA(c->SP)[0])); }
static void sp_sem_open(CPU* c, int) {                        /* mode and value are there only with O_CREAT */
  int fl = (int)c->X[1];
  const uint64_t* va = VA(c->SP);
  c->X[0] = (uint64_t)(uintptr_t)(fl & O_CREAT ? sem_open(S(c->X[0]), fl, (int)va[0], (unsigned)va[1]) : sem_open(S(c->X[0]), fl));
}
static void sp_shm_open(CPU* c, int) { RET(shm_open(S(c->X[0]), (int)c->X[1], (int)VA(c->SP)[0])); }
static void sp_tparm(CPU* c, int) {                           /* curses: up to nine long parameters */
  using F = char* (*)(const char*, ...);
  static F real = (F)dlsym(RTLD_DEFAULT, "tparm");
  if (!real) die_name("symbol not found in the host", "_tparm");
  const uint64_t* v = VA(c->SP);
  c->X[0] = (uint64_t)(uintptr_t)real(S(c->X[0]), (long)v[0], (long)v[1], (long)v[2], (long)v[3], (long)v[4], (long)v[5], (long)v[6], (long)v[7], (long)v[8]);
}
static void sp_fcntl(CPU* c, int) { RET(fcntl((int)c->X[0], (int)c->X[1], (long)VA(c->SP)[0])); }
static void sp_ioctl(CPU* c, int) { RET(ioctl((int)c->X[0], (unsigned long)c->X[1], (void*)(uintptr_t)VA(c->SP)[0])); }
static int guest_image(uint64_t a) {
  for (int k = 0; k < NIMG; k++) if (a - IMG[k].lo < IMG[k].size) return k;
  return -1;
}
/* first export of nm by guest images [from, to), in load order */
static uint64_t guest_export(const char* nm, int from, int to) {
  for (int i = 0; i < NGEXP; i++)                             /* ponytail: linear scan; index it if dlsym gets hot */
    if (GEXP[i].img >= from && GEXP[i].img < to && !strcmp(GEXP[i].name, nm)) return GEXP[i].addr;
  return 0;
}
/* ---- guest dlopen: a guest image of this translation, by path, install name, @rpath / @loader_path / @executable_path
   (expanded against the calling guest image and the guest executable, as dyld does), gets a guest handle; anything else
   goes to the host's dlopen, with the @-prefix already expanded. An arm64-only image outside the load graph was never
   translated: NULL, and dlerror says so. dlopen(NULL) is RTLD_DEFAULT, or RTLD_MAIN_ONLY with RTLD_FIRST, as dyld returns.
   Every dlopen / dlsym starts with no pending error, as dyld's do. ---- */
static const uint64_t GD_DLH = GD_HANDLE_BASE - 4096;          /* image k's handle: GD_DLH + 16k, +1 with RTLD_FIRST (a reserved
                                                                  PROT_NONE page) */
static int dl_image(uint64_t h) {
  uint64_t o = h - GD_DLH;
  return o < (uint64_t)NIMG * 16 && o % 16 <= 1 && o < 4096 - 64 ? (int)(o / 16) : -1;
}
static __thread char dl_msg[PATH_MAX + 160]; static __thread bool dl_msg_set;
static void dl_clear() { dl_msg_set = false; (void)dlerror(); }   /* ours and the host's */
static void dl_fail(const char* h, const char* nm) {            /* dyld's message for a symbol not found, the only pending one */
  dl_clear(); snprintf(dl_msg, sizeof dl_msg, "dlsym(%s, %s): symbol not found", h, nm); dl_msg_set = true;
}

/* ---- initializers: dyld's runInitializersBottomUpPlusUpwardLinks, at start from the main executable and on dlopen from the
   opened image: an image is marked when first reached (one already started, or a cycle back into it, is skipped), its
   dependencies run first and its upward links after the rest, then its +load methods and initializers ---- */
static unsigned char* istate;                                  /* 0 pending, 1 initializing, 2 ready */
static unsigned char* global_image;                            /* visible via RTLD_DEFAULT */
static pthread_mutex_t init_mu = PTHREAD_RECURSIVE_MUTEX_INITIALIZER;
struct InitLock {
  InitLock() { pthread_mutex_lock(&init_mu); }
  ~InitLock() { pthread_mutex_unlock(&init_mu); }
};
static int g_argc; static char** g_argv; static char** g_envp;
static const char* g_apple[] = {"executable_path=", nullptr};
static bool g_init_only;                                       /* GDYLD_INIT_ONLY: report each image's +load and initializers */
static void run_image(int k, CPU* c, uint64_t top) {          /* c: the main CPU at start (top: its stack), else a nested call */
  if (g_init_only) { fprintf(stderr, "gdyld-init: image %d %s: +load\n", k, IMG[k].path); fflush(stderr); }
  if (c) { seg_start(c, top, 0, 0); c->X[29] = 0; }           /* +load runs on the main guest stack */
  go::objc_load_image(k);
  int n = 0;
  for (int i = 0; i < NINIT; i++) {
    if (INIT_IMG[i] != k) continue;
    if (g_init_only) { fprintf(stderr, "gdyld-init: image %d initializer %d at 0x%llx\n", k, n, (unsigned long long)INITS[i]); fflush(stderr); }
    uint64_t argc = (uint64_t)g_argc, argv = (uint64_t)(uintptr_t)g_argv, envp = (uint64_t)(uintptr_t)g_envp, apple = (uint64_t)(uintptr_t)g_apple, z = 0;
    if (c) {
      seg_start(c, top, 0, 0); c->X[0] = argc; c->X[1] = argv; c->X[2] = envp; c->X[3] = apple; c->X[4] = 0; c->X[29] = 0;
      dispatch(c, INITS[i]); guest_returned(c);
    } else gd::call_guest<void, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t>(INITS[i], argc, argv, envp, apple, z);
    n++;
  }
  if (g_init_only) { fprintf(stderr, "gdyld-init: image %d %s: %d initializers ran\n", k, IMG[k].path, n); fflush(stderr); }
}
enum { DANGLE_MAX = 256 };
static void init_up(int k, CPU* c, uint64_t top, int* dang, int& nd) {
  if (istate[k]) return;                                       /* same-thread cycle or completed dependency */
  istate[k] = 1;
  for (int i = 0; i < GD_DLI[k].nidep; i++) {
    int j = GD_DLI[k].idep[i];
    if (j >= 0) { init_up(j, c, top, dang, nd); continue; }
    bool have = false;
    for (int x = 0; x < nd; x++) have = have || dang[x] == ~j;
    if (!have && nd == DANGLE_MAX) die("more than 256 upward-linked images", (uint64_t)k);
    if (!have) dang[nd++] = ~j;
  }
  run_image(k, c, top);
  istate[k] = 2;
}
/* _dyld_register_func_for_add_image: the guest's callbacks get every open guest image, then each image a later dlopen brings in,
   before the initializers of that dlopen run */
static unsigned char* opened;                                  /* guest images dyld would have mapped so far (under InitLock) */
static uint64_t* add_fns; static int nadd_fns;
static void image_added(uint64_t fn, int k) {
  uint64_t header = IMG[k].lo, slide = IMG[k].slide;
  gd::call_guest<void, uint64_t, uint64_t>(fn, header, slide);
}
static void images_open(int k) {                               /* image k and what it links, breadth first */
  if (!opened && !(opened = (unsigned char*)calloc((size_t)NIMG + 1, 1))) die("image state allocation failed", (uint64_t)NIMG);
  if (opened[k]) return;
  int* fresh = (int*)calloc((size_t)NIMG + 1, sizeof(int));
  if (!fresh) die("image state allocation failed", (uint64_t)NIMG);
  int n = 0;
  opened[k] = 1; fresh[n++] = k;
  for (int at = 0; at < n; at++)
    for (int i = 0; i < GD_DLI[fresh[at]].nidep; i++) {
      int j = GD_DLI[fresh[at]].idep[i];
      if (j < 0) j = ~j;                                       /* an upward link */
      if (!opened[j]) { opened[j] = 1; fresh[n++] = j; }
    }
  for (int f = 0, fns = nadd_fns; f < fns; f++) for (int i = 0; i < n; i++) image_added(add_fns[f], fresh[i]);
  free(fresh);
}
static void sp_add_image(CPU* c, int k) {
  InitLock lock;
  uint64_t fn = c->X[0];
  int* now = (int*)calloc((size_t)NIMG + 1, sizeof(int));
  add_fns = (uint64_t*)realloc(add_fns, ((size_t)nadd_fns + 1) * sizeof(uint64_t));
  if (!now || !add_fns) die("image callback allocation failed", (uint64_t)nadd_fns);
  int n = 0;
  for (int i = 0; i < NIMG; i++) if (opened && opened[i]) now[n++] = i;
  add_fns[nadd_fns++] = fn;
  for (int i = 0; i < n; i++) image_added(fn, now[i]);
  free(now);
  c->X[0] = fn;
  Gen<&::_dyld_register_func_for_add_image>::call(c, k);       /* the host's own images, now and later */
}
static void init_from(int k, CPU* c, uint64_t top) {
  InitLock lock;
  if (GD_NDLI != NIMG) {                                      /* a build without gdyld's tables: load order */
    for (int o = 0; o < NORDER; o++) if (!istate[ORDER[o]]) {
      istate[ORDER[o]] = 1;
      run_image(ORDER[o], c, top);
      istate[ORDER[o]] = 2;
    }
    return;
  }
  images_open(k);
  int d1[DANGLE_MAX], d2[DANGLE_MAX], d3[DANGLE_MAX], n1 = 0, n2 = 0, n3 = 0;
  init_up(k, c, top, d1, n1);
  for (int i = 0; i < n1; i++) init_up(d1[i], c, top, d2, n2);
  for (int i = 0; i < n2; i++) init_up(d2[i], c, top, d3, n3);
}
static void dir_of(const char* p, char* out) {                /* out: PATH_MAX bytes */
  strlcpy(out, p, PATH_MAX);
  char* s = strrchr(out, '/');
  if (s) *s = 0; else strlcpy(out, ".", PATH_MAX);
}
/* length of the .app's own path at the start of the original and the live executable path: both end in the same
   /Contents/... directory (an .app may sit inside another one, so the first /Contents/ need not be its own) */
static bool app_roots(size_t* orig, size_t* live) {
  char od[PATH_MAX]; dir_of(IMG[0].path, od);
  const size_t n = strlen(gd_exe_dir);
  for (const char* t = od; (t = strstr(t, "/Contents/")); t++)
    if (size_t m = strlen(t); m <= n && !strcmp(gd_exe_dir + n - m, t)) { *orig = (size_t)(t - od); *live = n - m; return true; }
  return false;
}
static void gd_live_paths() {                                 /* image paths inside the original .app move with it */
  size_t from = 0, to = 0;
  gd_path = (const char**)calloc((size_t)NIMG, sizeof *gd_path);
  if (!gd_path) gd_die("out of memory for image paths", (uint64_t)NIMG);
  const bool moved = gd_bundle_mode && app_roots(&from, &to);
  for (int k = 0; k < NIMG; k++) {
    const char* p = IMG[k].path;
    char* live = nullptr;
    if (gd_bundle_mode && k == 0) p = gd_exe_path;
    else if (moved && !strncmp(p, IMG[0].path, from) && p[from] == '/') {
      if (asprintf(&live, "%.*s%s", (int)to, gd_exe_path, p + from) < 0) gd_die("out of memory for image paths", (uint64_t)k);
      p = live;
    }
    gd_path[k] = p;
  }
}
static void gd_init_paths() {
  uint32_t sz = (uint32_t)PATH_MAX;
  char raw[PATH_MAX];
  if (_NSGetExecutablePath(raw, &sz) == 0 && realpath(raw, gd_exe_path)) {
    dir_of(gd_exe_path, gd_exe_dir);
    char probe[PATH_MAX];
    const char* live = strstr(gd_exe_path, "/Contents/"); const char* orig = strstr(IMG[0].path, "/Contents/");
    snprintf(gd_image_dir, sizeof gd_image_dir, "%s/../Resources/recask", gd_exe_dir);
    snprintf(probe, sizeof probe, "%s/image0.bin", gd_image_dir);
    if (access(probe, R_OK) && live && orig && !strcmp(live, orig)) {
      snprintf(gd_image_dir, sizeof gd_image_dir, "%.*s/Contents/Resources/recask/%s", (int)(live - gd_exe_path), gd_exe_path, strrchr(live, '/') + 1);
      snprintf(probe, sizeof probe, "%s/image0.bin", gd_image_dir);
    }
    gd_bundle_mode = access(probe, R_OK) == 0;
    if (gd_bundle_mode) {
      snprintf(gd_apple_exe, sizeof gd_apple_exe, "executable_path=%s", gd_exe_path);
      g_apple[0] = gd_apple_exe;
    }
  }
  gd_live_paths();
}
static FILE* open_guest_image(const char* orig) {             /* select one root on image zero for the entire build */
  static bool use_build_dir;
  if (use_build_dir) return fopen(orig, "rb");
  const char* base = strrchr(orig, '/');
  base = base ? base + 1 : orig;
  char cand[PATH_MAX];
  if (gd_exe_dir[0]) {
    if (gd_bundle_mode) {
      snprintf(cand, sizeof cand, "%s/%s", gd_image_dir, base);
      return fopen(cand, "rb");
    }
    snprintf(cand, sizeof cand, "%s/%s", gd_exe_dir, base);
    if (orig != IMG[0].file || access(cand, F_OK) == 0) return fopen(cand, "rb");
  }
  use_build_dir = true;
  return fopen(orig, "rb");
}
static void dl_expand(const char* p, int img, char* out) {    /* @loader_path of guest image img, @executable_path of the guest */
  char d[PATH_MAX];
  if (!strncmp(p, "@loader_path", 12)) {
    dir_of(gd_path[img], d); snprintf(out, PATH_MAX, "%s%s", d, p + 12);
  } else if (!strncmp(p, "@executable_path", 16)) {
    dir_of(gd_path[0], d); snprintf(out, PATH_MAX, "%s%s", d, p + 16);
  } else strlcpy(out, p, PATH_MAX);
}
static int dl_try(const char* cand, char* first) {            /* guest image at this path, else -1; first: the first file that exists */
  char r[PATH_MAX];
  if (!realpath(cand, r)) return -1;
  for (int k = 0; k < NIMG; k++) if (!strcmp(r, gd_path[k]) || !strcmp(r, IMG[k].path)) return k;
  if (!first[0]) strlcpy(first, r, PATH_MAX);
  return -1;
}
/* image k for a load name requested by guest image me: an install name first, then the candidate paths (@rpath: the
   LC_RPATHs of the caller, then of the main executable, each expanded against the image that declares it) */
static const char* leaf_of(const char* p) { const char* s = strrchr(p, '/'); return s ? s + 1 : p; }
static int dl_find(const char* nm, int me, char* first) {
  for (int k = 0; k < GD_NDLI; k++) if (GD_DLI[k].id && !strcmp(GD_DLI[k].id, nm)) return k;
  if (!strchr(nm, '/'))                                       /* a leaf name: an image already loaded under it, as dyld matches */
    for (int k = 0; k < NIMG; k++)
      if (!strcmp(leaf_of(IMG[k].path), nm) || (k < GD_NDLI && GD_DLI[k].id && !strcmp(leaf_of(GD_DLI[k].id), nm))) return k;
  char cand[PATH_MAX];
  if (strncmp(nm, "@rpath/", 7)) { dl_expand(nm, me, cand); return dl_try(cand, first); }
  const int imgs[2] = {me, 0};
  for (int img : imgs) {
    if (img >= GD_NDLI) continue;
    for (const char* r = GD_DLI[img].rpaths; *r;) {
      size_t n = strcspn(r, "\n");
      char rp[PATH_MAX]; snprintf(rp, sizeof rp, "%.*s", (int)n, r);
      char x[PATH_MAX]; dl_expand(rp, img, x);
      snprintf(cand, sizeof cand, "%s/%s", x, nm + 7);
      if (int k = dl_try(cand, first); k >= 0) return k;
      r += n + (r[n] == '\n');
    }
  }
  return -1;
}
static bool arm64_only(const char* p) {                       /* a thin arm64 Mach-O, or a universal one without x86_64 */
  uint32_t h[64] = {0};
  FILE* f = fopen(p, "rb");
  if (!f) return false;
  size_t n = fread(h, 4, 64, f); fclose(f);
  if (n >= 2 && h[0] == MH_MAGIC_64) return h[1] == CPU_TYPE_ARM64;
  if (n < 2 || (h[0] != OSSwapHostToBigInt32(FAT_MAGIC) && h[0] != OSSwapHostToBigInt32(FAT_MAGIC_64))) return false;
  uint32_t cnt = OSSwapBigToHostInt32(h[1]), step = h[0] == OSSwapHostToBigInt32(FAT_MAGIC) ? 5 : 8;
  bool arm = false;
  for (uint32_t i = 0; i < cnt && 2 + i * step < n; i++) {
    uint32_t cpu = OSSwapBigToHostInt32(h[2 + i * step]);
    if (cpu == CPU_TYPE_X86_64) return false;
    arm = arm || cpu == CPU_TYPE_ARM64;
  }
  return arm;
}
static void sp_dlopen(CPU* c, int) {
  const char* nm = S(c->X[0]);
  int mode = (int)c->X[1], me = guest_image(c->X[30]);
  if (me < 0) me = 0;                                          /* called back from host code: the executable's view */
  dl_clear();
  if (!nm) { c->X[0] = (uint64_t)(uintptr_t)(mode & RTLD_FIRST ? RTLD_MAIN_ONLY : RTLD_DEFAULT); return; }
  char first[PATH_MAX] = "";
  if (int k = dl_find(nm, me, first); k >= 0) {
    InitLock lock;
    if ((mode & RTLD_NOLOAD) && !istate[k]) {
      snprintf(dl_msg, sizeof dl_msg, "gdyld: %s is not loaded", nm);
      dl_msg_set = true; c->X[0] = 0; return;
    }
    init_from(k, nullptr, 0);                                 /* its pending initializers run before dlopen returns */
    if (!(mode & RTLD_LOCAL) && istate[k] == 2) {
      if (k < GD_NDLI) for (int i = 0; i < GD_DLI[k].ndeps; i++) {
        int j = GD_DLI[k].deps[i];
        if (j >= 0 && istate[j] == 2) __atomic_store_n(&global_image[j], (unsigned char)1, __ATOMIC_RELEASE);
      }
      __atomic_store_n(&global_image[k], (unsigned char)1, __ATOMIC_RELEASE);
    }
    c->X[0] = GD_DLH + 16 * (uint64_t)k + (mode & RTLD_FIRST ? 1 : 0);
    return;
  }
  if (first[0] && arm64_only(first)) {
    snprintf(dl_msg, sizeof dl_msg, "gdyld: %s is an arm64 image that is not part of this translation (only the load graph "
             "is translated)", first);
    dl_msg_set = true; c->X[0] = 0; return;
  }
  c->X[0] = (uint64_t)(uintptr_t)dlopen(first[0] ? first : nm, mode);
}
static void sp_dlclose(CPU* c, int) {                         /* guest images are never unloaded */
  if (dl_image(c->X[0]) >= 0) { dl_clear(); RET(0); return; }
  RET(dlclose((void*)(uintptr_t)c->X[0]));
}
static void sp_dlerror(CPU* c, int) {
  if (dl_msg_set) { dl_msg_set = false; c->X[0] = (uint64_t)(uintptr_t)dl_msg; return; }
  c->X[0] = (uint64_t)(uintptr_t)dlerror();
}
static void (*dl_typed(const char* nm))(CPU*, void*) {        /* GD_DLTYPED's caller for nm (sorted by name), else nullptr */
  int lo = 0, hi = GD_NDLTYPED;
  while (lo < hi) { int m = (lo + hi) / 2, d = strcmp(GD_DLTYPED[m].name, nm); if (!d) return GD_DLTYPED[m].call; if (d < 0) lo = m + 1; else hi = m; }
  return nullptr;
}
static uint64_t host_sym(void* p, const char* nm) {           /* host code -> import slot, typed handle (GD_TYPED, GD_DLTYPED) or untyped handle */
  if (!p || !host_code(p)) return (uint64_t)(uintptr_t)p;
  void (*call)(CPU*, void*) = GD_TYPED(nm, p);
  if (!call) call = dl_typed(nm);
  return code_to_guest((uint64_t)(uintptr_t)p, call, call != nullptr);
}
static void* dl_host(int j, bool first) {                     /* host library j of GD_DLHOST, loaded with the program */
  return dlopen(GD_DLHOST[j], RTLD_LAZY | RTLD_NOLOAD | (first ? RTLD_FIRST : 0));   /* ponytail: one dlopen per lookup */
}
/* nm through a GD_DLI search list from position `from`: guest exports, host libraries through the host's own dlsym */
static uint64_t dl_search(const int* l, int n, int from, const char* nm, bool first) {
  for (int i = from; i < n; i++) {
    if (l[i] >= 0) { if (uint64_t g = guest_export(nm, l[i], l[i] + 1)) return g; continue; }
    if (void* h = dl_host(-1 - l[i], first))
      if (void* p = dlsym(h, nm)) return host_sym(p, nm);
  }
  return 0;
}
/* dlsym, with dyld's scopes: a guest handle searches its image and its dependencies depth first (RTLD_FIRST: the image and
   what it re-exports); RTLD_SELF / RTLD_NEXT the calling image's list from itself / after it; RTLD_MAIN_ONLY the guest
   executable; RTLD_DEFAULT every guest image in load order, then the host libraries after the translated executable (never
   the translator's own symbols); a host dlopen handle is the host's. A guest address comes back as is (a function becomes
   a typed closure wherever it reaches native code); host code -> import slot or untyped handle. */
static void sp_dlsym(CPU* c, int) {
  void* h = (void*)(uintptr_t)c->X[0];
  const char* nm = S(c->X[1]);
  int me = guest_image(c->X[30]), k = dl_image(c->X[0]);
  if (me < 0) me = 0;
  dl_clear();
  uint64_t r = 0;
  char hs[32]; snprintf(hs, sizeof hs, "%p", h);
  const char* hn = h == RTLD_DEFAULT ? "RTLD_DEFAULT" : h == RTLD_MAIN_ONLY ? "RTLD_MAIN_ONLY" : h == RTLD_NEXT ? "RTLD_NEXT"
                 : h == RTLD_SELF ? "RTLD_SELF" : hs;
  if (k >= 0 && k < GD_NDLI) {
    bool f = (c->X[0] - GD_DLH) % 16 == 1;
    r = f ? dl_search(GD_DLI[k].first, GD_DLI[k].nfirst, 0, nm, true) : dl_search(GD_DLI[k].deps, GD_DLI[k].ndeps, 0, nm, false);
  } else if ((h == RTLD_SELF || h == RTLD_NEXT) && me < GD_NDLI) r = dl_search(GD_DLI[me].deps, GD_DLI[me].ndeps, h == RTLD_NEXT, nm, false);
  else if (h == RTLD_MAIN_ONLY && GD_NDLI) r = dl_search(GD_DLI[0].first, GD_DLI[0].nfirst, 0, nm, true);
  else if (h == RTLD_DEFAULT || h == RTLD_SELF || h == RTLD_NEXT || h == RTLD_MAIN_ONLY) {
    for (int i = 0; i < NGEXP; i++) {
      int j = GEXP[i].img;
      if ((h == RTLD_MAIN_ONLY ? j == 0 : __atomic_load_n(&global_image[j], __ATOMIC_ACQUIRE)) &&
          !strcmp(GEXP[i].name, nm)) { r = GEXP[i].addr; break; }
    }
    if (!r && h != RTLD_MAIN_ONLY) r = host_sym(dlsym(RTLD_NEXT, nm), nm);
  } else { c->X[0] = host_sym(dlsym(h, nm), nm); return; }        /* a host handle: the host's own error on a miss */
  if (r) (void)dlerror();                                     /* misses on the way (host libraries) leave no error */
  else dl_fail(hn, nm);
  c->X[0] = r;
}
using SigH = void (*)(int);
using SigA = void (*)(int, siginfo_t*, void*);
/* SA_SIGINFO: the guest handler reads an Apple arm64 ucontext (mach/arm/_structs.h), not the host's x86 one. It holds
   the registers of the thread's innermost guest CPU (pc = its lr: the translated pc is not tracked) and the fault
   address. sp is never above the interrupted code's sp (translated code stores it to the CPU whenever it may go down,
   recompile.localize); x0-x30, NZCV and the V registers are as of the interrupted function's last call or return (they
   live in C locals in between). An edit to it cannot be applied to translated code, so a changed context stops loudly. */
struct GMctx { uint64_t far; uint32_t esr, exc; uint64_t x[29], fp, lr, sp, pc; uint32_t cpsr, pad; __uint128_t v[32]; uint32_t fpsr, fpcr; };
static_assert(__builtin_offsetof(GMctx, pc) == 272 && sizeof(GMctx) == 816, "Apple arm64 __darwin_mcontext64 layout");
struct GUctx { ucontext_t uc; GMctx mc; };                    /* __darwin_ucontext has one layout on both arches */
struct SigCtx {
  template<class R, class... A> static void run(uint64_t g, int s, siginfo_t* si, void* hu) {
    const ucontext_t* hc = (const ucontext_t*)hu;
    GUctx gc, before;
    memset(&gc, 0, sizeof gc);
    if (hc) { gc.uc.uc_onstack = hc->uc_onstack; gc.uc.uc_sigmask = hc->uc_sigmask; gc.uc.uc_stack = hc->uc_stack; }
    gc.uc.uc_mcsize = sizeof(GMctx); gc.uc.uc_mcontext = (mcontext_t)&gc.mc;
    if (si) gc.mc.far = (uint64_t)(uintptr_t)si->si_addr;
    if (const CPU* c = tls_cur) {
      for (int i = 0; i < 29; i++) gc.mc.x[i] = c->X[i];
      gc.mc.fp = c->X[29]; gc.mc.lr = c->X[30]; gc.mc.sp = c->SP; gc.mc.pc = c->X[30];
      gc.mc.cpsr = c->NF << 31 | c->ZF << 30 | c->CF << 29 | c->VF << 28;
      for (int i = 0; i < 32; i++) memcpy(&gc.mc.v[i], &c->V[i], 16);
    }
    memcpy(&before, &gc, sizeof gc);
    void* up = &gc.uc;
    gd::call_guest<void, int, siginfo_t*, void*>(g, s, si, up);
    if (memcmp(&before, &gc, sizeof gc)) die("SA_SIGINFO handler changed the machine context (an edit cannot be applied to translated code)", g);
  }
};
static SigA sig_host_fn(uint64_t g) { return in_guest(g) ? gd::Pool<SigA, SigCtx>::get(g) : gd::to_host_fn<SigA>(g); }
static void sp_sigaction(CPU* c, int) {                       /* the handler sits in the struct: bridged on a host copy */
  const struct sigaction* ga = (const struct sigaction*)(uintptr_t)c->X[1];
  struct sigaction* go = (struct sigaction*)(uintptr_t)c->X[2];
  struct sigaction ha, ho;
  memset(&ho, 0, sizeof ho);
  if (ga) {
    ha = *ga;
    uint64_t g = (uint64_t)(uintptr_t)ga->__sigaction_u.__sa_handler;
    if (ga->sa_flags & SA_SIGINFO) ha.__sigaction_u.__sa_sigaction = sig_host_fn(g);
    else ha.__sigaction_u.__sa_handler = gd::to_host_fn<SigH>(g);
  }
  int r = sigaction((int)c->X[0], ga ? &ha : nullptr, go ? &ho : nullptr);
  if (go && r == 0) {
    uint64_t g = ho.sa_flags & SA_SIGINFO ? gd::to_guest_fn<SigA>(ho.__sigaction_u.__sa_sigaction)
                                          : gd::to_guest_fn<SigH>(ho.__sigaction_u.__sa_handler);
    *go = ho; go->__sigaction_u.__sa_handler = reinterpret_cast<SigH>((uintptr_t)g);
  }
  RET(r);
}

/* fts_open/fts_read/fts_children: FTS exposes fts_compar directly in a host-owned struct (in a union with fts_compar_b).
   Preserve the guest's comparator pointer in fts_compar whenever control is in guest code, swapping in the typed native
   closure only for the duration of the host libc call (restored via RAII even on unwind). */
using FtsCmp = int (*)(const FTSENT**, const FTSENT**);
using FtsField = decltype(FTS::fts_compar);
static bool fts_is_block(const FTS* f) {
#ifdef FTS_BLOCK_COMPAR
  return (f->fts_options & FTS_BLOCK_COMPAR) != 0;
#else
  (void)f; return false;
#endif
}
struct FtsSwap {
  FTS* f; uint64_t g; uint64_t h;
  FtsSwap(FTS* fts) : f(fts), g(0), h(0) {
    if (!f || fts_is_block(f)) return;
    uint64_t cur = (uint64_t)(uintptr_t)f->fts_compar;
    if (!guest_code(cur)) return;
    g = cur; h = (uint64_t)(uintptr_t)gd::to_host_fn<FtsCmp>(cur);
    f->fts_compar = reinterpret_cast<FtsField>((uintptr_t)h);
  }
  ~FtsSwap() {
    if (g && (uint64_t)(uintptr_t)f->fts_compar == h) f->fts_compar = reinterpret_cast<FtsField>((uintptr_t)g);
  }
};
static void sp_fts_open(CPU* c, int) {
  uint64_t g = c->X[2];
  FTS* f = fts_open((char* const*)(uintptr_t)c->X[0], (int)c->X[1], gd::to_host_fn<FtsCmp>(g));
  if (f && !fts_is_block(f) && guest_code(g))
    f->fts_compar = reinterpret_cast<FtsField>((uintptr_t)g);
  c->X[0] = (uint64_t)(uintptr_t)f;
}
static void sp_fts_read(CPU* c, int) {
  FTS* f = (FTS*)(uintptr_t)c->X[0];
  FtsSwap sw(f);
  c->X[0] = (uint64_t)(uintptr_t)fts_read(f);
}
static void sp_fts_children(CPU* c, int) {
  FTS* f = (FTS*)(uintptr_t)c->X[0];
  FtsSwap sw(f);
  c->X[0] = (uint64_t)(uintptr_t)fts_children(f, (int)c->X[1]);
}
static void sp_fts_close(CPU* c, int) { RET(fts_close((FTS*)(uintptr_t)c->X[0])); }
static void sp_fts_set(CPU* c, int) { RET(fts_set((FTS*)(uintptr_t)c->X[0], (FTSENT*)(uintptr_t)c->X[1], (int)c->X[2])); }

/* libedit calls hooks the guest stores in its exported variables (rl_startup_hook = f). While a bridged rl_* function runs
   (gdyld bridge_entry, GD_RL) each one holding guest code is a closure of its type; the guest's value comes back after. A
   hook the guest installs from inside such a callback reaches libedit at the next call only.
   The types are what libedit calls, not the header's older VFunction and Function. */
struct RlHook { void** var; void* (*mk)(uint64_t); const char* name; };
template<class F> static void* rl_mk(uint64_t g) { return reinterpret_cast<void*>(gd::to_host_fn<F>(g)); }
static RlHook RL_HOOKS[] = {
  {nullptr, &rl_mk<char** (*)(const char*, int, int)>, "rl_attempted_completion_function"},
  {nullptr, &rl_mk<char* (*)(const char*, int)>, "rl_completion_entry_function"},
  {nullptr, &rl_mk<char* (*)()>, "rl_completion_word_break_hook"},
  {nullptr, &rl_mk<int (*)(const char*, int)>, "rl_startup_hook"},
  {nullptr, &rl_mk<int (*)(const char*, int)>, "rl_pre_input_hook"},
  {nullptr, &rl_mk<int (*)(FILE*)>, "rl_getc_function"},
  {nullptr, &rl_mk<void (*)()>, "rl_redisplay_function"},
  {nullptr, &rl_mk<void (*)(char**, int, int)>, "rl_completion_display_matches_hook"},
  {nullptr, &rl_mk<void (*)(int)>, "rl_prep_term_function"},
  {nullptr, &rl_mk<void (*)()>, "rl_deprep_term_function"},
};
enum { RL_N = sizeof RL_HOOKS / sizeof *RL_HOOKS };
struct RlSwap {
  void *g[RL_N], *h[RL_N];
  RlSwap() {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, [] { for (RlHook& k : RL_HOOKS) k.var = (void**)dlsym(RTLD_DEFAULT, k.name); });
    for (int i = 0; i < RL_N; i++) {
      void* v = RL_HOOKS[i].var ? *RL_HOOKS[i].var : nullptr;
      g[i] = v && guest_code((uint64_t)(uintptr_t)v) ? v : nullptr; h[i] = nullptr;
      if (g[i]) *RL_HOOKS[i].var = h[i] = RL_HOOKS[i].mk((uint64_t)(uintptr_t)v);
    }
  }
  ~RlSwap() { for (int i = 0; i < RL_N; i++) if (g[i] && *RL_HOOKS[i].var == h[i]) *RL_HOOKS[i].var = g[i]; }
};
#define GD_RL(h, n, nm) {&h, 0, Gen<&::n>::fnp(), nm, EK_FN, Gen<&::n>::addr(), nullptr}

/* AudioUnitSetProperty: kAudioUnitProperty_SetRenderCallback (23) and kAudioOutputUnitProperty_SetInputCallback (2005)
   pass an AURenderCallbackStruct {inputProc, inputProcRefCon} through the untyped data buffer, so CoreAudio would call
   the guest's inputProc natively; it is bridged on a host copy as AURenderCallback (unit, flags, time stamp, bus, frame
   count, buffer list). Found with dlsym: no AudioToolbox header in every translation */
using GdAURender = int32_t (*)(void*, uint32_t*, const void*, uint32_t, uint32_t, void*);
static void sp_AudioUnitSetProperty(CPU* c, int) {
  using F = int32_t (*)(void*, uint32_t, uint32_t, uint32_t, const void*, uint32_t);
  static F real = (F)dlsym(RTLD_DEFAULT, "AudioUnitSetProperty");
  uint32_t id = (uint32_t)c->X[1], size = (uint32_t)c->X[5];
  const void* data = (const void*)(uintptr_t)c->X[4];
  uint64_t cb[2];
  if ((id == 23 || id == 2005) && data && size >= sizeof cb) {
    memcpy(cb, data, sizeof cb);
    if (guest_code(cb[0])) cb[0] = (uint64_t)(uintptr_t)gd::to_host_fn<GdAURender>(cb[0]);
    data = cb;
  }
  RET(real((void*)(uintptr_t)c->X[0], id, (uint32_t)c->X[2], (uint32_t)c->X[3], data, size));
}

struct Tramp { uint64_t fn, arg; size_t gsz; };
static void* tramp(void* p) {                                 /* host thread running a translated start routine */
  Tramp t = *(Tramp*)p; free(p);
  GStack st = gstack(t.gsz);
  gd::stk_enter(st);
  CPU* c = (CPU*)calloc(1, sizeof(CPU));
  seg_start(c, st.top, 0, 0); c->X[0] = t.arg;                /* x29 = 0, the sentinel returns to 0: end of stack */
  tls_cur = c;                                                /* a signal handler runs below the live guest sp */
  try { dispatch(c, t.fn); guest_returned(c); }
  catch (GuestResume& r) {
    if (r.pc == GD_SENTINEL) gobjc_boundary_throw();          /* an uncaught ObjC exception: the host's handler */
    die("non-local transfer found no owning frame on this thread", r.pc);
  }
  tls_cur = nullptr;                                          /* thread_local dtors at exit get a callback stack */
  __atomic_signal_fence(__ATOMIC_SEQ_CST);
  gd::tls_stk_lo = gd::tls_stk_hi = 0;
  __atomic_signal_fence(__ATOMIC_SEQ_CST);
  uint64_t r = c->X[0];
  free(c); gstack_free(st);
  return (void*)(uintptr_t)r;
}
static void sp_pthread_create(CPU* c, int) {                  /* guest stack size follows the guest's attr */
  const pthread_attr_t* ga = (const pthread_attr_t*)c->X[1];
  size_t gsz = GD_THREAD_STACK; int det = PTHREAD_CREATE_JOINABLE;
  if (ga) { pthread_attr_getstacksize(ga, &gsz); pthread_attr_getdetachstate(ga, &det); }
  size_t pg = (size_t)getpagesize(), hsz = 2 * gsz < GD_MIN_HOST_STACK ? GD_MIN_HOST_STACK : 2 * gsz;
  pthread_attr_t ha; pthread_attr_init(&ha);
  pthread_attr_setdetachstate(&ha, det);
  pthread_attr_setstacksize(&ha, (hsz + pg - 1) & ~(pg - 1));  /* translated frames live on the host stack too */
  Tramp* t = (Tramp*)malloc(sizeof *t);
  t->fn = c->X[2]; t->arg = c->X[3]; t->gsz = gsz;
  int rc = pthread_create((pthread_t*)c->X[0], &ha, tramp, t);
  pthread_attr_destroy(&ha);
  if (rc) free(t);
  RET(rc);
}
/* current-thread guest stack bounds (Darwin pthread_get_stackaddr_np / pthread_get_stacksize_np): derive the exact
   usable [base + pg, hi - GD_STACK_PAD) slice from gd::tls_stk_lo..gd::tls_stk_hi, excluding the PROT_NONE guard page
   and the above-top variadic pad. Foreign threads stop loudly: never return host stack bounds or probe arbitrary handles. */
static void gd_current_gstack(pthread_t t, const char* fn, uint64_t* top_out, size_t* size_out) {
  if (!pthread_equal(t, pthread_self()))
    die_name("querying another thread's stack bounds is unsupported (only pthread_self() is supported)", fn);
  uint64_t lo = gd::tls_stk_lo, hi = gd::tls_stk_hi;
  size_t pg = page_size();
  if (!lo || hi < lo || (hi - lo) <= pg + GD_STACK_PAD)
    die_name("current thread has no active guest stack", fn);
  uint64_t top = hi - GD_STACK_PAD;
  *top_out = top;
  *size_out = (size_t)(top - (lo + pg));
}
static void* gd_pthread_get_stackaddr_np(pthread_t t) {
  uint64_t top = 0; size_t sz = 0;
  gd_current_gstack(t, "pthread_get_stackaddr_np", &top, &sz);
  return (void*)(uintptr_t)top;
}
static size_t gd_pthread_get_stacksize_np(pthread_t t) {
  uint64_t top = 0; size_t sz = 0;
  gd_current_gstack(t, "pthread_get_stacksize_np", &top, &sz);
  return sz;
}
static void gd_pthread_get_stackaddr_np_rt(CPU* c, void*) { Gen<&::gd_pthread_get_stackaddr_np>::call(c, -1); }
static void gd_pthread_get_stacksize_np_rt(CPU* c, void*) { Gen<&::gd_pthread_get_stacksize_np>::call(c, -1); }
static void (*gd_host_fn_override(uint64_t v))(CPU*, void*) {
  if (v == (uint64_t)reinterpret_cast<uintptr_t>(&::pthread_get_stackaddr_np)) return &gd_pthread_get_stackaddr_np_rt;
  if (v == (uint64_t)reinterpret_cast<uintptr_t>(&::pthread_get_stacksize_np)) return &gd_pthread_get_stacksize_np_rt;
  return nullptr;
}
static pthread_key_t* TLVK;
enum { TLV_HDR = 16 };                                        /* block header: owning TLV image index */
static void tlv_free(void* p) {                               /* key destructor: thread_local dtors run while every block lives */
  int t = *(int*)p;
  pthread_setspecific(TLVK[t], p);
  pthread_once(&tlvd_once, tlvd_make); tlvd_drain();
  pthread_setspecific(TLVK[t], nullptr); free(p);
}
/* data offset in a block allocated at the template's alignment: past the header and congruent to the template start,
   so every variable keeps its declared alignment */
static uint64_t tlv_off(int t) {
  uint64_t a = TLVI[t].align;
  return ((TLV_HDR + a - 1) & ~(a - 1)) + (TLVI[t].start & (a - 1));
}
static void sp_tlv(CPU* c, int) {                             /* __tlv_bootstrap: x0 = descriptor, returns the variable */
  uint64_t* d = (uint64_t*)(uintptr_t)c->X[0];
  int t = (int)d[1];
  char* b = (char*)pthread_getspecific(TLVK[t]);
  if (!b) {
    size_t len = (size_t)(tlv_off(t) + (TLVI[t].size ? TLVI[t].size : 1));
    void* m = nullptr;
    if (posix_memalign(&m, (size_t)TLVI[t].align, len)) die("TLV block allocation failed", TLVI[t].size);
    b = (char*)m; memset(b, 0, len);
    *(int*)b = t;
    memcpy(b + tlv_off(t), (const void*)(uintptr_t)TLVI[t].start, TLVI[t].init);
    pthread_setspecific(TLVK[t], b);
  }
  c->X[0] = (uint64_t)(uintptr_t)b + tlv_off(t) + d[2];
}
