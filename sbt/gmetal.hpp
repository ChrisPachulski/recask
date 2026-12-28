/* gmetal.hpp: colour attachments read by a fragment shader (MSL [[color(n)]] inputs) on a GPU without tile memory.
   Apple GPUs read the pixel being drawn; other GPUs compile the same shader and give it zero. Built only with ui_guard=False and
   installed on the devices the guest is handed, when they are not of an Apple GPU family:
   - shader source: each fragment entry point with such an input gets textures 120+n and the pixel position in its place;
   - render encoders: setting a pipeline that uses such an entry point binds the pass's attachments n to textures 120+n.
   As with any read of an attachment, the guest must have ended the pass that wrote it (Blender's non-tile path does). Not
   covered, and named once on stderr when met: multisampled, 3D and layered attachments, and ones made without shader-read use.
   Entry points hidden in macros and precompiled libraries are left as they are. */
#pragma once
#include <Block.h>
#include <objc/message.h>
#include <objc/runtime.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
namespace gm {
enum { TEX0 = 120, NCOLOR = 8, NHOOK = 64 };
static const size_t NONE = (size_t)-1;
template<class R, class... A> static R msg(id o, const char* sel, A... a) { return ((R (*)(id, SEL, A...))objc_msgSend)(o, sel_registerName(sel), a...); }

/* ---- shader source ---- */
struct Str {                                                  /* host.cpp has no libc++ */
  char* p; size_t n;
  Str(const char* s = "") : Str(s, strlen(s)) {}
  Str(const char* s, size_t len) : p((char*)malloc(len + 1)), n(len) { if (!p) abort(); memcpy(p, s, len); p[len] = 0; }
  Str(const Str& o) : Str(o.p, o.n) {}
  Str& operator=(const Str& o) { if (this != &o) { free(p); p = nullptr; n = 0; add(o.p, o.n); } return *this; }
  ~Str() { free(p); }
  Str& add(const char* s, size_t len) { p = (char*)realloc(p, n + len + 1); if (!p) abort(); memcpy(p + n, s, len); n += len; p[n] = 0; return *this; }
  Str& operator<<(const char* s) { return add(s, strlen(s)); }
  Str& operator<<(const Str& s) { return add(s.p, s.n); }
  Str& operator<<(int v) { char b[16]; snprintf(b, sizeof b, "%d", v); return *this << b; }
  Str sub(size_t a, size_t b) const { return Str(p + a, b - a); }   /* [a, b) */
  size_t find(const char* s, size_t from = 0) const { const char* q = from <= n ? strstr(p + from, s) : nullptr; return q ? (size_t)(q - p) : NONE; }
  bool is(const char* s) const { return !strcmp(p, s); }
};
struct Input { int n; Str type, name; };
struct Inputs { Input v[NCOLOR]; int n = 0; bool over = false; };
static bool blank(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static bool idc(char c) { return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
static size_t skip_blank(const Str& s, size_t i) {            /* white space and comments */
  for (;;) {
    while (i < s.n && blank(s.p[i])) i++;
    if (!strncmp(s.p + i, "//", 2)) i = s.find("\n", i);
    else if (!strncmp(s.p + i, "/*", 2)) { i = s.find("*/", i + 2); if (i != NONE) i += 2; }
    else return i;
    if (i == NONE) return s.n;
  }
}
static size_t closing(const Str& s, size_t i, char open, char close) {   /* s.p[i] is open; NONE when unbalanced */
  for (int d = 0; (i = skip_blank(s, i)) < s.n; i++)
    if (s.p[i] == open) d++; else if (s.p[i] == close && !--d) return i;
  return NONE;
}
static size_t word(const Str& s, const char* w, size_t from) {
  size_t len = strlen(w);
  for (size_t i = from; (i = s.find(w, i)) != NONE; i += len)
    if ((!i || !idc(s.p[i - 1])) && !idc(s.p[i + len])) return i;
  return NONE;
}
static Str trim(const Str& s) {
  size_t a = skip_blank(s, 0), b = s.n;
  while (b > a && blank(s.p[b - 1])) b--;
  return s.sub(a, b);
}
template<class F> static void each_part(const Str& s, char sep, F&& f) {   /* split at sep outside brackets, comments dropped */
  Str cur; int d = 0;
  for (size_t i = 0;; i++) {
    size_t j = skip_blank(s, i);
    if (j > i) cur << " ";
    i = j;
    char c = i < s.n ? s.p[i] : 0;
    if (!c || (c == sep && !d)) { cur = trim(cur); if (cur.n) f(cur); if (!c) return; cur = Str(); continue; }
    if (strchr("([{<", c)) d++; else if (strchr(")]}>", c)) d--;
    cur.add(&c, 1);
  }
}
static int color_attr(const Str& s) {                         /* n of [[color(n)]], else -1 */
  size_t i = word(s, "color", 0), o = s.find("[["); int n = -1;
  return i != NONE && o < i && sscanf(s.p + i + 5, " ( %d )", &n) == 1 ? n : -1;
}
static bool declared(const Str& decl, Str& type, Str& name) { /* "type name [[...]]" */
  size_t o = decl.find("[[");
  Str d = trim(o == NONE ? decl : decl.sub(0, o));
  size_t a = d.n;
  while (a && idc(d.p[a - 1])) a--;
  name = d.sub(a, d.n); type = trim(d.sub(0, a));
  return name.n && type.n;
}
static bool scalar_of(const Str& type, const char*& scalar, int& width) {
  static const char* const S[][2] = {{"float", "float"}, {"half", "half"}, {"int", "int"}, {"uint", "uint"}, {"int32_t", "int"},
                                     {"uint32_t", "uint"}, {"short", "short"}, {"ushort", "ushort"}};
  for (auto& k : S) if (type.is(k[0])) { scalar = k[1]; width = 1; return true; }
  char e = type.n ? type.p[type.n - 1] : 0;
  return e >= '2' && e <= '4' && scalar_of(type.sub(0, type.n - 1), scalar, width) && width == 1 && (width = e - '0');
}
static Str struct_body(const Str& s, const Str& type) {       /* of the struct a parameter's type names; empty when not found */
  size_t k = type.n;
  while (k && idc(type.p[k - 1])) k--;
  Str tail = type.sub(k, type.n);
  for (size_t i = 0; tail.n && (i = word(s, "struct", i)) != NONE; i += 6) {
    size_t a = skip_blank(s, i + 6);
    if (strncmp(s.p + a, tail.p, tail.n) || idc(s.p[a + tail.n])) continue;
    size_t o = skip_blank(s, a + tail.n), e = s.p[o] == '{' ? closing(s, o, '{', '}') : NONE;
    if (e != NONE) return s.sub(o + 1, e);
  }
  return Str();
}
static Inputs color_members(const Str& body) {
  Inputs out;
  each_part(body, ';', [&](const Str& m) {
    int n = color_attr(m); Str t, v;
    if (n < 0 || !declared(m, t, v)) return;
    if (out.n == NCOLOR) out.over = true; else out.v[out.n++] = Input{n, t, v};
  });
  return out;
}
static Str position_in(const Str& params, char sep) {         /* the name declared with [[position]] */
  Str pos;
  each_part(params, sep, [&](const Str& p) { Str t, v; if (p.find("[[position]]") != NONE && declared(p, t, v)) pos = v; });
  return pos;
}
/* rewrites every fragment entry point that reads colour attachments; found(name, bit mask of the attachments) for each */
template<class F> static Str rewrite(const Str& src, F&& found) {
  Str s = src;
  if (word(s, "color", 0) == NONE) return s;
  for (size_t i = 0; (i = word(s, "fragment", i)) != NONE; i += 8) {
    size_t line = i, o = i + strcspn(s.p + i, "(;{}=#\"");
    while (line && s.p[line - 1] != '\n') line--;
    if (s.sub(line, i).find("//") != NONE || s.p[o] != '(') continue;
    size_t e = closing(s, o, '(', ')');
    if (e == NONE) continue;
    size_t body = skip_blank(s, e + 1);
    Str rett, name;
    if (s.p[body] != '{' || !declared(s.sub(i + 8, o), rett, name)) continue;
    Str added, kept, fill, pos = position_in(s.sub(o + 1, e), ','); unsigned mask = 0; bool known = true;
    each_part(s.sub(o + 1, e), ',', [&](const Str& p) {
      Str t, v;
      if (pos.n || p.find("[[stage_in]]") == NONE || !declared(p, t, v)) return;
      Str at = position_in(struct_body(s, t), ';');
      if (at.n) { pos = v; pos << "." << at; }
    });
    if (!pos.n) { pos = "gd_position"; added = "float4 gd_position [[position]], "; }
    auto one = [&](const Input& in, const Str& to) {
      const char* sc = ""; int w = 0;
      if (in.n >= NCOLOR || !scalar_of(in.type, sc, w)) { known = false; return; }
      if (!(mask >> in.n & 1)) added << "metal::texture2d<" << sc << ", metal::access::read> gd_color" << in.n << " [[texture(" << TEX0 + in.n << ")]], ";
      mask |= 1u << in.n;
      fill << " " << to << " = gd_color" << in.n << ".read(metal::uint2(" << pos << ".xy))." << Str("xyzw", (size_t)w) << ";";
    };
    each_part(s.sub(o + 1, e), ',', [&](const Str& p) {
      Str type, var;
      if (declared(p, type, var)) {
        if (int n = color_attr(p); n >= 0) { fill << " " << type << " " << var << ";"; one(Input{n, type, var}, var); return; }
        Inputs ms;
        if (p.find("[[") == NONE) ms = color_members(struct_body(s, type));
        if (ms.over) known = false;
        if (ms.n) {
          fill << " " << type << " " << var << ";";
          for (int k = 0; k < ms.n; k++) one(ms.v[k], Str(var) << "." << ms.v[k].name);
          return;
        }
      }
      kept << (kept.n ? ", " : "") << p;
    });
    if (!known) { fprintf(stderr, "gdyld: fragment shader %s reads a colour attachment in a way gmetal.hpp does not know; it will read zero\n", name.p); continue; }
    if (!mask) continue;
    if (!kept.n) added = added.sub(0, added.n - 2);
    Str t = s.sub(0, o + 1);
    t << added << kept << ") {" << fill << (s.p + body + 1);
    s = t;
    found(name, mask);
  }
  return s;
}

/* ---- the Metal objects ---- */
static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
struct Entry { char* name; unsigned mask; Entry* next; };
static Entry* ENTRIES;                                         /* rewritten entry points, under mu */
static char k_mask, k_pass, k_cb;                              /* associated-object keys */
static void note(const char* what) {                          /* what: a literal */
  static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER; static const char* said[16]; static int n;
  pthread_mutex_lock(&m);
  bool first = n < 16;
  for (int i = 0; i < n; i++) first = first && strcmp(said[i], what);
  if (first) { said[n++] = what; fprintf(stderr, "gdyld: a shader reads a colour attachment this GPU cannot give it (%s); it will read zero\n", what); }
  pthread_mutex_unlock(&m);
}
/* replaces one method of exactly this class, once; make gets the old implementation and returns a block */
template<class F> static void hook(Class c, const char* sel, F make) {
  static struct { Class c; SEL s; } done[NHOOK]; static int n;
  SEL s = sel_registerName(sel);
  pthread_mutex_lock(&mu);
  bool was = false;
  for (int i = 0; i < n; i++) was = was || (done[i].c == c && done[i].s == s);
  Method m = was ? nullptr : class_getInstanceMethod(c, s);
  if (m && n == NHOOK) { fprintf(stderr, "FATAL: gmetal: more than %d Metal methods to watch\n", (int)NHOOK); abort(); }
  if (m) { done[n].c = c; done[n++].s = s; class_replaceMethod(c, s, imp_implementationWithBlock((id)make(method_getImplementation(m), s)), method_getTypeEncoding(m)); }
  pthread_mutex_unlock(&mu);
}
static void bind(id enc, unsigned mask) {
  id pass = objc_getAssociatedObject(enc, &k_pass), cb = objc_getAssociatedObject(enc, &k_cb);
  if (!pass) { note("a parallel render encoder"); return; }
  if (msg<unsigned long>(pass, "renderTargetArrayLength") > 1) note("a layered pass");
  for (int n = 0; n < NCOLOR; n++) if (mask >> n & 1) {
    id at = msg<id>(msg<id>(pass, "colorAttachments"), "objectAtIndexedSubscript:", (unsigned long)n), tex = msg<id>(at, "texture");
    if (!tex) { note("no texture is attached"); continue; }
    unsigned long type = msg<unsigned long>(tex, "textureType"), use = msg<unsigned long>(tex, "usage");
    unsigned long level = msg<unsigned long>(at, "level"), slice = msg<unsigned long>(at, "slice");
    if (type == 7) { note("a 3D texture"); continue; }          /* MTLTextureType3D */
    if (msg<unsigned long>(tex, "sampleCount") > 1) { note("a multisampled texture"); continue; }
    if (use && !(use & 1)) { note("a texture without shader-read use"); continue; }   /* MTLTextureUsageShaderRead */
    if (type == 2 && !level) { msg<void>(enc, "setFragmentTexture:atIndex:", tex, (unsigned long)(TEX0 + n)); continue; }   /* MTLTextureType2D */
    struct Range { unsigned long at, len; };
    id view = msg<id>(tex, "newTextureViewWithPixelFormat:textureType:levels:slices:", msg<unsigned long>(tex, "pixelFormat"), 2ul, Range{level, 1}, Range{slice, 1});
    if (!view) { note("no view of the attached layer"); continue; }
    msg<void>(enc, "setFragmentTexture:atIndex:", view, (unsigned long)(TEX0 + n));
    msg<void>(cb, "addCompletedHandler:", ^(id) { (void)view; });   /* the block keeps it: command buffers may not retain what they use */
    msg<void>(view, "release");
  }
}
static void hook_encoder(id enc) {
  hook(object_getClass(enc), "setRenderPipelineState:", [](IMP old, SEL s) {
    return (id)Block_copy(^(id self, id pso) {
      ((void (*)(id, SEL, id))old)(self, s, pso);
      if (unsigned m = pso ? (unsigned)(uintptr_t)objc_getAssociatedObject(pso, &k_mask) : 0) bind(self, m);
    });
  });
}
static void hook_passes(id dev) {                              /* the first shader that needs it turns on pass tracking */
  id q = msg<id>(dev, "newCommandQueue"), cb = q ? msg<id>(q, "commandBuffer") : nil;
  if (cb) hook(object_getClass(cb), "renderCommandEncoderWithDescriptor:", [](IMP old, SEL s) {
    return (id)Block_copy(^id(id self, id desc) {
      id enc = ((id (*)(id, SEL, id))old)(self, s, desc);
      if (!enc) return enc;
      id copy = msg<id>(desc, "copy");
      objc_setAssociatedObject(enc, &k_pass, copy, OBJC_ASSOCIATION_RETAIN);
      objc_setAssociatedObject(enc, &k_cb, self, OBJC_ASSOCIATION_ASSIGN);
      msg<void>(copy, "release");
      hook_encoder(enc);
      return enc;
    });
  });
  else note("no command buffer to watch");
  msg<void>(q, "release");
}
static id source(id dev, id src) {
  const char* u = src ? msg<const char*>(src, "UTF8String") : nullptr;
  if (!u) return src;
  bool any = false;
  Str s = rewrite(Str(u), [&](const Str& name, unsigned mask) {
    any = true;
    pthread_mutex_lock(&mu);
    Entry* e = ENTRIES;
    while (e && !name.is(e->name)) e = e->next;
    if (e) e->mask |= mask; else ENTRIES = new Entry{strdup(name.p), mask, ENTRIES};
    pthread_mutex_unlock(&mu);
  });
  if (!any) return src;
  hook_passes(dev);
  return msg<id>((id)objc_getClass("NSString"), "stringWithUTF8String:", (const char*)s.p);
}
static void mark(id pso, unsigned mask) { if (pso && mask) objc_setAssociatedObject(pso, &k_mask, (id)(uintptr_t)mask, OBJC_ASSOCIATION_ASSIGN); }
static unsigned mask_of(id desc) {
  id f = desc ? msg<id>(desc, "fragmentFunction") : nil, n = f ? msg<id>(f, "name") : nil;
  if (!n) return 0;
  const char* name = msg<const char*>(n, "UTF8String");
  pthread_mutex_lock(&mu);
  Entry* e = ENTRIES;
  while (e && strcmp(e->name, name)) e = e->next;
  unsigned m = e ? e->mask : 0;
  pthread_mutex_unlock(&mu);
  return m;
}
static void install(id dev) {
  if (!dev || msg<BOOL>(dev, "supportsFamily:", 1001L)) return;  /* MTLGPUFamilyApple1: the GPU reads attachments itself */
  Class c = object_getClass(dev);
  hook(c, "newLibraryWithSource:options:error:", [](IMP old, SEL s) {
    return (id)Block_copy(^id(id self, id src, id opt, id* err) { return ((id (*)(id, SEL, id, id, id*))old)(self, s, source(self, src), opt, err); }); });
  hook(c, "newLibraryWithSource:options:completionHandler:", [](IMP old, SEL s) {
    return (id)Block_copy(^(id self, id src, id opt, id done) { ((void (*)(id, SEL, id, id, id))old)(self, s, source(self, src), opt, done); }); });
  hook(c, "newRenderPipelineStateWithDescriptor:error:", [](IMP old, SEL s) {
    return (id)Block_copy(^id(id self, id d, id* err) { id p = ((id (*)(id, SEL, id, id*))old)(self, s, d, err); mark(p, mask_of(d)); return p; }); });
  hook(c, "newRenderPipelineStateWithDescriptor:options:reflection:error:", [](IMP old, SEL s) {
    return (id)Block_copy(^id(id self, id d, unsigned long o, id* r, id* err) {
      id p = ((id (*)(id, SEL, id, unsigned long, id*, id*))old)(self, s, d, o, r, err); mark(p, mask_of(d)); return p; }); });
  hook(c, "newRenderPipelineStateWithDescriptor:completionHandler:", [](IMP old, SEL s) {
    return (id)Block_copy(^(id self, id d, void (^done)(id, id)) {
      unsigned m = mask_of(d);
      ((void (*)(id, SEL, id, void (^)(id, id)))old)(self, s, d, m ? ^(id p, id e) { mark(p, m); done(p, e); } : done); }); });
  hook(c, "newRenderPipelineStateWithDescriptor:options:completionHandler:", [](IMP old, SEL s) {
    return (id)Block_copy(^(id self, id d, unsigned long o, void (^done)(id, id, id)) {
      unsigned m = mask_of(d);
      ((void (*)(id, SEL, id, unsigned long, void (^)(id, id, id)))old)(self, s, d, o, m ? ^(id p, id r, id e) { mark(p, m); done(p, r, e); } : done); }); });
}
}  // namespace gm
