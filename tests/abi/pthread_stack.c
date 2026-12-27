/* Differential regression for current-thread pthread_get_stackaddr_np / pthread_get_stacksize_np:
   checks that caller stack locals fall strictly inside [stackaddr - stacksize, stackaddr) across main thread
   (direct, nested frame, qsort callback, same-thread SIGUSR1 handler, function pointers, dlsym), guest-created
   workers (default and explicit 256 KiB stack size, nested frame, qsort callback, pthread_key destructor), and
   host-created libdispatch callbacks (including nested qsort). Also provides translated-only argv modes
   ("foreign_addr", "foreign_size") querying a valid live other thread to verify loud refusal. */
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void *(*stackaddr_fn)(pthread_t);
typedef size_t (*stacksize_fn)(pthread_t);

static uintptr_t main_top_g;
static size_t main_sz_g;

static __attribute__((noinline)) int check_range(
    const char *tag, uintptr_t local_addr, size_t local_sz,
    size_t exact_sz, uintptr_t *out_top, size_t *out_sz) {
  pthread_t self = pthread_self();
  void *top_p = pthread_get_stackaddr_np(self);
  size_t sz = pthread_get_stacksize_np(self);
  uintptr_t top = (uintptr_t)top_p;
  if (!top_p || !sz || (sz & 4095u) != 0 || (top & 15u) != 0 || top < sz) {
    printf("FAIL %s: bad bounds top=%p sz=%zu\n", tag, top_p, sz);
    return 1;
  }
  uintptr_t low = top - sz;
  if (local_addr < low || local_addr + local_sz > top) {
    printf("FAIL %s: local outside [low, top)\n", tag);
    return 1;
  }
  if (exact_sz && sz != exact_sz) {
    printf("FAIL %s: size %zu != expected %zu\n", tag, sz, exact_sz);
    return 1;
  }
  if (out_top) *out_top = top;
  if (out_sz) *out_sz = sz;
  return 0;
}

static __attribute__((noinline)) int check_nested(
    const char *tag, uintptr_t outer_addr, uintptr_t outer_top, size_t outer_sz) {
  volatile unsigned char inner[64];
  inner[0] = 0x5a;
  uintptr_t top = 0;
  size_t sz = 0;
  if (check_range(tag, (uintptr_t)&inner[0], sizeof inner, 0, &top, &sz)) return 1;
  if (top != outer_top || sz != outer_sz || (uintptr_t)&inner[0] >= outer_addr) {
    printf("FAIL %s: nested bounds or frame direction mismatch\n", tag);
    return 1;
  }
  return 0;
}

struct QsortCtx {
  const char *tag;
  uintptr_t want_top;
  size_t want_sz;
  int bad;
  int calls;
};
static __thread struct QsortCtx *tls_qctx;

static int cmp_check(const void *a, const void *b) {
  volatile unsigned char local[64];
  local[0] = 0x33;
  struct QsortCtx *ctx = tls_qctx;
  uintptr_t top = 0;
  size_t sz = 0;
  ctx->calls++;
  if (check_range(ctx->tag, (uintptr_t)&local[0], sizeof local, 0, &top, &sz) ||
      top != ctx->want_top || sz != ctx->want_sz) {
    ctx->bad = 1;
  }
  int x = *(const int *)a, y = *(const int *)b;
  return (x > y) - (x < y);
}

static int run_qsort_check(const char *tag, uintptr_t want_top, size_t want_sz) {
  int vals[4] = {4, 1, 3, 2};
  struct QsortCtx ctx = {tag, want_top, want_sz, 0, 0};
  tls_qctx = &ctx;
  qsort(vals, 4, sizeof vals[0], cmp_check);
  tls_qctx = NULL;
  if (ctx.bad || ctx.calls == 0 || vals[0] != 1 || vals[3] != 4) {
    printf("FAIL %s: qsort callback check failed\n", tag);
    return 1;
  }
  return 0;
}

static volatile sig_atomic_t sig_ran;
static volatile uintptr_t sig_top_v, sig_addr_v;
static volatile size_t sig_sz_v;

static void sigusr1_handler(int s) {
  (void)s;
  volatile unsigned char slocal[64];
  slocal[0] = 0x77;
  pthread_t self = pthread_self();
  sig_top_v = (uintptr_t)pthread_get_stackaddr_np(self);
  sig_sz_v = pthread_get_stacksize_np(self);
  sig_addr_v = (uintptr_t)&slocal[0];
  sig_ran = 1;
}

struct WorkerSpec {
  const char *tag;
  size_t exact_sz;
  pthread_key_t key;
  int use_key;
  int rc;
};

static int key_dtor_ran;
static int key_dtor_rc;

static void key_dtor(void *p) {
  (void)p;
  volatile unsigned char dlocal[64];
  dlocal[0] = 0x19;
  key_dtor_rc = check_range("worker_key_dtor", (uintptr_t)&dlocal[0], sizeof dlocal, 0, NULL, NULL);
  key_dtor_ran = 1;
}

static void *worker_entry(void *arg) {
  struct WorkerSpec *w = (struct WorkerSpec *)arg;
  volatile unsigned char wlocal[64];
  wlocal[0] = 0x42;
  uintptr_t wtop = 0;
  size_t wsz = 0;
  int bad = 0;
  bad |= check_range(w->tag, (uintptr_t)&wlocal[0], sizeof wlocal, w->exact_sz, &wtop, &wsz);
  if (!bad && wtop == main_top_g) {
    printf("FAIL %s: worker stackaddr equals main stackaddr\n", w->tag);
    bad = 1;
  }
  if (!bad) bad |= check_nested("worker_nested", (uintptr_t)&wlocal[0], wtop, wsz);
  if (!bad) bad |= run_qsort_check("worker_qsort", wtop, wsz);
  if (w->use_key) pthread_setspecific(w->key, w);
  w->rc = bad;
  return NULL;
}

struct DispatchState {
  int rc;
};

static void dispatch_cb(void *ctx) {
  struct DispatchState *st = (struct DispatchState *)ctx;
  volatile unsigned char clocal[64];
  clocal[0] = 0x61;
  uintptr_t ctop = 0;
  size_t csz = 0;
  int bad = 0;
  bad |= check_range("host_cb", (uintptr_t)&clocal[0], sizeof clocal, 0, &ctop, &csz);
  if (!bad && ctop == main_top_g) {
    printf("FAIL host_cb: callback stackaddr equals main stackaddr\n");
    bad = 1;
  }
  if (!bad) bad |= check_nested("host_cb_nested", (uintptr_t)&clocal[0], ctop, csz);
  if (!bad) bad |= run_qsort_check("host_cb_qsort", ctop, csz);
  st->rc = bad;
}

struct LivePark {
  pthread_mutex_t mu;
  pthread_cond_t cv;
  int ready;
  int done;
};

static void *parked_worker(void *arg) {
  struct LivePark *p = (struct LivePark *)arg;
  pthread_mutex_lock(&p->mu);
  p->ready = 1;
  pthread_cond_signal(&p->cv);
  while (!p->done) pthread_cond_wait(&p->cv, &p->mu);
  pthread_mutex_unlock(&p->mu);
  return NULL;
}

static int run_foreign_query(int query_size) {
  struct LivePark p;
  pthread_mutex_init(&p.mu, NULL);
  pthread_cond_init(&p.cv, NULL);
  p.ready = 0;
  p.done = 0;
  pthread_t w;
  if (pthread_create(&w, NULL, parked_worker, &p) != 0) return 3;
  pthread_mutex_lock(&p.mu);
  while (!p.ready) pthread_cond_wait(&p.cv, &p.mu);
  pthread_mutex_unlock(&p.mu);
  if (query_size) {
    volatile size_t sz = pthread_get_stacksize_np(w);
    (void)sz;
  } else {
    volatile void *addr = pthread_get_stackaddr_np(w);
    (void)addr;
  }
  pthread_mutex_lock(&p.mu);
  p.done = 1;
  pthread_cond_signal(&p.cv);
  pthread_mutex_unlock(&p.mu);
  pthread_join(w, NULL);
  pthread_cond_destroy(&p.cv);
  pthread_mutex_destroy(&p.mu);
  printf("FAIL foreign query returned instead of stopping loudly\n");
  return 2;
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "foreign_addr") == 0) return run_foreign_query(0);
  if (argc == 2 && strcmp(argv[1], "foreign_size") == 0) return run_foreign_query(1);

  volatile unsigned char mlocal[64];
  mlocal[0] = 0x11;
  if (check_range("main", (uintptr_t)&mlocal[0], sizeof mlocal, 0, &main_top_g, &main_sz_g)) return 1;
  if (check_nested("main_nested", (uintptr_t)&mlocal[0], main_top_g, main_sz_g)) return 1;
  if (run_qsort_check("main_qsort", main_top_g, main_sz_g)) return 1;

  /* Indirect function-pointer call and dlsym agreement on main thread */
  volatile stackaddr_fn fp_addr = pthread_get_stackaddr_np;
  volatile stacksize_fn fp_size = pthread_get_stacksize_np;
  pthread_t self = pthread_self();
  if ((uintptr_t)fp_addr(self) != main_top_g || fp_size(self) != main_sz_g) {
    printf("FAIL main_fnptr: indirect call mismatch\n");
    return 1;
  }
  stackaddr_fn dl_addr = (stackaddr_fn)dlsym(RTLD_DEFAULT, "pthread_get_stackaddr_np");
  stacksize_fn dl_size = (stacksize_fn)dlsym(RTLD_DEFAULT, "pthread_get_stacksize_np");
  if (!dl_addr || !dl_size || (uintptr_t)dl_addr(self) != main_top_g || dl_size(self) != main_sz_g) {
    printf("FAIL main_dlsym: dlsym mismatch\n");
    return 1;
  }

  /* Same-thread signal handler re-entry */
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = sigusr1_handler;
  if (sigaction(SIGUSR1, &sa, NULL) != 0 || raise(SIGUSR1) != 0) {
    printf("FAIL signal setup\n");
    return 1;
  }
  if (!sig_ran || sig_top_v != main_top_g || sig_sz_v != main_sz_g ||
      sig_addr_v < main_top_g - main_sz_g || sig_addr_v >= (uintptr_t)&mlocal[0]) {
    printf("FAIL main_signal: signal bounds mismatch\n");
    return 1;
  }

  /* Guest worker with default attributes + pthread_key destructor */
  pthread_key_t key;
  if (pthread_key_create(&key, key_dtor) != 0) return 1;
  struct WorkerSpec w1 = {"worker_default", 0, key, 1, 1};
  pthread_t t1;
  if (pthread_create(&t1, NULL, worker_entry, &w1) != 0 || pthread_join(t1, NULL) != 0) return 1;
  if (w1.rc || !key_dtor_ran || key_dtor_rc) return 1;
  pthread_key_delete(key);

  /* Guest worker with explicit 256 KiB stack size */
  pthread_attr_t attr;
  const size_t req_sz = 256u * 1024u;
  if (pthread_attr_init(&attr) != 0 || pthread_attr_setstacksize(&attr, req_sz) != 0) return 1;
  struct WorkerSpec w2 = {"worker_256k", req_sz, 0, 0, 1};
  pthread_t t2;
  if (pthread_create(&t2, &attr, worker_entry, &w2) != 0 || pthread_join(t2, NULL) != 0) return 1;
  pthread_attr_destroy(&attr);
  if (w2.rc) return 1;

  /* Host-created libdispatch callback thread */
  dispatch_group_t grp = dispatch_group_create();
  struct DispatchState ds = {1};
  dispatch_group_async_f(grp, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), &ds, dispatch_cb);
  dispatch_group_wait(grp, DISPATCH_TIME_FOREVER);
  dispatch_release(grp);
  if (ds.rc) return 1;

  puts("pthread_stack: main, fnptr, dlsym, signal, workers, key_dtor, and host_cb ok");
  return 0;
}
