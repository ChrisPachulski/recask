/* dlsym-only regression for pthread_get_stackaddr_np / pthread_get_stacksize_np:
   this program has zero direct Mach-O imports of either symbol and resolves them solely via dlsym
   (both RTLD_DEFAULT and an explicit libSystem handle) on the main thread and on a libdispatch callback thread. */
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

typedef void *(*stackaddr_fn)(pthread_t);
typedef size_t (*stacksize_fn)(pthread_t);

static stackaddr_fn g_addr;
static stacksize_fn g_size;

static __attribute__((noinline)) int check_with(
    const char *tag, stackaddr_fn f_addr, stacksize_fn f_size,
    uintptr_t local_addr, size_t local_sz, uintptr_t *out_top, size_t *out_sz) {
  pthread_t self = pthread_self();
  void *top_p = f_addr(self);
  size_t sz = f_size(self);
  uintptr_t top = (uintptr_t)top_p;
  if (!top_p || !sz || (sz & 4095u) != 0 || (top & 15u) != 0 || top < sz) {
    printf("FAIL %s: bad bounds\n", tag);
    return 1;
  }
  if (local_addr < top - sz || local_addr + local_sz > top) {
    printf("FAIL %s: local outside [low, top)\n", tag);
    return 1;
  }
  if (out_top) *out_top = top;
  if (out_sz) *out_sz = sz;
  return 0;
}

static void cb_entry(void *ctx) {
  int *rc = (int *)ctx;
  volatile unsigned char clocal[64];
  clocal[0] = 0x22;
  *rc = check_with("dlsym_cb", g_addr, g_size, (uintptr_t)&clocal[0], sizeof clocal, NULL, NULL);
}

int main(void) {
  g_addr = (stackaddr_fn)dlsym(RTLD_DEFAULT, "pthread_get_stackaddr_np");
  g_size = (stacksize_fn)dlsym(RTLD_DEFAULT, "pthread_get_stacksize_np");
  if (!g_addr || !g_size) {
    printf("FAIL dlsym RTLD_DEFAULT missing\n");
    return 1;
  }
  volatile unsigned char mlocal[64];
  mlocal[0] = 0x11;
  uintptr_t top1 = 0, top2 = 0;
  size_t sz1 = 0, sz2 = 0;
  if (check_with("dlsym_main", g_addr, g_size, (uintptr_t)&mlocal[0], sizeof mlocal, &top1, &sz1)) return 1;

  void *h = dlopen("/usr/lib/libSystem.B.dylib", RTLD_LAZY | RTLD_NOLOAD);
  if (!h) {
    printf("FAIL dlopen libSystem.B.dylib\n");
    return 1;
  }
  stackaddr_fn h_addr = (stackaddr_fn)dlsym(h, "pthread_get_stackaddr_np");
  stacksize_fn h_size = (stacksize_fn)dlsym(h, "pthread_get_stacksize_np");
  if (!h_addr || !h_size) {
    printf("FAIL dlsym libSystem missing\n");
    return 1;
  }
  if (check_with("dlsym_libsystem", h_addr, h_size, (uintptr_t)&mlocal[0], sizeof mlocal, &top2, &sz2)) return 1;
  if (top1 != top2 || sz1 != sz2) {
    printf("FAIL dlsym handle mismatch\n");
    return 1;
  }

  dispatch_group_t grp = dispatch_group_create();
  int cb_rc = 1;
  dispatch_group_async_f(grp, dispatch_get_global_queue(QOS_CLASS_DEFAULT, 0), &cb_rc, cb_entry);
  dispatch_group_wait(grp, DISPATCH_TIME_FOREVER);
  dispatch_release(grp);
  if (cb_rc) return 1;

  puts("pthread_stack_dlsym: RTLD_DEFAULT, libSystem handle, and host_cb ok");
  return 0;
}
