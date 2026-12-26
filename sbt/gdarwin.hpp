// Host-side adapters for interfaces whose Darwin C types differ between architectures.
#pragma once
#include "gfenv.hpp"

static double gd_nexttoward(double x, double y) { return nexttoward(x, (long double)y); }
static float gd_nexttowardf(float x, double y) { return nexttowardf(x, (long double)y); }

static kern_return_t gd_thread_policy_get(thread_inspect_t thread, thread_policy_flavor_t flavor,
                                          thread_policy_t info, mach_msg_type_number_t* count, int32_t* get_default) {
  static_assert(sizeof(boolean_t) == sizeof(int32_t));
  if (!get_default) return thread_policy_get(thread, flavor, info, count, nullptr);
  boolean_t value;
  memcpy(&value, get_default, sizeof(value));
  kern_return_t rc = thread_policy_get(thread, flavor, info, count, &value);
  memcpy(get_default, &value, sizeof(value));
  return rc;
}

// Foundation may be absent. Instantiate only when its declaration is visible.
template<auto F> struct GDSearchPaths;
template<class R, class A, class B, class H, R (*F)(A,B,H)> struct GDSearchPaths<F> {
  static R call(A directory, B domains, bool expand) { return F(directory, domains, (H)expand); }
};
