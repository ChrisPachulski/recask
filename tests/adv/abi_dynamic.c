/* Pass a private input through both a tail branch and a mutable, initially unbound pointer.
   Neither call names the callee or its import slot at the actual dispatch site. */
#include <stdio.h>
extern long lget19(void);
typedef long (*Fn)(void);
Fn volatile selected;
#ifdef __aarch64__
extern long via_slot(long);
extern long via_tail(long, Fn);
__asm__(".text\n.p2align 2\n"
        "_via_slot:\n"
        "  stp x19, x30, [sp, #-16]!\n"
        "  add x19, x0, #17\n"
        "  adrp x8, _selected@PAGE\n"
        "  ldr x8, [x8, _selected@PAGEOFF]\n"
        "  blr x8\n"
        "  ldp x19, x30, [sp], #16\n"
        "  ret\n"
        "_tail_thunk:\n"
        "  br x1\n"
        "_via_tail:\n"
        "  stp x19, x30, [sp, #-16]!\n"
        "  add x19, x0, #27\n"
        "  bl _tail_thunk\n"
        "  ldp x19, x30, [sp], #16\n"
        "  ret\n");
#else
static long via_slot(long x) { return x + 17; }
static long via_tail(long x, Fn f) { (void)f; return x + 27; }
#endif
int main(void) {
    selected = lget19;
    for (long i = 0; i < 4; ++i) printf("%ld %ld\n", via_slot(i), via_tail(i, lget19));
    return 0;
}
