// flags: -fno-builtin
// Exercise both Darwin BOOL layouts, signed Mach boolean pointers, and binary64 long double arguments.
#import <Foundation/Foundation.h>
#include <fenv.h>
#include <mach/mach.h>
#include <math.h>
#include <stdio.h>

int main(void) {
    @autoreleasepool {
        fenv_t original;
        if (fegetenv(&original)) return 5;
        NSArray *expanded = NSSearchPathForDirectoriesInDomains(NSLibraryDirectory, NSUserDomainMask, YES);
        NSArray *literal = NSSearchPathForDirectoriesInDomains(NSLibraryDirectory, NSUserDomainMask, NO);
        if (!expanded.count || !literal.count || ![expanded[0] isEqual:[literal[0] stringByExpandingTildeInPath]]) return 1;
        thread_extended_policy_data_t info = {0};
        mach_msg_type_number_t count = THREAD_EXTENDED_POLICY_COUNT;
        struct { unsigned before; boolean_t flag; unsigned after; } guarded = {0x12345678, TRUE, 0x87654321};
        mach_port_t port = mach_thread_self();
        kern_return_t rc = thread_policy_get(port, THREAD_EXTENDED_POLICY, (thread_policy_t)&info, &count, &guarded.flag);
        mach_port_deallocate(mach_task_self(), port);
        if (rc != KERN_SUCCESS || count != THREAD_EXTENDED_POLICY_COUNT || guarded.before != 0x12345678 || guarded.after != 0x87654321) return 2;
        volatile double toward = 1.0 + 0x1p-40;
        if (nexttowardf(1.0f, toward) != 0x1.000002p0f || nexttoward(1.0, toward) != 0x1.0000000000001p0) return 3;
        if (!signbit(nexttoward(0., -0.L))) return 4;
        if (fesetenv(&original)) return 6;
        printf("paths match, policy default %d, nexttoward precision OK\n", (int)guarded.flag);
    }
    return 0;
}
