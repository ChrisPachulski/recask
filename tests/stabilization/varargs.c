/* Exercise variadic bridges at the last valid guest argument slot. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

static void die(const char *msg, uint64_t arg) {
    (void)arg;
    fprintf(stderr, "%s\n", msg);
    exit(70);
}
#include "../../sbt/gvarargs.h"

int main(void) {
    wchar_t out[64];
    uint64_t args[] = {5, 42};
    if (gswfmt(out, 64, L"%2$*1$d", args) != 5 || wcscmp(out, L"   42")) return 1;
    args[0] = (uint64_t)-1;
    if (gswfmt(out, 64, L"%.*d", args) != 2 || wcscmp(out, L"42")) return 2;
    size_t pg = getpagesize();
    char *p = mmap(NULL, 2 * pg, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    if (p == MAP_FAILED || mprotect(p + pg, pg, PROT_NONE)) return 3;
    uint64_t *end = (uint64_t *)(p + pg);
    int x = -1;
    end[-1] = (uintptr_t)&x;
    if (gscan("5 42", NULL, "%*d %d", end - 1) != 1 || x != 42) return 4;
    if (gscan("%", NULL, "%%", end) != 0) return 5;
    if (gscan("1", NULL, "%*d", end) != 0) return 6;
    munmap(p, 2 * pg);
    return 0;
}
