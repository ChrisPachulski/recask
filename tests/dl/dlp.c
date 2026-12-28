// libdlp: a plugin found by nobody's LC_RPATH; dl_main opens it by path before libdlq.
#include <stdio.h>
int dlp_opened = 0;
__attribute__((constructor)) static void dlp_ctor(void) { dlp_opened = 6; printf("dlp constructor\n"); }
static void dlp_section(void) { printf("dlp section function, constructor ran %d\n", dlp_opened); }
__attribute__((used, section("__DATA,dlctor"))) static void (*dlp_entry)(void) = dlp_section;
int dlp_value(void) { return dlp_opened * 7; }
