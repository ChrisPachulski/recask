/* Host libraries whose functions no framework umbrella declares: LAPACK under its $NEWLAPACK symbols, curses, libedit with the
   program's hooks, ndbm (structs by value), grp, glob, regex, semaphores, syslog, term capabilities, and C complex math. */
#define ACCELERATE_NEW_LAPACK
#define _XOPEN_SOURCE_EXTENDED 1
#include <Accelerate/Accelerate.h>
#include <complex.h>
#include <curses.h>
#include <panel.h>
#include <term.h>
#include <editline/readline.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <grp.h>
#include <langinfo.h>
#include <locale.h>
#include <ndbm.h>
#include <regex.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/times.h>
#include <sys/xattr.h>
#include <syslog.h>
#include <unistd.h>
#include <utime.h>
#include <sys/stat.h>
#undef I
#undef getbegyx

static volatile double one = 1;                               /* keeps the products and calls at run time */
static char* gen(const char* text, int state) {
    static const char* const w[] = {"alpha", "alpine", "beta"}; static int i;
    if (!state) i = 0;
    while (i < 3) if (!strncmp(w[i++], text, strlen(text))) return strdup(w[i - 1]);
    return NULL;
}
static int started, prehooked;
static int start(const char* a, int b) { (void)a; (void)b; started++; return 0; }
static int pre(const char* a, int b) { (void)a; (void)b; prehooked++; return 0; }
static char** attempt(const char* t, int s, int e) { printf("attempted %s %d %d\n", t, s, e); rl_attempted_completion_over = 1; return rl_completion_matches(t, gen); }
static void show(const char* n, double _Complex z) { printf("%s %.12g %.12g\n", n, creal(z), cimag(z)); }

int main(int argc, char** argv) {
    char dir[] = "/tmp/gdhostlibsXXXXXX", path[256];
    if (!mkdtemp(dir)) return 1;
    __LAPACK_int n = 2, k = 1, ip[2], info = -1; double a[4] = {2, 1, 0, 4}, b[2] = {2, 9};
    dgesv_(&n, &k, a, &n, ip, b, &n, &info); printf("dgesv %.12g %.12g info %d\n", b[0], b[1], (int)info);
    float sa[4] = {4, 2, 2, 5}; char lo = 'L'; spotrf_(&lo, &n, sa, &n, &info); printf("spotrf %g %g %g info %d\n", sa[0], sa[1], sa[3], (int)info);
    __LAPACK_double_complex za[4] = {2 * one, 0, 0, 4}, zb[2] = {2, 8}; zgesv_(&n, &k, za, &n, ip, zb, &n, &info);
    printf("zgesv %g %g info %d\n", creal(zb[0]), creal(zb[1]), (int)info);
    double sq[4] = {2, 1, 1, 2}, ev[2], wk[64]; __LAPACK_int iw[64], lw = 64; char jz = 'N'; dsyevd_(&jz, &lo, &n, sq, &n, ev, wk, &lw, iw, &lw, &info);
    printf("dsyevd %.12g %.12g info %d\n", ev[0], ev[1], (int)info);

    double _Complex z = one * 1.5 + one * -0.5 * _Complex_I, u = one * 0.25 + one * 2 * _Complex_I; float _Complex zf = (float)one * 3 + (float)one * 4 * _Complex_I;
    long double _Complex zl = z;
    show("cexp", cexp(z)); show("cpow", cpow(z, u)); show("mul", z * u); show("cexpl", (double _Complex)cexpl(zl)); show("clogl", (double _Complex)clogl(zl));
    show("csqrtf", csqrtf(zf)); show("mulf", zf * zf); printf("cabs %.12g %.12g %.12g %g carg %.12g %.12g\n", cabs(z), (double)cabsl(zl), (double)cargl(zl), cabsf(zf), carg(u), cimag(ctanh(z)));
    printf("int128 %.17g\n", (double)((__int128)(1LL << 62) * (long)(one * -12345)));

    printf("keyname %s %s\n", keyname(259), unctrl('A' - 64));
    int err = 7; setupterm("vt100", 1, &err); printf("setupterm %d cols %d am %d\n", err, tigetnum("cols"), tigetflag("am"));
    char* cup = tigetstr("cup"); char* mv = tparm(cup, 4L, 9L, 0L, 0L, 0L, 0L, 0L, 0L, 0L);
    printf("tparm "); for (const char* q = mv; *q; q++) printf("%02x", (unsigned char)*q); printf("\n");
    FILE *nul = fopen("/dev/null", "r+"); SCREEN* scr = newterm("vt100", nul, nul);
    if (scr) {
        WINDOW* w = newwin(5, 10, 2, 3); int y, x; wmove(w, 1, 2); waddnstr(w, "hello", 3); getyx(w, y, x);
        PANEL* pn = new_panel(w); printf("window %d %d max %d %d char %c panel %d\n", y, x, getmaxy(w), getmaxx(w), (char)(mvwinch(w, 1, 3) & A_CHARTEXT), panel_window(pn) == w);
        del_panel(pn); delwin(w); endwin();
    } else printf("no screen\n");

    using_history(); add_history("first"); add_history("second"); HIST_ENTRY* he = history_get(history_base + 1); printf("history %s length %d\n", he ? he->line : "none", history_length);
    char** m = rl_completion_matches("al", gen); printf("matches"); for (char** q = m; q && *q; q++) printf(" %s", *q); printf("\n");
    snprintf(path, sizeof path, "%s/in", dir); FILE* in = fopen(path, "w"); fputs("typed line\n", in); fclose(in);
    rl_instream = fopen(path, "r"); rl_outstream = nul; rl_startup_hook = start; rl_pre_input_hook = pre; rl_attempted_completion_function = attempt;
    rl_initialize(); rl_bind_key('\t', rl_insert); char* line = readline(""); printf("readline %s hooks %d %d kept %d\n", line ? line : "(null)", started, prehooked, rl_startup_hook == start);

    snprintf(path, sizeof path, "%s/db", dir); DBM* db = dbm_open(path, O_RDWR | O_CREAT, 0600);
    datum key = {"key", 3}, val = {"value!", 6}; printf("dbm store %d", dbm_store(db, key, val, DBM_INSERT)); datum got = dbm_fetch(db, key);
    printf(" fetch %.*s", (int)got.dsize, (char*)got.dptr); got = dbm_firstkey(db); printf(" first %.*s", (int)got.dsize, (char*)got.dptr);
    printf(" next %d delete %d error %d\n", dbm_nextkey(db).dptr == NULL, dbm_delete(db, key), dbm_error(db)); dbm_close(db);

    struct group gr, *gp = NULL; char buf[4096]; printf("getgrgid_r %d", getgrgid_r(0, &gr, buf, sizeof buf, &gp)); printf(" %s", gp ? gr.gr_name : "none");
    printf(" getgrnam_r %d gid %d\n", getgrnam_r("staff", &gr, buf, sizeof buf, &gp), (int)gr.gr_gid);
    char name[64]; snprintf(name, sizeof name, "/gdhl%d", (int)getpid()); sem_t* s = sem_open(name, O_CREAT | O_EXCL, 0600, 2u);
    printf("sem_open %d", s != SEM_FAILED); int w1 = sem_wait(s), w2 = sem_trywait(s), w3 = sem_trywait(s); printf(" %d %d %d %d", w1, w2, w3, errno == EAGAIN);
    sem_t* s2 = sem_open(name, 0); printf(" again %d post %d %d close %d unlink %d gone %d\n", s2 != SEM_FAILED, sem_post(s2), sem_trywait(s), sem_close(s), sem_unlink(name), sem_open(name, 0) == SEM_FAILED);
    int sh = shm_open(name, O_CREAT | O_EXCL | O_RDWR, 0600); struct stat ss; int fs = fstat(sh, &ss);
    printf("shm_open %d mode %o again %d unlink %d\n", sh >= 0 && !fs, ss.st_mode & 0777, shm_open(name, O_RDWR) >= 0, shm_unlink(name));
    openlog("gdhostlibs", LOG_NDELAY, LOG_USER); printf("setlogmask %d", setlogmask(LOG_UPTO(LOG_ERR))); printf(" %d\n", setlogmask(0)); syslog(LOG_DEBUG, "masked %d", 1); closelog();
    regex_t re; regmatch_t rm[2]; printf("regcomp %d", regcomp(&re, "a(b+)c", REG_EXTENDED)); printf(" regexec %d %d %d", regexec(&re, "xabbbc", 2, rm, 0), (int)rm[1].rm_so, (int)rm[1].rm_eo);
    int bad = regcomp(&re, "a(", REG_EXTENDED); regerror(bad, &re, buf, sizeof buf); printf(" %s\n", buf);
    glob_t gl; memset(&gl, 0, sizeof gl); snprintf(path, sizeof path, "%s/*", dir); printf("glob %d %zu\n", glob(path, 0, NULL, &gl), (size_t)gl.gl_pathc); globfree(&gl);
    setlocale(LC_ALL, "en_US.UTF-8"); printf("codeset %s\n", nl_langinfo(CODESET));
    snprintf(path, sizeof path, "%s/in", dir); struct utimbuf ut = {1000, 2000}; struct stat sb; printf("utime %d", utime(path, &ut)); stat(path, &sb); printf(" %ld xattr %zd\n", (long)sb.st_mtime, listxattr(path, NULL, 0, 0) >= 0 ? (ssize_t)0 : (ssize_t)-1);
    struct tms tm; printf("times %d\n", times(&tm) != (clock_t)-1);
    unlink(path); snprintf(path, sizeof path, "%s/db.db", dir); unlink(path); rmdir(dir);
    return (argc > 5) + (argv == NULL);
}
