"""gdyld: multi-image guest loader for the AArch64 -> C -> x86-64 recompiler. Loads an arm64 executable and its
guest dylibs at per-image bases, resolves binds through export tries (two-level, flat, weak, interpose), lifts
every image into its own C unit, generates the host bridge table (bridge.hpp, prototypes from the real SDK
headers) and the layout (initializers, TLV, LC_MAIN), and links one native x86-64 executable.
Library; proven by tests/adv/run_adv.py."""
###############
# imports and constants
###############
from __future__ import annotations
import bisect, concurrent.futures, functools, hashlib, importlib, json, multiprocessing, os, re, resource, shutil, struct, subprocess, sys, time
from typing import Any
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
import macho
import lift_cache
import compatibility
import native_link
from build_progress import stage, track
import recompile as R
import gswift
from gdyld_load import (GUESTRT as GUESTRT, LIBOBJC, LIBUNWIND, MASK64, code_sections,
                        eh_resume_points as eh_resume_points, export_trie as export_trie,
                        fixups as fixups, function_bounds as function_bounds, init_order,
                        initializers, link as link, load_images as load_images,
                        local_text_symbols, objc_info, parse_image as parse_image,
                        scan_bundle as scan_bundle, section,
                        section_symbols, stub_gots, tlv_info, vm_bytes as vm_bytes)
from gdyld_hdr import (BASE_HEADERS as BASE_HEADERS, BUILD_JOBS, CLANG, CLANGXX, EXTRA_DECLS,
                       HOST_LANG as HOST_LANG, NOESCAPE as NOESCAPE,
                       TRAIL_ATTR_RE as TRAIL_ATTR_RE, C_HEADERS, c_prototypes as c_prototypes,
                       c_view_header, compiling_types, declared_names as declared_names,
                       framework_headers as framework_headers, host_libs as host_libs,
                       include_lines, objc_fnparams, objc_variadics, objc_vecrecs,
                       simd_math_header, header_facts, unavailable_names as unavailable_names)

HERE = os.path.dirname(os.path.abspath(__file__))
V8DIR = os.path.join(os.path.dirname(HERE), "v8")                     # pinned headers + per-build V8 generators
V8_LIB_RE = re.compile(r"/libv8(_libbase|_libplatform)?\.dylib$")
V8_HEADERS = ["v8.h", "libplatform/libplatform.h", "libplatform/v8-tracing.h", "v8-inspector.h"]
V8_DEFINES = ["-DV8_COMPRESS_POINTERS", "-DV8_31BIT_SMIS_ON_64BIT_ARCH"]   # embedder config 3 (V8::Initialize(3))
V8_STACK_ARGS = {"__ZN2v87Isolate13SetStackLimitEm": 1}                # import -> x register holding a guest-stack address
OBJ_CACHE = os.environ.get("GDYLD_OBJCACHE") or os.path.join(HERE, "build", "objcache")   # content-addressed .o of image chunks
EXT_FILE = os.path.join(HERE, "extensions.txt")                       # optional: host-library bridge modules, one per line
EXTENSIONS = [importlib.import_module(m.strip()) for m in (open(EXT_FILE) if os.path.exists(EXT_FILE) else [])
              if m.strip() and not m.lstrip().startswith("#")]        # each: LIB_RE, HEADER, prepare(names, keys, out_dir, sdk)
INTRINSICS = {LIBUNWIND: {"___libunwind_Registers_arm64_jumpto": "gd_jumpto"}}      # image id -> {local symbol: host function}
SETJMP = {"_setjmp", "__setjmp", "_sigsetjmp"}                         # their return sites become resume points
FULL_SPILL = {"___chkstk_darwin"}                                      # host routines reading past the arguments (sp_chkstk: x9): GDA_G_
NORETURN = {"___stack_chk_fail", "_abort", "_exit", "__exit", "__Exit", "_quick_exit", "___assert_rtn", "_longjmp", "_siglongjmp", "__longjmp",
            "___cxa_throw", "___cxa_rethrow", "___cxa_bad_cast", "___cxa_bad_typeid", "___cxa_throw_bad_array_new_length",
            "___cxa_call_unexpected", "___cxa_pure_virtual", "___cxa_deleted_virtual", "__Unwind_Resume", "__ZSt9terminatev",
            "_objc_exception_throw", "_objc_exception_rethrow", "_objc_terminate", "_pthread_exit", "_err", "_errx", "_verr", "_verrx"}   # imports that never return
OUTLINED = "_OUTLINED_FUNCTION_"                                       # the machine outliner's local symbols (gdyld outlined_bodies)
MSG_SENDS = {"_objc_msgSend": 0, "_objc_msgSendSuper": 1, "_objc_msgSendSuper2": 2}   # recompile GD_MSGSEND kinds (gobjc send's sup)
CHUNK_INSNS = 6000                                                     # instructions per compiled C chunk (bounds clang RSS)
FUNC_RE = re.compile(r"\bfunc_([0-9a-f]+)\b")                          # a lifted function's C name in chunk source
OPTNONE_CASES = 256                                                    # ponytail: -O0 for undecoded-br functions; decode their tables if hot
FLAT_O2_CASES = 8192                                                   # a c->-state switch this size compiles in ~10 s at -O2; 45k cases took >10 min
IMPORT_BASE = 0x1F0000000                                              # one 64-byte slot per host import, below the images
IMP_SLOT = 64
HANDLE_BASE = IMPORT_BASE + 0x8000000                                  # typed handles for host function pointers given to the guest
RT_CONSTS = {"GD_IMPORT_BASE": "0x%xULL" % IMPORT_BASE, "GD_IMP_SLOT": IMP_SLOT,
             "GD_HANDLE_BASE": "0x%xULL" % HANDLE_BASE, "GD_HANDLE_SLOT": 16, "GD_MAX_HANDLES": 4096, "GD_MAX_CLOSURES": 65536,
             "GD_MAIN_STACK": "(8ULL<<20)", "GD_THREAD_STACK": "(8ULL<<20)", "GD_CB_STACK": "(8ULL<<20)",
             "GD_MIN_HOST_STACK": "(16ULL<<20)", "GD_STACK_PAD": 4096, "GD_REDZONE": 256, "GD_ARGS": 1024, "GD_COPY": 4096}
HOST_MAIN_STACK = "0x20000000"                                         # 512 MB host main stack: one host frame per guest frame
RAM_GB = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") >> 30
LIFT_JOBS = int(os.environ.get("GDYLD_LIFT_JOBS") or max(1, min(8, (os.cpu_count() or 2) // 2, RAM_GB // 8)))   # lift processes (1: serial streamed lift); one per 2 cores, per 8 GB
LIFT_MIN_CHUNKS = 16                                                   # fewer chunks in all images: lift serially (forking costs more)
LIFT_TASK_CHUNKS = 4                                                   # chunks per worker task
LIFT_CTX = {}                                                          # a forked lift worker's context (lift_worker_init); empty in the parent
NO_FLAGS = {"local": frozenset(), "ret": frozenset(), "sites": {}, "tails": set(), "stails": set(), "itail": False}   # recompile.flag_facts of a function no NZCV use leaves
HOST_FLAGS = {**NO_FLAGS, "ret": frozenset(["E"])}                    # an intrinsic (host code) returns the NZCV it was called with
NZCV_MODE = os.environ.get("GDYLD_NZCV", "nob")                        # flag_needs: exact | nob | direct
CHUNK_CXX = os.environ.get("GDYLD_CHUNK_LANG", "c++") == "c++"         # chunks as C++: resumable functions' try/catch wrappers sit beside their bodies
CXX_HEADERS = ["stdint.h", "string.h", "math.h", "wmmintrin.h"]        # every header recompile's prelude includes: outside extern "C" in a C++ chunk
INLINE_BODY = "static inline __attribute__((always_inline)) "          # a C++ chunk's resumable body: one copy, inside its only wrapper
INLINE_EH_MAX_INSNS = 48                                              # limit duplication when inlining a resumable entry into its caller
CHUNK_CFLAGS = ["-O2", "-fno-strict-aliasing", "-ffp-contract=off",   # guest memory is untyped: no TBAA; no fused multiply-add
                "-fno-stack-protector",                               # host frames hold only spills; guest code keeps its own canaries
                *os.environ.get("GDYLD_CHUNK_XFLAGS", "").split(),    # experiments only (empty in every bed)
                "-mllvm", "-combiner-store-merging=false",            # an ldp pair stored as one 16-byte write is read back 8 bytes at a time and
                                                                       # vice versa: a wide load over two narrow stores stalls store forwarding
                "-mllvm", "-slp-threshold=1",                         # SLP only when clearly profitable: else adjacent spills of two guest pointers
                                                                       # turn their loop recurrences into a vector (vmovq/vpextrq every use)
                "-mavx2", "-mfma", "-mbmi", "-mbmi2", "-mlzcnt", "-mpopcnt", "-mf16c", "-maes", "-mpclmul"]   # Haswell-era x86-64 or newer
PGO = os.environ.get("GDYLD_PGO", "")                                  # generate: instrument the chunks; else an llvm-profdata profile they are optimized with
PGO_FLAGS = [] if not PGO else ["-fprofile-instr-generate"] if PGO == "generate" else [
    "-fprofile-instr-use=" + os.path.abspath(PGO),
    "-DGD_PGO=" + hashlib.sha256(open(PGO, "rb").read()).hexdigest()[:16]]   # the profile's hash is part of the object cache key
LTO = os.environ.get("GDYLD_LTO", "") == "thin"                        # ThinLTO across the chunks: inlining between them, at link time
SANITIZE = os.environ.get("GDYLD_SANITIZE", "")                        # ubsan | asan | tsan (verification build mode)
if SANITIZE not in ("", "ubsan", "asan", "tsan"):
    raise ValueError("GDYLD_SANITIZE must be ubsan, asan, or tsan (got %r)" % SANITIZE)
SAN_CHUNK_FLAGS = ["-fsanitize=undefined", "-fno-sanitize=alignment", "-fno-sanitize-recover=all"] if SANITIZE == "ubsan" else []
SAN_HOST_FLAGS = (["-fsanitize=undefined", "-fno-sanitize-recover=all"] if SANITIZE == "ubsan" else
                  ["-fsanitize=address"] if SANITIZE == "asan" else ["-fsanitize=thread"] if SANITIZE == "tsan" else [])
CHUNK_CFLAGS += SAN_CHUNK_FLAGS
TIME_REAL_RE = re.compile(r"^\s+([\d.]+) real\s")                    # first line of /usr/bin/time -l
LDBL_MATH = {"acosl", "asinl", "atanl", "atan2l", "cosl", "sinl", "tanl", "acoshl", "asinhl", "atanhl", "coshl", "sinhl",
             "tanhl", "expl", "exp2l", "expm1l", "logl", "log10l", "log2l", "log1pl", "logbl", "modfl", "ldexpl", "frexpl",
             "ilogbl", "scalbnl", "scalblnl", "cbrtl", "fabsl", "hypotl", "powl", "sqrtl", "erfl", "erfcl", "lgammal",
             "tgammal", "ceill", "floorl", "nearbyintl", "rintl", "lrintl", "llrintl", "roundl", "lroundl", "llroundl",
             "truncl", "fmodl", "remainderl", "remquol", "copysignl", "nanl", "nextafterl", "nexttowardl", "fdiml", "fmaxl",
             "fminl", "fmal", "cabsl", "cargl", "cimagl", "creall", "conjl", "cprojl", "cexpl", "clogl", "cpowl", "csqrtl", "csinl", "ccosl",
             "ctanl", "casinl", "cacosl", "catanl", "csinhl", "ccoshl", "ctanhl", "casinhl", "cacoshl", "catanhl"}   # Apple arm64: long double == double, these are the double functions
LDBL_ALIAS = {"strtold": "strtod", "wcstold": "wcstod", "strtold_l": "strtod_l", "wcstold_l": "wcstod_l", "nexttowardl": "nextafter"}
HOST_LINK = ["-lobjc", "-lffi"]                                        # gobjc.hpp: the ObjC runtime and typed closures
SPECIAL = {"_printf": "sp_printf", "_fprintf": "sp_fprintf", "_vprintf": "sp_vprintf", "_vfprintf": "sp_vfprintf",
           "_sprintf": "sp_sprintf", "_vsprintf": "sp_vsprintf", "_snprintf": "sp_snprintf", "_vsnprintf": "sp_vsnprintf",
           "_asprintf": "sp_asprintf", "_vasprintf": "sp_vasprintf", "_dprintf": "sp_dprintf", "_vdprintf": "sp_vdprintf",
           "_syslog": "sp_syslog", "_sscanf": "sp_sscanf", "_vsscanf": "sp_vsscanf", "_fscanf": "sp_fscanf",
           "_vfscanf": "sp_vfscanf", "_scanf": "sp_scanf", "_vscanf": "sp_vscanf", "_open": "sp_open",
           "_openat": "sp_openat", "_fcntl": "sp_fcntl", "_ioctl": "sp_ioctl", "_pthread_create": "sp_pthread_create",
           "___chkstk_darwin": "sp_chkstk", "__tlv_bootstrap": "sp_tlv", "___stack_chk_fail": "sp_stack_chk_fail",
           "dyld_stub_binder": "sp_stub_binder",                      # lazy pointers are bound eagerly
           "_sigaction": "sp_sigaction", "_dlsym": "sp_dlsym",        # handler inside a struct; code pointers become handles
           "_dlopen": "sp_dlopen", "_dlclose": "sp_dlclose", "_dlerror": "sp_dlerror",   # guest images get guest handles
           "_setjmp": "sp_setjmp", "__setjmp": "sp__setjmp", "_sigsetjmp": "sp_sigsetjmp", "_longjmp": "sp_longjmp",
           "__longjmp": "sp__longjmp", "_siglongjmp": "sp_siglongjmp", "__tlv_atexit": "sp_tlv_atexit", "_exit": "sp_exit",
           "__dyld_find_unwind_sections": "sp_find_unwind", "__dyld_register_func_for_remove_image": "sp_nop",
           "__dyld_register_func_for_add_image": "sp_add_image",
           "_dladdr": "sp_dladdr", "_snprintf_l": "sp_snprintf_l", "_asprintf_l": "sp_asprintf_l",
           "_sscanf_l": "sp_sscanf_l", "_syslog$DARWIN_EXTSN": "sp_syslog",   # guest images never unload
           "___cxa_atexit": "sp_cxa_atexit", "___udivti3": "sp_udivti3", "___umodti3": "sp_umodti3",
           "___divti3": "sp_divti3", "___modti3": "sp_modti3", "___floattidf": "sp_floattidf",   # compiler-rt 128-bit integers: no header prototype
           "_sem_open": "sp_sem_open", "_shm_open": "sp_shm_open", "_tparm": "sp_tparm",   # variadic
           "_ffi_prep_cif": "gffi::sp_prep_cif", "_ffi_prep_cif_var": "gffi::sp_prep_cif_var", "_ffi_call": "gffi::sp_call",   # gffi.hpp
           "_ffi_closure_alloc": "gffi::sp_closure_alloc", "_ffi_closure_free": "gffi::sp_closure_free",
           "_ffi_prep_closure_loc": "gffi::sp_prep_closure",
           "_objc_msgSend": "sp_objc_msgSend", "_objc_msgSendSuper2": "sp_objc_msgSendSuper2",   # typed from the runtime
           "_objc_msgSendSuper": "sp_objc_msgSendSuper", "_objc_retainBlock": "sp_objc_retainBlock",
           "__Block_copy": "sp_Block_copy", "__Block_object_assign": "sp_Block_object_assign",    # guest blocks become host blocks
           "_AudioUnitSetProperty": "sp_AudioUnitSetProperty",                                    # a render / input callback inside the data buffer
           "_NSLog": "sp_NSLog", "_NSLogv": "sp_NSLogv", "_swprintf": "sp_swprintf", "_vswprintf": "sp_vswprintf",
           "_CFStringCreateWithFormat": "sp_CFStringCreateWithFormat",
           "_CFStringCreateWithFormatAndArguments": "sp_CFStringCreateWithFormatAndArguments",
           "_CFStringAppendFormat": "sp_CFStringAppendFormat",
           "_CFStringAppendFormatAndArguments": "sp_CFStringAppendFormatAndArguments",
           "_fts_open": "sp_fts_open", "_fts_read": "sp_fts_read", "_fts_children": "sp_fts_children",
           "_fts_close": "sp_fts_close", "_fts_set": "sp_fts_set",
           "___sprintf_chk": "sp_sprintf_chk", "___snprintf_chk": "sp_snprintf_chk", "___vsprintf_chk": "sp_vsprintf_chk",
           "___vsnprintf_chk": "sp_vsnprintf_chk", "__NSGetExecutablePath": "sp_NSGetExecutablePath",   # the guest's path
           "_objc_autoreleaseReturnValue": "sp_objc_autoreleaseReturnValue",                 # ARC return handoff, guest to guest
           "_objc_retainAutoreleaseReturnValue": "sp_objc_retainAutoreleaseReturnValue",
           "_objc_retainAutoreleasedReturnValue": "sp_objc_retainAutoreleasedReturnValue",
           "_objc_claimAutoreleasedReturnValue": "sp_objc_retainAutoreleasedReturnValue",
           "_objc_unsafeClaimAutoreleasedReturnValue": "sp_objc_unsafeClaimAutoreleasedReturnValue",
           "_class_addMethod": "sp_class_addMethod", "_class_replaceMethod": "sp_class_replaceMethod",   # guest IMPs: typed
           "_method_setImplementation": "sp_method_setImplementation", "_imp_implementationWithBlock": "sp_imp_implementationWithBlock",
           "_objc_disposeClassPair": "sp_objc_disposeClassPair",                              # moves the send cache epoch
           "___objc_personality_v0": "sp_objc_personality", "_objc_begin_catch": "sp_objc_begin_catch",   # guest @catch: the
           "_objc_end_catch": "sp_objc_end_catch", "_objc_exception_rethrow": "sp_objc_exception_rethrow"}   # guest libc++abi
FENV_ROUTE = {"_" + n: "gd_" + n for n in ("fegetenv", "fesetenv", "feholdexcept", "feupdateenv", "fegetround", "fesetround",
                                             "fegetexceptflag", "fesetexceptflag", "feclearexcept", "feraiseexcept", "fetestexcept")}
PTHREAD_STACK_ROUTE = {"_pthread_get_stackaddr_np": "gd_pthread_get_stackaddr_np",
                       "_pthread_get_stacksize_np": "gd_pthread_get_stacksize_np"}
DARWIN_ROUTE = {**FENV_ROUTE, **PTHREAD_STACK_ROUTE, "_thread_policy_get": "gd_thread_policy_get",
                "_nexttoward": "gd_nexttoward", "_nexttowardf": "gd_nexttowardf",
                "_NSSearchPathForDirectoriesInDomains": "GDSearchPaths<&::NSSearchPathForDirectoriesInDomains>::call"}
HEAP_ROUTE = {"_malloc": "gd_heap_malloc", "_calloc": "gd_heap_calloc", "_aligned_alloc": "gd_heap_aligned_alloc",
              "_malloc_zone_malloc": "gd_heap_zone_malloc", "_malloc_zone_free": "gd_heap_zone_free",
              "_malloc_zone_realloc": "gd_heap_zone_realloc"}   # gbridge GDYLD_HEAP_GUARD; the system calls when it is unset
ABI_ROUTE = {"_SSLGetSupportedCiphers": "AbiNarrowGet<uint16_t, &::SSLGetSupportedCiphers>",   # SSLCipherSuite: uint16_t
             "_SSLGetEnabledCiphers": "AbiNarrowGet<uint16_t, &::SSLGetEnabledCiphers>",       # on arm64 macOS, uint32_t on
             "_SSLSetEnabledCiphers": "AbiWidenSet<uint16_t, &::SSLSetEnabledCiphers>",        # x86_64 (CipherSuite.h); the
             "_SSLGetNegotiatedCipher": "AbiNarrowOne<uint16_t, &::SSLGetNegotiatedCipher>"}   # guest's arrays are converted
TRAPS = {"___cxa_throw", "___cxa_rethrow", "___cxa_allocate_exception", "___cxa_begin_catch", "___cxa_end_catch",
         "__Unwind_Resume", "__Unwind_RaiseException", "_vfork", "_makecontext", "_swapcontext", "_getcontext",
         "_setcontext"}                                                # C++ EH symbols trap only when no guest runtime serves them
LEAF_IMPORTS = frozenset("_" + n for n in (                            # gbridge_leaf: never call back, never raise, never read tls_cur
    "memcmp bcmp memcpy memmove memset bzero memchr memset_pattern4 memset_pattern8 memset_pattern16 "
    "strlen strnlen strcmp strncmp strcpy strncpy strlcpy strlcat strcat strncat strchr strrchr strstr "
    "strcasecmp strncasecmp wcslen wmemcmp wmemcpy wmemmove wmemset abs labs llabs "
    "sqrt sqrtf sin sinf cos cosf tan tanf asin asinf acos acosf atan atanf atan2 atan2f exp expf exp2 exp2f "
    "log logf log2 log2f log10 log10f pow powf floor floorf ceil ceilf round roundf trunc truncf fmod fmodf "
    "sinh sinhf cosh coshf tanh tanhf hypot hypotf cbrt cbrtf lround lroundf llround llroundf expm1 expm1f "
    "log1p log1pf __sincos_stret __sincosf_stret").split())
GUEST_UNWINDER = ("__Unwind_RaiseException", "_unw_step", "__Unwind_Backtrace")   # exports of a guest unwinder (recompile GD_CSE)
LEAF_DIRECT = {"_memcpy": "c->X[0]=(uint64_t)(uintptr_t)memcpy(GDL_P(0),GDL_P(1),(size_t)c->X[2])",
               "_memmove": "c->X[0]=(uint64_t)(uintptr_t)memmove(GDL_P(0),GDL_P(1),(size_t)c->X[2])",
               "_memset": "c->X[0]=(uint64_t)(uintptr_t)memset(GDL_P(0),(int)c->X[1],(size_t)c->X[2])",
               "_memchr": "c->X[0]=(uint64_t)(uintptr_t)memchr(GDL_P(0),(int)c->X[1],(size_t)c->X[2])",
               "_memcmp": "c->X[0]=(uint64_t)(int64_t)memcmp(GDL_P(0),GDL_P(1),(size_t)c->X[2])",
               "_strlen": "c->X[0]=(uint64_t)strlen((const char*)GDL_P(0))",
               "_strcmp": "c->X[0]=(uint64_t)(int64_t)strcmp((const char*)GDL_P(0),(const char*)GDL_P(1))",
               "_strncmp": "c->X[0]=(uint64_t)(int64_t)strncmp((const char*)GDL_P(0),(const char*)GDL_P(1),(size_t)c->X[2])"}
                                                                       # LEAF_IMPORTS a stub call runs in place (recompile GD_LEAF), as
                                                                       # put_ret and hold encode them: int sign-extended, pointers as is
UI_LIB_RE = re.compile(r"/(AppKit|Metal|MetalKit|MetalFX|MetalPerformanceShaders\w*)\.framework/|/libswift(AppKit|Metal|MetalKit|QuartzCore)\.dylib$")
UI_SYM_RE = re.compile(r"_(CGS|SLS|CGDisplay|CGMainDisplayID|CGGetActiveDisplayList|CGGetOnlineDisplayList|CGGetDisplays|CGWindow|"
                       r"CGWarpMouse|CGAssociateMouse|CGEvent(Post|Tap|Source)|CGCursor|CGSession|CGShield|CGCapture|CGRelease|"
                       r"CGConfigure|CGBeginDisplay|CGCompleteDisplay|CGCancelDisplay|CGAcquireDisplay|CGSetDisplay|CGRestore|"
                       r"CGRequestScreen|CGPreflightScreen|CVDisplayLink|CVMetal|NSApplication|NSBeep|NSRectFill|"
                       r"CFUserNotification)")                         # window server, displays, GPU; CF modal alerts (assert reporters)
NO_GPU = {"_MTLCreateSystemDefaultDevice": "sp_no_gpu_device", "_MTLCopyAllDevices": "sp_no_gpu_devices"}   # translate(no_gpu=True)
METAL = {"_MTLCreateSystemDefaultDevice": "sp_metal_device", "_MTLCopyAllDevices": "sp_metal_devices"}      # translate(ui_guard=False)
UI_RECV = {"_objc_alloc", "_objc_alloc_init", "_objc_allocWithZone", "_objc_opt_new", "_objc_opt_self", "_objc_opt_class",
           "_objc_opt_isKindOfClass", "_objc_opt_respondsToSelector"}   # receiver in x0: an AppKit/Metal class stops (gobjc ui_check)
PRELUDE_BASE = "#define GUEST_BASE 0x200000000ULL"

###############
# C / C++ emission
###############
def read_vm(img: dict, a: int, n: int, ptrs: bool = False) -> bytes | list | None:
    """n file bytes at vmaddr a in a segment the program cannot write (initprot without write), else None: the lifter's jump-table reader, whose decoded targets are taken as complete (a writable table may be rewritten before the br). ptrs: instead the values of the 8-byte words from a up to n bytes, a's section end or the next symbol, whichever is first (a label table's own object), as the rebases set them (None for a word no rebase sets: its file bytes are not an address), in such a segment or one dyld makes read-only once its fixups are applied (SG_READ_ONLY: a write there faults)."""
    if not ptrs:
        s = next((s for s in img["segs"] if s[1] <= a and a + n <= s[1] + s[4] and s[0] in img["ro_segs"]), None)
        return None if s is None else img["data"][s[3] + a - s[1]:s[3] + a - s[1] + n]
    sect = next((s for s in img["sects"] if s[2] <= a < s[2] + s[3]), None)
    if sect is None or sect[0] not in img["ro_segs"] | img["fixed_segs"]: return None
    if "rebase_at" not in img:
        img["rebase_at"] = dict(img["rebases"])
        img["symbol_addrs"] = sorted(set(section_symbols(img).values()))
    syms = img["symbol_addrs"]
    k = bisect.bisect_right(syms, a)
    end = min(a + n, sect[2] + sect[3], syms[k] if k < len(syms) else a + n)
    return [img["rebase_at"].get(w) for w in range(a, end - 7, 8)]

def relative_imps(img: dict) -> set[int]:
    """Read small Objective-C method lists whose signed IMP offsets have no dyld rebases."""
    targets: set[int] = set()
    for _seg, name, addr, size, off, *_ in img["sects"]:
        if name != "__objc_methlist": continue
        data = img["data"][off:off + size]
        pos = 0
        while pos + 8 <= len(data):
            flags, count = struct.unpack_from("<II", data, pos)
            if not flags:  # alignment padding between lists
                pos += 4
                continue
            stride = flags & 0xfffc
            end = pos + 8 + count * stride
            if stride < 12 or end > len(data): raise ValueError("invalid Objective-C method list")
            if flags & 0x80000000:
                for field in range(pos + 16, end, stride):
                    delta = struct.unpack_from("<i", data, field)[0]
                    if delta: targets.add(addr + field + delta)
            pos = end
    return targets

def pointer_refs(img: dict) -> list[tuple[int, int]]:
    """Potential code pointers from data rebases, relative Objective-C methods and ADR/ADRP uses."""
    data = img["data"]
    exact = relative_imps(img) | {t for _a, t in img["rebases"]}
    return sorted({(t, t + 1) for t in exact} | {r for a, n, o in code_sections(img) for r in R.code_refs(a, data[o:o + n])})

def address_taken(img: dict, refs: list, addrs: set) -> set:
    """The addresses among addrs that a pointer_refs range covers or an export names (callable from elsewhere than a direct branch)."""
    exported = {img["vm_base"] + e[1] for e in img["exports"].values() if e[0] == "regular"}
    taken = set()
    for a in addrs:
        k = bisect.bisect_right(refs, (a, MASK64))
        while k > 0 and refs[k - 1][0] > a - 0x1000:                   # ranges are at most one 4 KB page long
            k -= 1
            if refs[k][0] <= a < refs[k][1]: taken.add(a); break
    return taken | (addrs & exported)

def interior_pointers(img: dict, fset: set | None = None, refs: list | None = None) -> list:
    """Sorted witnesses for decoded_lift's `inside`: one address in (start, end) of every function that some pointer_refs range may point into, other than at its start (a range at a start is not inside); refs: pointer_refs(img) when the caller has it (fset is unused, kept for census_m3a)."""
    refs = pointer_refs(img) if refs is None else refs
    bounds = function_bounds(img)
    starts = [b[0] for b in bounds]
    out = set()
    for lo, hi in refs:
        for k in range(max(0, bisect.bisect_right(starts, lo) - 1), bisect.bisect_left(starts, hi)):
            w = max(lo, starts[k] + 1)                                 # the range's first address past this function's start
            if w < min(hi, bounds[k][1]): out.add(w)
    return sorted(out)

def refs_meeting(refs: list | None, lo: int, hi: int) -> list | None:
    """The pointer_refs ranges (at most a page long) that meet [lo, hi); None when refs is."""
    return None if refs is None else [r for r in refs[bisect.bisect_left(refs, (lo - 0x1000, 0)):bisect.bisect_left(refs, (hi, 0))] if r[1] > lo]

def decoded_lift(read: Any, ptrs: list, gots: dict, insns: list, fstarts: set, cname: str, resume: list | None = None,
                 msg: dict | None = None, abi: bool = False, noret: frozenset = frozenset(), refs: list | None = None,
                 rejoin: frozenset = frozenset()) -> tuple:
    """R.lift_function with the jump-table reader, the per-function proof that no code pointer lands in its interior, and inline-cached indirect and import-stub calls (gots: stub vmaddr -> GOT vmaddr; msg: GOT vmaddr -> objc_msgSend family member, msg_gots; abi: not abi_ok; noret: noreturn_starts; refs: pointer_refs, of which the ranges that meet the function go to the lift: a label table's words may be rewritten to any of them)."""
    lo, hi = insns[0].address, insns[-1].address + insns[-1].size
    k = bisect.bisect_right(ptrs, lo)
    inside = k < len(ptrs) and ptrs[k] < hi
    return R.lift_function_x(insns, fstarts, cname, resume, read, inside, stubs=gots, ic=True, msg=msg, abi=abi, noret=noret,
                             refs=refs_meeting(refs, lo, hi), rejoin=rejoin)

def abi_ok(img: dict) -> str:
    """Why the image's code may not run under the AAPCS64 register contract (recompile localize abi), before its lift: it links a Swift library (Swift returns errors in x21 and passes self and async contexts in x20 and x22, registers C keeps across calls) or GDYLD_ABI=0; else ''."""
    if os.environ.get("GDYLD_ABI") == "0": return "GDYLD_ABI=0"
    return "links Swift" if any("/libswift" in name for name, _kind in img["deps"]) else ""

def noreturn_starts(img: dict) -> frozenset:
    """Function starts whose words hold no way back to a caller: no ret or br (any key) and no b, b.cond, cbz/cbnz or tbz/tbnz out of the function; a word of data that decodes as one only makes the function count as returning. The word after a bl to one is another path's code (recompile abi_check)."""
    out = []
    for addr, size, off in code_sections(img):
        starts = sorted(a for a in img["fstarts"] if addr <= a < addr + size)
        for lo, hi in zip(starts, starts[1:] + [addr + size]):
            back = False
            for pc in range(lo, hi - 3, 4):
                w = int.from_bytes(img["data"][off + pc - addr:off + pc - addr + 4], "little")
                if w & 0xFE000000 == 0xD6000000 and (w >> 21) & 0xF in (0, 2): back = True; break   # br / ret (and their pointer-auth forms)
                d = (w & 0x3FFFFFF) << 2 if w & 0xFC000000 == 0x14000000 else (w >> 5 & 0x7FFFF) << 2 if w & 0xFF000010 == 0x54000000 \
                    or w & 0x7E000000 == 0x34000000 else (w >> 5 & 0x3FFF) << 2 if w & 0x7E000000 == 0x36000000 else None
                if d is None: continue
                bits = 28 if w & 0xFC000000 == 0x14000000 else 21 if w & 0x7E000000 != 0x36000000 else 16
                t = pc + (d - (1 << bits) if d >> (bits - 1) & 1 else d)
                if not lo <= t < hi: back = True; break
            if not back: out.append(lo)
    return frozenset(out)

def noreturn_stubs(img: dict) -> frozenset:
    """Import stubs whose GOT slot binds a function that never returns (NORETURN, libc++'s std::__throw_* helpers): recompile abi_check ends a path at a bl to one, as at one to noreturn_starts, so the next function's code past it does not read as this one's."""
    bound = {a: n for a, _o, n, _w, _ad in img["binds"]}
    named = lambda n: n in NORETURN or n.startswith(("__ZNSt3__1", "__ZNKSt3__1")) and "__throw_" in n
    return frozenset(st for st, g in stub_gots(img).items() if named(bound.get(g, "")))

def outlined_bodies(img: dict, li: dict) -> tuple[str, frozenset]:
    """(how they were found, the starts of the image's machine-outlined bodies): by name, the OUTLINED symbols, when the image keeps local symbols; by shape in an image stripped of them, every function that sets up no frame record (Darwin's non-leaf functions all do; an outlined body saves at most lr), runs straight through (the outliner takes runs of one basic block: no branch lands inside the function, a closing br aside) and that only a direct branch reaches (not address_taken over the exact pointer_refs: no pointer, no export; an adrp whose use is not decoded covers its whole page, and an outlined body sharing that page is still one), as an outlined body is, so a small frameless leaf function counts too (recompile abi_check: flat). An outlined body has a convention of its own (gdyld abi_plan)."""
    syms = local_text_symbols(img)
    if syms: return "by name", frozenset(a for n, a in syms if n.startswith(OUTLINED) and a in li["abi_fn"])
    return "by shape", frozenset(a for a, f in li["abi_fn"].items() if f[3] and a not in li["abi_named"])

def abi_returns(rows: list, late: set) -> set:
    """Function starts whose returns and tail calls keep every store under GD_ABI: the direct callees some caller reads past the results of (recompile abi_check), closed over direct tail calls (an indirect or stub tail call stores everything there too, and neither host code nor a function under the contract changes the registers it does not return), from the image's flag rows ([(addresses defined, flag_facts)])."""
    tails = {ads[0]: fc.get("tails", ()) for ads, fc in rows if fc}
    out, work = set(), sorted(late)
    while work:
        f = work.pop()
        if f not in out: out.add(f); work += sorted(tails.get(f, ()))
    return out

def abi_slots(img: dict, li: dict) -> dict[int, int]:
    """Resolve stable guest slots. Mutable pointers and Objective-C sends have dynamic targets."""
    used = {ref[1] for facts in li["abi_fn"].values() for ref, _, _ in facts[2] if ref[0] == "g"}
    native = {a for a, _, name, _, _ in img["binds"] if name not in MSG_SENDS}
    stable = [(base, base + size) for seg, base, size, _, _ in img["segs"]
              if seg in img["ro_segs"] or seg in img["fixed_segs"]]
    result = {}
    for slot in used:
        if any(lo <= slot < hi for lo, hi in stable):
            if slot in img["gbinds"]:
                result[slot] = img["gbinds"][slot]
                continue
            if slot in native: continue
        result[slot] = 0
    return result

def register_flow(images: list, lifts: list, slots: list[dict]) -> tuple[dict, dict, dict]:
    """Close entry reads, unsaved writes and result demands over guest calls and forwarding paths."""
    # Guest addresses identify functions across images. Zero represents an unresolved indirect target.
    # "in" propagates a callee's entry reads up to callers. "out" propagates unsaved writes.
    # "need" flows backwards from a use to the call that must publish a nonstandard result.
    # A preserved result is also an input, so these equations must converge together.
    values: dict[tuple[str, int], int] = {}
    edges: dict[tuple[str, int], list[tuple[tuple[str, int], int]]] = {}
    scratch, inputs = R.ABI_NOT_OUT, R.ABI_EXTRA | R.ABI_NOT_OUT
    def connect(src: tuple[str, int], dst: tuple[str, int], mask: int) -> None:
        if mask: edges.setdefault(src, []).append((dst, mask))
    def seed(key: tuple[str, int], mask: int) -> None:
        if mask: values[key] = values.get(key, 0) | mask
    for img, li, bindings in zip(images, lifts, slots):
        slide = img["load"] - img["vm_base"]
        def target(ref: tuple, bindings: dict = bindings, slide: int = slide) -> int | None:
            if ref[0] == "d": return ref[1] + slide
            if ref[0] == "i": return 0
            return bindings.get(ref[1])  # native calls have no guest register summary
        if abi_ok(img):
            # No register analysis for Swift. Exports may use private inputs or change saved registers.
            for a in set(img["fstarts"]) | li["flag_extra"]:
                seed(("in", a + slide), inputs)
                seed(("out", a + slide), R.ABI_CS)
            seed(("in", 0), inputs)
            seed(("out", 0), R.ABI_CS)
        for a, (reads, writes, calls, _flat, late, paths, passed) in li["abi_fn"].items():
            g = a + slide
            seed(("in", g), reads)
            seed(("out", g), writes)
            connect(("need", g), ("in", g), passed)
            if a in li["abi_taken"]:
                connect(("in", g), ("in", 0), inputs)
                connect(("out", g), ("out", 0), R.ABI_CS)
                connect(("need", 0), ("need", g), scratch)
            for ref, entry, saved in calls:
                callee = target(ref)
                if callee is None: continue
                connect(("in", callee), ("in", g), entry)
                connect(("out", callee), ("out", g), R.ABI_CS & ~saved)
            for ref, mask in late:
                producer = target(ref)
                if producer is not None: seed(("need", producer), mask)
            for src, dst, mask in paths:
                producer = target(src)
                if producer is None: continue
                if dst is None:
                    connect(("need", g), ("need", producer), mask)
                else:
                    consumer = target(dst)
                    if consumer is not None: connect(("in", consumer), ("need", producer), mask)
    work = list(values)
    while work:
        key = work.pop()
        for dest, mask in edges.get(key, ()):
            extra = values[key] & mask & ~values.get(dest, 0)
            if extra:
                seed(dest, extra)
                work.append(dest)
    def masks(kind: str) -> dict[int, int]:
        return {g: m for (what, g), m in values.items() if what == kind}
    return masks("in"), masks("out"), masks("need")

def abi_plan(images: list, lifts: list) -> list[tuple[str, set, set, set, set, dict, str]]:
    """Select full call, return and save sites from the closed register demands of each image."""
    slots = [abi_slots(img, li) for img, li in zip(images, lifts)]
    ins, outs, needs = register_flow(images, lifts, slots)
    def wide(g: int) -> bool:
        return bool(ins.get(g, 0) & R.ABI_EXTRA or outs.get(g) or needs.get(g))
    plan = []
    for img, li, bindings in zip(images, lifts, slots):
        slide = img["load"] - img["vm_base"]
        fns = li["abi_fn"]
        # A demanded extra result requires a store at return and a reload in its caller.
        # This alone does not invalidate the contract for other functions in the image.
        bad = {a for a in fns if ins.get(a + slide, 0) & R.ABI_EXTRA or outs.get(a + slide)}
        taken = sorted(bad & li["abi_taken"])
        why = abi_ok(img)
        if taken:
            a = taken[0]
            reason = " and ".join(p for p in (
                "reads %s at entry" % R.reg_names(ins[a + slide] & R.ABI_EXTRA) if ins.get(a + slide, 0) & R.ABI_EXTRA else "",
                "leaves %s changed" % R.reg_names(outs[a + slide]) if outs.get(a + slide) else "") if p)
            why = "0x%x %s, and a pointer or an export reaches it" % (a, reason)
        how, ol = outlined_bodies(img, li)
        demanded = {a for a in fns if needs.get(a + slide)}
        xd = bad | demanded | ol
        xg = {s for s, t in bindings.items() if wide(t)} | full_gots(img)
        if wide(0): xg.add(0)  # unresolved BLR / BR has no GOT slot
        rets = abi_returns(li["flags"], demanded | {a for a in bad if outs.get(a + slide)}) | ol
        keep = rets | {a for a, f in fns.items() if any(r[1] in (xd if r[0] == "d" else xg) for r, _e, _s in f[2])}
        ocs = {a: R.cs_compact(outs[a + slide]) for a in fns if outs.get(a + slide)}
        ocs.update({s: R.cs_compact(outs[t]) for s, t in bindings.items() if s in xg and outs.get(t)})
        if outs.get(0): ocs[0] = R.cs_compact(outs[0])
        plan.append((why, xd, xg, rets, keep, ocs, "%d %s" % (len(ol), how)))
    return plan

def full_gots(img: dict) -> frozenset:
    """GOT vmaddrs bound to FULL_SPILL imports."""
    return frozenset(a for a, _o, n, _w, _ad in img["binds"] if n in FULL_SPILL)

def msg_gots(img: dict) -> dict[int, int]:
    """GOT vmaddr -> MSG_SENDS index for the image's words bound to objc_msgSend, objc_msgSendSuper or objc_msgSendSuper2."""
    return {a: MSG_SENDS[n] for a, _o, n, _w, _ad in img["binds"] if n in MSG_SENDS}

def setjmp_stubs(img: dict) -> set:
    """Stub addresses bound to setjmp-family imports (their return sites are resume points)."""
    bound = {a: n for a, _o, n, _w, _ad in img["binds"]}
    return {s for s, g in stub_gots(img).items() if bound.get(g) in SETJMP}

def resume_points(insns: list, pads: list, sj: set) -> list[int]:
    """Landing pads plus the return sites of setjmp-family calls, sorted."""
    return sorted(set(pads) | {i.address + 4 for i in insns if i.mnemonic == "bl" and i.operands[0].imm in sj})

def raw_branch_target(w: int, a: int) -> int | None:
    """Target of the direct branch word w at a (b, bl, b.cond, bc.cond, cbz/cbnz, tbz/tbnz), else None."""
    sx = lambda v, bits: v - (1 << bits) if v >> (bits - 1) & 1 else v
    if w & 0x7C000000 == 0x14000000: return a + 4 * sx(w & 0x3FFFFFF, 26)
    if w & 0xFF000000 == 0x54000000 or w & 0x7E000000 == 0x34000000: return a + 4 * sx((w >> 5) & 0x7FFFF, 19)
    if w & 0x7E000000 == 0x36000000: return a + 4 * sx((w >> 5) & 0x3FFF, 14)
    return None

def interior_candidates(img: dict, bounds: list) -> dict[int, list[tuple[int, int]]]:
    """Function start -> [(site, target)] for every word in it that decodes (raw) as a direct branch into another function's interior."""
    starts = [b[0] for b in bounds]
    out: dict[int, list[tuple[int, int]]] = {}
    for addr, size, off in code_sections(img):
        words = struct.unpack_from("<%dI" % (size // 4), img["data"], off)
        for n, w in enumerate(words):
            t = raw_branch_target(w, addr + 4 * n)
            if t is None: continue
            g, f = bisect.bisect_right(starts, addr + 4 * n) - 1, bisect.bisect_right(starts, t) - 1
            if g >= 0 and f >= 0 and f != g and t != starts[f] and t < bounds[f][1] and addr + 4 * n < bounds[g][1]:
                out.setdefault(starts[g], []).append((addr + 4 * n, t))
    return out

def interior_entries(img: dict, bounds: list, pads: dict, sj: set, ptrs: list, refs: list | None = None) -> dict[int, list[int]]:
    """Function start -> sorted extra entry points: interior targets of direct branches that gdyld's lift reaches in another function (roots: entry, resume points, extra entries; grown to a fixed point; refs: pointer_refs, the code pointers a label table may be rewritten to, R.reach)."""
    cands, starts = interior_candidates(img, bounds), [b[0] for b in bounds]
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True; md.skipdata = True
    read = functools.partial(read_vm, img)
    ents: dict[int, list[int]] = {}
    todo = set(cands)
    while todo:
        g = min(todo); todo.discard(g)
        lo, hi = bounds[bisect.bisect_left(starts, g)]
        data, i = vm_bytes(img, lo)
        insns = list(md.disasm(data[i:i + hi - lo], lo))
        roots = [lo] + resume_points(insns, pads.get(lo, []), sj) + ents.get(lo, [])
        k = bisect.bisect_right(ptrs, lo)
        reached, _brs, _fb = R.reach(insns, roots, read, k < len(ptrs) and ptrs[k] < hi, refs_meeting(refs, lo, hi))
        at = {x.address: x for x in insns}
        for s, t in cands[g]:
            x = at.get(s)
            if s not in reached or x is None or not x.operands or x.operands[-1].type != R.ARM64_OP_IMM or x.operands[-1].imm != t: continue
            if not (x.mnemonic in R.BRANCH_IMM or x.mnemonic == "bl" or x.mnemonic.startswith(("b.", "bc."))): continue
            f = starts[bisect.bisect_right(starts, t) - 1]
            if t not in ents.get(f, []):
                ents[f] = sorted(ents.get(f, []) + [t])
                if f in cands: todo.add(f)                             # new roots in f may reach more of its branches
    return ents

def function_sources(img: dict, k: int, lift: Any, entries: dict, cxx: bool = False) -> Any:
    """Yield (addresses defined, C source, instructions, unsupported, resumable, flag facts, C++ wrapper source) per function (flag facts: R.lift_function_x's flag_facts; None, unknown, when lift does not give them). A function with resume points (landing pads, setjmp return sites) or extra entry points is a body func(c, entry) plus wrappers: func_<start> and one func_<entry> per extra entry; with resume points the wrappers are C++ (eh_wrappers: the body under try/catch, gd_eh_run_at's semantics) and the body and its resume table are external, else they are C and the body static (an extra entry's code may return past its host caller, e.g. through an epilogue of a frame an earlier call made: gd_ent_ret then sets c->unw to the real return address and every call site on the host stack returns until it matches, recompile GD_RC); an intrinsic replaces the whole function with a host call."""
    sc = source_context(img, entries)
    sections = [macho.iter_functions(a, img["data"][o:o + n], img["fstarts"]) for a, n, o in code_sections(img)]
    for start, insns in (f for fs in sections for f in fs):
        yield function_source(img, k, lift, entries, cxx, sc, start, insns)

def source_context(img: dict, entries: dict) -> dict:
    """What function_source needs of the whole image: 'fset' (function starts and extra entry points), 'sj' (setjmp stubs), 'pads' (eh_resume_points), 'intr' (intrinsic start -> host function)."""
    bounds = function_bounds(img)
    fset, sj, pads = {b[0] for b in bounds} | {e for es in entries.values() for e in es}, setjmp_stubs(img), eh_resume_points(img, bounds)
    syms = section_symbols(img) if img["id"] in INTRINSICS else {}
    intr = {}
    for name, host in INTRINSICS.get(img["id"], {}).items():
        if name not in syms: raise LookupError("%s: intrinsic symbol %s missing" % (img["path"], name))
        intr[syms[name]] = host
    return {"fset": fset, "sj": sj, "pads": pads, "intr": intr}

def function_source(img: dict, k: int, lift: Any, entries: dict, cxx: bool, sc: dict, start: int, insns: list) -> tuple:
    """function_sources' tuple for the one function at start (insns: its capstone instructions; sc: source_context)."""
    fset, sj, pads, intr = sc["fset"], sc["sj"], sc["pads"], sc["intr"]
    rp, ents = resume_points(insns, pads.get(start, []), sj), entries.get(start, [])
    if img.get("indirect_setjmp") and any(i.mnemonic == "blr" for i in insns):
        # The pointer can be passed across functions and images. Never add roots in unreachable data.
        read = functools.partial(read_vm, img)
        reached, _, _ = R.reach(insns, [start, *rp, *ents], read, True)
        rp = sorted(set(rp) | {i.address + 4 for i in insns if i.mnemonic == "blr" and i.address in reached
                               and i.address + 4 in reached})
    roots = rp + [e for e in ents if e not in rp]                      # resume points first: gd_eh_run searches only those
    if start in intr:
        if ents: raise LookupError("%s: branch into the interior of intrinsic 0x%x" % (img["path"], start))
        return [start], "void func_%x(CPU *c) { %s(c); }\n" % (start, intr[start]), len(insns), [], False, HOST_FLAGS, ""   # host code: guest NZCV untouched
    if rp and not ents:
        r = lift(insns, fset, "m%d_b_%x" % (k, start), rp, rejoin=frozenset(rp))
        b, arr = "m%d_b_%x" % (k, start), "m%d_rp_%x" % (k, start)
        tab = "const uint64_t %s[] = {%s};\n" % (arr, ", ".join("0x%xULL" % ((a + img["slide"]) & MASK64) for a in rp))
        if cxx:
            entry_def = eh_wrappers_cxx(b, arr, len(rp), [(start, -1)])
            if len(insns) <= INLINE_EH_MAX_INSNS: entry_def = "__attribute__((always_inline)) " + entry_def
            return [start], INLINE_BODY + r[0] + "static " + tab + entry_def, len(insns), r[1], True, r[4] if len(r) > 4 else None, ""
        return [start], r[0] + tab, len(insns), r[1], True, r[4] if len(r) > 4 else None, eh_wrappers(k, b, arr, len(rp), [(start, -1)])
    if ents:
        r = lift(insns, fset, "m%d_b_%x" % (k, start), roots, rejoin=frozenset(rp))
        body, uns = r[0], r[1]
        b = "m%d_b_%x" % (k, start)
        if rp:                                                         # the body and its resume table are called from the C++ wrappers
            arr = "m%d_rp_%x" % (k, start)
            tab = "const uint64_t %s[] = {%s};\n" % (arr, ", ".join("0x%xULL" % ((a + img["slide"]) & MASK64) for a in roots))
            wr = [(start, -1)] + [(e, roots.index(e)) for e in ents]
            if cxx: return [start] + ents, "static " + body + "static " + tab + eh_wrappers_cxx(b, arr, len(rp), wr), len(insns), uns, True, \
                r[4] if len(r) > 4 else None, ""
            return [start] + ents, body + tab, len(insns), uns, True, r[4] if len(r) > 4 else None, eh_wrappers(k, b, arr, len(rp), wr)
        wrap = ["void func_%x(CPU *c) { %s(c, -1); }" % (start, b)] + [
            "void func_%x(CPU *c) { uint64_t ra = c->X[30]; %s(c, %d); gd_ent_ret(c, ra); }" % (e, b, roots.index(e)) for e in ents]
        return [start] + ents, "static " + body + "\n".join(wrap) + "\n", len(insns), uns, False, r[4] if len(r) > 4 else None, ""
    r = lift(insns, fset, "func_%x" % start)
    return [start], r[0], len(insns), r[1], False, r[4] if len(r) > 4 else None, ""

def eh_wrappers(k: int, body: str, arr: str, nrp: int, entries: list[tuple[int, int]]) -> str:
    """C++ (an image<k>_<j>_eh.cpp unit) defining func_<entry> for a function with resume points: gd_eh_drive calls the C body directly under try/catch (gbridge gd_eh_run_at's semantics, without its indirect call); entry index -1 is the function start, an extra entry also does gd_ent_ret."""
    out = ['extern "C" void %s(CPU*, int); extern "C" const uint64_t %s[];' % (body, arr)]
    for a, e in entries:
        call = "gd_eh_drive<%s>(c, %s, %d, %d);" % (body, arr, nrp, e)
        out.append('extern "C" void m%d_%x(CPU* c) { %s }' % (k, a, call) if e < 0 else
                   'extern "C" void m%d_%x(CPU* c) { uint64_t ra = c->X[30]; %s if (!c->unw && c->X[30] != ra) c->unw = c->X[30]; }' % (k, a, call))
    return "\n".join(out) + "\n"

def eh_wrappers_cxx(body: str, arr: str, nrp: int, entries: list[tuple[int, int]]) -> str:
    """eh_wrappers for a C++ chunk: func_<entry> defined beside its static body and resume table (gd_eh_drive from chunk_text's C++ head), so clang can merge the wrapper with its body and inline both into callers in the chunk."""
    return "".join("void func_%x(CPU* c) { gd_eh_drive<%s>(c, %s, %d, %d); }\n" % (a, body, arr, nrp, e) if e < 0 else
                   "void func_%x(CPU* c) { uint64_t ra = c->X[30]; gd_eh_drive<%s>(c, %s, %d, %d); if (!c->unw && c->X[30] != ra) c->unw = c->X[30]; }\n"
                   % (a, body, arr, nrp, e) for a, e in entries)

def write_chunk(out_dir: str, k: int, j: int, text: str, addrs: list) -> list[tuple[str, int, list[int]]]:
    """Write chunk j of image k (nothing for empty text; a C++ chunk, chunk_text's '#define GD_CXX', as .cc); [(path, j, addresses)] or []."""
    if not text: return []
    path = os.path.join(out_dir, "image%d_%d.%s" % (k, j, "cc" if text.startswith("#define GD_CXX") else "c"))
    with open(path, "w") as f: f.write(text)
    return [(path, j, addrs)]

def write_chunks(out_dir: str, k: int, sources: Any, emit: Any) -> tuple[list, dict]:
    """Stream function_sources tuples into chunk files of CHUNK_INSNS instructions as they fill (one chunk in memory), each with its C++ wrapper unit image<k>_<j>_eh.cpp when it has resumable functions; emit(index, sources, addresses) -> chunk text, '' for no file. Returns ([(path, index, addresses)], {'unsupported', 'instructions', 'resumable', 'flags': [(addresses defined, flag facts)] of every function with a non-empty or unknown flag_facts, 'eh_units': wrapper unit paths, 'abi_fn': register facts for each callable entry})."""
    out, cur, addrs, ehs, n, j = [], [], [], [], 0, 0
    tot: dict[str, Any] = {"unsupported": [], "instructions": 0, "resumable": 0, "flags": [], "eh_units": [], "abi_fn": {}}
    for ads, src, ni, uns, res, fc, eh in sources:
        cur.append(src); addrs += ads; n += ni; ehs += [eh] if eh else []
        tot.setdefault("data_sites", []).extend(compatibility.data_sites(src, uns))
        tot["unsupported"] += uns; tot["instructions"] += ni; tot["resumable"] += res
        if fc and "abi_fn" in fc: tot["abi_fn"].update(dict.fromkeys(ads, fc.pop("abi_fn")))
        if fc is None or any(fc.values()): tot["flags"].append((ads, fc))   # absent: no NZCV use crosses anything
        if n >= CHUNK_INSNS:
            out += write_chunk(out_dir, k, j, emit(j, cur, addrs), addrs); tot["eh_units"] += write_eh(out_dir, k, j, ehs)
            j += 1; cur, addrs, ehs, n = [], [], [], 0
    tot["eh_units"] += write_eh(out_dir, k, j, ehs)
    return out + write_chunk(out_dir, k, j, emit(j, cur, addrs), addrs), tot   # the last chunk, empty or not (as image_chunks did)

def eh_prelude() -> str:
    """Head of every image<k>_<j>_eh.cpp: the CPU types, GuestResume (the same type gbridge.hpp throws) and gd_eh_drive, gbridge gd_eh_run_at's loop with the body called directly. The call that throws nothing is one try around one call (a loop around the try makes clang hoist the catch path's setup into every call); claiming a GuestResume (gd_eh_take, run inside the handler: `throw;` passes it on) and re-entering the body at the resume point (gd_eh_loop, after the handler ends, so repeated throws do not nest) are out of line."""
    return "\n".join(["/* generated by gdyld.py: C++ wrappers of translated functions with resume points */", "#include <stdint.h>",
                      cpu_typedefs(), 'extern "C" void gd_die(const char*, uint64_t);', eh_helpers()])

def eh_helpers() -> str:
    """GuestResume (the same type gbridge.hpp throws) and gd_eh_take / gd_eh_loop / gd_eh_drive (eh_prelude), after CPU and gd_die are declared."""
    return "\n".join(["struct GuestResume { uint64_t sp, pc; CPU regs; };",
                      "static __attribute__((noinline, cold)) int gd_eh_take(CPU* c, GuestResume& r, const uint64_t* rp, int n, int e0, uint64_t sp0) {",
                      "  if (r.sp > sp0 || (r.sp == sp0 && e0 < 0)) throw;",
                      "  int e = -1;",
                      "  for (int i = 0; i < n; i++) if (rp[i] == r.pc) e = i;",
                      "  if (e < 0 && r.sp == sp0) throw;",
                      '  if (e < 0) gd_die("non-local transfer: target pc is not a resume point of the frame that owns the target SP", r.pc);',
                      "  *c = r.regs;",
                      "  return e;",
                      "}",
                      "static __attribute__((noinline, cold)) void gd_eh_loop(void (*b)(CPU*, int), CPU* c, const uint64_t* rp, int n, int e0, uint64_t sp0, int e) {",
                      "  for (;;) {",
                      "    try { b(c, e); return; }",
                      "    catch (GuestResume& r) { e = gd_eh_take(c, r, rp, n, e0, sp0); }",
                      "  }",
                      "}",
                      "template<void (*B)(CPU*, int)> static inline __attribute__((always_inline)) void gd_eh_drive(CPU* c, const uint64_t* rp, int n, int e0) {",
                      "  uint64_t sp0 = c->SP; int e;",
                      "  try { B(c, e0); return; }",
                      "  catch (GuestResume& r) { e = gd_eh_take(c, r, rp, n, e0, sp0); }",
                      "  gd_eh_loop(B, c, rp, n, e0, sp0, e);                  /* by pointer: B keeps one direct call, which a C++ chunk can inline */",
                      "}", ""])

def write_eh(out_dir: str, k: int, j: int, ehs: list[str]) -> list[str]:
    """Write chunk j's C++ wrapper unit when it has wrappers; [path] or []."""
    if not ehs: return []
    path = os.path.join(out_dir, "image%d_%d_eh.cpp" % (k, j))
    with open(path, "w") as f: f.write(eh_prelude() + "".join(ehs))
    return [path]

def chunk_prelude(img: dict, k: int) -> list[str]:
    """Lines every chunk of image k starts with: extern_stub's image name, the C prelude at the image's slide, runtime hooks."""
    assert R.C_PRELUDE.count(PRELUDE_BASE) == 1, "recompile.C_PRELUDE changed shape"
    return ["#define GD_CHUNK 1", "#define extern_stub m%d_extern_stub" % k, R.C_PRELUDE.replace(PRELUDE_BASE, "#define GUEST_BASE 0x%xULL" % img["slide"]),
            "void gd_die(const char*, uint64_t);", "typedef void (*gfn)(CPU*);",
            "void gd_eh_run(CPU*, void (*)(CPU*, int), const uint64_t*, int);", "void gd_jumpto(CPU*);"]

def optnone(src: str) -> str:
    """A function whose every-instruction br switch has more than OPTNONE_CASES cases (with guest registers in locals) or FLAT_O2_CASES (state in c->, recompile.HUGE_SWITCH) is compiled without optimization (clang -O1/-O2 spends minutes on it; an always-inline body drops that, optnone excludes it)."""
    if src.count("ULL: goto L_") <= (OPTNONE_CASES if "gr_" in src else FLAT_O2_CASES): return src
    if src.startswith(INLINE_BODY): return "static __attribute__((optnone)) " + src[len(INLINE_BODY):]
    return "static __attribute__((optnone)) " + src[len("static "):] if src.startswith("static ") else "__attribute__((optnone)) " + src

UNDECODED_FN = re.compile(r"(optnone\)\) )?void (\w+?_([0-9a-f]+))\(CPU \*restrict c[^)]*\) \{\n  " + re.escape(R.UNDECODED_MARK))

def undecoded(img: dict, units: list) -> list[tuple[str, bool]]:
    """(name, compiled without optimization) of img's functions lifted with fallback (an undecoded br: every instruction is a
    case of their switch and guest state stays in c->), by guest symbol where the symbol table has one, else by C name."""
    found = []
    for path in units:
        if path.endswith((".c", ".cc")) and os.path.exists(path):
            with open(path) as f: text = f.read()
            if R.UNDECODED_MARK in text: found += UNDECODED_FN.findall(text)
    names = {v: n for n, v in section_symbols(img).items()} if found else {}
    return [(names.get(int(a, 16), fn), bool(o)) for o, fn, a in found]

def chunk_text(img: dict, k: int, j: int, srcs: list, addrs: list, cxx: bool = False) -> str:
    """One chunk: the prelude, declarations of only the func_ names it references, its functions (huge br switches unoptimized), and its slice of the lookup (GPair rows sorted by absolute guest address; an inline cache keeps a pointer to a row). cxx: the same code as C++ (every name C linkage; the prelude's headers first, outside extern "C"; eh_helpers for the resumable functions' wrappers)."""
    if not srcs: return ""
    ads = sorted(addrs)
    table = "%sconst GPair m%d_p%d[] = {%s};\n" % ("extern " if cxx else "", k, j, ", ".join("{0x%xULL + GUEST_BASE, func_%x}" % (a, a) for a in ads))
    body = "\n".join(optnone(s) for s in srcs) + "\n" + table
    names = sorted(set(FUNC_RE.findall(body)), key=lambda h: int(h, 16))
    decls = ['void func_%s(CPU*) __asm__("_m%d_%s");' % (h, k, h) for h in names]
    eh = ["void gd_eh_run_at(CPU*, void (*)(CPU*, int), const uint64_t*, int, int);"] if "gd_eh_run_at(" in body else []
    if not cxx: return "\n".join(chunk_prelude(img, k) + eh + decls) + "\n" + body
    return "\n".join(["#define GD_CXX 1", "#define restrict __restrict"] + ["#include <%s>" % h for h in CXX_HEADERS]
                     + ['extern "C" {'] + chunk_prelude(img, k) + ["}", eh_helpers(), 'extern "C" {'] + eh + decls) + "\n" + body + "}\n"

def tail_text(img: dict, k: int, chunks: list) -> str:
    """image<k>_t.c: m<k>_lookup_p / m<k>_lookup (binary search over the chunks' first addresses, then in the chunk's sorted GPair rows) and m<k>_extern_stub (binary search over the stubs, a call through the bound GOT, else a loud stop)."""
    rows = sorted(((j, min(a), max(a), len(a)) for _p, j, a in chunks), key=lambda r: r[1])
    if any(rows[i][2] >= rows[i + 1][1] for i in range(len(rows) - 1)): raise ValueError("image %d: chunk address ranges overlap" % k)
    gots = sorted(stub_gots(img).items())
    tab = lambda name, vals: "static const uint64_t %s[] = {%s};" % (name, ", ".join("0x%xULL" % v for v in vals) or "0")
    return "\n".join(chunk_prelude(img, k) + [
        "".join("extern const GPair m%d_p%d[];\n" % (k, j) for j, _lo, _hi, _n in rows),
        tab("m%d_lo" % k, [r[1] for r in rows]),
        "static const GPair* const m%d_cp[] = {%s};" % (k, ", ".join("m%d_p%d" % (k, r[0]) for r in rows) or "0"),
        "static const int m%d_cn[] = {%s};" % (k, ", ".join("%d" % r[3] for r in rows) or "0"),
        tab("m%d_sa" % k, [a for a, _g in gots]), tab("m%d_sg" % k, [(g - img["vm_base"] + img["load"]) & MASK64 for _a, g in gots]),
        ("static long gd_bs(const uint64_t* t, long n, uint64_t a) { long lo = 0, hi = n; while (lo < hi) { long m = (lo + hi) / 2;"
         " if (t[m] <= a) lo = m + 1; else hi = m; } return lo - 1; }   /* last index with t[i] <= a, -1 if none */"),
        ("static long gd_bsp(const GPair* t, long n, uint64_t a) { long lo = 0, hi = n; while (lo < hi) { long m = (lo + hi) / 2;"
         " if (t[m].a <= a) lo = m + 1; else hi = m; } return lo - 1; }"),
        "const GPair* m%d_lookup_p(uint64_t a) { long j = gd_bs(m%d_lo, %d, a); if (j < 0) return 0; uint64_t g = a + GUEST_BASE;"
        " long i = gd_bsp(m%d_cp[j], m%d_cn[j], g); return i >= 0 && m%d_cp[j][i].a == g ? &m%d_cp[j][i] : 0; }" % (k, k, len(rows), k, k, k, k),
        "gfn m%d_lookup(uint64_t a) { const GPair* p = m%d_lookup_p(a); return p ? p->f : 0; }" % (k, k),
        "void m%d_extern_stub(CPU* c, uint64_t a) { long i = gd_bs(m%d_sa, %d, a);"
        " if (i >= 0 && m%d_sa[i] == a) { uint64_t t = *(volatile uint64_t*)m%d_sg[i]; c->X[16] = t; dispatch(c, t); return; }"
        " gd_die(\"call to an address that is neither a function start, an entry point nor a stub\", a); }" % (k, k, len(gots), k, k), ""])

def lift_image(img: dict, k: int, out_dir: str, host_gots: frozenset = frozenset()) -> dict:
    """Lift image k into out_dir/image<k>_<j>.c chunks, streamed one function at a time, plus image<k>_t.c (lookup, stubs). Returns {'units', 'unsupported', 'instructions', 'resumable', 'entries', 'flags', 'flag_readers_taken': functions with flag rows and extra entry points that may be called other than by a direct branch (flag_plan stores everywhere when one of them must read NZCV at entry), 'flag_extra': the extra entry points, 'flag_host': the stubs whose GOT word is in host_gots (bound to a host import)}."""
    pre = lift_prep(img)
    chunks, tot = write_chunks(out_dir, k, function_sources(img, k, pre["lift"], pre["ents"], CHUNK_CXX), functools.partial(chunk_text, img, k, cxx=CHUNK_CXX))
    return lift_finish(img, k, out_dir, pre, chunks, tot, host_gots)

def lift_prep(img: dict) -> dict:
    """The whole-image facts every function's lift reads: 'refs' (pointer_refs), 'ents' (interior_entries), 'lift' (decoded_lift bound to the image)."""
    bounds = function_bounds(img)
    refs = pointer_refs(img)
    ptrs = interior_pointers(img, refs=refs)
    ents = interior_entries(img, bounds, eh_resume_points(img, bounds), setjmp_stubs(img), ptrs, refs)
    return {"refs": refs, "ents": ents, "lift": functools.partial(decoded_lift, functools.partial(read_vm, img), ptrs, stub_gots(img), msg=msg_gots(img),
                                     abi=not abi_ok(img), noret=noreturn_starts(img) | noreturn_stubs(img) if not abi_ok(img) else frozenset(), refs=refs)}

def lift_finish(img: dict, k: int, out_dir: str, pre: dict, chunks: list, tot: dict, host_gots: frozenset) -> dict:
    """lift_image's result from the written chunks ([(path, index, addresses)]) and their totals: writes image<k>_t.c."""
    ents, refs = pre["ents"], pre["refs"]
    tail = os.path.join(out_dir, "image%d_t.c" % k)
    with open(tail, "w") as f: f.write(tail_text(img, k, chunks))
    extra = frozenset(e for es in ents.values() for e in es)
    flagged = {ads[0] for ads, _fc in tot["flags"]} | extra
    return {**tot, "units": [p for p, _j, _a in chunks] + tot["eh_units"] + [tail], "entries": sum(len(e) for e in ents.values()),
            "flag_readers_taken": sorted(address_taken(img, refs, flagged)), "flag_extra": extra, "abi_taken": address_taken(img, refs, set(tot["abi_fn"])),
            "abi_named": address_taken(img, [r for r in refs if r[1] - r[0] == 1], set(tot["abi_fn"])),
            "flag_host": frozenset(s for s, g in stub_gots(img).items() if g in host_gots)}

###############
# parallel lift: the same chunks as write_chunks, cut from the function sizes, lifted by forked workers
###############
def function_plan(img: dict) -> list[list[tuple[int, int, int]]] | None:
    """function_sources' functions as write_chunks would cut them, each (start, end, file offset); an instruction is 4 bytes (iter_functions with skipdata), checked again in lift_chunk; the last chunk may be empty. None when a function is not whole instructions (lift_images then lifts serially)."""
    out, cur, n = [], [], 0
    for addr, size, off in code_sections(img):
        starts = sorted(a for a in img["fstarts"] if addr <= a < addr + size)
        for s, e in zip(starts, starts[1:] + [addr + size]):
            if (e - s) % 4: return None
            cur.append((s, e, off + s - addr)); n += (e - s) // 4
            if n >= CHUNK_INSNS: out.append(cur); cur, n = [], 0
    return out + [cur]

def render_chunk(img: dict, k: int, pre: dict, sc: dict, recs: list, deps: set[str] | None) -> tuple:
    """Build relocatable source fragments and register facts, without output-directory paths."""
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True; md.skipdata = True   # macho.iter_functions' decoder
    cur, addrs, ehs = [], [], []
    tot: dict[str, Any] = {"unsupported": [], "instructions": 0, "resumable": 0, "flags": [], "eh_units": [], "abi_fn": {}}
    for s, e, o in recs:
        insns = list(md.disasm(img["data"][o:o + e - s], s))
        if deps is not None: deps.update(i.mnemonic.split(".")[0] for i in insns)
        if len(insns) != (e - s) // 4: raise ValueError("%s: function 0x%x decoded to %d items, planned %d" % (img["path"], s, len(insns), (e - s) // 4))
        ads, src, ni, uns, res, fc, eh = function_source(img, k, pre["lift"], pre["ents"], CHUNK_CXX, sc, s, insns)
        cur.append(src); addrs += ads; ehs += [eh] if eh else []
        tot.setdefault("data_sites", []).extend(compatibility.data_sites(src, uns))
        tot["unsupported"] += uns; tot["instructions"] += ni; tot["resumable"] += res
        if fc and "abi_fn" in fc: tot["abi_fn"].update(dict.fromkeys(ads, fc.pop("abi_fn")))
        if fc is None or any(fc.values()): tot["flags"].append((ads, fc))   # absent: no NZCV use crosses anything
    return cur, addrs, ehs, tot

def lift_chunk(img: dict, k: int, out_dir: str, pre: dict, sc: dict, j: int, recs: list) -> tuple[list, dict]:
    """Restore or generate one chunk, always regenerating its prelude and output paths."""
    cached = None
    if "cache" in pre:
        directory, versions = pre["cache"]
        key = lift_cache.digest([directory.name, j, recs])
        path = directory / (key + ".z")
        cached = lift_cache.load(path, key, versions)
        if cached is None:
            deps: set[str] = set()
            result = render_chunk(img, k, pre, sc, recs, deps)
            lift_cache.save(path, key, {op: versions.get(op) for op in deps}, result)
        else: result = cached
    else: result = render_chunk(img, k, pre, sc, recs, None)
    cur, addrs, ehs, tot = result
    tot["cache_hit"] = cached is not None
    tot["eh_units"] += write_eh(out_dir, k, j, ehs)
    return write_chunk(out_dir, k, j, chunk_text(img, k, j, cur, addrs, cxx=CHUNK_CXX), addrs), tot

def merge_totals(parts: list[dict]) -> dict:
    """write_chunks' totals from per-chunk totals, in chunk order."""
    return {"unsupported": [u for p in parts for u in p["unsupported"]], "instructions": sum(p["instructions"] for p in parts),
            "resumable": sum(p["resumable"] for p in parts), "flags": [f for p in parts for f in p["flags"]],
            "data_sites": [a for p in parts for a in p.get("data_sites", [])],
            "eh_units": [u for p in parts for u in p["eh_units"]], "abi_fn": {a: f for p in parts for a, f in p["abi_fn"].items()}}

def lift_task(ctx: dict, task: tuple[int, int, int]) -> tuple[list, list, int, int]:
    """Worker: chunks [j0, j1) of image k -> (chunk rows, per-chunk totals, pid, this worker's peak RSS bytes)."""
    k, j0, j1 = task
    img, pre, sc, plan = ctx["images"][k], ctx["pre"][k], ctx["sc"][k], ctx["plan"][k]
    done = [lift_chunk(img, k, ctx["out_dir"], pre, sc, j, plan[j]) for j in range(j0, j1)]
    return [c for rows, _t in done for c in rows], [t for _r, t in done], os.getpid(), resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

def lift_worker_init(ctx: dict) -> None:
    """Pool initializer (fork: ctx is inherited, not pickled): keep ctx for lift_task_forked."""
    LIFT_CTX.update(ctx)

def lift_task_forked(task: tuple[int, int, int]) -> tuple[list, list, int, int]:
    """lift_task on the context lift_worker_init kept."""
    return lift_task(LIFT_CTX, task)

def lift_tasks(plans: list[list]) -> list[tuple[int, int, int]]:
    """(image, first chunk, end chunk) tasks of at most LIFT_TASK_CHUNKS chunks, every image's chunks in order."""
    return [(k, j, min(j + LIFT_TASK_CHUNKS, len(p))) for k, p in enumerate(plans) for j in range(0, len(p), LIFT_TASK_CHUNKS)]

def lift_images(images: list, out_dir: str, host_gots: list[frozenset], jobs: int = LIFT_JOBS) -> tuple[list[dict], dict]:
    """lift_image of every image, in jobs forked worker processes when jobs > 1 and there are at least LIFT_MIN_CHUNKS chunks (files, totals and order identical to the serial lift: each chunk's functions come from function_plan, results merge in chunk order); ([lift_image result], worker stats)."""
    cache = os.environ.get("GDYLD_LIFT_CACHE")
    plans = [function_plan(img) for img in images] if jobs > 1 or cache else []
    if not plans or any(p is None for p in plans):
        return [lift_image(img, k, out_dir, g) for k, (img, g) in enumerate(zip(images, host_gots))], {"jobs": 1}
    good_plans = [p for p in plans if p is not None]
    small = sum(len(p) for p in good_plans) < LIFT_MIN_CHUNKS
    if small and not cache:
        return [lift_image(img, k, out_dir, g) for k, (img, g) in enumerate(zip(images, host_gots))], {"jobs": 1}
    pres = [lift_prep(img) for img in images]
    if cache:
        shared, versions = lift_cache.fingerprints()
        for k, img in enumerate(images):
            pres[k]["cache"] = (Path(cache) / lift_cache.image_key(img, k, shared, CHUNK_CXX, CHUNK_INSNS), versions)
    ctx = {"images": images, "pre": pres, "sc": [source_context(img, p["ents"]) for img, p in zip(images, pres)], "plan": good_plans, "out_dir": out_dir}
    tasks = lift_tasks(good_plans)
    if small or jobs <= 1:
        done = list(track("Translating batches", (lift_task(ctx, t) for t in tasks), len(tasks)))
    else:
        with concurrent.futures.ProcessPoolExecutor(min(jobs, len(tasks)), mp_context=multiprocessing.get_context("fork"),
                                                    initializer=lift_worker_init, initargs=(ctx,)) as pool:
            done = list(track("Translating batches", pool.map(lift_task_forked, tasks), len(tasks)))
    rss: dict[int, int] = {}
    for _c, _t, pid, r in done: rss[pid] = max(rss.get(pid, 0), r)
    by_img = [[d for t, d in zip(tasks, done) if t[0] == k] for k in range(len(images))]
    out = [lift_finish(img, k, out_dir, pres[k], [c for d in ds for c in d[0]], merge_totals([t for d in ds for t in d[1]]), host_gots[k])
           for k, (img, ds) in enumerate(zip(images, by_img))]
    return out, {"jobs": len(rss), "tasks": len(tasks), "chunks": sum(len(p) for p in good_plans),
                 "cache_hits": sum(t["cache_hit"] for d in done for t in d[1]),
                 "worker_peak_rss_mb": sorted(round(v / 2 ** 20) for v in rss.values())}

def host_gots_of(img: dict, host_binds: list) -> frozenset:
    """vmaddrs of image img's words that link bound to host imports (host_binds hold absolute addresses)."""
    return frozenset(a - img["load"] + img["vm_base"] for a, _n, _ad, _w in host_binds if img["load"] <= a < img["load"] + img["vm_size"])

def flag_needs(f: int, origins: frozenset, owner: dict, extra: frozenset = frozenset(), mode: str = NZCV_MODE,
               host: frozenset = frozenset()) -> list[tuple[str, Any]]:
    """What a flag sink in function f needs, per origin of the value it sees: ('R', f) f must get NZCV from its callers, ('R', e) extra entry point e must get it from the direct branches into it, ('T', g) callee g must store NZCV at its returns, ('ALL', why) unplaceable (a resume point, an indirect call's or a stub call's return). An origin carried through an undecoded br's edges to every word (recompile flag_origins ('B', o)) counts as o in every mode: the br may really land there. mode (NZCV_MODE): 'exact' every origin counts; 'nob' (name kept from a first version that dropped 'B' origins, which lost real needs) not the return of a stub bound to a host import (host: those stubs; the arm64 host code's NZCV has no x86-64 counterpart); 'direct' (a model, not sound) only entries, extra entries and direct callees count."""
    out: list[tuple[str, Any]] = []
    for o in origins:
        if isinstance(o, tuple) and o[0] == "B": o = o[1]
        if o == "E": out.append(("R", f))
        elif isinstance(o, int): out.append(("T", owner.get(o, o)))
        elif isinstance(o, tuple) and o[0] == "N" and o[1] in extra: out.append(("R", o[1]))
        elif mode == "direct" or (mode == "nob" and isinstance(o, tuple) and o[0] == "S" and o[1] in host): continue
        else: out.append(("ALL", "flags read after a resume point" if isinstance(o, tuple) and o[0] == "N" else
                          "flags read after a call through a stub into another guest image" if isinstance(o, tuple) else "flags read after an indirect call"))
    return out

def flag_plan(rows: list, taken: list, extra: frozenset = frozenset(), mode: str = NZCV_MODE, host: frozenset = frozenset()) -> tuple[bool, set, set, str]:
    """(store NZCV everywhere, R: function starts and extra entry points that read NZCV at entry, T: function starts whose returns must store NZCV, why everywhere or '') for one image from its flag rows ([(addresses defined, flag_facts)], absent = nothing crosses), taken (row functions and extra entries callable other than by a direct branch), extra (the image's extra entry points: only direct branches from other functions enter them) and host (its stubs bound to host imports), under mode (flag_needs). Closed over the image: a function's own reads need their origins; a T member's returns need theirs and make its direct tail-call targets T; a call or tail-call site into an R member needs its origins (a thunk or a wrapper that forwards its caller's flags joins R). Everywhere when some fact is unknown, a needed value comes from a resume point, an indirect call's or a guest stub's return, or (unless mode is 'direct') an R member may be called indirectly or a T member leaves through an indirect tail exit or a tail call through a stub ('nob': into another guest image)."""
    strict = mode != "direct"
    owner = {a: ads[0] for ads, _fc in rows for a in ads}
    facts = {ads[0]: fc for ads, fc in rows}
    if any(fc is None for fc in facts.values()): return True, set(), set(), "a function's flag facts are unknown"
    callers: dict[int, list[tuple[int, frozenset]]] = {}
    for f, fc in facts.items():
        for g, o in fc["sites"].items(): callers.setdefault(g if g in extra else owner.get(g, g), []).append((f, o))
    r_set, t_set, taken_set = set(), set(), set(taken)
    work = [w for f, fc in facts.items() for w in flag_needs(f, fc["local"], owner, extra, mode, host)]
    while work:
        kind, f = work.pop()
        if kind == "ALL": return True, set(), set(), f
        if kind == "R" and f not in r_set:
            if strict and f in taken_set: return True, set(), set(), "a function or entry point that reads flags at entry may be called indirectly"
            r_set.add(f)
            work += [w for c, o in callers.get(f, []) for w in flag_needs(c, o, owner, extra, mode, host)]
        elif kind == "T" and f not in t_set:
            t_set.add(f)
            fc = facts.get(f, NO_FLAGS)
            if strict and (fc["itail"] or any(mode == "exact" or s not in host for s in fc.get("stails", ()))):
                return True, set(), set(), "a function that returns flags leaves through an indirect tail call or a stub's"
            work += flag_needs(f, fc["ret"], owner, extra, mode, host) + [("T", owner.get(t, t)) for t in fc["tails"]]
    return False, r_set, t_set, ""

def dynamic_rounding(images: list[dict], names: set[str]) -> bool:
    """A mode set in one image can affect arithmetic anywhere in the guest graph."""
    if names.intersection(FENV_ROUTE): return True
    for img in images:
        data = img["data"]
        for _, size, off in code_sections(img):
            # MSR FPCR, Xt = 0xd51b4400 | Rt. Search the fixed bytes before checking alignment.
            at = data.find(b"\x44\x1b\xd5", off + 1, off + size)
            while at != -1:
                if (at - off) % 4 == 1 and data[at-1] < 32: return True
                at = data.find(b"\x44\x1b\xd5", at + 1, off + size)
    return False

def leaf_flags(src: str, leaf: dict[int, tuple[int, str]]) -> list[str]:
    """Pass only this chunk's inline import slots to clang and the object cache."""
    if not leaf: return []
    # recompile.got_call emits a literal #ifdef GDL_<hex> for each eligible stub.
    with open(src) as f:
        used = {int(g, 16) for g in re.findall(r"#ifdef GDL_([0-9a-f]+)\b", f.read())}
    return ["-DGDL_%x=GD_LEAF(0x%xULL, %s)" % (g, leaf[g][0], LEAF_DIRECT[leaf[g][1]])
            for g in sorted(used.intersection(leaf))]

def flags_header(everywhere: bool, readers: set, returners: set, msg_slots: dict | None = None, abi: bool = False,
                 rets: set | frozenset = frozenset(), xd: set | frozenset = frozenset(), xg: set | frozenset = frozenset(),
                 cse: bool = False, keep: set | frozenset = frozenset(), norc: bool = False, ocs: dict | None = None) -> str:
    """Image-wide NZCV, register transfer, message-send and dispatch controls."""
    # Full synchronization ignores all GDA_* overrides. Avoid hashing and parsing dead definitions.
    if not abi:
        rets = xd = xg = keep = frozenset()
        ocs = None
    slots = [] if not msg_slots else ["#define GD_MSG_SLOT%d 0x%xULL\n" % (k, (msg_slots or {}).get(k, 1)) for k in range(3)]
    return "".join(["/* generated by gdyld.py: NZCV stores at calls and returns (recompile.flag_wrap) */\n#define GD_FLAGS_ALL %d\n#define GD_ABI %d\n" % (int(everywhere), int(abi))]
                   + ["#define GDF_IN_%x 1\n" % a for a in sorted(readers)] + ["#define GDF_RET_%x 1\n" % a for a in sorted(returners)] + slots
                   + ["#define GDA_RET_%x 1\n" % a for a in sorted(rets)] + ["#define GDA_X_%x 1\n" % a for a in sorted(xd)]
                   + ["#define GDA_G_%x 1\n" % a for a in sorted(xg)] + ["#define GDA_O_%x 0x%x\n" % (a, m) for a, m in sorted((ocs or {}).items())]
                   + ["#define GD_CSE 1\n"] * cse + ["#define GDA_K_%x 1\n" % a for a in sorted(keep)] + ["#define GD_NORC 1\n"] * norc)

def dispatch_text(images: list, nimp: int, leaf: frozenset = frozenset()) -> str:
    """gd_disp.c: gd_icall_slow, the miss path of every GD_ICALL inline cache (a hit in the shared cache spills nothing; the search is the noinline gd_icall_miss): a guest function start (m<k>_lookup_p of the image whose range holds it) or a host import slot (a gbridge thunk per import, gbridge_leaf for the slots in leaf: LEAF_IMPORTS bridged by prototype) is cached at the call site and called, and so is a host function a typed native slot bridges (gbridge gd_native_pair: a malloc zone's slots, a host value witness dispatch() has recognised); anything else goes to dispatch()."""
    find = " else ".join("if (t - 0x%xULL < 0x%xULL) p = m%d_lookup_p(t - 0x%xULL);" % (img["load"], img["vm_size"], k, img["slide"])
                         for k, img in enumerate(images))
    imps = "else if (t - 0x%xULL < 0x%xULL && (t - 0x%xULL) %% %d == 0) p = &gd_impp[(t - 0x%xULL) / %d];" % (
        IMPORT_BASE, nimp * IMP_SLOT, IMPORT_BASE, IMP_SLOT, IMPORT_BASE, IMP_SLOT)
    return "\n".join([R.C_PRELUDE, "void gbridge(CPU*, int);", "void gbridge_leaf(CPU*, int);", "const GPair* gd_native_pair(uint64_t);",
                      "const GPair gd_nopair = {1, 0};   /* matches no target: odd */"]
                     + ["const GPair* m%d_lookup_p(uint64_t);" % k for k in range(len(images))]
                     + ["static void gd_imp_%d(CPU* c) { gbridge%s(c, %d); }" % (k, "_leaf" if k in leaf else "", k) for k in range(nimp)]
                     + ["static const GPair gd_impp[] = {%s};" % (", ".join("{0x%xULL, gd_imp_%d}" % (IMPORT_BASE + k * IMP_SLOT, k)
                                                                          for k in range(nimp)) or "{1, 0}"),
                        "static const GPair* gd_gic[1 << 16];   /* shared cache of resolved targets: polymorphic sites skip the search */",
                        "static __attribute__((noinline)) void gd_icall_miss(CPU* c, uint64_t t, const GPair** ic, const GPair** e) {"
                        " const GPair* p = 0; %s %s if (!p) p = gd_native_pair(t); if (p) __atomic_store_n(e, p, __ATOMIC_RELAXED);"
                        " if (p) { __atomic_store_n(ic, p, __ATOMIC_RELAXED); p->f(c); return; } dispatch(c, t); }" % (find, imps),
                        ("void gd_icall_slow(CPU* c, uint64_t t, const GPair** ic) {"
                         " const GPair** e = &gd_gic[(uint32_t)((t >> 2) ^ (t >> 18)) & 0xffff];"
                         " const GPair* p = __atomic_load_n(e, __ATOMIC_RELAXED);"
                         " if (__builtin_expect(p && p->a == t, 1)) { __atomic_store_n(ic, p, __ATOMIC_RELAXED); p->f(c); return; }"
                         " gd_icall_miss(c, t, ic, e); }"), ""])

def cpu_typedefs() -> str:
    lines = [ln for ln in R.C_PRELUDE.splitlines() if ln.startswith(("typedef float gv4f", "typedef union {", "typedef struct { uint64_t X[31]"))]
    assert len(lines) == 3, "recompile.C_PRELUDE CPU typedefs changed shape"
    return "\n".join(lines)

def dl_search(images: list, k: int, first: bool, hidx: dict) -> list[int]:
    """dyld's dlsym search through image k's handle (Loader::hasExportedSymbol): the image, then its dependencies depth first in load-command order, each once, upward links skipped; first (RTLD_FIRST): re-exported ones only. A host library is -1 - hidx[install name]; the host's own dlsym searches its dependencies."""
    order, seen, stack = [], set(), [("guest", k)]
    while stack:
        d = stack.pop()
        if d in seen: continue
        seen.add(d)
        order.append(d[1] if d[0] == "guest" else -1 - hidx[d[1]])
        if d[0] == "host": continue
        img = images[d[1]]
        stack += reversed([r for r, (_n, kind) in zip(img["resolved"], img["deps"]) if r[0] in ("guest", "host") and kind != "upward" and (kind == "reexport" or not first)])
    return order

def dl_rows(images: list) -> tuple[list[tuple], list[str]]:
    """Per guest image (install name or None, LC_RPATHs as written, dlsym search list, RTLD_FIRST search list, guest dependencies in order with an upward link as ~index); and the host libraries those lists name, as paths the host can dlopen."""
    hosts = list(dict.fromkeys(d[1] for img in images for d in img["resolved"] if d[0] == "host"))
    hidx = {n: i for i, n in enumerate(hosts)}
    rows = [(img["id"], img["rpaths"], dl_search(images, k, False, hidx), dl_search(images, k, True, hidx),
             [d[1] if kind != "upward" else ~d[1] for d, (_n, kind) in zip(img["resolved"], img["deps"]) if d[0] == "guest"])
            for k, img in enumerate(images)]
    return rows, [images[0]["host_files"].get(n, n) for n in hosts]

def claim_stubs(images: list, host_binds: list) -> list[int]:
    """Absolute guest targets of direct BLs that claim a returned Objective-C object."""
    slots = {a for a, (_, name), add, _ in host_binds if not add and name == "_objc_claimAutoreleasedReturnValue"}
    if not slots: return []
    return [(stub + img["slide"]) & MASK64 for img in images
            if any(img["load"] <= a < img["load"] + img["vm_size"] for a in slots)
            for stub, got in stub_gots(img).items() if ((got + img["slide"]) & MASK64) in slots]

def gen_hpp(dl: list, dlhost: list, fparams: list, vecs: list | None = None, claims: list[int] | None = None) -> str:
    """gdyld_gen.hpp: GD_DLI and GD_DLHOST (guest dlopen, dlsym, initializers on dlopen), GD_FPARAM (typed ^? and @? method parameters) and GD_VECREC (methods with a record holding a SIMD vector, sorted by selector), included by gbridge.hpp."""
    if len(dl) > 250: raise ValueError("more than 250 guest images: gbridge's dlopen handle page holds 250")
    types = sorted({r[4] for r in fparams})
    out = ["/* generated by gdyld.py: guest dlopen images, typed function-pointer parameters of ObjC methods */", "#define GD_HAVE_GEN 1"]
    out.append("#define GD_CLAIM_STUBS {%s}" % ", ".join(["0x%xULL" % a for a in claims or []] + ["0"]))
    out += ["static const int gd_dl%s_%d[] = {%s};" % (t, k, ", ".join(str(d) for d in row[j] + [0])) for k, row in enumerate(dl)
            for t, j in (("s", 2), ("f", 3), ("i", 4))]                # each list ends in a 0 that is not counted (no empty array)
    out.append("static const DlImg GD_DLI[] = {\n%s\n};\nstatic const int GD_NDLI = %d;" % (",\n".join(
        "  {%s, %s, gd_dls_%d, %d, gd_dlf_%d, %d, gd_dli_%d, %d}" % (json.dumps(i) if i else "nullptr", json.dumps("\n".join(r)), k, len(s), k, len(f), k, len(d))
        for k, (i, r, s, f, d) in enumerate(dl)), len(dl)))
    out.append("static const char* const GD_DLHOST[] = {%s};\nstatic const int GD_NDLHOST = %d;" % (", ".join([json.dumps(h) for h in dlhost] + ["nullptr"]), len(dlhost)))
    out += ["static const char* gd_fpe_%d() { return gd_benc<%s>::get(); }" % (i, t) if "(^)" in t else
            "static uint64_t gd_fpm_%d(uint64_t g) { return (uint64_t)(uintptr_t)gd::to_host_fn<%s>(g); }" % (i, t) for i, t in enumerate(types)]
    out.append("static const FParam GD_FPARAM[] = {\n%s\n};\nstatic const int GD_NFPARAM = %d;" % (",\n".join(
        ["  {%s, %s, %d, %d, %s}" % (json.dumps(c), json.dumps(s), cm, a, "nullptr, gd_fpe_%d" % types.index(t) if "(^)" in t else "gd_fpm_%d, nullptr" % types.index(t))
         for c, s, cm, a, t in fparams] + ["  {nullptr, nullptr, 0, 0, nullptr, nullptr}"]), len(fparams)))
    out.append("static const VecRec GD_VECREC[] = {\n%s\n};\nstatic const int GD_NVECREC = %d;" % (",\n".join(
        ["  {%s, %s}" % (json.dumps(s), json.dumps(e)) for s, e in vecs or []] + ["  {nullptr, nullptr}"]), len(vecs or [])))
    return "\n".join(out) + "\n"

def fn_ref(name: str, k: int, protos: dict | None) -> tuple[str, str]:
    """(pointer expression, alias declaration) naming C function `name`: &::name, or cast to its C type in a V8 build."""
    if protos is None or name not in protos: return "&::" + name, ""
    return "static_cast<gdt_%d*>(&::%s)" % (k, name), "using gdt_%d = %s;" % (k, TRAIL_ATTR_RE.sub("", protos[name]))   # nothrow: not valid in an alias

def import_keys(host_binds: list) -> dict[tuple, tuple]:
    """(install name, symbol) of every host bind -> its import key: (install name, symbol) only for a symbol that two or more host libraries are asked for (each resolved in its own library), else ('', symbol), one shared import."""
    libs: dict[str, set[str]] = {}
    for _a, (lib, n), _ad, _w in host_binds: libs.setdefault(n, set()).update([lib] if lib else [])
    return {(lib, n): (lib, n) if lib and len(libs[n]) > 1 else ("", n) for _a, (lib, n), _ad, _w in host_binds}

def v8_libs(host_files: dict) -> list[str]:
    """Install names of the host V8 libraries (libv8, libv8_libbase, libv8_libplatform) among the host images."""
    return sorted(n for n in host_files if V8_LIB_RE.search(n))

def v8_generate(gen: str, guests: list[str], host_dir: str) -> tuple[dict, list[str]]:
    """Per-build V8 tables in gen/ for the guest images that import libv8*: typed wrappers (v8_bridges.inc), the entry catalog and marshalling (v8_marshal.inc: Fix/After, GD_VTABS, GD_NSLOTS). Returns (mangled import -> wrapper index, generator report lines). Raises LookupError for an import the pinned headers cannot bind."""
    if not os.path.isdir(V8DIR): raise LookupError("guest images import libv8*, and this tree has no V8 bridge generators (%s)" % V8DIR)
    os.makedirs(gen, exist_ok=True)
    env = dict(os.environ, GDYLD_V8_HOST_DIR=host_dir)
    log = []
    for script, args in (("gen_v8_bridges.py", [gen] + guests), ("catalog_v8_entries.py", [gen] + guests), ("gen_v8_marshal.py", [gen])):
        r = subprocess.run([sys.executable, os.path.join(V8DIR, script)] + args, capture_output=True, text=True, env=env)
        open(os.path.join(gen, script + ".log"), "w").write(r.stdout + r.stderr)
        if r.returncode: raise RuntimeError("%s failed: %s" % (script, (r.stdout + r.stderr)[-2000:]))
        log += [ln for ln in r.stdout.splitlines() if ln.startswith(("records:", "pass 2", "nm -u", "guest sub-vtables", "native vtable", "wrote"))]
    imp = json.load(open(os.path.join(gen, "v8_imports.json")))
    if imp["unbound_with_fork_headers"]: raise LookupError("V8 imports the pinned headers do not declare: %s" % imp["unbound_with_fork_headers"])
    return {r["mangled"]: k for k, r in enumerate(imp["records"])}, log

def ui_import(lib: str, name: str) -> bool:
    """True for a host import that reaches the window server, AppKit UI or the GPU (gbridge sp_ui_stop: a loud stop, never called)."""
    return bool(UI_LIB_RE.search(lib or "") or UI_SYM_RE.match(name))

def device_entries(host_binds: list, keys: dict, no_gpu: bool) -> dict[tuple, tuple[str, str, str]]:
    """Import key -> bridge entry for Metal's two device queries: no device (gbridge sp_no_gpu_*), or the real ones with gmetal.hpp's shader support (sp_metal_*)."""
    table, kind = (NO_GPU, "no-gpu") if no_gpu else (METAL, "metal")
    return {keys[n]: ("GD_S(%s, %s)" % (table[n[1]], json.dumps(n[1])), kind, "")
            for _a, n, _ad, _w in host_binds if n[1] in table and "/Metal.framework/" in (n[0] or "")}

def bridge_entry(key: tuple, declared: set, k: int, lib_path: str, weak: bool, v8idx: dict | None = None,
                 protos: dict | None = None, noesc: dict | None = None, ui: bool = False, fns: frozenset = frozenset()) -> tuple[str, str, str]:
    """(C++ table entry, class, declaration) for host import k = (install name, symbol). A $-suffixed variant is called by its exact symbol through an asm label (the link fails if the x86-64 host lacks it); Apple-arm64 long double math is the double math, with no host function of the guest's type; a per-library symbol is looked up in lib_path at start; a weakly bound one is redeclared weak_import (its absence reads as NULL). protos (V8 builds): C functions are named through their C type (fn_ref)."""
    lib, name = key
    lit = json.dumps(name)
    base0 = name[1:] if name.startswith("_") else ""
    if ui and base0 in fns: return "GD_S(sp_ui_stop, %s)" % lit, "ui-guard", ""          # a header function: never called
    if ui and base0 not in declared: return "GD_UIU(%s)" % lit, "ui-guard", ""            # resolved at start: data as data, code stops
    if name in UI_RECV and base0 in declared:
        return ("GD_S(gd_uia_%d, %s)" % (k, lit), "prototype+ui-check",
                "static void gd_uia_%d(CPU* c, int k) { go::ui_check(c->X[0], ENT[k].name); Gen<&::%s>::call(c, k); }" % (k, base0))
    if name in SPECIAL: return "GD_S(%s, %s)" % (SPECIAL[name], lit), "special", ""
    if not lib and base0 in declared and base0 in fns and re.match(r"_rl_|_readline$", name):   # libedit: the guest's hook variables (gbridge RlSwap)
        return ("GD_RL(gd_rl_%d, %s, %s)" % (k, base0, lit), "prototype",
                "static void gd_rl_%d(CPU* c, int k) { RlSwap s; Gen<&::%s>::call(c, k); }" % (k, base0))
    if not lib and name == "__FE_DFL_ENV": return "GD_E(gd_default_env, %s)" % lit, "arm-fenv", ""
    if not lib and name == "__FE_DFL_DISABLE_DENORMS_ENV": return "GD_E(gd_flush_env, %s)" % lit, "arm-fenv", ""
    if not lib and name in DARWIN_ROUTE and base0 in declared:
        return "GD_ER(%s, %s, %s)" % (DARWIN_ROUTE[name], base0, lit), "prototype", ""
    if lib and name in PTHREAD_STACK_ROUTE and base0 in declared:
        return "GD_QR(%s, %s, %s, %s)" % (PTHREAD_STACK_ROUTE[name], base0, lit, json.dumps(lib_path)), "per-library", ""
    if name in HEAP_ROUTE and not lib: return "GD_ER(%s, %s, %s)" % (HEAP_ROUTE[name], base0, lit), "prototype", ""
    if name in ABI_ROUTE and not lib and base0 in declared:
        return "GD_ERP(&gd_abi_%d::fn, %s, %s)" % (k, base0, lit), "prototype", "using gd_abi_%d = %s;" % (k, ABI_ROUTE[name])
    sw = gswift.bridge_entry(name, lib, lib_path, weak, name[1:] in declared)   # Swift import or undeclared C: IR-typed bridge, Swift data
    if sw: return sw
    if name in TRAPS: return "GD_S(sp_trap, %s)" % lit, "trap", ""
    if v8idx and name in V8_STACK_ARGS and name in v8idx:             # V8 compares the address with its own (host) stack
        x = V8_STACK_ARGS[name]
        return ("GD_S(gd_v8s_%d, %s)" % (k, lit), "v8",
                "static void gd_v8s_%d(CPU* c, int k) { c->X[%d] = stack_to_host(c->X[%d]); Gen<v8b::b_%d>::call(c, k); }" % (k, x, x, v8idx[name]))
    if v8idx and name in v8idx: return "GD_V8(%d, %s)" % (v8idx[name], lit), "v8", ""
    base, _, suffix = (name[1:] if name.startswith("_") else "").partition("$")
    if noesc and base in noesc and not lib and not suffix:            # called through its type without the noescape attribute
        return "GD_EH(gdt_%d, %s, %s)" % (k, base, lit), "prototype", "using gdt_%d = %s;" % (k, noesc[base])
    wk = " __attribute__((weak_import))" if weak else ""
    ref, alias = fn_ref(base, k, protos)
    ctype = "gdt_%d" % k if alias else "decltype(::%s)" % base
    if lib and base in declared and not suffix:
        if alias: return "GD_QT(gdt_%d, %s, %s)" % (k, lit, json.dumps(lib_path)), "per-library", alias
        return "GD_Q(%s, %s, %s)" % (base, lit, json.dumps(lib_path)), "per-library", ""
    if lib: return "GD_U(%s)" % lit, "dynamic", ""
    if base and not suffix and (base in LDBL_ALIAS or base in LDBL_MATH):
        dbl = LDBL_ALIAS.get(base, base[:-1])
        dref, dalias = fn_ref(dbl, k, protos)
        if dbl in declared: return ("GD_LP(%s, %s)" % (dref, lit) if dalias else "GD_L(%s, %s)" % (dbl, lit)), "long-double-as-double", dalias
    if base and base in declared and suffix:
        return ("GD_E(gd_sym_%d, %s)" % (k, lit), "suffixed",
                alias + 'extern "C" %s gd_sym_%d __asm(%s)%s;' % (ctype, k, json.dumps(name), wk))
    if base and base in declared:
        link = 'extern "C"' if not fns or base in fns else "extern"   # data: inherit the header's linkage (Metal's constants are C++)
        decl = alias + ('%s %s %s%s;' % (link, ctype, base, wk) if weak else "")
        return ("GD_EP(%s, %s)" % (ref, lit) if alias else "GD_E(%s, %s)" % (base, lit)), "prototype", decl
    return "GD_U(%s)" % lit, "dynamic", ""

DLSTR_RE = re.compile(rb"(?<![A-Za-z0-9_$.])([A-Za-z][A-Za-z0-9_]{3,})\x00")   # an identifier ending in NUL, not inside a longer symbol

def dl_named(images: list, fns: set) -> list[str]:
    """C functions a guest may look up with dlsym: the declared ones whose names appear in its images as NUL-terminated strings."""
    seen = set()
    for img in images: seen |= {m.group(1).decode() for m in DLSTR_RE.finditer(open(img["path"], "rb").read())}
    return sorted(seen & fns)

def dltyped_hpp(names: list[str]) -> str:
    """GD_DLTYPED rows, sorted by name: each function's typed caller for a dlsym result (gbridge host_sym)."""
    rows = []
    for n in names:
        route = DARWIN_ROUTE.get("_" + n)
        if route:
            call = f"[](CPU*c,void*p){{if(p!=(void*)&::{n}) gd_die(\"unexpected ABI symbol\",(uintptr_t)p); Gen<&::{route}>::call(c,0);}}"
        else: call = f"&gd::Inv<decltype(&::{n})>::call_rt"
        rows.append(f"  {{{json.dumps(n)}, {call}}}")
    rows.append("  {nullptr, nullptr}")
    return "extern const DlTyped GD_DLTYPED[] = {\n%s\n};\nextern const int GD_NDLTYPED = %d;\n" % (",\n".join(rows), len(names))

def bridge_hpp(keys: list, declared: set, lib_paths: dict, weak: set, v8idx: dict | None = None,
               protos: dict | None = None, noesc: dict | None = None, ui: frozenset = frozenset(), fns: frozenset = frozenset(),
               ext: dict | None = None) -> tuple[str, dict]:
    """bridge.hpp text and class -> import names; ui: import keys behind the window-server / UI / GPU guard; fns: C functions the headers declare; ext: import key -> bridge entry from a host-library extension (EXTENSIONS)."""
    ents = [(ext or {}).get(n) or bridge_entry(n, declared, k, lib_paths.get(n[0], n[0]), n in weak, v8idx, protos, noesc, n in ui, fns)
            for k, n in enumerate(keys)]
    classes: dict[str, list[str]] = {}
    for n, (_e, cls, _d) in zip(keys, ents): classes.setdefault(cls, []).append(n[1])
    body = ",\n".join("  " + e for e, _c, _d in ents + [("GD_U(\"<sentinel>\")", "", "")])
    return ("/* generated by gdyld.py: one entry per host import, slot k at GD_IMPORT_BASE + k*GD_IMP_SLOT */\n"
            + "".join(d + "\n" for _e, _c, d in ents if d)
            + "extern const Ent ENT[] = {\n%s\n};\nextern const int NIMP = %d;\n" % (body, len(keys))), classes

def link_errors(err: str) -> str:
    """Host-link failures that are guest/host incompatibilities, as one message ('' when the error is something else)."""
    asserts = sorted(set(re.findall(r"static assertion failed[^\n]*?': (GDYLD_LINK_ERROR:[^\n]*)", err)))
    where = sorted(set(re.findall(r"in instantiation of template class 'Gen<&(\w+)>'", err)))
    undef = sorted(set(re.findall(r'"(_[^"]+)", referenced from', err)))
    return "; ".join(asserts + (["in host bridges %s" % where] if asserts else [])
                     + (["the x86-64 host has no symbol %s (exact variant requested by the guest)" % undef] if undef else []))

def unwind_sections(img: dict) -> tuple[int, int, int, int]:
    """Guest (__eh_frame address, size, __unwind_info address, size); 0, 0 when absent."""
    out = []
    for name in ("__eh_frame", "__unwind_info"):
        s = section(img, "__TEXT", name)
        out += [(s[0] + img["slide"]) & MASK64, s[1]] if s else [0, 0]
    return tuple(out)

def layout_hpp(images: list, files: list, host_binds: list, names: list, inits: list, tlvs: list, v8: bool = False,
               order: tuple = ((), ()), oc: list | None = None, vmeth: list | None = None) -> str:
    """order: (image init order, image of each initializer); oc: objc_info(); vmeth: objc_variadics() rows."""
    idx = {n: k for k, n in enumerate(names)}
    out = ["/* generated by gdyld.py: guest images, host binds, initializers, TLV, entry point */"]
    out += ['extern "C" gfn m%d_lookup(uint64_t);' % k for k in range(len(images))]
    out.append("extern const Img IMG[] = {\n%s\n};\nextern const int NIMG = %d;" % (",\n".join(
        "  {0x%xULL, 0x%xULL, 0x%xULL, %s, m%d_lookup, %s, 0x%xULL, 0x%xULL, 0x%xULL, 0x%xULL, {%s}}" % (
            img["load"], img["vm_size"], img["slide"], json.dumps(f), k, json.dumps(img["path"]), *unwind_sections(img),
            ",".join(map(str, img["image_digest"])))
        for k, (img, f) in enumerate(zip(images, files))), len(images)))
    out.append("extern const HBind HB[] = {\n%s\n};\nextern const int NHB = %d;" % (",\n".join(
        ["  {0x%xULL, %d, %dLL, %d}" % (a, idx[n], add, weak) for a, n, add, weak in host_binds] + ["  {0, 0, 0, 0}"]), len(host_binds)))
    out.append("extern const uint64_t INITS[] = {%s};\nextern const int NINIT = %d;" % (", ".join(["0x%xULL" % a for a in inits] + ["0"]), len(inits)))
    out.append("extern const TlvImg TLVI[] = {%s};\nextern const int NTLV = %d;" % (", ".join(
        ["{0x%xULL, %d, %d, %d}" % (t[0], t[1], t[2], t[4]) for t in tlvs] + ["{0, 0, 0, 16}"]), len(tlvs)))
    exports = [(k, n[1:], e[1] if e[0] == "absolute" else img["load"] + e[1]) for k, img in enumerate(images)
               for n, e in sorted(img["exports"].items()) if e[0] in ("regular", "absolute") and n.startswith("_")]
    out.append("extern const GExp GEXP[] = {\n%s\n};\nextern const int NGEXP = %d;" % (",\n".join(
        ["  {%d, %s, 0x%xULL}" % (k, json.dumps(n), a) for k, n, a in exports] + ["  {0, nullptr, 0}"]), len(exports)))
    descs = [(d, t) for t, tv in enumerate(tlvs) for d in tv[3]]
    out.append("extern const uint64_t TLVD[] = {%s};\nextern const int TLVD_IMG[] = {%s};\nextern const int NTLVD = %d;" % (
        ", ".join(["0x%xULL" % d for d, _ in descs] + ["0"]), ", ".join(["%d" % t for _, t in descs] + ["0"]), len(descs)))
    out.append("extern const uint64_t GD_MAIN_ADDR = 0x%xULL;" % (images[0]["load"] + images[0]["main_off"]))
    out.append("extern const int ORDER[] = {%s};\nextern const int NORDER = %d;\nextern const int INIT_IMG[] = {%s};" % (
        ", ".join(["%d" % i for i in order[0]] + ["0"]), len(order[0]), ", ".join(["%d" % i for i in order[1]] + ["0"])))
    out.append("extern const uint64_t OCI[] = {%s};" % ", ".join("0x%xULL, %d" % p for row in (oc or objc_info(images)) for p in row))
    out.append("extern const VMeth GD_VMETH[] = {\n%s\n};\nextern const int GD_NVMETH = %d;" % (",\n".join(   # gobjc.hpp vmeth()
        ["  {%s, %s, %d, %d, %d, %d}" % (json.dumps(c), json.dumps(sl), cm, k, f, v) for c, sl, cm, k, f, v in vmeth or []]
        + ["  {nullptr, nullptr, 0, 0, 0, 0}"]), len(vmeth or [])))
    if not v8:                                                       # a V8 build gets them from gen/v8_marshal.inc
        out.append("extern const VTab GD_VTABS[] = {{nullptr, 0, 0, 0, 0, nullptr}};\nextern const int GD_NVTAB = 0;\n"
                   "extern const NSlot GD_NSLOTS[] = {{nullptr, nullptr, 0, 0, 0, nullptr, nullptr, nullptr}};\nextern const int GD_NNSLOT = 0;")
    return "\n".join(out) + "\n"

def host_cpp(headers: list, v8: bool = False, ui_guard: bool = True, ext_headers: list | None = None) -> str:
    """host.cpp: constants, SDK headers, C headers of extra host libraries (absolute paths) with C linkage, runtime; a V8 build adds the pinned V8 headers first and the generated wrappers + marshalling before the bridge table; each host-library extension's generated header (ext_headers) follows them; ui_guard False defines GD_NO_UI_GUARD (windowed/GPU test runs)."""
    return "\n".join(["/* generated by gdyld.py: host side of the translated program */"]
                     + ["#define %s %s" % kv for kv in RT_CONSTS.items()]
                     + ([] if ui_guard else ["#define GD_NO_UI_GUARD 1"])
                     + (["#include <%s>" % h for h in V8_HEADERS] if v8 else [])
                     + include_lines(headers)
                     + [EXTRA_DECLS, cpu_typedefs(), '#include "gbridge.hpp"', '#include "gdarwin.hpp"']
                     + (['#include "v8_bridges.inc"', '#include "v8_marshal.inc"'] if v8 else [])
                     + ['#include "%s"' % h for h in ext_headers or []]
                     + ['#include "bridge.hpp"', '#include "layout.hpp"', ""])

###############
# build
###############
def run(cmd: list) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True)

def peak_rss_mb() -> int:
    """This process's peak RSS so far, MB (macOS ru_maxrss is bytes)."""
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 2 ** 20)

def run_timed(cmd: list) -> Any:
    """run() under /usr/bin/time -l; the job's peak RSS (bytes) and wall seconds land in .rss / .secs, not in stderr."""
    r = run(["/usr/bin/time", "-l"] + cmd)
    lines = r.stderr.splitlines()
    cut = next((i for i, ln in enumerate(lines) if TIME_REAL_RE.match(ln)), len(lines))
    tail = "\n".join(lines[cut:])
    rss, real = re.search(r"(\d+)\s+maximum resident set size", tail), TIME_REAL_RE.match(lines[cut]) if cut < len(lines) else None
    out: Any = subprocess.CompletedProcess(cmd, r.returncode, r.stdout, "\n".join(lines[:cut]))
    out.rss, out.secs = int(rss.group(1)) if rss else 0, float(real.group(1)) if real else 0.0
    return out

@functools.lru_cache(maxsize=None)
def compiler_id(cc: str) -> str:
    """cc's --version text and the default SDK's build version: an Xcode, Command Line Tools or SDK update changes it."""
    return run([cc, "--version"]).stdout + run(["/usr/bin/xcrun", "--show-sdk-build-version"]).stdout

def cached_compile(cmd: list) -> Any:
    """Compile one C chunk through the content-addressed object cache (key: compiler_id + flags + source text)."""
    src, obj = cmd[-3], cmd[-1]
    flags = cmd[:-4]
    # Only the generated per-image header carries its own content fingerprint.
    if (flags[-5] == "-include" and re.fullmatch(r"gd_flags_\d+\.h", os.path.basename(flags[-4]))
            and re.fullmatch(r"-DGDF_H=[0-9a-f]{16}", flags[-3])):
        flags[-4] = os.path.basename(flags[-4])
    key = hashlib.sha256(("\0".join([compiler_id(cmd[0]), *flags, open(src).read()])).encode()).hexdigest()
    hit = os.path.join(OBJ_CACHE, key + ".o")
    if os.path.isfile(hit):
        shutil.copyfile(hit, obj); r: Any = subprocess.CompletedProcess(cmd, 0, "", ""); r.rss, r.secs = 0, 0.0; return r
    r = run_timed(cmd)
    if r.returncode == 0:
        os.makedirs(OBJ_CACHE, exist_ok=True); shutil.copyfile(obj, hit + ".tmp%d" % os.getpid()); os.replace(hit + ".tmp%d" % os.getpid(), hit)
    return r

def v8_host_flags(sdk: str, gen: str) -> list[str]:
    """host.cpp of a V8 build: host libc++ headers, the pinned fork headers in config 3, private members reachable."""
    return ["-isystem", os.path.join(sdk, "usr", "include", "c++", "v1"), "-fno-access-control", "-fno-rtti",
            "-I", os.path.join(V8DIR, "fork", "include"), "-I", gen] + V8_DEFINES

def c_compile_cmd(u: str, extra: list | None = None) -> list[str]:
    """clang command for one image chunk (C, or C++ for a .cc chunk; unwind tables so host exceptions cross it) -> u.o."""
    lang = [CLANGXX, "-arch", "x86_64", "-x", "c++", "-std=c++17"] if u.endswith(".cc") else [CLANG, "-arch", "x86_64"]
    return lang + CHUNK_CFLAGS + PGO_FLAGS + ["-flto=thin"] * LTO + (extra or []) + ["-w", "-funwind-tables", "-c", u, "-o", u + ".o"]

def host_command(out_dir: str, u: str, host_flags: list | None) -> list[str]:
    """Use the production compiler and ABI flags for both preflight and full translation."""
    return [CLANGXX, "-arch", "x86_64", "-std=c++17", "-nostdinc++", "-O1", "-Wall", "-Wextra",
            "-Wno-unused-parameter", "-Wno-unused-function", "-Wno-unneeded-internal-declaration",
            "-I", HERE, "-I", out_dir] + SAN_HOST_FLAGS + (host_flags or []) + ["-x", HOST_LANG, "-c", u, "-o", u + ".o"]

def compile_all(out_dir: str, units: list, link_flags: list, exe: str, host_flags: list | None = None,
                unit_flags: dict | None = None) -> tuple[str, list]:
    """Compile image chunks (C or C++, cached, unwind tables so host exceptions cross them; unit_flags: extra flags per unit) and host.cpp (C++; no libc++ headers unless host_flags bring them) with at most BUILD_JOBS jobs; link. Returns ('' or the error, [(unit, secs, peak RSS)])."""
    cmds = [c_compile_cmd(u, (unit_flags or {}).get(u)) if u.endswith((".c", ".cc")) else
            [CLANGXX, "-arch", "x86_64", "-std=c++17", "-O2", "-w", "-funwind-tables", "-c", u, "-o", u + ".o"] if u.endswith("_eh.cpp") else
            host_command(out_dir, u, host_flags) for u in units]
    with concurrent.futures.ThreadPoolExecutor(BUILD_JOBS) as pool:
        compiled = pool.map(lambda c: cached_compile(c) if c[-3].endswith((".c", ".cc", "_eh.cpp")) else run_timed(c), cmds)
        results = list(track("Compiling units", compiled, len(cmds)))
    stats = [(os.path.basename(c[-3]), r.secs, r.rss) for c, r in zip(cmds, results)]
    bad = [r for r in results if r.returncode]
    if bad: return "compiler exited %d: %s" % (bad[0].returncode, bad[0].stderr), stats
    lk = [CLANGXX, "-arch", "x86_64"] + SAN_HOST_FLAGS + [u + ".o" for u in units] + link_flags + ["-Wl,-stack_size," + HOST_MAIN_STACK, "-o", exe]
    host = next((c for c in cmds if c[-3].endswith("host.cpp")), [])
    err, link_stats = link_objects(out_dir, host, lk)
    return err, stats + link_stats

def run_link(cmd: list[str], out_dir: str) -> Any:
    """Run a link with its arguments in a response file: thousands of object paths can exceed the system's argument limit."""
    args = Path(out_dir) / "link_args.txt"
    args.write_text("\n".join('"%s"' % a.replace("\\", "\\\\").replace('"', '\\"') for a in cmd[1:]) + "\n")
    return run_timed([cmd[0], "@" + str(args)])

def link_objects(out_dir: str, host: list[str], lk: list[str]) -> tuple[str, list]:
    """Retry an out-of-range Intel link with separately loaded code, retaining ordinary link diagnostics."""
    mode = os.environ.get("GDYLD_LINK_MODE", "auto")
    if mode not in ("auto", "single", "split"): raise ValueError("GDYLD_LINK_MODE must be auto, single or split")
    plan = Path(out_dir) / "host_link_cmds.json"
    compatibility.publish(plan, {"host": host, "link": lk})
    stats = []
    if mode != "split":
        stage("Linking Intel executable")
        r = run_link(lk, out_dir)
        stats.append(("link", r.secs, r.rss))
        if not r.returncode: return "", stats
        if mode == "single" or not re.search(r"(?:RIP-relative reference|branch|signed 32-bit displacement) out of range", r.stderr, re.I):
            return "linker exited %d: %s" % (r.returncode, r.stderr), stats
        stats[-1] = ("link-before-split", r.secs, r.rss)
    commands, final = native_link.split_commands(lk, lk[3:-2], Path(out_dir), SAN_HOST_FLAGS)
    stage(f"Linking {len(commands)-1} Intel code libraries and host")
    for cmd in [*commands, final]:
        r = run_link(cmd, out_dir)
        label = "link" if cmd is final else os.path.basename(cmd[-1])
        stats.append((label, r.secs, r.rss))
        if r.returncode: return f"split link failed at {label} (exit {r.returncode}): {r.stderr}", stats
    compatibility.publish(plan, {"host": host, "link": final, "original_link": lk, "libraries": len(commands)-1})
    return "", stats

BUILD_NAME = re.compile(r"(?:translated|gen|link_args\.txt|compatibility\.json|host_link_cmds\.json|compile_stats\.json|RecaskCode\d+\.dylib|(?:host\.cpp|gd_disp\.c|gd_loader\.c)(?:\.o)?|"
                        r"(?:bridge|layout|gdyld_gen|swift_gen)\.hpp|gd_flags_\d+\.h|image\d+(?:\.bin|_[\w]+\.c(?:c|pp)?(?:\.o)?))", re.I)

def check_outputs(out_dir: str) -> None:
    """Reject existing links at generated paths before opening anything for writing."""
    with os.scandir(out_dir) as entries:
        for entry in entries:
            if not BUILD_NAME.fullmatch(entry.name): continue
            if entry.is_symlink() or (entry.is_file() and entry.stat().st_nlink > 1):
                raise ValueError("linked build artifact: " + entry.path)

def link_host_file(out_dir: str, rel: str, target: str) -> None:
    """Create a dependency link under a real directory without replacing existing entries."""
    parts = rel.split("/")
    if any(p in ("", ".", "..") for p in parts) or BUILD_NAME.fullmatch(parts[0]):
        raise ValueError("unsafe host dependency path: " + rel)
    parent = out_dir
    for part in parts[:-1]:
        parent = os.path.join(parent, part)
        if os.path.islink(parent): raise ValueError("symlink in host dependency path: " + rel)
        os.makedirs(parent, exist_ok=True)
    dest = os.path.join(parent, parts[-1])
    if os.path.islink(dest) and os.readlink(dest) == target: return
    os.symlink(target, dest)

def translate(exe_path: str, out_dir: str, sdk: str, host_extra: dict | None = None, ui_guard: bool = True,
              extra_dylibs: list[str] | None = None, *, host_only: bool = False, require_supported: bool = False,
              no_gpu: bool = False) -> dict:
    """Load, link, lift and build one guest program (plus optional dlopen extra_dylibs) into a native x86-64 executable; no_gpu: the guard stays on and Metal's device queries find no device."""
    if no_gpu and not ui_guard: raise ValueError("no_gpu needs the UI guard on")
    host_extra = host_extra or {}
    os.makedirs(out_dir, exist_ok=True)
    check_outputs(out_dir)
    t0 = time.time()
    stage("Loading guest images")
    images = load_images(exe_path, frozenset(host_extra), extra_dylibs)
    if images[0]["main_off"] is None: raise ValueError("%s has no LC_MAIN" % exe_path)
    host_files = images[0]["host_files"]
    v8 = v8_libs(host_files)
    flats, host_binds, report = link(images)
    stage(f"Checking SDK headers and imports for {len(images)} images")
    # Even a slot used by an import stub may also be read as a function pointer.
    if any(n in SETJMP for _, (_, n), _, _ in host_binds):
        for img in images: img["indirect_setjmp"] = True
    report += ["host image %s -> %s (x86_64 slice)" % (n, p) for n, p in sorted(host_files.items())]
    gen = os.path.join(out_dir, "gen")
    v8guests = [img["path"] for img in images if any(d[0] == "host" and d[1] in v8 for d in img["resolved"])]
    v8idx, v8log = v8_generate(gen, v8guests, os.path.dirname(host_files[v8[0]])) if v8 else ({}, [])
    report += ["v8: " + ln for ln in v8log]
    files = []
    for k, flat in enumerate(flats):
        images[k]["image_digest"] = hashlib.sha256(flat).digest()
        files.append(os.path.join(out_dir, "image%d.bin" % k))
        open(files[-1], "wb").write(flat)
    keys = import_keys(host_binds)
    ui = frozenset(keys[n] for _a, n, _ad, _w in host_binds if ui_guard and ui_import(*n))   # by install name: before keys drop it
    exts = [(e, ks) for e, ks in ((e, frozenset(keys[n] for _a, n, _ad, _w in host_binds if e.LIB_RE.search(n[0] or "")))
                                  for e in EXTENSIONS) if ks]       # (extension, the import keys it bridges)
    report.append("UI guard: %s" % ("on (headless)" if ui_guard else "OFF (runner option: window and GPU allowed)"))
    gpu_ents = device_entries(host_binds, keys, no_gpu) if no_gpu or not ui_guard else {}
    if no_gpu: report.append("no GPU: Metal device queries answered with no device: %s" % (", ".join(sorted(n for _l, n in gpu_ents)) or "none imported"))
    host_binds = [(a, keys[n], ad, w) for a, n, ad, w in host_binds]
    names = sorted(set(keys.values()))
    weak = {n for _a, n, _ad, w in host_binds if w}
    extra = {**{n: (None, p) for n, p in host_files.items()}, **host_extra}
    libs = host_libs(images)
    umbrellas, link_flags = framework_headers(sdk, libs, extra)
    # Host-only declarations can conflict with the SDK's original types in the Objective-C scan.
    vecs = objc_vecrecs(sdk, umbrellas) if LIBOBJC in libs else []
    hdrs = umbrellas + simd_math_header(sdk, {n[1][1:] for n in names})
    declared, usable = declared_names(sdk, hdrs)
    wanted = {n[1][1:].partition("$")[0] for n in names if n[1].startswith("_")}
    wanted = (wanted | {n[:-1] for n in wanted & LDBL_MATH}) - declared
    lapack = ["-DACCELERATE_NEW_LAPACK"] if any("$NEWLAPACK" in n[1] for n in names) else []
    cview = c_view_header(sdk, [h for h in hdrs if h not in usable and not os.path.isabs(h)] + C_HEADERS, wanted, lapack + ["-D_XOPEN_SOURCE_EXTENDED"]) if wanted else []
    if cview: hdrs += cview; declared, usable = declared_names(sdk, hdrs)
    allp, gone = header_facts(sdk, BASE_HEADERS + [h for h in usable if h not in BASE_HEADERS])
    declared = declared - {n[1][1:] for n in names if n[1][1:] in gone}  # an import the SDK marks unavailable: resolved by name
    noesc = {n: TRAIL_ATTR_RE.sub("", t.replace(NOESCAPE + " ", "").replace(NOESCAPE, "")) for n, t in allp.items() if NOESCAPE in t}
    protos = allp if v8 else None
    report += gswift.augment(images, [n for _l, n in names], sdk)       # Swift signatures the corpus lacks, from the SDK interfaces
    ext_out = [e.prepare(names, ks, out_dir, sdk) for e, ks in exts]   # (key -> entry, host flags, report) per extension
    report += [ln for _e, _f, rep in ext_out for ln in rep]
    bridge, classes = bridge_hpp(names, declared, {lib: p for lib, (_h, p) in extra.items()}, weak, v8idx, protos, noesc, ui, frozenset(allp),
                                 {**{k: v for ents, _f, _r in ext_out for k, v in ents.items()}, **gpu_ents})
    imported = {key[1] for key in names}
    dlt = [] if v8 else [n for n in dl_named(images, set(allp) - gone) if n not in noesc and "_" + n not in imported]
    bridge += dltyped_hpp(dlt)
    report.append("dlsym: %d host functions typed by name (named in the guest and declared)" % len(dlt))
    link_flags += ["-Wl,-U," + n[1] for n in sorted(weak) if n[1] in classes.get("prototype", []) + classes.get("suffixed", [])]
    link_flags += HOST_LINK
    link_flags += ["-fprofile-instr-generate"] * (PGO == "generate") + ["-flto=thin", "-Wl,-cache_path_lto," + os.path.join(OBJ_CACHE, "lto")] * LTO
    link_flags += ["-Wl,-mllvm," + f for k, f in enumerate(CHUNK_CFLAGS[1:], 1) if CHUNK_CFLAGS[k - 1] == "-mllvm"] * LTO   # ThinLTO generates code at link time
    sw_flags, sw_report = gswift.prepare(images, names, out_dir, sdk, declared | {n[1:] for n in SPECIAL}, weak)   # swift_gen.hpp
    link_flags += sw_flags; report += sw_report
    order = init_order(images)
    all_init_imgs = order + [i for i in range(len(images)) if i not in set(order)]
    inits = [a for i in all_init_imgs for a in initializers(images[i], flats[i])]
    init_img = [i for i in all_init_imgs for _a in initializers(images[i], flats[i])]
    oc = objc_info(images)
    tlvs = [t for t in (tlv_info(img) for img in images) if t]
    units, unsupported, ninsn, nres, plans = [], [], 0, 0, []
    t_lift = time.time()
    lifts: list[dict] = []
    if not host_only:
        stage("Planning translation")
        lifts, lstats = lift_images(images, out_dir, [host_gots_of(img, host_binds) for img in images])
        report.append("lift: %.0f s, %s" % (time.time() - t_lift, lstats))
        manifest = Path(out_dir) / "compatibility.json"
        count = compatibility.record(manifest, images, lifts, lstats)
        if require_supported and count:
            raise ValueError(f"{count} unsupported instructions before compilation, see {manifest}")
        stage(f"Planning register transfers · {lstats.get('cache_hits', 0)} cached chunks")
    for img, li, (why, xd, xg, rets, keep, ocs, nol) in zip(images, lifts, abi_plan(images, lifts) if lifts else []):
        units += li["units"]; ninsn += li["instructions"]; nres += li["resumable"]
        plans.append((li["units"], flag_plan(li["flags"], li["flag_readers_taken"], li["flag_extra"], host=li["flag_host"]), (not why, rets, xd, xg, keep, ocs)))
        report.append("register contract %s: %s; machine-outlined bodies: %s" % (os.path.basename(img["path"]), "full sync at every call (%s)" % why if why else
                                                     "AAPCS64 (callee-saved registers stay in locals; calls store arguments, returns results; "
                                                     "full stores at calls into %d functions and %d import slots outside the contract, full returns "
                                                     "from %d)" % (len(xd), len(xg), len(rets)), nol))
        unsupported += [(os.path.basename(img["path"]), hex(u[0]), u[1]) for u in li["unsupported"]]
        report.append("lift %s: %d instructions, %d chunks, %d extra entry points, NZCV: %s, peak RSS %d MB" % (
            os.path.basename(img["path"]), li["instructions"], len(li["units"]), li["entries"],
            "unplaceable (stores everywhere: %s)" % plans[-1][1][3] if plans[-1][1][0] else "%d functions or entry points read it at entry, %d return it" % (
                len(plans[-1][1][1]), len(plans[-1][1][2])), peak_rss_mb()))
        if slow := undecoded(img, li["units"]):
            shown = ["%s%s" % (n, " (optnone)" if o else "") for n, o in slow]  # not `names`: the import list below
            report.append("WARNING: %s: %d function%s with an undecoded br run slower (every instruction a branch target, state in "
                          "memory): %s" % (os.path.basename(img["path"]), len(slow), "" if len(slow) == 1 else "s",
                                           ", ".join(shown[:8]) + (", ..." if len(shown) > 8 else "")))
    proto = frozenset(classes.get("prototype", []))
    leaf = frozenset(j for j, n in enumerate(names) if not n[0] and n[1] in LEAF_IMPORTS and n[1] in proto)
    slot = {n: j for j, n in enumerate(names)}
    direct = [{a - img["load"] + img["vm_base"]: (IMPORT_BASE + slot[n] * IMP_SLOT, n[1]) for a, n, ad, _w in host_binds
               if img["load"] <= a < img["load"] + img["vm_size"] and not ad and slot[n] in leaf and n[1] in LEAF_DIRECT} for img in images]
    everywhere, unit_flags = any(p[0] for _u, p, _a in plans), {}
    rounding = dynamic_rounding(images, imported | {"_" + n for n in dlt})
    if rounding: report.append("floating-point environment: dynamic rounding across all guest images")
    msg_slots = {MSG_SENDS[n[1]]: IMPORT_BASE + j * IMP_SLOT for j, n in enumerate(names) if n[1] in MSG_SENDS}   # the slots gbridge binds them to
    unwinder = any(n in img["exports"] for img in images for n in GUEST_UNWINDER)   # it reads saved registers off the guest stack
    for k, (us, (_e, readers, returners, _why), (abi, rets, xd, xg, keep, ocs)) in enumerate(plans):
        hdr = os.path.abspath(os.path.join(out_dir, "gd_flags_%d.h" % k))
        text = flags_header(everywhere, set() if everywhere else readers, set() if everywhere else returners, msg_slots, abi, rets, xd, xg,
                            cse=abi and not unwinder, keep=keep, norc=not any(li["entries"] for li in lifts), ocs=ocs)
        open(hdr, "w").write(text)
        shared = ["-include", hdr, "-DGDF_H=%s" % hashlib.sha256(text.encode()).hexdigest()[:16]]
        unit_flags.update({u: leaf_flags(u, direct[k]) + ["-frounding-math"] * rounding + shared for u in us if u.endswith((".c", ".cc"))})
    report.append("NZCV stores at calls and returns: %s" % ("everywhere" if everywhere else "only into flag-reading callees and out of flag-returning ones"))
    units.append(os.path.join(out_dir, "gd_disp.c"))
    open(units[-1], "w").write(dispatch_text(images, len(names), leaf))
    open(os.path.join(out_dir, "bridge.hpp"), "w").write(bridge)
    vmeth = objc_variadics(sdk, [h for h in umbrellas if not os.path.isabs(h)]) if LIBOBJC in libs else []
    open(os.path.join(out_dir, "layout.hpp"), "w").write(layout_hpp(images, files, host_binds, names, inits, tlvs, bool(v8),
                                                                    (order, init_img), oc, vmeth))
    host_hdrs = BASE_HEADERS + [h for h in usable if h not in BASE_HEADERS]
    fp = objc_fnparams(sdk, [h for h in usable if not os.path.isabs(h) and h not in BASE_HEADERS]) if LIBOBJC in libs else []
    ok = compiling_types(sdk, host_hdrs, sorted({r[4] for r in fp})) if fp else set()
    open(os.path.join(out_dir, "gdyld_gen.hpp"), "w").write(gen_hpp(*dl_rows(images), [r for r in fp if r[4] in ok], vecs,
                                                                 claim_stubs(images, host_binds)))
    report.append("objc: %d guest classes, %d categories, %d protocols, %d selector refs, %d variadic host methods, %d typed ^? and %d typed @? "
                  "parameters (%d dropped: type not spellable in host.cpp)" % (*tuple(sum(row[j][1] for row in oc) for j in range(4)), len(vmeth),
                                                                               sum(r[4] in ok and "(^)" not in r[4] for r in fp),
                                                                               sum(r[4] in ok and "(^)" in r[4] for r in fp), sum(r[4] not in ok for r in fp)))
    units.append(os.path.join(out_dir, "host.cpp"))
    open(units[-1], "w").write(host_cpp(BASE_HEADERS + [h for h in usable if h not in BASE_HEADERS], bool(v8), ui_guard, [e.HEADER for e, _ks in exts]))
    exe = os.path.join(out_dir, "translated")
    for n, p in sorted(host_files.items()):                            # dyld resolves these next to the translated executable
        if n.startswith(("@loader_path/", "@executable_path/")):
            link_host_file(out_dir, n.split("/", 1)[1], p)
    t1 = time.time()
    host_flags = (v8_host_flags(sdk, gen) if v8 else []) + [f for _e, fl, _r in ext_out for f in fl]
    if host_only:
        stage("Compiling host bridge")
        check = run_timed(host_command(out_dir, units[-1], host_flags))
        return {"images": files, "classes": classes, "report": report, "host_exit": check.returncode,
                "diagnostics": check.stderr, "seconds": time.time() - t0}
    err, stats = compile_all(out_dir, units, link_flags, exe, host_flags or None, unit_flags)
    libraries = [name for name, _, _ in stats if name.endswith(".dylib")]
    if libraries: report.append("split Intel link: keep beside translated: " + ", ".join(libraries))
    json.dump(stats, open(os.path.join(out_dir, "compile_stats.json"), "w"))
    # Classify the complete diagnostics before trimming the report for callers.
    if reason := link_errors(err): raise LookupError("gdyld link: " + reason)
    if len(err) > 3000: err = err[:1500] + "\n...\n" + err[-1500:]
    report.append("init order: %s | %d initializers | TLV images %d | instructions lifted %d | resumable functions %d"
                  % ([os.path.basename(images[i]["path"]) for i in order], len(inits), len(tlvs), ninsn, nres))
    return {"exe": exe, "images": files, "libraries": libraries, "report": report, "error": err, "unsupported": unsupported, "classes": classes, "stats": stats,
            "lift_secs": t1 - t0, "build_secs": time.time() - t1, "host_files": host_files, "units": len(units)}
