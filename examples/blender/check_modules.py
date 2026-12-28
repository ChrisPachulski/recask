"""Import every bundled native Python module in Blender, compute known values with the main packages and check Cycles.
Arguments after -- are the dotted module names, then skip:<step> for steps that already stopped an earlier process.
Every failure is listed by name before the script fails. Expected values come from native Intel Blender 4.5.18 or from
the definition of the operation."""
from __future__ import annotations
from collections.abc import Callable
import importlib
import math
import os
import sys
import tempfile
import addon_utils
import bpy

# Every other module is imported inside its check, so a missing one is reported and not fatal.
FOLDERS = ('lib-dynload', 'site-packages')
###############
# modules
###############
def load(name: str) -> None:
    """Import one module and require the bundled extension, not a built-in or a Python fallback."""
    module = importlib.import_module(name)
    origin = module.__spec__.origin or ''
    tail = name.replace('.', '/')
    if not origin.endswith('.so') or not any(f'/{folder}/{tail}.' in origin for folder in FOLDERS):
        raise RuntimeError(f'loaded from {origin or "nowhere"}, not from a bundled extension')

###############
# computed values
###############
def equal(found: object, wanted: object) -> None:
    if found != wanted:
        raise RuntimeError(f'computed {found!r}, expected {wanted!r}')

def near(found: object, wanted: object, tolerance: float) -> None:
    """Equal shapes and every number within the tolerance, relative above one and absolute below."""
    import numpy as np
    left, right = np.asarray(found), np.asarray(wanted)
    if left.shape != right.shape or not np.all(np.abs(left - right) <= tolerance * np.maximum(1.0, np.abs(right))):
        raise RuntimeError(f'computed {left.tolist()!r}, expected {right.tolist()!r} within {tolerance}')

def check_math() -> None:
    """Exact results, or a relative error under 1e-15 where libm may round differently."""
    import math
    equal([math.sqrt(float(n)) for n in (4, 144, 1e6)], [2.0, 12.0, 1000.0])
    equal((math.factorial(20), math.comb(52, 5), math.gcd(1071, 462), math.isqrt(10**30)),
          (2432902008176640000, 2598960, 21, 10**15))
    equal((math.fsum([0.1] * 10), math.frexp(10.0), math.fmod(-7.0, 3.0)), (1.0, (0.625, 4), -1.0))
    for found, wanted in ((math.sin(1.0), 0.8414709848078965), (math.exp(1.0), 2.718281828459045),
                          (math.log(10.0), 2.302585092994046), (math.atan2(1.0, -1.0), 2.356194490192345),
                          (math.pow(2.0, 0.5), 1.4142135623730951)):
        if not math.isclose(found, wanted, rel_tol=1e-15):
            equal(found, wanted)

def check_struct() -> None:
    import struct
    packed = struct.pack('<bHiqfd', -2, 65535, -123456789, 2**40 + 1, 1.5, 3.141592653589793)
    equal(packed.hex(), 'feffffeb32a4f80100000000010000' '0000c03f182d4454fb210940')
    equal(struct.unpack('<bHiqfd', packed), (-2, 65535, -123456789, 2**40 + 1, 1.5, 3.141592653589793))
    equal(struct.pack('>If', 0x01020304, -0.5).hex(), '01020304bf000000')

def check_json() -> None:
    """The C scanner and encoder must be in use, as json falls back to Python without them."""
    import json
    if json.scanner.c_make_scanner is None or json.encoder.c_make_encoder is None:
        raise RuntimeError('json fell back to Python, _json is missing')
    value = {'cube': [1, -2.5, 1e100, True, None], 'name': 'caf\u00e9 "\n'}
    text = '{"cube":[1,-2.5,1e+100,true,null],"name":"caf\\u00e9 \\"\\n"}'
    equal(json.dumps(value, separators=(',', ':')), text)
    equal(json.loads(text), value)

def check_zlib() -> None:
    """CRC-32 and Adler-32 reference values, a stream written by hand and a compressed round trip."""
    import zlib
    equal((zlib.crc32(b'123456789'), zlib.adler32(b'Wikipedia')), (0xCBF43926, 0x11E60398))
    equal(zlib.decompress(bytes.fromhex('7801010500faff68656c6c6f062c0215')), b'hello')
    data = bytes(n * n % 251 for n in range(100000))
    small = zlib.compress(data, 9)
    if len(small) >= len(data) // 10:
        raise RuntimeError(f'compressed {len(data)} bytes to only {len(small)}')
    equal(zlib.decompress(small), data)

def check_ctypes() -> None:
    """Calls through libffi in both directions: C functions, the interpreter's own API, struct results and callbacks."""
    import ctypes
    libc = ctypes.CDLL(None)
    libc.strlen.restype = ctypes.c_size_t
    equal(libc.strlen(b'recask'), 6)
    libc.pow.restype, libc.pow.argtypes = ctypes.c_double, [ctypes.c_double, ctypes.c_double]
    equal(libc.pow(2.0, 0.5), 1.4142135623730951)
    api = ctypes.pythonapi.PyLong_FromLongLong
    api.restype, api.argtypes = ctypes.py_object, [ctypes.c_longlong]
    equal(api(-2**40), -2**40)
    class Quotient(ctypes.Structure):
        _fields_ = [('quot', ctypes.c_int), ('rem', ctypes.c_int)]
    libc.div.restype, libc.div.argtypes = Quotient, [ctypes.c_int, ctypes.c_int]
    result = libc.div(-17, 5)
    equal((result.quot, result.rem), (-3, -2))
    kind = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.POINTER(ctypes.c_int), ctypes.POINTER(ctypes.c_int))
    numbers = (ctypes.c_int * 7)(4, 1, 7, 3, 9, 2, 8)
    libc.qsort.restype = None
    order = kind(lambda left, right: right[0] - left[0])
    libc.qsort(numbers, ctypes.c_size_t(7), ctypes.c_size_t(4), order)
    equal(list(numbers), [9, 8, 7, 4, 3, 2, 1])
    double = ctypes.CFUNCTYPE(ctypes.c_double, ctypes.c_double, ctypes.c_int8)(lambda x, n: x * n)
    equal(double(1.5, -4), -6.0)
    for callback in (order, double):   # never freed: native Blender 4.5.18, whose _ctypes has its own libffi, aborts when one is
        ctypes.pythonapi.Py_IncRef(ctypes.py_object(callback))

def check_system() -> None:
    """Modules over curses, libedit, ndbm, semaphores, shared memory, user groups and syslog."""
    import _multiprocessing
    import _posixshmem
    import curses
    import dbm.ndbm
    import grp
    import readline
    import syslog
    equal((grp.getgrgid(0).gr_name, grp.getgrnam('wheel').gr_gid), ('wheel', 0))
    readline.clear_history()
    readline.add_history('first')
    readline.add_history('second')
    equal((readline.get_current_history_length(), readline.get_history_item(2)), (2, 'second'))
    with open(os.devnull, 'w') as sink:
        curses.setupterm('vt100', sink.fileno())
    equal((curses.tigetnum('cols'), curses.tparm(curses.tigetstr('cup'), 4, 9)[:6]), (80, b'\x1b[5;10'))
    old = syslog.setlogmask(syslog.LOG_UPTO(syslog.LOG_ERR))
    equal(syslog.setlogmask(old), syslog.LOG_UPTO(syslog.LOG_ERR))
    name = f'/recask{os.getpid()}'
    lock = _multiprocessing.SemLock(1, 1, 1, name, True)
    equal((lock.acquire(), lock.acquire(False), lock.release(), lock.acquire(False)), (True, False, None, True))
    handle = _posixshmem.shm_open(name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    os.close(handle)
    _posixshmem.shm_unlink(name)
    with tempfile.TemporaryDirectory() as folder:
        with dbm.ndbm.open(os.path.join(folder, 'data'), 'c', 0o600) as table:
            table[b'key'] = b'value'
            equal((table[b'key'], list(table.keys())), (b'value', [b'key']))

###############
# numpy
###############
def check_numpy_arithmetic() -> None:
    """Integer results are exact. The array is longer than any vector width, with an odd tail."""
    import numpy as np
    n = np.arange(1, 1002)
    equal((int(n.sum()), int((n * n).sum()), int((n ** 3 % 97).sum())), (501501, 334835501, sum(k ** 3 % 97 for k in range(1, 1002))))
    equal([(n[:7].astype(kind) * 3 // 2).tolist() for kind in ('i1', 'u2', 'i4', 'u8')], [[1, 3, 4, 6, 7, 9, 10]] * 4)
    equal((np.left_shift(n[:4], 3) ^ 5).tolist(), [13, 21, 29, 37])
    equal((np.array([7, -7]) // 2).tolist() + (np.array([7, -7]) % 3).tolist(), [3, -4, 1, 2])
    for kind in ('f4', 'f8'):
        x = n.astype(kind) / 4
        equal((float(x.sum()), float(x.max()), float(np.floor(x).sum()), float((x * 2 + 1)[1000])), (125375.25, 250.25, 125000.0, 501.5))
        equal(np.sqrt(np.array([4, 144, 2.25] * 5, kind)).tolist(), [2.0, 12.0, 1.5] * 5)
    x = np.linspace(-3, 3, 1001)
    near([np.sin(x)[800], np.exp(x)[900], np.log(x[501:])[250], np.tanh(x)[333], np.arctan2(x, 2)[7]],
         [math.sin(1.8), math.exp(2.4), math.log(1.506), math.tanh(-1.002), math.atan2(-2.958, 2)], 1e-14)
    near(np.sin(x.astype('f4'))[800], math.sin(1.8), 1e-6)
    z = np.array([1 + 2j, 3 - 4j])
    equal(((z * z).tolist(), np.abs(z)[1].item(), z.conj().sum().item()), ([-3 + 4j, -7 - 24j], 5.0, 4 + 2j))
    for kind in ('c16', 'G'):
        near(np.exp(z.astype(kind)).astype('c16'), [-1.1312043837568135 + 2.4717266720048188j, -13.128783081462158 + 15.200784463067954j], 1e-14)
        near(np.sqrt(z.astype(kind)).astype('c16'), [1.272019649514069 + 0.7861513777574233j, 2 - 1j], 1e-14)
    equal(np.array([1.5, -2.5, 0.1, 65504]).astype('f2').tolist(), [1.5, -2.5, 0.0999755859375, 65504.0])
    equal([np.isnan(np.array([1, np.nan, 3])).tolist(), float(np.nanmax([1, np.nan, 3]))], [[False, True, False], 3.0])
    big = np.random.default_rng(1).integers(-10**6, 10**6, 10007)
    equal((int(big.sum()), int(np.sort(big)[5000]), int(np.argmax(big)), int((big * big % 997).sum()), int(np.cumsum(big)[-2])),
          (14734034, -159, 2203, 4992899, 14459696))
    equal((np.argsort([3, 1, 2]).tolist(), np.unique([3, 1, 3, 2]).tolist(), np.where(n > 999)[0].tolist()), ([1, 2, 0], [1, 2, 3], [999, 1000]))
    equal(np.einsum('ij,jk->ik', np.arange(4).reshape(2, 2), np.arange(4).reshape(2, 2)).tolist(), [[2, 3], [6, 11]])
    equal(np.frombuffer(np.array([1, 258], '>u2').tobytes(), 'u1').tolist(), [0, 1, 1, 2])

def check_numpy_matmul() -> None:
    """Products of small integers are exact in floating point, so BLAS must agree with the integer loop."""
    import numpy as np
    a, b = (np.random.default_rng(seed).integers(-50, 50, (67, 67)) for seed in (2, 3))
    for kind in ('f4', 'f8', 'c8', 'c16'):
        equal(np.array_equal(a.astype(kind) @ b.astype(kind), a @ b), True)
        equal(np.array_equal(a.astype(kind) @ b[0].astype(kind), a @ b[0]), True)
    equal(float(np.dot(a[0].astype('f8'), b[0].astype('f8'))), float(sum(int(x) * int(y) for x, y in zip(a[0], b[0]))))

def check_numpy_linalg() -> None:
    """Known answers for small systems, then a residual for a larger one."""
    import numpy as np
    a = np.array([[4.0, 1, 2], [1, 3, 0], [2, 0, 5]])
    for kind in ('f4', 'f8', 'c8', 'c16'):
        near(np.linalg.solve(a.astype(kind), np.array([12, 7, 17], kind)), [1, 2, 3], 1e-5 if kind in ('f4', 'c8') else 1e-13)
    near(np.linalg.det(a), 43.0, 1e-13)
    near(np.linalg.inv(a) * 43, [[15, -5, -6], [-5, 16, 2], [-6, 2, 11]], 1e-13)
    near(np.linalg.eigvalsh(a), [1.8548973087995777, 3.476023602918134, 6.669079088282289], 1e-13)
    values, vectors = np.linalg.eigh(a)
    near(a @ vectors, vectors * values, 1e-13)
    near(np.sort(np.linalg.eig(np.array([[0.0, 1], [-1, 0]]))[0].imag), [-1, 1], 1e-14)
    near(np.linalg.svd(np.array([[3.0, 0], [4, 5]]), compute_uv=False), [math.sqrt(45), math.sqrt(5)], 1e-14)
    lower = np.linalg.cholesky(a)
    near(lower @ lower.T, a, 1e-13)
    q, r = np.linalg.qr(a)
    near(q @ r, a, 1e-13)
    near(np.linalg.lstsq(np.array([[1.0, 0], [1, 1], [1, 2]]), np.array([1.0, 3, 5]), rcond=None)[0], [1, 2], 1e-13)
    m = np.random.default_rng(4).random((200, 200)) + 10 * np.eye(200)
    near(m @ np.linalg.solve(m, np.arange(200.0)), np.arange(200.0), 1e-11)

def check_numpy_fft() -> None:
    import numpy as np
    near(np.fft.fft([1, 2, 3, 4]), [10, -2 + 2j, -2, -2 - 2j], 1e-15)
    k = np.arange(1000)
    peaks = np.abs(np.fft.rfft(np.cos(2 * np.pi * 50 * k / 1000)))
    near([peaks[50], peaks.sum()], [500, 500], 1e-9)
    for size in (1, 8, 60, 1009):   # 1009 is prime and takes the Bluestein path
        x = np.random.default_rng(size).random((3, size))
        near(np.fft.irfft(np.fft.rfft(x), size), x, 1e-13)
        near(np.fft.ifft2(np.fft.fft2(x.astype('f4'))), x.astype('f4'), 1e-5)

def check_numpy_random() -> None:
    """The bit streams are fixed by the seed; integers and doubles are exact, normals pass through libm."""
    import numpy as np
    rng = np.random.default_rng(12345)
    equal(rng.integers(0, 10**9, 5).tolist(), [699215031, 227336022, 788646988, 316758339, 204176893])
    equal(rng.random(3).tolist(), [0.6762546707509746, 0.391109550601909, 0.33281392786638453])
    near(rng.standard_normal(3), [-1.3677927017829434, 0.6488928021930399, 0.361058113054895], 1e-14)
    for name, wanted in (('MT19937', [2825161324967326737, 5838369171228522015]), ('PCG64', [5765488047046174021, 8275336682942969162]),
                         ('Philox', [4324078099577880535, 3930501589590590818]), ('SFC64', [404542462756400999, 5416649575040343389])):
        equal(np.random.Generator(getattr(np.random, name)(7)).integers(0, 2**63, 2).tolist(), wanted)
    old = np.random.RandomState(42)
    equal(old.randint(0, 1000, 5).tolist(), [102, 435, 860, 270, 106])
    near(old.normal(size=2), [0.473860833744823, 1.368450123265755], 1e-14)
    equal(old.permutation(6).tolist(), [5, 0, 3, 4, 2, 1])

###############
# scene and image packages
###############
def check_gf() -> None:
    from pxr import Gf
    turn = Gf.Matrix4d().SetRotate(Gf.Rotation(Gf.Vec3d(1, 2, 3), 40))
    near([turn[0][k] for k in range(3)], [0.7827555543247653, 0.5487988669638042, -0.29345109608412456], 1e-14)
    near(turn.GetDeterminant(), 1.0, 1e-14)
    near([list(row) for row in turn * turn.GetInverse()], [[float(j == k) for k in range(4)] for j in range(4)], 1e-14)
    middle = Gf.Slerp(0.25, Gf.Quatd(1, 0, 0, 0), Gf.Quatd(0, 1, 0, 0))
    near([middle.GetReal(), *middle.GetImaginary()], [math.cos(math.pi / 8), math.sin(math.pi / 8), 0, 0], 1e-14)
    equal((Gf.Dot(Gf.Vec3f(1, 2, 3), Gf.Vec3f(4, 5, 6)), tuple(Gf.Cross(Gf.Vec3d(1, 0, 0), Gf.Vec3d(0, 1, 0)))), (32.0, (0.0, 0.0, 1.0)))
    equal(tuple(Gf.Range3d(Gf.Vec3d(0), Gf.Vec3d(2, 4, 6)).GetMidpoint()), (1.0, 2.0, 3.0))

def check_usd() -> None:
    """Author a stage in memory, compose transforms and bounds, then read it back from text and from a binary file."""
    from pxr import Gf, Sdf, Usd, UsdGeom
    stage = Usd.Stage.CreateInMemory()
    world = UsdGeom.Xform.Define(stage, '/World')
    world.AddTranslateOp().Set(Gf.Vec3d(1, 2, 3))
    world.AddRotateZOp().Set(90.0)
    quad = UsdGeom.Mesh.Define(stage, '/World/Quad')
    quad.CreatePointsAttr([(0, 0, 0), (1, 0, 0), (1, 1, 0), (0, 1, 0)])
    quad.CreateFaceVertexCountsAttr([4])
    quad.CreateFaceVertexIndicesAttr([0, 1, 2, 3])
    size = quad.GetPrim().CreateAttribute('size', Sdf.ValueTypeNames.Double)
    size.Set(1.0, 0.0)
    size.Set(3.0, 10.0)
    copy = Sdf.Layer.CreateAnonymous('.usda')
    equal(copy.ImportFromString(stage.GetRootLayer().ExportToString()), True)
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, 'stage.usdc')
        equal(stage.GetRootLayer().Export(path), True)
        for opened in (stage, Usd.Stage.Open(copy), Usd.Stage.Open(path)):
            prim = opened.GetPrimAtPath('/World/Quad')
            equal([str(p.GetPath()) for p in opened.Traverse()], ['/World', '/World/Quad'])
            equal(prim.GetAttribute('size').Get(2.5), 1.5)
            equal([tuple(p) for p in prim.GetAttribute('points').Get()], [(0, 0, 0), (1, 0, 0), (1, 1, 0), (0, 1, 0)])
            near(UsdGeom.XformCache().GetLocalToWorldTransform(prim).Transform(Gf.Vec3d(1, 0, 0)), [1, 3, 3], 1e-14)
            bound = UsdGeom.BBoxCache(Usd.TimeCode.Default(), ['default']).ComputeWorldBound(prim).ComputeAlignedRange()
            near([list(bound.GetMin()), list(bound.GetMax())], [[0, 2, 3], [1, 3, 3]], 1e-14)

def check_materialx() -> None:
    import MaterialX as mx
    document = mx.createDocument()
    graph = document.addNodeGraph('graph')
    node = graph.addNode('multiply', 'product', 'float')
    node.setInputValue('in1', 2.5)
    node.setInputValue('in2', 4.0)
    graph.addOutput('out', 'float').setConnectedNode(node)
    equal(document.validate(), (True, ''))
    text = mx.writeToXmlString(document)
    if '<input name="in1" type="float" value="2.5" />' not in text:
        raise RuntimeError(f'unexpected XML {text!r}')
    copy = mx.createDocument()
    mx.readFromXmlString(copy, text)
    found = copy.getNodeGraph('graph').getOutput('out').getConnectedNode()
    equal((copy == document, found.getName(), found.getInputValue('in1') * found.getInputValue('in2')), (True, 'product', 10.0))
    near(list(mx.Matrix44.createTranslation(mx.Vector3(1, 2, 3)).getInverse().transformPoint(mx.Vector3(1, 2, 3))), [0, 0, 0], 1e-6)

def check_openimageio() -> None:
    """Arithmetic on an image in memory, then an exact round trip through three file formats."""
    import numpy as np
    import OpenImageIO as oiio
    image = oiio.ImageBuf(oiio.ImageSpec(5, 3, 3, 'float'))
    oiio.ImageBufAlgo.fill(image, (0.25, 0.5, 1.0))
    scaled = oiio.ImageBufAlgo.mul(image, (2.0, 1.0, 0.5))
    equal(scaled.get_pixels(oiio.FLOAT).tolist(), [[[0.5, 0.5, 0.5]] * 5] * 3)
    equal(tuple(oiio.ImageBufAlgo.computePixelStats(oiio.ImageBufAlgo.add(image, scaled)).avg), (0.75, 1.0, 1.5))
    with tempfile.TemporaryDirectory() as folder:
        for name, kind in (('a.exr', 'float'), ('a.png', 'uint8'), ('a.tif', 'uint16')):
            path = os.path.join(folder, name)
            values = (np.arange(45).reshape(3, 5, 3) * 5).astype({'float': 'f4'}.get(kind, kind))
            out = oiio.ImageOutput.create(path)
            equal((out.open(path, oiio.ImageSpec(5, 3, 3, kind)), out.write_image(values), out.close()), (True, True, True))
            back = oiio.ImageInput.open(path)
            equal(back.read_image(kind).tolist(), values.tolist())
            back.close()

def check_opencolorio() -> None:
    import PyOpenColorIO as ocio
    config = ocio.Config.CreateRaw()
    def run(transform: object, value: list[float], direction: object = ocio.TRANSFORM_DIR_FORWARD) -> list[float]:
        return config.getProcessor(transform, direction).getDefaultCPUProcessor().applyRGB(value)
    matrix = ocio.MatrixTransform([0, 1, 0, 0, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 1], [0.5, 0, 0, 0])
    near(run(matrix, [0.25, 0.5, 0.75]), [1.0, 1.5, 1.0], 1e-6)
    near(run(matrix, [1.0, 1.5, 1.0], ocio.TRANSFORM_DIR_INVERSE), [0.25, 0.5, 0.75], 1e-6)
    near(run(ocio.CDLTransform(slope=[2, 1, 0.5], offset=[0.1, 0, 0], power=[2, 1, 1], sat=1.0), [0.2, 0.4, 0.6]), [0.25, 0.4, 0.3], 2e-5)
    near(run(ocio.BuiltinTransform('ACEScct_to_ACES2065-1'), [0.2, 0.4, 0.6]), [0.3145606517791748, 0.2972196340560913, 1.7346124649047852], 2e-5)

def check_openvdb() -> None:
    import openvdb
    grid = openvdb.FloatGrid()
    grid.fill((0, 0, 0), (9, 9, 9), 2.0)
    grid.mapOn(lambda value: value * 1.5)
    reader = grid.getConstAccessor()
    equal((grid.activeVoxelCount(), reader.getValue((9, 0, 5)), reader.getValue((10, 0, 0))), (1000, 3.0, 0.0))

def check_openexr() -> None:
    import numpy as np
    import OpenEXR
    values = np.arange(45, dtype='f4').reshape(3, 5, 3) / 8
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, 'a.exr')
        OpenEXR.File({'compression': OpenEXR.ZIP_COMPRESSION, 'type': OpenEXR.scanlineimage}, {'RGB': values}).write(path)
        with OpenEXR.File(path) as back:
            equal(back.channels()['RGB'].pixels.tolist(), values.tolist())

def check_zstandard() -> None:
    """A frame written by hand (raw block, no checksum) and a compressed round trip."""
    import zstandard
    equal(zstandard.ZstdDecompressor().decompress(bytes.fromhex('28b52ffd2005290000') + b'hello'), b'hello')
    data = bytes(n * n % 251 for n in range(100000))
    small = zstandard.ZstdCompressor(level=9).compress(data)
    equal((len(small) < len(data) // 10, zstandard.ZstdDecompressor().decompress(small) == data), (True, True))

def check_opentimelineio() -> None:
    import opentimelineio as otio
    time = otio.opentime.RationalTime
    equal((time(48, 24).rescaled_to(30).value, time(86400, 24).to_timecode()), (60.0, '01:00:00:00'))
    track = otio.schema.Track('V1')
    for name, start, length in (('a', 0, 24), ('b', 10, 48)):
        track.append(otio.schema.Clip(name, source_range=otio.opentime.TimeRange(time(start, 24), time(length, 24))))
    copy = otio.adapters.read_from_string(otio.adapters.write_to_string(track, 'otio_json'), 'otio_json')
    second = copy[1].range_in_parent()
    equal((copy.duration().value, copy[1].name, second.start_time.value, second.duration.value), (72.0, 'b', 24.0, 48.0))

def check_oslquery() -> None:
    """A small compiled shader, so the parser itself runs."""
    import oslquery
    code = ('OpenShadingLanguage 1.00\nshader sample\nparam\tfloat\tGain\t2.5\t\t%read{0,0} %write{2147483647,-1}\n'
            'oparam\tfloat\tOut\t0\t\t%read{2147483647,-1} %write{0,0}\ncode ___main___\n\tassign\t\tOut Gain\n\tend\n')
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, 'sample.oso')
        with open(path, 'w') as stream:
            stream.write(code)
        query = oslquery.OSLQuery(path)
        equal((query.shadername(), [(p.name, p.isoutput) for p in query]), ('sample', [('Gain', False), ('Out', True)]))
        equal(query['Gain'].value, 2.5)

def check_cython() -> None:
    """The compiled scanner, parser and code writer turn a small source into C."""
    from Cython.Compiler.Main import compile_single, CompilationOptions, default_options
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, 'sample.pyx')
        with open(path, 'w') as stream:
            stream.write('# cython: language_level=3\ncpdef int twice(int n):\n    return n * 2\n')
        result = compile_single(path, CompilationOptions(default_options), None)
        with open(result.c_file) as stream:
            equal((result.num_errors, '__pyx_v_n * 2' in stream.read()), (0, True))

def check_gltf() -> None:
    """The glTF add-on writes and reads a Draco compressed mesh through its ctypes bridge."""
    bpy.ops.mesh.primitive_cylinder_add(vertices=12, radius=2, depth=3)
    bpy.context.object.name = 'draco'
    with tempfile.TemporaryDirectory() as folder:
        path = os.path.join(folder, 'mesh.glb')
        equal(bpy.ops.export_scene.gltf(filepath=path, use_selection=True, export_draco_mesh_compression_enable=True), {'FINISHED'})
        with open(path, 'rb') as stream:
            equal(b'KHR_draco_mesh_compression' in stream.read(), True)
        bpy.data.objects.remove(bpy.data.objects['draco'])
        equal(bpy.ops.import_scene.gltf(filepath=path), {'FINISHED'})
    near(list(bpy.data.objects['draco'].dimensions), [4, 4, 3], 1e-3)

###############
# add-on
###############
def check_cycles() -> None:
    """The add-on must be enabled and loaded, and its engine and scene settings usable."""
    equal(addon_utils.check('cycles'), (True, True))
    if not sys.modules['cycles'].CyclesRender.is_registered:
        raise RuntimeError('render engine is not registered')
    scene = bpy.context.scene
    scene.render.engine = 'CYCLES'
    scene.cycles.samples = 7
    equal((scene.render.engine, scene.cycles.samples), ('CYCLES', 7))

def attempt(name: str, check: Callable, *args: str) -> Exception | None:
    """Run one step and return its error. A FATAL stop ends the process here, so the step is named first."""
    print('RECASK_CHECKING', name, flush=True)
    try:
        check(*args)
    except Exception as error:
        print('RECASK_RAISED', name, type(error).__name__, flush=True)
        return error
    return None

###############
# run
###############
arguments = sys.argv[sys.argv.index('--') + 1:]
names = [name for name in arguments if not name.startswith('skip:')]
skipped = {name[5:] for name in arguments if name.startswith('skip:')}
if not names:
    raise RuntimeError('no module names given')
VALUES = [('math values', check_math), ('struct values', check_struct), ('json values', check_json), ('zlib values', check_zlib),
          ('ctypes calls', check_ctypes), ('system libraries', check_system),
          ('numpy arithmetic', check_numpy_arithmetic), ('numpy matrix products', check_numpy_matmul),
          ('numpy linear algebra', check_numpy_linalg), ('numpy fft', check_numpy_fft), ('numpy random', check_numpy_random),
          ('pxr Gf', check_gf), ('pxr Usd', check_usd), ('MaterialX document', check_materialx),
          ('OpenImageIO images', check_openimageio), ('PyOpenColorIO transforms', check_opencolorio),
          ('glTF with Draco', check_gltf)]
SOME = [('openvdb', check_openvdb), ('OpenEXR', check_openexr), ('zstandard', check_zstandard), ('opentimelineio', check_opentimelineio),
        ('oslquery', check_oslquery), ('Cython', check_cython)]   # not in every Blender release, so tied to the bundled modules
failed: list[tuple[str, Exception]] = []
packages = {name.split('.')[0] for name in names}
checks = VALUES + [(name + ' values', check) for name, check in SOME if name in packages] + [('cycles add-on', check_cycles)]
pending = [name for name in names if name not in skipped]
problems = {}
while pending:   # some MaterialX modules link others that dyld only finds once they are loaded, so an ImportError waits for a later round
    problems = {name: error for name in pending if (error := attempt(name, load, name))}
    late = [name for name in pending if isinstance(problems.get(name), ImportError)]
    if len(late) == len(pending):
        break
    pending = late
    failed += [(name, error) for name, error in problems.items() if name not in late]
failed += [(name, problems[name]) for name in pending]
failed += [(name, error) for name, check in checks if name not in skipped and (error := attempt(name, check))]
rows = [f'{name} ({type(error).__name__} {error})' for name, error in failed]
for row in rows:
    print('RECASK_FAILED', row, flush=True)
if rows or skipped:
    raise RuntimeError('RECASK_MODULES_FAILED ' + ', '.join(rows + sorted(name + ' (skipped)' for name in skipped)))
print('RECASK_MODULES_OK', len(names), flush=True)
