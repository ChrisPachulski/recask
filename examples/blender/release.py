"""Discover Blender releases, verify inputs and test isolated Intel builds."""
from __future__ import annotations
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

###############
# release archive
###############
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = 'https://mirrors.dotsrc.org/blender/release/'
VERSION = r'[0-9]+\.[0-9]+\.[0-9]+'
EXE = 'Intel.app/Contents/MacOS/Blender'
WINDOW = 'window'   # marks an attempt built with --window
# Files that Python caches inside the app would break its signature. Blender's own Python ignores PYTHONDONTWRITEBYTECODE.
NO_CACHE = ('--python-expr', 'import sys; sys.dont_write_bytecode = True')
MACHO = (b'\xcf\xfa\xed\xfe', b'\xce\xfa\xed\xfe', b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf')
KINDS = {1: 'object file for building extensions, never loaded', 2: 'separate program, not a module of the Blender process',
         6: 'library', 8: 'bundle not named as a Python module, so opening it by path fails'}
# Libraries that the app opens by path, so no translated file links them: the glTF add-on's ctypes bridges and Open Image Denoise's CPU device.
OPENED = ('libbf_intern_draco_bridge', 'libbf_intern_ktx_bridge', 'libbf_intern_meshopt_bridge', 'libOpenImageDenoise_device_cpu')
CAUSES = {'libOpenImageDenoise_device_metal': 'the Metal device. Open Image Denoise uses its CPU device, which is translated',
          'libtbbmalloc': 'libtbb opens it as libtbbmalloc.2.dylib, a name the app does not contain, so native Blender does not load it either'}
CURL = ['curl', '-fsSL', '--proto', '=https', '--retry', '2', '--max-time', '900']
MANIFEST = '''schema_version = "1.0.0"
id = "recask_probe"
version = "1.0.0"
name = "Recask Probe"
tagline = "Checks that extensions install"
maintainer = "Recask"
type = "add-on"
blender_version_min = "4.2.0"
license = ["SPDX:GPL-3.0-or-later"]
'''
SIGNER = ('identifier "org.blenderfoundation.blender" and anchor apple generic and '
          'certificate leaf[subject.OU] = "68UA947AUU"')

def numbers(value: str) -> tuple[int, ...]:
    return tuple(map(int, value.split('.')))

def latest(index: str) -> str:
    return max(re.findall(r'href="blender-(' + VERSION + r')-macos-arm64\.dmg"', index), key=numbers)

def fetch(url: str) -> str:
    return subprocess.check_output(CURL + [url], text=True)

def discover() -> list[str]:
    lines = set(re.findall(r'href="Blender([0-9]+\.[0-9]+)/"', fetch(BASE)))
    return [latest(fetch(BASE + 'Blender' + line + '/'))
            for line in sorted(lines, key=numbers) if numbers(line) >= (5, 2)]

def digest(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            sha.update(block)
    return sha.hexdigest()

def valid(image: Path, expected: str) -> bool:
    return digest(image) == expected

def prepare(version: str, work: Path, trial: Path) -> Path:
    base = BASE + 'Blender' + version.rsplit('.', 1)[0] + '/'
    filename = f'blender-{version}-macos-arm64.dmg'
    sums = fetch(base + f'blender-{version}.sha256')
    expected, = re.findall(r'^([a-f0-9]{64})[ \t]+\*?' + re.escape(filename) + r'\s*$', sums, re.M)
    image = work / (version + '.dmg')
    if not image.exists():
        part = trial / 'download.part'
        subprocess.run(CURL + [base + filename, '-o', str(part)], check=True)
        if not valid(part, expected):
            raise RuntimeError('download checksum mismatch')
        part.rename(image)
    elif not valid(image, expected):
        raise RuntimeError(f'cached checksum mismatch {image}')
    (trial / 'sha256').write_text(expected + '  ' + filename + '\n')
    mount = trial / 'mount'
    mount.mkdir()
    source = trial / 'Blender.app'
    subprocess.run(['hdiutil', 'attach', '-readonly', '-nobrowse', '-mountpoint', mount, image], check=True)
    try:
        subprocess.run(['ditto', mount / 'Blender.app', source], check=True)
    finally:
        subprocess.run(['hdiutil', 'detach', mount], check=True)
    subprocess.run(['codesign', '--verify', '--deep', '--strict', '-R=' + SIGNER, source], check=True)
    return source

###############
# tests and selection
###############
def extensions(app: Path) -> list[Path]:
    """Every native module of the bundled Python. Blender opens them with dlopen, outside the folders the bundle scan covers."""
    found = sorted(path for library in app.glob('Contents/Resources/[0-9]*.[0-9]*/python/lib/python*')
                   for folder in ('lib-dynload', 'site-packages') for path in (library / folder).rglob('*.so'))
    if {'lib-dynload', 'site-packages'} - {part for path in found for part in path.parts}:
        raise RuntimeError(f'no lib-dynload or site-packages modules in {app}')
    return found

def opened(app: Path) -> list[Path]:
    """The libraries of OPENED that this release bundles."""
    return sorted(path for name in OPENED for path in (app / 'Contents/Resources').rglob(name + '.dylib'))

def interpreter(app: Path) -> Path:
    """The bundled Python program. Blender runs it for its extension manager, and add-ons run it through sys.executable."""
    found, = app.glob('Contents/Resources/[0-9]*.[0-9]*/python/bin/python3.[0-9]*')
    return found

def check_signature(app: Path) -> None:
    """The app holds exactly the files it was signed with."""
    subprocess.run(['codesign', '--verify', '--deep', '--strict', app], check=True)

def add_interpreter(source: Path, app: Path, folder: Path) -> None:
    """Translate the Python program with its lib-dynload modules and put it at its place in the built app, with its images under recask/<name>."""
    program = interpreter(source)
    if not (folder / 'translated').is_file():
        modules = [path for path in extensions(source) if 'lib-dynload' in path.parts]
        subprocess.run([sys.executable, ROOT / 'tools/translate.py', program, folder, *(f'--extra-dylib={path}' for path in modules)], check=True)
    images = app / 'Contents/Resources/recask' / program.name
    images.mkdir()
    for path in folder.glob('image*.bin'):
        shutil.copy2(path, images / path.name)
    for path in folder.glob('RecaskCode*.dylib'):   # a split link loads them from beside the program
        shutil.copy2(path, interpreter(app).parent / path.name)
    shutil.copy2(folder / 'translated', interpreter(app))
    subprocess.run(['codesign', '--force', '--deep', '--sign', '-', app], check=True)
    check_signature(app)

def module_name(path: Path) -> str:
    """The dotted import name of a module under lib-dynload or site-packages."""
    parts = path.parts
    start = max(k for k, part in enumerate(parts) if part in ('lib-dynload', 'site-packages'))
    return '.'.join((*parts[start + 1:-1], path.name.split('.')[0]))

def named_by(app: Path, names: list[str]) -> dict[str, list[str]]:
    """The native and Python files of the app, other than the library itself, that contain each library name."""
    found: dict[str, list[str]] = {name: [] for name in names}
    for path in sorted(app.rglob('*')) if names else []:
        if path.is_symlink() or not path.is_file():
            continue
        data = path.read_bytes()
        if path.suffix == '.py' or data[:4] in MACHO:
            for name in names:
                if path.stem != name and name.encode() in data:
                    found[name].append(path.name)
    return found

def library_cause(name: str, users: list[str]) -> str:
    """Why a library was not translated."""
    if name in CAUSES:
        return 'library, ' + CAUSES[name]
    if users:
        return f'library that no translated file links, only named by {", ".join(users)}, so opening it by path fails'
    return 'library that no other native or Python file of the app links or names'

def left_out(app: Path, translated: set[str]) -> list[str]:
    """Each Mach-O file under Contents/Resources whose digest was not translated, with the reason. A Python module or a library the app opens among them is an error."""
    rows, libraries, modules = [], [], {*extensions(app), *opened(app)}
    for path in sorted((app / 'Contents/Resources').rglob('*')):
        if path.is_symlink() or not path.is_file():
            continue
        with path.open('rb') as stream:
            head = stream.read(16)
        if head[:4] not in MACHO or digest(path) in translated:
            continue
        if path in modules:
            raise RuntimeError(f'module was not translated {path}')
        kind = int.from_bytes(head[12:16], 'little') if head[:4] == MACHO[0] else 0
        if kind == 6:
            libraries.append(path)
        else:
            rows.append(f'{path.relative_to(app)}: {KINDS.get(kind, "not a thin 64-bit file")}')
    users = named_by(app, [path.stem for path in libraries])
    return rows + [f'{path.relative_to(app)}: {library_cause(path.stem, users[path.stem])}' for path in libraries]

def headless(exe: Path, script: str, args: list[str | Path], log: Path) -> tuple[int, list[str]]:
    """Exit status and output lines of one Blender script run."""
    with log.open('w') as output:
        code = subprocess.run([exe, '--background', '--factory-startup', '--disable-autoexec', *NO_CACHE,
                               '--python-exit-code', '1', '--python', HERE / script, '--', *args],
                              stdout=output, stderr=subprocess.STDOUT, timeout=900).returncode
    return code, log.read_text(errors='replace').splitlines()

def check_modules(exe: Path, folder: Path) -> None:
    """Every bundled module and value check. A step that ends the process is recorded and skipped in a new run, so it hides no later failure."""
    names = [module_name(path) for path in extensions(exe.parents[2])]
    stops: dict[str, str] = {}
    while True:
        log = folder / f'modules{len(stops) or ""}.log'
        code, lines = headless(exe, 'check_modules.py', [*names, *('skip:' + step for step in stops)], log)
        step = next((line.split(' ', 1)[1] for line in reversed(lines) if line.startswith('RECASK_CHECKING ')), '')
        if code in (0, 1) or not step or step in stops:
            break
        reason = next((line for line in reversed(lines) if 'FATAL' in line), 'no message')
        stops[step] = f'{step} (exited {code}, {reason}, see {log})'
    if code or stops:
        failed = [line.split(' ', 1)[1] for line in lines if line.startswith('RECASK_FAILED ')]
        raise RuntimeError(f'check_modules.py exited {code}, see {log} | ' + ' | '.join([*stops.values(), *failed]))
    if f'RECASK_MODULES_OK {len(names)}' not in lines:
        raise RuntimeError(f'missing Python module evidence in {folder}')

def check_extensions(exe: Path, folder: Path) -> None:
    """Build, publish, sync, install and enable a small extension through Blender's own commands, in a user folder of its own and without the network."""
    source, repo, user = (folder / name for name in ('extension', 'repository', 'user'))
    for path in (source, repo, user):
        path.mkdir()
    (source / 'blender_manifest.toml').write_text(MANIFEST)
    (source / '__init__.py').write_text('def register():\n    print("RECASK_EXTENSION_OK", flush=True)\n\ndef unregister():\n    pass\n')
    with (folder / 'extensions.log').open('w+') as log:
        for args in (['build', '--source-dir', source, '--output-dir', repo], ['server-generate', '--repo-dir', repo],
                     ['repo-remove', 'blender_org'], ['repo-add', '--name', 'recask', '--url', (repo / 'index.json').as_uri(), 'recask'],
                     ['sync'], ['install', '--enable', 'recask.recask_probe']):
            code = subprocess.run([exe, '--online-mode', *NO_CACHE, '--command', 'extension', *args], stdout=log, stderr=subprocess.STDOUT, timeout=900,
                                  env={**os.environ, 'BLENDER_USER_RESOURCES': str(user), 'PYTHONDONTWRITEBYTECODE': '1'}).returncode
            if code:
                raise RuntimeError(f'extension {args[0]} exited {code}, see {log.name}')
        log.seek(0)
        if 'RECASK_EXTENSION_OK' not in log.read().splitlines():
            raise RuntimeError(f'the installed extension did not start, see {log.name}')

def check_window(exe: Path, folder: Path, scene: Path | None = None) -> None:
    """Blender opens its window and draws a lit cube with EEVEE and Cycles, or the camera's view of a scene. The pictures stay in the folder."""
    folder.mkdir()
    log = folder / 'window.log'
    with log.open('w') as output:
        code = subprocess.run([exe, '--factory-startup', *NO_CACHE, '--window-geometry', '60', '60', '1500', '950', '--python', HERE / 'window.py',
                               '--', folder, *([scene] if scene else [])], stdout=output, stderr=subprocess.STDOUT, timeout=4500,
                              env={**os.environ, 'BLENDER_USER_RESOURCES': str(folder / 'user'), 'PYTHONDONTWRITEBYTECODE': '1'}).returncode
    if code or not re.search(r'^RECASK_WINDOW_OK ', log.read_text(errors='replace'), re.M):
        raise RuntimeError(f'the window check exited {code}, see {log}')

def smoke(exe: Path, version: str, trial: Path) -> None:
    """All checks must pass: the mesh round trip, every bundled Python module and Cycles, an extension from a repository, and the window if the build has one."""
    folder = Path(tempfile.mkdtemp(dir=trial, prefix='smoke-'))   # keep-temp: the smoke evidence
    model, log = folder / 'mesh.blend', folder / 'output.log'
    code, lines = headless(exe, 'smoke.py', [version, model], log)
    if code:
        raise RuntimeError(f'smoke.py exited {code}, see {log} | ' + ' | '.join([line for line in lines if 'FATAL' in line][-1:]))
    if 'RECASK_MESH_OK' not in lines or not model.stat().st_size:
        raise RuntimeError(f'missing Blender round trip evidence in {folder}')
    check_modules(exe, folder)
    check_extensions(exe, folder)
    if (trial / WINDOW).exists():
        check_window(exe, folder / 'window')
    print('PASS', version, folder)

def build(version: str, work: Path, window: bool = False) -> None:
    """A headless build, or one that may open windows and use the GPU."""
    if not re.fullmatch(VERSION, version):
        raise ValueError('expected X.Y.Z')
    if shutil.disk_usage(work).free < 64 * 1024**3:
        raise RuntimeError('less than 64 GiB free')
    trial = Path(tempfile.mkdtemp(prefix=version + '-', dir=work))   # keep-temp: the candidate build
    print('Building', trial, flush=True)
    source = prepare(version, work, trial)
    (trial / 'verified').touch()
    (trial / 'attempted').touch()
    if window:
        (trial / WINDOW).touch()
    with (trial / 'build.log').open('w') as log:
        subprocess.run([sys.executable, ROOT / 'tools/bundle_app.py', source, trial / 'Intel.app',
                        '--ui-guard-off' if window else '--no-gpu', '--work=' + str(trial / 'out'),
                        *('--extra-dylib=' + str(path) for path in [*extensions(source), *opened(source)])], check=True, stdout=log, stderr=subprocess.STDOUT)
    add_interpreter(source, trial / 'Intel.app', trial / 'python')
    records = [*(trial / 'out').glob('build-*/compatibility.json'), trial / 'python/compatibility.json']
    rows = left_out(source, {image['sha256'] for record in records for image in json.loads(record.read_text())['images']})
    (trial / 'left-out.txt').write_text('\n'.join(rows) + '\n')
    print(len(rows), 'native files under Resources were not translated:', *rows, sep='\n  ', flush=True)
    smoke(trial / EXE, version, trial)
    check_signature(trial / 'Intel.app')   # the checks left the app as built
    (trial / 'PASS').touch()

def command(args: list[str], work: Path) -> None:
    if args == ['latest']:
        print(*discover())
        return
    if args == ['check']:
        failed = []
        for version in discover():
            if any(work.glob(version + '-*/attempted')):
                continue
            try:
                build(version, work)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                print(version, error, flush=True)
                failed.append(version)
        if failed:
            raise RuntimeError(f'failed releases {failed}')
        return
    if len(args) == 3 and args[0] == 'build' and args[2] == '--window':
        build(args[1], work, window=True)
        return
    if len(args) == 3 and args[0] == 'show':
        action, name, scene = args
    elif len(args) == 2 and args[0] != 'show':
        (action, name), scene = args, ''
    else:
        raise ValueError('latest | check | build X.Y.Z [--window] | smoke ID | show ID FILE.blend | promote ID')
    if action == 'build':
        build(name, work)
        return
    if not re.fullmatch(VERSION + r'-[a-z0-9_]+', name):
        raise ValueError('invalid candidate ID')
    trial = work / name
    if action == 'smoke':
        smoke(trial / EXE, name.split('-')[0], trial)
    elif action == 'show':
        if not (trial / WINDOW).exists():
            raise RuntimeError('show needs a build made with --window')
        folder = Path(tempfile.mkdtemp(dir=trial, prefix='show-'))   # keep-temp: the pictures
        check_window(trial / EXE, folder / 'window', Path(scene).resolve(strict=True))
        print(folder / 'window/cycles.png')
    elif action == 'promote':
        if not (trial / 'PASS').is_file() or not os.access(trial / EXE, os.X_OK):
            raise RuntimeError('candidate has no passing build')
        smoke(trial / EXE, name.split('-')[0], trial)
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            link = Path(tmp) / 'selected'
            link.symlink_to(name)
            link.replace(work / 'current')
    else:
        raise ValueError(action)
