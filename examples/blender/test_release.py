"""Offline checks for the Blender release workflow."""
import hashlib
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from unittest.mock import patch
import subprocess
import release as r

###############
# fixtures
###############
LIBRARY = 'Contents/Resources/5.3/python/lib/python3.13'
MODULES = ('lib-dynload/_json.cpython-313-darwin.so', 'lib-dynload/zlib.cpython-313-darwin.so', 'site-packages/numpy/_core/_simd.cpython-313-darwin.so',
           'site-packages/openvdb.cpython-313-darwin.so', 'site-packages/pxr/Gf/_gf.so')
FILES = (*reversed(MODULES), 'lib-dynload/notes.txt', 'site-packages/numpy/__init__.py')
NAMES = '_json zlib numpy._core._simd openvdb pxr.Gf._gf'

def rejects(args: list[str], root: Path) -> None:
    try:
        r.command(args, root)
    except (ValueError, RuntimeError, subprocess.CalledProcessError):
        return
    raise AssertionError(args)

def fake_blender(app: Path, mesh: str, modules: str, extension: str = 'echo RECASK_EXTENSION_OK') -> Path:
    """An app with extension modules whose executable runs one shell line per check."""
    exe = app / 'Contents/MacOS/Blender'
    exe.parent.mkdir(parents=True)
    exe.write_text('#!/bin/sh\nfor last; do :; done\ncase "$*" in\n'
                   f'*/smoke.py*) {mesh};;\n*/check_modules.py*) {modules};;\n*install*) {extension};;\nesac\n')
    exe.chmod(0o755)
    for name in FILES:
        path = app / LIBRARY / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(native(8, name) if name.endswith('.so') else b'text')
    return exe

def native(kind: int, content: str) -> bytes:
    """The start of a thin arm64 Mach-O of one file type."""
    return struct.pack('<4I', 0xFEEDFACF, 0x0100000C, 0, kind) + content.encode()

def smoke_error(root: Path, mesh: str, modules: str, *extension: str) -> str:
    """The smoke failure for these two outcomes, or an empty string when it passes."""
    with TemporaryDirectory(dir=root) as name:
        trial = Path(name)
        try:
            r.smoke(fake_blender(trial / 'Intel.app', mesh, modules, *extension), '5.3.1', trial)
        except (OSError, RuntimeError) as error:
            return str(error)
    return ''

###############
# tests
###############
assert r.latest(' '.join(f'href="blender-{v}-macos-arm64.dmg"' for v in
                         ['5.2.9', '5.2.10', '5.2.11-rc'])) == '5.2.10'
with TemporaryDirectory() as name:
    root = Path(name)
    image = root / 'test'
    image.write_bytes(b'bad')
    assert not r.valid(image, '0' * 64)
    (root / 'current').symlink_to('old')
    trial = root / '5.2.6-abc'
    trial.mkdir()
    rejects(['promote', trial.name], root)
    assert Path(os.readlink(root / "current")) == Path('old')
    exe = trial / r.EXE
    exe.parent.mkdir(parents=True)
    exe.symlink_to('/usr/bin/true')
    rejects(['smoke', trial.name], root)
    assert not (trial / 'PASS').exists()
    rejects(['promote', '../bad'], root)
    with patch.object(r, "smoke") as verify:
        rejects(["promote", trial.name], root)
        (trial / "PASS").touch()
        r.command(["promote", trial.name], root)
        verify.assert_called_once_with(exe, "5.2.6", trial)
        assert (root / "current").resolve() == trial.resolve()
    (trial / "attempted").touch()
    with patch.object(r, "discover", return_value=["5.2.6", "5.3.1"]), patch.object(r, "build") as build:
        r.command(["check"], root)
        build.assert_called_once_with("5.3.1", root)
        r.command(["build", "5.3.1", "--window"], root)
        build.assert_called_with("5.3.1", root, window=True)
    for wrong in (["build", "5.3.1", "--gpu"], ["show", trial.name], ["show", trial.name, str(image)], ["smoke", trial.name, "--window"]):
        rejects(wrong, root)
    (trial / r.WINDOW).touch()
    with patch.object(r, "check_window") as check:
        r.command(["show", trial.name, str(image)], root)
        assert check.call_args.args[0] == exe and check.call_args.args[2] == image.resolve()
MESH = 'echo cube > "$last"; echo RECASK_MESH_OK'
PASSED = f'case "$*" in *" -- {NAMES}") echo RECASK_MODULES_OK 5;; esac'
STOP = '*skip:*) echo "RECASK_FAILED pxr Gf (wrong value)"; exit 1;; *) echo RECASK_CHECKING _json; echo RECASK_CHECKING zlib; echo FATAL: stop; exit 70;;'
with TemporaryDirectory() as name:
    root = Path(name)
    error = smoke_error(root, MESH, PASSED)
    assert not error, error
    for number, line in enumerate(('RECASK_WINDOW_OK 5.3.1', 'RECASK_WINDOW_FAILED')):
        drawn = root / f'Drawn{number}'
        exe = fake_blender(drawn / 'Intel.app', MESH, PASSED)
        exe.write_text(exe.read_text().replace('esac\n', f'*/window.py*) echo {line};;\nesac\n'))
        (drawn / r.WINDOW).touch()
        try:
            r.smoke(exe, '5.3.1', drawn)
        except RuntimeError as problem:
            assert number == 1 and 'window check' in str(problem), problem
        else:
            assert number == 0, 'a failed window check was accepted'
    assert 'round trip' in smoke_error(root, 'echo RECASK_MESH_OK > /dev/null; echo cube > "$last"', PASSED)
    assert smoke_error(root, 'echo RECASK_MESH_OK', PASSED)
    assert 'module evidence' in smoke_error(root, MESH, 'true')
    assert 'module evidence' in smoke_error(root, MESH, 'echo RECASK_MODULES_OK 4')
    error = smoke_error(root, MESH, f'case "$*" in {STOP} esac')
    assert 'zlib (exited 70, FATAL: stop' in error and 'pxr Gf (wrong value)' in error and '_json (' not in error, error
    error = smoke_error(root, MESH, 'case "$*" in *skip:zlib*) echo RECASK_MODULES_OK 5;; *) echo RECASK_CHECKING zlib; kill -9 $$;; esac')
    assert 'zlib (exited -9, no message' in error, error
    assert '_json (ImportError)' in smoke_error(root, MESH, 'echo "RECASK_FAILED _json (ImportError)"; exit 1')
    assert 'FATAL: early' in smoke_error(root, 'echo FATAL: early; exit 70', PASSED)
    assert 'did not start' in smoke_error(root, MESH, PASSED, 'true')
    assert 'extension install exited 3' in smoke_error(root, MESH, PASSED, 'exit 3')
    app = fake_blender(root / 'Source.app', 'true', 'true').parents[2]
    assert r.extensions(app) == [app / LIBRARY / name for name in MODULES]
    assert ' '.join(map(r.module_name, r.extensions(app))) == NAMES
    partial = root / 'Partial.app'
    (partial / LIBRARY / 'lib-dynload').mkdir(parents=True)
    (partial / LIBRARY / MODULES[0]).touch()
    for broken in (root / 'Missing.app', partial):
        try:
            r.extensions(broken)
        except RuntimeError:
            continue
        raise AssertionError(f'{broken} was accepted without all its modules')
    for name, kind in (('lib/libdraco.dylib', 6), ('5.3/python/bin/python3.13', 2), ('5.3/python/lib/python.o', 1), ('lib/libused.dylib', 6),
                       ('lib/libOpenImageDenoise_device_cpu.dylib', 6), ('lib/libOpenImageDenoise_device_metal.dylib', 6), ('lib/libJolt.dylib', 6)):
        path = app / 'Contents/Resources' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(native(kind, name))
    (app / 'Contents/Resources/addon.py').write_text('open("libdraco")')
    assert r.opened(app) == [app / 'Contents/Resources/lib/libOpenImageDenoise_device_cpu.dylib']
    done = {hashlib.sha256(path.read_bytes()).hexdigest() for path in [*r.extensions(app), *r.opened(app), app / 'Contents/Resources/lib/libused.dylib']}
    left = {row.split(':')[0].rsplit('/', 1)[1]: row.split(': ', 1)[1] for row in r.left_out(app, done)}
    assert list(left) == ['python3.13', 'python.o', 'libJolt.dylib', 'libOpenImageDenoise_device_metal.dylib', 'libdraco.dylib']
    assert 'named by addon.py' in left['libdraco.dylib'] and 'no other native' in left['libJolt.dylib'] and 'Metal' in left['libOpenImageDenoise_device_metal.dylib']
    for missing in (r.extensions(app)[0], r.opened(app)[0]):
        try:
            r.left_out(app, done - {hashlib.sha256(missing.read_bytes()).hexdigest()})
        except RuntimeError as error:
            assert missing.name in str(error)
        else:
            raise AssertionError(f'untranslated {missing.name} was accepted')

    def python_built(source: Path, _app: Path, folder: Path) -> None:
        """Stand in for add_interpreter, which leaves the record of the Python program."""
        folder.mkdir()
        digest = hashlib.sha256(r.interpreter(source).read_bytes()).hexdigest()
        (folder / 'compatibility.json').write_text(json.dumps({'images': [{'sha256': digest}]}))

    def translate(command: list, **_options: object) -> None:
        """Stand in for bundle_app.py, which records the images it translated."""
        work = Path(next(a for a in map(str, command) if a.startswith('--work=')).split('=', 1)[1])
        (work / 'build-1').mkdir(parents=True)
        (work / 'build-1/compatibility.json').write_text(json.dumps({'images': [{'sha256': value} for value in done]}))

    with patch.object(r, 'prepare', return_value=app), patch.object(r, 'smoke') as smoke, \
            patch.object(r, 'add_interpreter', side_effect=python_built), patch.object(r, 'check_signature') as signature, \
            patch.object(r.subprocess, 'run', side_effect=translate) as run, patch.object(r.shutil, 'disk_usage') as disk:
        disk.return_value.free = 2**40
        r.build('5.3.1', root)
        command = run.call_args.args[0]
        assert [a for a in command if str(a).startswith('--extra-dylib=')] == [f'--extra-dylib={p}' for p in [*r.extensions(app), *r.opened(app)]]
        assert '--no-gpu' in command and smoke.call_count == 1
        written, = root.glob('5.3.1-*/PASS')
        signature.assert_called_once_with(written.parent / 'Intel.app')
        written, = root.glob('5.3.1-*/left-out.txt')
        assert 'python.o' in written.read_text() and 'python3.13' not in written.read_text()
        assert not list(root.glob(f'5.3.1-*/{r.WINDOW}'))
        r.build('5.3.1', root, window=True)
        assert '--ui-guard-off' in run.call_args.args[0] and '--no-gpu' not in run.call_args.args[0]
        assert len(list(root.glob(f'5.3.1-*/{r.WINDOW}'))) == 1
print('PASS Blender release checks')
