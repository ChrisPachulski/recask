"""Open Blender's window, draw one scene in it with EEVEE and with Cycles, and keep pictures of the window. Blender runs this file.
Arguments: <folder> checks a lit red cube against its background, <folder> <file.blend> draws the camera's view of that file until it stops changing."""
import sys
import time
import traceback
from pathlib import Path
import bpy
import numpy as np

###############
# input
###############
FOLDER, SCENE = (*map(Path, sys.argv[sys.argv.index('--') + 1:]), None)[:2]
ENGINES = ['CYCLES'] if SCENE else ['BLENDER_EEVEE', 'CYCLES']
WAIT, STEP, LIMIT = 4.0, 10.0, 3600.0 if SCENE else 300.0   # seconds
SEEN: dict[str, bytes] = {}
PATCHES: dict[str, np.ndarray] = {}
STARTED: dict[str, float] = {}

###############
# scene and view
###############
def view() -> tuple[bpy.types.Window, bpy.types.Area, bpy.types.Region]:
    """The largest 3D view of the first window."""
    window = bpy.context.window_manager.windows[0]
    area = max((a for a in window.screen.areas if a.type == 'VIEW_3D'), key=lambda a: a.width * a.height)
    return window, area, next(r for r in area.regions if r.type == 'WINDOW')

def prepare() -> None:
    """The file to draw, or the factory cube in red."""
    if SCENE:
        bpy.ops.wm.open_mainfile(filepath=str(SCENE), load_ui=False)
        return
    red = bpy.data.materials.new('Red')
    red.use_nodes = True
    red.node_tree.nodes['Principled BSDF'].inputs['Base Color'].default_value = (0.8, 0.02, 0.02, 1)
    cube = bpy.data.objects['Cube']
    cube.data.materials.clear()
    cube.data.materials.append(red)
    cube.select_set(False)
    bpy.context.scene.cycles.preview_samples = 32

def draw(engine: str) -> None:
    """The camera's view, rendered live and filling the 3D view."""
    bpy.context.scene.render.engine = engine
    space = view()[1].spaces.active
    space.overlay.show_overlays = False
    space.region_3d.view_perspective = 'CAMERA'
    space.region_3d.view_camera_offset = (0, 0)
    space.region_3d.view_camera_zoom = 29.3   # the camera's frame fills the view
    space.shading.type = 'RENDERED'

def shoot(engine: str) -> Path:
    path = FOLDER / f'{engine.lower()}.png'
    with bpy.context.temp_override(window=view()[0]):
        bpy.ops.screen.screenshot(filepath=str(path))
    return path

###############
# check
###############
def patches(path: Path) -> np.ndarray:
    """Mean colour on the cube's lit front face, and near the lower left corner of the camera's frame, where the cube is not."""
    region = view()[2]   # in screen pixels, as the picture is
    image = bpy.data.images.load(str(path))
    width, height = image.size
    pixels = np.array(image.pixels[:], np.float32).reshape(height, width, 4)[..., :3]
    bpy.data.images.remove(image)
    def mean(x: float, y: float) -> np.ndarray:
        px, py = int(region.x + region.width * x), int(region.y + region.height * y)
        patch = pixels[py - 12:py + 12, px - 12:px + 12]
        if patch.shape != (24, 24, 3):
            raise RuntimeError(f'the view is not where the picture shows it: {px} {py} in {width} {height}')
        return patch.mean((0, 1))
    return np.stack([mean(0.57, 0.45), mean(0.12, 0.15)])

def judge() -> None:
    """The cube must be red and lit in each engine, unlike the background, and the engines must agree roughly."""
    for engine, (cube, ground) in PATCHES.items():
        print('RECASK_VIEW', engine, 'cube', cube.round(3).tolist(), 'background', ground.round(3).tolist(), flush=True)
        if not (cube[0] > 0.2 and cube[0] > 3 * cube[1:].max() and np.ptp(ground) < 0.05 and 0.1 < ground.mean() < 0.5):
            raise RuntimeError(f'{engine} did not draw the lit cube')
    if not np.abs(PATCHES['BLENDER_EEVEE'] - PATCHES['CYCLES']).max() < 0.1:
        raise RuntimeError('EEVEE and Cycles disagree')

def finish(message: str) -> None:
    print(message, flush=True)
    bpy.ops.wm.quit_blender()

def step() -> float | None:
    """One stage each time the timer fires: open, start an engine, or look whether its picture is still changing."""
    try:
        if not STARTED:
            STARTED['scene'] = time.monotonic()
            prepare()
            return WAIT
        engine = next((name for name in ENGINES if name not in PATCHES), None)
        if engine is None:
            if not SCENE:
                judge()
            finish(f'RECASK_WINDOW_OK {bpy.app.version_string}')
            return None
        if engine not in STARTED:
            STARTED[engine] = time.monotonic()
            draw(engine)
            return STEP
        path = shoot(engine)
        now, spent = path.read_bytes(), time.monotonic() - STARTED[engine]
        if now == SEEN.get(engine):
            print('RECASK_DRAWN', engine, round(spent), 's', flush=True)
            PATCHES[engine] = patches(path)
            return WAIT
        if spent > LIMIT:
            raise RuntimeError(f'{engine} was still drawing after {LIMIT:.0f} s')
        SEEN[engine] = now
        return max(STEP, spent / 8)
    except Exception:
        traceback.print_exc()
        finish('RECASK_WINDOW_FAILED')
        return None

bpy.context.preferences.view.show_splash = False
bpy.app.timers.register(step, first_interval=WAIT, persistent=True)
