"""Exercise Blender's embedded Python and verify the saved mesh after clearing the scene."""
import sys
import bpy

###############
# round trip
###############
version, path = sys.argv[sys.argv.index('--') + 1:]
if '.'.join(map(str, bpy.app.version)) != version or not bpy.app.background:
    raise RuntimeError('unexpected Blender version or mode')
bpy.ops.wm.read_factory_settings(use_empty=True)
bpy.ops.mesh.primitive_cube_add(size=2)
bpy.context.object.name = 'RecaskMesh'
bpy.ops.wm.save_as_mainfile(filepath=path)
bpy.ops.wm.read_factory_settings(use_empty=True)
if 'RecaskMesh' in bpy.data.objects:
    raise RuntimeError('failed to clear scene')
bpy.ops.wm.open_mainfile(filepath=path)
mesh = bpy.data.objects['RecaskMesh'].data
if len(mesh.vertices) != 8 or len(mesh.polygons) != 6:
    raise RuntimeError('cube did not survive save and reopen')
print('RECASK_MESH_OK')
