"""Run one Blender release operation at a time."""
import fcntl
import sys
from release import HERE, command

###############
# run
###############
WORK = HERE / 'work'
WORK.mkdir(exist_ok=True)
with (WORK / 'lock').open('a') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    command(sys.argv[1:], WORK)
