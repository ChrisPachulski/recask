"""Install the approved daily Blender check without replacing an existing LaunchAgent."""
import os
from pathlib import Path
import plistlib
import subprocess
import sys
from release import HERE

###############
# one job, serialized with manual builds
###############
LABEL = 'local.recask.blender.check'
PLIST = Path.home() / 'Library/LaunchAgents' / (LABEL + '.plist')
WORK = HERE / 'work'
WORK.mkdir(exist_ok=True)
JOB = dict(Label=LABEL, ProgramArguments=[sys.executable, '-u', str(HERE / 'run.py'), 'check'],
           StartInterval=86400, ProcessType='Background', RunAtLoad=True,
           StandardOutPath=str(WORK / 'check.log'), StandardErrorPath=str(WORK / 'check.err'))
PLIST.parent.mkdir(exist_ok=True)
with PLIST.open('xb') as stream:
    plistlib.dump(JOB, stream)
subprocess.run(['launchctl', 'bootstrap', f'gui/{os.getuid()}', PLIST], check=True)
