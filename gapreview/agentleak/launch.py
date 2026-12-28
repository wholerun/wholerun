"""Record an owned PID, then replace this process with the requested command."""

import os
from pathlib import Path
import sys

Path(sys.argv[1]).write_text(str(os.getpid()))
os.execv(sys.argv[2], sys.argv[2:])
