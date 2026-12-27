"""Kill an HTTP or cron worker of Odoo as the system does when it is out of memory."""

import os
import signal
import sys


def workers():
    for name in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{name}/stat") as stat, open(f"/proc/{name}/cmdline") as cmdline:
                parent, command = stat.read().rsplit(")", 1)[1].split()[1], cmdline.read()
        except OSError:
            continue
        if parent == "1" and "odoo" in command and "gevent" not in command:
            yield int(name)


worker = sorted(workers())[int(sys.argv[1])]
os.kill(worker, signal.SIGKILL)
print("killed", worker)
