# Copyright 2026 Taras Shabaranskyi
# License LGPL-3.0 (https://www.gnu.org/licenses/lgpl-3.0).

"""Requests that sleep, load the processor, take memory and conflict with each other."""

import time

from odoo import http
from odoo.http import request

READ = "SELECT value FROM ir_config_parameter WHERE key = 'slow_demo.counter'"
WRITE = """
    UPDATE ir_config_parameter
       SET value = (value::int + 1)::text
     WHERE key = 'slow_demo.counter'
"""


class SlowDemo(http.Controller):
    @http.route("/slow/sleep", auth="public", type="http")
    def sleep(self, seconds="1"):
        time.sleep(float(seconds))
        return "ok"

    @http.route("/slow/cpu", auth="public", type="http")
    def load_processor(self, seconds="1"):
        end = time.process_time() + float(seconds)
        while time.process_time() < end:
            pass
        return "ok"

    @http.route("/slow/memory", auth="public", type="http")
    def take_memory(self, mib="100"):
        """Keep the memory until the process ends."""
        kept = request.env.registry.__dict__.setdefault("_slow_demo", [])
        kept.append(b"x" * (int(mib) << 20))
        return "ok"

    @http.route("/slow/conflict", auth="public", type="http")
    def conflict(self, seconds="1"):
        """Change a value that another request has changed since it was read."""
        request.env.cr.execute(READ)
        time.sleep(float(seconds))
        request.env.cr.execute(WRITE)
        time.sleep(float(seconds) / 4)
        return "ok"
