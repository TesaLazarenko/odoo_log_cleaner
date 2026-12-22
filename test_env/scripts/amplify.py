"""Grow the real logs of one version into /logs/large.log for performance work.

Usage: amplify.py SIZE_MIB

The info, debug and SQL logs form a template that is repeated until the size is reached.
Every repetition gets its own time, process ids and secrets, so nothing can be cached or
deduplicated. The secrets are listed in /logs/large-secrets.tsv as "kind<TAB>value".
"""

import base64
import json
import math
import random
import re
import string
import sys
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import quote

sys.path.insert(0, "/scripts")
import fake  # noqa: E402

LOGS = Path("/logs")
SOURCES = ["odoo-info.log", "odoo-debug.log", "odoo-sql.log"]
RECORD = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d{3} (\d+) ", re.M)
ACCESS_DATE = re.compile(r"\[(\d\d/[A-Z][a-z]{2}/\d{4} \d\d:\d\d:\d\d)\]")
RECORD_FORMAT, ACCESS_FORMAT = "%Y-%m-%d %H:%M:%S", "%d/%b/%Y %H:%M:%S"
HEX = "0123456789abcdef"
GENERATORS = {
    "ip": fake.client_ip, "phone": fake.phone, "card_number": fake.card, "iban": fake.iban,
    "jwt": fake.jwt, "password": fake.password,
}


def spaced(value):
    return " ".join(value[i:i + 4] for i in range(0, len(value), 4))


ENCODINGS = [str, lambda value: quote(value, safe=""), spaced]


def new_value(kind, value):
    """Return another secret of the same kind and shape."""
    if kind in GENERATORS:
        return GENERATORS[kind]()
    if kind == "smtp_auth_base64":
        return base64.b64encode(f"\0erp-mailer@acme.example\0{fake.password()}".encode()).decode()
    if kind == "email":
        name, domain = value.split("@")
        return f"{name}.{randomize('x' * 5, string.ascii_lowercase)}@{domain}"
    if re.fullmatch(r"[0-9a-f-]+", value):
        return re.sub(r"[0-9a-f]+", lambda match: randomize(match[0], HEX), value)
    # Short runs are prefixes such as "tok_" or "ya29."
    return re.sub(r"[A-Za-z0-9]{8,}", lambda match: randomize(match[0], fake.ALNUM), value)


def randomize(text, alphabet):
    return "".join(random.choices(alphabet, k=len(text)))


class Template:
    """The source text split into fixed pieces and variable slots, which alternate."""

    def __init__(self, text, secrets):
        spans = [(m.start(1), m.end(1), ("time", m[1])) for m in RECORD.finditer(text)]
        spans += [(m.start(2), m.end(2), ("pid", m[2])) for m in RECORD.finditer(text)]
        spans += [(m.start(1), m.end(1), ("access", m[1])) for m in ACCESS_DATE.finditer(text)]
        for value in secrets:
            literals = {encode(value): index for index, encode in reversed(list(enumerate(ENCODINGS)))}
            for literal, encoding in literals.items():
                start = text.find(literal)
                while start != -1:
                    spans.append((start, start + len(literal), ("secret", value, encoding)))
                    start = text.find(literal, start + len(literal))
        self.fixed, self.slots, position = [], [], 0
        for start, end, slot in sorted(spans, key=lambda span: (span[0], -span[1])):
            if start >= position:  # otherwise it overlaps a longer value
                self.fixed.append(text[position:start])
                self.slots.append(slot)
                position = end
        self.tail = text[position:]
        self.unique = set(self.slots)
        self.used = {slot[1] for slot in self.unique if slot[0] == "secret"}
        times = [datetime.strptime(slot[1], RECORD_FORMAT) for slot in self.unique if slot[0] == "time"]
        self.span = max(times) - min(times) + timedelta(seconds=5)

    def render(self, shift, secrets):
        first_pid = random.randint(100, 60000)
        values = {}
        for slot in self.unique:
            kind, value = slot[:2]
            if kind == "secret":
                values[slot] = ENCODINGS[slot[2]](secrets[value])
            elif kind == "pid":
                values[slot] = str(first_pid + int(value))
            else:
                layout = RECORD_FORMAT if kind == "time" else ACCESS_FORMAT
                values[slot] = (datetime.strptime(value, layout) + shift).strftime(layout)
        pieces = [self.tail] * (2 * len(self.slots) + 1)
        pieces[:-1:2] = self.fixed
        pieces[1::2] = [values[slot] for slot in self.slots]
        return "".join(pieces).encode()


def main(target):
    text = "".join((LOGS / name).read_text(errors="replace") for name in SOURCES)
    planted = json.loads((LOGS / "scenario.json").read_text())["secrets"]
    kinds = {item["value"]: item["kind"] for item in planted}
    template = Template(text, kinds)
    # The last repetition keeps the original time, the earlier ones lie in the past
    repetitions = math.ceil(target / len(text.encode()))
    size = number = 0
    with open(LOGS / "large.log", "wb") as log, open(LOGS / "large-secrets.tsv", "w") as listing:
        while size < target:
            secrets = {value: new_value(kinds[value], value) for value in sorted(template.used)}
            size += log.write(template.render((number - repetitions + 1) * template.span, secrets))
            listing.writelines(f"{kinds[old]}\t{new}\n" for old, new in secrets.items())
            number += 1
    print(f"large.log: {size / 2**20:.0f} MiB, {number} repetitions, {number * len(template.used)} secrets")


main(int(sys.argv[1]) * 2**20)
