"""Print every installable business module of this Odoo image, comma separated."""

import ast
import importlib.metadata
import importlib.util
import re
from pathlib import Path

import odoo

# Localisations, tests, themes and IoT box code add bulk but no new kinds of log data.
# cloud_storage_migration would try to move attachments to an external cloud.
SKIPPED = re.compile(r"^(l10n_|test_|theme_|hw_|iot_|cloud_storage_migration$|account_test$)")


def has_dependency(name):
    package = re.split(r"[;<>=~!\s\[]", name)[0]
    try:
        importlib.metadata.distribution(package)
    except importlib.metadata.PackageNotFoundError:
        return importlib.util.find_spec(package.split(".")[0]) is not None
    return True


def main():
    addons = Path(next(iter(odoo.__path__))) / "addons"
    names = []
    for manifest_path in sorted(addons.glob("*/__manifest__.py")):
        name = manifest_path.parent.name
        manifest = ast.literal_eval(manifest_path.read_text())
        dependencies = manifest.get("external_dependencies", {}).get("python", [])
        if SKIPPED.match(name) or not manifest.get("installable", True):
            continue
        if all(has_dependency(dependency) for dependency in dependencies):
            names.append(name)
    print(",".join(names))


main()
