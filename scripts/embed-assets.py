import gzip
from pathlib import Path
import sys


root = Path(__file__).resolve().parents[1]
output, version = Path(sys.argv[1]), sys.argv[2].encode()
types = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
}


def array(name, data, public=False):
    storage = "" if public else "static "
    lines = [f"{storage}const unsigned char {name}[] = {{"]
    for offset in range(0, len(data), 24):
        lines.append(",".join(str(value) for value in data[offset:offset + 24]) + ",")
    return [*lines, "};"]


text = ['#include <stddef.h>', '#include <string.h>']
assets = []
for number, path in enumerate(sorted((root / "manager/web").iterdir())):
    if not path.is_file():
        continue
    raw = path.read_bytes().replace(b"{{MANAGER_VERSION}}", version)
    data = gzip.compress(raw, compresslevel=9, mtime=0)
    name = f"asset_{number}"
    text.extend(array(name, data))
    assets.append((path.name, name, len(raw), types.get(path.suffix, "application/octet-stream")))
text.append("const unsigned char *m_asset(const char *name, size_t *size, size_t *plain, const char **type) {")
for path, name, length, mime in assets:
    text.append(f'if (!strcmp(name, "{path}")) {{ *size=sizeof({name}); *plain={length}; *type="{mime}"; return {name}; }}')
text.extend(["return NULL;", "}"])

default = (root / "manager/default.json").read_bytes()
text.extend(array("smartdns_default_config", default, public=True))
text.append("const size_t smartdns_default_config_size = sizeof(smartdns_default_config);")
output.write_text("\n".join(text) + "\n", encoding="ascii")
