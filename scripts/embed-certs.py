import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_bytes()
symbol = sys.argv[3] if len(sys.argv) > 3 else 'smartdns_trust_bundle'
lines = [
    "#include <stddef.h>",
    f"const unsigned char {symbol}[] = {{",
]
for offset in range(0, len(source), 20):
    lines.append("    " + ",".join(str(value) for value in source[offset:offset+20]) + ",")
lines += ["};", f"const size_t {symbol}_size = {len(source)};"]
pathlib.Path(sys.argv[2]).write_text("\n".join(lines) + "\n", encoding="ascii")
