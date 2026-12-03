"""Version shared by packaging and local verification, as built by CMake."""
from pathlib import Path
import re

cmake = Path(__file__).resolve().parents[1] / "core/CMakeLists.txt"
VERSION = re.search(r"^project\(smartdns_core VERSION (\d+\.\d+\.\d+) LANGUAGES C\)$",
                    cmake.read_text(encoding="utf-8"), re.MULTILINE)[1]
