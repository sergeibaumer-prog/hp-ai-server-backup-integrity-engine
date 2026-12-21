"""Portable manifest paths, including conservative Windows collision checks."""

import re
import unicodedata

from .errors import UnsafePath

_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³]|CONIN\$|CONOUT\$)$", re.I)
_FORBIDDEN = set('<>:"\\|?*')


def validate_component(name: str) -> None:
    if (
        not name
        or name in (".", "..")
        or name.endswith((" ", "."))
        or any(c in _FORBIDDEN or c == "/" or ord(c) < 32 for c in name)
        or _RESERVED.fullmatch(name.split(".", 1)[0].rstrip(" "))
        or any(0xD800 <= ord(c) <= 0xDFFF for c in name)
    ):
        raise UnsafePath("Invalid or non-portable path component")
    if len(name.encode("utf-8")) > 255 or len(name.encode("utf-16-le")) > 510:
        raise UnsafePath("Path component exceeds the supported length")


def split_path(path: str) -> list[str]:
    if not isinstance(path, str):
        raise UnsafePath("Path must be a string")
    parts = path.split("/")
    if len(parts) > 256 or len(path) > 4096:
        raise UnsafePath("Path exceeds the supported depth or length")
    for part in parts:
        validate_component(part)
    return parts


def collision_key(component: str) -> str:
    # Uppercasing also covers mappings such as dotless i. NFC and casefold
    # conservatively reject additional ambiguous cross-platform spellings.
    return unicodedata.normalize("NFC", component.upper().casefold())


class PathIndex:
    """Tracks component spelling and file/directory conflicts."""

    def __init__(self) -> None:
        self.children: dict[tuple[str, ...], tuple[str, bool]] = {}

    def add(self, path: str, *, is_file: bool = True) -> None:
        parts = split_path(path)
        prefix: tuple[str, ...] = ()
        for index, part in enumerate(parts):
            prefix += (collision_key(part),)
            file_here = is_file and index == len(parts) - 1
            previous = self.children.get(prefix)
            if previous is not None:
                spelling, previous_file = previous
                if spelling != part or previous_file or file_here:
                    raise UnsafePath("Duplicate, colliding or conflicting path")
            else:
                self.children[prefix] = (part, file_here)
