"""Fake Binary Ninja views that look like small PE files (tests only)."""

from __future__ import annotations

import struct
from typing import Optional, Sequence

import binaryninja as bn


def prototypes(names: Sequence[str]) -> dict:
    return {name: bn.Type.function(bn.Type.int(4), [("value", bn.Type.int(8))]) for name in names}


class FakePE:
    """A fake PE view: string pool, import address table, platform type libraries."""

    def __init__(self, address_size: int = 8, *, libraries: Optional[Sequence[bn.TypeLibrary]] = None) -> None:
        self.size = address_size
        self.base = 0x140000000 if address_size == 8 else 0x400000
        if libraries is None:
            libraries = [
                bn.TypeLibrary("kernel32.dll", prototypes(["VirtualAlloc", "VirtualProtect", "VirtualFree",
                                                           "LoadLibraryA", "Sleep", "GetProcAddress", "CreateThread",
                                                           "HeapAlloc"])),
                bn.TypeLibrary("ntdll.dll", prototypes(["NtClose", "RtlAllocateHeap"])),
                bn.TypeLibrary("user32.dll", prototypes(["MessageBoxA"])),
                bn.TypeLibrary("ws2_32.dll", prototypes(["WSAStartup"]),
                               # synthetic ordinal metadata (made-up names), in Binary Ninja's layout
                               {"ordinals": "ordinals_10_0", "ordinals_10_0": {"115": "DemoStartup",
                                                                                "41": "DemoAccept"}}),
                bn.TypeLibrary("mylib.dll", {}, {"ordinals": {"7": "MyExport", "8": "bad name"}}),
                bn.TypeLibrary("broken.dll", {}, {"ordinals": ["not", "a", "table"]}),
            ]
        self.platform = bn.Platform("windows-x86_64" if address_size == 8 else "windows-x86",
                                    type_libraries=libraries)
        self.bv = bn.BinaryView(bytes(0x10000), start=self.base, arch="x86_64" if address_size == 8 else "x86",
                                platform=self.platform, filename="C:\\samples\\loader.exe")
        self._strings = 0x8000
        self._iat = 0x3000

    def at(self, offset: int) -> int:
        return self.base + offset

    def string(self, text: str) -> int:
        address = self.base + self._strings
        raw = text.encode("latin-1") + b"\0"
        self.bv.write(address, raw)
        self._strings += len(raw) + 1
        return address

    def wide(self, text: str) -> int:
        self._strings += self._strings % 2
        address = self.base + self._strings
        raw = text.encode("utf-16-le") + b"\0\0"
        self.bv.write(address, raw)
        self._strings += len(raw) + 2
        return address

    def counted(self, text: str, wide: bool) -> int:
        buffer = self.wide(text) if wide else self.string(text)
        size = len(text) * (2 if wide else 1)
        if self.size == 8:
            header = struct.pack("<HHIQ", size, size + (2 if wide else 1), 0, buffer)
        else:
            header = struct.pack("<HHI", size, size + (2 if wide else 1), buffer)
        self._strings = (self._strings + 7) // 8 * 8
        address = self.base + self._strings
        self.bv.write(address, header)
        self._strings += len(header)
        return address

    def iat(self, name: str) -> int:
        address = self.base + self._iat
        self.bv.add_symbol(bn.SymbolType.ImportAddressSymbol, address, name)
        self._iat += self.size
        return address

    def function(self, offset: int, name: Optional[str] = None, params: Sequence[str] = ()) -> bn.Function:
        return self.bv.add_function(self.base + offset, name, params=params)
