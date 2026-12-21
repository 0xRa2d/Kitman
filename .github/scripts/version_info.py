"""Writes build/version_info.txt for PyInstaller, so Kitman.exe carries proper
file details (name, version, publisher) instead of an empty Properties tab."""
import sys
from pathlib import Path

ver = sys.argv[1].lstrip("v") if len(sys.argv) > 1 else "0.0.0"
if ver == "dev":
    ver = "0.0.0"
nums = (ver.split(".") + ["0"] * 4)[:4]
tup = ", ".join(str(int(n)) for n in nums)

Path("build").mkdir(exist_ok=True)
Path("build/version_info.txt").write_text(f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers=({tup}), prodvers=({tup}), mask=0x3f, flags=0x0,
                    OS=0x40004, fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'Raed Alghamdi'),
      StringStruct('FileDescription', 'Kitman - offline data masking'),
      StringStruct('FileVersion', '{ver}'),
      StringStruct('InternalName', 'Kitman'),
      StringStruct('LegalCopyright', 'MIT License, Raed Alghamdi'),
      StringStruct('OriginalFilename', 'Kitman.exe'),
      StringStruct('ProductName', 'Kitman'),
      StringStruct('ProductVersion', '{ver}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
""", encoding="utf-8")
print("version info", ver)
