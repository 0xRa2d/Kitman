"""Lets the tests import Kitman on machines without Tkinter (CI, servers).
The tests only touch the engine, never the window."""
import sys
import types

try:
    import tkinter  # noqa: F401
except ImportError:
    tk = types.ModuleType("tkinter")
    for name in ("Tk", "Text", "BooleanVar", "StringVar", "Canvas", "Toplevel", "Frame", "Label"):
        setattr(tk, name, object)
    sys.modules["tkinter"] = tk
    for sub in ("ttk", "font", "filedialog", "messagebox", "scrolledtext", "simpledialog"):
        mod = types.ModuleType("tkinter." + sub)
        sys.modules["tkinter." + sub] = mod
        setattr(tk, sub, mod)
