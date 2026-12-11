"""
Run: python -m netinfra.diagnose
Shows: for each module - functions and their signatures.
"""
import importlib
import inspect
import pkgutil
import sys


def main():
    try:
        import netinfra
    except ImportError:
        print("netinfra package not importable from here")
        return 1

    print(f"Package: {netinfra.__file__}\n")
    for m in pkgutil.iter_modules(netinfra.__path__):
        name = m.name
        if name.startswith("_"):
            continue
        try:
            mod = importlib.import_module(f"netinfra.{name}")
        except Exception as e:  # noqa: BLE001
            print(f"✗ {name}: IMPORT ERROR: {e}")
            continue

        funcs = []
        for fn_name, obj in inspect.getmembers(mod, inspect.isfunction):
            if fn_name.startswith("_"):
                continue
            try:
                sig = str(inspect.signature(obj))
            except (ValueError, TypeError):
                sig = "(?)"
            funcs.append(f"{fn_name}{sig}")

        classes = [n for n, o in inspect.getmembers(mod, inspect.isclass)
                   if not n.startswith("_")
                   and o.__module__ == mod.__name__]

        status = "✓"
        print(f"{status} {name}")
        for f in funcs[:15]:
            print(f"    fn {f}")
        for c in classes[:5]:
            print(f"    class {c}")
        if not funcs and not classes:
            print("    (no public functions or classes)")
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())