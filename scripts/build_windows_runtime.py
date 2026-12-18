"""Build a project-local isolated Windows runtime; never changes the base Python."""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


def configure_appcontainer_pipes(runtime: Path) -> None:
    """Use the Windows AppContainer pipe namespace in the copied browser runtime."""
    module = runtime / "Lib" / "asyncio" / "windows_utils.py"
    source = module.read_bytes()
    prefix = rb"prefix=r'\\.\pipe\python-pipe-"
    local = rb"prefix=r'\\.\pipe\LOCAL\python-pipe-"
    if source.count(local) == 1 and prefix not in source:
        return
    if source.count(prefix) != 1 or local in source:
        raise ValueError("Unrecognized asyncio pipe prefix in the copied Windows runtime")
    module.write_bytes(source.replace(prefix, local, 1))


def verify_browser_path(runtime: Path, program_data: Path) -> None:
    """Check the installed path used by Node, including the installer's digest and GUID."""
    shells = list(runtime.rglob("chrome-headless-shell.exe"))
    if len(shells) != 1:
        raise ValueError("Expected exactly one bundled Chromium headless shell")
    release = program_data / "WeirAdmission" / "releases" / ("0" * 64 + "-" + "0" * 32)
    installed = release / "runtime" / shells[0].relative_to(runtime)
    if len(str(installed).encode("utf-16-le")) // 2 >= 260:
        raise ValueError("Installed Chromium path must be shorter than 260 UTF-16 code units for Node")


def verify_loader_controls(python: str, driver: Path) -> None:
    dumpbin = shutil.which("dumpbin.exe")
    if not dumpbin:
        raise RuntimeError("Run the optional loader build in an x64 Visual Studio developer shell")

    def dependencies(image: str) -> set[str]:
        listing = subprocess.check_output([dumpbin, "/nologo", "/dependents", str(driver / image)], text=True)
        return {name.lower() for name in re.findall(r"(?im)^[ \t]+([\w.\-]+\.dll)[ \t]*\r?$", listing)}

    expected = {"weir-loader-probe.exe": {"kernel32.dll"}, "weir-user32-startup.exe": {"kernel32.dll", "user32.dll"}}
    for image, imports in expected.items():
        if dependencies(image) != imports:
            raise ValueError(f"Unexpected imports in {image}")
    reply = subprocess.check_output(
        [python, "-I", "-B", "-m", "weir.windows_browser_probe", "--desktop-loader-control"], text=True,
    )
    checked = json.loads(reply)["libraries"]
    imported = dependencies("node.exe")
    if not imported or not imported.issubset(checked):
        raise ValueError("The loader diagnostic does not cover the packaged Node imports")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--browser-proof", action="store_true",
                        help="bundle Playwright and its matching Chromium headless shell for the fixed-field diagnostic")
    parser.add_argument("--browser-node-dir", type=Path,
                        help="use node.exe and LICENSE from this Node distribution in the browser proof runtime")
    parser.add_argument("--browser-loader-probes", type=Path,
                        help="include both compiled Windows system-library controls from this directory")
    args = parser.parse_args()
    if os.name != "nt":
        parser.error("build on the target Windows interpreter")
    loader_probes = ("weir-loader-probe.exe", "weir-user32-startup.exe")
    if args.browser_loader_probes and (not args.browser_proof or not all(
        (args.browser_loader_probes / name).is_file() for name in loader_probes
    )):
        parser.error("--browser-loader-probes requires --browser-proof and both compiled controls")
    if args.browser_node_dir and (not args.browser_proof or not all(
        (args.browser_node_dir / name).is_file() for name in ("node.exe", "LICENSE")
    )):
        parser.error("--browser-node-dir requires --browser-proof and a directory containing node.exe and LICENSE")
    project = Path(__file__).resolve().parents[1]
    destination = args.output.resolve()
    if not destination.is_relative_to(project) or destination.exists():
        parser.error("output must be a new directory inside the repository")
    runtime, wheels = destination / "runtime", destination / "wheels"
    runtime.mkdir(parents=True)
    wheels.mkdir()
    base = Path(sys.base_prefix)
    for pattern in ("python.exe", "python*.dll", "vcruntime*.dll", "LICENSE.txt"):
        for path in base.glob(pattern):
            shutil.copy2(path, runtime / path.name)
    for directory in ("DLLs", "Lib"):
        shutil.copytree(base / directory, runtime / directory, ignore=shutil.ignore_patterns("site-packages", "__pycache__", "*.pyc"))
    if args.browser_proof:
        configure_appcontainer_pipes(runtime)
    version = f"{sys.version_info.major}{sys.version_info.minor}"
    (runtime / f"python{version}._pth").write_text(".\nDLLs\nLib\nLib/site-packages\n", encoding="utf-8")
    dependencies = ["PyYAML", "cryptography"]
    pins = [f"{name}=={importlib.metadata.version(name)}" for name in dependencies]
    if args.browser_proof:
        # Chromium 159 passed the offline field read under the Windows Job limits.
        pins.append("playwright==1.65.2")
    subprocess.run([sys.executable, "-m", "pip", "download", "--only-binary=:all:", "--dest", str(wheels), *pins], check=True)
    subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--wheel-dir", str(wheels), str(project)], check=True)
    package = next(wheels.glob("lugos_weir-*.whl"))
    python = str(runtime / "python.exe")
    requirement = str(package) + ("[browser]" if args.browser_proof else "")
    subprocess.run([sys.executable, "-m", "pip", "--python", python, "install", "--no-index", "--find-links", str(wheels), requirement], check=True)
    subprocess.run([python, "-I", "-B", "-c", "import weir, yaml, cryptography, multiprocessing; print('isolated runtime imports passed')"], cwd=destination, check=True)
    if args.browser_proof:
        driver = runtime / "Lib" / "site-packages" / "playwright" / "driver"
        if args.browser_loader_probes:
            for name in loader_probes:
                shutil.copy2(args.browser_loader_probes / name, driver / name)
        if args.browser_node_dir:
            shutil.copy2(args.browser_node_dir / "node.exe", driver / "node.exe")
            shutil.copy2(args.browser_node_dir / "LICENSE", driver / "NODE-LICENSE.txt")
        if args.browser_loader_probes:
            verify_loader_controls(python, driver)
        env = {**os.environ, "PLAYWRIGHT_BROWSERS_PATH": str(runtime / "browsers")}
        env["PLAYWRIGHT_NODEJS_PATH"] = str(driver / "node.exe")
        subprocess.run([python, "-I", "-B", "-m", "playwright", "install", "--only-shell", "chromium"],
                       cwd=destination, env=env, check=True)
        verify_browser_path(runtime, Path(os.environ["ProgramData"]))
        subprocess.run([python, "-I", "-B", "-m", "weir.windows_browser_probe", "--desktop-control"],
                       cwd=destination, env=env, check=True)
    entries = [{"path": str(p.relative_to(runtime)).replace("\\", "/"), "sha256": hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(runtime.rglob("*")) if p.is_file()]
    (destination / "runtime-manifest.json").write_text(json.dumps({"schema_version": 1, "python": sys.version, "files": entries}, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"runtime": str(runtime), "files": len(entries), "dependencies": pins}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
