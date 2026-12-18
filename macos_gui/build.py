"""Build, sign and smoke-test a native-architecture macOS desktop archive."""

import hashlib
import importlib.metadata
import os
import platform
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
DIST = HERE / "dist"
sys.path.insert(0, str(ROOT / "src"))

from pyvpn.macos_gui import VERSION


def run(*args, **kwargs):
    subprocess.run(args, check=True, **kwargs)


def verify(app: Path, arch: str) -> None:
    run("codesign", "--verify", "--deep", "--strict", app)
    executable = app / "Contents/MacOS/pyvpn"
    run("lipo", executable, "-verify_arch", arch)
    # Verify all bundled Mach-O slices, including Tcl/Tk and cryptography.
    for path in (app / "Contents").rglob("*"):
        if path.is_symlink() or not path.is_file():
            continue
        with path.open("rb") as f:
            if f.read(4) not in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
                continue
        output = subprocess.check_output(["otool", "-arch", arch, "-l", path], text=True)
        versions = re.findall(r"(?:\bminos|LC_VERSION_MIN_MACOSX\s+cmdsize \d+\s+version)\s+([\d.]+)", output)
        if not versions or any(tuple(map(int, v.split(".")[:2])) > (12, 0) for v in versions):
            raise RuntimeError(f"incompatible deployment target: {path} {versions}")
    run(executable, "--smoke-test", timeout=60, env={"HOME": str(app.parent), "PATH": "/usr/bin:/bin"})


def licenses(folder: Path) -> None:
    folder.mkdir()
    for package in ("cryptography", "cffi", "pycparser", "pyinstaller"):
        dist = importlib.metadata.distribution(package)
        for item in dist.files or ():
            if item.name.upper().startswith(("LICENSE", "COPYING")):
                shutil.copyfile(dist.locate_file(item), folder / f"{package}-{item.name}")
    python_license = Path(os.__file__).parent / "LICENSE.txt"
    if python_license.exists():
        shutil.copyfile(python_license, folder / "python-LICENSE.txt")
    import tkinter

    interp = tkinter.Tcl()
    tcl = Path(interp.eval("info library"))
    for library in (tcl, tcl.parent / tcl.name.replace("tcl", "tk")):
        if (library / "license.terms").exists():
            shutil.copyfile(library / "license.terms", folder / f"{library.name}-license.terms")


def build(work: Path, arch: str) -> None:
    name = f"pyvpn-macos-{arch}-{VERSION}"
    package = work / name
    icon = work / "pyvpn.icns"
    run("swift", HERE / "icon.swift", work / "pyvpn.iconset")
    run("iconutil", "-c", "icns", work / "pyvpn.iconset", "-o", icon)
    run(
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--noupx",
        "--onedir", "--windowed", "--name", "pyvpn", "--icon", icon,
        "--osx-bundle-identifier", "io.github.penghanli.pyvpn", "--target-architecture", arch,
        "--paths", ROOT / "src", "--distpath", work / "frozen", "--workpath", work / "build",
        "--specpath", work, HERE / "entrypoint.py",
    )
    package.mkdir()
    app = package / "pyvpn.app"
    (work / "frozen/pyvpn.app").rename(app)
    plist = app / "Contents/Info.plist"
    info = plistlib.loads(plist.read_bytes())
    version, revision = VERSION.split("-r")
    info.update(CFBundleShortVersionString=version, CFBundleVersion=revision,
                LSMinimumSystemVersion="12.0", NSHighResolutionCapable=True)
    plist.write_bytes(plistlib.dumps(info))
    run("codesign", "--force", "--deep", "--sign", "-", "--timestamp=none", app)
    for path in (HERE / "README.md", HERE / "THIRD_PARTY_NOTICES.txt", ROOT / "offline_release/LICENSE.txt"):
        shutil.copy2(path, package)
    licenses(package / "licenses")
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    (package / "BUILD-INFO.txt").write_text(
        f"{name}\ncommit: {revision}\nPython: {platform.python_version()}\n"
        f"PyInstaller: {importlib.metadata.version('pyinstaller')}\n"
        f"cryptography: {importlib.metadata.version('cryptography')}\n",
        encoding="utf-8",
    )
    archive = work / f"{name}.zip"
    run("ditto", "-c", "-k", "--keepParent", package, archive)
    extracted = work / "Mac smoke test"
    run("ditto", "-x", "-k", archive, extracted)
    verify(extracted / name / "pyvpn.app", arch)
    DIST.mkdir(exist_ok=True)
    shutil.copyfile(archive, DIST / archive.name)
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (DIST / f"{archive.name}.sha256").write_text(f"{digest}  {archive.name}\n", encoding="ascii")


if __name__ == "__main__":
    if sys.platform != "darwin" or platform.machine() not in ("arm64", "x86_64"):
        raise SystemExit("Build on a Mac with a native Python 3.12 interpreter.")
    os.environ["MACOSX_DEPLOYMENT_TARGET"] = "12.0"
    with tempfile.TemporaryDirectory(prefix="pyvpn-build-") as directory:
        build(Path(directory), platform.machine())
