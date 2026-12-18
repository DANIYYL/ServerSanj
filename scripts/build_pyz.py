"""Build a standalone archive from pure-Python wheels and local sources."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zipapp

ROOT = Path(__file__).resolve().parent.parent


def build():
    with tempfile.TemporaryDirectory(prefix="servercheck-build-") as directory:
        stage = Path(directory) / "stage"
        subprocess.run([
            sys.executable, "-m", "pip", "install", "--only-binary=:all:", "--no-compile",
            "--target", str(stage), "-r", str(ROOT / "requirements.txt"),
        ], check=True)
        for name in ("servercheck", "lists"):
            shutil.copytree(ROOT / name, stage / name,
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        native = [path for path in stage.rglob("*") if path.suffix in {".so", ".pyd", ".dll", ".dylib"}]
        if native:
            raise RuntimeError("zipapp cannot load native extension modules: " + str(native))
        dist = ROOT / "dist"
        dist.mkdir(exist_ok=True)
        archive = dist / "servercheck.pyz"
        (stage / "__main__.py").write_text(
            "from servercheck.__main__ import main\nraise SystemExit(main())\n", encoding="utf-8",
        )
        zipapp.create_archive(stage, archive, interpreter="/usr/bin/env python3", compressed=True)
        print(archive)


if __name__ == "__main__":
    build()
