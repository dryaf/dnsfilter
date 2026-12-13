"""Build or reproduce the Linux download archives without deploying anything."""

import argparse
import filecmp
import gzip
import hashlib
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[1]
ARCHES = ("amd64", "arm64")
STATIC_FILES = ("LICENSE", "Containerfile", ".dockerignore", "packaging/INSTALL.md", "packaging/config.example.yml")


def go(env, *args):
    return subprocess.check_output(["go", *args], env=env, cwd=ROOT, text=True).strip()


def notices(env):
    # Include only modules linked into this target. Never archive local module paths.
    template = "{{if and .Module (not .Module.Main)}}{{.Module.Path}}@{{.Module.Version}}\t{{.Module.Dir}}{{end}}"
    modules = go(env, "list", "-mod=readonly", "-deps", "-f", template, "./service")
    parts = []
    for line in sorted(set(modules.splitlines())):
        module, directory = line.split("\t")
        root = Path(directory)
        if not (root / "LICENSE").is_file() or module.endswith("@"):
            raise SystemExit(f"Missing dependency version or license for {module}")
        for path in sorted(root.iterdir()):
            if path.name.startswith(("LICENSE", "NOTICE")) and path.is_file():
                parts.append(f"{module} / {path.name}\n\n".encode() + path.read_bytes())
    goroot = Path(go(env, "env", "GOROOT"))
    for name in ("LICENSE", "PATENTS"):
        parts.append(f"Go / {name}\n\n".encode() + (goroot / name).read_bytes())
    return b"\n\n".join(parts)


def archive(stage, version, arch):
    env = dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOAMD64="v1",
               GOARM64="v8.0", GOFLAGS="", GOWORK="off", GOEXPERIMENT="")
    binary = stage / "dns-filter"
    go(env, "build", "-mod=readonly", "-trimpath", "-ldflags=-s -w", "-o", str(binary), "./service")
    metadata = go(env, "version", "-m", str(binary)).splitlines()
    settings = {line.strip().split("\t")[-1] for line in metadata if line.strip().startswith("build\t")}
    if not {"GOOS=linux", f"GOARCH={arch}", "CGO_ENABLED=0"}.issubset(settings):
        raise SystemExit(f"Unexpected build settings for {arch}")
    files = {Path(path).name: (ROOT / path).read_bytes() for path in STATIC_FILES}
    files["dns-filter"] = binary.read_bytes()
    files["THIRD-PARTY.txt"] = notices(env)
    metadata[0] = f"dnsfilter {version} " + metadata[0].removeprefix(f"{binary}: ")
    files["BUILD.txt"] = ("\n".join(metadata) + "\n").encode()
    name = f"dnsfilter-{version}-linux-{arch}"
    path = stage / f"{name}.tar.gz"
    with path.open("wb") as out, gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=6) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            for filename, data in sorted(files.items()):
                entry = tarfile.TarInfo(f"{name}/{filename}")
                entry.size = len(data)
                entry.mode = 0o755 if filename == "dns-filter" else 0o644
                tar.addfile(entry, io.BytesIO(data))
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("build", "verify"))
    parser.add_argument("--wireguard", action="store_true", help="also rehearse upgrade and rollback after verification")
    args = parser.parse_args()
    if args.wireguard and args.action != "verify":
        parser.error("--wireguard requires verify")
    version = (ROOT / "service/VERSION").read_text().strip()
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", version):
        raise SystemExit("Expected vMAJOR.MINOR.PATCH in service/VERSION")
    output = ROOT / "build/dist" / version
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp)
        archives = {arch: archive(stage, version, arch) for arch in ARCHES}
        sums = stage / "SHA256SUMS"
        sums.write_text("".join(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                                for p in archives.values()))
        artifacts = [*archives.values(), sums]
        if output.is_dir() and set(output.iterdir()) - {output / p.name for p in artifacts}:
            raise SystemExit(f"Unexpected files in {output}. Keep only the two archives and SHA256SUMS here.")
        if args.action == "build":
            output.mkdir(exist_ok=True)
            for path in artifacts:
                path.replace(output / path.name)
            print(output)
            print((output / "SHA256SUMS").read_text(), end="")
            return

        for path in artifacts:
            target = output / path.name
            if target.is_symlink() or not target.is_file() or not filecmp.cmp(path, target, shallow=False):
                raise SystemExit(f"Missing or different from fresh build: {target}")
            print(f"Verified {target.name}", flush=True)
        host = go(os.environ, "env", "GOHOSTARCH")
        if host not in ARCHES or go(os.environ, "env", "GOHOSTOS") != "linux":
            raise SystemExit("Runtime verification requires Linux amd64 or arm64")
        # Run only the locally reproduced archive, never a downloaded executable.
        subprocess.run([sys.executable, "tests/release_test.py", str(archives[host]), version, host],
                       cwd=ROOT, check=True)
        if args.wireguard:
            subprocess.run([sys.executable, "tests/wireguard_test.py", str(archives[host])],
                           cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
