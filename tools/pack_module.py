#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pack a flashable KernelSU module for the Samsung LKM build.

This is the Samsung packer, not the upstream one: the module id, the loader
scripts, the module.prop and the provenance schema all describe the late-load
SUSFS loader for Samsung RKP kernels, and the ZIP carries the two binaries the
scripts call (`susfs_insmod` and `susfs_probe`) plus the probe's source, because
the probe is GPL and is built from this tree rather than shipped as a blob.

Every .ko in --ko-dir is bundled and listed in `kmis`; the loader picks the one
matching the device kernel at boot.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile

ROOT = Path(__file__).resolve().parents[1]

# Every entry is stamped with this instead of its on-disk mtime: the ZIP is a
# build artifact and two packs of the same inputs must hash the same, otherwise
# the sha256 in samsung.lock.json identifies the moment of packing and not the
# build.  1980-01-01 00:00 is the earliest timestamp the ZIP format can store.
FIXED_MTIME = (1980, 1, 1, 0, 0, 0)


def zip_write(z, path, arcname):
    info = zipfile.ZipInfo(arcname, date_time=FIXED_MTIME)
    info.external_attr = 0o644 << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    z.writestr(info, Path(path).read_bytes())


def zip_writestr(z, arcname, data):
    info = zipfile.ZipInfo(arcname, date_time=FIXED_MTIME)
    info.external_attr = 0o644 << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    z.writestr(info, data)

# The KMIs this tree builds.  The loader reads the same list from `kmis` inside
# the ZIP, so a KMI added here must also be buildable by _build_all.sh.
SUPPORTED_KMIS = ("android13-5.15", "android14-6.1", "android15-6.6")

# The scripts the module needs on the device.  late-load.sh is the entry point
# post-fs-data.sh used to be; the trampoline is what uninstall.sh runs.
SCRIPTS = (
    "customize.sh",
    "emulated-soft-reboot.sh",
    "late-load.sh",
    "lib.sh",
    "post-mount.sh",
    "uninstall.sh",
)
TRAMPOLINE = "trampoline/susfs-lkm-unload.sh"


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def module_prop(tag):
    """The tree's module.prop with the version line replaced by the release tag.

    versionCode is deliberately left alone: the module is a loader, the code
    tracks the loader's own revisions, and the tag is what changes per release.
    """
    text = (ROOT / "module" / "module.prop").read_text(encoding="utf-8")
    lines = []
    for line in text.splitlines():
        if line.startswith("version="):
            lines.append(f"version={tag}")
        else:
            lines.append(line)
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ko-dir", default=str(ROOT / "out"),
                    help="directory holding susfs_samsung_lkm-*.ko (default: out)")
    ap.add_argument("--insmod", default=str(ROOT / "bin" / "susfs_insmod"),
                    help="path to the susfs_insmod binary")
    ap.add_argument("--probe", required=True,
                    help="path to the built susfs_probe binary (aarch64 static)")
    ap.add_argument("--log", default=str(ROOT / "bin" / "susfs-log"),
                    help="path to the susfs-log collector script")
    ap.add_argument("--tag", required=True, help="release tag, used as the module version")
    ap.add_argument("--out", required=True, help="output ZIP path")
    ap.add_argument("--sha", default="", help="commit the module was built from")
    ap.add_argument("--run-id", default="", help="build workflow run id")
    ap.add_argument("--ddk-images", default="",
                    help="file holding the JSON list of DDK image references")
    args = ap.parse_args()
    # module.prop is one key per line, so a newline in the tag would add a line of its own.
    if not args.tag or any(ord(c) < 0x20 for c in args.tag):
        raise SystemExit(f"--tag must be a non-empty single line: {args.tag!r}")

    ko_dir = Path(args.ko_dir)
    insmod = Path(args.insmod)
    probe = Path(args.probe)
    log = Path(args.log)
    # The build writes <kmi>_susfs_samsung_lkm.ko; the ZIP stores the KMI the
    # loader's kmi.sh expects, which is the same string with the module name
    # moved in front of it.
    kos = sorted(ko_dir.glob("*_susfs_samsung_lkm.ko"))
    if not kos:
        raise SystemExit(f"no <kmi>_susfs_samsung_lkm.ko in {ko_dir}")
    for path, what in ((insmod, "loader"), (probe, "probe"), (log, "log collector")):
        if not path.is_file():
            raise SystemExit(f"{what} not found: {path}")

    kmis = [p.name[: -len("_susfs_samsung_lkm.ko")] for p in kos]
    # A build that failed on one KMI leaves the other .ko files in --ko-dir, and
    # a ZIP missing a KMI boots into "no module for this kernel" on that device
    # with nothing in the log to explain it.  Refuse to pack a partial set.
    missing = [k for k in SUPPORTED_KMIS if k not in kmis]
    if missing:
        raise SystemExit(f"missing .ko for {', '.join(missing)} in {ko_dir} "
                         f"(found {', '.join(kmis) or 'none'})")
    for kmi in kmis:
        # module/kmi.sh splits a KMI on the last hyphen, so this is the only usable shape.
        if not re.fullmatch(r"android[0-9]+-[0-9]+(?:\.[0-9]+)*", kmi):
            raise SystemExit(f"unexpected KMI name {kmi!r} in {ko_dir}: expected "
                             f"android<release>-<kernel>_susfs_samsung_lkm.ko")

    ddk_images = []
    if args.ddk_images:
        ddk_images = json.loads(Path(args.ddk_images).read_text())
        if not isinstance(ddk_images, list):
            raise SystemExit(f"ddk images file is not a JSON list: {args.ddk_images}")

    provenance = {
        "repository": "https://github.com/yettocom/susfs-lkm-L-L-module",
        "tag": args.tag,
        "github_sha": args.sha or None,
        "github_run_id": int(args.run_id) if args.run_id.isdigit() else None,
        "architecture": "arm64",
        "load_stage": "late-load",
        "supported_kmis": kmis,
        "ddk_images": ddk_images,
        "build_flag": "SUSFS_SAMSUNG_NO_PATCH_TEXT=1",
        # The loader and the probe are both built from this tree; the probe's
        # source ships with the ZIP so the binary stays rebuildable.
        "assets_sha256": {p.name: sha256(p) for p in kos}
        | {"susfs_insmod": sha256(insmod), "susfs_probe": sha256(probe)},
    }

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
        for name in SCRIPTS:
            zip_write(z, ROOT / "module" / name, name)
        zip_write(z, ROOT / "module" / TRAMPOLINE, TRAMPOLINE)
        zip_writestr(z, "module.prop", module_prop(args.tag))
        zip_writestr(z, "kmis", "".join(k + "\n" for k in kmis))
        zip_write(z, insmod, "bin/susfs_insmod")
        zip_write(z, probe, "bin/susfs_probe")
        zip_write(z, log, "bin/susfs-log")
        for p, kmi in zip(kos, kmis):
            zip_write(z, p, "lib/susfs_samsung_lkm-" + kmi + ".ko")
        zip_write(z, ROOT / "tools" / "susfs_probe.c", "source/susfs_probe.c")
        zip_write(z, ROOT / "LICENSE", "LICENSE")
        zip_writestr(z, "provenance.json", json.dumps(provenance, indent=2) + "\n")
    print(out)
    print("sha256:", sha256(out))


if __name__ == "__main__":
    main()
