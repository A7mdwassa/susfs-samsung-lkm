#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pack a flashable KernelSU module for the Samsung LKM build.

Every .ko in --ko-dir is bundled and listed in `kmis`; the loader picks the one
matching the device kernel at boot.  The ZIP ships the module scripts, module.prop,
`kmis` and `kmi_override`, lib/<kmi>.ko, bin/*, webroot/** and source/*.c.
"""
import argparse
from pathlib import Path
import re
import zipfile

ROOT = Path(__file__).resolve().parents[1]

# A build artifact: two packs of the same inputs must hash the same.  1980-01-01
# is the earliest timestamp the ZIP format can store.
FIXED_MTIME = (1980, 1, 1, 0, 0, 0)


def zip_write(z, path, arcname, mode=0o644):
    info = zipfile.ZipInfo(arcname, date_time=FIXED_MTIME)
    info.external_attr = mode << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    info._compresslevel = 9
    z.writestr(info, Path(path).read_bytes())


def zip_writestr(z, arcname, data):
    info = zipfile.ZipInfo(arcname, date_time=FIXED_MTIME)
    info.external_attr = 0o644 << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    info._compresslevel = 9
    z.writestr(info, data)

# The loader reads the same list from `kmis` inside the ZIP.
SUPPORTED_KMIS = ("android13-5.15", "android14-6.1", "android15-6.6")

# The scripts the module needs on the device.
SCRIPTS = (
    "customize.sh",
    "emulated-soft-reboot.sh",
    "late-load.sh",
    "lib.sh",
    "post-mount.sh",
    "uninstall.sh",
)
TRAMPOLINE = "trampoline/susfs-lkm-unload.sh"

# The WebUI's management side: susfs-ctl answers the UI's JSON protocol, susfs-cmd carries the
# supercalls that have no /proc node.  Both are shipped, so the UI works on a fresh flash.
CTL = "susfs-ctl"
CMD = "susfs-cmd"
# The plan helper is the same kind of management-side binary: susfs-ctl hands the plan verbs
# to it, so it has to sit next to the script.
PLAN = "susfs-plan"

# Built by `pnpm build` in webui/; the manager serves this directory as the module's WebUI root.
WEBROOT = "webroot"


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
    ap.add_argument("--cmd", default=str(ROOT / "out" / "susfs-cmd"),
                    help="path to the built susfs-cmd binary (aarch64 static)")
    ap.add_argument("--plan", default=str(ROOT / "out" / "susfs-plan"),
                    help="path to the built susfs-plan binary (aarch64 static)")
    ap.add_argument("--webroot", default=str(ROOT / "webroot"),
                    help="directory holding the built WebUI (index.html + assets/)")
    ap.add_argument("--tag", required=True, help="release tag, used as the module version")
    ap.add_argument("--out", required=True, help="output ZIP path")
    ap.add_argument("--kmi-override", default=None,
                    help="force this packaged KMI at install/load time; written as kmi_override")
    args = ap.parse_args()
    # module.prop is one key per line, so a newline in the tag would add a line of its own.
    if not args.tag or any(ord(c) < 0x20 for c in args.tag):
        raise SystemExit(f"--tag must be a non-empty single line: {args.tag!r}")

    ko_dir = Path(args.ko_dir)
    insmod = Path(args.insmod)
    probe = Path(args.probe)
    log = Path(args.log)
    cmd = Path(args.cmd)
    plan = Path(args.plan)
    webroot = Path(args.webroot)
    # The build writes <kmi>_susfs_samsung_lkm.ko; the ZIP stores
    # susfs_samsung_lkm-<kmi>.ko.
    kos = sorted(ko_dir.glob("*_susfs_samsung_lkm.ko"))
    if not kos:
        raise SystemExit(f"no <kmi>_susfs_samsung_lkm.ko in {ko_dir}")
    ctl = ROOT / "bin" / CTL
    for path, what in ((insmod, "loader"), (probe, "probe"), (log, "log collector"),
                       (cmd, "supercall helper"), (plan, "plan helper"),
                       (ctl, "UI control script")):
        if not path.is_file():
            raise SystemExit(f"{what} not found: {path}")
    if not (webroot / "index.html").is_file():
        raise SystemExit(f"WebUI not built: {webroot / 'index.html'} is missing "
                         "(run `pnpm build` in webui/)")

    kmis = [p.name[: -len("_susfs_samsung_lkm.ko")] for p in kos]
    # A failed KMI leaves the others in --ko-dir; a partial ZIP boots into
    # "no module for this kernel" with nothing in the log to explain it.
    missing = [k for k in SUPPORTED_KMIS if k not in kmis]
    if missing:
        raise SystemExit(f"missing .ko for {', '.join(missing)} in {ko_dir} "
                         f"(found {', '.join(kmis) or 'none'})")
    for kmi in kmis:
        # module/kmi.sh splits a KMI on the last hyphen, so this is the only usable shape.
        if not re.fullmatch(r"android[0-9]+-[0-9]+(?:\.[0-9]+)*", kmi):
            raise SystemExit(f"unexpected KMI name {kmi!r} in {ko_dir}: expected "
                             f"android<release>-<kernel>_susfs_samsung_lkm.ko")
    # A forced KMI is only useful when this ZIP actually carries its .ko: the scripts would fall
    # back to detection otherwise, which is not what choosing one means.
    if args.kmi_override is not None and args.kmi_override not in kmis:
        raise SystemExit(f"--kmi-override {args.kmi_override!r} is not one of {kmis}")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        for name in SCRIPTS:
            zip_write(z, ROOT / "module" / name, name)
        zip_write(z, ROOT / "module" / TRAMPOLINE, TRAMPOLINE)
        zip_writestr(z, "module.prop", module_prop(args.tag))
        zip_writestr(z, "kmis", "".join(k + "\n" for k in kmis))
        # Always written: the scripts read it on every boot, and an empty file is the normal
        # "automatic detection" case, not a missing-file case.
        zip_writestr(z, "kmi_override", args.kmi_override + "\n" if args.kmi_override else "")
        zip_write(z, insmod, "bin/susfs_insmod", 0o755)
        zip_write(z, probe, "bin/susfs_probe", 0o755)
        zip_write(z, cmd, "bin/" + CMD, 0o755)
        zip_write(z, ctl, "bin/" + CTL, 0o755)
        zip_write(z, plan, "bin/" + PLAN, 0o755)
        zip_write(z, log, "bin/susfs-log", 0o755)
        # Sorted so two packs of the same build produce the same archive.
        for asset in sorted(p for p in webroot.rglob("*") if p.is_file()):
            arcname = asset.relative_to(webroot).as_posix()
            zip_write(z, asset, "webroot/" + arcname,
                      0o755 if arcname.endswith(".sh") else 0o644)
        for p, kmi in zip(kos, kmis):
            zip_write(z, p, "lib/susfs_samsung_lkm-" + kmi + ".ko")
        zip_write(z, ROOT / "tools" / "susfs_probe.c", "source/susfs_probe.c")
        zip_write(z, ROOT / "tools" / "susfs_cmd.c", "source/susfs_cmd.c")
        zip_write(z, ROOT / "tools" / "susfs_plan.c", "source/susfs_plan.c")
        zip_write(z, ROOT / "LICENSE", "LICENSE")
    print(out)


if __name__ == "__main__":
    main()
