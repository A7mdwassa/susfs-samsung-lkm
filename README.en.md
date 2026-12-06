[中文](README.md)

# susfs-samsung-lkm

A loadable kernel module (LKM) port of SUSFS for Samsung RKP/KDP/DEFEX devices: susfs hiding
without recompiling the kernel, alongside a late-loaded KernelSU.

Based on [inforcqb/susfs4ksu-lkm](https://github.com/inforcqb/susfs4ksu-lkm) ;
feature source [susfs4ksu](https://gitlab.com/simonpunk/susfs4ksu).

## Usage

Each release provides:

- `susfs_samsung_lkm-<kmi>.ko` -- one per kernel KMI.
- `susfs-lkm-module-<tag>-arm64.zip` -- KernelSU module: flash it in a manager, then **soft reboot**;
  `late-load.sh` picks the ko for `/proc/sys/kernel/osrelease` and loads it with `expose_proc=1`
  (loading only, no susfs rules; skipped if susfs is already present). A hard reboot removes both
  modules - rerun the late-load flow.

Manual load / unload:

```sh
insmod susfs_samsung_lkm.ko   # non-KernelSU devices: use the shipped bin/susfs_insmod
rmmod susfs_samsung_lkm
```

The `/proc/susfs_*` control nodes: see [PROC_INTERFACES.en.md](PROC_INTERFACES.en.md).

## Repository layout

| Directory | Contents |
|---|---|
| `kernel/` | Module sources. `susfs_*.c` are the feature layers; `susfs_rkp.c` and `susfs_arm64.h` hold the branch patcher and the AArch64 instruction tests; `kallrecon/lib/` is the vendored symbol resolver (only `lib/` is compiled) |
| `tools/` | Build-time tools. `build-loader.sh` builds `bin/susfs_insmod`; `pack_module.py` builds the module zip; `susfs_insmod.c`, `susfs_probe.c`, `susfs_cmd.c` and `susfs_plan.c` are the sources for the loader, the status probe, `susfs-ctl` and the plan engine, and the last three ship as `source/` inside the zip |
| `module/` | KernelSU module skeleton. `module.prop`, `customize.sh`, `post-mount.sh`, `late-load.sh`, `lib.sh`, `uninstall.sh`, `emulated-soft-reboot.sh`, `trampoline/` |
| `bin/` | Prebuilt aarch64 static binaries. `susfs_insmod` rewrites relocations and loads the ko; `susfs_probe` reads `/proc/susfs_status` |

Build: `./build.sh`, which builds all KMIs inside the DDK container.

## Module status

The description on the manager's module card shows the current state (the ladder is
`status_refresh()` in `module/lib.sh`):

| State | Meaning |
|---|---|
| `Worldline Shifting...` | freshly installed, never activated |
| `< 0%` | disabled / pending removal; or left behind by an uninstall |
| `0.571024%` | a load was attempted and did not land; or the ko is in the kernel with nothing armed |
| `0.409431%` | partially armed; or the state cannot be read |
| `1.130205%` | every layer armed, but not on the branch-patch route |
| `1.048596%` | every layer armed, on the branch-patch route |

## License

GPL-3.0. For technical research and study only, use at your own risk.
