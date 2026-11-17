[中文](PROC_INTERFACES.md)

# Appendix: `/proc` control interfaces

## Overview

Every `/proc` node this module (`susfs_samsung_lkm`) creates. There are **11**: nine writable, two read-only. What they hold is kept in step with the `reboot(2)` supercall, so the loader scripts and the manager read the same state.

This document covers the interfaces only — what each node prints, what you write to it, what every field means. The machinery behind them (branch patching, the LSM carrier, the KDP credential pair) lives in `SAMSUNG.md`.

## Contents

- [Appendix A Node summary](#appendix-a-node-summary)
- [Appendix B Common conventions](#appendix-b-common-conventions)
- [Appendix C Node by node](#appendix-c-node-by-node)
  - [C.1 `/proc/susfs_kstat`](#c1-procsusfs_kstat)
  - [C.2 `/proc/susfs_opath`](#c2-procsusfs_opath)
  - [C.3 `/proc/susfs_status`](#c3-procsusfs_status)
  - [C.4 `/proc/susfs_open_redirect`](#c4-procsusfs_open_redirect)
  - [C.5 `/proc/susfs_enable_log`](#c5-procsusfs_enable_log)
  - [C.6 `/proc/susfs_log`](#c6-procsusfs_log)
  - [C.7 `/proc/susfs_avc_spoof`](#c7-procsusfs_avc_spoof)
  - [C.8 `/proc/susfs_hide_modules`](#c8-procsusfs_hide_modules)
  - [C.9 `/proc/susfs_hide_mounts`](#c9-procsusfs_hide_mounts)
  - [C.10 `/proc/susfs_path`](#c10-procsusfs_path)
  - [C.11 `/proc/susfs_map`](#c11-procsusfs_map)
- [Appendix D sysfs parameters](#appendix-d-sysfs-parameters)
- [Appendix E Known boundaries](#appendix-e-known-boundaries)

> **Note**　A write returns `len` on success and a negative errno on failure. `echo` cannot see either; check `$?` in a script, or `printf` and then read `/proc/susfs_log`.

> **Note**　The nodes are created only when the sus_path LSM layer comes up. When it does not, these paths **do not exist** — they are not empty tables.

## Appendix A Node summary

**Table 1**　`/proc` nodes

| Node | Purpose | Write commands | Read-only |
|---|---|---|---|
| [`/proc/susfs_kstat`](#c1-procsusfs_kstat) | Spoof `stat()`/`statx()`/`maps` results | `add_sus_kstat` / `add_sus_kstat_statically` / `update_sus_kstat` / `update_sus_kstat_full_clone` / `del` / `clear` | No |
| [`/proc/susfs_opath`](#c2-procsusfs_opath) | `O_PATH` coverage self-check on hidden paths | — | **Yes** |
| [`/proc/susfs_status`](#c3-procsusfs_status) | Module self-report: which route, which layers came up | — | **Yes** |
| [`/proc/susfs_open_redirect`](#c4-procsusfs_open_redirect) | `open()` redirection, including the reverse faces (`d_path`/`statfs`/`maps`/`fdinfo`) | `add_open_redirect` / `del` / `clear` | No |
| [`/proc/susfs_enable_log`](#c5-procsusfs_enable_log) | Runtime log switch | `0` / `1` | No |
| [`/proc/susfs_log`](#c6-procsusfs_log) | This boot's log ring (256 lines) | Any write clears it | No |
| [`/proc/susfs_avc_spoof`](#c7-procsusfs_avc_spoof) | Hide SELinux AVC audit lines | `0` / `1` | No |
| [`/proc/susfs_hide_modules`](#c8-procsusfs_hide_modules) | Drop **other kernel modules** from `/proc/modules` by name | `add <name>` / `del <name>` / `set <name>…` / `clear` | No |
| [`/proc/susfs_hide_mounts`](#c9-procsusfs_hide_mounts) | Which mounts count as ours (drives the hidden mount set) | `add <prefix>` / `del <prefix>` / `set <prefix>…` / `reset` / `clear` | No |
| [`/proc/susfs_path`](#c10-procsusfs_path) | sus_path rule table — **`cat` is the listing** | `add <path>` / `del <path>` / `clear` | No |
| [`/proc/susfs_map`](#c11-procsusfs_map) | Hide by **inode** | `add <path>` / `del <path>` / `clear` | No |

## Appendix B Common conventions

**Table 2**　Conventions shared by every node

| Item | Convention |
|---|---|
| Return value | `len` on success, negative errno on failure |
| Creation | Only when the sus_path LSM layer comes up |
| Permissions | `0777`; non-root callers get `ENOENT` from the LSM layer, and each handler checks for root again |
| Synchronisation | Node state is kept in step with the `reboot(2)` supercall |
| Empty table | Most nodes print `(empty)`; `susfs_path` is the exception (only the statistics header remains) |

## Appendix C Node by node

### C.1 `/proc/susfs_kstat`

Register a path so an app's `stat()`/`statx()`/`maps` see the inode and timestamps recorded at registration time.

**Read**: one line per rule, a `maps:` line, one line per stat syscall number (native and 32-bit tables separately), a summary line for uncovered numbers, and the dirent filter's counters.

```
/data/local/tmp/procdoc/target ino=981881 dev=65099 flags=0xff3 [ino=981881 dev=65099 nlink=1 size=2 atime=1789400211.918607439 mtime=1789400211.930607439 ctime=1789400211.946607439 blocks=8 blksize=4096]
maps: armed=1 hits=0 rewrites=0
stat nr newfstatat       (79): ok=3 rw=2 | err=0 nobuf=0 empty=0 gate=0 lookup=1 noflag=0 uacc=0 narrow=0
stat nr fstat            (80): ok=1 rw=1 | err=0 nobuf=0 empty=0 gate=0 lookup=0 noflag=0 uacc=0 narrow=0
stat nr statx            (291): ok=0 rw=0 | err=0 nobuf=0 empty=0 gate=0 lookup=0 noflag=0 uacc=0 narrow=0
stat nr stat/compat     (106): ok=0 rw=0 | err=0 nobuf=0 empty=0 gate=0 lookup=0 noflag=0 uacc=0 narrow=0
stat nr fstatat64/compat(327): ok=0 rw=0 | err=0 nobuf=0 empty=0 gate=0 lookup=0 noflag=0 uacc=0 narrow=0
stat nr statx/compat    (397): ok=0 rw=0 | err=0 nobuf=0 empty=0 gate=0 lookup=0 noflag=0 uacc=0 narrow=0
stat unlisted-nr hits=0 (stat-range numbers the dispatcher did not know: last 8 seen: 0 0 0 0 0 0 0 0)
  dirent (via the stat layer's entries): l64=0 compat=0 | no-filter(l64=0 compat=0) bad-ret(l64=0 compat=0) null-buf(l64=0 compat=0) no-rule(l64=0 compat=0) rewrite-fail=0 all-hidden=0 pending=0
```

**Table 3**　kstat read lines

| Line | Meaning |
|---|---|
| `<path> ino=… dev=… flags=… [spoofed values]` | The outer fields are the registered target; the brackets hold the spoofed values |
| `maps: armed= hits= rewrites=` | The `maps`-line rewrite probe: installed, how often it matched, how often it actually rewrote |
| `stat nr <name> (<number>): ok= rw= \| …` | Counters for one stat syscall number, see Table 4 |
| `stat unlisted-nr hits=` | Numbers inside the stat range that are not covered; the last 8 seen are replayed |
| `dirent (via the stat layer's entries): …` | Counters for the dirent filter riding the stat layer's table entries |

**Table 4**　Counters on a `stat nr` line

| Field | Meaning |
|---|---|
| `ok` | Matched a registered rule |
| `rw` | Actually rewrote the user buffer |
| `err` | The original syscall returned an error |
| `nobuf` | No user buffer |
| `empty` | The registration table is empty |
| `gate` | Refused by the gate (caller is not an app) |
| `lookup` | No rule found |
| `noflag` | Matched a rule but not the flag being asked for |
| `uacc` | `copy_to_user` failed |
| `narrow` | Narrow write-back |

"Registered" and "actually hit" are therefore separable. Lines whose name carries a `/compat` suffix belong to the 32-bit table.

**Coverage**: **14 sites** across the native and AArch32 (32-bit) syscall tables — the whole stat family on both (`newfstatat` / `fstat` / `statx` plus `stat64` / `lstat64` / `fstat64` / `fstatat64` / `stat` / `lstat` / `fstat`) and `getdents64` / `getdents`. AArch32's `stat()` / `lstat()` / `fstat()` have been covered since r18.1. Numbers outside the set still land in `stat unlisted-nr hits=`.

**Write**:

```sh
echo "add_sus_kstat /data/local/tmp/x"                       > /proc/susfs_kstat
echo "add_sus_kstat_statically /data/local/tmp/x 1 2 3 4 5 6 7 8 9 10 11 12" > /proc/susfs_kstat
echo "update_sus_kstat /data/local/tmp/x"                    > /proc/susfs_kstat
echo "update_sus_kstat_full_clone /data/local/tmp/x"         > /proc/susfs_kstat
echo "del /data/local/tmp/x"                                 > /proc/susfs_kstat
echo clear                                                   > /proc/susfs_kstat
```

**Table 5**　kstat write commands

| Command | Semantics |
|---|---|
| `add_sus_kstat <path>` | Record the path's **current** stat as the spoofed value (`KSTAT_AUTO_SPOOF`). Use before a bind mount / overlay, then `update_sus_kstat` |
| `add_sus_kstat_statically <path> <12 numbers>` | Set each field explicitly; `default` keeps the current value and leaves that field unspoofed |
| `update_sus_kstat <path>` | Re-resolve the path and refresh only `target_ino`/`target_dev`; the spoofed values stay |
| `update_sus_kstat_full_clone <path>` | Same, plus set the spoof bits for `NLINK`/`SIZE` |
| `del <path>` | Remove one rule by target path |
| `clear` | Remove all |

The 12 fields after `add_sus_kstat_statically` are, in order: `ino dev nlink size atime_sec atime_nsec mtime_sec mtime_nsec ctime_sec ctime_nsec blocks blksize`.

> **Note**　`add_sus_kstat <path>` records the **current** stat, which makes the file look like itself — `stat()` and `maps` are identical before and after adding the rule. That is how it is meant to be used (add, then overlay, then update), not a failure to take effect.

### C.2 `/proc/susfs_opath`

Coverage self-check for `open(..., O_PATH)` on sus_path hidden paths. **Read-only**.

**Read**: one line per intercepted entry, then a summary line.

```
[1] opath/openat nr=56 nr_compat=0 installed=1 wrapper=ffffffc0… orig=ffffffc0… orig_compat=0000000000000000
[2] opath/openat2 nr=437 nr_compat=0 installed=1 wrapper=… orig=… orig_compat=0000000000000000
[3] opath/compat openat2 nr=-1 nr_compat=437 installed=1 wrapper=… orig=0000000000000000 orig_compat=…
[4] opath/compat open nr=-1 nr_compat=5 installed=1 wrapper=… orig=0000000000000000 orig_compat=…
[5] opath/compat openat nr=-1 nr_compat=322 installed=1 wrapper=… orig=0000000000000000 orig_compat=…
seen=4940 opath=1078 hidden=5 deny=5 err=0 (opath_test=0 opath_dump=0)
```

**Table 6**　opath read fields

| Field | Meaning |
|---|---|
| `installed=1` | This entry is intercepted |
| `orig` | The value before interception; restored on unload |
| `nr=-1` | Present only in the 32-bit table, whose number is in `nr_compat` |
| `seen` | Times called |
| `opath` | Of those, how many were genuinely `O_PATH` |
| `hidden` | How many matched a sus_path rule |
| `deny` | How many had the descriptor taken away and got `-ENOENT` |
| `err` | Internal errors |

**Parameters** (see [Appendix D](#appendix-d-sysfs-parameters)): `opath_test` installs only entry N, `opath_dump` prints without intercepting.

### C.3 `/proc/susfs_status`

**Read-only**. The module's self-report; the loader scripts use it to tell which "world line" the module is on.

```
susfs_version=v2.3.0
susfs_variant=GKI
susfs_implementation=lkm
route=branch
total=18 armed=18
denied=3 last_denied=sus_path.c:1204
owner=qemu
rkp_query=is_rkp_ro_buffer+is_kdp_protect_addr
rkp_sys_call_table=ffffffc009e57540 ro=1 kdp=0
rkp_security_hook_heads=ffffffc00a1b2000 ro=1 kdp=1
rkp_aarch64_insn_patch_text=ffffffc008548698 ro=0 kdp=0
layer rkp_branch up
layer ksu_umount_gate up
layer lsm_hook up
...
```

**Table 7**　`/proc/susfs_status` fields

| Field | Meaning |
|---|---|
| `susfs_version=` | The protocol version reported to the manager over the supercall; the manager's `classify()` requires `v2.3.0` |
| `susfs_variant=` | `GKI` / `NON-GKI`. **This describes the kernel, not how SUSFS was installed** — an in-tree SUSFS on the same kernel reports the same value |
| `susfs_implementation=lkm` | This node only exists in the LKM, so it is always `lkm`. It is printed because the adjacent `variant=GKI` is easily misread as "this is a GKI in-tree build" |
| `route=` | The route the table-driven layers took: `branch` = under RKP, "do not write the slot, put a `B` at the function's entry instead"; `table` = write `sys_call_table` directly |
| `total=` / `armed=` | Layer count, and how many layers' **init returned 0**. Printed on one line |
| `denied=` / `last_denied=` | How many times a carrier refused to install, and the `file:line` of the last one. One line; `last_denied=none:0` means it has not happened yet |
| `owner=` | The nonce of the instance that loaded this ko (load parameter `owner_nonce=`); `none` when unset |
| `rkp_query=` | RKP read-only query capability: `none` / `is_rkp_ro_buffer` / `is_kdp_protect_addr` / both as `is_rkp_ro_buffer+is_kdp_protect_addr` |
| `rkp_<name>=<addr> ro=<n> kdp=<n>` | One line per probed object. `ro`/`kdp` of **`-1`** means the query is unavailable on this kernel — different from `0`, which means "queryable, and the answer is unprotected" |
| `layer <name> up\|down` | One line per layer, to locate which one did not come up |

`total=`/`armed=` is not the internal "exit must run" flag — that one is set before init and stays set even after failure, so using it would report a cascade of failures as full health. When a layer is `up` but its carrier did not install, `total=`/`armed=` cannot show it; `denied=`/`last_denied=` is the answer there.

The ko's own build string is `2.3.0-gki` (`SUSFS_LKM_VERSION`, visible in `modinfo`'s description). That is **that port's own version string**, not the protocol version, which is why the node prints the `v2.3.0` the manager actually compares.

### C.4 `/proc/susfs_open_redirect`

Redirect `open()` to another file.

**Read**: one line per rule, `(empty)` when the table is empty.

```
(empty)
hooks: forward=0 dpath=0 statfs=0 maps=0 fdinfo=0 | rev hits: dpath=0 statfs=0 maps=0/0/0 fdinfo=0/0 | su_sid=2907
```

**Write**:

```sh
echo "add_open_redirect <target> <redirected-to> <uid_scheme>" > /proc/susfs_open_redirect
echo "del <target>"                                            > /proc/susfs_open_redirect
echo clear                                                     > /proc/susfs_open_redirect
```

**Table 8**　`uid_scheme` values

| Value | Counts as a hit when |
|---|---|
| 0 | The process is not an app (`uid % 100000 < 10000`) |
| 1 | `uid == 0` and not in the su domain |
| 2 | Not in the su domain |
| 3 | The uid is an app's and that app would be umounted |
| 4 | Would be umounted, regardless of uid |

Out-of-range values are rejected at `add` time (`-EINVAL`).

> **Note**　The reverse faces (`d_path()` / `statfs()` / fdinfo / `maps`) **ignore** the rule's `uid_scheme`: they decide purely on "would this process be umounted". So a **scheme 0 rule still does reverse spoofing for app processes**.

### C.5 `/proc/susfs_enable_log`

Runtime log switch (on by default). This switch governs `dmesg` only, not the ring.

### C.6 `/proc/susfs_log`

This boot's log ring. **Always recording**, unaffected by `/proc/susfs_enable_log`.

256 slots, oldest overwritten when full; every line is `[seconds.microseconds] text`.

```
susfs ring: 12 of 256 lines held for this boot
timestamps read like dmesg; write anything here to clear the ring

[   42.117034] susfs: kstat armed 14 of 14
```

**Writing anything to this node clears the whole ring** — clear it before reproducing a problem so old noise does not mix in.

### C.7 `/proc/susfs_avc_spoof`

Hide KernelSU traces in `avc: denied` audit lines. Turning it on resolves the su and priv_app sids.

```
0 (su_sid=2907 priv_app_sid=2504 enter=0 hits=0)
```

**Table 9**　avc_spoof read fields

| Field | Meaning |
|---|---|
| `0` / `1` | Current switch |
| `su_sid` / `priv_app_sid` | The two resolved sids; `-ENOENT` means the domain is absent from this device's policy (stock Samsung has no `su` domain — Magisk/KSU must create it first) |
| `enter` / `hits` | Hook entries, and how many were actually rewritten |

### C.8 `/proc/susfs_hide_modules`

Maintain a **module list**: drop the listed names from their `/proc/modules` line (root included), hide `/sys/module/<name>` from non-root callers, and filter matching lines out of `/proc/kallsyms`.

**Read**:

```
hide_modules: 1/16 name(s), /sys/module rules=1 (failed=0), /proc/modules lines removed=0, kallsyms lines removed=0
names: susfs_samsung_lkm
```

**Write**:

```sh
echo "add kernelsu"            > /proc/susfs_hide_modules   # add one name
echo "del kernelsu"            > /proc/susfs_hide_modules   # remove one (not listed -> -ENOENT)
echo "set kernelsu frida"      > /proc/susfs_hide_modules   # replace the whole list
echo clear                     > /proc/susfs_hide_modules   # hide nothing (debug mode; lsmod lists this module again)
```

### C.9 `/proc/susfs_hide_mounts`

Decides which lines mount hiding (`ksu_susfs hide_sus_mnts_for_non_su_procs 1`) actually hides; container setups add their own.

```sh
cat /proc/susfs_hide_mounts
# mount prefixes: 2/64, rescans=1, recorded=0, hidden_by_identity=0, learned_ids=0
# prefixes: /data/adb/ /data/local/tmp/

echo 'add /data/local/tmp/'                 > /proc/susfs_hide_mounts
echo 'del /data/local/tmp/'                 > /proc/susfs_hide_mounts
echo 'set /data/adb/ /data/local/tmp/'      > /proc/susfs_hide_mounts
echo 'reset'                                > /proc/susfs_hide_mounts   # back to the defaults
echo 'clear'                                > /proc/susfs_hide_mounts   # empty prefix table
```

### C.10 `/proc/susfs_path`

The sus_path rule table. **`cat` is the listing**.

```sh
cat /proc/susfs_path
# hide_from_apps=1  enoent: getattr=5 perm=0 nameop=0 meta=0
# dirent: pending=0 (counters: /proc/susfs_kstat)
# identity: 3 hit(s) where the inode pointer did not match and (dev,ino) or (fs type,ino) answered instead
# path=/proc/susfs_kstat  dev=20 ino=4026535246 name=susfs_kstat  [ours: clear/del refuse it]
# path=/data/adb/xxx      dev=253 ino=1234567 name=xxx

echo "add /data/adb/xxx" > /proc/susfs_path     # a normal rule (same as ksu_susfs add_sus_path)
echo "del /data/adb/xxx" > /proc/susfs_path     # withdraw it, restoring any widened permissions
echo clear               > /proc/susfs_path     # drop every **normal** rule
```

**Table 10**　sus_path read lines

| Line | Meaning |
|---|---|
| `hide_from_apps=` | Module parameter (see [Appendix D](#appendix-d-sysfs-parameters)). At `0` the rules apply to **every** process, root included |
| `enoent: getattr= perm= nameop= meta=` | How many `ENOENT` answers each of the four faces gave |
| `dirent: pending=` | Entries the dirent filter still has to resolve; the other counters are in `/proc/susfs_kstat` |
| `identity:` | Times the inode pointer missed and `(dev,ino)` or `(fs type,ino)` answered instead |
| `path=… [ours: …]` | One rule; `[ours: …]` marks the module's own control nodes, which `clear`/`del` refuse |

> **Note**　With `hide_from_apps=1` (the default) the rules **hide from apps only, not from root**. The test is `caller_is_app && caller_uid != i_uid`. Testing hidden paths from a root shell will look like nothing happened — that is by design; load with `hide_from_apps=0` to verify.

### C.11 `/proc/susfs_map`

Hides by **inode**, not by path — the complement to `sus_path`: renames, hard links and `/proc/self/fd` cannot get around it.

```sh
cat /proc/susfs_map
# rules: 2/256
# ino=4026535246 dev=20
# ino=1234567 dev=253

echo "add /data/adb/xxx" > /proc/susfs_map   # resolve the path to (dev, ino), then register
echo "del /data/adb/xxx" > /proc/susfs_map
echo clear               > /proc/susfs_map
```

**`dev=0` wildcard rules can only come from the load parameter**; the path commands cannot express them:

```sh
insmod susfs_samsung_lkm.ko map_ino=1234567
```

`dev=0` means "this inode number on any filesystem", so it only makes sense for the single number given at load time; rules added at runtime by path always carry a real `dev`.

Adding past capacity returns `-ENOSPC` rather than silently dropping the rule.

**Probe counters**: in `/sys/module/susfs_samsung_lkm/parameters/map_stat` the denominator of `armed=` counts only the probes that are *supposed* to install — the two `seq_operations.show` entries are taken over by table replacement (a kprobe would clobber the landing pad), and the walk probes are meaningless without a walk target, so neither is counted. `armed=5/5` is therefore full health, not `5/7`.

## Appendix D sysfs parameters

**Table 11**　Parameters under `/sys/module/susfs_samsung_lkm/parameters/`

| Parameter | Type | Default | Purpose |
|---|---|---|---|
| `expose_proc` | bool | `0` | Whether to create the `/proc/susfs_*` nodes |
| `owner_nonce` | string | `none` | Instance ownership marker; the unload script uses it to decide "did I install this" |
| `hide_from_apps` | int | `1` | At `0`, sus_path rules apply to **every** process, root included (for debugging) |
| `map_ino` | int | — | Register a `dev=0` wildcard inode rule at load time |
| `enable_log` | bool | `1` | Master switch for the log ring and `dmesg` |
| `opath_test` | int | `0` | Install only entry N of the opath set (`1..5`), leaving the rest untouched |
| `opath_dump` | int | `0` | Print each entry's values and symbols without intercepting anything |
| `map_stat` | — | — | Read-only; sus_map probe `armed=`/`walk_*` counters |
| `fail_layer` | int | `0` | Make layer N's init fail, to exercise `denied=`/`last_denied=` |
| `prefilter` | bool | — | sus_dirent prefilter switch |
| `create_commit` | int | — | susfs_create commit switch |
| `avc_su_ctx` | string | — | The su domain avc_spoof uses (SukiSU's `ksu` by default) |
| `avc_priv_app_ctx` | string | — | The priv_app domain avc_spoof uses |
| `or_su_ctx` | string | — | The su domain open_redirect uses |
| `or_entry` | bool | — | or_entry's entry switch |
| `bootconfig` | string | — | The bootconfig content for `spoof_cmdline` |
| `hide_modules` | — | — | See [C.8](#c8-procsusfs_hide_modules) |

## Appendix E Known boundaries

**Table 12**　Hiding is not access control

| Channel | Blocked? |
|---|---|
| An fd already open (`/proc/<pid>/fd/N`) | **No** |
| A reference taken **before** the rule was registered | **No** |
| A hard link / bind mount established **before** registration | **No** |
| Interfaces that work by `(dev, ino)` (`/proc/<pid>/map_files`, the inode face of `maps`/`smaps`) | **No** |
| Path resolution (`open` / `stat` / `getdents64`) | Yes — `ENOENT`, or the entry disappears from the listing |

**Table 13**　Other known boundaries

| Item | Note |
|---|---|
| `hide_modules` filters only "the module's own line" | If another module **depends** on it, the name still appears in `/proc/modules`' used-by column |
| `sus_path` inode reuse | If a rule's inode is genuinely unhashed and its number is taken by another file on the same superblock, the rule hides that file too |
| `add_open_redirect` argument count | Takes **three** arguments; the tool's own usage line prints only two |

```sh
ksu_susfs add_open_redirect <target> <redirected> <uid_scheme>   # uid_scheme: 0..4
```
