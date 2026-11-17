[English](PROC_INTERFACES.en.md)

# 附录：`/proc` 控制接口

## 概述

本模块（`susfs_samsung_lkm`）的全部 `/proc` 节点。共 **11 个**：9 个可写、2 个只读。节点里的状态与 `reboot(2)` supercall 同步，加载器脚本与管理器读的是同一份。

本文只写接口本身——每个节点读出来长什么样、写什么、每个字段什么含义。节点背后的机制（分支补丁、LSM 载体、KDP 凭据对）留在 `SAMSUNG.md`。

## 目录

- [附录 A 节点总表](#附录-a-节点总表)
- [附录 B 通用约定](#附录-b-通用约定)
- [附录 C 节点逐一](#附录-c-节点逐一)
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
- [附录 D sysfs 参数](#附录-d-sysfs-参数)
- [附录 E 已知边界](#附录-e-已知边界)

> **注意**　写命令**成功返回 `len`，失败返回负 errno**。`echo` 看不到返回值；脚本里要判 `$?`，或者用 `printf` 之后读 `/proc/susfs_log`。

> **注意**　节点只在 sus_path 的 LSM 层装上时才创建。LSM 层没起来时这些路径**不存在**——不是"存在但空表"。

## 附录 A 节点总表

**表 1**　`/proc` 节点总表

| 节点 | 作用 | 写命令 | 只读 |
|---|---|---|---|
| [`/proc/susfs_kstat`](#c1-procsusfs_kstat) | `stat()`/`statx()`/`maps` 结果伪装 | `add_sus_kstat` / `add_sus_kstat_statically` / `update_sus_kstat` / `update_sus_kstat_full_clone` / `del` / `clear` | 否 |
| [`/proc/susfs_opath`](#c2-procsusfs_opath) | `open(..., O_PATH)` 在隐藏路径上的覆盖自检 | — | **是** |
| [`/proc/susfs_status`](#c3-procsusfs_status) | 模块自报状态：走哪条路线、哪些层起来了 | — | **是** |
| [`/proc/susfs_open_redirect`](#c4-procsusfs_open_redirect) | `open()` 重定向，含反向面（`d_path`/`statfs`/`maps`/`fdinfo`） | `add_open_redirect` / `del` / `clear` | 否 |
| [`/proc/susfs_enable_log`](#c5-procsusfs_enable_log) | 运行期日志开关 | `0` / `1` | 否 |
| [`/proc/susfs_log`](#c6-procsusfs_log) | 本次启动的日志环（256 行） | 写任意内容清空 | 否 |
| [`/proc/susfs_avc_spoof`](#c7-procsusfs_avc_spoof) | 隐藏 SELinux AVC 审计日志 | `0` / `1` | 否 |
| [`/proc/susfs_hide_modules`](#c8-procsusfs_hide_modules) | 按名字把**其它内核模块**从 `/proc/modules` 去掉 | `add <名字>` / `del <名字>` / `set <名字>…` / `clear` | 否 |
| [`/proc/susfs_hide_mounts`](#c9-procsusfs_hide_mounts) | 哪些挂载算"我们的"（决定隐藏的挂载集合） | `add <前缀>` / `del <前缀>` / `set <前缀>…` / `reset` / `clear` | 否 |
| [`/proc/susfs_path`](#c10-procsusfs_path) | sus_path 规则表——**`cat` 就是清单** | `add <路径>` / `del <路径>` / `clear` | 否 |
| [`/proc/susfs_map`](#c11-procsusfs_map) | 按 **inode** 隐藏 | `add <路径>` / `del <路径>` / `clear` | 否 |

## 附录 B 通用约定

**表 2**　全部节点共有的约定

| 项 | 约定 |
|---|---|
| 返回值 | 写成功返回 `len`，失败返回负 errno |
| 创建时机 | 只在 sus_path 的 LSM 层装上时才创建 |
| 权限 | `0777`；非 root 由 LSM 层答 `ENOENT`，处理器自己再判一次 root |
| 同步 | 节点状态与 `reboot(2)` supercall 同步 |
| 空表表示 | 多数节点空表时打印 `(empty)`，`susfs_path` 例外（只剩统计头） |

## 附录 C 节点逐一

### C.1 `/proc/susfs_kstat`

登记一个路径，让 app 看到的 `stat()`/`statx()`/`maps` 里的 inode 与时间戳变成登记时的值。

**读**：每条规则一行，外加 `maps:` 行、每种 stat 号码一行（native 与 32 位表各一组）、一条未覆盖号码的汇总行，以及 dirent 过滤器的统计块。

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

**表 3**　kstat 读输出的行

| 行 | 含义 |
|---|---|
| `<路径> ino=… dev=… flags=… [伪装值]` | 外层是登记目标，方括号里是伪装值 |
| `maps: armed= hits= rewrites=` | `maps` 行改写探针：是否装上、命中几次、真正改写几次 |
| `stat nr <名字> (<号码>): ok= rw= \| …` | 一种 stat 号码的计数器，见 表 4 |
| `stat unlisted-nr hits=` | 落在 stat 号码区间、但不被覆盖的号码；回放最近 8 个 |
| `dirent (via the stat layer's entries): …` | dirent 过滤器挂在 stat 层表项上的计数 |

**表 4**　`stat nr` 行的计数器

| 字段 | 含义 |
|---|---|
| `ok` | 命中登记规则的次数 |
| `rw` | 真正改写了用户缓冲的次数 |
| `err` | 原 syscall 返回错误 |
| `nobuf` | 没有用户缓冲 |
| `empty` | 登记表为空 |
| `gate` | 门控拒绝（调用者不是 app） |
| `lookup` | 查不到规则 |
| `noflag` | 命中规则但没有对应 flag |
| `uacc` | `copy_to_user` 失败 |
| `narrow` | 窄写回 |

"登记了"与"真的被命中"因此可以分开看。名字带 `/compat` 后缀的是 32 位表那一行。

**覆盖范围**：native 与 AArch32（32 位表）两条 syscall 表上共 **14 处**——两边的全部 stat 家族接口（`newfstatat` / `fstat` / `statx` 及 `stat64` / `lstat64` / `fstat64` / `fstatat64` / `stat` / `lstat` / `fstat`）加 `getdents64` / `getdents`。AArch32 的 `stat()` / `lstat()` / `fstat()` 自 r18.1 起也在覆盖范围内。未覆盖的号码仍会记进 `stat unlisted-nr hits=`。

**写**：

```sh
echo "add_sus_kstat /data/local/tmp/x"                       > /proc/susfs_kstat
echo "add_sus_kstat_statically /data/local/tmp/x 1 2 3 4 5 6 7 8 9 10 11 12" > /proc/susfs_kstat
echo "update_sus_kstat /data/local/tmp/x"                    > /proc/susfs_kstat
echo "update_sus_kstat_full_clone /data/local/tmp/x"         > /proc/susfs_kstat
echo "del /data/local/tmp/x"                                 > /proc/susfs_kstat
echo clear                                                   > /proc/susfs_kstat
```

**表 5**　kstat 写命令

| 命令 | 语义 |
|---|---|
| `add_sus_kstat <路径>` | 把该路径**当前**的 stat 存成伪装值（`KSTAT_AUTO_SPOOF`）。在 bind mount / overlay **之前**用，之后再 `update_sus_kstat` |
| `add_sus_kstat_statically <路径> <12 个数>` | 逐字段显式指定；`default` 表示保留当前值、该字段不伪装 |
| `update_sus_kstat <路径>` | 重新解析路径，只更新 `target_ino`/`target_dev`，伪装值不变 |
| `update_sus_kstat_full_clone <路径>` | 同上，并额外置 `NLINK`/`SIZE` 的伪装位 |
| `del <路径>` | 按目标路径删一条 |
| `clear` | 清空 |

`add_sus_kstat_statically` 后面 12 个字段的顺序：`ino dev nlink size atime_sec atime_nsec mtime_sec mtime_nsec ctime_sec ctime_nsec blocks blksize`。

> **注意**　`add_sus_kstat <路径>` 存的是**当前** stat，等于把文件伪装成它自己——加规则前后 `stat()` 与 `maps` 完全一样。这是它的设计用法（先 add，再 overlay，再 update），不是没生效。

### C.2 `/proc/susfs_opath`

`open(..., O_PATH)` 在 sus_path 隐藏路径上的覆盖自检。**只读**。

**读**：每一处被接管的入口一行，末尾一行汇总计数。

```
[1] opath/openat nr=56 nr_compat=0 installed=1 wrapper=ffffffc0… orig=ffffffc0… orig_compat=0000000000000000
[2] opath/openat2 nr=437 nr_compat=0 installed=1 wrapper=… orig=… orig_compat=0000000000000000
[3] opath/compat openat2 nr=-1 nr_compat=437 installed=1 wrapper=… orig=0000000000000000 orig_compat=…
[4] opath/compat open nr=-1 nr_compat=5 installed=1 wrapper=… orig=0000000000000000 orig_compat=…
[5] opath/compat openat nr=-1 nr_compat=322 installed=1 wrapper=… orig=0000000000000000 orig_compat=…
seen=4940 opath=1078 hidden=5 deny=5 err=0 (opath_test=0 opath_dump=0)
```

**表 6**　opath 读输出的字段

| 字段 | 含义 |
|---|---|
| `installed=1` | 该入口已接管 |
| `orig` | 接管前的值，卸载时按它还原 |
| `nr=-1` | 这只在 32 位表里，编号在 `nr_compat` |
| `seen` | 被调用次数 |
| `opath` | 其中确实是 `O_PATH` 打开的 |
| `hidden` | 命中 sus_path 规则的 |
| `deny` | descriptor 被收走并回 `-ENOENT` 的 |
| `err` | 内部错误 |

**参数**（见 [附录 D](#附录-d-sysfs-参数)）：`opath_test` 只装第 N 个入口，`opath_dump` 只打印不接管。

### C.3 `/proc/susfs_status`

**只读**。模块自报状态，加载器脚本靠它判断模块当前处在哪条"世界线"上。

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

**表 7**　`/proc/susfs_status` 的字段

| 字段 | 含义 |
|---|---|
| `susfs_version=` | supercall 上报给管理器的协议版本；管理器 `classify()` 要求 `v2.3.0` |
| `susfs_variant=` | `GKI` / `NON-GKI`。**说的是内核形态，不是"怎么装的"**——同一颗内核上的内置 SUSFS 报的也是同一个值 |
| `susfs_implementation=lkm` | 这个节点只存在于 LKM 里，所以恒为 `lkm`。写出来是因为紧挨着的 `variant=GKI` 很容易被读成"这是个 GKI 内置版" |
| `route=` | 表项类各层走的路线：`branch` = RKP 下"不写槽位、改在函数入口下一条 `B`"；`table` = 直接写 `sys_call_table` |
| `total=` / `armed=` | 层总数，以及 **init 返回 0** 的层数。同一行打印 |
| `denied=` / `last_denied=` | 载体拒绝安装的累计次数，以及最后一次的 `文件:行号`。同一行打印；`last_denied=none:0` 表示还没发生过 |
| `owner=` | 加载这个 ko 的实例的 nonce（加载参数 `owner_nonce=`），未指定时 `none` |
| `rkp_query=` | RKP 只读查询能力：`none` / `is_rkp_ro_buffer` / `is_kdp_protect_addr` / 两者都有时的 `is_rkp_ro_buffer+is_kdp_protect_addr` |
| `rkp_<名字>=<地址> ro=<n> kdp=<n>` | 每个被查询的探针一行。`ro`/`kdp` 为 **`-1`** 表示该查询在本内核不可用——与 `0`（能查、答案是"不受保护"）不同 |
| `layer <名字> up\|down` | 每层一行，用来定位是哪一层没起来 |

`total=`/`armed=` 不是内部那个"exit 得跑"的标记——那个在 init 之前就置上、失败了也留着，用它会把"层层失败"报成满血。一个层 `up` 但载体自己没装上时，`total=`/`armed=` 看不出来，`denied=`/`last_denied=` 才是那个答案。

ko 自己的构建号是 `2.3.0-gki`（`SUSFS_LKM_VERSION`，见 `modinfo` 的 description），它是**那个移植版自己的版本串**，不是协议版本，所以这里印的是管理器真正比对的那个 `v2.3.0`。

### C.4 `/proc/susfs_open_redirect`

把 `open()` 重定向到另一个文件。

**读**：每条规则一行，空表时 `(empty)`。

```
(empty)
hooks: forward=0 dpath=0 statfs=0 maps=0 fdinfo=0 | rev hits: dpath=0 statfs=0 maps=0/0/0 fdinfo=0/0 | su_sid=2907
```

**写**：

```sh
echo "add_open_redirect <目标> <被重定向到的文件> <uid_scheme>" > /proc/susfs_open_redirect
echo "del <目标>"                                               > /proc/susfs_open_redirect
echo clear                                                      > /proc/susfs_open_redirect
```

**表 8**　`uid_scheme` 取值

| 值 | 判定为"命中"的条件 |
|---|---|
| 0 | 非 app 进程（`uid % 100000 < 10000`） |
| 1 | `uid == 0` 且不在 su 域 |
| 2 | 不在 su 域 |
| 3 | uid 属于 app 且该 app 会被 umount |
| 4 | 会被 umount，不看 uid |

越界在 `add` 阶段直接拒绝（`-EINVAL`）。

> **注意**　反向伪装（`d_path()` / `statfs()` / fdinfo / `maps`）**不看**规则的 `uid_scheme`：判定只看"这个进程会不会被 umount"。所以 **scheme 0 的规则对 app 进程同样做反向伪装**。

### C.5 `/proc/susfs_enable_log`

运行期日志开关（默认开）。这个开关只管 `dmesg`，不管日志环。

### C.6 `/proc/susfs_log`

本次启动的日志环。**始终记录**，不受 `/proc/susfs_enable_log` 影响。

256 个槽位，满了覆盖最旧的；每行 `[秒.微秒] 文本`。

```
susfs ring: 12 of 256 lines held for this boot
timestamps read like dmesg; write anything here to clear the ring

[   42.117034] susfs: kstat armed 14 of 14
```

**往这个节点写任意内容就清空整个环**——复现问题前先清一下，免得旧噪声混进来。

### C.7 `/proc/susfs_avc_spoof`

隐藏 `avc: denied` 审计日志里的 KernelSU 痕迹。打开时会解析 su 与 priv_app 的 sid。

```
0 (su_sid=2907 priv_app_sid=2504 enter=0 hits=0)
```

**表 9**　avc_spoof 读输出的字段

| 字段 | 含义 |
|---|---|
| `0` / `1` | 当前开关 |
| `su_sid` / `priv_app_sid` | 解析到的两个 sid；`-ENOENT` 表示本机 policy 里没有该域（stock 三星没有 `su` 域，需先由 Magisk/KSU 建） |
| `enter` / `hits` | 进入钩子次数、真正改写的次数 |

### C.8 `/proc/susfs_hide_modules`

维护一份**模块列表**，把列表里的名字从 `/proc/modules` 的那一行去掉（包括 root）、把 `/sys/module/<名字>` 从非 root 调用者眼前隐掉、并过滤 `/proc/kallsyms` 里匹配的行。

**读**：

```
hide_modules: 1/16 name(s), /sys/module rules=1 (failed=0), /proc/modules lines removed=0, kallsyms lines removed=0
names: susfs_samsung_lkm
```

**写**：

```sh
echo "add kernelsu"            > /proc/susfs_hide_modules   # 加一个名字
echo "del kernelsu"            > /proc/susfs_hide_modules   # 去掉一个（未列出 -> -ENOENT）
echo "set kernelsu frida"      > /proc/susfs_hide_modules   # 整份替换
echo clear                     > /proc/susfs_hide_modules   # 一个都不隐藏（调试模式，lsmod 会重新列出本模块）
```

### C.9 `/proc/susfs_hide_mounts`

决定挂载隐藏（`ksu_susfs hide_sus_mnts_for_non_su_procs 1`）实际会隐藏哪些行；容器这类场景要自己加。

```sh
cat /proc/susfs_hide_mounts
# mount prefixes: 2/64, rescans=1, recorded=0, hidden_by_identity=0, learned_ids=0
# prefixes: /data/adb/ /data/local/tmp/

echo 'add /data/local/tmp/'                 > /proc/susfs_hide_mounts
echo 'del /data/local/tmp/'                 > /proc/susfs_hide_mounts
echo 'set /data/adb/ /data/local/tmp/'      > /proc/susfs_hide_mounts
echo 'reset'                                > /proc/susfs_hide_mounts   # 回到默认
echo 'clear'                                > /proc/susfs_hide_mounts   # 空前缀表
```

### C.10 `/proc/susfs_path`

sus_path 的规则表。**`cat` 就是清单**。

```sh
cat /proc/susfs_path
# hide_from_apps=1  enoent: getattr=5 perm=0 nameop=0 meta=0
# dirent: pending=0 (counters: /proc/susfs_kstat)
# identity: 3 hit(s) where the inode pointer did not match and (dev,ino) or (fs type,ino) answered instead
# path=/proc/susfs_kstat  dev=20 ino=4026535246 name=susfs_kstat  [ours: clear/del refuse it]
# path=/data/adb/xxx      dev=253 ino=1234567 name=xxx

echo "add /data/adb/xxx" > /proc/susfs_path     # 普通规则（等价于 ksu_susfs add_sus_path）
echo "del /data/adb/xxx" > /proc/susfs_path     # 撤销，并恢复被放宽的权限
echo clear               > /proc/susfs_path     # 清掉所有**普通**规则
```

**表 10**　sus_path 读输出的行

| 行 | 含义 |
|---|---|
| `hide_from_apps=` | 模块参数（见 [附录 D](#附录-d-sysfs-参数)）。`0` 时对**所有**进程隐藏，包括 root |
| `enoent: getattr= perm= nameop= meta=` | 四个面各自答过多少次 `ENOENT` |
| `dirent: pending=` | dirent 过滤器待解析的条目数；其余计数在 `/proc/susfs_kstat` |
| `identity:` | inode 指针没对上、靠 `(dev,ino)` 或 `(fs type,ino)` 认出来的次数 |
| `path=… [ours: …]` | 一条规则；`[ours: …]` 是模块自己的控制节点，`clear`/`del` 拒绝它 |

> **注意**　`hide_from_apps=1`（默认）时，规则**只对 app 隐藏，不对 root 隐藏**。判定是 `caller_is_app && caller_uid != i_uid`。从 root shell 测隐藏会看到"没生效"，那是设计如此；要验证就加载时给 `hide_from_apps=0`。

### C.11 `/proc/susfs_map`

按 **inode** 隐藏，不是按路径——这是 `sus_path` 的补充：路径改名、硬链接、`/proc/self/fd` 都绕不过它。

```sh
cat /proc/susfs_map
# rules: 2/256
# ino=4026535246 dev=20
# ino=1234567 dev=253

echo "add /data/adb/xxx" > /proc/susfs_map   # 按路径取 (dev, ino) 后登记
echo "del /data/adb/xxx" > /proc/susfs_map
echo clear               > /proc/susfs_map
```

**`dev=0` 的通配规则只能用加载参数**，路径命令做不到：

```sh
insmod susfs_samsung_lkm.ko map_ino=1234567
```

`dev=0` 表示"任何文件系统上的这个 inode 号"，所以它只对加载时指定的那一个号码有意义；运行期用路径添加的规则总是带真实 `dev`。

写满后再 `add` 返回 `-ENOSPC`，不会静默丢弃。

**探针计数**：`/sys/module/susfs_samsung_lkm/parameters/map_stat` 里 `armed=` 的分母只算"按设计应当装上的"探针——两个 `seq_operations.show` 由表项替换接管（kprobe 会压掉落点），walk 探针在没有 walk 目标时无意义，两者都不计入分母。所以 `armed=5/5` 是满血，不是 `5/7`。

## 附录 D sysfs 参数

**表 11**　`/sys/module/susfs_samsung_lkm/parameters/` 下的参数

| 参数 | 类型 | 默认 | 作用 |
|---|---|---|---|
| `expose_proc` | bool | `0` | 是否创建 `/proc/susfs_*` 节点 |
| `owner_nonce` | string | `none` | 实例所有权标记，卸载脚本据此判断"是不是我装的" |
| `hide_from_apps` | int | `1` | `0` 时 sus_path 规则对**所有**进程生效，包括 root（调试用） |
| `map_ino` | int | — | 加载期登记 `dev=0` 的通配 inode 规则 |
| `enable_log` | bool | `1` | 日志环与 `dmesg` 的总开关 |
| `opath_test` | int | `0` | 只装第 N 个 opath 入口（`1..5`），其余不动 |
| `opath_dump` | int | `0` | 只打印每个入口的值与符号，不接管任何东西 |
| `map_stat` | — | — | 只读；sus_map 探针的 `armed=/walk_*` 计数 |
| `fail_layer` | int | `0` | 让第 N 层 init 失败，用来验证 `denied=`/`last_denied=` |
| `prefilter` | bool | — | sus_dirent 的预过滤开关 |
| `create_commit` | int | — | susfs_create 的提交开关 |
| `avc_su_ctx` | string | — | avc_spoof 用的 su 域（默认 SukiSU 的 `ksu`） |
| `avc_priv_app_ctx` | string | — | avc_spoof 用的 priv_app 域 |
| `or_su_ctx` | string | — | open_redirect 用的 su 域 |
| `or_entry` | bool | — | or_entry 的入口开关 |
| `bootconfig` | string | — | `spoof_cmdline` 的 bootconfig 内容 |
| `hide_modules` | — | — | 见 [C.8](#c8-procsusfs_hide_modules) |

## 附录 E 已知边界

**表 12**　隐藏 ≠ 访问控制

| 通道 | 是否被拦 |
|---|---|
| 已经打开的 fd（`/proc/<pid>/fd/N`） | **不拦** |
| 注册规则**之前**已持有的引用 | **不拦** |
| 注册**之前**建立的硬链接 / bind mount | **不拦** |
| 按 `(dev, ino)` 工作的接口（`/proc/<pid>/map_files`、`maps`/`smaps` 的 inode 面） | **不拦** |
| 路径名解析（`open` / `stat` / `getdents64`） | 拦，答 `ENOENT` 或从目录列表消失 |

**表 13**　其它已知边界

| 项 | 说明 |
|---|---|
| `hide_modules` 只过滤"模块自己那一行" | 别的模块若**依赖**它，`/proc/modules` 的 used-by 列里仍会出现该名字 |
| `sus_path` 的 inode 复用 | 一条规则持有的 inode 若真的被解除 hash、而它的号码又被同一超级块里的另一个文件拿走，该规则会连带隐藏那个文件 |
| `add_open_redirect` 的参数个数 | 需要**三个**参数；工具自己的 usage 少印了第三个 |

```sh
ksu_susfs add_open_redirect <target> <redirected> <uid_scheme>   # uid_scheme: 0..4
```
