[English](PROC_INTERFACES.en.md)

# 附录：`/proc` 控制接口

## 概述

本模块（`susfs_samsung_lkm`）的全部 `/proc` 节点。共 **13 个**：11 个可写、2 个只读（`/proc/susfs_opath`、`/proc/susfs_status`）。节点里的状态与 `reboot(2)` supercall 同步，加载器脚本与管理器读的是同一份。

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
  - [C.12 `/proc/susfs_priority_uid_filter`](#c12-procsusfs_priority_uid_filter)
  - [C.13 `/proc/susfs_sus_path_uid_filter`](#c13-procsusfs_sus_path_uid_filter)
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
| [`/proc/susfs_priority_uid_filter`](#c12-procsusfs_priority_uid_filter) | 让四个 uid 探测 syscall 对被过滤的 app 回答 `-ESRCH` | `set <包名,…>` / `refresh` / `clear` | 否 |
| [`/proc/susfs_sus_path_uid_filter`](#c13-procsusfs_sus_path_uid_filter) | sus_path 的 app 允许清单：名单外的 app 看不到被隐藏的路径 | `set <包名,…>` / `refresh` / `clear` | 否 |

## 附录 B 通用约定

**表 2**　全部节点共有的约定

| 项 | 约定 |
|---|---|
| 返回值 | 写成功返回 `len`，失败返回负 errno |
| 创建时机 | 模块 init 时创建；`expose_proc=0` 时全部不建（默认开）。多数层还要求 sus_path 的 LSM 载起来（`susfs_control_node_allowed()`），两个 uid filter 节点只判 `expose_proc` |
| 权限 | `0777`；不是 root 才有答案——节点仍是 proc label 时处理器只放行 uid 0，被 `susfs_relabel_control_nodes()` 打上 ksu_file label 后交给 KernelSU 自己的谓词（ksu 域 root、管理器、所有 su 授权 uid）。其余一律 `ENOENT` |
| 同步 | 节点状态与 `reboot(2)` supercall 同步 |
| 空表表示 | 多数节点空表时打印 `(empty)`，`susfs_path` 例外（只剩统计头） |

## 附录 C 节点逐一

### C.1 `/proc/susfs_kstat`

登记一个路径，让 app 看到的 `stat()`/`statx()`/`maps` 里的 inode 与时间戳变成登记时的值。

**读**：每条规则一行，外加 `maps:` 行、每种 stat 号码一行（native 与 32 位表各一组）、一条未覆盖号码的汇总行，以及 dirent 两条链（预过滤、事后兜底）的统计块。

```
/data/local/tmp/procdoc/target ino=981881 dev=65099 flags=0xff3 [ino=981881 dev=65099 nlink=1 size=2 atime=1789400211.918607439 mtime=1789400211.930607439 ctime=1789400211.946607439 blocks=8 blksize=4096 mnt_id=44]
maps: armed=1 hits=0 rewrites=0
statfs: hits=0 rewrites=0 empty=0 gate=0 overflow=0
stat nr newfstatat       (79): ok=3 rw=2 | err=0 nobuf=0 empty=0 gate=0 lookup=1 noflag=0 uacc=0 narrow=0
stat nr fstat            (80): ok=1 rw=1 | err=0 nobuf=0 empty=0 gate=0 lookup=0 noflag=0 uacc=0 narrow=0
stat nr statx            (291): ok=0 rw=0 | err=0 nobuf=0 empty=0 gate=0 lookup=0 noflag=0 uacc=0 narrow=0
stat nr stat/compat     (106): ok=0 rw=0 | err=0 nobuf=0 empty=0 gate=0 lookup=0 noflag=0 uacc=0 narrow=0
stat nr fstatat64/compat(327): ok=0 rw=0 | err=0 nobuf=0 empty=0 gate=0 lookup=0 noflag=0 uacc=0 narrow=0
stat nr statx/compat    (397): ok=0 rw=0 | err=0 nobuf=0 empty=0 gate=0 lookup=0 noflag=0 uacc=0 narrow=0
stat unlisted-nr hits=0 (stat-range numbers the dispatcher did not know: last 8 seen: 0 0 0 0 0 0 0 0)
  dirent prefilter (answers the call itself): calls=0 hidden=0
  dirent post-hoc fallback (only when the prefilter declines): l64=0 compat=0 | no-filter(l64=0 compat=0) bad-ret(l64=0 compat=0) null-buf(l64=0 compat=0) no-rule(l64=0 compat=0) rewrite-fail=0 all-hidden=0 pending=0
```

**表 3**　kstat 读输出的行

| 行 | 含义 |
|---|---|
| `<路径> ino=… dev=… flags=… [伪装值]` | 外层是登记目标，方括号里是伪装值 |
| `maps: armed= hits= rewrites=` | `maps` 行改写探针：是否装上、命中几次、真正改写几次 |
| `statfs: hits= rewrites= empty= gate= overflow=` | 进入本模块 `statfs()` / `fstatfs()` 入口的次数（无论是否处理）、真正改写答案的次数、**没有 kstatfs 规则**而提前返回的次数、被 app 门拒绝的次数（**app = 会被 KernelSU umount 的进程**，判据是 `susfs_is_current_proc_umounted_app()`）、因为借来的数值放不进 32 位而拒绝作答的次数 |
| `stat nr <名字> (<号码>): ok= rw= \| …` | 一种 stat 号码的计数器，见 表 4 |
| `stat unlisted-nr hits=` | 落在 stat 号码区间、但不被覆盖的号码；回放最近 8 个 |
| `dirent prefilter (answers the call itself): calls= hidden=` | 预过滤实际作答的列目录次数与丢掉的名字数；这是正常机器上唯一在跑的那条 |
| `dirent post-hoc fallback (…): …` | 事后兜底那一套计数。预过滤让路时才会走到（开关关掉、`iterate_dir`/`fget` 没解析到、取 fd 失败），所以正常机器上全 0 —— 一列 0 不等于"没过滤" |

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

**还会换什么**：规则除了 ino/dev/size 这些，还换 `statx` 的 `stx_mnt_id`（表项行尾的 `mnt_id=` 就是它）与整个 `statfs()` / `fstatfs()` 的答案——一个伪装过的文件不该同时泄露它真正所在的挂载与文件系统。挂载 id 与文件系统参数都在**加规则时**抓成纯值，规则本身不持任何引用；`f_bsize == 0` 表示当时没抓到，此时 `statfs()` 保持内核自己的答案。`statx` 只在缓冲自己的 `stx_mask` 声明填过这个字段时改写，不按请求掩码编造。`mnt_id` 的 `0` 是真实值（命名空间里第一个挂载就是 0），`-1` 才表示没抓到。

**谁看得见**：kstat 与上游一致，只看「这个进程会不会被 KernelSU umount」——`susfs_is_current_proc_umounted_app()`，内核里没有 SUSFS 集成时它经 `ksu_uid_should_umount()` 问 KernelSU。所以管理器自身与所有被授权的 su app 读到的是**真实值**，只有普通 app 看到伪装结果。要验证请用普通 app 身份，或看 `statfs: ... gate=` / `stat nr ... gate=` 这两个计数器（`gate=` 只表示「调用者不会被 umount」）。`sus_path`、`create_gate`、`open_redirect`、`sus_map` 本来就用同一判据。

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
susfs_variant=GKI-LKM
susfs_implementation=lkm
route=branch
total=21 armed=21
denied=0 last_denied=none:0
owner=qemu
rkp_query=
rkp_sys_call_table=ffffffc009e57540 ro=-1 kdp=-1
rkp_security_hook_heads=ffffffc00a1b2000 ro=-1 kdp=-1
rkp_aarch64_insn_patch_text=ffffffc008548698 ro=-1 kdp=-1
layer rkp_branch up
layer fp_hook up
layer ksu_umount_gate up
layer ksu_allow_gate up
layer lsm_hook up
layer sus_path up
layer opath up
layer dirent up
layer puid up
layer spuid up
layer kstat up
...
layer supercall up
layer hide_syms up
```

**表 7**　`/proc/susfs_status` 的字段

| 字段 | 含义 |
|---|---|
| `susfs_version=` | supercall 上报给管理器的协议版本；管理器 `classify()` 要求 `v2.3.0` |
| `susfs_variant=` | `GKI` / `NON-GKI` / `GKI-LKM`。前两个说的是内核形态（内置 SUSFS 用它们）；`GKI-LKM` 还说"这颗 GKI 内核上的 SUSFS 是一个 LKM"，这样管理器不必猜就能区分 LKM 与内置 |
| `susfs_implementation=lkm` | 这个节点只存在于 LKM 里，所以恒为 `lkm`。写出来是因为紧挨着的 `variant=GKI` 很容易被读成"这是个 GKI 内置版" |
| `route=` | 表项类各层走的路线：`branch` = RKP 下"不写槽位、改在函数入口下一条 `B`"；`table` = 直接写 `sys_call_table` |
| `total=` / `armed=` | 层总数，以及 **init 返回 0** 的层数。同一行打印 |
| `denied=` / `last_denied=` | 当前**仍处于拒绝状态**的载体数量，以及最近一条 `<载体名>:<errno>`。同一行打印；某个载体后来装上了，它那条会自己销账，所以修好后这一行会回到 `denied=0 last_denied=none:0` |
| `owner=` | 加载这个 ko 的实例的 nonce（加载参数 `owner_nonce=`），未指定时 `none` |
| `rkp_query=` | RKP 只读查询能力：`none` / `is_rkp_ro_buffer` / `is_kdp_protect_addr` / 两者都有时的 `is_rkp_ro_buffer+is_kdp_protect_addr` |
| `rkp_<名字>=<地址> ro=<n> kdp=<n>` | 每个被查询的探针一行。`ro`/`kdp` 为 **`-1`** 表示该查询在本内核不可用——与 `0`（能查、答案是"不受保护"）不同 |
| `layer <名字> up\|down` | 每层一行，用来定位是哪一层没起来 |

`total=`/`armed=` 不是内部那个"exit 得跑"的标记——那个在 init 之前就置上、失败了也留着，用它会把"层层失败"报成满血。一个层 `up` 但载体自己没装上时，`total=`/`armed=` 看不出来，`denied=`/`last_denied=` 才是那个答案——它记的是载体名而不是行号，因为同一个载体在一台机器上可能有多个调用点。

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

运行期日志开关（默认开）。关掉后 `SUSFS_LOGI` 这一类同时不再写 `dmesg` 与日志环；`SUSFS_LOGW` / `SUSFS_LOGE` / `SUSFS_LOGN` 不受影响——错误与一次性事件必须留得下证据。

### C.6 `/proc/susfs_log`

本次启动的日志环：256 行，满了丢最旧的。**与 `dmesg` 同一个时间基准**（`ktime_get_ns()`，开机起算），同一行在两处能直接对上。

**读**：两行头，之后每行一条，格式 `[秒.微秒] 文本`。

```
susfs ring: 12 of 256 lines held for this boot
timestamps read like dmesg; write anything here to clear the ring

[   42.117034] susfs: kstat armed 14 of 14
```

头一行是当前持有行数与容量（`susfs ring: %u of %u`），第二行是那句提示。每行的 `%5u.%06u` 是秒（右对齐 5 位）与微秒（6 位补零，精度截到微秒）。

**写**：写任意非空内容就清空整个环，返回写入长度；写 0 字节什么也不做。

```sh
: > /proc/susfs_log                 # 清空：计数归 0，256 个槽位一起抹掉
echo anything > /proc/susfs_log     # 同上，写进去的内容被丢弃
```

清空不是"做个标记、旧行留着"：`head`/`count` 归 0，整个数组 `memset`。

**与 `/proc/susfs_enable_log` 的关系**由 `kernel/susfs_log.h` 的四个宏决定：

- `SUSFS_LOGI`：**受开关门控**。开关为 `1` 时既写环也写 `dmesg`（`pr_info`），为 `0` 时两处都不写。
- `SUSFS_LOGN` / `SUSFS_LOGW` / `SUSFS_LOGE`：**恒写**，各自再配 `pr_info` / `pr_warn` / `pr_err`。加载期的确定事实与失败信息，必须在 `dmesg` 滚掉之后还能解释。

所以"始终记录"只对后三种成立：把开关关掉以后，环里留下的就是这些行。

> **注意**　节点 `0777`，但读与写都过 `susfs_control_visible()`——非 root 且不在 KernelSU 授权名单里的 uid 一律得到 `ENOENT`。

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
# miss: 7 app open(s) with user rules present, none matched (newest first)
# miss[0]: dev=17 ino=4026531841 type=proc uid=10123
# miss_fuse: 3 app open(s) on a fuse mount, none matched
# miss_fuse[0]: dev=17 ino=748 type=fuse uid=10123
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
| `miss:` / `miss[n]:` | 最近 4 次「调用者是 app、表里有普通规则、但没有任何规则命中」的 open，最新的在前；`miss[n]` 是调用者**实际看到**的 `dev`/`ino`/文件系统类型/uid，与规则行的 `dev=`/`ino=` 对比即可判断规则是否指向了另一个对象（同一文件系统的另一次挂载，例如 per-app FUSE），还是 open 根本没走到规则所在的文件系统。只保留 4 条，不写日志 |
| `miss_fuse:` / `miss_fuse[0]:` | 上面那一组里落在 **fuse 挂载**上的那些，单独计数并单独留一条样本：per-app FUSE 就是 `/sdcard` 那条路，混进 4 条环形槽会被随手一次 app open 冲掉，所以它有自己的位置。读法同 `miss[n]` |
| `path=… [ours: …]` | 一条规则；`[ours: …]` 是模块自己的控制节点，`clear`/`del` 拒绝它 |

> **注意**　`hide_from_apps=1`（默认）时，规则**只对 app 隐藏，不对 root 隐藏**。判定是 `caller_is_app && caller_uid != i_uid`。但这个归属判断只在 `sus_path_uid_filter` **没武装**时生效——那份允许清单一旦装起来，回归的是「这个 app 在名单里吗」，名单外（以及 `20000..89999` 这类非 app uid）一律隐藏，与 `i_uid` 无关。从 root shell 测隐藏会看到"没生效"，那是设计如此；要验证就加载时给 `hide_from_apps=0`。

### C.11 `/proc/susfs_map`

按 **inode** 隐藏，不是按路径——这是 `sus_path` 的补充：路径改名、硬链接、`/proc/self/fd` 都绕不过它（zygote 类进程的 fd 链接除外，见下）。

规则表存 `(ino, dev)` 对，容量 **64** 条（`SUS_MAP_MAX`）。登记之后，该 inode 的整个 vma 从这些地方消失：

- `/proc/<pid>/maps` 与 `/proc/<pid>/smaps`：整行不打印。
- `/proc/<pid>/smaps_rollup` 与 `/proc/<pid>/pagemap`：那段 walk 被跳过。
- `/proc/<pid>/mem` 与 `process_vm_readv()`：从这段区间里搬不到一个字节（底层的 `get_user_pages_remote` 被短路）。
- `/proc/<pid>/map_files/<start>-<end>`：符号链接还在，解析它答 `ENOENT`。
- `/proc/<pid>/fd/<n>`：符号链接还在，解析它（readlink）命中规则时答 `ENOENT`；comm 以 `_zygote` 结尾，或以 `zygote`/`usap` 开头，或等于 `main` 的进程（Android zygote 的 `FileDescriptorTable::ReopenOrDetach()` 要用这些链接）不受这一条约束。

**读**：第一行 `rules: 已用/容量`，之后每条规则一行；空表只有第一行。

```
rules: 2/64
ino=4026535246 dev=20
ino=1234567 dev=253
```

**写**：三种命令，其它一律 `-EINVAL`。

```sh
echo "add /data/adb/xxx" > /proc/susfs_map   # 按路径取 (dev, ino) 后登记
echo "del /data/adb/xxx" > /proc/susfs_map
echo clear               > /proc/susfs_map
```

路径最长 255 字节（`SUSFS_MAX_LEN_PATHNAME`），超了 `-ENAMETOOLONG`；整条命令上限 511 字节（`SUS_MAP_CMD_MAX` 为 512）。`add` / `del` 都走 `kern_path(..., LOOKUP_FOLLOW)`：符号链接按目标登记，路径不存在返回 `-ENOENT`。同一个 `(ino, dev)` 重复 `add` 返回成功，但只占一格。

**`dev=0` 的通配规则只能用加载参数**，路径命令做不到：

```sh
insmod susfs_samsung_lkm.ko map_ino=1234567
```

`dev=0` 表示"任何文件系统上的这个 inode 号"，所以它只对加载时指定的那一个号码有意义；运行期用路径添加的规则总是带真实 `dev`。

表满 64 条以后再 `add` 返回 `-ENOSPC`，不会静默丢弃。`del` 一条没登记过的路径返回 `-ENOENT`；删掉的槽位（inode 清零）会被后续 `add` 复用，所以反复增删不会把 64 格耗光。

**探针计数**：`/sys/module/susfs_samsung_lkm/parameters/map_stat` 里 `armed=` 的分母只算"按设计应当装上的"探针——两个 `seq_operations.show` 由表项替换接管（kprobe 会压掉落点），walk 探针在没有 walk 目标时无意义，两者都不计入分母。所以 `armed=5/5` 是满血，不是 `5/7`。第三类排除是内核本身把它拿掉了：6.6 起 `__get_user_pages_remote()` 被合进 `get_user_pages_remote()`，那条探针注册时得到 `-ENOENT`，从此不再计入分母——6.6 上 `armed=4/4` 同样是满血，`/proc/susfs_log` 里会留一行说明哪个符号没有。

> **注意**　隐藏只对**会被 umount 的 app** 生效（`sus_map_gate_ok()` = `susfs_is_current_proc_umounted_app()`）：root 与被 KernelSU 授权的 app 读到的是真实映射，所以从 root shell 测隐藏会看到"没生效"。规则管理本身不打这个门——读、写、`map_ino` 都只判 `susfs_control_visible()`，所以节点 `0777` 之下，非 root 且非授权的 uid 读写都得到 `ENOENT`。

### C.12 `/proc/susfs_priority_uid_filter`

名单里的 app 在 `getpriority()` / `setpriority()` / `ioprio_get()` / `ioprio_set()` 面前**不存在**：这四个 syscall 对被过滤的 uid 一律回答 `-ESRCH`。它挡的是一种不碰路径的检测手段——这四个调用对存在的 uid 与不存在的 uid 回答不同，于是 app 可以顺着 uid 扫一遍，把藏在 10000..19999 里的 app 全点出来。

**读**：两行。

```sh
cat /proc/susfs_priority_uid_filter
# names=com.example.hidden,com.example.other
# uids=2
```

**表 11**　priority uid filter 读输出

| 行 | 含义 |
|---|---|
| `names=` | 名单原文；`(none)` 表示还没设过 |
| `uids=` | 位图里置位的个数——解析到、且落在 app 号段里的 uid 数（同名多用户会各占一位） |

**写**：五条命令，`set` / `add` / `del` 后面留空按拼写错误拒绝，清空要写 `clear`。

```sh
echo "set com.example.hidden,com.example.other" > /proc/susfs_priority_uid_filter
echo "add com.example.third"                    > /proc/susfs_priority_uid_filter
echo "del com.example.hidden"                   > /proc/susfs_priority_uid_filter
echo refresh                                    > /proc/susfs_priority_uid_filter
echo clear                                      > /proc/susfs_priority_uid_filter
```

`set` **整体替换**名单，`add` 把名字并进当前名单（已经在里面的不重复加），`del` 从当前名单里删掉这些名字、其余保持不动——改一个包不必重敲整张名单。`add` / `del` 同样是整体发布：先算出新名单，再走 `set` 那条路径。`refresh` 用同一批名字重新解析 uid（app 重装后 uid 会变），`set` / `add` / `del` 时也会自动跑一次。名字只接受 `[A-Za-z0-9._]`、长度 1..255；解析不到的名字不算错误，只被跳过——名单因此能跨过一次卸载。单次写入上限 65551 字节（`SUSFS_APP_STR_BUF_SIZE` + 16），超了 `-EINVAL`。

**读包数据库用的是 KernelSU 的凭据**：`/data/system/packages.list` 只对 `u:r:ksu:s0` 可读，而写节点的是 root shell（`u:r:shell:s0`），所以解析时临时切到 `ksu_cred`（`find_kernel_symbol_exact_any("ksu_cred")`），拿不到才退回写者自己的凭据。

**解析是异步的**：`set` 只发布名单，uid 由 workqueue 读 `/data/system/packages.list` 在后台解析，所以写完立刻 `cat` 可能看到新的 `names=` 配着还没更新的 `uids=`；`refresh` 同理。已有一个在跑或排队时，新的请求被丢弃——worker 跑起来时读的本来就是最新名单。

**覆盖面**：四个 syscall 各两个入口——native 表与 32 位（compat）表，共 8 个 wrapper。compat 号是 314/315（`ioprio_set` / `ioprio_get`）与 97/96（`setpriority` / `getpriority`），与 native 号不同表。

> **注意**　只有 `uid >= 10000` 的调用者受这条判据约束。`setpriority` / `getpriority` 问**自己**的 uid 永远放行；`ioprio_*` 没有这条例外。两者都只看各自的用户分支——`IOPRIO_WHO_USER`（`which=3`）与 `PRIO_USER`（`which=2`）——`who=0` 不过滤。`clear` 之后四个 syscall 恢复内核本来的回答。

> **注意**　节点 `0777`，但读与写都过 `susfs_control_visible()`：非 root 且不在 KernelSU 授权名单里的 uid 得到 `ENOENT`。

### C.13 `/proc/susfs_sus_path_uid_filter`

把 `sus_path` 从「对所有 app 隐藏」换成**允许清单**：只有名单里的 app 才看得到被隐藏的路径。这是 [C.12](#c12-procsusfs_priority_uid_filter) 的反面——同一个包名解析器（`kernel/susfs_appuid.c`），判据相反。

**读**：与 [C.12](#c12-procsusfs_priority_uid_filter) 同形，第二行的标签换成 `apps=`。

```sh
cat /proc/susfs_sus_path_uid_filter
# names=com.example.allowed
# apps=1
```

**写**：`set <包名,…>` / `add <包名,…>` / `del <包名,…>` / `refresh` / `clear`，与 [C.12](#c12-procsusfs_priority_uid_filter) 同一个 `susfs_appuid_proc_write()`：名单整体发布、空的 `set `/`add`/`del` 拒绝、同样的 65551 字节上限、同样异步解析。

**判据**（`susfs_is_uid_allowed_for_sus_path()`，app id 取 `uid % 100000`）：

- `< 10000`（root、system）：**恒放行**——决策在查名单之前就返回了。
- `10000..19999`（app 号段）：查名单，置位才放行。
- `20000..89999`（共享的 system/oem uid）：**恒不放行**——落在位图外面，查不到就是 false。
- `>= 90000`（隔离 uid）：**恒放行**——判据在查名单之前返回 true。

启用之后，这条判据**取代**原来的 owner 规则（`caller_is_app && caller_uid != i_uid`）：规则的 owner 是不是调用者自己，不再影响结果。

> **警告**　空名单的含义是「没有哪个 app 能看见」，不是「不过滤」。`clear` 会让 `sus_path` 对每个 app uid 都隐藏；想回到上游默认行为（只对 app 隐藏、root 照旧可见），卸载模块或把名单设成需要放行的那些包名。

> **注意**　`hide_from_apps=0` 的规则不受这条判据约束——那类规则在查名单之前就先一步对所有进程（含 root）隐藏。

> **注意**　包数据库（`/data/system/packages.list`）在初始化时读不到，整层就不启用：`susfs_spuid_init()` 直接返回错误，节点不会创建，`sus_path` 继续走原来的 owner 规则。节点 `0777`，读与写都过 `susfs_control_visible()`。

## 附录 D sysfs 参数

**表 12**　`/sys/module/susfs_samsung_lkm/parameters/` 下的参数

| 参数 | 类型 | 默认 | 作用 |
|---|---|---|---|
| `expose_proc` | bool | `1` | 是否创建 `/proc/susfs_*` 节点（默认开） |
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

**表 13**　隐藏 ≠ 访问控制

| 通道 | 是否被拦 |
|---|---|
| 已经打开的 fd（`/proc/<pid>/fd/N`） | **不拦** |
| 注册规则**之前**已持有的引用 | **不拦** |
| 注册**之前**建立的硬链接 / bind mount | **不拦** |
| 按 `(dev, ino)` 工作的接口（`/proc/<pid>/map_files`、`maps`/`smaps` 的 inode 面） | **不拦** |
| 路径名解析（`open` / `stat` / `getdents64`） | 拦，答 `ENOENT` 或从目录列表消失 |

**表 14**　其它已知边界

| 项 | 说明 |
|---|---|
| `hide_modules` 只过滤"模块自己那一行" | 别的模块若**依赖**它，`/proc/modules` 的 used-by 列里仍会出现该名字 |
| `sus_path` 的 inode 复用 | 一条规则持有的 inode 若真的被解除 hash、而它的号码又被同一超级块里的另一个文件拿走，该规则会连带隐藏那个文件 |
| `add_open_redirect` 的参数个数 | 需要**三个**参数；工具自己的 usage 少印了第三个 |

```sh
ksu_susfs add_open_redirect <target> <redirected> <uid_scheme>   # uid_scheme: 0..4
```
