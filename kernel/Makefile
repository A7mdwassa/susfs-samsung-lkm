# susfs - SUSFS loadable kernel module (LKM)
#
# Build against DDK kernel headers (same image that builds kernelsu.ko):
#   make -C $KDIR M=$PWD ARCH=arm64 CC=clang LLVM=1 LLVM_IAS=1 modules
#
# Only the shipping module is built, and this objs list is the whole of it: the probe/test
# modules that were used while working the hooks out are not in this tree any more.

obj-m += susfs_samsung_lkm.o

susfs_samsung_lkm-objs := susfs_main.o patch_memory.o symbol_resolver.o lsm_hook.o \
              susfs_uname.o susfs_kstat.o sus_map.o sus_path.o sus_mount.o \
              spoof_cmdline.o susfs_open_redirect.o susfs_enable_log.o \
              susfs_avc_spoof.o susfs_supercall.o susfs_hide_syms.o susfs_puid.o susfs_appuid.o susfs_spuid.o imports_guard.o \
              ksu_umount_gate.o ksu_allow_gate.o susfs_fp_hook.o susfs_opath.o susfs_or_entry.o \
              susfs_create_gate.o susfs_create_vfs.o susfs_create_data.o susfs_create_policy.o \
              sus_mount_identity.o sus_mount_idmap.o sus_mount_prefix.o sus_mount_policy.o sus_mount_view.o sus_mount_ns_iter.o \
              fsnotify_lifetime.o btf_layout.o sus_dirent.o \
              susfs_samsung_cred.o susfs_rkp.o

# kallrecon: the symbol-recovery library symbol_resolver.c is built on (vendored,
# upstream kernel/kallrecon).  anchor.S carries the in-text anchor the slide scan
# starts from, so it must be listed as a .o like the rest.
#
# lib/raana is gone (local change): upstream only compiles it under KALLRECON_RAANA, which
# nothing here defines, so it never entered a build.  Its ifdef guards in deps.mk and
# discover.c are left as upstream has them; they simply never fire.
susfs_samsung_lkm-objs += kallrecon/lib/core.o kallrecon/lib/access.o kallrecon/lib/discover.o \
              kallrecon/lib/symbol.o kallrecon/lib/slide.o kallrecon/lib/fastboot.o \
              kallrecon/lib/hint.o kallrecon/lib/variant.o kallrecon/lib/anchor.o

# HooKern: the inline-hook engine vendored from upstream (kernel/HooKern, GPL-2.0,
# Copyright (C) 2026 dere3046).  Only the five objects the module needs are built - the same
# five upstream's own Makefile builds.
#
# The sources of the six families this tree does not use are gone (local change against
# upstream): hk_kprobe, hk_kretprobe, hk_redir and hk_ptr already have an equivalent here
# (susfs_kprobe.h, susfs_kstat.c, lsm_hook.c, patch_memory.c), while hk_binder and hk_sighook
# had no caller at all.  The HK_NO_* switches stay, and are now load-bearing: the call sites in
# hk.c reach the families through the static inline no-ops their headers define under those
# switches.  The headers themselves stay upstream-verbatim so a later sync diffs clean.
#
# hk_lsm.c and hk_cfi.c are kept uncompiled on purpose: the first is the reference for the
# 6.12+ static_calls_table route, the second is the only piece with no equivalent here (it
# demotes a kCFI mismatch instead of letting it panic) and costs nothing while unused.
#
# One local change against upstream: HK_ALLOW_PTE_WRITE is 0, so the engine never writes a
# page table to clear the BTI guarded bit.  That write is the only thing in HooKern that a
# Samsung EL2 would have to allow, and it is optional - with it off the trampoline returns
# through `ret x17` instead of `br x17`, measured working on the S9180 kernel.
susfs_samsung_lkm-objs += HooKern/hk.o HooKern/hk_ksym.o HooKern/hk_patch.o \
              HooKern/hk_flush.o HooKern/hk_inline.o
ccflags-y += -DHK_NO_KPROBE -DHK_NO_KRETPROBE -DHK_NO_PTR -DHK_NO_SIGHOOK -DHK_NO_REDIR
ccflags-y += -I$(src)/HooKern
CFLAGS_hk.o := -fno-sanitize=cfi
CFLAGS_hk_ksym.o := -fno-sanitize=cfi
CFLAGS_hk_patch.o := -fno-sanitize=cfi
CFLAGS_hk_flush.o := -fno-sanitize=cfi
CFLAGS_hk_inline.o := -fno-sanitize=cfi

# Samsung (RKP) target: a Samsung kernel protects its read-only-after-init text and
# rodata at EL2, so every mechanism that installs a hook by rewriting that memory -
# the LSM hook slot (lsm_hook.c) and the sys_call_table entry (susfs_fp_hook.c) -
# faults instead of landing.  With this on, ksu_patch_text() refuses the write and
# both layers are reached another way: a kprobe on the hook's dispatcher for the LSM
# layer, a kretprobe on the syscall symbol for the O_PATH layer.
#
# ON by default, the same way KernelSU's Samsung builds always pass
# CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT=y: this fork builds for Samsung, so the safe path is the
# one you get unless you ask for the other.  Build the upstream behaviour with
# `make ... SUSFS_SAMSUNG_NO_PATCH_TEXT=0` (verify.sh does, to diff the two).
SUSFS_SAMSUNG_NO_PATCH_TEXT ?= 1
ccflags-y += -DSUSFS_SAMSUNG_NO_PATCH_TEXT=$(SUSFS_SAMSUNG_NO_PATCH_TEXT)

# The dcache/icache flush helper is NOT picked at build time any more: which spelling a kernel
# carries is not decided by its version number (a vendor kernel can keep the pre-5.14 name, measured
# on a Samsung 5.x kernel), so kernel/patch_memory.c resolves it by name at run time.  Building with
# 5.14+ headers used to leave an undefined dcache_clean_inval_poc that such a kernel then refused to
# resolve, i.e. the module could not load at all.
#
# `srctree` is set only when kbuild reaches this file (make -C $KDIR M=$PWD ...).  The check for
# it used to be a parse-time $(error), which aborted make before any goal was chosen and so made
# the `all:` entry point below - and KDIR's default - unreachable.  It now lives in the `all:`
# recipe, i.e. it fires when the build is actually attempted.
KSU_SRCTREE_MISSING := $(if $(srctree),0,1)

# Match SukiSU's build flags: upstream code declares after statements and
# casts symbol addresses (unsigned long) to function pointers.
ccflags-y += -Wno-strict-prototypes -Wno-int-conversion -Wno-gcc-compat -Wno-missing-prototypes
ccflags-y += -Wno-declaration-after-statement -Wno-unused-function

# fs/mount.h (struct mount + real_mount) is a private header; its includes are
# all public, so -I$(srctree)/fs is enough to reach it via #include "mount.h".
ccflags-y += -I$(srctree)/fs

# Stack protector: arm64 got its per-task canary (read from sp_el0, no symbol involved) in 5.11,
# and the module inherits the kernel's mode.  Below that the kernel uses the global
# __stack_chk_guard, which the module then references - and that is the name `ksud insmod` cannot
# resolve (its kallsyms walk stops at the first record that is not three fields, while the bundled
# susfs_insmod reads the file to the end and does find it), so the load dies with
# "Unknown symbol __stack_chk_guard".  Nothing is lost where the kernel predates the canary: the
# guard would only protect this module's own stack.
KSU_KERNEL_HAS_PER_TASK_GUARD := $(shell [ "$(VERSION)" -gt 5 ] && echo yes)
ifeq ($(VERSION),5)
KSU_KERNEL_HAS_PER_TASK_GUARD := $(shell [ "$(PATCHLEVEL)" -ge 11 ] && echo yes)
endif
ifneq ($(KSU_KERNEL_HAS_PER_TASK_GUARD),yes)
ccflags-y += -fno-stack-protector
endif

# SELinux private headers are not needed: the LSM layer reaches SELinux through the live
# security_hook_heads / static_calls_table (see kernel/lsm_hook.c), not through ss/ or flask.h,
# so the -I lines that used to sit here "for when the feature lands" are gone with it.

KDIR ?= /lib/modules/$(shell uname -r)/build

all:
ifeq ($(KSU_SRCTREE_MISSING),1)
	@echo "srctree is not set - build this module through kbuild: make -C \$${KDIR} M=\$${PWD} modules" >&2
	@exit 1
else
	$(MAKE) -C $(KDIR) M=$(PWD) modules
endif

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
