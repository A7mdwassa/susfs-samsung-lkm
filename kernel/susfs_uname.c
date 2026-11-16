// SPDX-License-Identifier: GPL-2.0
/*
 * susfs_uname.c - spoof uname release/version (SUSFS SPOOF_UNAME).  Upstream patches the body of
 * SYSCALL_DEFINE1(newuname) between the memcpy(utsname) and copy_to_user; the LKM equivalent hooks
 * __arm64_sys_newuname with a kretprobe and rewrites the release/version fields of the user buffer just before
 * the syscall returns - the target pages were just faulted in by the original copy_to_user, so the handler's
 * copy_to_user cannot fault, and "default" copies the device's CURRENT utsname()->release/version at runtime.
 * Upstream semantics: OFF by default, enabled by CMD_SUSFS_SET_UNAME alone, kretprobe registered lazily.
 */
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>
#include <linux/string.h>
#include <linux/mutex.h>	/* uname_ctl_lock: serialises the arm/disarm pair */
#include <linux/version.h>
#include "susfs_abi.h"
#include "susfs_log.h"
#include "susfs.h"	/* susfs_abi_path_ok */
#include "susfs_kprobe.h"
#include "HooKern/hk_inline.h"

#define SUSFS_UNAME_LEN (__NEW_UTS_LEN + 1)

static char fake_release[SUSFS_UNAME_LEN];
static char fake_version[SUSFS_UNAME_LEN];
static bool uname_spoof_enabled;

/* optional insmod-time override; supercall is the primary interface */
module_param_string(release, fake_release, sizeof(fake_release), 0644);
module_param_string(version, fake_version, sizeof(fake_version), 0644);
module_param(uname_spoof_enabled, bool, 0644);
MODULE_PARM_DESC(release, "fake uname release (insmod override)");
MODULE_PARM_DESC(version, "fake uname version (insmod override)");
MODULE_PARM_DESC(uname_spoof_enabled, "enable uname spoofing (insmod override)");

/* __arm64_sys_newuname is what sys_call_table[] holds, so invoke_syscall() reaches it through a
 * pointer: the entry word is the landing pad and the word after it signs x30, which is why a
 * kretprobe could not be armed here at either offset.  The branch patch keeps the pad at +0, puts
 * the branch at +4, and hands back a stub that runs the signature and the displaced instruction -
 * that stub is what the wrapper calls to run the original.  Everything the kretprobe kept in its
 * instance is a local here. */
typedef long (*uname_syscall_fn)(const struct pt_regs *regs);

static uname_syscall_fn uname_call;
static struct hk_inline uname_site;

long __nocfi uname_wrap(const struct pt_regs *regs)
{
    /* A branch-patch wrapper is entered with the syscall's own pt_regs, so
     * regs->regs[0] IS the user's struct new_utsname *.  (The kretprobe this
     * replaced saw the same value in x0, but through a probe frame, which is
     * why it had to dereference once more.) */
    struct new_utsname __user *name = (struct new_utsname __user *)regs->regs[0];
    long ret;

    if (!uname_call)
        return -ENOSYS;
    ret = uname_call(regs);
    if (ret || !name || !uname_spoof_enabled)
        return ret;
    /* the original copy_to_user just faulted the pages in, so this one cannot fault */
    if (copy_to_user((char __user *)name + offsetof(struct new_utsname, release),
                     fake_release, SUSFS_UNAME_LEN))
        return ret;
    if (copy_to_user((char __user *)name + offsetof(struct new_utsname, version),
                     fake_version, SUSFS_UNAME_LEN))
        return ret;
    return ret;
}

static bool uname_registered;

/* Serialises the arm/disarm pair - the full reasoning is in susfs_avc_spoof.c's avc_ctl_lock:
 * register_kprobe() answers -EINVAL once another task has resolved .addr, and the failure branch
 * below clears .addr - which, without this lock, disarms a probe that is LIVE without ever
 * unregistering it, leaving its breakpoint installed after the module is freed.  Two tasks can
 * send CMD_SUSFS_SET_UNAME at the same time (each supercall runs in its own task_work). */
static DEFINE_MUTEX(uname_ctl_lock);

static int uname_register(void)
{
    int rc;

    mutex_lock(&uname_ctl_lock);
    if (uname_registered) {
        mutex_unlock(&uname_ctl_lock);
        return 0;
    }
    rc = hk_inline_hook(&uname_site, "__arm64_sys_newuname", "uname_wrap");
    if (rc) {
        mutex_unlock(&uname_ctl_lock);
        return rc;
    }
    uname_call = (uname_syscall_fn)uname_site.orig;
    uname_registered = true;
    mutex_unlock(&uname_ctl_lock);
    SUSFS_LOGI("uname spoof armed: release=%s version=%s\n",
            fake_release, fake_version);
    return 0;
}

static void uname_unregister(void)
{
    mutex_lock(&uname_ctl_lock);
    if (!uname_registered) {
        mutex_unlock(&uname_ctl_lock);
        return;
    }
    /* Restore the entry first: after this no new call enters the wrapper, and one already
     * inside still sees a valid uname_call. */
    hk_inline_unhook(&uname_site);
    uname_call = NULL;
    uname_registered = false;
    mutex_unlock(&uname_ctl_lock);
}

/* The insmod/sysfs parameter path does not go through the supercall's strscpy_pad(): the
 * kernel's own param_set_copystring() strcpy()s into the buffer and leaves the rest of it
 * alone, so a value that arrived that way needs the same padding before it is handed out. */
static void uname_pad(char *s, size_t size)
{
    size_t n = strnlen(s, size);

    if (n < size)
        memset(s + n, 0, size - n);
}

int susfs_uname_init(void)
{
    uname_pad(fake_release, sizeof(fake_release));
    uname_pad(fake_version, sizeof(fake_version));

    if (uname_spoof_enabled && fake_release[0] && fake_version[0]) {
        int rc = uname_register();

        if (rc)
            pr_warn("register_kretprobe(newuname) failed %d\n", rc);
    } else {
        SUSFS_LOGI("uname spoof: disabled (enable via CMD_SUSFS_SET_UNAME)\n");
    }
    return 0;
}

void susfs_uname_exit(void)
{
    uname_unregister();
}

/* supercall: CMD_SUSFS_SET_UNAME */
void susfs_uname_supercall(void __user **arg)
{
    struct st_susfs_uname info = {0};
    int rc;

    if (copy_from_user(&info, (void __user *)*arg, sizeof(info))) {
        info.err = -EFAULT;
        goto out;
    }
    if (*info.release == '\0' || *info.version == '\0') {
        /* -EINVAL: the buffer came across fine, the VALUE is what is wrong. */
        info.err = -EINVAL;
        goto out;
    }
    /* char[65] ABI fields the caller need not terminate; strcmp() and strscpy() below would run past the end. */
    if (!susfs_abi_path_ok(info.release, sizeof(info.release)) ||
        !susfs_abi_path_ok(info.version, sizeof(info.version))) {
        info.err = -ENAMETOOLONG;
        goto out;
    }

    /* "default" copies the device's CURRENT uname at runtime */
    /* strscpy_pad(), not strscpy(): the kernel's own utsname fields are zero-padded to their
     * full width, so an unpadded copy hands the caller the tail of whatever longer value was
     * set before - residue no genuine uname(2) can produce. */
    if (!strcmp(info.release, "default"))
        strscpy_pad(fake_release, utsname()->release, sizeof(fake_release));
    else
        strscpy_pad(fake_release, info.release, sizeof(fake_release));
    if (!strcmp(info.version, "default"))
        strscpy_pad(fake_version, utsname()->version, sizeof(fake_version));
    else
        strscpy_pad(fake_version, info.version, sizeof(fake_version));

    uname_spoof_enabled = true;
    rc = uname_register();
    if (rc) {
        info.err = rc;
        goto out;
    }
    info.err = 0;
    SUSFS_LOGI("uname spoof set: release=%s version=%s\n", fake_release, fake_version);
out:
    /* upstream writes back only ->err for input-type commands */
    if (copy_to_user(&((struct st_susfs_uname __user *)*arg)->err,
                     &info.err, sizeof(info.err)))
        pr_warn("uname supercall copy_to_user failed\n");
}
