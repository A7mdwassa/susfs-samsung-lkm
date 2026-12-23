// SPDX-License-Identifier: GPL-2.0-only
/*
 * sus_dirent.c - answer getdents64 without ever writing a hidden name.
 *
 * sus_path_dirent_filter() rewrote the caller's buffer after the syscall, and two detectors read
 * that: an all-hidden chunk was left with one d_ino = 0 / empty-name record (a real filesystem
 * never emits d_ino 0), and a second thread flipping the buffer PROT_NONE made the scrub fault,
 * which fell back to returning the chunk unfiltered.
 * Nothing is rewritten here: iterate_dir() runs with our own filldir that simply does not emit
 * hidden names - nothing to scrub, nothing to fault, and an all-hidden stretch continues to the
 * next entry inside the same call.  iterate_dir() is EXPORT_SYMBOL and carries i_rwsem, f_pos,
 * fsnotify and the LSM check, so only filldir64()'s record layout is reimplemented.
 * Shared by native getdents64 and both compat variants.
 */

#include <linux/version.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/atomic.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/mutex.h>
#include <linux/uaccess.h>
#include <linux/sched/signal.h>
#include <linux/string.h>
#include <linux/limits.h>	/* NAME_MAX/PATH_MAX: the name a filldir callback hands over */
#include <asm/ptrace.h>

#include "susfs.h"
#include "susfs_log.h"
#include "symbol_resolver.h"

/* 6.1 turned filldir_t's "keep going" from 0 into true. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
#define SD_RET	bool
#define SD_GO	true
#define SD_STOP	false
#else
#define SD_RET	int
#define SD_GO	0
#define SD_STOP	-EINVAL
#endif

struct sd_dirent64 {
	u64		d_ino;
	s64		d_off;
	unsigned short	d_reclen;
	unsigned char	d_type;
	char		d_name[];
};

struct sd_dirent_compat {
	u32		d_ino;
	u32		d_off;
	unsigned short	d_reclen;
	char		d_name[];
};

struct sd_buf {
	struct dir_context		ctx;
	void __user			*current_dir;
	int				prev_reclen;
	int				count;
	int				error;
	bool				compat;
	u64				s_dev;	/* sb dev of the listing's directory (dirent identity) */
	const struct file_system_type *s_type;	/* its fs type: self-protect cross-instance tier */
};

static int (*sd_iterate_dir)(struct file *, struct dir_context *);
static struct file *(*sd_fget)(unsigned int);
static bool sd_armed;

static bool prefilter = true;
module_param(prefilter, bool, 0644);

static DEFINE_PER_CPU(u64, n_sd_calls);
static DEFINE_PER_CPU(u64, n_sd_hidden);

/* The prefilter, not the post-hoc filter, is what answers a listing on these kernels, so
 * these are the counts that say whether it ran and what it dropped.
 */
void susfs_sus_dirent_stats(int *calls, int *hidden)
{
	*calls = (int)susfs_pcpu_sum_u64(&n_sd_calls);
	*hidden = (int)susfs_pcpu_sum_u64(&n_sd_hidden);
}

/* fs/readdir.c's verify_dirent_name(), which is static there - both halves of it: the length bound
 * is the one this used to drop, and the kernel applies the whole check before it writes anything,
 * which is why it is called before the copy below and not after.
 */
static bool sd_name_ok(const char *name, int len)
{
	return len > 0 && len < PATH_MAX && !memchr(name, '/', len);
}

static SD_RET sd_filldir(struct dir_context *ctx, const char *name, int namlen,
			 loff_t offset, u64 ino, unsigned int d_type)
{
	struct sd_buf *buf = container_of(ctx, struct sd_buf, ctx);
	void __user *dirent, *prev;
	int reclen;
	char nbuf[NAME_MAX + 1];
	int prev_reclen;

	/* A filldir callback hands over (pointer, length), NOT a C string: the NUL the kernel relies
	 * on is one IT appends in the CALLER's buffer (filldir64 -> unsafe_copy_dirent_name), and a
	 * filesystem that passes on raw reply bytes never had one - fuse does exactly that
	 * (`dir_emit(ctx, dirent->name, dirent->namelen, ...)` straight out of its reply buffer),
	 * which is how Android's /sdcard and /storage/emulated are served.  Handing that pointer to
	 * sus_path_dirent_hidden() means strcmp() reads past namlen, and whenever the byte after the
	 * name is not a NUL the comparison simply misses - i.e. the hidden name IS written to the
	 * caller, which is the one thing this layer exists to prevent.  Copy it out and terminate it
	 * first; a name that cannot be one (too long for NAME_MAX, or rejected by
	 * verify_dirent_name()) is not matched here and falls into the check below.
	 */
	if (namlen > 0 && namlen <= NAME_MAX) {
		memcpy(nbuf, name, namlen);
		nbuf[namlen] = 0;
		if (sus_path_dirent_hidden(buf->s_dev, buf->s_type, ino, nbuf)) {
			this_cpu_inc(n_sd_hidden);
			return SD_GO;
		}
	}

	if (!sd_name_ok(name, namlen)) {
		buf->error = -EIO;
		return SD_STOP;
	}
	if (buf->compat)
		reclen = ALIGN(offsetof(struct sd_dirent_compat, d_name) + namlen + 2,
				       sizeof(u32));
	else
		reclen = ALIGN(offsetof(struct sd_dirent64, d_name) + namlen + 1,
				       sizeof(u64));
	buf->error = -EINVAL;
	if (reclen > buf->count)
		return SD_STOP;
	/* After the room check, where compat_filldir() has it: a first entry that both overflows
	 * the 32-bit d_ino and does not fit answers EINVAL there, and testing the ino first
	 * answered EOVERFLOW instead.  Any later entry hides the difference anyway, because the
	 * tail fixup overwrites buf->error with the byte count.
	 */
	if (buf->compat && ino > (u64)U32_MAX) {
		buf->error = -EOVERFLOW;
		return SD_STOP;
	}
	prev_reclen = buf->prev_reclen;
	if (prev_reclen && signal_pending(current))
		return SD_STOP;

	dirent = buf->current_dir;
	prev = (void __user *)dirent - prev_reclen;

	/* Same order as filldir64(): the previous record learns this entry's position.  With
	 * prev_reclen 0 that write lands on this record and is overwritten by the next entry,
	 * or by the tail fixup below.
	 */
	if (buf->compat) {
		if (put_user((u32)offset, &((struct sd_dirent_compat __user *)prev)->d_off) ||
		    put_user((u32)ino, &((struct sd_dirent_compat __user *)dirent)->d_ino) ||
		    put_user((unsigned short)reclen,
			     &((struct sd_dirent_compat __user *)dirent)->d_reclen) ||
		    copy_to_user((char __user *)dirent + offsetof(struct sd_dirent_compat, d_name),
				 name, namlen) ||
		    put_user((char)0,
			     (char __user *)dirent + offsetof(struct sd_dirent_compat, d_name) + namlen) ||
		    put_user((unsigned char)d_type, (char __user *)dirent + reclen - 1)) {
			buf->error = -EFAULT;
			return SD_STOP;
		}
	} else if (put_user(offset, &((struct sd_dirent64 __user *)prev)->d_off) ||
		   put_user(ino, &((struct sd_dirent64 __user *)dirent)->d_ino) ||
		   put_user((unsigned short)reclen,
			    &((struct sd_dirent64 __user *)dirent)->d_reclen) ||
		   put_user((unsigned char)d_type, &((struct sd_dirent64 __user *)dirent)->d_type) ||
		   copy_to_user((char __user *)dirent + offsetof(struct sd_dirent64, d_name),
				name, namlen) ||
		   put_user((char)0,
			    (char __user *)dirent + offsetof(struct sd_dirent64, d_name) + namlen)) {
		buf->error = -EFAULT;
		return SD_STOP;
	}

	buf->error = 0;
	buf->prev_reclen = reclen;
	buf->current_dir = (void __user *)dirent + reclen;
	buf->count -= reclen;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	ctx->count -= reclen;		/* the field the lower layer reads; see the entry point */
#endif
	return SD_GO;
}

/*
 * fs/readdir.c's getdents/getdents64 implementation with sd_filldir in place of filldir64
 * or compat_filldir.
 * Returns false when this layer did not answer, and the caller falls back to the original
 * syscall plus the post-hoc filter - so hiding never stops, it only becomes detectable again.
 */
__nocfi bool susfs_dirent_prefilter(const struct pt_regs *regs, long *out,
					bool compat)
{
	unsigned int fd = (unsigned int)regs->regs[0];
	unsigned int count = (unsigned int)regs->regs[2];
	struct sd_buf buf = {};
	bool pos_locked = false;
	struct file *f;
	long error;

	if (!READ_ONCE(prefilter) || !sd_armed || !sd_iterate_dir || !sd_fget)
		return false;
	/* No rule at all: let the kernel's own getdents64 run.  The tail filter still counts
	 * n_dirent_no_rule[lay] and returns the syscall's answer unchanged. */
	if (!sus_path_dirent_rules_present())
		return false;

	this_cpu_inc(n_sd_calls);
	buf.ctx.actor = sd_filldir;
	buf.ctx.pos = 0;
	buf.current_dir = (void __user *)regs->regs[1];
	buf.count = (int)count;
	buf.compat = compat;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	/* 6.16 gave dir_context a `count` field: the kernel keeps the remaining room there (its own
	 * filldir64 decrements it) and the filesystems read it as the buffer-size hint - fuse does
	 * `clamp((unsigned int)ctx->count, PAGE_SIZE, max)`, overlayfs hands it to the lower layer.
	 * Left at 0 it means "no room": fuse silently clamps back to one page per call (the pre-6.16
	 * behaviour, measurably different from stock) and overlayfs passes 0 down.  Filled here and
	 * kept in step in sd_filldir().
	 */
	buf.ctx.count = (int)count;
#endif

	f = sd_fget(fd);
	if (!f) {
		*out = -EBADF;
		return true;
	}
	buf.s_dev = (u64)f->f_path.dentry->d_sb->s_dev;
	buf.s_type = f->f_path.dentry->d_sb->s_type;

	/* What fdget_pos() does for the real syscall.  Without it two threads reading one
	 * shared fd both start from the same f_pos and the listing repeats itself - measured
	 * at 414 duplicates in 846 records before this was here.  The kernel only takes the
	 * lock when file_count() > 1; taking it whenever the mode bit is set is the same lock
	 * in the same order (f_pos_lock, then i_rwsem inside iterate_dir), minus the fast path.
	 */
	if (f->f_mode & FMODE_ATOMIC_POS) {
		mutex_lock(&f->f_pos_lock);
		pos_locked = true;
	}

	error = sd_iterate_dir(f, &buf.ctx);
	if (error >= 0)
		error = buf.error;
	if (buf.prev_reclen) {
		void __user *last = (void __user *)buf.current_dir - buf.prev_reclen;
		int tail_error;

		if (buf.compat)
			tail_error = put_user((u32)buf.ctx.pos,
					      &((struct sd_dirent_compat __user *)last)->d_off);
		else
			tail_error = put_user((s64)buf.ctx.pos,
					      &((struct sd_dirent64 __user *)last)->d_off);
		if (tail_error)
			error = -EFAULT;
		else
			error = (long)count - buf.count;
	}

	if (pos_locked)
		mutex_unlock(&f->f_pos_lock);
	fput(f);

	*out = error;
	return true;
}

int susfs_sus_dirent_init(void)
{
	sd_iterate_dir = (void *)find_kernel_symbol_exact("iterate_dir");
	sd_fget = (void *)find_kernel_symbol_exact("fget");
	if (!sd_iterate_dir || !sd_fget) {
		pr_warn("sus_dirent: iterate_dir=%px fget=%px - staying off, the post-hoc filter keeps hiding\n",
			(void *)sd_iterate_dir, (void *)sd_fget);
		return 0;
	}
	sd_armed = true;
	SUSFS_LOGI("sus_dirent: armed, iterate_dir=%px fget=%px\n",
		   (void *)sd_iterate_dir, (void *)sd_fget);
	return 0;
}

void susfs_sus_dirent_exit(void)
{
	sd_armed = false;
	SUSFS_LOGI("sus_dirent: calls=%d hidden=%d\n",
		   (int)susfs_pcpu_sum_u64(&n_sd_calls), (int)susfs_pcpu_sum_u64(&n_sd_hidden));
}
