// SPDX-License-Identifier: GPL-2.0-only
/*
 * lsm_hook.c - runtime LSM hook installation (ported from KernelSU/SukiSU hook/lsm_hook.c).
 * Both shapes write read-only text through ksu_patch_text() (the replacement lives in module
 * .text), so every patch goes through stop_machine.
 *
 *   replace - overwrite the function slot of the struct security_hook_list that matches a symbol
 *             resolved by name; the old pointer is kept in hook->original and must be called for
 *             pass-through.  The slot belongs to another LSM (SELinux), so the hook runs at that
 *             LSM's position and an earlier denying LSM masks it.
 *   insert  - add our own node at the HEAD of the same hlist: nothing is resolved, nothing to
 *             call through, and it runs before every registered LSM, so it can only add a denial.
 *
 * On 6.12+ there is no hlist: both shapes act on static_calls_table, found by the address
 * kallsyms has for `selinux_<member>` (offsetof into the table is only right while MAX_LSM_COUNT
 * and the hook order match the tree the module was built against).
 */
#include <linux/compiler.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/lsm_hooks.h>
#include <linux/mutex.h>
#include <linux/delay.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/uaccess.h>		/* copy_from_kernel_nofault() - ksu_lsm_read_ptr() is used by BOTH version paths, so this include is not gated */
#include <linux/version.h>		/* LINUX_VERSION_CODE for the gates below (do not rely on a transitive include) */
#include <linux/namei.h>		/* kern_path() - ksu_lsm_selfcheck() walks one path */

#include "symbol_resolver.h"
#include "lsm_hook.h"
#include "btf_layout.h"
#include "patch_memory.h"
#include "susfs_log.h"
#include "susfs.h"	/* susfs_note_denied() */
#if SUSFS_SAMSUNG_NO_PATCH_TEXT
#include <linux/ptrace.h>
#include <linux/kallsyms.h>	/* KSYM_SYMBOL_LEN, to name the probed dispatcher */
#include "susfs_kprobe.h"
#endif
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
#include <linux/static_call.h>		/* __static_call_update() - EXPORT_SYMBOL_GPL */
#include <linux/static_call_types.h>	/* struct static_call_key */
#include <linux/lsm_count.h>		/* MAX_LSM_COUNT = the slots each hook has */
#include <linux/kallsyms.h>		/* KSYM_SYMBOL_LEN, to name the target function */
#endif

struct ksu_lsm_hook_entry {
	struct ksu_lsm_hook *hook;
};

/* Defined below; called from ksu_unregister_lsm_hook(). */
static void ksu_lsm_hook_drain(void);

static DEFINE_MUTEX(ksu_lsm_hook_lock);
static struct ksu_lsm_hook_entry ksu_lsm_hook_entries[16];
static int ksu_lsm_hook_count;

static bool ksu_lsm_hook_is_tracked(struct ksu_lsm_hook *hook)
{
	int i;

	for (i = 0; i < ksu_lsm_hook_count; i++) {
		if (ksu_lsm_hook_entries[i].hook == hook)
			return true;
	}

	return false;
}

static int ksu_lsm_hook_track(struct ksu_lsm_hook *hook)
{
	if (ksu_lsm_hook_is_tracked(hook))
		return 0;

	if (ksu_lsm_hook_count >= ARRAY_SIZE(ksu_lsm_hook_entries)) {
		pr_err("lsm_hook: tracking table full, cannot record %s\n", hook->head_name ?: "unknown");
		return -ENOSPC;
	}

	ksu_lsm_hook_entries[ksu_lsm_hook_count++].hook = hook;
	return 0;
}

static void ksu_lsm_hook_untrack(struct ksu_lsm_hook *hook)
{
	int i;

	for (i = 0; i < ksu_lsm_hook_count; i++) {
		if (ksu_lsm_hook_entries[i].hook != hook)
			continue;

		ksu_lsm_hook_entries[i] = ksu_lsm_hook_entries[--ksu_lsm_hook_count];
		return;
	}
}

static int ksu_lsm_hook_patch_slot(void **slot, void *value)
{
	void *patched = value;
	int ret;

	ret = ksu_patch_text(slot, &patched, sizeof(patched), KSU_PATCH_TEXT_FLUSH_DCACHE);
	if (!ret)
		smp_wmb();

	return ret;
}

/* Both version paths below read kernel pointers they did not place themselves: the >= 6.12 one
 * walks static_calls_table, the < 6.12 one walks security_hook_heads.  A pointer that is not a
 * kernel address is refused, and every read goes through copy_from_kernel_nofault(), so a damaged
 * structure is skipped rather than faulted on.
 *
 * The identity scan walks lists this module never touched before, so a pointer that is not a
 * kernel address stops the walk instead of being dereferenced.
 */
#define KSU_LSM_KPTR_MIN	0xff00000000000000UL

static bool ksu_lsm_kptr_plausible(const void *p)
{
	return (unsigned long)p >= KSU_LSM_KPTR_MIN;
}

static int ksu_lsm_read_ptr(const void *addr, void *out)
{
	memset(out, 0, sizeof(void *));
	return (int)copy_from_kernel_nofault(out, addr, sizeof(void *));
}

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
/* ---- insertion into a hook list (hook->insert) -------------------------------
 * SELinux's node lives in selinux_hooks[] __lsm_ro_after_init, hence ksu_patch_text()
 * below; our node is writable and becomes reachable only once head->first is patched, so
 * no walk can observe a half-initialised node.
 */

/* How many entries of a list are looked at while identifying it; a list is short and this only
 * bounds the walk.
 */
#define KSU_LSM_HEAD_SCAN_ENTRIES	64
/* How many words of a struct security_hook_list are inspected when its `head` back pointer or its
 * hook slot is looked for.  Both are found by value, never by offsetof: the member layout is LSM
 * ABI, but the offsets are kernel-specific, and a wrong offset reads unrelated memory.
 */
#define KSU_LSM_ENTRY_WORDS		8

/* How many consecutive words that are not a list head end the scan of security_hook_heads.  The
 * size of that struct is NOT usable: it is the number of hook members, which every kernel config
 * can change, so a build-time sizeof() both stops short and - the measured failure - walks past
 * the end of the member array into the globals behind it, where a word that is not a list head was
 * followed as one.  The end of the array is recognised by an empty run instead, which no kernel can
 * misinterpret: every hook member after the last non-empty one is NULL.
 */
#define KSU_LSM_EMPTY_RUN_STOP		64

/* Does @node follow @prev in the list?  A struct hlist_node is { next, pprev }, and neither
 * member's position inside struct security_hook_list is needed here: pprev holds the address of the
 * word that points at @node, which is &head->first for the first node (an hlist_head is that one
 * word, so the two addresses are equal) and the previous node for every later one.  A word in
 * security_hook_heads that is not a list head does not satisfy this, which is what lets the scan
 * stop at the end of the member array instead of trusting a build-time sizeof().
 */
static bool ksu_lsm_node_follows(const void *prev, const void *node)
{
	const char *word = node;
	void *pprev = NULL;

	if (ksu_lsm_read_ptr(word + sizeof(void *), &pprev))
		return false;
	return pprev == prev;
}

/* Does @entry hold any of @addrs?  The hook slot is located by value, so neither the union's
 * member offset nor hook->hook_offset is needed.
 */
static bool ksu_lsm_entry_has_fn(const void *entry, const unsigned long *addrs, int n)
{
	const void *const *word = entry;
	int i, j;

	for (i = 0; i < KSU_LSM_ENTRY_WORDS; i++) {
		void *v = NULL;

		if (ksu_lsm_read_ptr(word + i, &v))
			return false;
		for (j = 0; j < n; j++) {
			if (v == (void *)addrs[j])
				return true;
		}
	}
	return false;
}

/* The address of the word inside @entry that holds @target, or NULL.  Same reason as above: the
 * slot is the word whose value is the function that was resolved by name.
 */
static void **ksu_lsm_entry_slot(const void *entry, void *target)
{
	const void *const *word = entry;
	int i;

	for (i = 0; i < KSU_LSM_ENTRY_WORDS; i++) {
		void *v = NULL;

		if (ksu_lsm_read_ptr(word + i, &v))
			return NULL;
		if (v == target)
			return (void **)(word + i);
	}
	return NULL;
}

/* The next node of the same list, or NULL.  @node is the hlist_node the head points at, or the
 * node a previous link led to, and an hlist_node's first word is its forward link: the chain is
 * followed without knowing where inside struct security_hook_list the node sits.  The link is read
 * nofault, and the caller checks that the entry it lands on belongs to this list.
 */
static void *ksu_lsm_node_next(const void *node)
{
	void *next = NULL;

	if (ksu_lsm_read_ptr(node, &next))
		return NULL;
	return next;
}

/* struct security_hook_list as the RUNNING kernel describes it in BTF.
 *
 * The struct is a __randomize_layout candidate, so offsetof() in this build describes the tree it
 * was compiled against and not necessarily the kernel it is loaded into.  BTF is that kernel's own
 * record of its layout: the offsets are read from it once, and the live measurement in
 * ksu_lsm_resolve_layout() has to agree with them.  When BTF has no answer the measurement stands
 * alone, which is how this file worked before.
 */
static bool ksu_lsm_btf_tried;
static bool ksu_lsm_btf_ok;
static struct ksu_lsm_layout ksu_lsm_btf_l;
static size_t ksu_lsm_btf_heads_size;	/* 0 = BTF did not size security_hook_heads */

static bool ksu_lsm_btf_resolve(void)
{
	size_t hook = 0, list = 0, head = 0, lsm = 0, size = 0;
	int err;

	if (ksu_lsm_btf_tried)
		return ksu_lsm_btf_ok;
	ksu_lsm_btf_tried = true;

	if (susfs_btf_layout_init()) {
		SUSFS_LOGW("lsm_hook: no BTF to describe struct security_hook_list\n");
		return false;
	}
	/* security_hook_list.lsm is char * before 6.4 and struct lsm_id * after, so only its name
	 * identifies it; hook's payload is a union, which susfs_btf_matches() accepts as a type.
	 */
	err = susfs_btf_field_offset("security_hook_list", "hook", "security_list_options", &hook);
	if (!err)
		err = susfs_btf_field_offset("security_hook_list", "list", "hlist_node", &list);
	if (!err)
		err = susfs_btf_field_offset("security_hook_list", "head", "hlist_head*", &head);
	if (!err)
		err = susfs_btf_field_offset("security_hook_list", "lsm", NULL, &lsm);
	if (err) {
		SUSFS_LOGW("lsm_hook: struct security_hook_list is not described by this kernel's BTF (%d)\n",
				err);
		return false;
	}
	if (hook == list || hook == head || hook == lsm ||
		list == head || list == lsm || head == lsm ||
		(hook | list | head | lsm) % sizeof(void *)) {
		SUSFS_LOGE("lsm_hook: BTF puts hook=%zu list=%zu head=%zu lsm=%zu in struct security_hook_list, which is not a layout this file can write - ignoring BTF\n",
				hook, list, head, lsm);
		return false;
	}
	ksu_lsm_btf_l.hook = hook;
	ksu_lsm_btf_l.list = list;
	ksu_lsm_btf_l.head_field = head;
	ksu_lsm_btf_l.lsm = lsm;
	if (!susfs_btf_struct_size("security_hook_heads", &size) &&
		size >= head + sizeof(struct hlist_head) && size <= 4096)
		ksu_lsm_btf_heads_size = size;
	ksu_lsm_btf_ok = true;
	SUSFS_LOGI("lsm_hook: BTF layout of struct security_hook_list: hook=%zu list=%zu head=%zu lsm=%zu, security_hook_heads=%zu\n",
			hook, list, head, lsm, ksu_lsm_btf_heads_size);
	return true;
}

static size_t ksu_lsm_heads_limit(void)
{
	return ksu_lsm_btf_heads_size ? ksu_lsm_btf_heads_size : sizeof(struct security_hook_heads);
}

/* The offset of @hook's hlist_head inside security_hook_heads.  BTF names the member, so this is
 * right even when the kernel's hook order differs from this build's headers; the compiled-in
 * offset stays the last resort.
 */
static size_t ksu_lsm_head_offset(struct ksu_lsm_hook *hook)
{
	size_t off = 0, size = 0;

	if (!hook->head_name || susfs_btf_layout_init())
		return hook->head_offset;
	if (susfs_btf_field_offset("security_hook_heads", hook->head_name, "hlist_head", &off))
		return hook->head_offset;
	/* The bound has to come from the same source as the offset, or a struct that grew past this
	 * build's would have a valid member rejected here.
	 */
	if (!ksu_lsm_btf_heads_size && !susfs_btf_struct_size("security_hook_heads", &size) &&
		size && size <= 4096)
		ksu_lsm_btf_heads_size = size;
	if (off + sizeof(struct hlist_head) > ksu_lsm_heads_limit())
		return hook->head_offset;
	return off;
}

/* Find the list head for @hook by IDENTITY instead of by the build-time offset: the offset is
 * only this hook's list when the kernel's hook order matches the tree this module was compiled
 * against, and the offset path below cannot tell - a list belonging to ANOTHER hook reports the
 * computed address back, because its entries were linked to it.  Inserting the replacement there
 * means the kernel calls it with another hook's prototype.  What identifies a list is which
 * implementation of `selinux_<member>` its entries hold.  A second matching list is reported
 * through @ambiguous_out: the name then does not identify one list, and guessing is not allowed.
 */
static int ksu_lsm_hook_head_by_identity(unsigned long heads_addr, struct ksu_lsm_hook *hook,
										struct hlist_head **out, struct hlist_head **ambiguous_out)
{
	unsigned long addrs[8];
	char want[64];
	int n_addrs, i;
	int miss_run;
	unsigned long off;
	void *functable;

	*out = NULL;
	*ambiguous_out = NULL;

	snprintf(want, sizeof(want), "selinux_%s", hook->head_name);

	n_addrs = ksu_find_symbol_all(want, addrs, (int)ARRAY_SIZE(addrs));
	if (n_addrs == (int)ARRAY_SIZE(addrs))
		pr_warn("lsm_hook: %s: more than %d addresses are named %s - only the first %d are considered\n",
				hook->head_name, (int)ARRAY_SIZE(addrs), want, n_addrs);

	/* The funtable spelling of the same name as well: under LLVM CFI (< 6.1) a hook table slot
	 * holds the ".cfi_jt" stub rather than the function body, so the exact name alone would never
	 * match on 5.10/5.15.  kCFI has no such stub, and there the two resolve to one address.
	 */
	functable = ksu_resolve_symbol_for_functable_hook(want);
	if (functable) {
		for (i = 0; i < n_addrs; i++) {
			if ((void *)addrs[i] == functable)
				break;
		}
		if (i == n_addrs && n_addrs < (int)ARRAY_SIZE(addrs))
			addrs[n_addrs++] = (unsigned long)functable;
	}

	if (!n_addrs) {
		pr_warn("lsm_hook: %s: kallsyms has no address named %s, so its list cannot be identified\n",
				hook->head_name, want);
		return -ENOENT;
	}

	/* The scan boundary is NOT sizeof(struct security_hook_heads): that is the number of hook
	 * members, which every kernel config can change, and a build-time size walks past the end of
	 * the member array into the globals behind it (measured: the word 0x1000000018 was followed as
	 * a list entry).  The array is walked word by word and stopped by a run of words that are not a
	 * list head, which is what the tail of the member array looks like on any kernel.  A word only
	 * counts as a head when the entry it points at names it back, so the globals behind the array
	 * are skipped, not misinterpreted.
	 */
	for (off = 0, miss_run = 0; miss_run < KSU_LSM_EMPTY_RUN_STOP;
	     off += sizeof(struct hlist_head)) {
		struct hlist_head *head = (struct hlist_head *)(heads_addr + off);
		void *node = NULL;
		bool found = false;

		if (ksu_lsm_read_ptr(&head->first, &node) || !node ||
		    !ksu_lsm_kptr_plausible(node) || !ksu_lsm_node_follows(head, node)) {
			miss_run++;
			continue;
		}
		miss_run = 0;

		for (i = 0; node && i < KSU_LSM_HEAD_SCAN_ENTRIES; i++) {
			struct security_hook_list *e =
				hlist_entry_safe(node, struct security_hook_list, list);
			void *next;

			if (!ksu_lsm_kptr_plausible(e))
				break;
			if (ksu_lsm_entry_has_fn(e, addrs, n_addrs)) {
				found = true;
				break;
			}
			next = ksu_lsm_node_next(node);
			if (!next || !ksu_lsm_kptr_plausible(next) ||
			    !ksu_lsm_node_follows(node, next))
				break;		/* a link left this list: stop, do not follow */
			node = next;
		}
		if (!found)
			continue;
		if (*out) {
			*ambiguous_out = head;
			return 0;
		}
		*out = head;
	}

	SUSFS_LOGI("lsm_hook: %s: %d address(es) named %s (functable spelling included) - %s\n",
			hook->head_name, n_addrs, want, *out ? "list identified" : "no list found");

	return *out ? 0 : -ENOENT;
}

/* The offsetof() slot is only meaningful if the word it names really is this hook's function.
 * struct security_hook_list is __randomize_layout, and a module compiled without the kernel's
 * layout puts the union somewhere else, so the read below returns a neighbour field instead.
 * The head cross-check that runs before this one cannot see that: a list's first node has
 * list.pprev == &head->first, which is exactly the value a mismatched offset lands on, so that
 * check passes on a layout that is wrong.  Comparing against the resolved selinux_<member>
 * address is what tells the two apart.
 */
static bool ksu_lsm_hook_slot_is_impl(struct ksu_lsm_hook *hook, struct security_hook_list *e)
{
	unsigned long addrs[8];
	char want[64];
	void *fn = NULL;
	int n, i;

	snprintf(want, sizeof(want), "selinux_%s", hook->head_name);

	n = ksu_find_symbol_all(want, addrs, (int)ARRAY_SIZE(addrs));
	if (n <= 0)
		return false;
	if (ksu_lsm_read_ptr((const char *)e + hook->hook_offset, &fn))
		return false;

	for (i = 0; i < n; i++) {
		if (fn == (void *)addrs[i])
			return true;
	}
	return false;
}

/* Measure the four field offsets of struct security_hook_list from a live entry.
 *
 * The head has already been identified by walking security_hook_heads; what is left is to place
 * the fields inside one entry.  The entry is 40 bytes and holds an 8-byte hook word, a 16-byte
 * hlist_node, an 8-byte lsm and an 8-byte head.  `first` is &entry->list, so a window around it
 * finds the hook word (the implementation address) and the head (the hlist_head we came from);
 * those two known positions pin the 16-byte block, and the remaining slot is lsm.
 *
 * The window is a guess about this kernel's layout and BTF is this kernel's own record of it, so a
 * disagreement between the two is a reason to refuse rather than to prefer one of them.
 */
static void *ksu_lsm_entry_head(struct ksu_lsm_hook *hook, struct security_hook_list *e)
{
	void *v = NULL;

	if (!hook->layout_ok)
		return NULL;
	if (ksu_lsm_read_ptr((const char *)e + hook->layout.head_field, &v))
		return NULL;
	return v;
}

static bool ksu_lsm_resolve_layout(struct ksu_lsm_hook *hook, unsigned long heads_addr,
                                   struct hlist_head *head, struct security_hook_list *first)
{
	unsigned long addrs[8];
	char want[64];
	long hook_rel = -1;
	long head_rels[8];
	long head_sel = 0;
	int head_n = 0;
	size_t list_off = 0;
	int n, i, k, j, hits = 0;

	snprintf(want, sizeof(want), "selinux_%s", hook->head_name);
	n = ksu_find_symbol_all(want, addrs, (int)ARRAY_SIZE(addrs));
	if (n <= 0)
		return false;

	for (i = 0; i < 8; i++) {
		unsigned long v = 0;
		long rel = (long)i * 8 - 32;

		if (ksu_lsm_read_ptr((const char *)first + rel, &v))
			continue;
		for (k = 0; k < n; k++) {
			if (v == addrs[k] && hook_rel < 0)
				hook_rel = rel;
		}
		/* An hlist_node's pprev holds the address of the head's first link, which is the head
		 * address too, so more than one word can name it; every one is recorded and the layout
		 * below decides which of them can be the head field.
		 */
		if (v == (unsigned long)head && head_n < (int)ARRAY_SIZE(head_rels))
			head_rels[head_n++] = rel;
	}
	if (hook_rel < 0 || head_n == 0)
		return false;

	/* BTF is this kernel's own record of the layout, so when it answers, the live entry only
	 * has to agree with it.  The candidate loop below cannot always name one layout on its own:
	 * a node offset of 8 with the known fields at 24 and 32 fits the same words just as well as
	 * the true 0/16/24, and refusing every entry whose fields admit two layouts would make this
	 * path unusable on such a kernel.
	 */
	if (ksu_lsm_btf_resolve()) {
		long want_hook = (long)ksu_lsm_btf_l.hook - (long)ksu_lsm_btf_l.list;
		long want_head = (long)ksu_lsm_btf_l.head_field - (long)ksu_lsm_btf_l.list;
		bool found = false;

		for (j = 0; j < head_n; j++) {
			if (head_rels[j] == want_head)
				found = true;
		}
		if (hook_rel != want_hook || !found) {
			SUSFS_LOGE("lsm_hook: %s: the live entry measures hook at %+ld and head at %+ld/%+ld "
					"from its list node while BTF names hook=%zu list=%zu head=%zu lsm=%zu - "
					"refusing to write at either\n",
					hook->head_name ?: "unknown", hook_rel,
					head_n > 0 ? head_rels[0] : 0L, head_n > 1 ? head_rels[1] : 0L,
					ksu_lsm_btf_l.hook, ksu_lsm_btf_l.list,
					ksu_lsm_btf_l.head_field, ksu_lsm_btf_l.lsm);
			return false;
		}
		hook->layout = ksu_lsm_btf_l;
	} else {
		for (i = 0; i < 4; i++) {
			long cand = (long)i * 8;
			long h = hook_rel + cand;

			for (j = 0; j < head_n; j++) {
				long d = head_rels[j] + cand;

				if (h < 0 || h >= 40 || d < 0 || d >= 40)
					continue;
				if ((h >= cand && h < cand + 16) || (d >= cand && d < cand + 16))
					continue;
				/* The word at list offset + 8 is the node's own pprev link, which holds
				 * the head address by construction: it cannot also be the head field.
				 */
				if (d == cand + 8)
					continue;
				list_off = (size_t)cand;
				head_sel = head_rels[j] + cand;
				hits++;
			}
		}
		if (hits != 1)
			return false;

		hook->layout.list = list_off;
		hook->layout.hook = (size_t)(hook_rel + (long)list_off);
		hook->layout.head_field = (size_t)head_sel;

		for (i = 0; i < 5; i++) {
			size_t cand = (size_t)i * 8;

			if (cand == hook->layout.hook || cand == hook->layout.head_field)
				continue;
			if (cand >= hook->layout.list && cand < hook->layout.list + 16)
				continue;
			hook->layout.lsm = cand;
			break;
		}
		if (i == 5)
			return false;
	}

	hook->hook_offset = hook->layout.hook;
	hook->head_offset = (size_t)((char *)head - (char *)heads_addr);
	hook->layout_ok = true;
	SUSFS_LOGI("lsm_hook: %s: entry layout hook=%zu list=%zu head=%zu lsm=%zu (offsetof() names %zu)\n",
			hook->head_name ?: "unknown", hook->layout.hook, hook->layout.list,
			hook->layout.head_field, hook->layout.lsm,
			(size_t)offsetof(struct security_hook_list, hook));
	return true;
}

/* Locate the list head for hook->head_name: by identity first (above), then - and only then - by
 * offsetof(struct security_hook_heads, member), a __randomize_layout struct (RANDSTRUCT is off in
 * every GKI build this module targets).  The offset path also cross-checks that the first entry at
 * that address points back at it, and an offset that lands on no list is -ENOENT (as in replace);
 * what it cannot see is an offset that lands on ANOTHER hook's list, which is why identity goes
 * first and says so when the two disagree.
 */
static int ksu_lsm_hook_head_at(unsigned long heads_addr, struct ksu_lsm_hook *hook,
								struct hlist_head **out)
{
	struct hlist_head *head = NULL;
	struct hlist_head *ambiguous = NULL;
	struct security_hook_list *first;
	int ret;

	ret = ksu_lsm_hook_head_by_identity(heads_addr, hook, &head, &ambiguous);
	if (ambiguous) {
		pr_err("lsm_hook: %s: the lists at %px and %px both hold a function named selinux_%s - the name does not identify one list on this kernel, so inserting could put the replacement in another hook's list, refusing\n",
				hook->head_name ?: "unknown", head, ambiguous, hook->head_name);
		return -EINVAL;
	}
	if (ret == 0 && head) {
		void *node = NULL;

		/* Same rule as the scan: a node belongs to @head only when its own back pointer names
		 * @head (the first node) or the node before it.
		 */
		if (ksu_lsm_read_ptr(&head->first, &node) || !node) {
			pr_err("lsm_hook: %s: the list identified by identity (%px) is empty - refusing\n",
				hook->head_name ?: "unknown", head);
			return -ENOENT;
		}
		if (!ksu_lsm_kptr_plausible(node) || !ksu_lsm_node_follows(head, node)) {
			pr_err("lsm_hook: %s: the first node at %px does not link back to the identified head - refusing\n",
				hook->head_name ?: "unknown", node);
			return -EINVAL;
		}
		first = hlist_entry_safe(node, struct security_hook_list, list);
		if (!first || !ksu_lsm_kptr_plausible(first)) {
			pr_err("lsm_hook: %s: the first node at %px is not a kernel address - refusing\n",
				hook->head_name ?: "unknown", node);
			return -EINVAL;
		}
		if (!ksu_lsm_resolve_layout(hook, heads_addr, head, first)) {
			pr_err("lsm_hook: %s: could not measure this kernel's struct security_hook_list layout - refusing to patch\n",
					hook->head_name ?: "unknown");
			return -EINVAL;
		}
		if (ksu_lsm_entry_head(hook, first) != head) {
			pr_err("lsm_hook: %s: identified head %px but its first entry reports %px - refusing\n",
					hook->head_name ?: "unknown", head, ksu_lsm_entry_head(hook, first));
			return -EINVAL;
		}
		if ((unsigned long)head != heads_addr + hook->head_offset) {
			pr_warn("lsm_hook: %s: its list is at offset %#lx of security_hook_heads while offsetof() names %#lx - this kernel's hook order differs from the tree this module was built against\n",
					hook->head_name ?: "unknown",
					(unsigned long)((char *)head - (char *)heads_addr),
					(unsigned long)hook->head_offset);
		}
		SUSFS_LOGI("lsm_hook: %s: list head found by identity at offset %#lx\n",
				hook->head_name ?: "unknown",
				(unsigned long)((char *)head - (char *)heads_addr));
		*out = head;
		return 0;
	}

	pr_warn("lsm_hook: %s: no list in security_hook_heads could be identified for it - falling back to a slot taken from the table's layout, which does not check the list's identity\n",
			hook->head_name ?: "unknown");

	hook->head_offset = ksu_lsm_head_offset(hook);
	if (hook->head_offset + sizeof(struct hlist_head) > ksu_lsm_heads_limit()) {
		pr_err("lsm_hook: %s: head offset %#lx is outside security_hook_heads\n",
				hook->head_name ?: "unknown", (unsigned long)hook->head_offset);
		return -EINVAL;
	}

	head = (struct hlist_head *)(heads_addr + hook->head_offset);
	first = hlist_entry_safe(READ_ONCE(head->first), struct security_hook_list, list);

	if (!first) {
		pr_err("lsm_hook: %s: hook list is empty - refusing to insert (nothing to cross-check the head offset against)\n",
				hook->head_name ?: "unknown");
		return -ENOENT;
	}
	if (!ksu_lsm_resolve_layout(hook, heads_addr, head, first)) {
		pr_err("lsm_hook: %s: the offsetof() slot holds no entry whose fields match this kernel - refusing to patch\n",
				hook->head_name ?: "unknown");
		return -EINVAL;
	}
	if (ksu_lsm_entry_head(hook, first) != head) {
		pr_err("lsm_hook: %s: entry at %px reports head %px, computed %px - struct security_hook_heads layout mismatch, refusing to patch\n",
				hook->head_name ?: "unknown", first, ksu_lsm_entry_head(hook, first), head);
		return -EINVAL;
	}

	if (!ksu_lsm_hook_slot_is_impl(hook, first)) {
		pr_err("lsm_hook: %s: offsetof() names %#lx for the hook word, and the first entry does not hold selinux_%s there - struct security_hook_list layout mismatch (__randomize_layout), refusing to patch\n",
				hook->head_name ?: "unknown", (unsigned long)hook->hook_offset,
				hook->head_name ?: "unknown");
		return -EINVAL;
	}

	*out = head;
	return 0;
}

/* Insert our node at the head of the list; lock held, head already validated. */
static int ksu_lsm_hook_insert_head(struct ksu_lsm_hook *hook, struct hlist_head *head)
{
	struct security_hook_list *node = &hook->list;
	struct hlist_node *first = READ_ONCE(head->first);
	struct security_hook_list *first_entry;
	int ret;

	first_entry = hlist_entry_safe(first, struct security_hook_list, list);
	if (!first_entry || first_entry->head != head) {
		pr_err("lsm_hook: %s: head %px changed under us, refusing to insert\n",
				hook->head_name ?: "unknown", head);
		return -EAGAIN;
	}

	/* Set the hook word through the offset the slot path uses (the per-hook initialiser
	 * need not name the union member); `lsm` is char * on 5.10/5.15, const char * on 6.1.
	 */
	if (!hook->layout_ok) {
		pr_err("lsm_hook: %s: the entry layout was never measured - refusing to build a node\n",
				hook->head_name ?: "unknown");
		return -EINVAL;
	}
	memset(node, 0, sizeof(*node));
	*(void **)((char *)node + hook->layout.hook) = hook->replacement;
	*(void **)((char *)node + hook->layout.head_field) = head;
	*(void **)((char *)node + hook->layout.lsm) = (void *)"susfs";
	*(void **)((char *)node + hook->layout.list) = first;
	*(void **)((char *)node + hook->layout.list + sizeof(void *)) = &head->first;

	/* 1. head->first, in __lsm_ro_after_init memory: this write publishes the node. */
	ret = ksu_lsm_hook_patch_slot((void **)&head->first, node);
	if (ret)
		return ret;

	/* 2. the displaced node's back pointer, inside selinux_hooks[] (also RO after init):
	 *    a later removal of THAT node must not unlink from a stale pointer into ours.
	 */
	ret = ksu_lsm_hook_patch_slot((void **)((char *)first + hook->layout.list + sizeof(void *)),
                                  (void *)((char *)node + hook->layout.list));
	if (ret) {
		/* Roll back the publication - a wrong-way neighbour corrupts the list. */
		if (ksu_lsm_hook_patch_slot((void **)&head->first, first))
			pr_err("lsm_hook: %s: failed to roll back head->first after a failed insert\n",
					hook->head_name ?: "unknown");
		/* Leave ->next alone for the same reason as in the unlink path below: a walker can still
		 * be inside this node, and a NULL there ends its walk early - every LSM after us
		 * (SELinux included) goes unasked.
		 */
		*(void **)((char *)node + hook->layout.list + sizeof(void *)) = NULL;
		return ret;
	}

	hook->entry = node;
	SUSFS_LOGI("lsm_hook: inserted %s as the first node of its list (head %px, before %px, replacement %px)\n",
			hook->head_name ?: "unknown", head, first, hook->replacement);
	return 0;
}

/* Unlink our node; the words it writes live in memory only ksu_patch_text() may touch. */
static int ksu_lsm_hook_remove_head(struct ksu_lsm_hook *hook)
{
	struct hlist_node **pprev = NULL;
	struct hlist_node *next = NULL;
	struct hlist_node *self;
	int ret;

	if (!hook->layout_ok) {
		pr_err("lsm_hook: %s: the entry layout was never measured - refusing to unlink\n",
				hook->head_name ?: "unknown");
		return -EINVAL;
	}
	self = (struct hlist_node *)((char *)&hook->list + hook->layout.list);
	if (ksu_lsm_read_ptr((char *)self + sizeof(void *), &pprev) ||
		ksu_lsm_read_ptr(self, &next)) {
		pr_err("lsm_hook: %s: could not read our own node's links - refusing to unlink\n",
				hook->head_name ?: "unknown");
		return -EINVAL;
	}

	if (!pprev || READ_ONCE(*pprev) != self) {
		pr_err("lsm_hook: %s: back pointer %px does not point at our node - refusing to unlink\n",
				hook->head_name ?: "unknown", pprev);
		return -EINVAL;
	}

	ret = ksu_lsm_hook_patch_slot((void **)pprev, next);
	if (ret)
		return ret;

	/* 2. the successor's back pointer: not needed for the walk, but a later removal of
	 *    THAT node must not write through a pointer into this module's memory.
	 */
	if (next) {
		ret = ksu_lsm_hook_patch_slot((void **)((char *)next + hook->layout.list + sizeof(void *)),
                                      pprev);
		if (ret) {
			/* Our node is already out; re-link rather than leave a stale back pointer. */
			if (ksu_lsm_hook_patch_slot((void **)pprev, self))
				pr_err("lsm_hook: %s: failed to re-link our node after a failed unlink\n",
						hook->head_name ?: "unknown");
			return ret;
		}
	}

	/* The node's own forward pointer is deliberately left alone - hlist removal does not clear
	 * it either, and the dispatch loop reads pos->member.next AFTER the callee returns: a walker
	 * still inside our node would read NULL, end the walk, and leave every LSM after us
	 * (SELinux included) unasked, with call_int_hook() returning our own LSM_RET_DEFAULT.
	 * Re-publishing does not need it: ksu_lsm_hook_insert_head() memsets the node first.
	 */
	*(void **)((char *)&hook->list + hook->layout.list + sizeof(void *)) = NULL;
	hook->entry = NULL;
	SUSFS_LOGI("lsm_hook: removed %s node from its list\n", hook->head_name ?: "unknown");
	return 0;
}
#endif /* < 6.12 */

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)

static void (*ksu_static_call_update_fn)(struct static_call_key *key, void *tramp, void *func);

static __nocfi void ksu_lsm_call_scall_update(struct static_call_key *key, void *tramp, void *func)
{
	ksu_static_call_update_fn(key, tramp, func);
}

static int ksu_lsm_hook_update_scall(struct lsm_static_call *scall, void *value)
{
	if (ksu_static_call_update_fn) {
		ksu_lsm_call_scall_update(scall->key, scall->trampoline, value);
		smp_wmb();
		return 0;
	}

	__static_call_update(scall->key, scall->trampoline, value);
	smp_wmb();
	return 0;
}

#define KSU_LSM_SLOTS_PER_HOOK	MAX_LSM_COUNT

static unsigned long ksu_lsm_scalls_addr;

/* Same implementation as @want?  Allows the ".clone"/".constprop.0" suffix a compiler adds. */
static bool ksu_lsm_name_is(const char *name, const char *want)
{
	size_t n = strlen(want);

	if (strncmp(name, want, n) != 0)
		return false;

	return name[n] == '\0' || name[n] == '.';
}

/* Is @fn one of the addresses kallsyms has for @name?
 *
 * The identity test cannot lean on the name kallsyms reports for an ADDRESS.  A lookup by
 * address names one symbol per address, so when two functions end up at the same address
 * (identical code folded together, or a vendor alias) that name is whichever symbol comes
 * first - and it can be the other one.  Measured on a 6.12.23 vendor kernel: the address
 * SELinux registered for inode_getattr resolves to `selinux_current_getsecid_subj`, which
 * is a symbol at that very address; the slot was right, the reported name was not, and the
 * module refused to load over it.
 *
 * So the question is asked the other way round: does kallsyms have ANY address called
 * @name that equals this pointer?  @n_addrs receives how many addresses the name has at
 * all, so a caller can log "this kernel has no such name" rather than "it is another name".
 * The enumeration is the same one the multi-match fdinfo probe uses.
 */
static bool ksu_lsm_addr_is_named(void *fn, const char *name, int *n_addrs)
{
	unsigned long addrs[8];
	int n, i;

	n = ksu_find_symbol_all(name, addrs, (int)ARRAY_SIZE(addrs));
	if (n_addrs)
		*n_addrs = n;

	for (i = 0; i < n; i++) {
		if (addrs[i] == (unsigned long)fn)
			return true;
	}

	return false;
}

static int ksu_lsm_fn_is_selinux_hook(void *fn, const char *member, void *expect)
{
	char buf[KSYM_SYMBOL_LEN];
	char want[64];
	char *mod = NULL;
	int len, n_addrs = 0;

	snprintf(want, sizeof(want), "selinux_%s", member);

	len = ksu_symbol_name_of((unsigned long)fn, buf, &mod);

	/* The name of the address, when it is SELinux's own symbol (a module-owned one is
	 * somebody else's function and is refused below whatever it is called).
	 */
	if (len > 0 && !mod) {
		if (ksu_lsm_name_is(buf, want))
			return 0;
		if (strstr(buf, member)) {
			pr_warn("lsm_hook: %s: %px is not %s but its name contains it (%s) - accepting\n",
					member, fn, want, buf);
			return 0;
		}
	}

	/* The address itself, when it is one kallsyms has for the name we want.  This is what
	 * covers the folded/aliased case above, and it is still a real identity check: the name
	 * has to resolve to this exact pointer.
	 */
	if (!mod && ksu_lsm_addr_is_named(fn, want, &n_addrs)) {
		pr_warn("lsm_hook: %s: %px is %s by address - kallsyms names that address %s; accepting\n",
				member, fn, want, buf[0] ? buf : "(nothing)");
		return 0;
	}

	if (mod) {
		pr_warn("lsm_hook: %s: %px resolves to %s [%s], which is neither %s nor contains \"%s\"\n",
				member, fn, buf, mod, want, member);
		return -EINVAL;
	}

	if (len > 0) {
		pr_warn("lsm_hook: %s: %px resolves to %s, which is neither %s nor contains \"%s\" (%d address(es) are named %s, none of them this one)\n",
				member, fn, buf, want, member, n_addrs, want);
		return -EINVAL;
	}

	if (n_addrs == 0)
		pr_warn("lsm_hook: %s: %px cannot be named, and this kernel has no address named %s at all\n",
				member, fn, want);

	/* Nothing named that address, so the identity of the name could not be checked above -
	 * this is the path this function has always had: compare against the address resolved
	 * for `selinux_<member>`, and with nothing to compare against, refuse.
	 */
	if (expect)
		return (fn == expect) ? 0 : -EINVAL;

	return -ENOSYS;
}

/* Locating this hook's slot in static_calls_table without trusting offsetof(): that offset is
 * only right when the kernel's hook order and MAX_LSM_COUNT match the tree this module was built
 * against, and an array belonging to ANOTHER hook passes every structural check - its `scalls`
 * points back at itself, and `hl->hook.<member>` is the same word for every hook because `hook`
 * is a union whose members all sit at offset 0.  So the slot is found by the one thing that does
 * identify it: the address kallsyms has for `selinux_<member>`.
 */
#define KSU_LSM_SCAN_MAX	(64 * 1024)

static unsigned long ksu_lsm_scan_end;	/* 0 = not resolved yet, ~0UL = no neighbour available */

static unsigned long ksu_lsm_scalls_end(void)
{
	unsigned long next;

	if (!ksu_lsm_scan_end) {
		next = find_kernel_symbol_exact("lsm_active_cnt");
		ksu_lsm_scan_end = (next > ksu_lsm_scalls_addr &&
							next - ksu_lsm_scalls_addr < KSU_LSM_SCAN_MAX) ? next : ~0UL;
		if (ksu_lsm_scan_end == ~0UL)
			pr_warn("lsm_hook: lsm_active_cnt is not next to static_calls_table - the slot scan is truncated at %d bytes, so a slot beyond that would not be found\n",
					KSU_LSM_SCAN_MAX);
	}

	return ksu_lsm_scan_end == ~0UL ? ksu_lsm_scalls_addr + KSU_LSM_SCAN_MAX : ksu_lsm_scan_end;
}

/* Is @s an occupied slot whose SELinux entry is worth looking at?  Scan-friendly: anything that
 * does not look like a slot is skipped rather than reported, because the scan walks elements the
 * previous code never touched.  It does NOT identify the hook - that is the caller's address
 * test.
 */
static void ksu_lsm_slot_selinux(struct lsm_static_call *s, struct ksu_lsm_hook *hook,
                                 struct security_hook_list **hl_out, void **cur_out)
{
	unsigned long end = ksu_lsm_scalls_end();
	struct security_hook_list *hl;
	void *key, *tramp, *scalls, *lsmid, *namep, *hookfn, *cur;
	char namebuf[16];

	*hl_out = NULL;
	*cur_out = NULL;

	if (ksu_lsm_read_ptr(&s->key, &key) || ksu_lsm_read_ptr(&s->trampoline, &tramp) ||
		ksu_lsm_read_ptr(&s->hl, &hl))
		return;
	if (!key || !hl)
		return;			/* empty: no LSM implements this hook in this slot */
	if (!ksu_lsm_kptr_plausible(key) || !ksu_lsm_kptr_plausible(hl) ||
		(tramp && !ksu_lsm_kptr_plausible(tramp)))
		return;

	if (ksu_lsm_read_ptr((const char *)hl + offsetof(struct security_hook_list, scalls), &scalls))
		return;
	if ((unsigned long)scalls < ksu_lsm_scalls_addr || (unsigned long)scalls >= end ||
		((unsigned long)scalls & (sizeof(void *) - 1)))
		return;			/* not an array inside the table: not a slot we can reason about */

	if (ksu_lsm_read_ptr((const char *)hl + offsetof(struct security_hook_list, lsmid), &lsmid) ||
		!ksu_lsm_kptr_plausible(lsmid) ||
		ksu_lsm_read_ptr((const char *)lsmid + offsetof(struct lsm_id, name), &namep) ||
		!ksu_lsm_kptr_plausible(namep) ||
		copy_from_kernel_nofault(namebuf, namep, 8))
		return;
	namebuf[8] = '\0';
	if (strncmp(namebuf, "selinux", 8) != 0)
		return;			/* capability, safesetid, landlock, bpf-lsm, ... */

	if (ksu_lsm_read_ptr((const char *)key + offsetof(struct static_call_key, func), &cur) ||
		ksu_lsm_read_ptr((const char *)hl + hook->hook_offset, &hookfn) ||
		!cur || !hookfn || cur != hookfn)
		return;			/* mid-update, or not the shape of a static call */

	*hl_out = hl;
	*cur_out = cur;
}

/* Scan the table for the slot whose SELinux entry registered one of @addrs.
 *
 * A SECOND element holding the same address means the name does not identify one slot on this
 * kernel (two hooks registered the same implementation - folded code, or a vendor alias), and
 * taking over the first match could patch another hook's static call: that hook would then call
 * our function with its own prototype and kCFI would kill the device on its next invocation.  So
 * the second match is reported through @ambiguous_out and the caller refuses instead.
 */
static void ksu_lsm_scan_slot(struct ksu_lsm_hook *hook, const unsigned long *addrs, int n_addrs,
                              struct lsm_static_call **chosen_out,
                              struct security_hook_list **hl_out, void **orig_out,
                              struct lsm_static_call **ambiguous_out, unsigned long *scanned_out)
{
	unsigned long end = ksu_lsm_scalls_end();
	unsigned long p;
	int i;

	*chosen_out = NULL;
	*hl_out = NULL;
	*orig_out = NULL;
	*ambiguous_out = NULL;
	*scanned_out = 0;

	for (p = ksu_lsm_scalls_addr; p + sizeof(struct lsm_static_call) <= end;
         p += sizeof(struct lsm_static_call)) {
		struct security_hook_list *hl;
		bool hit = false;
		void *cur;

		(*scanned_out)++;
		ksu_lsm_slot_selinux((struct lsm_static_call *)p, hook, &hl, &cur);
		if (!hl)
			continue;

		for (i = 0; i < n_addrs; i++) {
			if (cur == (void *)addrs[i]) {
				hit = true;
				break;
			}
		}
		if (!hit)
			continue;

		if (*chosen_out) {
			*ambiguous_out = (struct lsm_static_call *)p;
			return;
		}
		*chosen_out = (struct lsm_static_call *)p;
		*hl_out = hl;
		*orig_out = cur;
	}
}

/* Lock held; success sets ->scall/->entry/->original and the static call to the replacement. */
static int ksu_lsm_hook_insert_scall(struct ksu_lsm_hook *hook)
{
	struct lsm_static_call *slots;
	struct lsm_static_call *chosen = NULL;
	struct security_hook_list *chosen_hl = NULL;
	void *chosen_orig = NULL;
	unsigned long addrs[8];
	unsigned long scanned = 0;
	void *expect = NULL;
	char want[64];
	int i, n_addrs, ret;

	if (!hook->head_name) {
		pr_err("lsm_hook: insert: hook has no head_name, cannot identify its static calls\n");
		return -EINVAL;
	}

	if (!ksu_lsm_scalls_addr) {
		ksu_lsm_scalls_addr = find_kernel_symbol_exact("static_calls_table");
		if (!ksu_lsm_scalls_addr) {
			pr_err("lsm_hook: insert: static_calls_table not resolved\n");
			return -ENOENT;
		}
		SUSFS_LOGI("lsm_hook: static_calls_table at %px (%d slots per hook)\n",
				(void *)ksu_lsm_scalls_addr, (int)KSU_LSM_SLOTS_PER_HOOK);
	}

	snprintf(want, sizeof(want), "selinux_%s", hook->head_name);
	expect = ksu_resolve_symbol_for_functable_hook(want);

	/* Resolve the addresses kallsyms has for `selinux_<member>` (normally one) and let the scan
	 * below match against them: what the kernel registered is what identifies the slot.
	 */
	n_addrs = ksu_find_symbol_all(want, addrs, (int)ARRAY_SIZE(addrs));
	if (n_addrs == (int)ARRAY_SIZE(addrs))
		pr_warn("lsm_hook: %s: more than %d addresses are named %s - only the first %d are considered\n",
				hook->head_name, (int)ARRAY_SIZE(addrs), want, n_addrs);
	if (n_addrs == 0 && expect) {
		addrs[0] = (unsigned long)expect;
		n_addrs = 1;
	}

	if (n_addrs) {
		struct lsm_static_call *ambiguous = NULL;

		ksu_lsm_scan_slot(hook, addrs, n_addrs, &chosen, &chosen_hl, &chosen_orig, &ambiguous,
                          &scanned);
		if (ambiguous) {
			pr_err("lsm_hook: insert: %s: elements %lu and %lu both hold a function named %s - the name does not identify one slot here, so taking one over could patch another hook's static call, refusing\n",
					hook->head_name,
					(unsigned long)(chosen - (struct lsm_static_call *)ksu_lsm_scalls_addr),
					(unsigned long)(ambiguous - (struct lsm_static_call *)ksu_lsm_scalls_addr),
					want);
			return -EINVAL;
		}
		if (chosen) {
			static bool off_mismatch_reported;
			unsigned long idx = (unsigned long)(chosen -
                                  (struct lsm_static_call *)ksu_lsm_scalls_addr);
			unsigned long off = hook->head_offset / sizeof(struct lsm_static_call);

			/* Expected on a kernel whose MAX_LSM_COUNT or hook order differs from the tree this
			 * module was built against - which is the whole reason for the scan - so it is said
			 * once rather than once per hook.
			 */
			if (idx != off) {
				if (!off_mismatch_reported)
					pr_warn("lsm_hook: %s: its slot is element %lu of static_calls_table while offsetof() names %lu - this kernel's MAX_LSM_COUNT or hook order differs from the tree this module was built against (%d slots per hook assumed); the scan handles it, this is informational for every hook\n",
							hook->head_name, idx, off, (int)KSU_LSM_SLOTS_PER_HOOK);
				else
					SUSFS_LOGI("lsm_hook: %s: slot at element %lu, offsetof() says %lu\n",
							hook->head_name, idx, off);
				off_mismatch_reported = true;
			}
			SUSFS_LOGI("lsm_hook: %s: slot found by identity at element %lu (%d address(es) named %s, %lu elements scanned)\n",
					hook->head_name, idx, n_addrs, want, scanned);
		}
	}

	/* Fallback, only when nothing was found by identity: the slot the build-time offset names,
	 * judged by the NAME of the function in it.  That is what this module always did, and it
	 * keeps the case a name-based test can accept working (a vendor wrapper whose name merely
	 * contains the member).
	 */
	slots = (struct lsm_static_call *)(ksu_lsm_scalls_addr + hook->head_offset);

	for (i = 0; !chosen && i < KSU_LSM_SLOTS_PER_HOOK; i++) {
		struct lsm_static_call *s = &slots[i];
		struct security_hook_list *hl;
		void *key, *tramp, *scalls, *lsmid, *namep, *hookfn, *cur;
		char namebuf[16];

		if (ksu_lsm_read_ptr(&s->key, &key) ||
			ksu_lsm_read_ptr(&s->trampoline, &tramp) ||
			ksu_lsm_read_ptr(&s->hl, &hl)) {
			pr_err("lsm_hook: insert: %s: slot %d of static_calls_table is not readable - refusing\n",
					hook->head_name, i);
			return -EFAULT;
		}
		if (!hl)
			continue;	/* empty slot: no LSM implements this hook there */

		if (!key || !ksu_lsm_kptr_plausible(key) || !ksu_lsm_kptr_plausible(hl) ||
			(tramp && !ksu_lsm_kptr_plausible(tramp))) {
			pr_err("lsm_hook: insert: %s: slot %d has implausible key/trampoline/hl (%px/%px/%px) - struct lsm_static_call layout mismatch, refusing\n",
					hook->head_name, i, key, tramp, hl);
			return -EINVAL;
		}

		if (ksu_lsm_read_ptr((const char *)hl + offsetof(struct security_hook_list, scalls), &scalls) ||
			scalls != (void *)slots) {
			pr_err("lsm_hook: insert: %s: slot %d entry %px reports scalls %px, expected %px - struct/table layout mismatch, refusing\n",
					hook->head_name, i, hl, scalls, slots);
			return -EINVAL;
		}

		if (ksu_lsm_read_ptr((const char *)hl + offsetof(struct security_hook_list, lsmid), &lsmid) ||
			!ksu_lsm_kptr_plausible(lsmid) ||
			ksu_lsm_read_ptr((const char *)lsmid + offsetof(struct lsm_id, name), &namep) ||
			!ksu_lsm_kptr_plausible(namep) ||
			copy_from_kernel_nofault(namebuf, namep, 8)) {
			pr_err("lsm_hook: insert: %s: slot %d entry %px has no readable lsm_id name - refusing\n",
					hook->head_name, i, hl);
			return -EINVAL;
		}
		namebuf[8] = '\0';
		if (strncmp(namebuf, "selinux", 8) != 0)
			continue;	/* capabilities, safesetid, landlock, bpf-lsm, ... */

		if (ksu_lsm_read_ptr((const char *)key + offsetof(struct static_call_key, func), &cur) ||
			ksu_lsm_read_ptr((const char *)hl + hook->hook_offset, &hookfn) ||
			!cur || !hookfn) {
			pr_err("lsm_hook: insert: %s: slot %d (selinux) has no readable current target - refusing\n",
					hook->head_name, i);
			return -EINVAL;
		}
		if (cur != hookfn) {
			pr_err("lsm_hook: insert: %s: slot %d (selinux) calls %px while the entry's hook word holds %px - layout mismatch, refusing\n",
					hook->head_name, i, cur, hookfn);
			return -EINVAL;
		}

		ret = ksu_lsm_fn_is_selinux_hook(cur, hook->head_name, expect);
		if (ret) {
			pr_err("lsm_hook: insert: %s: slot %d (selinux) holds %px, which is not %s (%d) - another owner or a shifted layout, refusing\n",
					hook->head_name, i, cur, want, ret);
			return ret == -ENOSYS ? -ENOSYS : -EINVAL;
		}

		chosen = s;
		chosen_hl = hl;
		chosen_orig = cur;
		break;
	}

	if (!chosen) {
		pr_err("lsm_hook: insert: %s: no slot for it among the %lu scanned elements of static_calls_table, and the element offsetof() names (%lu) is not it either (%d address(es) named %s) - refusing\n",
				hook->head_name, scanned,
				(unsigned long)(hook->head_offset / sizeof(struct lsm_static_call)),
				n_addrs, want);
		return -ENOENT;
	}

	for (i = 0; i < ksu_lsm_hook_count; i++) {
		if (ksu_lsm_hook_entries[i].hook->scall == chosen) {
			pr_err("lsm_hook: insert: %s: that static-call slot is already taken over by %s\n",
					hook->head_name, ksu_lsm_hook_entries[i].hook->head_name ?: "another hook");
			return -EALREADY;
		}
	}

	ret = ksu_lsm_hook_track(hook);
	if (ret) {
		pr_err("lsm_hook: too many hooks to track: %d\n", ret);
		return ret;
	}

	hook->scall = chosen;
	hook->entry = chosen_hl;
	hook->original = chosen_orig;
	smp_wmb();
	ksu_lsm_hook_update_scall(chosen, hook->replacement);

	SUSFS_LOGI("lsm_hook: insert via static call slot (selinux, element %lu, %s static call) %s: %px -> %px\n",
			(unsigned long)(chosen - (struct lsm_static_call *)ksu_lsm_scalls_addr),
			chosen->trampoline ? "trampolined" : "key->func",
			hook->head_name, chosen_orig, hook->replacement);
	return 0;
}
#endif

/* Arming a probe proves the symbol exists; it does not prove the kernel ever calls it.
 * FULL LTO can devirtualise the dispatch when one LSM implements a hook and inline that
 * implementation into its callers, which leaves the old out-of-line copy in the image and
 * unreachable.  The probe then registers and never fires - the "armed and inert" shape no
 * install-time check can see.  hits is bumped from inside the carrier, and the self check
 * reads it across a path walk the kernel performs: link_path_walk() -> inode_permission()
 * -> security_inode_permission(), and inode_permission is one of the members this carrier
 * sits on.  Nothing is created or written; the walk's result is discarded.
 */
static DEFINE_PER_CPU(u64, ksu_lsm_hits);
#if SUSFS_SAMSUNG_NO_PATCH_TEXT
static int ksu_lsm_selfcheck_state = -2;	/* -2 not asked, -1 no answer, 0 silent, 1 fires */
#endif

unsigned int ksu_lsm_hit_count(void)
{
	return (unsigned int)susfs_pcpu_sum_u64(&ksu_lsm_hits);
}

int ksu_lsm_selfcheck(void)
{
#if SUSFS_SAMSUNG_NO_PATCH_TEXT
	/* Each entry has a component after the first slash: link_path_walk() returns as soon as
	 * the path is a bare prefix ("/" and "" both end here), so a walk of "/" would resolve
	 * nothing and prove nothing.  A missing tail is fine - the permission checks on the
	 * directories before it have already run, which is all this measures.
	 */
	static const char *const paths[] = { "/proc/self", "/data/local", "/sys/class" };
	bool walked = false;
	size_t i;

	if (ksu_lsm_selfcheck_state != -2)
		return ksu_lsm_selfcheck_state;

	/* Real traffic already answered it: the carrier ran, nothing more to prove. */
	if (ksu_lsm_hit_count()) {
		ksu_lsm_selfcheck_state = 1;
		return 1;
	}

	for (i = 0; i < ARRAY_SIZE(paths) && !ksu_lsm_hit_count(); i++) {
		struct path p;

		if (!kern_path(paths[i], LOOKUP_FOLLOW, &p)) {
			path_put(&p);
			walked = true;
		}
	}

	if (ksu_lsm_hit_count())
		ksu_lsm_selfcheck_state = 1;
	else if (walked)
		/* A walk completed and nothing was delivered: the carrier is installed and inert. */
		ksu_lsm_selfcheck_state = 0;
	else
		/* Nothing could be walked, so this says nothing about the carrier; reporting "silent"
		 * would be a claim the check never made.
		 */
		ksu_lsm_selfcheck_state = -1;

	return ksu_lsm_selfcheck_state;
#else
	/* Only the kprobe carrier counts deliveries; the slot-write path has no such counter,
	 * so there is nothing to compare against and the answer is "no answer".
	 */
	return -1;
#endif
}

#if SUSFS_SAMSUNG_NO_PATCH_TEXT
/*
 * Samsung (RKP) install path.
 *
 * Every write the generic path makes lands in memory that is read-only after init: the
 * security_hook_heads list head, the displaced node's back pointer inside selinux_hooks[],
 * and (>= 6.12) the static-call word.  A Samsung kernel protects those pages at EL2, so
 * with SUSFS_SAMSUNG_NO_PATCH_TEXT the write is refused by ksu_patch_text() and the generic
 * path can only ever fail to load.
 *
 * The same effect is reached without touching that memory.  Each hook here is the insert
 * shape, so its property is "runs before every registered LSM and can only add a denial".
 * A kprobe on the hook's `security_<member>()` dispatcher has that same position: the
 * decision function runs the replacement first (through its exact LSM type, so kCFI is
 * satisfied) and, when it answers non-zero, the dispatcher returns that answer without
 * running the rest of the chain.  When it answers 0 the probe returns 0 and the real chain
 * - SELinux included - decides exactly as it would have without this module.
 */
static int susfs_lsm_kprobe_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct ksu_lsm_hook *hook = container_of(p, struct ksu_lsm_hook, kp);
	int ret;

	/* Counted inside the carrier: this is a call the kernel really made, which is what
	 * separates it from a probe that merely registered.
	 */
	this_cpu_inc(ksu_lsm_hits);
	ret = hook->kprobe_fn(hook, regs);

	if (!ret)
		return 0;

	/* Skip first: when no address can be vouched for the probe must not take the call
	 * away, and x0 has to stay untouched for the real handler.  The helper also clears
	 * PSTATE.BTYPE and puts @ret in x0: the dispatcher reached this LSM hook through an
	 * indirect call, so returning to the caller with BTYPE=call would trip BTI.
	 */
	if (!susfs_kp_skip_call(regs, (unsigned long)ret))      /* return to the caller at once */
		return 0;
	return 1;
}

static int lsm_kprobe_install_one(struct ksu_lsm_hook *hook)
{
	char sym[KSYM_SYMBOL_LEN];
	unsigned long addr;
	u32 insn = 0;
	int ret, n;

	if (!hook || !hook->insert || !hook->kprobe_fn || !hook->head_name)
		return -EINVAL;

	/* The dispatcher name is built here, so a truncation would silently probe a *different*
	 * symbol - check it rather than let a short buffer pick the target.  (Every caller passes a
	 * literal member name, so this cannot fire today; it is the cheap guard CERT ERR33-C asks
	 * for around a formatting call whose result is then used as a name.)
	 */
	if (hook->probe_name)
		n = snprintf(sym, sizeof(sym), "%s", hook->probe_name);
	else
		n = snprintf(sym, sizeof(sym), "security_%s", hook->head_name);
	if (n <= 0 || (size_t)n >= sizeof(sym)) {
		pr_err("lsm_hook: %s: dispatcher name does not fit (%d)\n", hook->head_name, n);
		return -EINVAL;
	}

	/* Exact name only, no variant fallback.  The functable resolver this used to fall back to
	 * accepts the first `sym.<something>` too (.cfi_jt, .cold, .part.0, .lto_priv.N), and a probe
	 * has to sit on the dispatcher's ENTRY: a .cfi_jt stub is reached only by indirect calls
	 * (a direct `bl` never goes through it, so the hook would silently never fire), and a
	 * .cold/.part fragment is a different function whose return is not the caller's (so the
	 * "return at once with this answer" trick would skip part of a body).  A missing exact symbol
	 * is therefore reported instead of being answered with the wrong address.  Verified: all 14
	 * dispatchers are `T` in the reference System.map of android13-5.15, android14-6.1 and
	 * android15-6.6.
	 *
	 * Being `T` is not the same as being reachable.  With CONFIG_LTO_CLANG_FULL the small
	 * dispatchers are inlined into every caller and the out-of-line copy survives only
	 * because it has external linkage, so a probe on it arms successfully and never fires
	 * (measured on a 5.15 Samsung image: 11 of 14 dispatchers have no caller left at all).
	 * A hook that has to fire therefore names its caller through probe_name.
	 */
	addr = find_kernel_symbol_exact(sym);
	if (!addr) {
		pr_err("lsm_hook: %s: no exact %s in this kernel's kallsyms\n", hook->head_name, sym);
		return -ENOENT;
	}

	/* A probe on the entry word takes the landing pad away.  Every one of these functions
	 * starts with paciasp, which is what an indirect call has to find at the entry under BTI,
	 * and a brk in its place turns the next indirect call into `Oops - BTI 0x36000002`
	 * (measured on a 5.15 Samsung image, at __arm64_sys_newfstatat+0x0).  Step over the pad
	 * instead.  +4 is safe on both builds: under pac-ret it is the prologue (sub sp / stp
	 * x29,x30, neither touches an argument register), and susfs_kp_skip_call() strips the
	 * signature paciasp just put on x30 before it returns to the caller.
	 */
	if (!copy_from_kernel_nofault(&insn, (void *)addr, sizeof(insn)) &&
		susfs_arm64_insn_is_pad(insn))
		addr += sizeof(insn);
	hook->kp.pre_handler = susfs_lsm_kprobe_pre;
	hook->kp.addr = (kprobe_opcode_t *)addr;
	ret = register_kprobe(&hook->kp);
	if (ret) {
		pr_err("lsm_hook: %s: register_kprobe(%s) failed %d\n", hook->head_name, sym, ret);
		susfs_kp_forget_addr(&hook->kp);
		return ret;
	}

	SUSFS_LOGI("lsm_hook: %s: kprobe on %s (%px), replacement %px\n",
			hook->head_name, sym, (void *)addr, hook->replacement);
	return 0;
}

/* Same shape as the fp-hook wrapper: a refused dispatcher leaves no layer down, so it is
 * recorded here and printed by /proc/susfs_status.
 */
static int susfs_lsm_kprobe_install(struct ksu_lsm_hook *hook)
{
	const char *name = hook && hook->head_name ? hook->head_name : "lsm";
	bool fresh;
	int ret;

	mutex_lock(&ksu_lsm_hook_lock);
	fresh = !ksu_lsm_hook_is_tracked(hook);
	ret = ksu_lsm_hook_track(hook);
	mutex_unlock(&ksu_lsm_hook_lock);
	if (ret) {
		pr_err("lsm_hook: too many hooks to track: %d\n", ret);
		return ret;
	}
	ret = lsm_kprobe_install_one(hook);
	if (ret) {
		if (fresh) {
			mutex_lock(&ksu_lsm_hook_lock);
			ksu_lsm_hook_untrack(hook);
			mutex_unlock(&ksu_lsm_hook_lock);
		}
		susfs_note_denied(name, ret);
		return ret;
	}
	susfs_clear_denied(name);
	return 0;
}

static void susfs_lsm_kprobe_remove(struct ksu_lsm_hook *hook)
{
	if (!hook || !hook->kp.addr)
		return;
	unregister_kprobe(&hook->kp);
	/* A probe that DID arm keeps its address after it is removed (see susfs_kprobe.h), so
	 * clear it or the next register_kprobe() on this object returns -EINVAL for good.
	 */
	susfs_kp_forget_addr(&hook->kp);
	mutex_lock(&ksu_lsm_hook_lock);
	ksu_lsm_hook_untrack(hook);
	mutex_unlock(&ksu_lsm_hook_lock);
	/* Removed is not refused: whatever this carrier noted before must stop being reported. */
	susfs_clear_denied(hook->head_name ?: "unknown");
	SUSFS_LOGI("lsm_hook: %s: kprobe removed\n", hook->head_name ?: "unknown");
}
#endif /* SUSFS_SAMSUNG_NO_PATCH_TEXT */


int ksu_lsm_hook(struct ksu_lsm_hook *hook)
{
#if SUSFS_SAMSUNG_NO_PATCH_TEXT
	return susfs_lsm_kprobe_install(hook);
#else
	int ret = 0;
	void *target;
	const char *target_name;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	static unsigned long scalls_addr = 0;
	struct security_hook_list *entry;
	struct lsm_static_call *scalls = NULL;
	static size_t scalls_count = 0;
	struct security_hook_list *selected_entry = NULL;
	struct lsm_static_call *selected_scall = NULL;
	void **selected_slot = NULL;
	void *selected_origin = NULL;
	size_t i;
#else
	unsigned long heads_addr;
	struct hlist_head *head;
	struct security_hook_list *selected_entry = NULL;
	void **selected_slot = NULL;
	void *selected_origin = NULL;
#endif

	if (!hook || !hook->replacement)
		return -EINVAL;

	mutex_lock(&ksu_lsm_hook_lock);

	if (hook->entry) {
		ret = -EALREADY;
		goto out_unlock;
	}

	if (hook->insert) {
		/* Insertion needs no symbol: there is no original to find and no slot to match.
		 * Everything it does is validated before the first patched write - in
		 * ksu_lsm_hook_head_at() on < 6.12, in ksu_lsm_hook_insert_scall() on >= 6.12,
		 * whose scan identifies the SELinux slot of the hook by the address kallsyms
		 * has for `selinux_<member>`.
		 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
		ret = ksu_lsm_hook_insert_scall(hook);
		goto out_unlock;
#else
		heads_addr = find_kernel_symbol_exact("security_hook_heads");
		if (!heads_addr) {
			pr_err("lsm_hook: failed to resolve security_hook_heads\n");
			ret = -ENOENT;
			goto out_unlock;
		}

		ret = ksu_lsm_hook_head_at(heads_addr, hook, &head);
		if (ret)
			goto out_unlock;

		ret = ksu_lsm_hook_track(hook);
		if (ret) {
			pr_err("lsm_hook: too many hooks to track: %d\n", ret);
			goto out_unlock;
		}

		ret = ksu_lsm_hook_insert_head(hook, head);
		if (ret) {
			pr_err("lsm_hook: failed to insert %s at the head of its list: %d\n",
					hook->head_name ?: "unknown", ret);
			ksu_lsm_hook_untrack(hook);
			goto out_unlock;
		}
		goto out_unlock;
#endif
	}

	/* ---- replace path: find the entry whose function slot holds the resolved symbol. ---- */
	target_name = hook->target_name;
	if (!target_name) {
		pr_err("lsm_hook: hook %s: target_name is required\n", hook->head_name ?: "unknown");
		ret = -EINVAL;
		goto out_unlock;
	}

	target = hook->original;
	if (!target)
		target = ksu_resolve_symbol_for_functable_hook(target_name);
	if (!target) {
		pr_err("lsm_hook: failed to resolve target for %s\n", hook->head_name ?: "unknown");
		ret = -ENOENT;
		goto out_unlock;
	}
	SUSFS_LOGI("target: 0x%lx %pSb\n", (unsigned long)target, target);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	if (!scalls_addr) {
		scalls_addr = find_kernel_symbol_exact("static_calls_table");
	}
	if (!scalls_addr) {
		pr_err("lsm_hook: failed to resolve static_calls_table\n");
		ret = -ENOSYS;
		goto out_unlock;
	}

	if (scalls_count == 0) {
		/* sym_size is sizeof() and not kallsyms_lookup_size_offset(): that symbol is UNEXPORTED
		 * in every GKI tree this module targets, so importing it makes the module unloadable by
		 * a plain `insmod` (unknown symbol) - it is the fifth name the "Verify sections" CI step
		 * refuses in the .ko's undefined list - and the number is the same either way.
		 */
		unsigned long sym_size = sizeof(struct lsm_static_calls_table);
		unsigned long addr = find_kernel_symbol_exact("lsm_active_cnt");

		if (addr)
			SUSFS_LOGI("lsm_active_cnt = %d (only informational; the table stride is %d)\n",
					(int)*(u32 *)addr, (int)KSU_LSM_SLOTS_PER_HOOK);

		if (sym_size % (KSU_LSM_SLOTS_PER_HOOK * sizeof(struct lsm_static_call)) != 0) {
			pr_warn("lsm_hook: static_calls_table is %lu bytes, not a whole number of %d-slot hooks\n",
					sym_size, (int)KSU_LSM_SLOTS_PER_HOOK);
		}
		scalls_count = sym_size / sizeof(struct lsm_static_call);
		SUSFS_LOGI("scalls_count = %zu\n", scalls_count);
	}

	if (scalls_count == 0) {
		pr_err("no scalls_count found!\n");
		ret = -ENOSYS;
		goto out_unlock;
	}

	scalls = (struct lsm_static_call *)scalls_addr;
	for (i = 0; i < scalls_count; i++) {
		struct lsm_static_call *scall = &scalls[i];
		void **slot;
		void *current_origin;

		entry = READ_ONCE(scall->hl);
		if (!entry)
			continue;

		slot = (void **)((char *)entry + hook->hook_offset);
		current_origin = READ_ONCE(*slot);

		int j;
		for (j = 0; j < ksu_lsm_hook_count; j++) {
			if (ksu_lsm_hook_entries[j].hook->replacement == current_origin) {
				current_origin = ksu_lsm_hook_entries[j].hook->original;
				break;
			}
		}

		if (current_origin == hook->replacement) {
			ret = -EALREADY;
			goto out_unlock;
		}

		if (current_origin != target) {
			continue;
		}

		SUSFS_LOGI("found slot %ld orig %pSb\n", i, current_origin);

		if (!hook->offset) {
			selected_entry = entry;
			selected_scall = scall;
			selected_slot = slot;
			selected_origin = current_origin;
		} else {
			size_t hook_idx = (i / KSU_LSM_SLOTS_PER_HOOK + hook->offset) * KSU_LSM_SLOTS_PER_HOOK;
			if (hook_idx >= scalls_count) {
				pr_err("last lsm hook reached\n");
				ret = -EINVAL;
				goto out_unlock;
			}
			scall = &scalls[hook_idx];
			entry = READ_ONCE(scall->hl);
			if (entry) {
				slot = (void **)((char *)entry + hook->hook_offset);
				current_origin = READ_ONCE(*slot);
			} else {
				current_origin = NULL;
			}
			SUSFS_LOGI("found real slot %ld orig %pSb\n", i, current_origin);

			if (current_origin == hook->replacement) {
				ret = -EALREADY;
				goto out_unlock;
			}
			selected_entry = entry;
			selected_scall = scall;
			selected_slot = slot;
			selected_origin = current_origin;
		}
		break;
	}

	if (!selected_scall) {
		pr_err("lsm_hook: target %s not found in head %s\n", target_name, hook->head_name ?: "unknown");
		ret = -ENOENT;
		goto out_unlock;
	}

	ret = ksu_lsm_hook_track(hook);
	if (ret) {
		pr_err("lsm_hook: too many hooks to track: %d\n", ret);
		goto out_unlock;
	}

	if (ksu_lsm_hook_patch_slot(selected_slot, hook->replacement)) {
		pr_err("lsm_hook: failed to patch %s\n", hook->head_name ?: "unknown");
		ret = -EFAULT;
		goto out_untrack;
	}

	hook->entry = selected_entry;
	hook->scall = selected_scall;
	hook->original = selected_origin;
	smp_wmb();

	if (ksu_lsm_hook_update_scall(selected_scall, hook->replacement)) {

		hook->entry = NULL;
		hook->scall = NULL;
		hook->original = NULL;
		if (ksu_lsm_hook_patch_slot(selected_slot, selected_origin)) {
			pr_err("lsm_hook: failed to roll back %s after static call update failure\n", hook->head_name ?: "unknown");
		}
		ret = -EFAULT;
		goto out_untrack;
	}

	if (!selected_origin)
		static_branch_enable(selected_scall->active);

	SUSFS_LOGI("lsm_hook: patched %s hook slot %px from %px to %px\n", hook->head_name ?: "unknown", selected_slot,
			selected_origin, hook->replacement);
#else
	heads_addr = find_kernel_symbol_exact("security_hook_heads");
	if (!heads_addr) {
		pr_err("lsm_hook: failed to resolve security_hook_heads\n");
		ret = -ENOENT;
		goto out_unlock;
	}
	/* The list is identified first and only that list is walked.  Locating the target by
	 * scanning every member of security_hook_heads needs that struct's member count, which is a
	 * per-kernel config value: a build-time sizeof() either stops short or walks past the array
	 * into the globals behind it, and a word of those globals was measured being followed as a list
	 * entry.  ksu_lsm_hook_head_at() finds the list by the `selinux_<member>` address its
	 * entries hold, so this walk only touches a list that was proven to be this hook's.
	 */
	if (hook->offset) {
		/* On the build tree this shifted to a neighbouring member's list; the list is now
		 * identified by its contents, so there is no neighbour to shift to.
		 */
		pr_err("lsm_hook: %s: hook->offset is not supported by the identity path - refusing\n",
			hook->head_name ?: "unknown");
		ret = -EINVAL;
		goto out_unlock;
	}
	{
		struct hlist_head *hook_head = NULL;
		void *node = NULL;
		int seen;

		ret = ksu_lsm_hook_head_at(heads_addr, hook, &hook_head);
		if (ret)
			goto out_unlock;

		if (ksu_lsm_read_ptr(&hook_head->first, &node) || !node ||
		    !ksu_lsm_kptr_plausible(node) || !ksu_lsm_node_follows(hook_head, node)) {
			pr_err("lsm_hook: %s: the identified list has no valid first node - refusing\n",
				hook->head_name ?: "unknown");
			ret = -ENOENT;
			goto out_unlock;
		}

		for (seen = 0; node && seen < KSU_LSM_HEAD_SCAN_ENTRIES; seen++) {
			struct security_hook_list *e =
				hlist_entry_safe(node, struct security_hook_list, list);
			void **slot;
			void *current_origin = NULL;
			int j;

			if (!ksu_lsm_kptr_plausible(e)) {
				pr_err("lsm_hook: %s: a node in the identified list is not a kernel address - refusing\n",
					hook->head_name ?: "unknown");
				ret = -EINVAL;
				goto out_unlock;
			}
			slot = ksu_lsm_entry_slot(e, target);
			if (slot && !ksu_lsm_read_ptr(slot, &current_origin)) {
				for (j = 0; j < ksu_lsm_hook_count; j++) {
					if (ksu_lsm_hook_entries[j].hook->replacement == current_origin) {
						current_origin = ksu_lsm_hook_entries[j].hook->original;
						break;
					}
				}
				if (current_origin == hook->replacement) {
					ret = -EALREADY;
					goto out_unlock;
				}
				if (current_origin == target) {
					SUSFS_LOGI("lsm_hook: found %s (target %s) in the list identified by identity\n",
						hook->head_name, hook->target_name);
					selected_entry = e;
					selected_slot = slot;
					selected_origin = current_origin;
					break;
				}
			}
			{
				void *next = ksu_lsm_node_next(node);

				if (!next || !ksu_lsm_kptr_plausible(next) ||
				    !ksu_lsm_node_follows(node, next))
					break;		/* a link left this list: stop, do not follow */
				node = next;
			}
		}
	}

	if (!selected_entry) {
		pr_err("lsm_hook: target %s not found in head %s\n", target_name, hook->head_name ?: "unknown");
		ret = -ENOENT;
		goto out_unlock;
	}

	ret = ksu_lsm_hook_track(hook);
	if (ret) {
		pr_err("lsm_hook: too many hooks to track: %d\n", ret);
		goto out_unlock;
	}

	if (selected_origin) {
		SUSFS_LOGI("patch func addr\n");
		ret = ksu_lsm_hook_patch_slot(selected_slot, hook->replacement);
	} else {
		SUSFS_LOGI("patch head->first\n");
		ret = ksu_lsm_hook_patch_slot(selected_slot, &hook->list);
	}

	if (ret) {
		pr_err("lsm_hook: failed to patch %s\n", hook->head_name ?: "unknown");
		ret = -EFAULT;
		goto out_untrack;
	}

	hook->entry = selected_entry;
	hook->original = selected_origin;
	SUSFS_LOGI("lsm_hook: patched %s hook slot %px from %px to %px\n", hook->head_name ?: "unknown", selected_slot,
			selected_origin, hook->replacement);
#endif
	goto out_unlock;
out_untrack:
	ksu_lsm_hook_untrack(hook);

out_unlock:
	mutex_unlock(&ksu_lsm_hook_lock);
	return ret;
#endif
}


void ksu_lsm_unhook(struct ksu_lsm_hook *hook)
{
#if SUSFS_SAMSUNG_NO_PATCH_TEXT
	susfs_lsm_kprobe_remove(hook);
	/* unregister_kprobe() stops new calls but does not wait for a pre_handler already
	 * running on another CPU, so drain before this module's text may go away.
	 */
	ksu_lsm_hook_drain();
#else
	void **slot;
	mutex_lock(&ksu_lsm_hook_lock);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	if (!hook->entry || !hook->scall) {
		mutex_unlock(&ksu_lsm_hook_lock);
		return;
	}
	if (hook->insert) {

		if (ksu_lsm_hook_update_scall(hook->scall, hook->original)) {
			pr_err("lsm_hook: failed to restore the static call for %s\n", hook->head_name ?: "unknown");
			mutex_unlock(&ksu_lsm_hook_lock);
			return;
		}
		SUSFS_LOGI("lsm_hook: insert static call slot (selinux) for %s restored to %px\n",
				hook->head_name ?: "unknown", hook->original);
	} else {
		slot = (void **)((char *)hook->entry + hook->hook_offset);
		if (ksu_lsm_hook_patch_slot(slot, hook->original)) {
			pr_err("lsm_hook: failed to restore %s\n", hook->head_name ?: "unknown");
			mutex_unlock(&ksu_lsm_hook_lock);
			return;
		}
		if (ksu_lsm_hook_update_scall(hook->scall, hook->original)) {
			if (ksu_lsm_hook_patch_slot(slot, hook->replacement))
				pr_err("lsm_hook: failed to reapply %s after static call restore failure\n", hook->head_name ?: "unknown");
			mutex_unlock(&ksu_lsm_hook_lock);
			return;
		}
		SUSFS_LOGI("lsm_hook: restored %s hook slot %px to %px\n", hook->head_name ?: "unknown", slot, hook->original);
	}
#else
	if (!hook->entry) {
		mutex_unlock(&ksu_lsm_hook_lock);
		return;
	}

	if (hook->entry == &hook->list) {
		/* Our own security_hook_list node is in the list: an insert node, or (legacy) a
		 * replace-mode hook that found its head empty; both unlink through list.pprev.
		 */
		if (ksu_lsm_hook_remove_head(hook)) {
			mutex_unlock(&ksu_lsm_hook_lock);
			return;
		}
	} else {
		slot = (void **)((char *)hook->entry + hook->hook_offset);
		SUSFS_LOGI("unhook patch slot\n");
		if (ksu_lsm_hook_patch_slot(slot, hook->original)) {
			pr_err("lsm_hook: failed to restore %s\n", hook->head_name ?: "unknown");
			mutex_unlock(&ksu_lsm_hook_lock);
			return;
		}
		SUSFS_LOGI("lsm_hook: restored %s hook slot %px to %px\n", hook->head_name ?: "unknown", slot, hook->original);
	}
#endif

	ksu_lsm_hook_untrack(hook);
	hook->entry = NULL;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	hook->scall = NULL;
#endif
	mutex_unlock(&ksu_lsm_hook_lock);

	/* Drained after the lock is released: the wait is unbounded (a quiescent state for every
	 * task, or the 50 ms fallback) and holding ksu_lsm_hook_lock across it serialises every
	 * other hook operation, while the node/slot is already unlinked above and only a task
	 * already inside the replacement can still be there.
	 */
	ksu_lsm_hook_drain();
#endif
}

/* Wait until nothing can still be inside a replacement function.
 * synchronize_rcu() is not enough: the LSM call sites walk their hook list with a plain
 * hlist_for_each_entry (security/security.c), not through an RCU read-side section, so a task already
 * inside the replacement is invisible to that barrier and would still be there when the module text is
 * unmapped - a use-after-free on the next instruction.  synchronize_rcu_tasks() waits for every task to
 * pass a context switch, which does cover it; it is resolved at runtime and reached through a __nocfi
 * wrapper (kCFI checks the type hash at the call site), with a 50 ms delay if it cannot be resolved.
 */
static void (*ksu_lsm_sync_rcu_tasks_fn)(void);
static bool ksu_lsm_sync_looked_up;

static __nocfi void ksu_lsm_call_drain(void (*fn)(void))
{
	fn();
}

static void ksu_lsm_hook_drain(void)
{
	if (!ksu_lsm_sync_looked_up) {
		ksu_lsm_sync_rcu_tasks_fn =
			(void *)find_kernel_symbol_exact("synchronize_rcu_tasks");
		if (ksu_lsm_sync_rcu_tasks_fn) {
			/* Cache SUCCESS only - caching a failure keeps the 50 ms fallback forever. */
			ksu_lsm_sync_looked_up = true;
		} else {
			pr_warn("lsm_hook: synchronize_rcu_tasks not found, using a delay\n");
		}
	}

	synchronize_rcu();
	if (ksu_lsm_sync_rcu_tasks_fn)
		ksu_lsm_call_drain(ksu_lsm_sync_rcu_tasks_fn);
	else
		msleep(50);
}

/* The same wait, for the other features that publish a pointer readers reach with no RCU
 * read-side section of their own: spoof_cmdline's saved_boot_config (read by seq_puts() in
 * boot_config_proc_show()) and open_redirect's rule slots (read by kprobe handlers).  It
 * lives here because this file already resolves synchronize_rcu_tasks() and owns the __nocfi
 * wrapper the indirect call needs.  Sleeps; process context only.
 */
void susfs_wait_for_readers(void)
{
	ksu_lsm_hook_drain();
}

int ksu_register_lsm_hook(struct ksu_lsm_hook *hook)
{
	return ksu_lsm_hook(hook);
}

void ksu_unregister_lsm_hook(struct ksu_lsm_hook *hook)
{
	ksu_lsm_unhook(hook);
}

/* Whether the table the hook insertion actually walks can be resolved at all: the < 6.12
 * path inserts into security_hook_heads, the >= 6.12 path into static_calls_table.  The init
 * below only reports; refusing the load is the layer table's call, because only the caller
 * can turn a missing symbol into a failed module load.
 */
bool ksu_lsm_hook_ready(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	return find_kernel_symbol_exact("static_calls_table") != 0;
#else
	return find_kernel_symbol_exact("security_hook_heads") != 0;
#endif
}

/* No __init/__exit annotation on these two on purpose: the layer table (susfs_main.c) holds their
 * addresses and calls the exit from the rollback path of a FAILED load, i.e. from plain .text.
 */
void ksu_lsm_hook_init(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0) && !SUSFS_SAMSUNG_NO_PATCH_TEXT
	/* Load-time self-check carried over from the stride derivation this file used before the
	 * >= 6.12 slot arithmetic was switched to the compiled-in KSU_LSM_SLOTS_PER_HOOK
	 * (MAX_LSM_COUNT).  lsm_active_cnt is the number of LSMs the kernel ENABLED, not the
	 * table stride, so it is not used as an index any more - these checks only report a table
	 * whose size does not agree with the count the kernel reports, or a count that cannot be
	 * one (symbol missing, or nonsense like 0 or 200), so a wrong assumption about this
	 * kernel is visible in dmesg at load instead of only in a failed hook later.
	 *
	 * A disagreement is NOT fatal: the >= 6.12 insert path finds its slot by name and the
	 * replace path reports the element offsetof() names next to the one the scan found, so a
	 * stride that differs from this build is handled rather than refused - hence pr_warn.
	 */
	static u32 lsm_max_cnt = KSU_LSM_SLOTS_PER_HOOK;
	unsigned long sym_size = sizeof(struct lsm_static_calls_table);
	u32 lsm_active_cnt = 5;
	unsigned long addr = find_kernel_symbol_exact("lsm_active_cnt");
	if (!addr) {
		pr_err("failed to get lsm_active_cnt\n");
	} else {
		lsm_active_cnt = *(u32 *)addr;
	}
	SUSFS_LOGI("lsm_active_cnt = %d\n", lsm_active_cnt);
	if (lsm_active_cnt == 0 || lsm_active_cnt > 20) {
		pr_err("invalid lsm_active_cnt\n");
	} else {
		lsm_max_cnt = lsm_active_cnt;
		if (sym_size % (lsm_active_cnt * sizeof(struct lsm_static_call)) != 0) {
			pr_warn("invalid struct size\n");
		}
		if (lsm_max_cnt != KSU_LSM_SLOTS_PER_HOOK)
			pr_warn("lsm_hook: %u LSM(s) are active while the compiled-in table stride is %d - the stride is not derived from this count any more, the >= 6.12 slot scan identifies its slot by name, so this is informational\n",
					lsm_max_cnt, (int)KSU_LSM_SLOTS_PER_HOOK);
	}

	ksu_static_call_update_fn = (void *)find_kernel_symbol_exact("__static_call_update");
	SUSFS_LOGI("lsm_hook: static-call switch via %s\n",
			ksu_static_call_update_fn ? "the kernel's __static_call_update() symbol" :
			"the compiled-in __static_call_update() (no such symbol on this kernel)");
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
	/* Resolved here rather than on first use: the Samsung carrier installs every hook as a kprobe
	 * and never reaches ksu_lsm_resolve_layout(), so a layout that cannot be agreed on would
	 * otherwise stay invisible until another carrier needed it.
	 */
	(void)ksu_lsm_btf_resolve();
#endif
	SUSFS_LOGI("lsm_hook: init, tracked hooks=%d\n", READ_ONCE(ksu_lsm_hook_count));
}

void ksu_lsm_hook_exit(void)
{
	struct ksu_lsm_hook *hooks[ARRAY_SIZE(ksu_lsm_hook_entries)];
	int count;
	int i;

	mutex_lock(&ksu_lsm_hook_lock);
	count = ksu_lsm_hook_count;
	for (i = 0; i < count; i++)
		hooks[i] = ksu_lsm_hook_entries[i].hook;
	mutex_unlock(&ksu_lsm_hook_lock);

	for (i = count - 1; i >= 0; i--)
		ksu_lsm_unhook(hooks[i]);
}
