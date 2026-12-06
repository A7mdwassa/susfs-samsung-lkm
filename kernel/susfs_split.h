/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __SUSFS_SPLIT_H
#define __SUSFS_SPLIT_H

/* Split @buf in place on blanks.  Returns the number of words; argv is not NULL-terminated.
 * Shared by the /proc command parsers, which all take a writable copy of the user line.
 */
static inline int susfs_split_ws(char *buf, char **argv, int max)
{
	int argc = 0;
	char *p = buf;

	while (argc < max) {
		while (*p == ' ' || *p == '\t' || *p == '\n')
			p++;
		if (*p == '\0')
			break;
		argv[argc++] = p;
		while (*p && *p != ' ' && *p != '\t' && *p != '\n')
			p++;
		if (*p)
			*p++ = '\0';
	}
	return argc;
}

#endif /* __SUSFS_SPLIT_H */
