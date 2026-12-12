// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/module.h>
#include <linux/spinlock.h>
#include <linux/string.h>

#include "reg.h"
#include "type_info.h"

static struct ti_reg_ent ti_reg[TI_REG_MAX_STRUCT];
static DEFINE_SPINLOCK(ti_reg_lock);

int ti_reg_init(void)
{
	unsigned long flags;

	spin_lock_irqsave(&ti_reg_lock, flags);
	memset(ti_reg, 0, sizeof(ti_reg));
	spin_unlock_irqrestore(&ti_reg_lock, flags);
	return 0;
}

void ti_reg_exit(void)
{
	unsigned long flags;

	spin_lock_irqsave(&ti_reg_lock, flags);
	memset(ti_reg, 0, sizeof(ti_reg));
	spin_unlock_irqrestore(&ti_reg_lock, flags);
}

int ti_reg_add(const char *name, u32 size, const struct ti_member_desc *m,
	       u32 n)
{
	unsigned long flags;
	int idx = -1;
	int free_idx = -1;
	u32 i;

	if (!name || !name[0] ||
	    strnlen(name, sizeof(ti_reg[0].name)) >=
	    sizeof(ti_reg[0].name) ||
	    n > TI_REG_MAX_MEM || (n && !m)) {
		return -EINVAL;
	}
	for (i = 0; i < n; i++) {
		if (!m[i].name || !m[i].name[0] ||
		    strnlen(m[i].name, sizeof(ti_reg[0].mem[0].name)) >=
		    sizeof(ti_reg[0].mem[0].name)) {
			return -EINVAL;
		}
	}

	spin_lock_irqsave(&ti_reg_lock, flags);
	for (i = 0; i < TI_REG_MAX_STRUCT; i++) {
		if (ti_reg[i].name[0] && !strcmp(ti_reg[i].name, name)) {
			idx = i;
			break;
		}
		if (!ti_reg[i].name[0] && free_idx < 0) {
			free_idx = i;
		}
	}
	if (idx < 0) {
		idx = free_idx;
	}
	if (idx < 0) {
		spin_unlock_irqrestore(&ti_reg_lock, flags);
		return -ENOSPC;
	}
	if (ti_reg[idx].name != name) {
		strscpy(ti_reg[idx].name, name, sizeof(ti_reg[idx].name));
	}
	ti_reg[idx].size = size;
	ti_reg[idx].n = n;
	for (i = 0; i < n; i++) {
		if (ti_reg[idx].mem[i].name != m[i].name) {
			strscpy(ti_reg[idx].mem[i].name, m[i].name,
				sizeof(ti_reg[idx].mem[i].name));
		}
		ti_reg[idx].mem[i].bit_off = m[i].bit_off;
		ti_reg[idx].mem[i].bit_sz = m[i].bit_sz;
	}
	if (n < TI_REG_MAX_MEM) {
		memset(&ti_reg[idx].mem[n], 0,
		       sizeof(ti_reg[idx].mem[0]) * (TI_REG_MAX_MEM - n));
	}
	spin_unlock_irqrestore(&ti_reg_lock, flags);
	return idx;
}

void ti_reg_del(const char *name)
{
	unsigned long flags;
	int idx;
	u32 i;

	if (!name || !name[0]) {
		return;
	}
	spin_lock_irqsave(&ti_reg_lock, flags);
	idx = -1;
	for (i = 0; i < TI_REG_MAX_STRUCT; i++) {
		if (ti_reg[i].name[0] && !strcmp(ti_reg[i].name, name)) {
			idx = i;
			break;
		}
	}
	if (idx >= 0) {
		memset(&ti_reg[idx], 0, sizeof(ti_reg[idx]));
	}
	spin_unlock_irqrestore(&ti_reg_lock, flags);
}

int ti_reg_lookup(const char *name)
{
	unsigned long flags;
	u32 i;
	int ret = -ENOENT;

	if (!name) {
		return -EINVAL;
	}
	spin_lock_irqsave(&ti_reg_lock, flags);
	for (i = 0; i < TI_REG_MAX_STRUCT; i++) {
		if (ti_reg[i].name[0] && !strcmp(ti_reg[i].name, name)) {
			ret = i;
			break;
		}
	}
	spin_unlock_irqrestore(&ti_reg_lock, flags);
	return ret;
}

int ti_reg_id_to_idx(u32 id)
{
	unsigned long flags;
	u32 idx;
	int ret = -ENOENT;

	if (id < TI_REG_ID_BASE) {
		return -ENOENT;
	}
	idx = id - TI_REG_ID_BASE;
	spin_lock_irqsave(&ti_reg_lock, flags);
	if (idx < TI_REG_MAX_STRUCT && ti_reg[idx].name[0]) {
		ret = idx;
	}
	spin_unlock_irqrestore(&ti_reg_lock, flags);
	return ret;
}

u32 ti_reg_idx_to_id(u32 idx)
{
	return TI_REG_ID_BASE + idx;
}

u32 ti_reg_size(u32 idx)
{
	unsigned long flags;
	u32 size = 0;

	spin_lock_irqsave(&ti_reg_lock, flags);
	if (idx < TI_REG_MAX_STRUCT && ti_reg[idx].name[0]) {
		size = ti_reg[idx].size;
	}
	spin_unlock_irqrestore(&ti_reg_lock, flags);
	return size;
}

u32 ti_reg_mem_count(u32 idx)
{
	unsigned long flags;
	u32 n = 0;

	spin_lock_irqsave(&ti_reg_lock, flags);
	if (idx < TI_REG_MAX_STRUCT && ti_reg[idx].name[0]) {
		n = ti_reg[idx].n;
	}
	spin_unlock_irqrestore(&ti_reg_lock, flags);
	return n;
}

int ti_reg_mem_at(u32 idx, u32 i, const char **name, u32 *bit_off,
		  u32 *bit_sz)
{
	unsigned long flags;
	int ret = -ENOENT;

	if (!bit_off || !bit_sz) {
		return -EINVAL;
	}
	spin_lock_irqsave(&ti_reg_lock, flags);
	if (idx >= TI_REG_MAX_STRUCT || !ti_reg[idx].name[0] ||
	    i >= ti_reg[idx].n) {
		goto out;
	}
	if (name) {
		*name = ti_reg[idx].mem[i].name;
	}
	*bit_off = ti_reg[idx].mem[i].bit_off;
	*bit_sz = ti_reg[idx].mem[i].bit_sz;
	ret = 0;
out:
	spin_unlock_irqrestore(&ti_reg_lock, flags);
	return ret;
}

int ti_reg_member(u32 idx, const char *member, u32 *bit_off, u32 *bit_sz)
{
	unsigned long flags;
	u32 i;
	int ret = -ENOENT;

	if (!member || !bit_off || !bit_sz) {
		return -EINVAL;
	}
	spin_lock_irqsave(&ti_reg_lock, flags);
	if (idx >= TI_REG_MAX_STRUCT || !ti_reg[idx].name[0]) {
		goto out;
	}
	for (i = 0; i < ti_reg[idx].n; i++) {
		if (strcmp(ti_reg[idx].mem[i].name, member)) {
			continue;
		}
		*bit_off = ti_reg[idx].mem[i].bit_off;
		*bit_sz = ti_reg[idx].mem[i].bit_sz;
		ret = 0;
		break;
	}
out:
	spin_unlock_irqrestore(&ti_reg_lock, flags);
	return ret;
}

int ti_reg_struct(const char *name, u32 size,
		  const struct ti_member_desc *members, u32 n)
{
	int ret = ti_reg_add(name, size, members, n);

	return ret < 0 ? ret : 0;
}
#ifdef CONFIG_TI_REG
EXPORT_SYMBOL(ti_reg_struct);
#endif

void ti_unreg_struct(const char *name)
{
	ti_reg_del(name);
}
#ifdef CONFIG_TI_REG
EXPORT_SYMBOL(ti_unreg_struct);
#endif
