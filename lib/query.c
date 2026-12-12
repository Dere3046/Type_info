// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/limits.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/stddef.h>

#include "btf.h"
#include "lib.h"
#include "type_info.h"
#include "reg.h"

#define TI_FNV1A_OFFSET		2166136261u
#define TI_FNV1A_PRIME		16777619u
#define TI_STR_CAND		64
#define TI_STR_BASE_MIN		(1u << 20)
#define TI_STR_BASE_MAX		(1u << 30)
#define TI_STR_MIN_HITS		2
#define TI_MAX_TYPE_DEPTH	64
#define TI_MAX_ANON_DEPTH	8
#define TI_WALK_BUDGET		65536u

static void btf_member_bits(const struct btf_type *t,
			    const struct btf_member *m,
			    u32 *bit_off, u32 *bit_sz)
{
	if (BTF_INFO_KFLAG(t->info)) {
		*bit_off = BTF_MEMBER_BIT_OFF(m->offset);
		*bit_sz = BTF_MEMBER_BIT_SZ(m->offset);
	} else {
		*bit_off = m->offset;
		*bit_sz = 0;
	}
}

static const struct ti_ctx *ctx_owner(const struct ti_ctx *c, u32 id)
{
	while (c && id && id <= c->cur.id_off) {
		c = c->base;
	}
	return c;
}

static const struct btf_type *ctx_type_own(const struct ti_ctx *c, u32 id,
					   const struct ti_ctx **owner)
{
	const struct ti_ctx *o = ctx_owner(c, id);

	if (owner) {
		*owner = o;
	}
	return o ? btf_type(&o->cur, id) : NULL;
}

static const struct btf_type *ctx_type(const struct ti_ctx *c, u32 id)
{
	return ctx_type_own(c, id, NULL);
}

static const char *ctx_str(const struct ti_ctx *c, u32 off)
{
	const char *s;

	while (c->base && off < c->cur.str_base_off) {
		c = c->base;
	}
	s = btf_str(&c->cur, off);
	return s ? s : "";
}

static u32 ti_str_hash(const char *s)
{
	u32 hash = TI_FNV1A_OFFSET;

	while (*s) {
		hash ^= (u8)*s++;
		hash *= TI_FNV1A_PRIME;
	}
	return hash;
}

static void ti_str_vote(u32 n, u32 l, u32 *cands, u32 *cnts, u32 *nc)
{
	u32 d;
	u32 slot = TI_STR_CAND;
	u32 i;

	if (n <= l) {
		return;
	}
	d = n - l;
	if (d < TI_STR_BASE_MIN || d >= TI_STR_BASE_MAX) {
		return;
	}
	for (i = 0; i < *nc; i++) {
		if (cnts[i] && cands[i] == d) {
			cnts[i]++;
			return;
		}
		if (!cnts[i]) {
			slot = i;
		}
	}
	if (slot == TI_STR_CAND && *nc < TI_STR_CAND) {
		slot = (*nc)++;
	}
	if (slot == TI_STR_CAND) {
		for (i = 0; i < *nc; i++) {
			if (!--cnts[i]) {
				slot = i;
			}
		}
	}
	if (slot < TI_STR_CAND) {
		cands[slot] = d;
		cnts[slot] = 1;
	}
}

static void ti_str_check(const struct btf_cursor *cur, u32 n, u32 base,
			 u32 *hits, u32 *misses)
{
	u32 off;

	if (n < base) {
		return;
	}
	off = n - base;
	if (off < cur->str_len && cur->strs[off] &&
	    (!off || !cur->strs[off - 1])) {
		(*hits)++;
	} else {
		(*misses)++;
	}
}

static u32 ti_str_hits(const struct btf_cursor *cur, u32 base, u32 *misses)
{
	u32 hits = 0;
	u32 i;

	*misses = 0;
	for (i = 1; i <= cur->type_cnt; i++) {
		const struct btf_type *t = btf_type(cur, cur->id_off + i);
		const struct btf_member *m;
		u32 kind;
		u32 j;

		if (!t) {
			break;
		}
		ti_str_check(cur, t->name_off, base, &hits, misses);
		kind = BTF_INFO_KIND(t->info);
		if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION) {
			continue;
		}
		m = (const struct btf_member *)(t + 1);
		for (j = 0; j < BTF_INFO_VLEN(t->info); j++) {
			ti_str_check(cur, m[j].name_off, base, &hits, misses);
		}
	}
	return hits;
}

/*
 * module blob private strings reference the build-time base string table:
 * name_off = base + local_off, estimate base by voting name_off - local_off
 */
static u32 ti_str_base_est(const struct ti_ctx *c)
{
	const struct btf_cursor *cur = &c->cur;
	u32 local[TI_STR_CAND];
	u32 cands[TI_STR_CAND];
	u32 cnts[TI_STR_CAND];
	u32 lcnt = 0;
	u32 nc = 0;
	u32 off = 0;
	u32 max_n = 0;
	u32 best = 0;
	u32 bestcnt = 0;
	bool tie = false;
	u32 hits;
	u32 misses;
	u32 i;

	if (!cur->str_len) {
		return 0;
	}
	for (i = 1; i <= cur->type_cnt; i++) {
		const struct btf_type *t = btf_type(cur, cur->id_off + i);
		const struct btf_member *m;
		u32 kind;
		u32 j;

		if (!t) {
			break;
		}
		if (t->name_off > max_n) {
			max_n = t->name_off;
		}
		kind = BTF_INFO_KIND(t->info);
		if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION) {
			continue;
		}
		m = (const struct btf_member *)(t + 1);
		for (j = 0; j < BTF_INFO_VLEN(t->info); j++) {
			if (m[j].name_off > max_n) {
				max_n = m[j].name_off;
			}
		}
	}
	if (max_n < TI_STR_BASE_MIN) {
		return 0;
	}
	if (cur->str_base_off >= TI_STR_BASE_MIN &&
	    max_n >= cur->str_base_off &&
	    max_n - cur->str_base_off < cur->str_len) {
		hits = ti_str_hits(cur, cur->str_base_off, &misses);
		if (hits >= TI_STR_MIN_HITS && !misses) {
			return cur->str_base_off;
		}
	}

	while (off < cur->str_len && lcnt < TI_STR_CAND) {
		local[lcnt++] = off;
		while (off < cur->str_len && cur->strs[off]) {
			off++;
		}
		off++;
	}
	for (i = 1; i <= cur->type_cnt; i++) {
		const struct btf_type *t = btf_type(cur, cur->id_off + i);
		const struct btf_member *m;
		u32 kind;
		u32 vlen;
		u32 j;

		if (!t) {
			break;
		}
		if (max_n - t->name_off < cur->str_len) {
			for (j = 0; j < lcnt; j++) {
				ti_str_vote(t->name_off, local[j], cands, cnts,
					    &nc);
			}
		}
		kind = BTF_INFO_KIND(t->info);
		if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION) {
			continue;
		}
		vlen = BTF_INFO_VLEN(t->info);
		m = (const struct btf_member *)(t + 1);
		for (j = 0; j < vlen; j++) {
			u32 k;

			if (max_n - m[j].name_off >= cur->str_len) {
				continue;
			}
			for (k = 0; k < lcnt; k++) {
				ti_str_vote(m[j].name_off, local[k], cands,
					    cnts, &nc);
			}
		}
	}
	for (i = 0; i < nc; i++) {
		if (cnts[i] > bestcnt) {
			bestcnt = cnts[i];
			best = cands[i];
			tie = false;
		} else if (cnts[i] && cnts[i] == bestcnt) {
			tie = true;
		}
	}
	if (!best || tie) {
		return 0;
	}
	hits = ti_str_hits(cur, best, &misses);
	if (hits < TI_STR_MIN_HITS || misses) {
		return 0;
	}
	return best;
}

static bool ti_root_is_vmlinux(const struct ti_ctx *c)
{
	const struct ti_ctx *b = c->base;

	if (!b) {
		return false;
	}
	while (b->base) {
		b = b->base;
	}
	return b == ti_base();
}

int ti_ctx_init(struct ti_ctx *c, const void *blob, u32 size)
{
	struct ti_nsent *map;
	u32 named = 0;
	u32 cap = 16;
	u32 i;
	int ret;

	if (!c) {
		return -EINVAL;
	}
	c->name_map = NULL;
	c->name_cnt = 0;

	ret = btf_open(blob, size, &c->cur);
	if (ret) {
		return ret;
	}

	if (!c->base && c->cur.str_len && c->cur.strs[0]) {
		btf_close(&c->cur);
		return -EINVAL;
	}

	if (c->base) {
		c->cur.id_off = c->base->cur.id_off + c->base->cur.type_cnt;
		c->cur.str_base_off = c->base->cur.str_base_off +
				      c->base->cur.str_len;
		if (ti_root_is_vmlinux(c)) {
			u32 base_est = ti_str_base_est(c);

			pr_info("[type_info] %s base str_len=%u est=%u\n",
				c->name, c->cur.str_base_off, base_est);
			if (base_est && base_est != c->cur.str_base_off) {
				c->cur.str_base_off = base_est;
			}
		}
	}

	for (i = 1; i <= c->cur.type_cnt; i++) {
		const struct btf_type *t = btf_type(&c->cur, c->cur.id_off + i);

		if (ctx_str(c, t->name_off)[0]) {
			named++;
		}
	}
	if (!named) {
		return 0;
	}
	while (cap < named + (named >> 1) + 1) {
		cap <<= 1;
	}
	map = vzalloc(sizeof(*map) * cap);
	if (!map) {
		btf_close(&c->cur);
		return -ENOMEM;
	}
	for (i = 1; i <= c->cur.type_cnt; i++) {
		const struct btf_type *t = btf_type(&c->cur, c->cur.id_off + i);
		const char *name = ctx_str(c, t->name_off);
		u32 hash;
		u32 slot;

		if (!name[0]) {
			continue;
		}
		hash = ti_str_hash(name);
		slot = hash & (cap - 1);
		while (map[slot].id) {
			const struct ti_nsent *e = &map[slot];
			const struct btf_type *et;

			if (e->hash == hash) {
				et = btf_type(&c->cur, e->id);
				if (BTF_INFO_KIND(et->info) ==
				    BTF_INFO_KIND(t->info) &&
				    !strcmp(name, ctx_str(c, et->name_off))) {
					break;
				}
			}
			slot = (slot + 1) & (cap - 1);
		}
		if (map[slot].id) {
			continue;
		}
		map[slot].hash = hash;
		map[slot].id = c->cur.id_off + i;
	}

	c->name_map = map;
	c->name_cnt = cap;
	return 0;
}

int ti_ctx_open(const void *blob, u32 size, struct ti_ctx **out)
{
	struct ti_ctx *c;
	int ret;

	if (!out) {
		return -EINVAL;
	}
	*out = NULL;

	c = kzalloc(sizeof(*c), GFP_KERNEL);
	if (!c) {
		return -ENOMEM;
	}

	ret = ti_ctx_init(c, blob, size);
	if (ret) {
		kfree(c);
		return ret;
	}
	*out = c;
	return 0;
}

void ti_ctx_close(struct ti_ctx *ctx)
{
	if (!ctx || ctx == ti_base()) {
		return;
	}
	vfree(ctx->name_map);
	ctx->name_map = NULL;
	ctx->name_cnt = 0;
	btf_close(&ctx->cur);
#ifdef CONFIG_TI_DWARF
	ti_dw_free(ctx->dw);
	kfree(ctx->dw);
#endif
	kfree(ctx);
}

static int ti_name_own(const struct ti_ctx *ctx, const char *name,
		       u32 kind_mask, u32 *out)
{
	u32 hash;
	u32 slot;

	if (!ctx->name_map || !ctx->name_cnt || !name[0]) {
		return -ENOENT;
	}
	hash = ti_str_hash(name);
	slot = hash & (ctx->name_cnt - 1);
	while (ctx->name_map[slot].id) {
		const struct ti_nsent *e = &ctx->name_map[slot];
		const struct btf_type *t;

		if (e->hash == hash) {
			t = btf_type(&ctx->cur, e->id);
			if ((!kind_mask ||
			     (kind_mask & BIT(BTF_INFO_KIND(t->info)))) &&
			    !strcmp(name, ctx_str(ctx, t->name_off))) {
				*out = e->id;
				return 0;
			}
		}
		slot = (slot + 1) & (ctx->name_cnt - 1);
	}
	return -ENOENT;
}

int ti_type_by_name(const struct ti_ctx *ctx, const char *name,
		    u32 kind_mask, u32 *out)
{
#ifdef CONFIG_TI_REMAP
	const struct ti_ctx *kb = ti_base();
	const struct ti_ctx *c;
	u32 bid;
	int br;
#endif
	int ret;
	int idx;

	if (!ctx || !name || !out) {
		return -EINVAL;
	}

	ret = ti_name_own(ctx, name, kind_mask, out);
	if (!ret) {
		return 0;
	}

#ifdef CONFIG_TI_REMAP
	/*
	 * kernel reference is always vmlinux, remap only when the ctx base
	 * chain tops out at vmlinux so its type ids stay valid
	 */
	c = ctx;
	while (c->base) {
		c = c->base;
	}
	if (ctx != kb && c == kb && kb->cur.type_cnt) {
		br = ti_name_own(kb, name, kind_mask, &bid);
		if (!br) {
			*out = bid;
			return 0;
		}
	}
#endif

	if (kind_mask && !(kind_mask & BIT(BTF_KIND_STRUCT))) {
		return -ENOENT;
	}
	idx = ti_reg_lookup(name);
	if (idx < 0) {
		return -ENOENT;
	}
	*out = ti_reg_idx_to_id(idx);
	return 0;
}

u32 ti_type_size(const struct ti_ctx *ctx, u32 id)
{
	u64 mult = 1;
	u32 sz = 0;
	int depth;
	int idx;

	idx = ti_reg_id_to_idx(id);
	if (idx >= 0) {
		return ti_reg_size(idx);
	}
	if (!ctx) {
		return 0;
	}

	for (depth = 0; depth < TI_MAX_TYPE_DEPTH; depth++) {
		const struct btf_type *t;

		if (ti_follow(ctx, id, &id)) {
			return 0;
		}
		t = ctx_type_own(ctx, id, NULL);
		if (!t) {
			return 0;
		}
		switch (BTF_INFO_KIND(t->info)) {
		case BTF_KIND_ARRAY: {
			const struct btf_array *a;

			a = (const struct btf_array *)(t + 1);
			if (!a->nelems || mult > U32_MAX / a->nelems) {
				return 0;
			}
			mult *= a->nelems;
			id = a->type;
			continue;
		}
		case BTF_KIND_PTR:
			sz = sizeof(void *);
			break;
		case BTF_KIND_INT:
		case BTF_KIND_STRUCT:
		case BTF_KIND_UNION:
		case BTF_KIND_ENUM:
		case BTF_KIND_ENUM64:
		case BTF_KIND_FLOAT:
		case BTF_KIND_DATASEC:
			sz = t->size;
			break;
		default:
			return 0;
		}
		break;
	}
	if (depth == TI_MAX_TYPE_DEPTH) {
		return 0;
	}
	if (sz && mult > U32_MAX / sz) {
		return 0;
	}
	return (u32)(mult * sz);
}

int ti_follow(const struct ti_ctx *ctx, u32 id, u32 *out)
{
	u32 cur = id;
	int depth = 0;

	if (!ctx || !out) {
		return -EINVAL;
	}
	if (ti_reg_id_to_idx(id) >= 0) {
		*out = id;
		return 0;
	}

	while (cur) {
		const struct btf_type *t = ctx_type(ctx, cur);
		u32 kind;

		if (!t) {
			return -ENOENT;
		}
		kind = BTF_INFO_KIND(t->info);
		if (kind == BTF_KIND_TYPEDEF ||
		    (BTF_KIND_QUAL & BIT(kind))) {
			cur = t->type;
			depth++;
			if (depth > TI_MAX_TYPE_DEPTH) {
				return -ELOOP;
			}
			continue;
		}
		break;
	}
	*out = cur;
	return 0;
}

static int ti_member_flat_count(const struct ti_ctx *ctx, u32 id, u32 depth,
				u32 *seen, u32 *budget)
{
	const struct ti_ctx *owner;
	const struct btf_type *t;
	const struct btf_member *m;
	u32 kind;
	u32 vlen;
	u32 i;
	int n = 0;
	int ret;

	if (depth > TI_MAX_ANON_DEPTH) {
		return 0;
	}
	ret = ti_follow(ctx, id, &id);
	if (ret) {
		return ret;
	}
	for (i = 0; i < depth; i++) {
		if (seen[i] == id) {
			return 0;
		}
	}
	seen[depth] = id;
	t = ctx_type_own(ctx, id, &owner);
	if (!t) {
		return 0;
	}
	kind = BTF_INFO_KIND(t->info);
	if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION) {
		return 0;
	}
	vlen = BTF_INFO_VLEN(t->info);
	m = (const struct btf_member *)(t + 1);
	for (i = 0; i < vlen; i++) {
		const struct btf_type *mt = NULL;
		u32 ft;
		int cn = 1;

		if (!*budget) {
			return -ELOOP;
		}
		(*budget)--;
		if (!ctx_str(owner, m[i].name_off)[0] &&
		    !ti_follow(ctx, m[i].type, &ft)) {
			mt = ctx_type(ctx, ft);
		}
		if (mt && (BTF_INFO_KIND(mt->info) == BTF_KIND_STRUCT ||
			   BTF_INFO_KIND(mt->info) == BTF_KIND_UNION)) {
			cn = ti_member_flat_count(ctx, ft, depth + 1, seen,
						  budget);
			if (cn < 0) {
				return cn;
			}
			if (!cn) {
				cn = 1;
			}
		}
		if (cn > INT_MAX - n) {
			return -EOVERFLOW;
		}
		n += cn;
	}
	return n;
}

static int ti_member_flat_at(const struct ti_ctx *ctx, u32 id, u32 *widx,
			     u32 target, const char **name, u32 *type,
			     u32 *bit_off, u32 *bit_sz, u32 depth, u32 *seen,
			     u32 *budget)
{
	const struct ti_ctx *owner;
	const struct btf_type *t;
	const struct btf_member *m;
	u32 kind;
	u32 vlen;
	u32 i;

	if (depth > TI_MAX_ANON_DEPTH) {
		return -ELOOP;
	}
	if (ti_follow(ctx, id, &id)) {
		return -ENOENT;
	}
	for (i = 0; i < depth; i++) {
		if (seen[i] == id) {
			return -ELOOP;
		}
	}
	seen[depth] = id;
	t = ctx_type_own(ctx, id, &owner);
	if (!t) {
		return -ENOENT;
	}
	kind = BTF_INFO_KIND(t->info);
	if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION) {
		return -EINVAL;
	}
	vlen = BTF_INFO_VLEN(t->info);
	m = (const struct btf_member *)(t + 1);
	for (i = 0; i < vlen; i++) {
		const struct btf_type *mt = NULL;
		u32 ft = m[i].type;
		u32 base_off;
		u32 base_sz;
		int cn = 0;
		int ret;

		if (!*budget) {
			return -ELOOP;
		}
		(*budget)--;
		btf_member_bits(t, &m[i], &base_off, &base_sz);
		if (!ctx_str(owner, m[i].name_off)[0] &&
		    !ti_follow(ctx, m[i].type, &ft)) {
			mt = ctx_type(ctx, ft);
		}
		if (mt && (BTF_INFO_KIND(mt->info) == BTF_KIND_STRUCT ||
			   BTF_INFO_KIND(mt->info) == BTF_KIND_UNION)) {
			cn = ti_member_flat_count(ctx, ft, depth + 1, seen,
						  budget);
			if (cn < 0) {
				return cn;
			}
		}
		if (cn > 0) {
			if (target - *widx >= (u32)cn) {
				*widx += (u32)cn;
				continue;
			}
			ret = ti_member_flat_at(ctx, ft, widx, target, name, type,
						bit_off, bit_sz, depth + 1, seen,
						budget);
			if (!ret) {
				if (*bit_off > U32_MAX - base_off) {
					return -EOVERFLOW;
				}
				*bit_off += base_off;
				return 0;
			}
			if (ret != -ENOENT) {
				return ret;
			}
			continue;
		}
		if (*widx == target) {
			if (name) {
				*name = ctx_str(owner, m[i].name_off);
			}
			if (type) {
				*type = m[i].type;
			}
			*bit_off = base_off;
			*bit_sz = base_sz;
			return 0;
		}
		(*widx)++;
	}
	return -ENOENT;
}

#ifdef CONFIG_TI_FEATURE
static int ti_scan_feature(const struct ti_ctx *ctx, u32 size, u32 vlen,
			   const struct ti_member_desc *seq, u32 n,
			   u32 *out)
{
	u32 ranges[2][2];
	u32 r;
	u32 i;

	/* own types first, then base */
	ranges[0][0] = ctx->cur.id_off + 1;
	ranges[0][1] = ctx->cur.id_off + ctx->cur.type_cnt;
	ranges[1][0] = 1;
	ranges[1][1] = ctx->cur.id_off;
	for (r = 0; r < 2; r++) {
		for (i = ranges[r][0]; i <= ranges[r][1]; i++) {
			const struct ti_ctx *owner;
			const struct btf_type *t = ctx_type_own(ctx, i, &owner);
			u32 kind;
			u32 vlen_t;
			const struct btf_member *m;
			u32 j;

			if (!t) {
				break;
			}
			kind = BTF_INFO_KIND(t->info);
			if (kind != BTF_KIND_STRUCT &&
			    kind != BTF_KIND_UNION) {
				continue;
			}
			if (t->size != size) {
				continue;
			}
			vlen_t = BTF_INFO_VLEN(t->info);
			if (vlen && vlen_t != vlen) {
				continue;
			}
			if (n) {
				if (vlen_t < n) {
					continue;
				}
				m = (const struct btf_member *)(t + 1);
				for (j = 0; j < n; j++) {
					u32 bo;
					u32 bs;

					btf_member_bits(t, &m[j], &bo, &bs);
					if (bo != seq[j].bit_off ||
					    bs != seq[j].bit_sz) {
						break;
					}
					if (seq[j].name &&
					    strcmp(ctx_str(owner,
							   m[j].name_off),
						   seq[j].name)) {
						break;
					}
				}
				if (j != n) {
					continue;
				}
			}
			*out = i;
			return 0;
		}
	}
	return -ENOENT;
}

int ti_type_by_size(const struct ti_ctx *ctx, u32 size, u32 vlen,
		    u32 *out)
{
	if (!ctx || !out || !size) {
		return -EINVAL;
	}
	return ti_scan_feature(ctx, size, vlen, NULL, 0, out);
}

int ti_type_by_seq(const struct ti_ctx *ctx, u32 size,
		   const struct ti_member_desc *seq, u32 n, u32 *out)
{
	if (!ctx || !out || !size || !n || !seq) {
		return -EINVAL;
	}
	return ti_scan_feature(ctx, size, 0, seq, n, out);
}
#endif

int ti_member_count(const struct ti_ctx *ctx, u32 id)
{
	u32 seen[TI_MAX_ANON_DEPTH + 1];
	u32 budget = TI_WALK_BUDGET;
	int idx;

	if (!ctx) {
		return -EINVAL;
	}

	idx = ti_reg_id_to_idx(id);
	if (idx >= 0) {
		return ti_reg_mem_count(idx);
	}

	return ti_member_flat_count(ctx, id, 0, seen, &budget);
}

int ti_member_at(const struct ti_ctx *ctx, u32 id, u32 idx,
		 const char **name, u32 *type, u32 *bit_off, u32 *bit_sz)
{
	u32 seen[TI_MAX_ANON_DEPTH + 1];
	u32 widx = 0;
	u32 budget = TI_WALK_BUDGET;
	int ridx;
	int r;

	if (!ctx || !bit_off || !bit_sz) {
		return -EINVAL;
	}

	ridx = ti_reg_id_to_idx(id);
	if (ridx >= 0) {
		const char *mn = NULL;

		if (name) {
			r = ti_reg_mem_at(ridx, idx, name, bit_off, bit_sz);
		} else {
			r = ti_reg_mem_at(ridx, idx, &mn, bit_off, bit_sz);
		}
		if (!r && type) {
			*type = 0;
		}
		return r;
	}

	r = ti_member_flat_at(ctx, id, &widx, idx, name, type, bit_off,
			      bit_sz, 0, seen, &budget);
	if (r) {
		return r;
	}
#ifdef CONFIG_TI_DWARF
	if (ctx->dw && name) {
		const struct ti_ctx *owner;
		const struct btf_type *t;
		const char *sname;
		const char *dn;
		u32 fid = id;

		if (!ti_follow(ctx, fid, &fid)) {
			t = ctx_type_own(ctx, fid, &owner);
		} else {
			t = NULL;
		}
		if (t) {
			sname = ctx_str(owner, t->name_off);
			dn = ti_dw_member_name(ctx->dw, sname, *bit_off,
					       *bit_sz);
			if (dn) {
				*name = dn;
			}
		}
	}
#endif
	return 0;
}

static int ti_member_lookup(const struct ti_ctx *ctx, u32 id,
			    const char *member, u32 *type_out, u32 *bit_off,
			    u32 *bit_sz, u32 depth, u32 *seen, u32 *budget)
{
	const struct ti_ctx *owner;
	const struct btf_type *t;
	const struct btf_member *m;
	u32 kind;
	u32 vlen;
	u32 i;
	int ret;

	if (!member[0]) {
		return -ENOENT;
	}
	if (depth > TI_MAX_ANON_DEPTH) {
		return -ELOOP;
	}

	ret = ti_follow(ctx, id, &id);
	if (ret) {
		return ret;
	}
	for (i = 0; i < depth; i++) {
		if (seen[i] == id) {
			return -ELOOP;
		}
	}
	seen[depth] = id;

	t = ctx_type_own(ctx, id, &owner);
	if (!t) {
		return -ENOENT;
	}
	kind = BTF_INFO_KIND(t->info);
	if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION) {
		return -EINVAL;
	}

	vlen = BTF_INFO_VLEN(t->info);
	m = (const struct btf_member *)(t + 1);
	for (i = 0; i < vlen; i++) {
		const char *mname = ctx_str(owner, m[i].name_off);

		if (!*budget) {
			return -ELOOP;
		}
		(*budget)--;
		if (!mname[0] || strcmp(mname, member)) {
			continue;
		}
		btf_member_bits(t, &m[i], bit_off, bit_sz);
		if (type_out) {
			*type_out = m[i].type;
		}
		return 0;
	}

	/*
	 * anonymous struct/union member wraps the fields (RANDSTRUCT),
	 * recurse into it
	 */
	for (i = 0; i < vlen; i++) {
		const struct btf_type *mt;
		u32 toff;
		u32 tsz;
		u32 ft;
		u32 inner_type;

		if (!*budget) {
			return -ELOOP;
		}
		(*budget)--;
		if (ctx_str(owner, m[i].name_off)[0]) {
			continue;
		}
		if (ti_follow(ctx, m[i].type, &ft)) {
			continue;
		}
		mt = ctx_type(ctx, ft);
		if (!mt) {
			continue;
		}
		kind = BTF_INFO_KIND(mt->info);
		if (kind != BTF_KIND_STRUCT && kind != BTF_KIND_UNION) {
			continue;
		}
		ret = ti_member_lookup(ctx, ft, member, &inner_type, &toff,
				       &tsz, depth + 1, seen, budget);
		if (ret == -ENOENT) {
			continue;
		}
		if (ret) {
			return ret;
		}
		{
			u32 base_off;
			u32 unused_sz;

			btf_member_bits(t, &m[i], &base_off, &unused_sz);
			if (toff > U32_MAX - base_off) {
				return -EOVERFLOW;
			}
			*bit_off = base_off + toff;
		}
		*bit_sz = tsz;
		if (type_out) {
			*type_out = inner_type;
		}
		return 0;
	}

#ifdef CONFIG_TI_DWARF
	/*
	 * DWARF member table: names are always valid, offsets come from
	 * the module's own compile-time layout
	 */
	if (!depth && ctx->dw) {
		const char *sname = ctx_str(owner, t->name_off);
		u32 d_off;
		u32 d_sz;

		if (sname[0] &&
		    !ti_dw_member_off(ctx->dw, sname, member, &d_off, &d_sz)) {
			*bit_off = d_off;
			*bit_sz = d_sz;
			if (type_out) {
				*type_out = 0;
			}
			return 0;
		}
	}
#endif
	return -ENOENT;
}

int ti_member_off(const struct ti_ctx *ctx, u32 id, const char *member,
		  u32 *bit_off, u32 *bit_sz)
{
	u32 seen[TI_MAX_ANON_DEPTH + 1];
	u32 budget = TI_WALK_BUDGET;
	int idx;

	if (!ctx || !member || !bit_off || !bit_sz) {
		return -EINVAL;
	}

	idx = ti_reg_id_to_idx(id);
	if (idx >= 0) {
		return ti_reg_member(idx, member, bit_off, bit_sz);
	}

	return ti_member_lookup(ctx, id, member, NULL, bit_off, bit_sz, 0,
				seen, &budget);
}

int ti_member_info(const struct ti_ctx *ctx, u32 id, const char *member,
		   u32 *type, u32 *bit_off, u32 *bit_sz)
{
	u32 seen[TI_MAX_ANON_DEPTH + 1];
	u32 budget = TI_WALK_BUDGET;
	int idx;

	if (!ctx || !member || !type || !bit_off || !bit_sz) {
		return -EINVAL;
	}

	idx = ti_reg_id_to_idx(id);
	if (idx >= 0) {
		*type = 0;
		return ti_reg_member(idx, member, bit_off, bit_sz);
	}

	return ti_member_lookup(ctx, id, member, type, bit_off, bit_sz, 0,
				seen, &budget);
}

#ifdef CONFIG_TI_FUNC

static int ti_func_proto_id(const struct ti_ctx *ctx, u32 id, u32 *proto_id)
{
	const struct btf_type *t;
	u32 kind;
	int ret;

	ret = ti_follow(ctx, id, &id);
	if (ret) {
		return ret;
	}
	t = ctx_type(ctx, id);
	if (!t) {
		return -ENOENT;
	}
	kind = BTF_INFO_KIND(t->info);
	if (kind == BTF_KIND_FUNC_PROTO) {
		*proto_id = id;
		return 0;
	}
	if (kind != BTF_KIND_FUNC) {
		return -EINVAL;
	}
	*proto_id = t->type;
	t = ctx_type(ctx, *proto_id);
	if (!t || BTF_INFO_KIND(t->info) != BTF_KIND_FUNC_PROTO) {
		return -EINVAL;
	}
	return 0;
}

int ti_func_proto(const struct ti_ctx *ctx, u32 func_id, u32 *ret_type,
		  u32 *nparams)
{
	const struct btf_type *t;
	u32 pid;
	int ret;

	if (!ctx || !ret_type || !nparams) {
		return -EINVAL;
	}
	ret = ti_func_proto_id(ctx, func_id, &pid);
	if (ret) {
		return ret;
	}
	t = ctx_type(ctx, pid);
	*ret_type = t->type;
	*nparams = BTF_INFO_VLEN(t->info);
	return 0;
}

int ti_func_param(const struct ti_ctx *ctx, u32 func_id, u32 idx,
		  const char **name, u32 *type)
{
	const struct ti_ctx *owner;
	const struct btf_type *t;
	const struct btf_param *p;
	u32 pid;
	u32 vlen;
	int ret;

	if (!ctx) {
		return -EINVAL;
	}
	ret = ti_func_proto_id(ctx, func_id, &pid);
	if (ret) {
		return ret;
	}
	t = ctx_type_own(ctx, pid, &owner);
	vlen = BTF_INFO_VLEN(t->info);
	if (idx >= vlen) {
		return -ENOENT;
	}
	p = (const struct btf_param *)(t + 1);
	if (name) {
		*name = ctx_str(owner, p[idx].name_off);
	}
	if (type) {
		*type = p[idx].type;
	}
	return 0;
}

int ti_enum_at(const struct ti_ctx *ctx, u32 id, u32 idx,
	       const char **name, s64 *val)
{
	const struct ti_ctx *owner;
	const struct btf_type *t;
	u32 kind;
	u32 vlen;
	int ret;

	if (!ctx) {
		return -EINVAL;
	}
	ret = ti_follow(ctx, id, &id);
	if (ret) {
		return ret;
	}
	t = ctx_type_own(ctx, id, &owner);
	if (!t) {
		return -ENOENT;
	}
	kind = BTF_INFO_KIND(t->info);
	vlen = BTF_INFO_VLEN(t->info);
	if (kind == BTF_KIND_ENUM64) {
		const struct btf_enum64 *e = (const struct btf_enum64 *)(t + 1);

		if (idx >= vlen) {
			return -ENOENT;
		}
		if (name) {
			*name = ctx_str(owner, e[idx].name_off);
		}
		if (val) {
			*val = (s64)((u64)e[idx].val_hi32 << 32 |
				    e[idx].val_lo32);
		}
		return 0;
	}
	if (kind != BTF_KIND_ENUM) {
		return -EINVAL;
	}
	if (idx >= vlen) {
		return -ENOENT;
	}
	{
		const struct btf_enum *e = (const struct btf_enum *)(t + 1);

		if (name) {
			*name = ctx_str(owner, e[idx].name_off);
		}
		if (val) {
			*val = e[idx].val;
		}
	}
	return 0;
}

int ti_enum_val(const struct ti_ctx *ctx, u32 id, const char *name,
		s64 *val)
{
	const struct ti_ctx *owner;
	const struct btf_type *t;
	u32 kind;
	u32 i;
	int ret;

	if (!ctx || !name || !val) {
		return -EINVAL;
	}
	ret = ti_follow(ctx, id, &id);
	if (ret) {
		return ret;
	}
	t = ctx_type_own(ctx, id, &owner);
	if (!t) {
		return -ENOENT;
	}
	kind = BTF_INFO_KIND(t->info);
	if (kind != BTF_KIND_ENUM && kind != BTF_KIND_ENUM64) {
		return -EINVAL;
	}
	for (i = 0; i < BTF_INFO_VLEN(t->info); i++) {
		if (kind == BTF_KIND_ENUM64) {
			const struct btf_enum64 *e;

			e = (const struct btf_enum64 *)(t + 1);
			if (strcmp(name, ctx_str(owner, e[i].name_off))) {
				continue;
			}
			*val = (s64)((u64)e[i].val_hi32 << 32 | e[i].val_lo32);
		} else {
			const struct btf_enum *e = (const struct btf_enum *)(t + 1);

			if (strcmp(name, ctx_str(owner, e[i].name_off))) {
				continue;
			}
			*val = e[i].val;
		}
		return 0;
	}
	return -ENOENT;
}

int ti_type_raw(const struct ti_ctx *ctx, u32 id, struct ti_type_raw *out)
{
	const struct ti_ctx *owner;
	const struct btf_cursor *cur;
	const struct btf_type *t;
	const u8 *end;
	u32 kind;

	if (!ctx || !out) {
		return -EINVAL;
	}
	t = ctx_type_own(ctx, id, &owner);
	if (!t) {
		return -ENOENT;
	}
	cur = &owner->cur;
	kind = BTF_INFO_KIND(t->info);
	out->kind = kind;
	out->vlen = BTF_INFO_VLEN(t->info);
	out->type = t->type;
	out->name = ctx_str(owner, t->name_off);
	out->data = (const void *)(t + 1);
	end = (const u8 *)cur->blob + cur->hdr_len + cur->type_off +
	      cur->type_len;
	out->data_len = (const u8 *)out->data < end ?
			(u32)(end - (const u8 *)out->data) : 0;
	return 0;
}
#endif
