// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/vmalloc.h>
#include <linux/string.h>

#include "btf.h"
#include "port.h"

static int btf_extra(u32 kind, u32 vlen, u32 *out)
{
	switch (kind) {
	case BTF_KIND_INT:
		*out = sizeof(u32);
		break;
	case BTF_KIND_PTR:
	case BTF_KIND_FWD:
	case BTF_KIND_TYPEDEF:
	case BTF_KIND_VOLATILE:
	case BTF_KIND_CONST:
	case BTF_KIND_RESTRICT:
	case BTF_KIND_FUNC:
	case BTF_KIND_FLOAT:
	case BTF_KIND_TYPE_TAG:
		*out = 0;
		break;
	case BTF_KIND_ENUM:
		*out = vlen * sizeof(struct btf_enum);
		break;
	case BTF_KIND_ARRAY:
		*out = sizeof(struct btf_array);
		break;
	case BTF_KIND_STRUCT:
	case BTF_KIND_UNION:
		*out = vlen * sizeof(struct btf_member);
		break;
	case BTF_KIND_FUNC_PROTO:
		*out = vlen * sizeof(struct btf_param);
		break;
	case BTF_KIND_VAR:
		*out = sizeof(struct btf_var);
		break;
	case BTF_KIND_DATASEC:
		*out = vlen * sizeof(struct btf_var_secinfo);
		break;
	case BTF_KIND_DECL_TAG:
		*out = sizeof(struct btf_decl_tag);
		break;
	case BTF_KIND_ENUM64:
		*out = vlen * sizeof(struct btf_enum64);
		break;
	default:
		return -EINVAL;
	}
	return 0;
}

static int btf_type_extra(const struct btf_type *t, u32 *extra)
{
	if (t->info & ~BTF_INFO_VALID_MASK) {
		return -EINVAL;
	}
	return btf_extra(BTF_INFO_KIND(t->info), BTF_INFO_VLEN(t->info), extra);
}

int btf_open(const void *blob, u32 size, struct btf_cursor *c)
{
	struct btf_header h;
	const char *base;
	const char *p;
	const char *end;
	u32 avail;
	u32 i;
	int ret = -EINVAL;

	if (c) {
		memset(c, 0, sizeof(*c));
	}
	if (!c || !blob || size < sizeof(struct btf_header)) {
		return -EINVAL;
	}

	if (ti_safe_read(&h, blob, sizeof(h))) {
		goto err;
	}
	if (h.magic != BTF_MAGIC || h.version != 1 || h.flags ||
	    (h.type_off & 3) || (h.type_len & 3) ||
	    h.hdr_len < sizeof(h) || (h.hdr_len & 3) || h.hdr_len > size) {
		goto err;
	}

	base = (const char *)blob + h.hdr_len;
	avail = size - h.hdr_len;
	if ((u64)h.type_off + h.type_len > avail ||
	    (u64)h.str_off + h.str_len > avail) {
		goto err;
	}
	if (h.str_len) {
		char last;

		if (ti_safe_read(&last, base + h.str_off + h.str_len - 1, 1) ||
		    last != '\0') {
			goto err;
		}
	}

	c->blob = blob;
	c->blob_size = size;
	c->hdr_len = h.hdr_len;
	c->type_off = h.type_off;
	c->type_len = h.type_len;
	c->str_off = h.str_off;
	c->str_len = h.str_len;
	c->strs = base + h.str_off;

	p = base + h.type_off;
	end = p + h.type_len;
	while (p < end) {
		const struct btf_type *t = (const struct btf_type *)p;
		u32 extra;

		if ((size_t)(end - p) < sizeof(*t)) {
			goto err;
		}
		if (btf_type_extra(t, &extra)) {
			goto err;
		}
		if (extra > (size_t)(end - p) - sizeof(*t)) {
			goto err;
		}
		p += sizeof(*t) + extra;
		c->type_cnt++;
		if (c->type_cnt > BTF_MAX_TYPE_CNT) {
			goto err;
		}
	}
	if (p != end) {
		goto err;
	}
	if (!c->type_cnt) {
		ret = -ENODATA;
		goto err;
	}

	c->type_offs = vmalloc(sizeof(u32) * c->type_cnt);
	if (!c->type_offs) {
		ret = -ENOMEM;
		goto err;
	}

	p = base + h.type_off;
	for (i = 0; i < c->type_cnt; i++) {
		const struct btf_type *t = (const struct btf_type *)p;
		u32 extra;

		c->type_offs[i] = (u32)(p - (base + h.type_off));
		if (btf_type_extra(t, &extra)) {
			goto err;
		}
		p += sizeof(*t) + extra;
	}
	return 0;
err:
	vfree(c->type_offs);
	memset(c, 0, sizeof(*c));
	return ret;
}

void btf_close(struct btf_cursor *c)
{
	if (!c) {
		return;
	}
	vfree(c->type_offs);
	memset(c, 0, sizeof(*c));
}

const struct btf_type *btf_type(const struct btf_cursor *c, u32 id)
{
	u32 i;

	if (!c || !c->type_offs || !id || id <= c->id_off) {
		return NULL;
	}
	i = id - c->id_off - 1;
	if (i >= c->type_cnt) {
		return NULL;
	}
	return (const struct btf_type *)((const char *)c->blob + c->hdr_len +
					 c->type_off + c->type_offs[i]);
}

const char *btf_str(const struct btf_cursor *c, u32 off)
{
	if (!c || !c->strs || off < c->str_base_off ||
	    off - c->str_base_off >= c->str_len) {
		return NULL;
	}
	return c->strs + (off - c->str_base_off);
}
