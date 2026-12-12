// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/kernel.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/cred.h>
#include <linux/mm_types.h>
#include <linux/module.h>

#include "btf.h"
#include "lib.h"
#include "type_info.h"
#include "anchor.h"
#include "port.h"
#include "verify.h"
#include "reg.h"

static int vfails;

static void vcheck(int ok, const char *fmt, ...)
{
	va_list ap;

	if (ok)
		return;
	va_start(ap, fmt);
	vprintk(fmt, ap);
	va_end(ap);
	vfails++;
}

#define CHECK(cond, fmt, ...) vcheck(cond, fmt, ##__VA_ARGS__)

#define T_INFO(kind, vlen, kflag) \
	((u32)(kind) << 24 | (vlen) | (kflag) << 31)

struct sbuf {
	void *p;
	u32 len;
	u32 str_base;
};

static u32 sb_u32(struct sbuf *s, u32 v)
{
	u32 off = s->len;

	memcpy((char *)s->p + off, &v, 4);
	s->len += 4;
	return off;
}

static u32 sb_raw(struct sbuf *s, const void *src, u32 n)
{
	u32 off = s->len;

	memcpy((char *)s->p + off, src, n);
	s->len += n;
	return off;
}

static u32 sb_str(struct sbuf *s, const char *str)
{
	return sb_raw(s, str, strlen(str) + 1) - s->str_base;
}

static void sb_align_type(struct sbuf *s)
{
	while ((s->len - sizeof(struct btf_header)) & 3) {
		((u8 *)s->p)[s->len++] = 0;
	}
}

static void sb_type(struct sbuf *s, u32 name_off, u32 info, u32 size,
		    const void *extra, u32 extra_len)
{
	sb_u32(s, name_off);
	sb_u32(s, info);
	sb_u32(s, size);
	if (extra_len) {
		sb_raw(s, extra, extra_len);
	}
}

static void sb_hdr(struct sbuf *s, u32 type_off, u32 type_len, u32 str_len)
{
	u32 h[6] = { BTF_MAGIC | (1u << 16), 24, type_off, type_len, 0,
		     str_len };

	memcpy(s->p, h, sizeof(h));
}

static struct ti_ctx *synth_base(void **blobp, u32 *sizep, u32 *id_offp)
{
	struct sbuf s;
	struct ti_ctx *c;
	u32 off_int;
	u32 off_bits;
	u32 off_a;
	u32 off_b;
	u32 off_c;
	u32 off_myint;
	u32 off_arr4;
	u32 off_fn;
	u32 off_arg1;
	u32 off_arg2;
	u32 off_enum;
	u32 off_one;
	u32 off_two;
	u32 off_three;
	u32 str_len;
	u32 type_off;
	u32 type_len;
	struct {
		u32 name_off;
		u32 type;
		u32 offset;
	} m[3];
	struct {
		u32 type;
		u32 index_type;
		u32 nelems;
	} arr;
	u32 int_data;

	s.p = vmalloc(8192);
	if (!s.p)
		return NULL;
	s.len = 24;
	s.str_base = s.len;

	sb_str(&s, "");
	off_int = sb_str(&s, "int");
	off_bits = sb_str(&s, "s_bits");
	off_a = sb_str(&s, "a");
	off_b = sb_str(&s, "b");
	off_c = sb_str(&s, "c");
	off_myint = sb_str(&s, "myint");
	off_arr4 = sb_str(&s, "arr4");
	off_fn = sb_str(&s, "syn_fn");
	off_arg1 = sb_str(&s, "arg1");
	off_arg2 = sb_str(&s, "arg2");
	off_enum = sb_str(&s, "syn_enum");
	off_one = sb_str(&s, "ONE");
	off_two = sb_str(&s, "TWO");
	off_three = sb_str(&s, "THREE");
	sb_align_type(&s);
	str_len = s.len - s.str_base;
	type_off = s.len;
	int_data = BIT(24) | 32;
	sb_type(&s, off_int, T_INFO(BTF_KIND_INT, 0, 0), 4, &int_data, 4);

	m[0].name_off = off_a;
	m[0].type = 1;
	m[0].offset = (3u << 24) | 0;
	m[1].name_off = off_b;
	m[1].type = 1;
	m[1].offset = (5u << 24) | 3;
	m[2].name_off = off_c;
	m[2].type = 1;
	m[2].offset = 32;
	sb_type(&s, off_bits, T_INFO(BTF_KIND_STRUCT, 3, 1), 8, m, sizeof(m));

	sb_type(&s, off_myint, T_INFO(BTF_KIND_TYPEDEF, 0, 0), 1, NULL, 0);

	sb_type(&s, 0, T_INFO(BTF_KIND_PTR, 0, 0), 1, NULL, 0);

	arr.type = 1;
	arr.index_type = 1;
	arr.nelems = 4;
	sb_type(&s, off_arr4, T_INFO(BTF_KIND_ARRAY, 0, 0), 0, &arr,
		sizeof(arr));
	{
		struct {
			u32 name_off;
			u32 type;
		} fpar[2];
		struct {
			u32 name_off;
			s32 val;
		} fenu[3];

		fpar[0].name_off = off_arg1;
		fpar[0].type = 1;
		fpar[1].name_off = off_arg2;
		fpar[1].type = 1;
		sb_type(&s, 0, T_INFO(BTF_KIND_FUNC_PROTO, 2, 0), 1, fpar,
			sizeof(fpar));
		sb_type(&s, off_fn, T_INFO(BTF_KIND_FUNC, 0, 0), 6, NULL, 0);
		fenu[0].name_off = off_one;
		fenu[0].val = 10;
		fenu[1].name_off = off_two;
		fenu[1].val = 20;
		fenu[2].name_off = off_three;
		fenu[2].val = 30;
		sb_type(&s, off_enum, T_INFO(BTF_KIND_ENUM, 3, 0), 4, fenu,
			sizeof(fenu));
	}
	type_len = s.len - type_off;

	sb_hdr(&s, type_off - 24, type_len, str_len);

	*blobp = s.p;
	*sizep = s.len;
	*id_offp = 8;
	if (ti_ctx_open(s.p, s.len, &c)) {
		vfree(s.p);
		*blobp = NULL;
		return NULL;
	}
	return c;
}

static struct ti_ctx *synth_split(const struct ti_ctx *base, u32 id_off,
				  void **blobp, u32 *sizep)
{
	struct sbuf s;
	struct ti_ctx *c;
	u32 off_wrap;
	u32 off_inner;
	u32 str_len;
	u32 type_off;
	u32 type_len;
	struct {
		u32 name_off;
		u32 type;
		u32 offset;
	} m;

	s.p = vmalloc(8192);
	if (!s.p)
		return NULL;
	s.len = 24;
	s.str_base = s.len;

	off_wrap = sb_str(&s, "s_wrap");
	off_inner = sb_str(&s, "inner");
	sb_align_type(&s);
	str_len = s.len - s.str_base;
	type_off = s.len;
	m.name_off = base->cur.str_len + off_inner;
	m.type = 2;
	m.offset = 0;
	sb_type(&s, base->cur.str_len + off_wrap, T_INFO(BTF_KIND_STRUCT, 1, 0),
		4, &m, sizeof(m));
	type_len = s.len - type_off;

	sb_hdr(&s, type_off - 24, type_len, str_len);

	c = kzalloc(sizeof(*c), GFP_KERNEL);
	if (!c) {
		vfree(s.p);
		return NULL;
	}
	c->base = base;
	if (ti_ctx_init(c, s.p, s.len)) {
		kfree(c);
		vfree(s.p);
		return NULL;
	}
	*blobp = s.p;
	*sizep = s.len;
	if (c->cur.id_off != id_off) {
		CHECK(0, "[type_info] synth: split id_off=%u want %u\n",
		      c->cur.id_off, id_off);
		ti_ctx_close(c);
		vfree(s.p);
		*blobp = NULL;
		return NULL;
	}
	return c;
}

static void synth_check_func_enum(const struct ti_ctx *c);

static void synth_check_base(const struct ti_ctx *c)
{
	u32 id = 0;
	u32 bit_off = 0;
	u32 bit_sz = 0;

	{
		int qret = ti_type_by_name(c, "s_bits", BIT(BTF_KIND_STRUCT),
					   &id);

		CHECK(!qret, "[type_info] synth: s_bits not found\n");
	}
	{
		int qret = ti_member_off(c, id, "a", &bit_off, &bit_sz);

		CHECK(!qret && bit_off == 0 && bit_sz == 3,
		      "[type_info] synth: bitfield a off=%u sz=%u\n", bit_off,
		      bit_sz);
	}
	{
		int qret = ti_member_off(c, id, "b", &bit_off, &bit_sz);

		CHECK(!qret && bit_off == 3 && bit_sz == 5,
		      "[type_info] synth: bitfield b off=%u sz=%u\n", bit_off,
		      bit_sz);
	}
	{
		int qret = ti_member_off(c, id, "c", &bit_off, &bit_sz);

		CHECK(!qret && bit_off == 32 && bit_sz == 0,
		      "[type_info] synth: member c off=%u sz=%u\n", bit_off,
		      bit_sz);
	}
	CHECK(ti_type_size(c, id) == 8, "[type_info] synth: s_bits size=%u\n",
	      ti_type_size(c, id));

	{
		int qret = ti_type_by_name(c, "myint", 0, &id);

		CHECK(!qret, "[type_info] synth: myint not found\n");
	}
	{
		int qret = ti_follow(c, id, &id);

		CHECK(!qret && id == 1, "[type_info] synth: follow myint -> %u\n",
		      id);
	}

	{
		int qret = ti_type_by_name(c, "arr4", 0, &id);

		CHECK(!qret, "[type_info] synth: arr4 not found\n");
	}
	CHECK(ti_type_size(c, id) == 16, "[type_info] synth: arr4 size=%u\n",
	      ti_type_size(c, id));
#ifdef CONFIG_TI_FUNC
	synth_check_func_enum(c);
#endif
}

#ifdef CONFIG_TI_FUNC
static void synth_check_func_enum(const struct ti_ctx *c)
{
	u32 id = 0;
	u32 ret = 0;
	u32 n = 0;
	u32 ptype = 0;
	const char *pname = NULL;
	s64 val = 0;

	{
		int qret = ti_type_by_name(c, "syn_fn", BIT(BTF_KIND_FUNC), &id);

		CHECK(!qret, "[type_info] synth: syn_fn not found\n");
	}
	{
		int qret = ti_func_proto(c, id, &ret, &n);

		CHECK(!qret && ret == 1 && n == 2,
		      "[type_info] synth: fn ret=%u n=%u\n", ret, n);
	}
	ptype = 0;
	pname = NULL;
	{
		int qret = ti_func_param(c, id, 0, &pname, &ptype);

		CHECK(!qret && ptype == 1 && pname && !strcmp(pname, "arg1"),
		      "[type_info] synth: fn p0 type=%u name=%s\n", ptype,
		      pname ? pname : "?");
	}
	ptype = 0;
	pname = NULL;
	{
		int qret = ti_func_param(c, id, 1, &pname, &ptype);

		CHECK(!qret && ptype == 1 && pname && !strcmp(pname, "arg2"),
		      "[type_info] synth: fn p1 type=%u name=%s\n", ptype,
		      pname ? pname : "?");
	}
	{
		int qret = ti_func_param(c, id, 2, NULL, NULL);

		CHECK(qret == -ENOENT,
		      "[type_info] synth: fn p2 should be ENOENT\n");
	}

	{
		int qret = ti_type_by_name(c, "syn_enum", BIT(BTF_KIND_ENUM),
					   &id);

		CHECK(!qret, "[type_info] synth: syn_enum not found\n");
	}
	val = 0;
	{
		int qret = ti_enum_val(c, id, "ONE", &val);

		CHECK(!qret && val == 10,
		      "[type_info] synth: enum ONE=%lld\n", val);
	}
	val = 0;
	{
		int qret = ti_enum_val(c, id, "THREE", &val);

		CHECK(!qret && val == 30,
		      "[type_info] synth: enum THREE=%lld\n", val);
	}
	{
		int qret = ti_enum_val(c, id, "NOPE", &val);

		CHECK(qret == -ENOENT,
		      "[type_info] synth: enum NOPE should be ENOENT\n");
	}
	pname = NULL;
	val = 0;
	{
		int qret = ti_enum_at(c, id, 1, &pname, &val);

		CHECK(!qret && val == 20 && pname && !strcmp(pname, "TWO"),
		      "[type_info] synth: enum at1=%lld name=%s\n", val,
		      pname ? pname : "?");
	}
	{
		int qret = ti_enum_at(c, id, 3, NULL, NULL);

		CHECK(qret == -ENOENT,
		      "[type_info] synth: enum at3 should be ENOENT\n");
	}
	{
		struct ti_type_raw r = { };
		int rret = 0;

		rret = ti_type_raw(c, id, &r);
		CHECK(!rret && r.kind == BTF_KIND_ENUM && r.vlen == 3 &&
		      r.data_len >= sizeof(struct btf_enum) * 3,
		      "[type_info] synth: raw enum kind=%u vlen=%u len=%u\n",
		      r.kind, r.vlen, r.data_len);
		rret = ti_type_by_name(c, "s_bits", BIT(BTF_KIND_STRUCT), &id);
		CHECK(!rret, "[type_info] synth: s_bits raw not found\n");
		rret = ti_type_raw(c, id, &r);
		CHECK(!rret && r.kind == BTF_KIND_STRUCT && r.vlen == 3,
		      "[type_info] synth: raw struct kind=%u vlen=%u\n",
		      r.kind, r.vlen);
	}
}
#endif

static void synth_check_split(const struct ti_ctx *c)
{
	u32 id = 0;
	u32 bit_off = 0;
	u32 bit_sz = 0;

	{
		int qret = ti_type_by_name(c, "s_wrap", BIT(BTF_KIND_STRUCT),
					   &id);

		CHECK(!qret, "[type_info] synth: s_wrap not found\n");
	}
	{
		int qret = ti_member_off(c, id, "inner", &bit_off, &bit_sz);

		CHECK(!qret && bit_off == 0 && bit_sz == 0,
		      "[type_info] synth: s_wrap.inner off=%u sz=%u\n", bit_off,
		      bit_sz);
	}
	{
		int qret = ti_follow(c, 2, &id);

		CHECK(!qret && id == 2,
		      "[type_info] synth: split follow base type -> %u\n", id);
	}
	{
		int qret = ti_member_off(c, 2, "a", &bit_off, &bit_sz);

		CHECK(!qret && bit_off == 0 && bit_sz == 3,
		      "[type_info] synth: split cross member a off=%u sz=%u\n",
		      bit_off, bit_sz);
	}
}

#define TI_EDGE_BLOB_SZ		64
#define TI_EDGE_SYNTH_SZ	1024
#define TI_EDGE_BAD_KIND	25
#define TI_EDGE_LONG_NAME_LEN	65

static void edge_hdr(void *blob, u32 hdr_len, u32 type_off,
		     u32 type_len, u32 str_off, u32 str_len)
{
	struct btf_header h = {
		.magic = BTF_MAGIC,
		.version = 1,
		.flags = 0,
		.hdr_len = hdr_len,
		.type_off = type_off,
		.type_len = type_len,
		.str_off = str_off,
		.str_len = str_len,
	};

	memcpy(blob, &h, sizeof(h));
}

static void verify_bad_btf(const void *blob, u32 size, const char *name)
{
	struct ti_ctx *c = NULL;
	int ret;

	ret = ti_ctx_open(blob, size, &c);
	CHECK(ret == -EINVAL && !c,
	      "[type_info] edge: malformed %s ret=%d out=%d\n", name,
	      ret, !!c);
	if (c) {
		ti_ctx_close(c);
	}
}

static void verify_edge_synth(void)
{
	struct sbuf s;
	struct ti_ctx *c = NULL;
	struct btf_member outer[2] = { 0 };
	struct btf_member inner[1] = { 0 };
	struct btf_member cycle[1] = { 0 };
	struct btf_array arr;
	u32 off_empty;
	u32 off_int;
	u32 off_myint;
	u32 off_arr;
	u32 off_fwd;
	u32 off_tag;
	u32 off_outer;
	u32 off_head;
	u32 off_bf;
	u32 off_cycle_typedef;
	u32 off_cycle_array;
	u32 off_cycle_anon;
	u32 int_data;
	u32 type_off;
	u32 type_len;
	u32 str_len;
	u32 int_id = 0;
	u32 id = 0;
	u32 type = 0;
	u32 bit_off = 0;
	u32 bit_sz = 0;
	int ret;

	s.p = vmalloc(TI_EDGE_SYNTH_SZ);
	if (!s.p) {
		CHECK(0, "[type_info] edge: synth allocation failed\n");
		return;
	}
	s.len = sizeof(struct btf_header);
	s.str_base = s.len;
	off_empty = sb_str(&s, "");
	off_int = sb_str(&s, "int");
	off_myint = sb_str(&s, "myint");
	off_arr = sb_str(&s, "myint_arr4");
	off_fwd = sb_str(&s, "edge_fwd");
	off_tag = sb_str(&s, "edge_tag");
	off_outer = sb_str(&s, "edge_outer");
	off_head = sb_str(&s, "head");
	off_bf = sb_str(&s, "bf");
	off_cycle_typedef = sb_str(&s, "edge_cycle_typedef");
	off_cycle_array = sb_str(&s, "edge_cycle_array");
	off_cycle_anon = sb_str(&s, "edge_cycle_anon");
	sb_align_type(&s);
	type_off = s.len;
	str_len = type_off - s.str_base;
	int_data = BIT(24) | 32;
	sb_type(&s, off_int, T_INFO(BTF_KIND_INT, 0, 0), 4,
		&int_data, sizeof(int_data));
	sb_type(&s, off_myint, T_INFO(BTF_KIND_TYPEDEF, 0, 0), 1, NULL, 0);
	sb_type(&s, 0, T_INFO(BTF_KIND_CONST, 0, 0), 2, NULL, 0);
	sb_type(&s, off_tag, T_INFO(BTF_KIND_TYPE_TAG, 0, 0), 1, NULL, 0);
	arr.type = 2;
	arr.index_type = 1;
	arr.nelems = 4;
	sb_type(&s, off_arr, T_INFO(BTF_KIND_ARRAY, 0, 0), 0, &arr,
		sizeof(arr));
	sb_type(&s, off_fwd, T_INFO(BTF_KIND_FWD, 0, 0), 0, NULL, 0);
	outer[0].name_off = off_head;
	outer[0].type = 1;
	outer[0].offset = 2u << 24;
	outer[1].name_off = off_empty;
	outer[1].type = 8;
	outer[1].offset = 8;
	sb_type(&s, off_outer, T_INFO(BTF_KIND_STRUCT, 2, 1), 8, outer,
		sizeof(outer));
	inner[0].name_off = off_bf;
	inner[0].type = 1;
	inner[0].offset = (5u << 24) | 3;
	sb_type(&s, off_empty, T_INFO(BTF_KIND_STRUCT, 1, 1), 4, inner,
		sizeof(inner));
	sb_type(&s, off_cycle_typedef, T_INFO(BTF_KIND_TYPEDEF, 0, 0), 9,
		NULL, 0);
	arr.type = 10;
	arr.index_type = 1;
	arr.nelems = 1;
	sb_type(&s, off_cycle_array, T_INFO(BTF_KIND_ARRAY, 0, 0), 0,
		&arr, sizeof(arr));
	cycle[0].name_off = off_empty;
	cycle[0].type = 11;
	cycle[0].offset = 0;
	sb_type(&s, off_cycle_anon, T_INFO(BTF_KIND_STRUCT, 1, 0), 4,
		cycle, sizeof(cycle));
	type_len = s.len - type_off;
	sb_hdr(&s, type_off - sizeof(struct btf_header), type_len, str_len);

	ret = ti_ctx_open(s.p, s.len, &c);
	CHECK(!ret && c, "[type_info] edge: synth open failed (%d)\n", ret);
	if (c) {
		ret = ti_type_by_name(c, "int", 0, &int_id);
		CHECK(!ret && ti_type_size(c, int_id) == 4,
		      "[type_info] edge: int id=%u size=%u ret=%d\n", int_id,
		      ti_type_size(c, int_id), ret);
		ret = ti_type_by_name(c, "myint", 0, &id);
		CHECK(!ret && ti_type_size(c, id) == 4,
		      "[type_info] edge: typedef size=%u ret=%d\n",
		      ti_type_size(c, id), ret);
		CHECK(ti_type_size(c, 3) == 4,
		      "[type_info] edge: const myint size=%u\n",
		      ti_type_size(c, 3));
		ret = ti_type_by_name(c, "edge_tag", 0, &id);
		CHECK(!ret && ti_type_size(c, id) == 4,
		      "[type_info] edge: type_tag size=%u ret=%d\n",
		      ti_type_size(c, id), ret);
		ret = ti_type_by_name(c, "myint_arr4", 0, &id);
		CHECK(!ret && ti_type_size(c, id) == 16,
		      "[type_info] edge: array size=%u ret=%d\n",
		      ti_type_size(c, id), ret);
		ret = ti_type_by_name(c, "edge_fwd", BIT(BTF_KIND_FWD), &id);
		CHECK(!ret && ti_type_size(c, id) == 0,
		      "[type_info] edge: fwd size=%u ret=%d\n",
		      ti_type_size(c, id), ret);
		ret = ti_type_by_name(c, "edge_outer", BIT(BTF_KIND_STRUCT),
				      &id);
		CHECK(!ret, "[type_info] edge: outer lookup failed (%d)\n", ret);
		if (!ret) {
			bit_off = 0;
			bit_sz = 0;
			ret = ti_member_off(c, id, "bf", &bit_off, &bit_sz);
			CHECK(!ret && bit_off == 11 && bit_sz == 5,
			      "[type_info] edge: nested bf off=%u sz=%u ret=%d\n",
			      bit_off, bit_sz, ret);
			bit_off = 0;
			bit_sz = 0;
			type = 0;
			ret = ti_member_info(c, id, "bf", &type, &bit_off,
					     &bit_sz);
			CHECK(!ret && type == int_id && bit_off == 11 &&
			      bit_sz == 5,
			      "[type_info] edge: nested bf type=%u off=%u sz=%u "
			      "ret=%d\n", type, bit_off, bit_sz, ret);
		}
		ret = ti_type_by_name(c, "edge_cycle_typedef", 0, &id);
		type = 0;
		if (!ret) {
			ret = ti_follow(c, id, &type);
		}
		CHECK(ret == -ELOOP,
		      "[type_info] edge: typedef cycle ret=%d\n", ret);
		ret = ti_type_by_name(c, "edge_cycle_array", 0, &id);
		CHECK(!ret && ti_type_size(c, id) == 0,
		      "[type_info] edge: array cycle size=%u ret=%d\n",
		      ti_type_size(c, id), ret);
		ret = ti_type_by_name(c, "edge_cycle_anon", BIT(BTF_KIND_STRUCT),
				      &id);
		bit_off = 0;
		bit_sz = 0;
		if (!ret) {
			ret = ti_member_off(c, id, "missing", &bit_off, &bit_sz);
		}
		CHECK(ret < 0,
		      "[type_info] edge: anonymous cycle lookup ret=%d\n", ret);
		ti_ctx_close(c);
	}
	vfree(s.p);
}

static void edge_put_int(void *blob, u32 info, u32 int_data)
{
	struct btf_type t;

	memset(&t, 0, sizeof(t));
	t.info = info;
	t.size = 4;
	memcpy((char *)blob + sizeof(struct btf_header), &t, sizeof(t));
	memcpy((char *)blob + sizeof(struct btf_header) + sizeof(t),
	       &int_data, sizeof(int_data));
}

static void verify_edge_malformed(void)
{
	struct btf_type t;
	void *blob;
	u32 int_data = BIT(24) | 32;
	u32 size;

	blob = vmalloc(TI_EDGE_BLOB_SZ);
	if (!blob) {
		CHECK(0, "[type_info] edge: malformed allocation failed\n");
		return;
	}
	memset(blob, 0, TI_EDGE_BLOB_SZ);
	edge_hdr(blob, sizeof(struct btf_header), 0, 0, 0, 0);
	((struct btf_header *)blob)->flags = 1;
	verify_bad_btf(blob, sizeof(struct btf_header), "nonzero hdr flags");

	memset(blob, 0, TI_EDGE_BLOB_SZ);
	edge_hdr(blob, sizeof(struct btf_header), 0, 0, 0, 0);
	edge_put_int(blob, BIT(29) | T_INFO(BTF_KIND_INT, 0, 0), int_data);
	size = sizeof(struct btf_header) + sizeof(t) + sizeof(int_data) + 1;
	((char *)blob)[size - 1] = 0;
	edge_hdr(blob, sizeof(struct btf_header), 0,
		 sizeof(t) + sizeof(int_data), sizeof(t) + sizeof(int_data), 1);
	verify_bad_btf(blob, size, "reserved info bit");

	memset(blob, 0, TI_EDGE_BLOB_SZ);
	edge_hdr(blob, sizeof(struct btf_header) + 2, 0, 0, 0, 0);
	verify_bad_btf(blob, TI_EDGE_BLOB_SZ, "misaligned hdr_len");

	edge_hdr(blob, sizeof(struct btf_header) + 1, 0, 0, 0, 0);
	verify_bad_btf(blob, sizeof(struct btf_header), "hdr_len");

	memset(blob, 0, TI_EDGE_BLOB_SZ);
	edge_hdr(blob, sizeof(struct btf_header), 0xfffffff8u, 16, 0, 0);
	verify_bad_btf(blob, sizeof(struct btf_header), "type range wrap");

	memset(blob, 0, TI_EDGE_BLOB_SZ);
	edge_put_int(blob, T_INFO(BTF_KIND_INT, 0, 0), int_data);
	size = sizeof(struct btf_header) + sizeof(t) + sizeof(int_data) + 1;
	((char *)blob)[size - 1] = 1;
	edge_hdr(blob, sizeof(struct btf_header), 0, sizeof(t) + sizeof(int_data),
	       sizeof(t) + sizeof(int_data), 1);
	verify_bad_btf(blob, size, "unterminated strings");

	memset(blob, 0, TI_EDGE_BLOB_SZ);
	edge_put_int(blob, T_INFO(BTF_KIND_INT, 0, 0), int_data);
	((char *)blob)[sizeof(struct btf_header) + sizeof(t) +
		       sizeof(int_data)] = 'x';
	((char *)blob)[sizeof(struct btf_header) + sizeof(t) +
		       sizeof(int_data) + 1] = '\0';
	size = sizeof(struct btf_header) + sizeof(t) + sizeof(int_data) + 2;
	edge_hdr(blob, sizeof(struct btf_header), 0,
		 sizeof(t) + sizeof(int_data), sizeof(t) + sizeof(int_data), 2);
	verify_bad_btf(blob, size, "non-empty string at offset zero");

	memset(blob, 0, TI_EDGE_BLOB_SZ);
	edge_hdr(blob, sizeof(struct btf_header), 0, 0, 0, 0);
	memset(&t, 0, sizeof(t));
	t.info = T_INFO(TI_EDGE_BAD_KIND, 0, 0);
	memcpy((char *)blob + sizeof(struct btf_header), &t, sizeof(t));
	size = sizeof(struct btf_header) + sizeof(t) + 1;
	edge_hdr(blob, sizeof(struct btf_header), 0, sizeof(t), sizeof(t), 1);
	verify_bad_btf(blob, size, "unknown kind");
	vfree(blob);
}

static void verify_edge_registry(void)
{
	struct ti_member_desc bad = { .name = NULL };
	char name[32];
	char long_name[TI_EDGE_LONG_NAME_LEN];
	u64 added = 0;
	int ret;
	int a;
	int b;
	int slots_empty = 1;
	u32 i;

	ret = ti_reg_struct("", 0, NULL, 0);
	CHECK(ret == -EINVAL, "[type_info] edge: empty registry name ret=%d\n",
	      ret);
	memset(long_name, 'x', sizeof(long_name) - 1);
	long_name[sizeof(long_name) - 1] = '\0';
	ret = ti_reg_struct(long_name, 0, NULL, 0);
	CHECK(ret == -EINVAL,
	      "[type_info] edge: overlength registry name ret=%d\n", ret);
	ret = ti_reg_lookup("ti_edge_bad_member");
	CHECK(ret == -ENOENT,
	      "[type_info] edge: bad member name already exists (%d)\n", ret);
	if (ret == -ENOENT) {
		ret = ti_reg_struct("ti_edge_bad_member", 4, &bad, 1);
		CHECK(ret == -EINVAL,
		      "[type_info] edge: NULL member name ret=%d\n", ret);
		if (ret != -EINVAL) {
			ti_unreg_struct("ti_edge_bad_member");
		}
	}

	a = ti_reg_lookup("ti_edge_a");
	b = ti_reg_lookup("ti_edge_b");
	CHECK(a == -ENOENT && b == -ENOENT,
	      "[type_info] edge: registry test names occupied (%d/%d)\n",
	      a, b);
	if (a == -ENOENT && b == -ENOENT) {
		ret = ti_reg_struct("ti_edge_a", 4, NULL, 0);
		CHECK(!ret, "[type_info] edge: register a ret=%d\n", ret);
		if (!ret) {
			ret = ti_reg_struct("ti_edge_b", 4, NULL, 0);
			CHECK(!ret, "[type_info] edge: register b ret=%d\n", ret);
			if (!ret) {
				ti_unreg_struct("ti_edge_a");
				ret = ti_reg_struct("ti_edge_b", 4, NULL, 0);
				CHECK(!ret,
				      "[type_info] edge: re-register b ret=%d\n",
				      ret);
				if (!ret) {
					ti_unreg_struct("ti_edge_b");
					CHECK(ti_reg_lookup("ti_edge_b") == -ENOENT,
					      "[type_info] edge: duplicate b remains\n");
				}
			}
		}
		for (i = 0; i < TI_REG_MAX_STRUCT; i++) {
			if (ti_reg_lookup("ti_edge_a") == -ENOENT) {
				break;
			}
			ti_unreg_struct("ti_edge_a");
		}
		for (i = 0; i < TI_REG_MAX_STRUCT; i++) {
			if (ti_reg_lookup("ti_edge_b") == -ENOENT) {
				break;
			}
			ti_unreg_struct("ti_edge_b");
		}
		CHECK(ti_reg_lookup("ti_edge_a") == -ENOENT &&
		      ti_reg_lookup("ti_edge_b") == -ENOENT,
		      "[type_info] edge: registry test cleanup failed\n");
	}

	for (i = 0; i < TI_REG_MAX_STRUCT; i++) {
		if (ti_reg_id_to_idx(TI_REG_ID_BASE + i) >= 0) {
			slots_empty = 0;
			break;
		}
	}
	if (slots_empty) {
		for (i = 0; i < TI_REG_MAX_STRUCT * 2; i++) {
			scnprintf(name, sizeof(name), "ti_edge_fill_%u", i);
			ret = ti_reg_lookup(name);
			if (ret != -ENOENT) {
				continue;
			}
			ret = ti_reg_struct(name, 0, NULL, 0);
			if (ret == -ENOSPC) {
				break;
			}
			CHECK(!ret, "[type_info] edge: fill registry %u ret=%d\n",
			      i, ret);
			if (ret) {
				break;
			}
			added |= 1ULL << i;
		}
		CHECK(ret == -ENOSPC,
		      "[type_info] edge: registry overflow ret=%d\n", ret);
		for (i = 0; i < TI_REG_MAX_STRUCT * 2; i++) {
			if (!(added & (1ULL << i))) {
				continue;
			}
			scnprintf(name, sizeof(name), "ti_edge_fill_%u", i);
			ti_unreg_struct(name);
			CHECK(ti_reg_lookup(name) == -ENOENT,
			      "[type_info] edge: cleanup %s failed\n", name);
		}
	}
}

static void verify_edge_ptrpair(void)
{
	u64 one = 0x1234;
	u64 pair[2] = { 0x1234, 0x1234 };
	u32 off = 0;
	int ret;

	ret = ti_scan_ptrpair_rev(&one, sizeof(one), &off);
	CHECK(ret == -ENOENT,
	      "[type_info] edge: one-pointer scan ret=%d\n", ret);
	ret = ti_scan_ptrpair_rev(pair, sizeof(pair), &off);
	CHECK(!ret && !off,
	      "[type_info] edge: equal-pair scan ret=%d off=%u\n", ret,
	      off);
	CHECK(ti_scan_ptrpair_rev(NULL, sizeof(pair), &off) == -EINVAL,
	      "[type_info] edge: NULL base accepted\n");
	CHECK(ti_scan_ptrpair_rev(pair, sizeof(pair), NULL) == -EINVAL,
	      "[type_info] edge: NULL offset accepted\n");
}

static void verify_edge_cases(void)
{
	verify_edge_synth();
	verify_edge_malformed();
	verify_edge_registry();
	verify_edge_ptrpair();
}

static void verify_synth(void)
{
	struct ti_ctx *base;
	struct ti_ctx *split;
	void *bblob;
	void *sblob;
	u32 bsize;
	u32 ssize;
	u32 id_off;

	verify_edge_cases();
	base = synth_base(&bblob, &bsize, &id_off);
	CHECK(base != NULL, "[type_info] synth: base build failed\n");
	if (!base) {
		return;
	}
	synth_check_base(base);

	split = synth_split(base, id_off, &sblob, &ssize);
	CHECK(split != NULL, "[type_info] synth: split build failed\n");
	if (split) {
		synth_check_split(split);
		ti_ctx_close(split);
		vfree(sblob);
	}
	ti_ctx_close(base);
	vfree(bblob);
}

static void spot_check(const struct ti_ctx *base, const char *sname,
		       size_t csize, const char *const *mnames,
		       const size_t *coffs, u32 nmem)
{
	u32 id;
	u32 bo = 0;
	u32 bs = 0;
	int ret;
	int i;

	ret = ti_type_by_name(base, sname, BIT(BTF_KIND_STRUCT), &id);
	CHECK(!ret, "[type_info] spot %s not found (%d)\n", sname, ret);
	if (ret)
		return;
	CHECK(ti_type_size(base, id) == csize,
	      "[type_info] spot %s size btf=%u compile=%zu\n", sname,
	      ti_type_size(base, id), csize);
	for (i = 0; i < (int)nmem; i++) {
		bo = 0;
		bs = 0;
		ret = ti_member_off(base, id, mnames[i], &bo, &bs);
		if (ret) {
			int n = ti_member_count(base, id);
			int j;

			pr_info("[type_info] spot %s.%s miss ret=%d id=%u "
				"members=%d\n", sname, mnames[i], ret, id, n);
			for (j = 0; j < n && j < 8; j++) {
				const char *mn = NULL;

				if (!ti_member_at(base, id, j, &mn, NULL, &bo,
						  &bs))
					pr_info("[type_info]   m[%d] '%s'\n", j,
						mn);
			}
		}
		CHECK(!ret && bo / 8 == coffs[i] && !bs,
		      "[type_info] spot %s.%s off=%u compile=%zu (ret=%d)\n",
		      sname, mnames[i], bo / 8, coffs[i], ret);
	}
	pr_info("[type_info] spot %s ok\n", sname);
}

static void verify_kernel_spot(const struct ti_ctx *base)
{
	static const char *const mm_m[] = { "task_size", "pgd", "arg_start" };
	static const size_t mm_o[] = {
		offsetof(struct mm_struct, task_size),
		offsetof(struct mm_struct, pgd),
		offsetof(struct mm_struct, arg_start),
	};
	static const char *const cred_m[] = { "usage", "uid", "euid" };
	static const size_t cred_o[] = {
		offsetof(struct cred, usage),
		offsetof(struct cred, uid),
		offsetof(struct cred, euid),
	};
	static const char *const file_m[] = { "f_mode", "f_pos", "f_inode" };
	static const size_t file_o[] = {
		offsetof(struct file, f_mode),
		offsetof(struct file, f_pos),
		offsetof(struct file, f_inode),
	};
	static const char *const dentry_m[] = { "d_name", "d_parent",
						"d_inode" };
	static const size_t dentry_o[] = {
		offsetof(struct dentry, d_name),
		offsetof(struct dentry, d_parent),
		offsetof(struct dentry, d_inode),
	};
	static const char *const module_m[] = { "list", "name", "state" };
	static const size_t module_o[] = {
		offsetof(struct module, list),
		offsetof(struct module, name),
		offsetof(struct module, state),
	};

	spot_check(base, "mm_struct", sizeof(struct mm_struct), mm_m, mm_o, 3);
	spot_check(base, "cred", sizeof(struct cred), cred_m, cred_o, 3);
	spot_check(base, "file", sizeof(struct file), file_m, file_o, 3);
	spot_check(base, "dentry", sizeof(struct dentry), dentry_m, dentry_o,
		   3);
	spot_check(base, "module", sizeof(struct module), module_m, module_o,
		   3);
}

static void verify_kernel(const struct ti_ctx *base)
{
	u32 id;
	u32 bit_off = 0;
	u32 bit_sz = 0;
	u32 off_pid;
	u32 off_comm;
	int ret;

	ret = ti_type_by_name(base, "task_struct", BIT(BTF_KIND_STRUCT), &id);
	CHECK(!ret, "[type_info] task_struct not found: %d\n", ret);
	if (ret)
		return;

	bit_off = 0;
	bit_sz = 0;
	ret = ti_member_off(base, id, "pid", &bit_off, &bit_sz);
	CHECK(!ret, "[type_info] task_struct.pid lookup: %d\n", ret);
	if (!ret) {
		off_pid = bit_off / 8;
		CHECK(off_pid == offsetof(struct task_struct, pid) && !bit_sz,
		      "[type_info] pid btf=%u compile=%zu sz=%u\n", off_pid,
		      offsetof(struct task_struct, pid), bit_sz);
	}

	bit_off = 0;
	bit_sz = 0;
	ret = ti_member_off(base, id, "comm", &bit_off, &bit_sz);
	CHECK(!ret, "[type_info] task_struct.comm lookup: %d\n", ret);
	if (!ret) {
		off_comm = bit_off / 8;
		CHECK(off_comm == offsetof(struct task_struct, comm) && !bit_sz,
		      "[type_info] comm btf=%u compile=%zu sz=%u\n", off_comm,
		      offsetof(struct task_struct, comm), bit_sz);
		if (off_comm <= 0x4000 && !bit_sz)
			CHECK(!strcmp(current->comm, (char *)current + off_comm),
			      "[type_info] comm mismatch: %s vs %s\n",
			      current->comm, (char *)current + off_comm);
	}

	CHECK(ti_type_size(base, id) == sizeof(struct task_struct),
	      "[type_info] task_struct size btf=%u compile=%zu\n",
	      ti_type_size(base, id), sizeof(struct task_struct));

	/* member enumeration cross-check */
	{
		static const char *const want[] = { "pid", "comm", "tasks",
						    "mm" };
		u32 found[ARRAY_SIZE(want)] = { 0 };
		int cnt = ti_member_count(base, id);
		int i;
		int j;

		CHECK(cnt > 0, "[type_info] task_struct member count=%d\n",
		      cnt);
		for (i = 0; i < cnt && i < 4096; i++) {
			const char *mname = NULL;

			ret = ti_member_at(base, id, i, &mname, NULL, &bit_off,
					   &bit_sz);
			if (ret)
				break;
			for (j = 0; j < (int)ARRAY_SIZE(want); j++)
				if (mname && !strcmp(mname, want[j]))
					found[j] = bit_off / 8;
		}
		CHECK(found[0] == offsetof(struct task_struct, pid) &&
		      found[1] == offsetof(struct task_struct, comm) &&
		      found[2] == offsetof(struct task_struct, tasks) &&
		      found[3] == offsetof(struct task_struct, mm),
		      "[type_info] task_struct enum pid=%u comm=%u tasks=%u "
		      "mm=%u (compile %zu/%zu/%zu/%zu)\n", found[0],
		      found[1], found[2], found[3],
		      offsetof(struct task_struct, pid),
		      offsetof(struct task_struct, comm),
		      offsetof(struct task_struct, tasks),
		      offsetof(struct task_struct, mm));
	}

	verify_kernel_spot(base);
}

static void verify_mod_cfg_struct(const struct ti_ctx *c)
{
	const u32 expect[7] = { 0, 32, 48, 56, 64, 128, 256 };
	const struct btf_type *t;
	const struct btf_member *m;
	u32 found_cfg = 0;
	u32 found_bits = 0;
	u32 i;
	u32 j;

	for (i = 1; i <= c->cur.type_cnt; i++) {
		u32 id = c->cur.id_off + i;
		u32 kind;

		t = btf_type(&c->cur, id);
		if (!t)
			break;
		kind = BTF_INFO_KIND(t->info);
		if (kind != BTF_KIND_STRUCT)
			continue;

		if (t->size == 40 && BTF_INFO_VLEN(t->info) == 7) {
			m = (const struct btf_member *)(t + 1);
			for (j = 0; j < 7; j++) {
				CHECK(BTF_MEMBER_BIT_OFF(m[j].offset) == expect[j],
				      "[type_info] mod: cfg member %u off=%u "
				      "want %u\n", j,
				      BTF_MEMBER_BIT_OFF(m[j].offset),
				      expect[j]);
			}
			found_cfg = 1;
		}
		if (t->size == 8 && BTF_INFO_VLEN(t->info) == 3 &&
		    BTF_INFO_KFLAG(t->info)) {
			m = (const struct btf_member *)(t + 1);
			CHECK(BTF_MEMBER_BIT_OFF(m[0].offset) == 0 &&
			      BTF_MEMBER_BIT_SZ(m[0].offset) == 3,
			      "[type_info] mod: bits.a off=%u sz=%u\n",
			      BTF_MEMBER_BIT_OFF(m[0].offset),
			      BTF_MEMBER_BIT_SZ(m[0].offset));
			CHECK(BTF_MEMBER_BIT_OFF(m[1].offset) == 3 &&
			      BTF_MEMBER_BIT_SZ(m[1].offset) == 5,
			      "[type_info] mod: bits.b off=%u sz=%u\n",
			      BTF_MEMBER_BIT_OFF(m[1].offset),
			      BTF_MEMBER_BIT_SZ(m[1].offset));
			CHECK(BTF_MEMBER_BIT_OFF(m[2].offset) == 32 &&
			      BTF_MEMBER_BIT_SZ(m[2].offset) == 0,
			      "[type_info] mod: bits.rest off=%u sz=%u\n",
			      BTF_MEMBER_BIT_OFF(m[2].offset),
			      BTF_MEMBER_BIT_SZ(m[2].offset));
			found_bits = 1;
		}
	}
	CHECK(found_cfg, "[type_info] mod: cfg struct not found\n");
	CHECK(found_bits, "[type_info] mod: bits struct not found\n");
}

static void verify_mod_cfg(const struct ti_ctx *c)
{
	static const u32 want_off[] = { 0, 32, 48, 56, 64, 128, 256 };
	u32 cfg_id;
	u32 bit_off = 0;
	u32 bit_sz = 0;
	u32 type = 0;
	int ret;
	int n;
	int j;

	ret = ti_type_by_name(c, "ti_test_cfg", BIT(BTF_KIND_STRUCT), &cfg_id);
	if (ret) {
		pr_info("[type_info] mod: name lookup unavailable (%d), "
			"structural verify\n", ret);
		verify_mod_cfg_struct(c);
	} else {
		CHECK(ti_type_size(c, cfg_id) == sizeof(struct ti_test_cfg),
		      "[type_info] mod: cfg size btf=%u compile=%zu\n",
		      ti_type_size(c, cfg_id), sizeof(struct ti_test_cfg));

		/* member offsets by index: member names may be shifted on
		 * cross-source builds, offsets are always valid */
		n = ti_member_count(c, cfg_id);
		CHECK(n == (int)ARRAY_SIZE(want_off),
		      "[type_info] mod: count=%d want=%zu\n", n,
		      ARRAY_SIZE(want_off));
		for (j = 0; j < n && j < (int)ARRAY_SIZE(want_off); j++) {
			u32 moff = 0;
			u32 msz = 0;

			ret = ti_member_at(c, cfg_id, j, NULL, &type, &moff,
					   &msz);
			CHECK(!ret && moff == want_off[j] && !msz,
			      "[type_info] mod: m[%d] off=%u want=%u "
			      "(ret=%d)\n", j, moff, want_off[j], ret);
		}

#ifdef CONFIG_TI_DWARF
		/* DWARF member names: fallback when BTF names shift */
		bit_off = 0;
		bit_sz = 0;
		ret = ti_member_off(c, cfg_id, "magic", &bit_off, &bit_sz);
		CHECK(!ret && bit_off == 0 && !bit_sz,
		      "[type_info] mod: dw magic off=%u sz=%u (ret=%d)\n",
		      bit_off, bit_sz, ret);
		bit_off = 0;
		bit_sz = 0;
		ret = ti_member_off(c, cfg_id, "tag", &bit_off, &bit_sz);
		CHECK(!ret && bit_off == 128 && !bit_sz,
		      "[type_info] mod: dw tag off=%u sz=%u (ret=%d)\n",
		      bit_off, bit_sz, ret);
		bit_off = 0;
		bit_sz = 0;
		ret = ti_member_off(c, cfg_id, "bits", &bit_off, &bit_sz);
		CHECK(!ret && bit_off == 256 && !bit_sz,
		      "[type_info] mod: dw bits off=%u sz=%u (ret=%d)\n",
		      bit_off, bit_sz, ret);
		{
			const char *mn = NULL;

			ret = ti_member_at(c, cfg_id, 0, &mn, NULL, &bit_off,
					   &bit_sz);
			CHECK(!ret && mn && !strcmp(mn, "magic"),
			      "[type_info] mod: dw m[0] name=%s (ret=%d)\n",
			      mn ? mn : "?", ret);
		}
		if (c->dw) {
			/* DWARF bitfield offsets (DWARF4 bit_offset math) */
			ret = ti_dw_member_off(c->dw, "ti_test_bits", "a",
					       &bit_off, &bit_sz);
			CHECK(!ret && bit_off == 0 && bit_sz == 3,
			      "[type_info] mod: dw bits.a off=%u sz=%u "
			      "(ret=%d)\n", bit_off, bit_sz, ret);
			ret = ti_dw_member_off(c->dw, "ti_test_bits", "b",
					       &bit_off, &bit_sz);
			CHECK(!ret && bit_off == 3 && bit_sz == 5,
			      "[type_info] mod: dw bits.b off=%u sz=%u "
			      "(ret=%d)\n", bit_off, bit_sz, ret);
			ret = ti_dw_member_off(c->dw, "ti_test_bits", "rest",
					       &bit_off, &bit_sz);
			CHECK(!ret && bit_off == 32 && !bit_sz,
			      "[type_info] mod: dw bits.rest off=%u sz=%u "
			      "(ret=%d)\n", bit_off, bit_sz, ret);
		}
#endif
	}

#ifdef CONFIG_TI_FEATURE
	{
		static const struct ti_member_desc seq[] = {
			{ NULL, 0, 0 },
			{ NULL, 32, 0 },
			{ NULL, 48, 0 },
		};
		u32 fid;
		int j;

		ret = ti_type_by_seq(c, sizeof(struct ti_test_cfg), seq,
				     ARRAY_SIZE(seq), &fid);
		CHECK(!ret, "[type_info] mod: feature seq miss (%d)\n", ret);
		if (!ret) {
			int n = ti_member_count(c, fid);

			CHECK(n == (int)ARRAY_SIZE(want_off),
			      "[type_info] mod: feature count=%d want=%zu\n",
			      n, ARRAY_SIZE(want_off));
			for (j = 0; j < n && j < (int)ARRAY_SIZE(want_off);
			     j++) {
				u32 fo = 0;
				u32 fs = 0;

				ret = ti_member_at(c, fid, j, NULL, NULL, &fo,
						   &fs);
				CHECK(!ret && fo == want_off[j] && !fs,
				      "[type_info] mod: feature m[%d] "
				      "off=%u want=%u (ret=%d)\n", j, fo,
				      want_off[j], ret);
			}
		}
	}
#endif

#ifdef CONFIG_TI_REMAP
	{
		const struct ti_ctx *kb = ti_base();
		const struct ti_ctx *cc;
		u32 tid;

		cc = c;
		while (cc->base)
			cc = cc->base;
		if (cc == kb && kb->cur.type_cnt) {
			ret = ti_type_by_name(c, "task_struct",
					      BIT(BTF_KIND_STRUCT), &tid);
			CHECK(!ret && tid <= c->cur.id_off,
			      "[type_info] mod: remap task_struct ret=%d "
			      "id=%u id_off=%u\n", ret, tid, c->cur.id_off);
			if (!ret) {
				bit_off = 0;
				bit_sz = 0;
				ret = ti_member_off(c, tid, "pid", &bit_off,
						    &bit_sz);
				CHECK(!ret && bit_off / 8 ==
						 offsetof(struct task_struct,
							  pid) &&
				      !bit_sz,
				      "[type_info] mod: remap "
				      "task_struct.pid off=%u compile=%zu "
				      "(ret=%d)\n", bit_off / 8,
				      offsetof(struct task_struct, pid), ret);
			}
		} else {
			pr_info("[type_info] mod: remap skipped (base is "
				"not vmlinux)\n");
		}
	}
#endif
}

static int enum_cb(const struct ti_module *m, void *arg)
{
	unsigned int *n = arg;

	pr_info("[type_info] enum: %-20s state=%u base=%px size=%lu\n",
		m->name, m->state, (void *)m->core_base, m->core_size);
	(*n)++;
	return 0;
}

static void verify_mod_enum(void)
{
	unsigned int n = 0;
	int ret;

	ret = ti_mod_enum(enum_cb, &n);
	pr_info("[type_info] mod enum: %u modules (%d)\n", n, ret);
}

static void ti_verify_enum(void)
{
	verify_mod_enum();
}

static void ti_verify_reg(void)
{
	static const struct {
		const char *name;
		u32 bit_off;
		u32 bit_sz;
	} want[] = {
		{ "magic", offsetof(struct ti_test_cfg, magic) * 8, 0 },
		{ "flags", offsetof(struct ti_test_cfg, flags) * 8, 0 },
		{ "mode", offsetof(struct ti_test_cfg, mode) * 8, 0 },
		{ "prio", offsetof(struct ti_test_cfg, prio) * 8, 0 },
		{ "seq", offsetof(struct ti_test_cfg, seq) * 8, 0 },
		{ "tag", offsetof(struct ti_test_cfg, tag) * 8, 0 },
		{ "bits", offsetof(struct ti_test_cfg, bits) * 8, 0 },
		{ "a", 0, 3 },
		{ "b", 3, 5 },
		{ "rest", 32, 0 },
	};
	u32 id = 0;
	u32 bit_off = 0;
	u32 bit_sz = 0;
	int ret;
	int n;
	int i;

	ret = ti_type_by_name(ti_base(), "ti_test_cfg", BIT(BTF_KIND_STRUCT),
			      &id);
	if (ret) {
		pr_info("[type_info] reg: ti_test_cfg not registered (%d)\n",
			ret);
		return;
	}
	CHECK(id >= TI_REG_ID_BASE,
	      "[type_info] reg: id=%u not synthetic\n", id);
	CHECK(ti_type_size(ti_base(), id) == sizeof(struct ti_test_cfg),
	      "[type_info] reg: size=%u compile=%zu\n",
	      ti_type_size(ti_base(), id), sizeof(struct ti_test_cfg));
	bit_off = 0;
	bit_sz = 0;
	ret = ti_member_off(ti_base(), id, "magic", &bit_off, &bit_sz);
	CHECK(!ret && bit_off == offsetof(struct ti_test_cfg, magic) * 8 &&
	      !bit_sz,
	      "[type_info] reg: magic off=%u\n", bit_off);
	bit_off = 0;
	bit_sz = 0;
	ret = ti_member_off(ti_base(), id, "seq", &bit_off, &bit_sz);
	CHECK(!ret && bit_off == offsetof(struct ti_test_cfg, seq) * 8 &&
	      !bit_sz,
	      "[type_info] reg: seq off=%u\n", bit_off);
	bit_off = 0;
	bit_sz = 0;
	ret = ti_member_off(ti_base(), id, "bits", &bit_off, &bit_sz);
	CHECK(!ret && bit_off == offsetof(struct ti_test_cfg, bits) * 8 &&
	      !bit_sz,
	      "[type_info] reg: bits off=%u\n", bit_off);
	bit_off = 0;
	bit_sz = 0;
	ret = ti_member_off(ti_base(), id, "a", &bit_off, &bit_sz);
	CHECK(!ret && bit_off == 0 && bit_sz == 3,
	      "[type_info] reg: a off=%u sz=%u\n", bit_off, bit_sz);
	bit_off = 0;
	bit_sz = 0;
	ret = ti_member_off(ti_base(), id, "b", &bit_off, &bit_sz);
	CHECK(!ret && bit_off == 3 && bit_sz == 5,
	      "[type_info] reg: b off=%u sz=%u\n", bit_off, bit_sz);

	n = ti_member_count(ti_base(), id);
	CHECK(n == (int)ARRAY_SIZE(want),
	      "[type_info] reg: count=%d want=%zu\n", n,
	      ARRAY_SIZE(want));
	for (i = 0; i < n && i < (int)ARRAY_SIZE(want); i++) {
		const char *name = NULL;
		u32 type = 0;

		ret = ti_member_at(ti_base(), id, i, &name, &type, &bit_off,
				   &bit_sz);
		CHECK(!ret && name && !strcmp(name, want[i].name) &&
		      bit_off == want[i].bit_off && bit_sz == want[i].bit_sz,
		      "[type_info] reg: member[%d] %s off=%u sz=%u type=%u "
		      "(ret=%d)\n", i, name ? name : "?", bit_off, bit_sz,
		      type, ret);
	}

	pr_info("[type_info] reg verify done, %d fail%s\n", vfails,
		vfails == 1 ? "" : "s");
}

extern int ti_cur_pid;
extern int ti_ref_pid;

static void verify_anchor(void)
{
	struct ti_task_offs offs;
	struct ti_boot_args args = {
		.comm = "init",
	};

	args.pid = ti_cur_pid;
	args.tgid = ti_cur_pid;
	args.ref_pid = ti_ref_pid;
	args.ref_tgid = ti_ref_pid;
	if (ti_cur_pid == 1 && current->pid != 1) {
		strscpy((char *)args.comm, current->comm, sizeof(args.comm));
		args.pid = current->pid;
		args.tgid = current->tgid;
		args.ref_pid = ti_ref_pid == 2 ? 1 : ti_ref_pid;
		args.ref_tgid = args.ref_pid;
	}

	memset(&offs, 0, sizeof(offs));
	ti_bootstrap_task(&args, &offs);

	pr_info("[type_info] anchor: cur=%px pid=%u comm=%u rcred=%u "
		"cred=%u tasks=%u mm=%u\n",
		ti_current(), offs.off_pid, offs.off_comm,
		offs.off_real_cred, offs.off_cred, offs.off_tasks,
		offs.off_mm);
	pr_info("[type_info] anchor: compile pid=%zu comm=%zu rcred=%zu "
		"cred=%zu tasks=%zu mm=%zu\n",
		offsetof(struct task_struct, pid),
		offsetof(struct task_struct, comm),
		offsetof(struct task_struct, real_cred),
		offsetof(struct task_struct, cred),
		offsetof(struct task_struct, tasks),
		offsetof(struct task_struct, mm));

	CHECK(!offs.off_pid || offs.off_pid == offsetof(struct task_struct, pid),
	      "[type_info] anchor pid=%u compile=%zu\n", offs.off_pid,
	      offsetof(struct task_struct, pid));
	CHECK(!offs.off_comm || offs.off_comm == offsetof(struct task_struct, comm),
	      "[type_info] anchor comm=%u compile=%zu\n", offs.off_comm,
	      offsetof(struct task_struct, comm));
	CHECK(!offs.off_real_cred ||
	      offs.off_real_cred == offsetof(struct task_struct, real_cred),
	      "[type_info] anchor rcred=%u compile=%zu\n",
	      offs.off_real_cred, offsetof(struct task_struct, real_cred));
	CHECK(!offs.off_cred || offs.off_cred == offsetof(struct task_struct, cred),
	      "[type_info] anchor cred=%u compile=%zu\n", offs.off_cred,
	      offsetof(struct task_struct, cred));
	CHECK(!offs.off_tasks ||
	      offs.off_tasks == offsetof(struct task_struct, tasks),
	      "[type_info] anchor tasks=%u compile=%zu\n", offs.off_tasks,
	      offsetof(struct task_struct, tasks));
	CHECK(!offs.off_mm || offs.off_mm == offsetof(struct task_struct, mm),
	      "[type_info] anchor mm=%u compile=%zu\n", offs.off_mm,
	      offsetof(struct task_struct, mm));
}

void ti_verify_ti(void);

void ti_verify_ti(void)
{
	struct ti_ctx *mc;

	vfails = 0;
	verify_synth();
	if (ti_base()->cur.type_cnt) {
		verify_kernel(ti_base());
	} else {
		pr_info("[type_info] btf unavailable, anchor path\n");
	}
	verify_anchor();

	mc = NULL;
	if (!ti_mod_lookup("testmod", &mc)) {
		verify_mod_cfg(mc);
	} else {
		pr_info("[type_info] testmod not captured yet\n");
	}
	ti_verify_reg();
	verify_mod_enum();

	pr_info("[type_info] verify done, %d fail%s\n", vfails,
		vfails == 1 ? "" : "s");
}
#ifdef CONFIG_TI_VERIFY
EXPORT_SYMBOL(ti_verify_ti);
#endif
