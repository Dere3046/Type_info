// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/limits.h>
#include <linux/mm.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include <linux/export.h>

#include "dwarf.h"
#include "port.h"

#define TI_DW_MAX_STRUCT	512
#define TI_DW_MAX_MEMBERS	2048
#define TI_DW_MAX_ATTRS		64
#define TI_DW_MAX_DEPTH		16
#define TI_DW_SCAN		(1 << 20)
#define TI_DW_CHUNK		4096

/* LEB128 bitfield constants */
#define DW_LEB_PAYLOAD_MASK	0x7f
#define DW_LEB_CONT_BIT		0x80
#define DW_LEB_SIGN_BIT		0x40
#define DW_LEB_TOP_SHIFT	63
#define DW_LEB_TOP_UMASK	0x7e

/* DWARF exprloc opcodes */
#define DW_OP_addr		0x03
#define DW_OP_constu		0x10
#define DW_OP_consts		0x11
#define DW_OP_plus_uconst	0x23
#define DW_OP_lit0		0x30
#define DW_OP_lit31		0x4f

/* ELF64 / CU header constants */
#define DW_ELF_EHDR_SZ		0x40
#define DW_ELF_CLASS_64		2
#define DW_ELF_DATA_LSB		1
#define DW_ET_REL		1
#define DW_EM_AARCH64		183
#define DW_SHSTR_MAX		0x40000
#define DW_SEC_MAX		0x1000000
#define DW_RELA_ENT_SZ		24
#define DW_UNIT_LEN_EXT		0xffffffffu
#define DW_UT_COMPILE		0x01
#define DW_UT_PARTIAL		0x03
#define DW_ADDR_SZ_64		8

/* DWARF constants */
#define DW_TAG_structure_type	0x13
#define DW_TAG_member		0x0d

#define DW_AT_name		0x03
#define DW_AT_byte_size		0x0b
#define DW_AT_bit_offset	0x0c
#define DW_AT_byte_sz		0x0b
#define DW_AT_bit_sz		0x0d
#define DW_AT_data_member_location 0x38
#define DW_AT_declaration	0x3c
#define DW_AT_data_bit_offset	0x6b
#define DW_AT_str_offsets_base	0x74

/* DW_FORM */
#define DW_FORM_addr		0x01
#define DW_FORM_block2		0x03
#define DW_FORM_block4		0x04
#define DW_FORM_data2		0x05
#define DW_FORM_data4		0x06
#define DW_FORM_data8		0x07
#define DW_FORM_string		0x08
#define DW_FORM_block		0x09
#define DW_FORM_block1		0x0a
#define DW_FORM_data1		0x0b
#define DW_FORM_flag		0x0c
#define DW_FORM_sdata		0x0d
#define DW_FORM_strp		0x0e
#define DW_FORM_udata		0x0f
#define DW_FORM_ref_addr	0x10
#define DW_FORM_ref1		0x11
#define DW_FORM_ref2		0x12
#define DW_FORM_ref4		0x13
#define DW_FORM_ref8		0x14
#define DW_FORM_ref_udata	0x15
#define DW_FORM_indirect	0x16
#define DW_FORM_sec_offset	0x17
#define DW_FORM_exprloc		0x18
#define DW_FORM_flag_present	0x19
#define DW_FORM_strx		0x1a
#define DW_FORM_addrx		0x1b
#define DW_FORM_data16		0x1e
#define DW_FORM_line_strp	0x1f
#define DW_FORM_ref_sig8	0x20
#define DW_FORM_implicit_const	0x21
#define DW_FORM_loclistx	0x22
#define DW_FORM_rnglistx	0x23
#define DW_FORM_strx1		0x25
#define DW_FORM_strx2		0x26
#define DW_FORM_strx4		0x28
#define DW_FORM_addrx1		0x29
#define DW_FORM_addrx2		0x2a
#define DW_FORM_addrx4		0x2c

/* R_AARCH64 reloc types used by ET_REL debug sections */
#define R_AARCH64_ABS64		0x101
#define R_AARCH64_ABS32		0x102

static u16 dw_rd16(const u8 *p)
{
	return p[0] | (p[1] << 8);
}

static u32 dw_rd32(const u8 *p)
{
	return p[0] | (p[1] << 8) | (p[2] << 16) | ((u32)p[3] << 24);
}

static u64 dw_rd64(const u8 *p)
{
	u64 v = 0;
	u32 i;

	for (i = 0; i < 8; i++) {
		v |= (u64)p[i] << (i * 8);
	}
	return v;
}

static void dw_wr32(u8 *p, u32 v)
{
	p[0] = v;
	p[1] = v >> 8;
	p[2] = v >> 16;
	p[3] = v >> 24;
}

static void dw_wr64(u8 *p, u64 v)
{
	u32 i;

	for (i = 0; i < 8; i++) {
		p[i] = v >> (i * 8);
	}
}

static int dw_rd_uleb(const u8 **pp, const u8 *end, u64 *out)
{
	u64 v = 0;
	u32 shift = 0;

	while (*pp < end) {
		u8 b = *(*pp)++;

		if (shift == DW_LEB_TOP_SHIFT && (b & DW_LEB_TOP_UMASK)) {
			return -EINVAL;
		}
		v |= (u64)(b & DW_LEB_PAYLOAD_MASK) << shift;
		if (!(b & DW_LEB_CONT_BIT)) {
			*out = v;
			return 0;
		}
		if (shift == DW_LEB_TOP_SHIFT) {
			return -EINVAL;
		}
		shift += 7;
	}
	return -EINVAL;
}

static int dw_rd_sleb(const u8 **pp, const u8 *end, s64 *out)
{
	u64 v = 0;
	u32 shift = 0;

	while (*pp < end) {
		u8 b = *(*pp)++;
		u8 payload = b & DW_LEB_PAYLOAD_MASK;

		if (shift == DW_LEB_TOP_SHIFT && payload != 0 &&
		    payload != DW_LEB_PAYLOAD_MASK) {
			return -EINVAL;
		}
		v |= (u64)payload << shift;
		if (!(b & DW_LEB_CONT_BIT)) {
			if (b & DW_LEB_SIGN_BIT) {
				v |= ~0ULL << (shift + 7 < 64 ? shift + 7 :
					       DW_LEB_TOP_SHIFT);
			}
			*out = (s64)v;
			return 0;
		}
		if (shift == DW_LEB_TOP_SHIFT) {
			return -EINVAL;
		}
		shift += 7;
	}
	return -EINVAL;
}

static int dw_add_member(struct ti_dw_struct *s, const char *name,
			 u32 bit_off, u32 bit_sz)
{
	struct ti_dw_member *m;

	if (s->n >= s->cap) {
		u32 ncap = s->cap ? s->cap * 2 : 8;
		struct ti_dw_member *nm;

		if (ncap > TI_DW_MAX_MEMBERS) {
			return -ENOSPC;
		}
		nm = krealloc(s->m, ncap * sizeof(*nm), GFP_KERNEL);
		if (!nm) {
			return -ENOMEM;
		}
		s->m = nm;
		s->cap = ncap;
	}
	m = &s->m[s->n];
	m->name = kstrdup(name, GFP_KERNEL);
	if (!m->name) {
		return -ENOMEM;
	}
	m->bit_off = bit_off;
	m->bit_sz = bit_sz;
	s->n++;
	return 0;
}

static int dw_add_struct(struct ti_dw *dw, const char *name,
			 struct ti_dw_struct **out)
{
	struct ti_dw_struct *s;

	*out = NULL;
	if (dw->cnt >= TI_DW_MAX_STRUCT) {
		return -ENOSPC;
	}
	s = &dw->st[dw->cnt];
	s->name = kstrdup(name, GFP_KERNEL);
	if (!s->name) {
		return -ENOMEM;
	}
	s->m = kcalloc(8, sizeof(*s->m), GFP_KERNEL);
	if (!s->m) {
		kfree(s->name);
		s->name = NULL;
		return -ENOMEM;
	}
	s->cap = 8;
	dw->cnt++;
	*out = s;
	return 0;
}

static const char *dw_str_at(const struct ti_dw *dw, u32 off)
{
	if (off >= dw->str_sz) {
		return "";
	}
	return (const char *)dw->str + off;
}

struct dw_scratch {
	u32 attrs[TI_DW_MAX_ATTRS][2];
	s64 implicit[TI_DW_MAX_ATTRS];
};

struct dw_die_ctx {
	const u8 *abbrev;
	const u8 *abbrev_end;
	u32 str_off_base;
	struct dw_scratch *sc;
};

struct dw_die_out {
	u64 tag;
	u8 has_children;
	const char *name;
	u64 dml;
	u8 dml_set;
	u64 dbo;
	u8 dbo_set;
	u64 bs;
	u8 bs_set;
	u64 byte_sz;
	u8 byte_sz_set;
	u64 bit_off;
	u8 bit_off_set;
	u64 str_off_base;
	u8 str_off_base_set;
	u8 is_decl;
};

static const u8 *dw_abbrev_find(const struct dw_die_ctx *dc, u64 code,
				u64 *tag_out, u8 *hc_out,
				u32 attrs[][2], s64 *implicit,
				u32 *nattrs_out)
{
	const u8 *ap = dc->abbrev;

	while (ap < dc->abbrev_end) {
		u64 c;
		u64 tag;
		u32 nattrs = 0;
		u32 i;

		if (dw_rd_uleb(&ap, dc->abbrev_end, &c)) {
			return NULL;
		}
		if (!c) {
			break;
		}
		if (dw_rd_uleb(&ap, dc->abbrev_end, &tag)) {
			return NULL;
		}
		if (ap >= dc->abbrev_end) {
			break;
		}
		*hc_out = *ap++;
		for (;;) {
			u64 an, af;

			if (dw_rd_uleb(&ap, dc->abbrev_end, &an) ||
			    dw_rd_uleb(&ap, dc->abbrev_end, &af)) {
				return NULL;
			}
			if (!an && !af) {
				break;
			}
			if (nattrs >= TI_DW_MAX_ATTRS) {
				return NULL;
			}
			attrs[nattrs][0] = (u32)an;
			attrs[nattrs][1] = (u32)af;
			implicit[nattrs] = 0;
			if (af == DW_FORM_implicit_const &&
			    dw_rd_sleb(&ap, dc->abbrev_end, &implicit[nattrs])) {
				return NULL;
			}
			nattrs++;
		}
		if (c == code) {
			*tag_out = tag;
			*nattrs_out = nattrs;
			for (i = nattrs; i < TI_DW_MAX_ATTRS; i++) {
				implicit[i] = 0;
			}
			return ap;
		}
	}
	return NULL;
}

static const char *dw_strx_at(const struct dw_die_ctx *dc,
			      const struct ti_dw *dw, u64 idx)
{
	u32 base = dc->str_off_base;

	if (dw->stroff && base <= dw->stroff_sz &&
	    idx < (dw->stroff_sz - base) / 4) {
		u32 off = dw_rd32((const u8 *)dw->stroff + base + idx * 4);

		return dw_str_at(dw, off);
	}
	return NULL;
}

static int dw_die_read(const struct dw_die_ctx *dc, const u8 **pp,
		       const u8 *end, const struct ti_dw *dw,
		       struct dw_die_out *o)
{
	const u8 *p = *pp;
	u64 code;
	u32 (*attrs)[2] = dc->sc->attrs;
	s64 *implicit = dc->sc->implicit;
	u32 nattrs;
	u32 i;

	memset(o, 0, sizeof(*o));
	if (p >= end) {
		return 0;
	}
	if (dw_rd_uleb(&p, end, &code)) {
		return -EINVAL;
	}
	if (!code) {
		*pp = p;
		return 0;
	}
	if (!dw_abbrev_find(dc, code, &o->tag, &o->has_children, attrs,
			    implicit, &nattrs)) {
		return -EINVAL;
	}

	for (i = 0; i < nattrs; i++) {
		u32 an = attrs[i][0];
		u32 af = attrs[i][1];
		u64 v = 0;
		const char *s = NULL;
		bool val_ok = false;

		if (af == DW_FORM_indirect) {
			u64 indirect_form;

			if (dw_rd_uleb(&p, end, &indirect_form) ||
			    indirect_form > U32_MAX ||
			    indirect_form == DW_FORM_indirect ||
			    indirect_form == DW_FORM_implicit_const) {
				return -EINVAL;
			}
			af = indirect_form;
		}
		switch (af) {
		case DW_FORM_addr:
			if ((size_t)(end - p) < 8) {
				return -EINVAL;
			}
			p += 8;
			break;
		case DW_FORM_data1:
			if ((size_t)(end - p) < 1) {
				return -EINVAL;
			}
			v = *p++;
			val_ok = true;
			break;
		case DW_FORM_data2:
			if ((size_t)(end - p) < 2) {
				return -EINVAL;
			}
			v = dw_rd16(p);
			p += 2;
			val_ok = true;
			break;
		case DW_FORM_data4:
			if ((size_t)(end - p) < 4) {
				return -EINVAL;
			}
			v = dw_rd32(p);
			p += 4;
			val_ok = true;
			break;
		case DW_FORM_data8:
			if ((size_t)(end - p) < 8) {
				return -EINVAL;
			}
			v = dw_rd64(p);
			p += 8;
			val_ok = true;
			break;
		case DW_FORM_flag:
			if ((size_t)(end - p) < 1) {
				return -EINVAL;
			}
			v = *p++;
			break;
		case DW_FORM_flag_present:
			v = 1;
			break;
		case DW_FORM_udata:
			if (dw_rd_uleb(&p, end, &v)) {
				return -EINVAL;
			}
			val_ok = true;
			break;
		case DW_FORM_sdata: {
			s64 sv;

			if (dw_rd_sleb(&p, end, &sv)) {
				return -EINVAL;
			}
			v = (u64)sv;
			val_ok = true;
			break;
		}
		case DW_FORM_implicit_const:
			v = (u64)implicit[i];
			val_ok = true;
			break;
		case DW_FORM_string:
			s = (const char *)p;
			while (p < end && *p) {
				p++;
			}
			if (p == end) {
				return -EINVAL;
			}
			p++;
			break;
		case DW_FORM_strp:
			if ((size_t)(end - p) < 4) {
				return -EINVAL;
			}
			v = dw_rd32(p);
			p += 4;
			s = dw_str_at(dw, (u32)v);
			break;
		case DW_FORM_strx: {
			u64 idx;

			if (dw_rd_uleb(&p, end, &idx)) {
				return -EINVAL;
			}
			s = dw_strx_at(dc, dw, idx);
			break;
		}
		case DW_FORM_strx1:
		case DW_FORM_strx2:
		case DW_FORM_strx4: {
			u64 idx;
			u32 len = af == DW_FORM_strx1 ? 1 :
				  af == DW_FORM_strx2 ? 2 : 4;

			if ((size_t)(end - p) < len) {
				return -EINVAL;
			}
			if (len == 1) {
				idx = *p;
			} else if (len == 2) {
				idx = dw_rd16(p);
			} else {
				idx = dw_rd32(p);
			}
			p += len;
			s = dw_strx_at(dc, dw, idx);
			break;
		}
		case DW_FORM_addrx:
		case DW_FORM_loclistx:
		case DW_FORM_rnglistx:
			if (dw_rd_uleb(&p, end, &v)) {
				return -EINVAL;
			}
			break;
		case DW_FORM_addrx1:
		case DW_FORM_addrx2:
		case DW_FORM_addrx4: {
			u32 len = af == DW_FORM_addrx1 ? 1 :
				  af == DW_FORM_addrx2 ? 2 : 4;

			if ((size_t)(end - p) < len) {
				return -EINVAL;
			}
			p += len;
			break;
		}
		case DW_FORM_block1: {
			u32 len;

			if ((size_t)(end - p) < 1) {
				return -EINVAL;
			}
			len = *p++;
			if (len > (size_t)(end - p)) {
				return -EINVAL;
			}
			p += len;
			break;
		}
		case DW_FORM_block2: {
			u32 len;

			if ((size_t)(end - p) < 2) {
				return -EINVAL;
			}
			len = dw_rd16(p);
			p += 2;
			if (len > (size_t)(end - p)) {
				return -EINVAL;
			}
			p += len;
			break;
		}
		case DW_FORM_block4: {
			u32 len;

			if ((size_t)(end - p) < 4) {
				return -EINVAL;
			}
			len = dw_rd32(p);
			p += 4;
			if (len > (size_t)(end - p)) {
				return -EINVAL;
			}
			p += len;
			break;
		}
		case DW_FORM_block: {
			u64 len;

			if (dw_rd_uleb(&p, end, &len) ||
			    len > (size_t)(end - p)) {
				return -EINVAL;
			}
			p += len;
			break;
		}
		case DW_FORM_exprloc: {
			u64 len;
			const u8 *expr_end;
			const u8 *e;
			bool expr_val_ok = false;
			bool expr_bad = false;

			if (dw_rd_uleb(&p, end, &len) ||
			    len > (size_t)(end - p)) {
				return -EINVAL;
			}
			expr_end = p + len;
			e = p;
			while (e < expr_end) {
				u8 op = *e++;
				s64 sv;

				if (op == DW_OP_plus_uconst ||
				    op == DW_OP_constu) {
					if (dw_rd_uleb(&e, expr_end, &v)) {
						return -EINVAL;
					}
					expr_val_ok = true;
				} else if (op == DW_OP_consts) {
					if (dw_rd_sleb(&e, expr_end, &sv)) {
						return -EINVAL;
					}
					v = (u64)sv;
					expr_val_ok = true;
				} else if (op == DW_OP_addr) {
					if ((size_t)(expr_end - e) < 8) {
						return -EINVAL;
					}
					e += 8;
				} else if (op >= DW_OP_lit0 &&
					   op <= DW_OP_lit31) {
					v = op - DW_OP_lit0;
					expr_val_ok = true;
				} else {
					expr_bad = true;
					break;
				}
			}
			val_ok = expr_val_ok && !expr_bad;
			p = expr_end;
			break;
		}
		case DW_FORM_ref_addr:
		case DW_FORM_line_strp:
			if ((size_t)(end - p) < 4) {
				return -EINVAL;
			}
			p += 4;
			break;
		case DW_FORM_data16:
			if ((size_t)(end - p) < 16) {
				return -EINVAL;
			}
			p += 16;
			break;
		case DW_FORM_ref_sig8:
			if ((size_t)(end - p) < 8) {
				return -EINVAL;
			}
			p += 8;
			break;
		case DW_FORM_ref1:
			if ((size_t)(end - p) < 1) {
				return -EINVAL;
			}
			p++;
			break;
		case DW_FORM_ref2:
			if ((size_t)(end - p) < 2) {
				return -EINVAL;
			}
			p += 2;
			break;
		case DW_FORM_ref4:
			if ((size_t)(end - p) < 4) {
				return -EINVAL;
			}
			p += 4;
			break;
		case DW_FORM_ref8:
			if ((size_t)(end - p) < 8) {
				return -EINVAL;
			}
			p += 8;
			break;
		case DW_FORM_ref_udata:
			if (dw_rd_uleb(&p, end, &v)) {
				return -EINVAL;
			}
			break;
		case DW_FORM_sec_offset:
			if ((size_t)(end - p) < 4) {
				return -EINVAL;
			}
			v = dw_rd32(p);
			p += 4;
			break;
		default:
			return -EINVAL;
		}

		if (an == DW_AT_name) {
			o->name = s;
		} else if (an == DW_AT_data_member_location && val_ok) {
			o->dml = v;
			o->dml_set = 1;
		} else if (an == DW_AT_data_bit_offset) {
			o->dbo = v;
			o->dbo_set = 1;
		} else if (an == DW_AT_bit_sz) {
			o->bs = v;
			o->bs_set = 1;
		} else if (an == DW_AT_byte_sz) {
			o->byte_sz = v;
			o->byte_sz_set = 1;
		} else if (an == DW_AT_bit_offset) {
			o->bit_off = v;
			o->bit_off_set = 1;
		} else if (an == DW_AT_str_offsets_base) {
			o->str_off_base = v;
			o->str_off_base_set = 1;
		} else if (an == DW_AT_declaration && v) {
			o->is_decl = 1;
		}
	}

	*pp = p;
	return 1;
}

static int dw_member_fill(const struct dw_die_out *o, u32 *bit_off,
			  u32 *bit_sz)
{
	u64 bo = 0;
	u32 bs = 0;

	if (o->dbo_set) {
		bo = o->dbo;
	} else if (o->bit_off_set && o->byte_sz_set) {
		u64 byte_bits;
		u64 dml_bits;
		u64 rel_off;

		if (o->byte_sz > (U64_MAX >> 3) ||
		    o->dml > (U64_MAX >> 3)) {
			return -EINVAL;
		}
		byte_bits = o->byte_sz * 8;
		if (o->bit_off > byte_bits ||
		    o->bs > byte_bits - o->bit_off) {
			return -EINVAL;
		}
		dml_bits = o->dml * 8;
		rel_off = byte_bits - o->bit_off - o->bs;
		if (rel_off > U64_MAX - dml_bits) {
			return -EINVAL;
		}
		bo = dml_bits + rel_off;
	} else if (o->dml_set) {
		if (o->dml > (U64_MAX >> 3)) {
			return -EINVAL;
		}
		bo = o->dml * 8;
	}
	if (o->bs_set) {
		if (o->bs > U32_MAX) {
			return -EINVAL;
		}
		bs = (u32)o->bs;
	}
	if (bo > U32_MAX) {
		return -EINVAL;
	}
	*bit_off = (u32)bo;
	*bit_sz = bs;
	return 0;
}

static int dw_walk(struct ti_dw *dw, const struct dw_die_ctx *dc_in,
		   const u8 **pp, const u8 *end, struct ti_dw_struct *parent,
		   int depth)
{
	struct dw_die_ctx dc = *dc_in;
	const u8 *p = *pp;

	for (;;) {
		struct dw_die_out o;
		struct ti_dw_struct *child = NULL;
		int ret;

		ret = dw_die_read(&dc, &p, end, dw, &o);
		if (ret < 0) {
			return ret;
		}
		if (ret == 0) {
			/* null DIE: marks end of children */
			*pp = p;
			return 0;
		}
		if (o.str_off_base_set) {
			dc.str_off_base = (u32)o.str_off_base;
		}
		if (o.tag == DW_TAG_structure_type && o.name && !o.is_decl) {
			ret = dw_add_struct(dw, o.name, &child);
			if (ret == -ENOMEM) {
				return ret;
			}
		} else if (o.tag == DW_TAG_member && parent && o.name) {
			u32 bit_off;
			u32 bit_sz;

			if (!dw_member_fill(&o, &bit_off, &bit_sz)) {
				ret = dw_add_member(parent, o.name, bit_off, bit_sz);
				if (ret == -ENOMEM) {
					return ret;
				}
			}
		}
		if (o.has_children) {
			if (depth > TI_DW_MAX_DEPTH) {
				return -ELOOP;
			}
			ret = dw_walk(dw, &dc, &p, end, child, depth + 1);
			if (ret) {
				*pp = p;
				return ret;
			}
		}
	}
	*pp = p;
	return 0;
}

static int dw_find_elf(const u8 *btf, u8 *buf, const u8 **elf_out)
{
	unsigned long pos = (unsigned long)btf;
	u32 scanned = 0;
	u32 i;

	/* include the page containing btf, then scan backwards */
	while (scanned < TI_DW_SCAN) {
		unsigned long start;
		u32 len;

		if (pos < TI_DW_CHUNK) {
			break;
		}
		if (pos & (TI_DW_CHUNK - 1)) {
			start = pos & ~(unsigned long)(TI_DW_CHUNK - 1);
			len = pos - start;
		} else {
			start = pos - TI_DW_CHUNK;
			len = TI_DW_CHUNK;
		}
		if (len < 4) {
			pos = start;
			scanned += len;
			continue;
		}
		if (ti_safe_read(buf, (void *)start, len)) {
			pos = start;
			scanned += len;
			continue;
		}
		for (i = len; i >= 4; i--) {
			if (buf[i - 4] == 0x7f && buf[i - 3] == 'E' &&
			    buf[i - 2] == 'L' && buf[i - 1] == 'F') {
				u8 eh[DW_ELF_EHDR_SZ];
				const u8 *cand = (const u8 *)start + i - 4;

				if (ti_safe_read(eh, cand, sizeof(eh))) {
					continue;
				}
				if (eh[4] != DW_ELF_CLASS_64 ||
				    eh[5] != DW_ELF_DATA_LSB ||
				    dw_rd16(eh + 0x10) != DW_ET_REL ||
				    dw_rd16(eh + 0x12) != DW_EM_AARCH64) {
					continue;
				}
				*elf_out = cand;
				return 0;
			}
		}
		pos = start;
		scanned += len;
	}
	return -ENOENT;
}

static int dw_sec_find(const u8 *elf, const void *btf_data, const char *want,
		       const void **data, u32 *size)
{
	const u8 *btf = btf_data;
	u8 *shstr;
	u8 buf[DW_ELF_EHDR_SZ];
	u16 shnum;
	u16 shstrndx;
	u64 shoff;
	u64 shstr_off;
	u64 shstr_size64;
	u16 shentsz;
	const u8 *base = elf;
	const void *want_data = NULL;
	u32 shstr_size;
	u32 want_size = 0;
	u32 j;
	int btf_found = 0;
	int ret = -ENOENT;

	if (ti_safe_read(buf, elf, DW_ELF_EHDR_SZ)) {
		return -ENOENT;
	}
	shoff = dw_rd64(buf + 0x28);
	shentsz = dw_rd16(buf + 0x3a);
	shnum = dw_rd16(buf + 0x3c);
	shstrndx = dw_rd16(buf + 0x3e);
	if (!shoff || !shnum || shentsz < DW_ELF_EHDR_SZ ||
	    shstrndx >= shnum) {
		return -ENOENT;
	}
	if (shoff > TI_DW_SCAN * 2 ||
	    (u64)shentsz * shnum > TI_DW_SCAN * 2 - shoff ||
	    shoff > (u64)~0UL - (unsigned long)base ||
	    (u64)shentsz * shnum > (u64)~0UL - (unsigned long)base - shoff) {
		return -ENOENT;
	}

	if (ti_safe_read(buf, base + shoff + (u64)shstrndx * shentsz,
			 DW_ELF_EHDR_SZ)) {
		return -ENOENT;
	}
	shstr_off = dw_rd64(buf + 0x18);
	shstr_size64 = dw_rd64(buf + 0x20);
	if (!shstr_size64 || shstr_size64 > DW_SHSTR_MAX ||
	    shstr_off > (u64)~0UL - (unsigned long)base ||
	    shstr_size64 > (u64)~0UL - (unsigned long)base - shstr_off) {
		return -ENOENT;
	}
	shstr_size = shstr_size64;

	shstr = kzalloc(shstr_size + 1, GFP_KERNEL);
	if (!shstr) {
		return -ENOMEM;
	}
	if (ti_safe_read(shstr, base + shstr_off, shstr_size)) {
		goto out;
	}

	for (j = 0; j < shnum; j++) {
		u32 name_off;
		const char *name;
		u64 sh_addr;
		u64 sh_off;
		u64 sh_size;

		if (ti_safe_read(buf, base + shoff + (u64)j * shentsz,
				 DW_ELF_EHDR_SZ)) {
			goto out;
		}
		name_off = dw_rd32(buf);
		sh_addr = dw_rd64(buf + 0x10);
		sh_off = dw_rd64(buf + 0x18);
		sh_size = dw_rd64(buf + 0x20);
		if (name_off >= shstr_size) {
			continue;
		}
		name = (const char *)shstr + name_off;
		if (!strcmp(name, ".BTF")) {
			if (sh_addr != (unsigned long)btf) {
				goto out;
			}
			btf_found = 1;
		}
		if (sh_size > DW_SEC_MAX || sh_size > U32_MAX ||
		    sh_off > (u64)~0UL - (unsigned long)base ||
		    sh_size > (u64)~0UL - (unsigned long)base - shoff) {
			continue;
		}

		if (!strcmp(name, want) && !want_data) {
			want_data = base + sh_off;
			want_size = sh_size;
		}
	}
	if (btf_found && want_data) {
		*data = want_data;
		*size = want_size;
		ret = 0;
	}
out:
	kfree(shstr);
	return ret;
}

static void *dw_dup(const void *src, u32 size)
{
	void *p = kvmalloc((size_t)size + 1, GFP_KERNEL);

	if (p && ti_safe_read(p, src, size)) {
		kvfree(p);
		return NULL;
	}
	if (p) {
		((u8 *)p)[size] = 0;
	}
	return p;
}

static int dw_rela_apply(const void *rela, u32 rela_sz, u8 *sec, u32 sec_sz)
{
	u8 *rbuf;
	u32 n;
	u32 i;
	int ret = 0;

	rbuf = kvmalloc(rela_sz, GFP_KERNEL);
	if (!rbuf) {
		return -ENOMEM;
	}
	if (ti_safe_read(rbuf, rela, rela_sz)) {
		ret = -EIO;
		goto out;
	}
	n = rela_sz / DW_RELA_ENT_SZ;
	for (i = 0; i < n; i++) {
		u64 off = dw_rd64(rbuf + (u64)i * DW_RELA_ENT_SZ);
		u64 info = dw_rd64(rbuf + (u64)i * DW_RELA_ENT_SZ + 8);
		u64 add = dw_rd64(rbuf + (u64)i * DW_RELA_ENT_SZ + 16);
		u32 type = info & 0xffffffff;

		if (type == R_AARCH64_ABS32 && sec_sz >= 4 &&
		    off <= sec_sz - 4) {
			dw_wr32(sec + off, (u32)add);
		} else if (type == R_AARCH64_ABS64 && sec_sz >= 8 &&
			   off <= sec_sz - 8) {
			dw_wr64(sec + off, add);
		}
	}
out:
	kvfree(rbuf);
	return ret;
}

static void dw_free_sections(struct ti_dw *dw)
{
	kvfree(dw->stroff);
	dw->stroff = NULL;
	dw->stroff_sz = 0;
	kvfree(dw->str);
	dw->str = NULL;
	dw->str_sz = 0;
	kvfree(dw->abbrev);
	dw->abbrev = NULL;
	dw->abbrev_sz = 0;
	kvfree(dw->info);
	dw->info = NULL;
	dw->info_sz = 0;
}

int ti_dw_capture(struct ti_dw *dw, const void *btf_data)
{
	const void *info = NULL;
	const void *abbrev = NULL;
	const void *str = NULL;
	const void *stroff = NULL;
	const void *rela_info = NULL;
	const void *rela_stroff = NULL;
	const u8 *elf;
	u32 info_sz = 0;
	u32 abbrev_sz = 0;
	u32 str_sz = 0;
	u32 stroff_sz = 0;
	u32 rela_info_sz = 0;
	u32 rela_stroff_sz = 0;
	const u8 *p;
	const u8 *end;
	struct dw_scratch *sc = NULL;
	struct dw_die_ctx dc;
	u8 *win = NULL;
	int ret;

	if (!dw || !btf_data) {
		return -EINVAL;
	}
	memset(dw, 0, sizeof(*dw));

	win = kmalloc(TI_DW_CHUNK, GFP_KERNEL);
	if (!win) {
		ret = -ENOMEM;
		goto out_err;
	}
	ret = dw_find_elf(btf_data, win, &elf);
	if (ret) {
		goto out_err;
	}
	ret = dw_sec_find(elf, btf_data, ".debug_info", &info, &info_sz);
	if (ret) {
		goto out_err;
	}
	ret = dw_sec_find(elf, btf_data, ".debug_abbrev", &abbrev,
			  &abbrev_sz);
	if (ret) {
		goto out_err;
	}
	ret = dw_sec_find(elf, btf_data, ".debug_str", &str, &str_sz);
	if (ret) {
		goto out_err;
	}
	dw_sec_find(elf, btf_data, ".debug_str_offsets", &stroff,
		    &stroff_sz);
	dw_sec_find(elf, btf_data, ".rela.debug_info", &rela_info,
		    &rela_info_sz);
	dw_sec_find(elf, btf_data, ".rela.debug_str_offsets", &rela_stroff,
		    &rela_stroff_sz);
	kfree(win);
	win = NULL;

	dw->info = dw_dup(info, info_sz);
	dw->abbrev = dw_dup(abbrev, abbrev_sz);
	dw->str = dw_dup(str, str_sz);
	if (!dw->info || !dw->abbrev || !dw->str) {
		ret = -ENOMEM;
		goto out_err;
	}
	dw->info_sz = info_sz;
	dw->abbrev_sz = abbrev_sz;
	dw->str_sz = str_sz;

	/*
	 * ET_REL debug sections carry placeholder values where the linker
	 * would write string offsets, apply relocations first
	 */
	if (rela_info && rela_info_sz) {
		ret = dw_rela_apply(rela_info, rela_info_sz, dw->info,
				    dw->info_sz);
		if (ret) {
			goto out_err;
		}
	}
	if (stroff && stroff_sz) {
		dw->stroff = dw_dup(stroff, stroff_sz);
		if (!dw->stroff) {
			ret = -ENOMEM;
			goto out_err;
		}
		dw->stroff_sz = stroff_sz;
		if (rela_stroff && rela_stroff_sz) {
			ret = dw_rela_apply(rela_stroff, rela_stroff_sz,
					    dw->stroff, dw->stroff_sz);
			if (ret) {
				goto out_err;
			}
		}
	}

	dw->st = kcalloc(TI_DW_MAX_STRUCT, sizeof(*dw->st), GFP_KERNEL);
	if (!dw->st) {
		ret = -ENOMEM;
		goto out_err;
	}
	dw->cap = TI_DW_MAX_STRUCT;

	sc = kmalloc(sizeof(*sc), GFP_KERNEL);
	if (!sc) {
		ret = -ENOMEM;
		goto out_err;
	}

	p = dw->info;
	end = p + dw->info_sz;
	while ((size_t)(end - p) >= 4) {
		u32 unit_len = dw_rd32(p);
		const u8 *cu_end;
		u16 version;
		u32 ab_off = 0;

		p += 4;
		if (unit_len == DW_UNIT_LEN_EXT) {
			ret = -EOPNOTSUPP;
			goto out_err;
		}
		if (!unit_len) {
			break;
		}
		if ((size_t)(end - p) < unit_len) {
			ret = -EINVAL;
			goto out_err;
		}
		cu_end = p + unit_len;
		if ((size_t)(cu_end - p) < 2) {
			ret = -EINVAL;
			goto out_err;
		}
		version = dw_rd16(p);
		p += 2;
		if (version < 2 || version > 5) {
			ret = -EINVAL;
			goto out_err;
		}
		if (version == 5) {
			u8 unit_type;
			u8 addr_sz;

			if ((size_t)(cu_end - p) < 6) {
				ret = -EINVAL;
				goto out_err;
			}
			unit_type = p[0];
			addr_sz = p[1];
			if (addr_sz != DW_ADDR_SZ_64) {
				ret = -EINVAL;
				goto out_err;
			}
			if (unit_type != DW_UT_COMPILE &&
			    unit_type != DW_UT_PARTIAL) {
				p = cu_end;
				continue;
			}
			p += 2;
			ab_off = dw_rd32(p);
			p += 4;
		} else {
			if ((size_t)(cu_end - p) < 5) {
				ret = -EINVAL;
				goto out_err;
			}
			ab_off = dw_rd32(p);
			if (p[4] != DW_ADDR_SZ_64) {
				ret = -EINVAL;
				goto out_err;
			}
			p += 5;
		}
		if (ab_off >= dw->abbrev_sz) {
			ret = -EINVAL;
			goto out_err;
		}
		memset(&dc, 0, sizeof(dc));
		dc.abbrev = dw->abbrev + ab_off;
		dc.abbrev_end = dw->abbrev + dw->abbrev_sz;
		dc.sc = sc;
		ret = dw_walk(dw, &dc, &p, cu_end, NULL, 0);
		if (ret) {
			goto out_err;
		}
		p = cu_end;
	}

	kfree(sc);
	sc = NULL;
	if (!dw->cnt) {
		ret = -ENODATA;
		goto out_err;
	}
	dw_free_sections(dw);
	return 0;

out_err:
	kfree(sc);
	kfree(win);
	ti_dw_free(dw);
	return ret;
}

void ti_dw_free(struct ti_dw *dw)
{
	u32 i;

	if (!dw) {
		return;
	}
	for (i = 0; i < dw->cnt; i++) {
		u32 j;

		kfree(dw->st[i].name);
		for (j = 0; j < dw->st[i].n; j++) {
			kfree(dw->st[i].m[j].name);
		}
		kfree(dw->st[i].m);
	}
	kfree(dw->st);
	dw_free_sections(dw);
	memset(dw, 0, sizeof(*dw));
}

static struct ti_dw_struct *dw_find(const struct ti_dw *dw, const char *sname)
{
	u32 i;

	for (i = 0; i < dw->cnt; i++) {
		if (dw->st[i].name && !strcmp(dw->st[i].name, sname)) {
			return &dw->st[i];
		}
	}
	return NULL;
}

int ti_dw_member_off(const struct ti_dw *dw, const char *sname,
		     const char *member, u32 *bit_off, u32 *bit_sz)
{
	struct ti_dw_struct *s;
	u32 i;

	if (!dw || !sname || !member || !bit_off || !bit_sz) {
		return -EINVAL;
	}
	s = dw_find(dw, sname);
	if (!s) {
		return -ENOENT;
	}
	for (i = 0; i < s->n; i++) {
		if (s->m[i].name && !strcmp(s->m[i].name, member)) {
			*bit_off = s->m[i].bit_off;
			*bit_sz = s->m[i].bit_sz;
			return 0;
		}
	}
	return -ENOENT;
}

const char *ti_dw_member_name(const struct ti_dw *dw, const char *sname,
			      u32 bit_off, u32 bit_sz)
{
	struct ti_dw_struct *s;
	u32 i;

	if (!dw || !sname) {
		return NULL;
	}
	s = dw_find(dw, sname);
	if (!s) {
		return NULL;
	}
	for (i = 0; i < s->n; i++) {
		if (s->m[i].bit_off == bit_off && s->m[i].bit_sz == bit_sz) {
			return s->m[i].name;
		}
	}
	return NULL;
}

#ifdef CONFIG_TI_DWARF_EXPORT
EXPORT_SYMBOL(ti_dw_capture);
EXPORT_SYMBOL(ti_dw_free);
EXPORT_SYMBOL(ti_dw_member_off);
EXPORT_SYMBOL(ti_dw_member_name);
#endif
