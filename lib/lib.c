// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

#include <linux/errno.h>
#include <linux/limits.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/compiler_types.h>

#include "btf.h"
#include "lib.h"
#include "type_info.h"
#include "anchor.h"
#include "port.h"
#include "reg.h"

#define TI_BTF_MAX_SIZE	(64u << 20)
#define TI_MOD_WIN_MAX	0x1000
#define TI_MOD_ENUM_MAX	512
#define TI_ASCII_MIN	0x20
#define TI_ASCII_MAX	0x7e

int ti_mod_anchor __used = 0;
int ti_btf_mode __used = 0;

struct ti_mod_ent {
	char name[MODULE_NAME_LEN];
	struct ti_ctx *ctx;
	void *blob;
	void *mid_blob;
};

static struct ti_resolver ti_res;
static struct ti_ctx ti_base_ctx;
static bool ti_ready_flag;

static DEFINE_MUTEX(ti_mod_lock);
static DEFINE_MUTEX(ti_init_lock);
static bool ti_nb_registered;
static struct notifier_block ti_mod_nb;
static struct ti_mod_ent *ti_mods;
static u32 ti_mod_cnt;
static u32 ti_mod_cap;

static struct ti_module_offs ti_m_offs;
static bool ti_m_offs_ok;
static unsigned long ti_nb_register;
static unsigned long ti_nb_unregister;
static unsigned long ti_mods_addr;

static __nocfi unsigned long ti_res_lookup(const char *name)
{
	return ti_res.name_to_addr ? ti_res.name_to_addr(name) : 0;
}

static bool ti_ker_addr(unsigned long v)
{
	return v >= TASK_SIZE;
}

static __nocfi int ti_call_register_nb(unsigned long fn,
				       struct notifier_block *nb)
{
	if (!ti_ker_addr(fn)) {
		return -EINVAL;
	}
	return ((int (*)(struct notifier_block *))fn)(nb);
}

static __nocfi int ti_call_unregister_nb(unsigned long fn,
					 struct notifier_block *nb)
{
	if (!ti_ker_addr(fn)) {
		return -EINVAL;
	}
	return ((int (*)(struct notifier_block *))fn)(nb);
}

struct ti_ctx *ti_base(void)
{
	return &ti_base_ctx;
}

bool ti_ready(void)
{
	return READ_ONCE(ti_ready_flag);
}

u32 ti_type_count(void)
{
	if (!READ_ONCE(ti_ready_flag)) {
		return 0;
	}
	return ti_base_ctx.cur.type_cnt;
}

bool ti_btf_available(void)
{
	return READ_ONCE(ti_ready_flag) && ti_base_ctx.cur.type_cnt != 0;
}

static void *ti_blob_dup(const void *src, u32 size)
{
	void *p;

	p = kvmalloc(size, GFP_KERNEL);
	if (!p) {
		return NULL;
	}
	if (ti_safe_read(p, src, size)) {
		kvfree(p);
		return NULL;
	}
	return p;
}

static void ti_mod_ent_free(struct ti_mod_ent *e)
{
	if (!e) {
		return;
	}
	if (e->ctx && e->ctx->base && e->ctx->base != &ti_base_ctx) {
		ti_ctx_close((struct ti_ctx *)e->ctx->base);
		e->ctx->base = NULL;
	}
	ti_ctx_close(e->ctx);
	kvfree(e->mid_blob);
	kvfree(e->blob);
	memset(e, 0, sizeof(*e));
}

static int ti_read_mod_name(const void *mod, char *buf, size_t len)
{
	if (!len || ti_safe_read(buf, (const char *)mod +
				 ti_m_offs.off_name, len)) {
		return -ENOENT;
	}
	buf[len - 1] = '\0';
	return buf[0] ? 0 : -ENOENT;
}

static void ti_mod_ent_add(struct ti_mod_ent *e)
{
	struct ti_mod_ent *na;
	u32 i;

	mutex_lock(&ti_mod_lock);
	for (i = 0; i < ti_mod_cnt; i++) {
		if (strcmp(ti_mods[i].name, e->name)) {
			continue;
		}
		ti_mod_ent_free(&ti_mods[i]);
		ti_mods[i] = *e;
		mutex_unlock(&ti_mod_lock);
		return;
	}
	if (ti_mod_cnt == ti_mod_cap) {
		u32 ncap = ti_mod_cap ? ti_mod_cap * 2 : 8;

		na = vmalloc(sizeof(*na) * ncap);
		if (!na) {
			goto out_fail;
		}
		if (ti_mods) {
			memcpy(na, ti_mods, sizeof(*na) * ti_mod_cnt);
			vfree(ti_mods);
		}
		ti_mods = na;
		ti_mod_cap = ncap;
	}
	ti_mods[ti_mod_cnt++] = *e;
	mutex_unlock(&ti_mod_lock);
	return;

out_fail:
	mutex_unlock(&ti_mod_lock);
	ti_mod_ent_free(e);
}

static void ti_mod_ent_del(const char *name)
{
	u32 i;

	mutex_lock(&ti_mod_lock);
	for (i = 0; i < ti_mod_cnt; i++) {
		if (strcmp(ti_mods[i].name, name)) {
			continue;
		}
		ti_mod_ent_free(&ti_mods[i]);
		if (i + 1 < ti_mod_cnt) {
			memmove(&ti_mods[i], &ti_mods[i + 1],
				sizeof(*ti_mods) * (ti_mod_cnt - i - 1));
		}
		ti_mod_cnt--;
		break;
	}
	mutex_unlock(&ti_mod_lock);
}

static int ti_mod_capture(struct module *mod)
{
	unsigned long dptr;
	u32 dsize;
	char mname[MODULE_NAME_LEN];
	struct ti_ctx *mid = NULL;
	struct ti_ctx *mc;
	struct ti_mod_ent ent;
	void *blob;
	void *mid_blob = NULL;
	bool has_distilled = false;
	int ret;

	if (!ti_m_offs_ok) {
		return 0;
	}
	if (!ti_m_offs.off_btf_data || !ti_m_offs.off_btf_data_size) {
		return 0;
	}
	if (ti_read_mod_name(mod, mname, sizeof(mname))) {
		return 0;
	}
	if (ti_safe_read(&dptr, (const char *)mod +
			 ti_m_offs.off_btf_data, sizeof(dptr)) ||
	    ti_safe_read(&dsize, (const char *)mod +
			 ti_m_offs.off_btf_data_size, sizeof(dsize)) ||
	    !ti_ker_addr(dptr) || !dsize || dsize > TI_BTF_MAX_SIZE) {
		pr_info("[type_info] module %s no btf data\n", mname);
		return 0;
	}

	blob = ti_blob_dup((const void *)dptr, dsize);
	if (!blob) {
		return 0;
	}

	mc = kzalloc(sizeof(*mc), GFP_KERNEL);
	if (!mc) {
		kvfree(blob);
		return 0;
	}
	strscpy(mc->name, mname, sizeof(mc->name));

	if (ti_btf_mode != TI_BTF_STANDALONE &&
	    ti_btf_mode != TI_BTF_SPLIT &&
	    ti_m_offs.off_btf_base_data &&
	    ti_m_offs.off_btf_base_data_size) {
		unsigned long bptr = 0;
		u32 bsize = 0;
		int bptr_ret;
		int bsize_ret;

		bptr_ret = ti_safe_read(&bptr, (const char *)mod +
					ti_m_offs.off_btf_base_data, sizeof(bptr));
		bsize_ret = ti_safe_read(&bsize, (const char *)mod +
					 ti_m_offs.off_btf_base_data_size,
					 sizeof(bsize));
		if (bptr_ret || bsize_ret || bptr || bsize) {
			has_distilled = true;
		}
		if (!bptr_ret && !bsize_ret && ti_ker_addr(bptr) && bsize &&
		    bsize <= TI_BTF_MAX_SIZE) {
			mid_blob = ti_blob_dup((const void *)bptr, bsize);
			if (mid_blob) {
				mid = kzalloc(sizeof(*mid), GFP_KERNEL);
				if (mid) {
					ret = ti_ctx_init(mid, mid_blob, bsize);
					if (ret) {
						kfree(mid);
						mid = NULL;
						kvfree(mid_blob);
						mid_blob = NULL;
					} else {
						strscpy(mid->name, mname,
							sizeof(mid->name));
						mc->base = mid;
					}
				} else {
					kvfree(mid_blob);
					mid_blob = NULL;
				}
			}
		}
	}
	if ((ti_btf_mode == TI_BTF_DISTILLED || has_distilled) &&
	    !mc->base) {
		pr_warn("[type_info] module %s distilled base unavailable, "
			"capture skipped\n", mname);
		ti_ctx_close(mid);
		kvfree(mid_blob);
		kfree(mc);
		kvfree(blob);
		return 0;
	}
	if (ti_btf_mode != TI_BTF_STANDALONE && !mc->base &&
	    ti_base_ctx.cur.type_cnt) {
		mc->base = &ti_base_ctx;
	}

	ret = ti_ctx_init(mc, blob, dsize);
	if (ret) {
		pr_warn("[type_info] module %s btf open failed: %d\n",
			mname, ret);
		ti_ctx_close(mid);
		kvfree(mid_blob);
		kfree(mc);
		kvfree(blob);
		return 0;
	}

#ifdef CONFIG_TI_DWARF
	{
		struct ti_dw *dw = kzalloc(sizeof(*dw), GFP_KERNEL);

		if (dw) {
			int dr = ti_dw_capture(dw, (const void *)dptr);

			if (dr) {
				pr_info("[type_info] module %s dwarf parse "
					"failed: %d\n", mname, dr);
				ti_dw_free(dw);
				kfree(dw);
			} else {
				mc->dw = dw;
				pr_info("[type_info] module %s dwarf: %u "
					"structs\n", mname, dw->cnt);
			}
		}
	}
#endif

	memset(&ent, 0, sizeof(ent));
	strscpy(ent.name, mname, sizeof(ent.name));
	ent.ctx = mc;
	ent.blob = blob;
	ent.mid_blob = mid_blob;
	pr_info("[type_info] module %s btf captured: %u types\n", mname,
		mc->cur.type_cnt);
	ti_mod_ent_add(&ent);
	return 0;
}

/*
 * the offsets are used on other modules, so they have to describe the module that
 * is running this code first. a field read at the wrong offset is a wild pointer
 * inside the notifier chain, which is what a 6.18 kernel made of the old guess, so
 * the chain is only joined when the layout answers for this module by name
 */
static bool ti_mod_offs_trusted(void)
{
	struct module *self = THIS_MODULE;
	char name[MODULE_NAME_LEN];
	u32 i;

	if (!ti_m_offs_ok || !self) {
		return false;
	}
	/* a field past a page cannot be inside a struct module */
	if (ti_m_offs.off_name < 8 || ti_m_offs.off_name > TI_MOD_WIN_MAX) {
		return false;
	}
	if (ti_m_offs.off_list < 8 || ti_m_offs.off_list > TI_MOD_WIN_MAX) {
		return false;
	}
	if (ti_safe_read(name, (const char *)self + ti_m_offs.off_name,
			 sizeof(name))) {
		return false;
	}
	for (i = 0; i < MODULE_NAME_LEN; i++) {
		u8 c = name[i];

		if (!c) {
			break;
		}
		if (c < TI_ASCII_MIN || c > TI_ASCII_MAX) {
			return false;
		}
	}
	if (!i || i >= MODULE_NAME_LEN) {
		return false;
	}
	return !strcmp(name, KBUILD_MODNAME);
}

static int ti_mod_notify(struct notifier_block *nb, unsigned long ev,
			 void *data)
{
	struct module *mod = data;
	char mname[MODULE_NAME_LEN];

	if (!mod || !ti_m_offs_ok) {
		return NOTIFY_DONE;
	}
	if (ev == MODULE_STATE_COMING) {
		ti_mod_capture(mod);
	} else if (ev == MODULE_STATE_GOING &&
		   !ti_read_mod_name(mod, mname, sizeof(mname))) {
		ti_mod_ent_del(mname);
	}
	return NOTIFY_DONE;
}

#ifdef TI_MOD_ANCHOR
static int ti_m_offs_field(u32 mod_id, const char *field, u32 *out)
{
	u32 bit_off;
	u32 bit_sz;

	if (ti_member_off(&ti_base_ctx, mod_id, field, &bit_off, &bit_sz)) {
		return -ENOENT;
	}
	if (bit_sz) {
		return -ENOENT;
	}
	*out = bit_off / 8;
	return 0;
}

static int ti_mod_offs_init(void)
{
	u32 mod_id;
	u32 cl_id;
	u32 bit_off;
	u32 bit_sz;
	u32 cl_off;
	u32 b_off;
	int ret;

	ret = ti_type_by_name(&ti_base_ctx, "module", BIT(BTF_KIND_STRUCT),
			      &mod_id);
	if (ret) {
		return ret;
	}

	ret = ti_m_offs_field(mod_id, "list", &ti_m_offs.off_list);
	if (ret) {
		return -ENOTSUPP;
	}
	ret = ti_m_offs_field(mod_id, "name", &ti_m_offs.off_name);
	if (ret) {
		return -ENOTSUPP;
	}
	ret = ti_m_offs_field(mod_id, "state", &ti_m_offs.off_state);
	if (ret) {
		return -ENOTSUPP;
	}
	ti_m_offs.has_state = true;

	cl_off = 0;
	if (!ti_member_off(&ti_base_ctx, mod_id, "core_layout", &bit_off,
			   &bit_sz) && !bit_sz) {
		cl_off = bit_off / 8;
		if (!ti_type_by_name(&ti_base_ctx, "module_layout",
				     BIT(BTF_KIND_STRUCT), &cl_id)) {
			if (!ti_m_offs_field(cl_id, "base", &b_off)) {
				ti_m_offs.off_core_base = cl_off + b_off;
			}
			if (!ti_m_offs_field(cl_id, "size", &b_off)) {
				ti_m_offs.off_core_size = cl_off + b_off;
			}
		}
	}

	if (ti_m_offs_field(mod_id, "btf_data", &ti_m_offs.off_btf_data) ||
	    ti_m_offs_field(mod_id, "btf_data_size",
			    &ti_m_offs.off_btf_data_size)) {
		ti_m_offs.off_btf_data = 0;
		ti_m_offs.off_btf_data_size = 0;
	}
	if (ti_m_offs_field(mod_id, "btf_base_data",
			   &ti_m_offs.off_btf_base_data) ||
	    ti_m_offs_field(mod_id, "btf_base_data_size",
			    &ti_m_offs.off_btf_base_data_size)) {
		ti_m_offs.off_btf_base_data = 0;
		ti_m_offs.off_btf_base_data_size = 0;
	}

	pr_info("[type_info] module btf offsets: list=%u name=%u state=%u "
		"core=%u/%u btf=%u/%u base=%u/%u\n", ti_m_offs.off_list,
		ti_m_offs.off_name, ti_m_offs.off_state,
		ti_m_offs.off_core_base, ti_m_offs.off_core_size,
		ti_m_offs.off_btf_data, ti_m_offs.off_btf_data_size,
		ti_m_offs.off_btf_base_data,
		ti_m_offs.off_btf_base_data_size);
	return 0;
}
#endif

int ti_init(struct ti_resolver *res)
{
	unsigned long start;
	unsigned long stop;
	u32 size;
	int ret;

	if (!res || !res->name_to_addr) {
		return -EINVAL;
	}

	mutex_lock(&ti_init_lock);
	if (ti_ready_flag) {
		ret = 0;
		goto out;
	}
	ti_res = *res;
	ti_anchor_init(ti_res_lookup);
	ti_reg_init();

	ti_mod_nb.notifier_call = ti_mod_notify;
	ti_mods_addr = ti_res_lookup("modules");

	start = ti_res_lookup("__start_BTF");
	stop = ti_res_lookup("__stop_BTF");
	if (ti_ker_addr(start) && ti_ker_addr(stop) && stop > start &&
	    stop - start <= U32_MAX) {
		size = (u32)(stop - start);
		ret = ti_ctx_init(&ti_base_ctx, (const void *)start, size);
		if (!ret) {
			strscpy(ti_base_ctx.name, "vmlinux",
				sizeof(ti_base_ctx.name));
			pr_info("[type_info] vmlinux btf ready, %u types\n",
				ti_base_ctx.cur.type_cnt);
		} else {
			pr_warn("[type_info] vmlinux btf parse failed: %d\n",
				ret);
		}
	} else {
		pr_info("[type_info] vmlinux btf unavailable\n");
	}

#ifdef TI_MOD_ANCHOR
	if (ti_mod_anchor || !ti_base_ctx.cur.type_cnt || ti_mod_offs_init()) {
		memset(&ti_m_offs, 0, sizeof(ti_m_offs));
		if (ti_bootstrap_module(&ti_m_offs)) {
			pr_warn("[type_info] module anchor bootstrap failed\n");
		}
	}
#endif
	if (ti_m_offs.off_list && ti_m_offs.off_name) {
		ti_m_offs_ok = true;
	}

	ti_nb_register = ti_res_lookup("register_module_notifier");
	ti_nb_unregister = ti_res_lookup("unregister_module_notifier");
	if (!ti_mod_offs_trusted()) {
		pr_info("[type_info] module layout untrusted, "
			"module btf disabled\n");
	} else if (ti_nb_register && ti_nb_unregister) {
		if (!ti_call_register_nb(ti_nb_register, &ti_mod_nb)) {
			ti_nb_registered = true;
		} else {
			pr_warn("[type_info] module notifier register failed\n");
		}
	} else {
		pr_info("[type_info] module notifier unavailable, "
			"module btf disabled\n");
	}
	WRITE_ONCE(ti_ready_flag, true);
	ret = 0;
out:
	mutex_unlock(&ti_init_lock);
	return ret;
}

void ti_exit(void)
{
	u32 i;

	mutex_lock(&ti_init_lock);
	if (!ti_ready_flag) {
		mutex_unlock(&ti_init_lock);
		return;
	}
	WRITE_ONCE(ti_ready_flag, false);
	if (ti_nb_registered) {
		ti_call_unregister_nb(ti_nb_unregister, &ti_mod_nb);
	}
	mutex_lock(&ti_mod_lock);
	for (i = 0; i < ti_mod_cnt; i++) {
		ti_mod_ent_free(&ti_mods[i]);
	}
	vfree(ti_mods);
	ti_mods = NULL;
	ti_mod_cnt = 0;
	ti_mod_cap = 0;
	mutex_unlock(&ti_mod_lock);
	vfree(ti_base_ctx.name_map);
	btf_close(&ti_base_ctx.cur);
	memset(&ti_base_ctx, 0, sizeof(ti_base_ctx));
	ti_reg_exit();
	ti_anchor_init(NULL);
	ti_nb_registered = false;
	ti_nb_register = 0;
	ti_nb_unregister = 0;
	ti_m_offs_ok = false;
	memset(&ti_m_offs, 0, sizeof(ti_m_offs));
	ti_mods_addr = 0;
	memset(&ti_res, 0, sizeof(ti_res));
	memset(&ti_mod_nb, 0, sizeof(ti_mod_nb));
	mutex_unlock(&ti_init_lock);
}

int ti_mod_lookup(const char *name, struct ti_ctx **out)
{
	u32 i;
	int ret = -ENOENT;

	if (!name || !out) {
		return -EINVAL;
	}
	*out = NULL;
	mutex_lock(&ti_mod_lock);
	for (i = 0; i < ti_mod_cnt; i++) {
		if (strcmp(ti_mods[i].name, name)) {
			continue;
		}
		*out = ti_mods[i].ctx;
		ret = 0;
		break;
	}
	mutex_unlock(&ti_mod_lock);
	return ret;
}

int ti_mod_enum(int (*cb)(const struct ti_module *m, void *arg), void *arg)
{
	unsigned long cur;
	u32 i = 0;
	int ret = 0;

	if (!cb || !ti_m_offs_ok || !ti_m_offs.off_list ||
	    !ti_m_offs.off_name) {
		return -ENOENT;
	}
	if (!ti_mods_addr || !ti_ker_addr(ti_mods_addr)) {
		return -ENOENT;
	}

	if (ti_safe_read(&cur, (void *)ti_mods_addr, 8)) {
		return -EIO;
	}

	while (cur != ti_mods_addr && i < TI_MOD_ENUM_MAX) {
		unsigned long base;
		char nbuf[MODULE_NAME_LEN];
		u32 csz;
		struct ti_module m;

		if (!ti_ker_addr(cur) || (cur & 7) ||
		    cur < ti_m_offs.off_list) {
			return -EIO;
		}
		base = cur - ti_m_offs.off_list;
		if (!ti_ker_addr(base) || (base & 7)) {
			return -EIO;
		}
		memset(&m, 0, sizeof(m));
		m.mod = (void *)base;
		if (ti_safe_read(nbuf, (const char *)base + ti_m_offs.off_name,
				 sizeof(nbuf))) {
			return -EIO;
		}
		nbuf[MODULE_NAME_LEN - 1] = '\0';
		m.name = nbuf;
		if (ti_m_offs.has_state) {
			if (ti_safe_read(&m.state, (void *)(base +
					   ti_m_offs.off_state), 4)) {
				return -EIO;
			}
		}
		if (ti_m_offs.off_core_base && ti_m_offs.off_core_size) {
			if (ti_safe_read(&m.core_base,
					 (void *)(base +
						  ti_m_offs.off_core_base), 8)) {
				return -EIO;
			}
			if (ti_safe_read(&csz, (void *)(base +
						   ti_m_offs.off_core_size), 4)) {
				return -EIO;
			}
			m.core_size = csz;
		}
		ret = cb(&m, arg);
		if (ret) {
			return ret;
		}
		if (ti_safe_read(&cur, (void *)cur, 8)) {
			return -EIO;
		}
		i++;
	}
	if (cur != ti_mods_addr) {
		return -EIO;
	}
	return 0;
}
