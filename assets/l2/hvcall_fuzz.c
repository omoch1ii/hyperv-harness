// SPDX-License-Identifier: GPL-2.0
/*
 * hvcall_fuzz.c - HVLab ARTEX i628: Hyper-V hypercall boundary/invalid-input probe
 * Runs in L2 guest ring-0 and issues HvCall* hypercalls with configurable
 * code / control word / input GPA / output GPA / fast registers.
 */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/gfp.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/delay.h>
#include <asm/mshyperv.h>
#include "hvlab_fuzz_ioctl.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("HVLab ARTEX i628");
MODULE_DESCRIPTION("HVLab Hyper-V hypercall boundary probe (L2 guest ring-0)");

static unsigned int code = 0x0001;
module_param(code, uint, 0644);
static unsigned int fast = 0;
module_param(fast, uint, 0644);
static unsigned long long extra = 0;
module_param(extra, ullong, 0644);
static unsigned int rep = 0;
module_param(rep, uint, 0644);
static unsigned int rep_start = 0;
module_param(rep_start, uint, 0644);
static unsigned int nested = 0;
module_param(nested, uint, 0644);
static unsigned int in_fill = 0;
module_param(in_fill, uint, 0644);
static char *in_hex = NULL;
module_param(in_hex, charp, 0644);
static unsigned int gpa_override = 0;
module_param(gpa_override, uint, 0644);
static unsigned long long in_gpa = 0;
module_param(in_gpa, ullong, 0644);
static unsigned long long out_gpa = 0;
module_param(out_gpa, ullong, 0644);
static unsigned long long fast_in1 = 0;
module_param(fast_in1, ullong, 0644);
static unsigned long long fast_in2 = 0;
module_param(fast_in2, ullong, 0644);
static unsigned int repeats = 1;
module_param(repeats, uint, 0644);
/* 4 KiB input/output page auto setup (Phase 0-1): fills an aligned input page
 * and programs valid overlay GPAs without requiring the sysfs hex route. */
static unsigned int auto_setup = 1;
module_param(auto_setup, uint, 0644);
MODULE_PARM_DESC(auto_setup, "1 = auto-fill 4 KiB input page and valid aligned GPA overlay");
static unsigned int setup_pattern = 0;
module_param(setup_pattern, uint, 0644);
static unsigned int input_page_len = 4096;
module_param(input_page_len, uint, 0644);
MODULE_PARM_DESC(input_page_len, "logical 4 KiB input page length (max 4096)");
static unsigned int trigger = 0;
static bool from_ioctl_payload;

static unsigned long long last_status = 0;
module_param(last_status, ullong, 0444);
static unsigned long long last_ctrl = 0;
module_param(last_ctrl, ullong, 0444);
static unsigned long long last_in_gpa = 0;
module_param(last_in_gpa, ullong, 0444);
static unsigned long long last_out_gpa = 0;
module_param(last_out_gpa, ullong, 0444);
static char last_out[256];
module_param_string(last_out, last_out, sizeof(last_out), 0444);
static char last_in[256];
module_param_string(last_in, last_in, sizeof(last_in), 0444);
static char last_status_name[64] = "HV_STATUS_UNSET";
module_param_string(last_status_name, last_status_name, sizeof(last_status_name), 0444);
static unsigned int reps_completed;
module_param(reps_completed, uint, 0444);
static unsigned long long last_out_hash;
module_param(last_out_hash, ullong, 0444);
static unsigned int last_out_nonzero;
module_param(last_out_nonzero, uint, 0444);

static unsigned long in_page;
static unsigned long out_page;
static DEFINE_MUTEX(probe_lock);

static noinline u64 raw_hvcall(u64 control, u64 in_addr, u64 out_addr)
{
	u64 status;

	if (!hv_hypercall_pg)
		return U64_MAX;

	asm volatile("mov %4, %%r8\n"
		     CALL_NOSPEC
		     : "=a"(status), ASM_CALL_CONSTRAINT,
		       "+c"(control), "+d"(in_addr)
		     : "r"(out_addr), THUNK_TARGET(hv_hypercall_pg)
		     : "cc", "memory", "r8", "r9", "r10", "r11");
	return status;
}

static void hex_dump(char *dst, size_t dstlen, const void *src, size_t n)
{
	const u8 *p = src;
	size_t i, pos = 0;

	for (i = 0; i < n && pos + 2 < dstlen; i++) {
		pos += scnprintf(dst + pos, dstlen - pos, "%02x", p[i]);
	}
	dst[pos < dstlen ? pos : dstlen - 1] = '\0';
}

static int parse_hex_page(const char *s)
{
	u8 *p = (u8 *)in_page;
	size_t n = strlen(s), i, j = 0;

	for (i = 0; i + 1 < n && j < PAGE_SIZE; i += 2) {
		unsigned int hi, lo;
		char c1 = s[i], c2 = s[i + 1];

		if (c1 >= '0' && c1 <= '9') hi = c1 - '0';
		else if (c1 >= 'a' && c1 <= 'f') hi = c1 - 'a' + 10;
		else if (c1 >= 'A' && c1 <= 'F') hi = c1 - 'A' + 10;
		else return -EINVAL;
		if (c2 >= '0' && c2 <= '9') lo = c2 - '0';
		else if (c2 >= 'a' && c2 <= 'f') lo = c2 - 'a' + 10;
		else if (c2 >= 'A' && c2 <= 'F') lo = c2 - 'A' + 10;
		else return -EINVAL;
		p[j++] = (u8)((hi << 4) | lo);
	}
	return 0;
}

static const char *hv_status_name(u64 st)
{
	u16 code = (u16)(st & HV_HYPERCALL_RESULT_MASK);

	switch (code) {
	case 0x0000: return "HV_STATUS_SUCCESS";
	case 0x0001: return "HV_STATUS_INVALID_HYPERCALL_CODE";
	case 0x0002: return "HV_STATUS_INVALID_HYPERCALL_INPUT";
	case 0x0003: return "HV_STATUS_INVALID_ALIGNMENT";
	case 0x0004: return "HV_STATUS_INVALID_PARAMETER";
	case 0x0005: return "HV_STATUS_ACCESS_DENIED";
	case 0x0006: return "HV_STATUS_INVALID_PARTITION_STATE";
	case 0x0007: return "HV_STATUS_OPERATION_DENIED";
	case 0x0008: return "HV_STATUS_UNKNOWN_PROPERTY";
	case 0x0009: return "HV_STATUS_PROPERTY_VALUE_OUT_OF_RANGE";
	case 0x000a: return "HV_STATUS_INSUFFICIENT_MEMORY";
	case 0x0010: return "HV_STATUS_INVALID_PARTITION_ID";
	case 0x0011: return "HV_STATUS_INVALID_VP_INDEX";
	case 0x0012: return "HV_STATUS_INVALID_PORT_ID";
	case 0x0013: return "HV_STATUS_INVALID_CONNECTION_ID";
	case 0x0014: return "HV_STATUS_INSUFFICIENT_BUFFERS";
	case 0x0015: return "HV_STATUS_NOT_ACKNOWLEDGED";
	case 0x0016: return "HV_STATUS_INVALID_VP_STATE";
	case 0x0017: return "HV_STATUS_ACKNOWLEDGED";
	case 0x0018: return "HV_STATUS_INVALID_SAVE_RESTORE_STATE";
	case 0x0019: return "HV_STATUS_INVALID_SYNIC_STATE";
	case 0x001a: return "HV_STATUS_OBJECT_IN_USE";
	case 0x001b: return "HV_STATUS_INVALID_PROXIED_INTERRUPT";
	case 0x001c: return "HV_STATUS_OPERATION_FAILED";
	case 0x001d: return "HV_STATUS_NOT_ALLOWED";
	case 0x0029: return "HV_STATUS_INVALID_CALL";
	default: return "HV_STATUS_UNKNOWN";
	}
}

static u64 hash64(const void *src, size_t n, u64 seed)
{
	const u8 *p = src;
	u64 h = seed ? seed : 1469598103934665603ULL;
	size_t i;

	for (i = 0; i < n; i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static void record_out_meta(void)
{
	const u8 *op = (const u8 *)out_page;
	unsigned int i, nz = 0;

	for (i = 0; i < 64; i++)
		if (op[i])
			nz++;
	last_out_nonzero = nz;
	last_out_hash = hash64(op, 64, 0);
	/* Keep the full 4 KiB page hashed in the log for leak detection. */
	pr_info("hvcall_fuzz: out_hash=0x%016llx nonzero64=%u full_hash=0x%016llx\n",
		last_out_hash, last_out_nonzero,
		hash64(op, PAGE_SIZE, 0));
}

static int run_probe(void)
{
	u64 ctrl, ig, og;
	unsigned int i;
	int rc = 0;

	mutex_lock(&probe_lock);

	if (!from_ioctl_payload) {
		memset((void *)in_page, in_fill & 0xff, PAGE_SIZE);
	}
	if (auto_setup && !from_ioctl_payload) {
		u32 plen = input_page_len ? min_t(u32, input_page_len, PAGE_SIZE) : PAGE_SIZE;
		u8 *p = (u8 *)in_page;
		u32 i;

		/* Deterministic valid-looking Hypercall input page overlay. */
		for (i = 0; i < plen; i++)
			p[i] = (u8)(setup_pattern + i);
		*(u64 *)p = 0; /* call code 0 placeholder unless overwritten by in_hex */
		*(u32 *)(p + 8) = 0;
		*(u32 *)(p + 12) = plen;
	}
	if (!from_ioctl_payload && in_hex && in_hex[0]) {
		rc = parse_hex_page(in_hex);
		if (rc) {
			pr_err("hvcall_fuzz: bad in_hex\n");
			mutex_unlock(&probe_lock);
			return rc;
		}
	}
	memset((void *)out_page, 0, PAGE_SIZE);

	ctrl = (u64)(code & 0xffff);
	if (fast)
		ctrl |= HV_HYPERCALL_FAST_BIT;
	ctrl |= ((u64)(rep & 0xfff)) << HV_HYPERCALL_REP_COMP_OFFSET;
	if (nested)
		ctrl |= HV_HYPERCALL_NESTED;
	ctrl |= ((u64)(rep_start & 0xfff)) << HV_HYPERCALL_REP_START_OFFSET;
	ctrl |= extra;

	if (gpa_override) {
		ig = in_gpa;
		og = out_gpa;
	} else {
		ig = (u64)virt_to_phys((void *)in_page);
		og = (u64)virt_to_phys((void *)out_page);
	}

	last_ctrl = ctrl;
	last_in_gpa = ig;
	last_out_gpa = og;
	last_status = 0;
	reps_completed = 0;

	for (i = 0; i < repeats; i++) {
		u64 st;

		if (fast)
			st = _hv_do_fast_hypercall16(ctrl, fast_in1, fast_in2);
		else
			st = raw_hvcall(ctrl, ig, og);
		last_status = st;
		if ((st & HV_HYPERCALL_RESULT_MASK) != 0)
			break;
	}
	reps_completed = (u32)((last_status >> HV_HYPERCALL_REP_COMP_OFFSET) & 0xfff);
	if (!reps_completed && (last_status & HV_HYPERCALL_RESULT_MASK) == 0)
		reps_completed = repeats;
	strscpy(last_status_name, hv_status_name(last_status), sizeof(last_status_name));
	hex_dump(last_in, sizeof(last_in), (void *)in_page, 64);
	hex_dump(last_out, sizeof(last_out), (void *)out_page, 64);
	if (fast) {
		/* Fast hypercalls never write the output page. */
		last_out_hash = 0;
		last_out_nonzero = 0;
	} else {
		record_out_meta();
	}

	if (fast)
		pr_info("hvcall_fuzz: CALL code=0x%04x fast=1 ctrl=0x%016llx in1=0x%016llx in2=0x%016llx n=%u status=0x%llx\n",
			code & 0xffff, last_ctrl, fast_in1, fast_in2, repeats, last_status);
	else
		pr_info("hvcall_fuzz: CALL code=0x%04x fast=0 ctrl=0x%016llx in_gpa=0x%llx out_gpa=0x%llx n=%u status=0x%llx out0=%s\n",
			code & 0xffff, last_ctrl, ig, og, repeats, last_status, last_out);

	mutex_unlock(&probe_lock);
	return 0;
}

static int trigger_set(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	int r = kstrtouint(val, 0, &v);

	if (r)
		return r;
	trigger = v;
	return run_probe();
}

static int hvlab_fuzz_exec(struct hvlab_fuzz_cmd *cmd, u8 *in, u8 *out)
{
	u32 n = min_t(u32, cmd->payload_len, PAGE_SIZE);

	if (cmd->hdr_words >= 4) {
		code = cmd->hdr[0] & 0xffff;
		fast = cmd->hdr[1] & 1;
		fast_in1 = ((u64)cmd->hdr[3] << 32) | cmd->hdr[2];
		if (cmd->hdr_words >= 6)
			fast_in2 = ((u64)cmd->hdr[5] << 32) | cmd->hdr[4];
	}
	if (n > 0) {
		memcpy((void *)in_page, in, n);
		/* Direct ioctl payload overrides auto_setup fill for this call. */
		memset((void *)(in_page + n), 0, PAGE_SIZE - n);
	} else if (auto_setup) {
		memset((void *)in_page, setup_pattern & 0xff, PAGE_SIZE);
	}
	if (cmd->flags & HVLAB_F_AUTO_GPADL) {
		gpa_override = 0;
		in_gpa = 0;
		out_gpa = 0;
	}
	if (n > 0) {
		/* run_probe()'s auto_setup/in_hex must not overwrite the ioctl page. */
		u32 saved_auto = auto_setup;
		bool saved_flag = from_ioctl_payload;
		auto_setup = 0;
		from_ioctl_payload = true;
		run_probe();
		auto_setup = saved_auto;
		from_ioctl_payload = saved_flag;
		goto fill_out;
	}
	if (cmd->flags & HVLAB_F_AUTO_GPADL) {
		gpa_override = 0;
		in_gpa = 0;
		out_gpa = 0;
	}
	if (cmd->hdr_words >= 4) {
		code = cmd->hdr[0] & 0xffff;
		fast = cmd->hdr[1] & 1;
		fast_in1 = ((u64)cmd->hdr[3] << 32) | cmd->hdr[2];
		if (cmd->hdr_words >= 6)
			fast_in2 = ((u64)cmd->hdr[5] << 32) | cmd->hdr[4];
	}
	run_probe();
fill_out:
	/* Structured output: 64B raw out page, then status/reps/hash words. */
	memset(out, 0, 80);
	memcpy(out, (void *)out_page, min_t(u32, 64, cmd->out_len ? cmd->out_len : 64));
	if (cmd->out_len >= 72) {
		u64 st = last_status;
		memcpy(out + 64, &st, sizeof(st));
	}
	if (cmd->out_len >= 76) {
		u32 rp = reps_completed;
		memcpy(out + 72, &rp, sizeof(rp));
	}
	if (cmd->out_len >= 84) {
		u64 h = last_out_hash;
		memcpy(out + 76, &h, sizeof(h));
	}
	cmd->out_len = min_t(u32, cmd->out_len ? cmd->out_len : 84, 84);
	return last_status & HV_HYPERCALL_RESULT_MASK ? -EIO : 0;
}

static int hvlab_fuzz_race(struct hvlab_fuzz_cmd *cmd, u8 *in, u8 *out)
{
	/* Hypercall page is per-vCPU state but repeat-call resend is the
	 * closest user-triggerable double-fetch primitive here. */
	unsigned int n = cmd->threads ? min_t(u32, cmd->threads, 8) : 2;
	unsigned int i;

	for (i = 0; i < n; i++)
		run_probe();
	cmd->out_len = 0;
	(void)out;
	(void)in;
	return 0;
}

#include "hvlab_fuzz_dev.h"

static const struct kernel_param_ops trigger_ops = {
	.set = trigger_set,
	.get = param_get_uint,
};
module_param_cb(trigger, &trigger_ops, &trigger, 0644);

static int __init hvcall_fuzz_init(void)
{
	in_page = __get_free_page(GFP_KERNEL | __GFP_ZERO);
	out_page = __get_free_page(GFP_KERNEL | __GFP_ZERO);
	if (!in_page || !out_page) {
		if (in_page)
			free_page(in_page);
		if (out_page)
			free_page(out_page);
		return -ENOMEM;
	}
	last_out[0] = '\0';
	last_in[0] = '\0';
	{
		int dev_ret = hvlab_fuzz_dev_init();
		if (dev_ret)
			pr_warn("hvcall_fuzz: /dev/hvlab_fuzz registration failed (%d)\n", dev_ret);
	}
	pr_info("hvcall_fuzz: loaded hv_hypercall_pg=%px in_page_phys=0x%llx out_page_phys=0x%llx\n",
		hv_hypercall_pg, (u64)virt_to_phys((void *)in_page),
		(u64)virt_to_phys((void *)out_page));
	return 0;
}

static void __exit hvcall_fuzz_exit(void)
{
	hvlab_fuzz_dev_exit();
	if (in_page)
		free_page(in_page);
	if (out_page)
		free_page(out_page);
	pr_info("hvcall_fuzz: unloaded\n");
}

module_init(hvcall_fuzz_init);
module_exit(hvcall_fuzz_exit);
