// SPDX-License-Identifier: GPL-2.0
/*
 * vmbus_core_fuzz.c - Hyper-V VMBus core GPADL/ring/lifecycle probe
 * (HVLab-L2, kernel 6.8.0-139-generic).
 *
 * Binds as a VMBus client driver to the synthetic video device (same
 * channel synthvid_fuzz uses; hyperv_drm must be unbound first) and
 * exposes VMBus-core operations through module parameters:
 * open/close/reset, GPADL create/teardown/restore (including teardown
 * of nonexistent handles), send/recv with controlled lengths and ring
 * index values. Re-run at runtime through the "trigger" parameter.
 *
 * UNSIGNED, isolated lab only; SecureBoot + lockdown rejects it.
 * Build (WSL, headers copied from L2):
 *   make -C /tmp/hvheaders/linux-headers-6.8.0-139-generic \
 *        M=$PWD/assets/l2 modules   (see docs/plugin-surfaces.md)
 */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/printk.h>
#include <linux/hyperv.h>
#include <asm/unaligned.h>
#include <linux/kthread.h>
#include <linux/sched.h>
#include <linux/delay.h>
#include <linux/cpumask.h>
#include "hvlab_fuzz_ioctl.h"

#define DRV_NAME "vmbus_core_fuzz"
#define RING_BUFSIZE (256 * 1024)
#define MAX_PKT 0x4000
#define MAX_GPADL_ALLOC (64U * 1024 * 1024)

/* ---- per-case parameters (match schemas/vmbus_core.yaml) -------------- */
static char *op = "open";
module_param(op, charp, 0644);
MODULE_PARM_DESC(op, "open|close|reset|rescind|relid|send|recv|gpadl_create|gpadl_teardown|gpadl_restore");
static unsigned int gpadl_id;
module_param(gpadl_id, uint, 0644);
static unsigned int gpadl_len;
module_param(gpadl_len, uint, 0644);
static unsigned int read_index;
module_param(read_index, uint, 0644);
static unsigned int write_index;
module_param(write_index, uint, 0644);
static unsigned int msg_len;
module_param(msg_len, uint, 0644);
static unsigned int ring_size;
module_param(ring_size, uint, 0644);
static unsigned int threads = 1;
module_param(threads, uint, 0644);
static unsigned int race_mode = HVLAB_RACE_DOUBLE_FETCH;
module_param(race_mode, uint, 0644);
static unsigned int race_offset = 0;
module_param(race_offset, uint, 0644);
static unsigned int race_len = 4;
module_param(race_len, uint, 0644);
static unsigned int race_iters = 1000;
module_param(race_iters, uint, 0644);

/* ---- status (read-only) ------------------------------------------------ */
static unsigned int opened;
module_param(opened, uint, 0444);
static int last_ret;
module_param(last_ret, int, 0444);
static char last_op[32] = "none";
module_param_string(last_op, last_op, sizeof(last_op), 0444);
static unsigned int gpadl_handle;
module_param(gpadl_handle, uint, 0444);
static unsigned int sent_count;
module_param(sent_count, uint, 0444);
static unsigned int recv_count;
module_param(recv_count, uint, 0444);
static unsigned int recv_len;
module_param(recv_len, uint, 0444);
static unsigned int reply_msg_type;
module_param(reply_msg_type, uint, 0444);
static unsigned int reply_status;
module_param(reply_status, uint, 0444);
static char reply_head_hex[129] = "";
module_param_string(reply_head_hex, reply_head_hex, sizeof(reply_head_hex), 0444);
static unsigned int race_iterations_done;
module_param(race_iterations_done, uint, 0444);

struct vc_dev {
	struct hv_device *hdev;
	bool opened;
	u8 *tx;
	u8 *rx;
	struct vmbus_gpadl gpadl;
	void *gpadl_buf;
	u32 gpadl_buf_len;
	atomic64_t reqid;
	struct completion rx_done;
};

static struct vc_dev *vc_cur;
static DEFINE_MUTEX(vc_lock);

static void vc_capture_reply(const u8 *buf, u32 bytes)
{
	u32 n = min_t(u32, bytes, 64);
	u32 i, pos = 0;

	recv_len = bytes;
	if (bytes >= 4)
		reply_msg_type = get_unaligned_le32(buf);
	else
		reply_msg_type = 0;
	if (bytes >= 16)
		reply_status = get_unaligned_le32(buf + 12);
	else if (bytes >= 8)
		reply_status = get_unaligned_le32(buf + 4);
	else
		reply_status = 0;
	reply_head_hex[0] = '\0';
	for (i = 0; i < n && pos + 2 < sizeof(reply_head_hex); i++)
		pos += scnprintf(reply_head_hex + pos, sizeof(reply_head_hex) - pos,
				 "%02x", buf[i]);
}

static void vc_onchannel(void *ctx)
{
	struct vc_dev *d = ctx;
	u32 bytes;
	u64 reqid;
	int ret;

	if (!d->opened)
		return;
	do {
		bytes = 0;
		reqid = 0;
		ret = vmbus_recvpacket(d->hdev->channel, d->rx, MAX_PKT,
				       &bytes, &reqid);
		if (bytes > 0) {
			recv_count++;
			vc_capture_reply(d->rx, bytes);
			complete(&d->rx_done);
		}
	} while (bytes > 0 && ret == 0);
}

static int vc_open_locked(struct vc_dev *d)
{
	u32 ring = ring_size ? ring_size : RING_BUFSIZE;
	int ret;

	if (d->opened)
		return 0;
	/* vmbus_open wants page-multiple ring sizes; pass the raw value
	 * so boundary sizes reach the host offer path, but clamp the
	 * guest allocation request to something survivable. */
	if (ring > 16U * 1024 * 1024)
		ring = 16U * 1024 * 1024;
	ret = vmbus_open(d->hdev->channel, ring, ring, NULL, 0,
			 vc_onchannel, d);
	if (!ret) {
		d->opened = true;
		opened = 1;
	}
	return ret;
}

static void vc_teardown_stored_gpadl(struct vc_dev *d)
{
	if (d->gpadl_buf) {
		if (d->opened)
			vmbus_teardown_gpadl(d->hdev->channel, &d->gpadl);
		kfree(d->gpadl_buf);
		d->gpadl_buf = NULL;
		d->gpadl_buf_len = 0;
		gpadl_handle = 0;
	}
}

static void vc_close_locked(struct vc_dev *d)
{
	if (!d->opened)
		return;
	vc_teardown_stored_gpadl(d);
	vmbus_close(d->hdev->channel);
	d->opened = false;
	opened = 0;
}

/*
 * Phase 0-1: wire read_index / write_index / ring_size into the real
 * outbound hv_ring_buffer header with a restore guard. The sysfs values were
 * previously log-only dead parameters; now non-zero values transiently corrupt
 * the ring header (wrap-around / out-of-bounds / inconsistent length tests)
 * for one send and the original header is restored unconditionally.
 */
struct vc_ring_hdr_snapshot {
	u32 write_index;
	u32 read_index;
	u32 interrupt_mask;
	u32 pending_send_sz;
	u32 feature_bits;
	bool valid;
};

static bool vc_ring_snapshot(struct vc_dev *d, struct vc_ring_hdr_snapshot *snap)
{
	struct hv_ring_buffer *rb;

	memset(snap, 0, sizeof(*snap));
	if (!d || !d->hdev || !d->hdev->channel)
		return false;
	rb = d->hdev->channel->outbound.ring_buffer;
	if (!rb)
		return false;
	snap->write_index = READ_ONCE(rb->write_index);
	snap->read_index = READ_ONCE(rb->read_index);
	snap->interrupt_mask = READ_ONCE(rb->interrupt_mask);
	snap->pending_send_sz = READ_ONCE(rb->pending_send_sz);
	snap->feature_bits = READ_ONCE(rb->feature_bits.value);
	snap->valid = true;
	return true;
}

static void vc_ring_restore(struct vc_dev *d, struct vc_ring_hdr_snapshot *snap)
{
	struct hv_ring_buffer *rb;

	if (!snap->valid || !d || !d->hdev || !d->hdev->channel)
		return;
	rb = d->hdev->channel->outbound.ring_buffer;
	if (!rb)
		return;
	/* Restore unconditionally even if the test send returned an error. */
	WRITE_ONCE(rb->write_index, snap->write_index);
	WRITE_ONCE(rb->read_index, snap->read_index);
	WRITE_ONCE(rb->interrupt_mask, snap->interrupt_mask);
	WRITE_ONCE(rb->pending_send_sz, snap->pending_send_sz);
	WRITE_ONCE(rb->feature_bits.value, snap->feature_bits);
}

static unsigned int vc_ring_guarded_send(struct vc_dev *d, u32 total, int *ret)
{
	struct vc_ring_hdr_snapshot snap;
	bool mutated = false;

	if (!vc_ring_snapshot(d, &snap)) {
		*ret = vmbus_sendpacket(d->hdev->channel, d->tx, total,
					atomic64_inc_return(&d->reqid),
					VM_PKT_DATA_INBAND, 0);
		return 1;
	}
	if (read_index || write_index || ring_size) {
		struct hv_ring_buffer *rb = d->hdev->channel->outbound.ring_buffer;
		u32 data_size = d->hdev->channel->outbound.ring_datasize;

		mutated = true;
		if (!data_size)
			data_size = RING_BUFSIZE;
		if (ring_size) {
			/* ring_size is a transient boundary/wrap size for this send. */
			data_size = ring_size;
			WRITE_ONCE(rb->write_index,
				   write_index ? (write_index % ring_size) : ring_size);
		} else if (write_index) {
			WRITE_ONCE(rb->write_index, write_index);
		}
		if (read_index)
			WRITE_ONCE(rb->read_index, read_index);
		/* Consistent ring indices are byte offsets inside ring_data_size;
		 * the raw values intentionally reach boundary/wrap states here. */
		if (write_index >= data_size || read_index >= data_size)
			pr_info(DRV_NAME ": ring boundary test read=%u write=%u dsize=%u\n",
				read_index, write_index, data_size);
	}
	*ret = vmbus_sendpacket(d->hdev->channel, d->tx, total,
				atomic64_inc_return(&d->reqid),
				VM_PKT_DATA_INBAND, 0);
	if (mutated) {
		vc_ring_restore(d, &snap);
		pr_info(DRV_NAME ": ring header restored after boundary send ret=%d\n", *ret);
	}
	return 1;
}

/* GPA-direct send of a buffer referenced by an existing GPADL page. */
struct vc_mpb_one {
	struct vmbus_packet_mpb_array a;
	u64 pfn;
} __packed;

static int vc_send_pagebuffer(struct vc_dev *d, u64 pfn, u32 off, u32 len,
			      u32 txlen, u64 reqid)
{
	struct vc_mpb_one m;

	memset(&m, 0, sizeof(m));
	m.a.type = cpu_to_le16(VM_PKT_DATA_USING_GPA_DIRECT);
	m.a.dataoffset8 = 8;
	m.a.range.len = len;
	m.a.range.offset = off;
	m.a.range.pfn_array[0] = pfn;
	return vmbus_sendpacket_mpb_desc(d->hdev->channel, &m.a,
					 sizeof(m), d->tx, txlen, reqid);
}

static int vc_do_op_locked(struct vc_dev *d)
{
	const char *o = op ? op : "";
	int ret = -EINVAL;

	strscpy(last_op, o, sizeof(last_op));

	if (!strcmp(o, "open")) {
		ret = vc_open_locked(d);
	} else if (!strcmp(o, "close")) {
		vc_close_locked(d);
		ret = 0;
	} else if (!strcmp(o, "reset")) {
		vc_close_locked(d);
		ret = vc_open_locked(d);
	} else if (!strcmp(o, "rescind") || !strcmp(o, "relid")) {
		/* Rescind/relid are host-initiated; the guest cannot send
		 * them. Record the reference (gpadl_id carries the relid)
		 * and report unsupported instead of faking success. */
		pr_info(DRV_NAME ": %s relid_ref=%u unsupported guest-side\n",
			o, gpadl_id);
		ret = -ENOSYS;
	} else if (!strcmp(o, "send")) {
		u32 total = msg_len;
		unsigned int total_sent = 0;

		if (!d->opened)
			return -ENODEV;
		if (total > MAX_PKT)
			total = MAX_PKT;
		memset(d->tx, 0, MAX_PKT);
		/* pipe header: type=1 (data), size=total-8 */
		*(__le32 *)d->tx = cpu_to_le32(1);
		if (total >= 8)
			*(__le32 *)(d->tx + 4) = cpu_to_le32(total - 8);
		pr_info(DRV_NAME ": send msg_len=%u wire=%u read_index=%u write_index=%u ring_size=%u\n",
			msg_len, total, read_index, write_index, ring_size);
		total_sent = vc_ring_guarded_send(d, total, &ret);
		if (total_sent)
			sent_count++;
	} else if (!strcmp(o, "recv")) {
		u32 bytes = 0;
		u64 reqid = 0;

		if (!d->opened)
			return -ENODEV;
		ret = vmbus_recvpacket(d->hdev->channel, d->rx, MAX_PKT,
				       &bytes, &reqid);
		if (bytes > 0) {
			recv_count++;
			vc_capture_reply(d->rx, bytes);
			complete(&d->rx_done);
		}
		pr_info(DRV_NAME ": recv ret=%d bytes=%u msg_len=%u\n",
			ret, bytes, msg_len);
		if (!ret)
			ret = (int)bytes;
	} else if (!strcmp(o, "gpadl_create")) {
		u32 len = gpadl_len;

		if (!d->opened)
			return -ENODEV;
		vc_teardown_stored_gpadl(d);
		if (len > MAX_GPADL_ALLOC)
			return -EINVAL;
		d->gpadl_buf = kzalloc(max_t(u32, len, 1), GFP_KERNEL);
		if (!d->gpadl_buf)
			return -ENOMEM;
		d->gpadl_buf_len = len;
		memset(&d->gpadl, 0, sizeof(d->gpadl));
		ret = vmbus_establish_gpadl(d->hdev->channel, d->gpadl_buf,
					    len, &d->gpadl);
		if (ret) {
			kfree(d->gpadl_buf);
			d->gpadl_buf = NULL;
			d->gpadl_buf_len = 0;
		} else {
			gpadl_handle = d->gpadl.gpadl_handle;
		}
		pr_info(DRV_NAME ": gpadl_create len=%u ret=%d handle=%u\n",
			len, ret, gpadl_handle);
	} else if (!strcmp(o, "gpadl_teardown")) {
		if (!d->opened)
			return -ENODEV;
		if (d->gpadl_buf &&
		    (gpadl_id == 0 || gpadl_id == d->gpadl.gpadl_handle)) {
			ret = vmbus_teardown_gpadl(d->hdev->channel, &d->gpadl);
			kfree(d->gpadl_buf);
			d->gpadl_buf = NULL;
			d->gpadl_buf_len = 0;
			gpadl_handle = 0;
		} else {
			/* Nonexistent GPADL reference: ask the host to tear
			 * down a handle it never issued on this channel. */
			struct vmbus_gpadl bogus = {
				.gpadl_handle = gpadl_id,
				.size = gpadl_len,
				.buffer = NULL,
			};

			ret = vmbus_teardown_gpadl(d->hdev->channel, &bogus);
		}
		pr_info(DRV_NAME ": gpadl_teardown id=%u ret=%d\n",
			gpadl_id, ret);
	} else if (!strcmp(o, "gpadl_restore")) {
		/* Phase 0-1: exercise the EXISTING GPADL handle instead of
		 * silently establishing a fresh one. This drives double-free /
		 * re-assignment / use-while-in-use host paths:
		 *   gpadl_len & 1 -> second teardown of the same handle
		 *   gpadl_id != 0 -> re-assign the handle before teardown
		 * The buffer is deliberately kept allocated so a following
		 * send can reference a torn-down GPADL. */
		u32 saved_handle;

		if (!d->opened)
			return -ENODEV;
		if (!d->gpadl_buf) {
			pr_info(DRV_NAME ": gpadl_restore no existing gpadl ref_id=%u\n",
				gpadl_id);
			ret = -ENOENT;
			last_ret = ret;
			return ret;
		}
		saved_handle = d->gpadl.gpadl_handle;
		if (gpadl_id)
			d->gpadl.gpadl_handle = gpadl_id;
		pr_info(DRV_NAME ": gpadl_restore existing handle=%u reassigned=%u len=%u double=%u\n",
			saved_handle, d->gpadl.gpadl_handle, gpadl_len,
			gpadl_len & 1);
		ret = vmbus_teardown_gpadl(d->hdev->channel, &d->gpadl);
		if (gpadl_len & 1) {
			/* Re-arm the same handle and tear it down a second time to
			 * exercise host double-free of an existing GPADL handle. */
			d->gpadl.gpadl_handle = gpadl_id ? gpadl_id : saved_handle;
			ret = vmbus_teardown_gpadl(d->hdev->channel, &d->gpadl);
		}
		/* vmbus_teardown_gpadl releases the kernel's reference; free our
		 * buffer and detach the pointer so a later teardown/remove cannot
		 * kfree it twice or leak it. */
		kfree(d->gpadl_buf);
		d->gpadl_buf = NULL;
		d->gpadl_buf_len = 0;
		gpadl_handle = 0;
	} else {
		pr_warn(DRV_NAME ": unknown op %s\n", o);
		ret = -EINVAL;
	}

	last_ret = ret;
	return ret;
}

static int trigger_set(const char *val, const struct kernel_param *kp)
{
	unsigned int v, i, n;
	struct vc_dev *d;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (!v)
		return 0;

	mutex_lock(&vc_lock);
	d = vc_cur;
	if (!d) {
		mutex_unlock(&vc_lock);
		return -ENODEV;
	}
	n = threads ? min(threads, 32U) : 1;
	ret = 0;
	for (i = 0; i < n; i++) {
		ret = vc_do_op_locked(d);
		if (ret)
			break;
	}
	mutex_unlock(&vc_lock);
	/* Positive control and normal cases need rc 0 on success; a
	 * negative ret propagates as the sysfs write error. recv returns
	 * a byte count, which is not an error. */
	return ret < 0 ? ret : 0;
}

static atomic_t race_iterations_done_dummy = ATOMIC_INIT(0);

/*
 * Phase 0-2: true multi-vCPU race primitives.
 * Workers are kthreads bound to distinct vCPUs and released together through
 * an atomic_t spin barrier. The execution phase is NOT serialized by vc_lock;
 * vc_lock only protects initialization and teardown.
 */
struct vc_race_ctx {
	struct vc_dev *d;
	u32 mode;
	u32 offset;
	u32 len;
	u32 iters;
	u32 nthreads;
	int slot;
	atomic_t *barrier;
	int ret;
};

static void vc_flip_field(void *base, u32 offset, u32 len, bool edge)
{
	u8 *p = (u8 *)base + offset;

	switch (len) {
	case 2: {
		u16 v = edge ? 0xffffU : 16U;
		WRITE_ONCE(*(u16 *)p, v);
		break;
	}
	case 8: {
		u64 v = edge ? 0xffffffffffffffffULL : 16ULL;
		WRITE_ONCE(*(u64 *)p, v);
		break;
	}
	case 4:
	default: {
		u32 v = edge ? 0xffffffffU : 16U;
		WRITE_ONCE(*(u32 *)p, v);
		break;
	}
	}
}

static int vc_race_worker(void *arg)
{
	struct vc_race_ctx *c = arg;
	struct vc_dev *d = c->d;
	u32 i;

	atomic_inc(c->barrier);
	while (atomic_read(c->barrier) < (int)c->nthreads &&
	       !kthread_should_stop())
		cpu_relax();

	if (c->mode == HVLAB_RACE_DOUBLE_FETCH) {
		if (c->slot == 0) {
			/* Thread A: fast flip normal <-> out-of-bounds value. */
			void *base = d->gpadl_buf ? (void *)d->gpadl_buf
						  : (void *)(d->tx + 8);
			u32 maxlen = d->gpadl_buf ? d->gpadl_buf_len : (MAX_PKT - 8);

			if (c->offset > maxlen || c->len > maxlen - c->offset) {
				c->ret = -ERANGE;
				atomic_inc(&race_iterations_done_dummy);
				return 0;
			}
			for (i = 0; i < c->iters; i++) {
				vc_flip_field(base, c->offset, c->len, (i & 1) != 0);
				if ((i & 63) == 0)
					cpu_relax();
			}
		} else {
			/* Thread B..: concurrent GPADL-referencing send while A flips
			 * a length/offset field inside the shared GPADL page. */
			u32 total = msg_len ? min_t(u32, msg_len, MAX_PKT)
					    : min_t(u32, 64, MAX_PKT);

			for (i = 0; i < c->iters && !kthread_should_stop(); i++) {
				int ret;

				if (d->gpadl_buf && d->gpadl_buf_len) {
					u32 poff = (c->offset &
						    ~(u32)(PAGE_SIZE - 1));
					u32 plen;
					u64 pfn;

					if (c->offset >= d->gpadl_buf_len ||
					    poff >= d->gpadl_buf_len) {
						c->ret = -ERANGE;
						return 0;
					}
					plen = min_t(u32, d->gpadl_buf_len - poff,
						     PAGE_SIZE);
					pfn = virt_to_phys((void *)d->gpadl_buf +
							   poff) >> PAGE_SHIFT;

					ret = vc_send_pagebuffer(d, pfn,
						c->offset & (PAGE_SIZE - 1),
						plen, min_t(u32, total, 64),
						atomic64_inc_return(&d->reqid));
				} else {
					ret = vmbus_sendpacket(d->hdev->channel,
							       d->tx, total,
							       atomic64_inc_return(&d->reqid),
							       VM_PKT_DATA_INBAND, 0);
				}
				if (!ret)
					sent_count++;
				cpu_relax();
			}
		}
	} else if (c->mode == HVLAB_RACE_GPADL_TEARDOWN ||
		   c->mode == HVLAB_RACE_CHANNEL_LIFECYCLE) {
		if (c->slot == 0) {
			/* Thread A: send GPADL-referencing page-buffer packets. */
			u32 total = msg_len ? min_t(u32, msg_len, MAX_PKT) : 64;

			for (i = 0; i < c->iters && !kthread_should_stop(); i++) {
				if (d->gpadl_buf && d->gpadl_buf_len) {
					(void)vc_send_pagebuffer(d,
						virt_to_phys((void *)d->gpadl_buf) >> PAGE_SHIFT,
						0, min_t(u32, d->gpadl_buf_len, PAGE_SIZE),
						min_t(u32, total, 64),
						atomic64_inc_return(&d->reqid));
				} else {
					(void)vmbus_sendpacket(d->hdev->channel,
							       d->tx, total,
							       atomic64_inc_return(&d->reqid),
							       VM_PKT_DATA_INBAND, 0);
				}
				cpu_relax();
			}
		} else {
			/* Thread B: teardown live GPADL; lifecycle mode only one
			 * worker closes/reopens the channel. */
			for (i = 0; i < c->iters && !kthread_should_stop(); i++) {
				if (d->gpadl_buf) {
					(void)vmbus_teardown_gpadl(d->hdev->channel,
								   &d->gpadl);
				}
				if (c->mode == HVLAB_RACE_CHANNEL_LIFECYCLE &&
				    c->slot == 1) {
					vmbus_close(d->hdev->channel);
					vmbus_open(d->hdev->channel,
						   RING_BUFSIZE, RING_BUFSIZE,
						   NULL, 0, vc_onchannel, d);
				}
				cpu_relax();
			}
		}
	} else {
		c->ret = -EINVAL;
	}
	atomic_inc(&race_iterations_done_dummy);
	return 0;
}

static int vc_run_race(struct vc_dev *d, u32 mode, u32 nthreads, u32 offset,
		       u32 len, u32 iters)
{
	struct task_struct *tasks[8];
	struct vc_race_ctx ctx[8];
	atomic_t barrier;
	u32 i, n;

	u32 cpus = num_online_cpus();
	u32 created = 0;
	int first_ret = 0;

	if (!d || !d->opened)
		return -ENODEV;
	if (cpus < 2)
		return -EOPNOTSUPP;
	n = nthreads ? min_t(u32, max_t(u32, nthreads, 2), 8) : 2;
	/* Each worker must occupy a distinct vCPU. */
	n = min_t(u32, n, min_t(u32, cpus, 8));
	if (n < 2)
		return -EOPNOTSUPP;
	len = len ? len : 4;
	if (len != 2 && len != 4 && len != 8)
		return -EINVAL;
	iters = iters ? min_t(u32, iters, 1000000) : 1000;
	atomic_set(&barrier, 0);
	atomic_set(&race_iterations_done_dummy, 0);
	for (i = 0; i < n; i++) {
		ctx[i].d = d;
		ctx[i].mode = mode;
		ctx[i].offset = offset;
		ctx[i].len = len;
		ctx[i].iters = iters;
		ctx[i].nthreads = n;
		ctx[i].slot = (int)i;
		ctx[i].barrier = &barrier;
		ctx[i].ret = 0;
		tasks[i] = kthread_create(vc_race_worker, &ctx[i], "hvlab_race_%u", i);
		if (IS_ERR(tasks[i])) {
			pr_warn(DRV_NAME ": kthread_create failed for race worker %u\n", i);
			tasks[i] = NULL;
			continue;
		}
		created++;
	}
	if (created < 2) {
		for (i = 0; i < n; i++)
			if (tasks[i]) {
				kthread_bind(tasks[i], i % cpus);
				wake_up_process(tasks[i]);
			}
		for (i = 0; i < n; i++)
			if (tasks[i])
				kthread_stop(tasks[i]);
		return created ? -EIO : -ENOMEM;
	}
	/* Only the successfully created workers wait at the barrier. */
	for (i = 0; i < n; i++) {
		ctx[i].nthreads = created;
		if (tasks[i]) {
			kthread_bind(tasks[i], i % cpus);
			wake_up_process(tasks[i]);
		}
	}
	for (i = 0; i < n; i++) {
		if (tasks[i]) {
			kthread_stop(tasks[i]);
			if (ctx[i].ret && !first_ret)
				first_ret = ctx[i].ret;
		}
	}
	race_iterations_done = iters;
	pr_info(DRV_NAME ": race done mode=%u threads=%u created=%u iters=%u offset=%u len=%u ret=%d\n",
		mode, n, created, iters, offset, len, first_ret);
	return first_ret;
}

static int hvlab_fuzz_exec(struct hvlab_fuzz_cmd *cmd, u8 *in, u8 *out)
{
	struct vc_dev *d;
	u32 n = min_t(u32, cmd->payload_len, MAX_PKT);
	int ret = 0;

	mutex_lock(&vc_lock);
	d = vc_cur;
	if (!d || !d->opened) {
		mutex_unlock(&vc_lock);
		return -ENODEV;
	}
	if (cmd->op == 1 && n > 0) {
		/* Raw VMBus packet path: up to MAX_PKT (16 KiB) via mmap,
		 * bypassing the 1024-byte charp sysfs cap. */
		memset(d->tx, 0, MAX_PKT);
		memcpy(d->tx, in, n);
		reinit_completion(&d->rx_done);
		ret = vmbus_sendpacket(d->hdev->channel, d->tx, n,
				       atomic64_inc_return(&d->reqid),
				       VM_PKT_DATA_INBAND, cmd->flags & 0xff);
		if (!ret)
			sent_count++;
		if (!ret && (cmd->flags & HVLAB_F_RECEIVE)) {
			if (!wait_for_completion_timeout(&d->rx_done,
					msecs_to_jiffies(cmd->timeout_ms ? cmd->timeout_ms : 1000)))
				ret = -ETIMEDOUT;
		}
		last_ret = ret;
	} else if (cmd->op == 2 && n > 0) {
		/* Shared GPADL buffer write (write_shared_mem). Optional hdr[0]
		 * carries the byte offset into the GPADL buffer. */
		u32 off = cmd->hdr_words >= 1 ? cmd->hdr[0] : 0;

		if (!d->gpadl_buf || off > d->gpadl_buf_len ||
		    n > d->gpadl_buf_len - off)
			ret = -ENOSPC;
		else
			memcpy(d->gpadl_buf + off, in, n);
		last_ret = ret;
	} else {
		if (cmd->hdr_words >= 1 && cmd->hdr[0]) {
			/* Numeric op alias: 1=open,2=close,3=send,4=recv,
			 * 5=gpadl_create,6=gpadl_teardown,7=gpadl_restore */
			static const char *const names[] = {
				"", "open", "close", "send", "recv",
				"gpadl_create", "gpadl_teardown", "gpadl_restore"
			};
			u32 idx = cmd->hdr[0];
			if (idx < ARRAY_SIZE(names))
				op = (char *)names[idx];
			if (cmd->hdr_words >= 2)
				gpadl_id = cmd->hdr[1];
			if (cmd->hdr_words >= 3)
				gpadl_len = cmd->hdr[2];
			if (cmd->hdr_words >= 4)
				msg_len = cmd->hdr[3];
			if (cmd->hdr_words >= 5)
				read_index = cmd->hdr[4];
			if (cmd->hdr_words >= 6)
				write_index = cmd->hdr[5];
			if (cmd->hdr_words >= 7)
				ring_size = cmd->hdr[6];
		}
		ret = vc_do_op_locked(d);
	}
	{
		u32 rl = recv_len;
		u32 mt = reply_msg_type;
		u32 rs = reply_status;
		if (cmd->out_len >= 64 && rl > 0)
			memcpy(out, d->rx, min_t(u32, min_t(u32, rl, 64), cmd->out_len));
		if (cmd->out_len >= 76) {
			memcpy(out + 64, &rl, sizeof(rl));
			memcpy(out + 68, &mt, sizeof(mt));
			memcpy(out + 72, &rs, sizeof(rs));
		}
	}
	cmd->out_len = min_t(u32, cmd->out_len, 76);
	mutex_unlock(&vc_lock);
	return ret < 0 ? ret : 0;
}

static int hvlab_fuzz_race(struct hvlab_fuzz_cmd *cmd, u8 *in, u8 *out)
{
	struct vc_dev *d;
	u32 mode = cmd->race_mode ? cmd->race_mode : race_mode;
	u32 nthreads = cmd->threads ? cmd->threads : 2;
	u32 offset = cmd->race_offset ? cmd->race_offset : race_offset;
	u32 len = cmd->race_len ? cmd->race_len : race_len;
	u32 iters = cmd->race_iters ? cmd->race_iters : race_iters;
	int ret;

	/* vc_lock only protects pointer/initialization state; the race phase
	 * itself runs unlocked with kthreads on separate vCPUs. */
	if (!try_module_get(THIS_MODULE))
		return -ENODEV;
	mutex_lock(&vc_lock);
	d = vc_cur;
	if (!d || !d->opened) {
		mutex_unlock(&vc_lock);
		module_put(THIS_MODULE);
		return -ENODEV;
	}
	if (cmd->payload_len > 0 && d->gpadl_buf &&
	    cmd->payload_len <= d->gpadl_buf_len)
		memcpy(d->gpadl_buf, in, cmd->payload_len);
	mutex_unlock(&vc_lock);
	ret = vc_run_race(d, mode, nthreads, offset, len, iters);
	module_put(THIS_MODULE);
	{
		u32 rd = race_iterations_done;
		if (cmd->out_len >= 4)
			memcpy(out, &rd, sizeof(rd));
	}
	cmd->out_len = min_t(u32, cmd->out_len ? cmd->out_len : 4, 4);
	(void)out;
	return ret;
}

#include "hvlab_fuzz_dev.h"

static const struct kernel_param_ops trigger_ops = {
	.set = trigger_set,
	.get = param_get_uint,
};
static unsigned int trigger_val;
module_param_cb(trigger, &trigger_ops, &trigger_val, 0644);
MODULE_PARM_DESC(trigger, "write 1 to run the configured op now");

static int vc_probe(struct hv_device *hdev,
		    const struct hv_vmbus_device_id *dev_id)
{
	struct vc_dev *d;
	int ret;

	if (!hdev->channel)
		return -ENODEV;
	d = kzalloc(sizeof(*d), GFP_KERNEL);
	if (!d)
		return -ENOMEM;
	d->tx = kmalloc(MAX_PKT, GFP_KERNEL);
	d->rx = kmalloc(MAX_PKT, GFP_KERNEL);
	if (!d->tx || !d->rx) {
		kfree(d->tx);
		kfree(d->rx);
		kfree(d);
		return -ENOMEM;
	}
	d->hdev = hdev;
	atomic64_set(&d->reqid, 0);
	init_completion(&d->rx_done);

	mutex_lock(&vc_lock);
	vc_cur = d;
	ret = vc_open_locked(d);
	mutex_unlock(&vc_lock);
	if (ret) {
		pr_err(DRV_NAME ": vmbus_open failed (%d)\n", ret);
		mutex_lock(&vc_lock);
		if (vc_cur == d)
			vc_cur = NULL;
		mutex_unlock(&vc_lock);
		kfree(d->tx);
		kfree(d->rx);
		kfree(d);
		return ret;
	}
	hv_set_drvdata(hdev, d);
	pr_info(DRV_NAME ": channel opened if_type=%pUl if_instance=%pUl\n",
		&hdev->channel->offermsg.offer.if_type,
		&hdev->channel->offermsg.offer.if_instance);
	return 0;
}

static void vc_remove(struct hv_device *hdev)
{
	struct vc_dev *d = hv_get_drvdata(hdev);

	if (!d)
		return;
	mutex_lock(&vc_lock);
	vc_close_locked(d);
	if (vc_cur == d)
		vc_cur = NULL;
	hv_set_drvdata(hdev, NULL);
	mutex_unlock(&vc_lock);
	kfree(d->tx);
	kfree(d->rx);
	kfree(d);
	pr_info(DRV_NAME ": removed\n");
}

static const struct hv_vmbus_device_id vc_id_table[] = {
	{ HV_SYNTHVID_GUID },
	{ }
};
MODULE_DEVICE_TABLE(vmbus, vc_id_table);

static struct hv_driver vc_driver = {
	.name = DRV_NAME,
	.id_table = vc_id_table,
	.probe = vc_probe,
	.remove = vc_remove,
	.driver = {
		.probe_type = PROBE_PREFER_ASYNCHRONOUS,
	},
};

static int __init vc_init(void)
{
	int dev_ret;

	pr_info(DRV_NAME ": loaded\n");
	dev_ret = hvlab_fuzz_dev_init();
	if (dev_ret)
		pr_warn(DRV_NAME ": /dev/hvlab_fuzz registration failed (%d)\n", dev_ret);
	return vmbus_driver_register(&vc_driver);
}

static void __exit vc_exit(void)
{
	vmbus_driver_unregister(&vc_driver);
	hvlab_fuzz_dev_exit();
	pr_info(DRV_NAME ": unloaded\n");
}

module_init(vc_init);
module_exit(vc_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("ARTEX lab");
MODULE_DESCRIPTION("Hyper-V VMBus core GPADL/ring/lifecycle fuzz harness (lab only, unsigned)");
