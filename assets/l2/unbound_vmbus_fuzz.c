// SPDX-License-Identifier: GPL-2.0
/*
 * unbound_vmbus_fuzz.c - ARTEX Hyper-V lab test module (HVLab-L2, 6.8.0-139-generic)
 *
 * Purpose (hypothesis #593, intent 621):
 *   Bind as a VMBus client driver to the three device types Linux does not
 *   support (HV_AVMA1_GUID f8e65716, HV_AVMA2_GUID 3375baf4, HV_RDV_GUID
 *   276aacf4), open the channel(s) with vmbus_open() and send bounded,
 *   fully-controlled payloads with vmbus_sendpacket().
 *
 *   The module only binds; channel open/close/reopen are triggered from
 *   userspace and run on a dedicated unbound workqueue so a hung
 *   vmbus_open() (no host VSP response) does not hold the module param lock.
 *   Sends run in the caller's context.
 *
 *   UNSIGNED, isolated lab only.
 */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/completion.h>
#include <linux/jiffies.h>
#include <linux/delay.h>
#include <linux/atomic.h>
#include <linux/printk.h>
#include <linux/uuid.h>
#include <linux/hyperv.h>
#include <linux/uaccess.h>
#include "hvlab_fuzz_ioctl.h"
#include <linux/workqueue.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <asm/unaligned.h>

#define DRV_NAME	"unbound_vmbus_fuzz"
#define RING_BUFSIZE	(256 * 1024)
#define MAX_PKT		0x4000		/* VMBUS_MAX_PACKET_SIZE */

static const guid_t avma1_guid =
	GUID_INIT(0xf8e65716, 0x3cb3, 0x4a06, 0x9a, 0x60, 0x18, 0x89, 0xc5, 0xcc, 0xca, 0xb5);
static const guid_t avma2_guid =
	GUID_INIT(0x3375baf4, 0x9e15, 0x4b30, 0xb7, 0x65, 0x67, 0xac, 0xb1, 0x0d, 0x60, 0x7b);
static const guid_t rdv_guid =
	GUID_INIT(0x276aacf4, 0xac15, 0x426c, 0x98, 0xdd, 0x75, 0x21, 0xad, 0x3f, 0x01, 0xfe);

static const char *ub_cls_name(int cls)
{
	switch (cls) {
	case 0: return "AVMA1(f8e65716)";
	case 1: return "AVMA2(3375baf4)";
	case 2: return "RDV(276aacf4)";
	default: return "?";
	}
}

struct ub_dev {
	struct hv_device *hdev;
	int cls;
	bool bound;
	bool opened;
	bool opening;
	struct mutex lock;
	struct completion rx_done;
	atomic64_t reqid;
	u8 *tx;
	u8 *rx;
	u32 rx_count;
	u32 last_rx_len;
	int last_open_ret;
	u32 sent_count;
	int last_send_ret;
	u32 last_send_len;
};

static struct ub_dev *ub_devs[3];
static DEFINE_SPINLOCK(ub_list_lock);

static struct ub_dev *ub_get_dev(int cls)
{
	struct ub_dev *d;

	if (cls < 0 || cls >= 3)
		return NULL;
	spin_lock(&ub_list_lock);
	d = ub_devs[cls];
	spin_unlock(&ub_list_lock);
	return d;
}

/* ---- module parameters -------------------------------------------------- */
static unsigned int class_sel = 0x7;
module_param(class_sel, uint, 0644);
MODULE_PARM_DESC(class_sel, "bitmask: 1=AVMA1 f8e65716, 2=AVMA2 3375baf4, 4=RDV 276aacf4");

static unsigned int open_on_probe;
module_param(open_on_probe, uint, 0644);

static unsigned int hdr_words;
module_param(hdr_words, uint, 0644);
MODULE_PARM_DESC(hdr_words, "number (0..4) of little-endian u32 header words prepended to payload");

static unsigned int hdr0, hdr1, hdr2, hdr3;
module_param(hdr0, uint, 0644);
module_param(hdr1, uint, 0644);
module_param(hdr2, uint, 0644);
module_param(hdr3, uint, 0644);

static unsigned int payload_len;
module_param(payload_len, uint, 0644);
static char *payload_hex;
module_param(payload_hex, charp, 0644);
static unsigned int fill_byte;
module_param(fill_byte, uint, 0644);
static unsigned int wire_len_override;
module_param(wire_len_override, uint, 0644);
MODULE_PARM_DESC(wire_len_override, "total bytes passed to vmbus_sendpacket (0 = built length)");

static unsigned int repeats = 1;
module_param(repeats, uint, 0644);
static unsigned int interval_ms;
module_param(interval_ms, uint, 0644);
static unsigned int send_flags;
module_param(send_flags, uint, 0644);
static unsigned int pkt_type = VM_PKT_DATA_INBAND;
module_param(pkt_type, uint, 0644);
static unsigned int trigger_op = 1;
module_param(trigger_op, uint, 0644);
MODULE_PARM_DESC(trigger_op, "operation performed by trigger=1: 1=send, 2=open, 3=close, 4=reopen, 5=open+send, 6=reopen+send");

/* read-only status */
static unsigned int total_sent;
module_param(total_sent, uint, 0444);
static int last_send_ret = -9999;
module_param(last_send_ret, int, 0444);
static unsigned int total_rx;
module_param(total_rx, uint, 0444);
static unsigned int recv_len;
module_param(recv_len, uint, 0444);
static unsigned int reply_msg_type;
module_param(reply_msg_type, uint, 0444);
static unsigned int reply_status;
module_param(reply_status, uint, 0444);
static char reply_head_hex[129] = "";
module_param_string(reply_head_hex, reply_head_hex, sizeof(reply_head_hex), 0444);

static int opened_get(char *buffer, const struct kernel_param *kp)
{
	u32 mask = class_sel & 0x7;
	int i;
	int all_open = mask ? 1 : 0;

	for (i = 0; i < 3; i++) {
		struct ub_dev *d;

		if (!(mask & (1u << i)))
			continue;
		d = ub_get_dev(i);
		if (!d || !d->opened)
			all_open = 0;
	}
	return sysfs_emit(buffer, "%d\n", all_open);
}

static int opened_mask_get(char *buffer, const struct kernel_param *kp)
{
	u32 mask = 0;
	int i;

	for (i = 0; i < 3; i++) {
		struct ub_dev *d = ub_get_dev(i);

		if (d && d->opened)
			mask |= 1u << i;
	}
	return sysfs_emit(buffer, "%u\n", mask);
}

static const struct kernel_param_ops opened_ops = {
	.get = opened_get,
};
static unsigned int opened_dummy;
module_param_cb(opened, &opened_ops, &opened_dummy, 0444);
MODULE_PARM_DESC(opened, "1 when all channels selected by class_sel are open");

static const struct kernel_param_ops opened_mask_ops = {
	.get = opened_mask_get,
};
static unsigned int opened_mask_dummy;
module_param_cb(opened_mask, &opened_mask_ops, &opened_mask_dummy, 0444);

static int hex_to_bytes(const char *hex, u8 *out, int max)
{
	int len, i, n = 0, hi, lo;

	if (!hex)
		return 0;
	len = strlen(hex);
	if (len > max * 2)
		len = max * 2;
	if (len & 1)
		len--;
	for (i = 0; i < len; i += 2) {
		hi = hex_to_bin(hex[i]);
		lo = hex_to_bin(hex[i + 1]);
		if (hi < 0 || lo < 0)
			break;
		out[n++] = (hi << 4) | lo;
	}
	return n;
}

static void ub_onchannel(void *ctx)
{
	struct ub_dev *d = ctx;
	u32 bytes;
	u64 reqid;
	int ret;

	do {
		bytes = 0;
		reqid = 0;
		ret = vmbus_recvpacket(d->hdev->channel, d->rx, MAX_PKT,
				       &bytes, &reqid);
		if (bytes > 0) {
			u32 n = min_t(u32, bytes, 64), pos = 0, i;

			d->rx_count++;
			d->last_rx_len = bytes;
			total_rx++;
			recv_len = bytes;
			reply_msg_type = bytes >= 4 ? get_unaligned_le32(d->rx) : 0;
			reply_status = bytes >= 8 ? get_unaligned_le32(d->rx + 4) : 0;
			reply_head_hex[0] = '\0';
			for (i = 0; i < n && pos + 2 < sizeof(reply_head_hex); i++)
				pos += scnprintf(reply_head_hex + pos,
						 sizeof(reply_head_hex) - pos, "%02x", d->rx[i]);
			pr_info(DRV_NAME ": rx cls=%d len=%u reqid=%llu first16=%*phN\n",
				d->cls, bytes, reqid,
				(int)min_t(u32, bytes, 16), d->rx);
			complete(&d->rx_done);
		}
	} while (bytes > 0 && ret == 0);
}

/* ---- open / close (called under d->lock) -------------------------------- */
static int ub_open_locked(struct ub_dev *d)
{
	int ret;

	if (!d->bound)
		return -ENODEV;
	if (d->opened)
		return 0;
	if (d->opening) {
		pr_info(DRV_NAME ": cls%d open already in progress\n", d->cls);
		return -EBUSY;
	}
	d->opening = true;
	pr_info(DRV_NAME ": opening cls%d %s if_instance=%pUl monitor_allocated=%u chn_flags=0x%x\n",
		d->cls, ub_cls_name(d->cls),
		&d->hdev->channel->offermsg.offer.if_instance,
		d->hdev->channel->offermsg.monitor_allocated,
		d->hdev->channel->offermsg.offer.chn_flags);
	ret = vmbus_open(d->hdev->channel, RING_BUFSIZE, RING_BUFSIZE,
			 NULL, 0, ub_onchannel, d);
	d->opening = false;
	d->last_open_ret = ret;
	if (ret) {
		pr_err(DRV_NAME ": cls%d vmbus_open failed ret=%d\n", d->cls, ret);
		return ret;
	}
	d->opened = true;
	pr_info(DRV_NAME ": cls%d vmbus_open OK (opened)\n", d->cls);
	return 0;
}

static void ub_close_locked(struct ub_dev *d)
{
	if (!d->opened) {
		pr_info(DRV_NAME ": cls%d close skipped (not opened)\n", d->cls);
		return;
	}
	pr_info(DRV_NAME ": cls%d closing channel\n", d->cls);
	vmbus_close(d->hdev->channel);
	d->opened = false;
	pr_info(DRV_NAME ": cls%d vmbus_close returned\n", d->cls);
}

/* ---- send (called with d->lock held) ------------------------------------ */
static int ub_send_one_locked(struct ub_dev *d)
{
	u32 total = 0, plen;
	int i, n, ret;
	u64 reqid;

	if (!d->opened)
		return -ENODEV;

	memset(d->tx, 0, MAX_PKT);
	{
		unsigned int hdr[4] = { hdr0, hdr1, hdr2, hdr3 };

		for (i = 0; i < hdr_words && i < 4; i++) {
			put_unaligned_le32(hdr[i], d->tx + total);
			total += 4;
		}
	}
	plen = payload_len;
	if (plen > MAX_PKT - total)
		plen = MAX_PKT - total;
	if (payload_hex && payload_hex[0]) {
		n = hex_to_bytes(payload_hex, d->tx + total,
				 plen ? (int)plen : (int)(MAX_PKT - total));
		if (plen == 0) {
			plen = n > 0 ? (u32)n : 0;
		} else if (n < (int)plen) {
			memset(d->tx + total + n, fill_byte & 0xff, plen - n);
		}
	} else if (plen) {
		memset(d->tx + total, fill_byte & 0xff, plen);
	}
	total += plen;
	if (wire_len_override)
		total = wire_len_override;
	if (total > MAX_PKT)
		total = MAX_PKT;
	if (total == 0)
		total = 1;

	reqid = atomic64_inc_return(&d->reqid);
	ret = vmbus_sendpacket(d->hdev->channel, d->tx, total, reqid,
			       (enum vmbus_packet_type)pkt_type, send_flags);
	d->sent_count++;
	d->last_send_ret = ret;
	d->last_send_len = total;
	total_sent++;
	last_send_ret = ret;
	pr_info(DRV_NAME ": send cls=%d total=%u hdr_words=%u hdr=%08x,%08x,%08x,%08x plen=%u ret=%d\n",
		d->cls, total, hdr_words, hdr0, hdr1, hdr2, hdr3,
		plen, ret);
	return ret;
}

static bool ub_mask_ready(u32 mask)
{
	int i;

	for (i = 0; i < 3; i++) {
		struct ub_dev *d;

		if (!(mask & (1u << i)))
			continue;
		d = ub_get_dev(i);
		if (!d || !d->bound || !d->opened)
			return false;
	}
	return true;
}

static int ub_send_mask(u32 mask)
{
	int i, ret = 0, any = 0;

	/* Host rescinds/re-offers AVMA channels asynchronously after some
	 * packets and closes; wait briefly for the auto-open probe to
	 * finish instead of failing with a transient -ENODEV. */
	if (mask && !ub_mask_ready(mask)) {
		int k;

		for (k = 0; k < 20; k++) {
			msleep(5);
			if (ub_mask_ready(mask))
				break;
		}
	}
	for (i = 0; i < 3; i++) {
		struct ub_dev *d;
		int r;

		if (!(mask & (1u << i)))
			continue;
		d = ub_get_dev(i);
		if (!d) {
			pr_info(DRV_NAME ": send cls%d: no device bound\n", i);
			continue;
		}
		any = 1;
		if (!mutex_trylock(&d->lock)) {
			pr_warn(DRV_NAME ": send cls%d: device lock busy (open stuck?)\n", i);
			ret = -EBUSY;
			continue;
		}
		if (!d->opened) {
			pr_info(DRV_NAME ": send cls%d: not opened\n", i);
			mutex_unlock(&d->lock);
			ret = -ENODEV;
			continue;
		}
		{
			unsigned int k, rep = repeats ? repeats : 1;
			for (k = 0; k < rep; k++) {
				r = ub_send_one_locked(d);
				if (r) {
					ret = r;
					break;
				}
				if (interval_ms && k + 1 < rep)
					msleep(interval_ms);
			}
		}
		mutex_unlock(&d->lock);
	}
	if (!any)
		return -ENODEV;
	return ret;
}

/* ---- workqueue for open/close/reopen ------------------------------------ */
struct ub_work {
	struct work_struct work;
	int op;		/* 1=open, 2=close, 3=reopen */
	u32 mask;
};

static struct workqueue_struct *ub_wq;

static void ub_work_fn(struct work_struct *work)
{
	struct ub_work *w = container_of(work, struct ub_work, work);
	int i;

	for (i = 0; i < 3; i++) {
		struct ub_dev *d;

		if (!(w->mask & (1u << i)))
			continue;
		d = ub_get_dev(i);
		if (!d) {
			pr_info(DRV_NAME ": op%d cls%d: no device bound\n", w->op, i);
			continue;
		}
		mutex_lock(&d->lock);
		if (w->op == 1)
			ub_open_locked(d);
		else if (w->op == 2)
			ub_close_locked(d);
		else if (w->op == 3) {
			ub_close_locked(d);
			ub_open_locked(d);
		}
		mutex_unlock(&d->lock);
	}
	kfree(w);
}

static int ub_schedule_op_mask(int op, u32 mask)
{
	struct ub_work *w;

	if (!mask)
		return -EINVAL;
	w = kmalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return -ENOMEM;
	INIT_WORK(&w->work, ub_work_fn);
	w->op = op;
	w->mask = mask;
	queue_work(ub_wq, &w->work);
	return 0;
}

static int ub_schedule_op(int op)
{
	return ub_schedule_op_mask(op, class_sel & 0x7);
}

static int ub_sync_op_mask(int op, u32 mask)
{
	int ret = ub_schedule_op_mask(op, mask);

	if (ret)
		return ret;
	flush_workqueue(ub_wq);
	return 0;
}

static int hvlab_fuzz_exec(struct hvlab_fuzz_cmd *cmd, u8 *in, u8 *out)
{
	struct ub_dev *d = NULL;
	u32 cls = 0, n = min_t(u32, cmd->payload_len, MAX_PKT);
	int ret = 0;

	for (cls = 0; cls < 3; cls++) {
		if ((class_sel & (1u << cls)) && ub_get_dev(cls)) {
			d = ub_get_dev(cls);
			break;
		}
	}
	if (!d)
		return -ENODEV;
	mutex_lock(&d->lock);
	if (!d->opened) {
		mutex_unlock(&d->lock);
		return -ENODEV;
	}
	if (cmd->op == 1 && n > 0) {
		/* Raw 16 KiB packet path via mmap. */
		memset(d->tx, 0, MAX_PKT);
		memcpy(d->tx, in, n);
		reinit_completion(&d->rx_done);
		ret = vmbus_sendpacket(d->hdev->channel, d->tx, n,
				       atomic64_inc_return(&d->reqid),
				       (enum vmbus_packet_type)pkt_type, send_flags);
		d->sent_count++;
		d->last_send_ret = ret;
		d->last_send_len = n;
		total_sent++;
		last_send_ret = ret;
	} else if (cmd->hdr_words >= 4) {
		hdr_words = cmd->hdr[0];
		hdr0 = cmd->hdr[1];
		hdr1 = cmd->hdr[2];
		hdr2 = cmd->hdr[3];
		if (cmd->hdr_words >= 5)
			hdr3 = cmd->hdr[4];
		if (cmd->hdr_words >= 6)
			payload_len = cmd->hdr[5];
		ret = ub_send_one_locked(d);
	} else {
		ret = ub_send_one_locked(d);
	}
	if (!ret && (cmd->flags & HVLAB_F_RECEIVE)) {
		if (!wait_for_completion_timeout(&d->rx_done,
			msecs_to_jiffies(cmd->timeout_ms ? cmd->timeout_ms : 1000)))
			ret = -ETIMEDOUT;
	}
	if (cmd->out_len >= 64 && recv_len > 0)
		memcpy(out, d->rx, min_t(u32, min_t(u32, recv_len, 64), cmd->out_len));
	if (cmd->out_len >= 76) {
		u32 rl = recv_len, mt = reply_msg_type, rs = reply_status;
		memcpy(out + 64, &rl, sizeof(rl));
		memcpy(out + 68, &mt, sizeof(mt));
		memcpy(out + 72, &rs, sizeof(rs));
	}
	cmd->out_len = min_t(u32, cmd->out_len, 76);
	mutex_unlock(&d->lock);
	return ret < 0 ? ret : 0;
}

static int hvlab_fuzz_race(struct hvlab_fuzz_cmd *cmd, u8 *in, u8 *out)
{
	return -EOPNOTSUPP;
}

#include "hvlab_fuzz_dev.h"

static int do_open_set(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	int ret = kstrtouint(val, 0, &v);

	if (ret)
		return ret;
	if (!v)
		return 0;
	return ub_schedule_op(1);
}

static int do_close_set(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	int ret = kstrtouint(val, 0, &v);

	if (ret)
		return ret;
	if (!v)
		return 0;
	return ub_schedule_op(2);
}

static int do_reopen_set(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	int ret = kstrtouint(val, 0, &v);

	if (ret)
		return ret;
	if (!v)
		return 0;
	return ub_schedule_op(3);
}

static int do_send_set(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	int ret = kstrtouint(val, 0, &v);

	if (ret)
		return ret;
	if (!v)
		return 0;
	return ub_send_mask(class_sel & 0x7);
}

static const struct kernel_param_ops do_open_ops = {
	.set = do_open_set, .get = param_get_uint,
};
static unsigned int do_open_val;
module_param_cb(do_open, &do_open_ops, &do_open_val, 0644);
MODULE_PARM_DESC(do_open, "write 1 to open the channel(s) selected by class_sel (workqueue)");

static const struct kernel_param_ops do_close_ops = {
	.set = do_close_set, .get = param_get_uint,
};
static unsigned int do_close_val;
module_param_cb(do_close, &do_close_ops, &do_close_val, 0644);

static const struct kernel_param_ops do_reopen_ops = {
	.set = do_reopen_set, .get = param_get_uint,
};
static unsigned int do_reopen_val;
module_param_cb(do_reopen, &do_reopen_ops, &do_reopen_val, 0644);

static const struct kernel_param_ops do_send_ops = {
	.set = do_send_set, .get = param_get_uint,
};
static unsigned int do_send_val;
module_param_cb(do_send, &do_send_ops, &do_send_val, 0644);
MODULE_PARM_DESC(do_send, "write 1 to send the crafted message now on opened channel(s) selected by class_sel");

static int trigger_set(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	u32 mask = class_sel & 0x7;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (!v)
		return 0;
	switch (trigger_op) {
	case 0:
	case 1:
		return ub_send_mask(mask);
	case 2:
		return ub_sync_op_mask(1, mask);
	case 3:
		return ub_sync_op_mask(2, mask);
	case 4:
		return ub_sync_op_mask(3, mask);
	case 5:
		ret = ub_sync_op_mask(1, mask);
		return ret ? ret : ub_send_mask(mask);
	case 6:
		ret = ub_sync_op_mask(3, mask);
		if (!ret)
			ret = ub_sync_op_mask(1, mask);
		return ret ? ret : ub_send_mask(mask);
	default:
		return -EINVAL;
	}
}

static const struct kernel_param_ops trigger_ops = {
	.set = trigger_set,
	.get = param_get_uint,
};
static unsigned int trigger_val;
module_param_cb(trigger, &trigger_ops, &trigger_val, 0644);
MODULE_PARM_DESC(trigger, "write 1 to perform trigger_op using current parameters");

/* ---- probe / remove ------------------------------------------------------ */
static int ub_class_of(struct hv_device *hdev)
{
	if (guid_equal(&hdev->dev_type, &avma1_guid))
		return 0;
	if (guid_equal(&hdev->dev_type, &avma2_guid))
		return 1;
	if (guid_equal(&hdev->dev_type, &rdv_guid))
		return 2;
	return -1;
}

static int ub_probe(struct hv_device *hdev,
		    const struct hv_vmbus_device_id *dev_id)
{
	struct ub_dev *d;
	int cls = ub_class_of(hdev);
	int ret = 0;

	if (cls < 0)
		return -ENODEV;
	if (!(class_sel & (1u << cls))) {
		pr_info(DRV_NAME ": skip cls%d (class_sel=0x%x)\n", cls, class_sel);
		return -ENODEV;
	}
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
	d->cls = cls;
	d->bound = true;
	d->last_open_ret = -9999;
	d->last_send_ret = -9999;
	mutex_init(&d->lock);
	init_completion(&d->rx_done);
	atomic64_set(&d->reqid, 0);

	spin_lock(&ub_list_lock);
	if (ub_devs[cls]) {
		spin_unlock(&ub_list_lock);
		pr_err(DRV_NAME ": cls%d already registered\n", cls);
		kfree(d->tx);
		kfree(d->rx);
		kfree(d);
		return -EBUSY;
	}
	ub_devs[cls] = d;
	spin_unlock(&ub_list_lock);
	hv_set_drvdata(hdev, d);
	pr_info(DRV_NAME ": bound cls%d %s if_type=%pUl if_instance=%pUl monitor_allocated=%u chn_flags=0x%x\n",
		cls, ub_cls_name(cls),
		&hdev->channel->offermsg.offer.if_type,
		&hdev->channel->offermsg.offer.if_instance,
		hdev->channel->offermsg.monitor_allocated,
		hdev->channel->offermsg.offer.chn_flags);

	if (open_on_probe)
		ret = ub_schedule_op_mask(1, 1u << cls);
	return ret;
}

static void ub_remove(struct hv_device *hdev)
{
	struct ub_dev *d = hv_get_drvdata(hdev);

	if (!d)
		return;
	mutex_lock(&d->lock);
	if (d->opened) {
		vmbus_close(hdev->channel);
		d->opened = false;
	}
	mutex_unlock(&d->lock);
	spin_lock(&ub_list_lock);
	if (ub_devs[d->cls] == d)
		ub_devs[d->cls] = NULL;
	spin_unlock(&ub_list_lock);
	hv_set_drvdata(hdev, NULL);
	pr_info(DRV_NAME ": removed cls%d\n", d->cls);
	kfree(d->tx);
	kfree(d->rx);
	kfree(d);
}

/* ---- /proc status -------------------------------------------------------- */
static int ub_status_show(struct seq_file *m, void *v)
{
	int i;

	seq_printf(m, "class_sel=0x%x total_sent=%u last_send_ret=%d total_rx=%u\n",
		   class_sel, total_sent, last_send_ret, total_rx);
	for (i = 0; i < 3; i++) {
		struct ub_dev *d = ub_get_dev(i);

		if (!d) {
			seq_printf(m, "cls%d %s: none\n", i, ub_cls_name(i));
			continue;
		}
		seq_printf(m, "cls%d %s: bound=%d opened=%d opening=%d last_open_ret=%d sent=%u last_send_ret=%d last_send_len=%u rx=%u last_rx_len=%u\n",
			   i, ub_cls_name(i), d->bound, d->opened, d->opening,
			   d->last_open_ret, d->sent_count, d->last_send_ret,
			   d->last_send_len, d->rx_count, d->last_rx_len);
	}
	return 0;
}

static const struct hv_vmbus_device_id ub_id_table[] = {
	{ HV_AVMA1_GUID },
	{ HV_AVMA2_GUID },
	{ HV_RDV_GUID },
	{ }
};
MODULE_DEVICE_TABLE(vmbus, ub_id_table);

static struct hv_driver ub_driver = {
	.name = DRV_NAME,
	.id_table = ub_id_table,
	.probe = ub_probe,
	.remove = ub_remove,
	.driver = {
		.probe_type = PROBE_PREFER_ASYNCHRONOUS,
	},
};

static int __init ub_init(void)
{
	int ret;

	ub_wq = alloc_workqueue(DRV_NAME, WQ_UNBOUND | WQ_MEM_RECLAIM, 4);
	if (!ub_wq)
		return -ENOMEM;
	proc_create_single(DRV_NAME, 0444, NULL, ub_status_show);
	pr_info(DRV_NAME ": loaded (class_sel=0x%x open_on_probe=%u)\n",
		class_sel, open_on_probe);
	{
		int dev_ret = hvlab_fuzz_dev_init();
		if (dev_ret)
			pr_warn(DRV_NAME ": /dev/hvlab_fuzz registration failed (%d)\n", dev_ret);
	}
	ret = vmbus_driver_register(&ub_driver);
	if (ret) {
		hvlab_fuzz_dev_exit();
		remove_proc_entry(DRV_NAME, NULL);
		destroy_workqueue(ub_wq);
		return ret;
	}
	return 0;
}

static void __exit ub_exit(void)
{
	vmbus_driver_unregister(&ub_driver);
	hvlab_fuzz_dev_exit();
	remove_proc_entry(DRV_NAME, NULL);
	flush_workqueue(ub_wq);
	destroy_workqueue(ub_wq);
	pr_info(DRV_NAME ": unloaded\n");
}

module_init(ub_init);
module_exit(ub_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("ARTEX lab");
MODULE_DESCRIPTION("Hyper-V unbound VMBus channel (AVMA1/AVMA2/RDV) fuzz harness (lab only, unsigned)");
