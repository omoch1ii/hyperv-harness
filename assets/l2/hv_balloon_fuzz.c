// SPDX-License-Identifier: GPL-2.0
/*
 * hv_balloon_fuzz.c - ARTEX Hyper-V lab test module (HVLab-L2, kernel 6.8.0-139-generic)
 *
 * Purpose (hypothesis H7 / intent 623):
 *   Bind as a VMBus client driver to the Dynamic Memory device
 *   (HV_DM_GUID 525074dc-8985-46e2-8057-a307dc18a502,
 *    instance 1eccfd72-4b41-45ef-b73a-4a6e44c12924), open the channel with
 *   vmbus_open() and send Dynamic Memory protocol messages whose type, header
 *   size, wire length, trans_id and payload are controlled from module
 *   parameters.  Re-send at runtime through the "trigger" parameter.
 *
 *   This module is UNSIGNED and is meant for the isolated lab only; with
 *   SecureBoot + lockdown=integrity active the guest kernel rejects it.
 *
 * Protocol definitions follow drivers/hv/hv_balloon.c (Linux 6.8, GPL-2.0-only).
 */
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/mutex.h>
#include <linux/completion.h>
#include <linux/jiffies.h>
#include <linux/delay.h>
#include <linux/atomic.h>
#include <linux/printk.h>
#include <linux/uuid.h>
#include <linux/hyperv.h>
#include <linux/uaccess.h>
#include "hvlab_fuzz_ioctl.h"

#define DRV_NAME	"hv_balloon_fuzz"
#define RING_BUFSIZE	VMBUS_RING_SIZE(16 * 1024)
#define MAX_PKT		8192	/* hv_balloon sets max_pkt_size = 2 * PAGE_SIZE */
#define MAX_PAYLOAD	(MAX_PKT - 8)

/* DM message types (hv_balloon.c enum dm_message_type) */
#define DM_ERROR			0
#define DM_VERSION_REQUEST		1
#define DM_VERSION_RESPONSE		2
#define DM_CAPABILITIES_REPORT		3
#define DM_CAPABILITIES_RESPONSE	4
#define DM_STATUS_REPORT		5
#define DM_BALLOON_REQUEST		6
#define DM_BALLOON_RESPONSE		7
#define DM_UNBALLOON_REQUEST		8
#define DM_UNBALLOON_RESPONSE		9
#define DM_MEM_HOT_ADD_REQUEST		10
#define DM_MEM_HOT_ADD_RESPONSE		11
#define DM_INFO_MESSAGE			12

#define DYNMEM_PROTOCOL_VERSION_WIN10	0x00020000u	/* version 2.0 */
#define DYNMEM_PROTOCOL_VERSION_WIN8	0x00010000u
#define DYNMEM_PROTOCOL_VERSION_WIN7	0x00000003u

struct dm_header {
	__u16 type;
	__u16 size;
	__u32 trans_id;
} __packed;

union dm_version {
	struct {
		__u16 minor_version;
		__u16 major_version;
	};
	__u32 version;
} __packed;

union dm_caps {
	struct {
		__u64 balloon:1;
		__u64 hot_add:1;
		__u64 hot_add_alignment:4;
		__u64 reservedz:58;
	} cap_bits;
	__u64 caps;
} __packed;

union dm_mem_page_range {
	struct {
		__u64 start_page:40;
		__u64 page_cnt:24;
	} finfo;
	__u64 page_range;
} __packed;

struct dm_version_request {
	struct dm_header hdr;
	union dm_version version;
	__u32 is_last_attempt:1;
	__u32 reservedz:31;
} __packed;

struct dm_version_response {
	struct dm_header hdr;
	__u64 is_accepted:1;
	__u64 reservedz:63;
} __packed;

struct dm_capabilities {
	struct dm_header hdr;
	union dm_caps caps;
	__u64 min_page_cnt;
	__u64 max_page_number;
} __packed;

struct dm_capabilities_resp_msg {
	struct dm_header hdr;
	__u64 is_accepted:1;
	__u64 reservedz:63;
} __packed;

struct dm_status {
	struct dm_header hdr;
	__u64 num_avail;
	__u64 num_committed;
	__u64 page_file_size;
	__u64 zero_free;
	__u32 page_file_writes;
	__u32 io_diff;
} __packed;

struct dm_balloon_response {
	struct dm_header hdr;
	__u32 reservedz;
	__u32 more_pages:1;
	__u32 range_count:31;
	union dm_mem_page_range range_array[];
} __packed;

struct dm_unballoon_response {
	struct dm_header hdr;
} __packed;

struct dm_hot_add_response {
	struct dm_header hdr;
	__u32 page_count;
	__u32 result;
} __packed;

/* ---- module parameters: message shape ---------------------------------- */
static unsigned int msg_type = DM_VERSION_REQUEST;
module_param(msg_type, uint, 0644);
MODULE_PARM_DESC(msg_type, "DM message type (1=VERSION_REQ,3=CAPS_REPORT,5=STATUS,7=BALLOON_RESP,9=UNBALLOON_RESP,11=HOTADD_RESP, any)");

static unsigned int declared_size;	/* hdr.size field, 0 = automatic 8 + payload_len */
module_param(declared_size, uint, 0644);
MODULE_PARM_DESC(declared_size, "dm_header.size field value (0 = automatic 8 + payload length)");

static unsigned int wire_len;		/* bytes passed to vmbus_sendpacket, 0 = 8 + payload_len */
module_param(wire_len, uint, 0644);
MODULE_PARM_DESC(wire_len, "total bytes sent to vmbus_sendpacket (0 = automatic 8 + payload_len)");

static unsigned int payload_len;	/* 0 = automatic per msg_type */
module_param(payload_len, uint, 0644);
MODULE_PARM_DESC(payload_len, "payload bytes after the 8-byte dm_header (0 = automatic per msg_type)");

static char *payload_hex;
module_param(payload_hex, charp, 0644);
MODULE_PARM_DESC(payload_hex, "raw hex payload placed after the 8-byte dm_header (overrides typed payload)");

static unsigned int trans_id;		/* 0 = auto increment */
module_param(trans_id, uint, 0644);
MODULE_PARM_DESC(trans_id, "dm_header.trans_id (0 = auto increment)");

static unsigned int send_flags;
module_param(send_flags, uint, 0644);
MODULE_PARM_DESC(send_flags, "flags argument of vmbus_sendpacket (default 0)");

/* ---- typed field parameters -------------------------------------------- */
static unsigned int dm_version = DYNMEM_PROTOCOL_VERSION_WIN10;
module_param(dm_version, uint, 0644);
MODULE_PARM_DESC(dm_version, "version value for DM_VERSION_REQUEST / DM_VERSION_RESPONSE (default 0x00020000 = 2.0)");

static unsigned int is_last_attempt;
module_param(is_last_attempt, uint, 0644);

static unsigned long long caps = 0x1f;	/* balloon=1, hot_add=1, alignment=7 */
module_param(caps, ullong, 0644);
static unsigned long long min_page_cnt;
module_param(min_page_cnt, ullong, 0644);
static unsigned long long max_page_number = ~0ULL;
module_param(max_page_number, ullong, 0644);

static unsigned long long st_num_avail;
module_param(st_num_avail, ullong, 0644);
static unsigned long long st_num_committed;
module_param(st_num_committed, ullong, 0644);
static unsigned long long st_page_file_size;
module_param(st_page_file_size, ullong, 0644);
static unsigned long long st_zero_free;
module_param(st_zero_free, ullong, 0644);
static unsigned int st_page_file_writes;
module_param(st_page_file_writes, uint, 0644);
static unsigned int st_io_diff;
module_param(st_io_diff, uint, 0644);

static unsigned int br_reservedz;
module_param(br_reservedz, uint, 0644);
static unsigned int br_more_pages;
module_param(br_more_pages, uint, 0644);
static unsigned int range_count;
module_param(range_count, uint, 0644);
MODULE_PARM_DESC(range_count, "number of page ranges in DM_BALLOON_RESPONSE");
static unsigned long long range_start;
module_param(range_start, ullong, 0644);
static unsigned int range_page_cnt = 1;
module_param(range_page_cnt, uint, 0644);
static unsigned int range_stride;
module_param(range_stride, uint, 0644);
static unsigned int range_pattern;
module_param(range_pattern, uint, 0644);
MODULE_PARM_DESC(range_pattern, "0=start+stride*i, 1=duplicate same range, 2=page_cnt+i");

static unsigned int ha_page_count;
module_param(ha_page_count, uint, 0644);
static unsigned int ha_result = 1;
module_param(ha_result, uint, 0644);

/* ---- behaviour parameters ---------------------------------------------- */
static unsigned int handshake = 1;	/* 0=off, 1=VERSION_REQUEST, 2=+CAPABILITIES_REPORT */
module_param(handshake, uint, 0644);
MODULE_PARM_DESC(handshake, "0=send crafted msg right after open, 1=DM version handshake first, 2=version+caps report");

static unsigned int send_on_probe = 1;
module_param(send_on_probe, uint, 0644);
static unsigned int repeats = 1;
module_param(repeats, uint, 0644);
static unsigned int interval_ms;
module_param(interval_ms, uint, 0644);

static unsigned int require_instance = 1;
module_param(require_instance, uint, 0644);
MODULE_PARM_DESC(require_instance, "only bind when dev_instance == 1eccfd72-4b41-45ef-b73a-4a6e44c12924");

/* ---- status (read-only) ------------------------------------------------ */
static unsigned int opened;
module_param(opened, uint, 0444);
static unsigned int rx_count;
module_param(rx_count, uint, 0444);
static unsigned int last_rx_len;
module_param(last_rx_len, uint, 0444);
static unsigned int last_rx_type;
module_param(last_rx_type, uint, 0444);
static unsigned int sent_count;
module_param(sent_count, uint, 0444);
static int last_send_ret = -9999;
module_param(last_send_ret, int, 0444);
static unsigned int recv_len;
module_param(recv_len, uint, 0444);
static unsigned int reply_msg_type;
module_param(reply_msg_type, uint, 0444);
static unsigned int reply_status;
module_param(reply_status, uint, 0444);
static char reply_head_hex[129] = "";
module_param_string(reply_head_hex, reply_head_hex, sizeof(reply_head_hex), 0444);

/* ---- device state ------------------------------------------------------ */
struct dm_dev {
	struct hv_device *hdev;
	bool opened;
	u8 *tx;
	u8 *rx;
	struct completion rx_done;
	atomic_t reqid;
};

static struct dm_dev *dm_cur;
static DEFINE_MUTEX(dm_lock);

static const guid_t dm_instance_guid =
	GUID_INIT(0x1eccfd72, 0x4b41, 0x45ef, 0xb7, 0x3a, 0x4a, 0x6e, 0x44, 0xc1, 0x29, 0x24);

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

static void dm_log_rx(struct dm_dev *d, u32 bytes)
{
	struct dm_header *h = (struct dm_header *)d->rx;
	u32 n = min_t(u32, bytes, 64), pos = 0, i;

	rx_count++;
	last_rx_len = bytes;
	recv_len = bytes;
	last_rx_type = (bytes >= 8) ? le16_to_cpu(h->type) : 0xffffffffu;
	reply_msg_type = last_rx_type;
	reply_status = (bytes >= 12) ? le32_to_cpu(*(__le32 *)(d->rx + 8)) : 0;
	reply_head_hex[0] = '\0';
	for (i = 0; i < n && pos + 2 < sizeof(reply_head_hex); i++)
		pos += scnprintf(reply_head_hex + pos, sizeof(reply_head_hex) - pos,
				 "%02x", d->rx[i]);
	pr_info(DRV_NAME ": rx %u bytes dm_type=%u dm_size=%u trans_id=%u\n",
		bytes, (bytes >= 8) ? le16_to_cpu(h->type) : 0xffffffffu,
		(bytes >= 8) ? le16_to_cpu(h->size) : 0xffffffffu,
		(bytes >= 8) ? le32_to_cpu(h->trans_id) : 0xffffffffu);
	print_hex_dump(KERN_INFO, DRV_NAME " rx: ", DUMP_PREFIX_OFFSET,
		       16, 1, d->rx, min_t(u32, bytes, 256), false);
}

static void dm_onchannel(void *ctx)
{
	struct dm_dev *d = ctx;
	u32 bytes;
	u64 reqid;
	int ret;

	do {
		bytes = 0;
		reqid = 0;
		ret = vmbus_recvpacket(d->hdev->channel, d->rx, MAX_PKT,
				       &bytes, &reqid);
		if (bytes > 0) {
			dm_log_rx(d, bytes);
			complete(&d->rx_done);
		}
	} while (bytes > 0 && ret == 0);
}

static u32 dm_build_payload(u8 *out)
{
	u32 plen = payload_len;
	int n;

	if (payload_hex && payload_hex[0]) {
		n = hex_to_bytes(payload_hex, out, MAX_PAYLOAD);
		return n > 0 ? (u32)n : 0;
	}

	switch (msg_type) {
	case DM_VERSION_REQUEST: {
		struct dm_version_request *m = (void *)(out - sizeof(struct dm_header));
		if (!plen)
			plen = sizeof(*m) - sizeof(struct dm_header);
		m->version.version = cpu_to_le32(dm_version);
		m->is_last_attempt = is_last_attempt ? 1 : 0;
		m->reservedz = 0;
		break;
	}
	case DM_VERSION_RESPONSE: {
		struct dm_version_response *m = (void *)(out - sizeof(struct dm_header));
		if (!plen)
			plen = sizeof(*m) - sizeof(struct dm_header);
		m->is_accepted = 1;
		m->reservedz = 0;
		break;
	}
	case DM_CAPABILITIES_REPORT: {
		struct dm_capabilities *m = (void *)(out - sizeof(struct dm_header));
		if (!plen)
			plen = sizeof(*m) - sizeof(struct dm_header);
		m->caps.caps = cpu_to_le64(caps);
		m->min_page_cnt = cpu_to_le64(min_page_cnt);
		m->max_page_number = cpu_to_le64(max_page_number);
		break;
	}
	case DM_CAPABILITIES_RESPONSE: {
		struct dm_capabilities_resp_msg *m = (void *)(out - sizeof(struct dm_header));
		if (!plen)
			plen = sizeof(*m) - sizeof(struct dm_header);
		m->is_accepted = 1;
		m->reservedz = 0;
		break;
	}
	case DM_STATUS_REPORT: {
		struct dm_status *m = (void *)(out - sizeof(struct dm_header));
		if (!plen)
			plen = sizeof(*m) - sizeof(struct dm_header);
		m->num_avail = cpu_to_le64(st_num_avail);
		m->num_committed = cpu_to_le64(st_num_committed);
		m->page_file_size = cpu_to_le64(st_page_file_size);
		m->zero_free = cpu_to_le64(st_zero_free);
		m->page_file_writes = cpu_to_le32(st_page_file_writes);
		m->io_diff = cpu_to_le32(st_io_diff);
		break;
	}
	case DM_BALLOON_RESPONSE: {
		struct dm_balloon_response *m = (void *)(out - sizeof(struct dm_header));
		u32 cnt = range_count;
		u32 maxcnt = (MAX_PAYLOAD - 8) / sizeof(union dm_mem_page_range);
		u32 i;

		if (cnt > maxcnt)
			cnt = maxcnt;
		if (!plen)
			plen = 8 + cnt * sizeof(union dm_mem_page_range);
		m->reservedz = cpu_to_le32(br_reservedz);
		m->more_pages = br_more_pages ? 1 : 0;
		m->range_count = cnt;
		for (i = 0; i < cnt; i++) {
			union dm_mem_page_range r;
			u64 sp, pc;

			if (range_pattern == 1) {
				sp = range_start;
				pc = range_page_cnt;
			} else if (range_pattern == 2) {
				sp = range_start;
				pc = (u32)(range_page_cnt + i);
			} else {
				sp = range_start + (u64)range_stride * i;
				pc = range_page_cnt;
			}
			r.page_range = 0;
			r.finfo.start_page = sp & 0xFFFFFFFFFFULL;
			r.finfo.page_cnt = pc & 0xFFFFFFULL;
			m->range_array[i] = r;
		}
		break;
	}
	case DM_UNBALLOON_RESPONSE: {
		plen = 0;
		break;
	}
	case DM_MEM_HOT_ADD_RESPONSE: {
		struct dm_hot_add_response *m = (void *)(out - sizeof(struct dm_header));
		if (!plen)
			plen = sizeof(*m) - sizeof(struct dm_header);
		m->page_count = cpu_to_le32(ha_page_count);
		m->result = cpu_to_le32(ha_result);
		break;
	}
	default:
		/* unknown type: payload_len zero bytes (or 0) */
		break;
	}
	if (plen > MAX_PAYLOAD)
		plen = MAX_PAYLOAD;
	return plen;
}

static int dm_send_locked(struct dm_dev *d)
{
	struct dm_header *h;
	u32 plen, total;
	u64 reqid;
	int ret;

	if (!d || !d->opened)
		return -ENODEV;

	memset(d->tx, 0, MAX_PKT);
	plen = dm_build_payload(d->tx + 8);
	total = wire_len ? wire_len : 8 + plen;
	if (total > MAX_PKT)
		total = MAX_PKT;
	if (total < 1)
		total = 1;

	h = (struct dm_header *)d->tx;
	h->type = cpu_to_le16((u16)msg_type);
	h->size = cpu_to_le16((u16)(declared_size ? declared_size : 8 + plen));
	h->trans_id = trans_id ? cpu_to_le32(trans_id) : (u32)atomic_inc_return(&d->reqid);

	reqid = (u64)atomic_read(&d->reqid);
	ret = vmbus_sendpacket(d->hdev->channel, d->tx, total, reqid,
			       VM_PKT_DATA_INBAND, send_flags);
	last_send_ret = ret;
	sent_count++;
	pr_info(DRV_NAME ": send type=%u size=%u trans_id=%u wire_len=%u payload=%u ret=%d\n",
		le16_to_cpu(h->type), le16_to_cpu(h->size), le32_to_cpu(h->trans_id),
		total, plen, ret);
	return ret;
}

static int dm_send_locked_retries(struct dm_dev *d)
{
	unsigned int i;
	int ret = 0;

	for (i = 0; i < (repeats ? repeats : 1); i++) {
		ret = dm_send_locked(d);
		if (ret)
			break;
		if (interval_ms && i + 1 < repeats)
			msleep(interval_ms);
	}
	return ret;
}

static int dm_wait_rx(struct dm_dev *d, unsigned int timeout_ms)
{
	unsigned long t;

	t = wait_for_completion_timeout(&d->rx_done, msecs_to_jiffies(timeout_ms));
	if (!t) {
		pr_warn(DRV_NAME ": timeout waiting for host response (%u ms)\n",
			timeout_ms);
		return -ETIMEDOUT;
	}
	return 0;
}

/* Version / capabilities handshake mirroring hv_balloon.c */
static void dm_handshake(struct dm_dev *d)
{
	unsigned int saved_type = msg_type;
	unsigned int saved_len = payload_len;
	unsigned int saved_decl = declared_size;
	unsigned int saved_wire = wire_len;
	char *saved_hex = payload_hex;
	unsigned int saved_tid = trans_id;

	payload_hex = NULL;
	payload_len = 0;
	declared_size = 0;
	wire_len = 0;
	trans_id = 0;

	msg_type = DM_VERSION_REQUEST;
	dm_version = DYNMEM_PROTOCOL_VERSION_WIN10;
	reinit_completion(&d->rx_done);
	dm_send_locked(d);
	if (!dm_wait_rx(d, 10000)) {
		pr_info(DRV_NAME ": version response: len=%u accepted_bit=%u\n",
			last_rx_len,
			last_rx_len >= 16 ? (unsigned int)(d->rx[8] & 1) : 0);
	}

	if (handshake >= 2) {
		msg_type = DM_CAPABILITIES_REPORT;
		caps = 0x1f;
		min_page_cnt = 0;
		max_page_number = ~0ULL;
		reinit_completion(&d->rx_done);
		dm_send_locked(d);
		if (!dm_wait_rx(d, 10000))
			pr_info(DRV_NAME ": capabilities response: len=%u accepted_bit=%u\n",
				last_rx_len,
				last_rx_len >= 16 ? (unsigned int)(d->rx[8] & 1) : 0);
	}

	msg_type = saved_type;
	payload_len = saved_len;
	declared_size = saved_decl;
	wire_len = saved_wire;
	payload_hex = saved_hex;
	trans_id = saved_tid;
}

static int hvballoon_probe(struct hv_device *hdev,
			   const struct hv_vmbus_device_id *dev_id)
{
	struct dm_dev *d;
	int ret;

	if (require_instance && !guid_equal(&hdev->dev_instance, &dm_instance_guid)) {
		pr_info(DRV_NAME ": skipping device, instance mismatch\n");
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
	init_completion(&d->rx_done);
	atomic_set(&d->reqid, 0);

	mutex_lock(&dm_lock);
	dm_cur = d;
	mutex_unlock(&dm_lock);
	hv_set_drvdata(hdev, d);

	hdev->channel->max_pkt_size = MAX_PKT;
	ret = vmbus_open(hdev->channel, RING_BUFSIZE, RING_BUFSIZE,
			 NULL, 0, dm_onchannel, d);
	if (ret) {
		pr_err(DRV_NAME ": vmbus_open failed (%d)\n", ret);
		goto err_unset;
	}
	d->opened = true;
	opened = 1;
	pr_info(DRV_NAME ": channel opened: if_type=%pUl if_instance=%pUl mmio_megabytes=%u\n",
		&hdev->channel->offermsg.offer.if_type,
		&hdev->channel->offermsg.offer.if_instance,
		hdev->channel->offermsg.offer.mmio_megabytes);

	mutex_lock(&dm_lock);
	if (handshake)
		dm_handshake(d);
	if (send_on_probe)
		ret = dm_send_locked_retries(d);
	mutex_unlock(&dm_lock);
	if (ret)
		pr_warn(DRV_NAME ": initial crafted send failed (%d); channel stays open for trigger\n",
			ret);
	return 0;

err_unset:
	hv_set_drvdata(hdev, NULL);
	mutex_lock(&dm_lock);
	if (dm_cur == d)
		dm_cur = NULL;
	mutex_unlock(&dm_lock);
	kfree(d->tx);
	kfree(d->rx);
	kfree(d);
	return ret;
}

static void hvballoon_remove(struct hv_device *hdev)
{
	struct dm_dev *d = hv_get_drvdata(hdev);

	if (!d)
		return;
	mutex_lock(&dm_lock);
	if (d->opened) {
		vmbus_close(hdev->channel);
		d->opened = false;
		opened = 0;
	}
	if (dm_cur == d)
		dm_cur = NULL;
	hv_set_drvdata(hdev, NULL);
	mutex_unlock(&dm_lock);
	kfree(d->tx);
	kfree(d->rx);
	kfree(d);
	pr_info(DRV_NAME ": removed\n");
}

/* trigger: echo 1 > /sys/module/hv_balloon_fuzz/parameters/trigger */
static int trigger_set(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	struct dm_dev *d;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (!v)
		return 0;

	mutex_lock(&dm_lock);
	d = dm_cur;
	ret = d ? dm_send_locked_retries(d) : -ENODEV;
	mutex_unlock(&dm_lock);
	return ret;
}

static int hvlab_fuzz_exec(struct hvlab_fuzz_cmd *cmd, u8 *in, u8 *out)
{
	struct dm_dev *d;
	u32 n = min_t(u32, cmd->payload_len, MAX_PKT);
	int ret = 0;

	mutex_lock(&dm_lock);
	d = dm_cur;
	if (!d || !d->opened) {
		mutex_unlock(&dm_lock);
		return -ENODEV;
	}
	if (cmd->op == 1 && n > 0) {
		memset(d->tx, 0, MAX_PKT);
		memcpy(d->tx, in, n);
		reinit_completion(&d->rx_done);
		ret = vmbus_sendpacket(d->hdev->channel, d->tx, n,
				       (u64)atomic_inc_return(&d->reqid),
				       VM_PKT_DATA_INBAND, send_flags);
		last_send_ret = ret;
		sent_count++;
	} else if (cmd->hdr_words >= 4) {
		msg_type = cmd->hdr[0];
		declared_size = cmd->hdr[1];
		wire_len = cmd->hdr[2];
		dm_version = cmd->hdr[3];
		ret = dm_send_locked_retries(d);
	} else {
		reinit_completion(&d->rx_done);
		ret = dm_send_locked_retries(d);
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
	mutex_unlock(&dm_lock);
	return ret < 0 ? ret : 0;
}

static int hvlab_fuzz_race(struct hvlab_fuzz_cmd *cmd, u8 *in, u8 *out)
{
	return -EOPNOTSUPP;
}

#include "hvlab_fuzz_dev.h"

static const struct kernel_param_ops trigger_ops = {
	.set = trigger_set,
	.get = param_get_uint,
};
static unsigned int trigger_val;
module_param_cb(trigger, &trigger_ops, &trigger_val, 0644);
MODULE_PARM_DESC(trigger, "write 1 to send the crafted message now with the current parameters");

static const struct hv_vmbus_device_id hvballoon_id_table[] = {
	{ HV_DM_GUID },
	{ }
};
MODULE_DEVICE_TABLE(vmbus, hvballoon_id_table);

static struct hv_driver hvballoon_driver = {
	.name = DRV_NAME,
	.id_table = hvballoon_id_table,
	.probe = hvballoon_probe,
	.remove = hvballoon_remove,
	.driver = {
		.probe_type = PROBE_PREFER_ASYNCHRONOUS,
	},
};

static int __init hvballoon_init(void)
{
	int dev_ret;

	pr_info(DRV_NAME ": loaded (msg_type=%u handshake=%u send_on_probe=%u)\n",
		msg_type, handshake, send_on_probe);
	dev_ret = hvlab_fuzz_dev_init();
	if (dev_ret)
		pr_warn(DRV_NAME ": /dev/hvlab_fuzz registration failed (%d)\n", dev_ret);
	return vmbus_driver_register(&hvballoon_driver);
}

static void __exit hvballoon_exit(void)
{
	vmbus_driver_unregister(&hvballoon_driver);
	hvlab_fuzz_dev_exit();
	pr_info(DRV_NAME ": unloaded\n");
}

module_init(hvballoon_init);
module_exit(hvballoon_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("ARTEX lab");
MODULE_DESCRIPTION("Hyper-V Dynamic Memory VMBus channel fuzz harness (lab only, unsigned)");
