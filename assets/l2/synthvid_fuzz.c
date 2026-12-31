// SPDX-License-Identifier: GPL-2.0
/*
 * synthvid_fuzz.c - ARTEX Hyper-V lab test module (HVLab-L2, kernel 6.8.0-139-generic)
 *
 * Purpose (hypothesis H5 / intent 548):
 *   Bind as a VMBus client driver to the synthetic video device
 *   (if_type GUID da0a7802-e377-4aac-8e77-0558eb1073f8,
 *    instance 5620e0c7-8062-4dce-aeb7-520c7ef76171), open the channel with
 *   vmbus_open() and send Synthvid messages whose type, declared size, wire
 *   length, VRAM GPA, EDID, cursor and raw payload are fully controlled from
 *   module parameters.  Re-send at runtime through the "trigger" parameter.
 *
 *   This module is UNSIGNED and is meant for the isolated lab only; with
 *   SecureBoot + lockdown=integrity active the guest kernel rejects it.
 *
 * Protocol definitions follow drivers/gpu/drm/hyperv/hyperv_drm_proto.c
 * (Linux 6.8, GPL-2.0-only).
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
#include "hvlab_fuzz_ioctl.h"
#define SYNTHVID_VERSION(major, minor) ((((u32)(minor)) << 16) | ((u32)(major)))

#define DRV_NAME	"synthvid_fuzz"
#define RING_BUFSIZE	(256 * 1024)
#define MAX_PKT		0x4000		/* VMBUS_MAX_PACKET_SIZE (hyperv_drm) */
#define MAX_PAYLOAD	(MAX_PKT - 16)

/* Synthvid message types (hyperv_drm_proto.c enum synthvid_msg_type) */
#define SV_ERROR			0
#define SV_VERSION_REQUEST		1
#define SV_VERSION_RESPONSE		2
#define SV_VRAM_LOCATION		3
#define SV_VRAM_LOCATION_ACK		4
#define SV_SITUATION_UPDATE		5
#define SV_SITUATION_UPDATE_ACK		6
#define SV_POINTER_POSITION		7
#define SV_POINTER_SHAPE		8
#define SV_FEATURE_CHANGE		9
#define SV_DIRT				10
#define SV_RESOLUTION_REQUEST		13
#define SV_RESOLUTION_RESPONSE		14

#define PIPE_MSG_DATA	1

/* Wire structures (all __packed, little-endian, from hyperv_drm_proto.c) */
struct sv_pipe_hdr {
	__le32 type;
	__le32 size;
} __packed;

struct sv_vid_hdr {
	__le32 type;
	__le32 size;	/* size of this header + payload after this field */
} __packed;

struct sv_version_req {
	__le32 version;
} __packed;

struct sv_version_resp {
	__le32 version;
	u8 is_accepted;
	u8 max_video_outputs;
} __packed;

struct sv_vram_location {
	__le64 user_ctx;
	u8 is_vram_gpa_specified;
	__le64 vram_gpa;
} __packed;

struct sv_vram_location_ack {
	__le64 user_ctx;
} __packed;

struct sv_video_output_situation {
	u8 active;
	__le32 vram_offset;
	u8 depth_bits;
	__le32 width_pixels;
	__le32 height_pixels;
	__le32 pitch_bytes;
} __packed;

struct sv_situation_update {
	__le64 user_ctx;
	u8 video_output_count;
	struct sv_video_output_situation video_output[1];
} __packed;

struct sv_situation_update_ack {
	__le64 user_ctx;
} __packed;

struct sv_pointer_position {
	u8 is_visible;
	u8 video_output;
	__le32 image_x;
	__le32 image_y;
} __packed;

struct sv_pointer_shape {
	u8 part_idx;
	u8 is_argb;
	__le32 width;
	__le32 height;
	__le32 hot_x;
	__le32 hot_y;
	u8 data[4];
} __packed;

struct sv_feature_change {
	u8 is_dirt_needed;
	u8 is_ptr_pos_needed;
	u8 is_ptr_shape_needed;
	u8 is_situ_needed;
} __packed;

struct sv_rect {
	__le32 x1, y1, x2, y2;
} __packed;

struct sv_dirt {
	u8 video_output;
	u8 dirt_count;
	struct sv_rect rect[1];
} __packed;

struct sv_resolution_req {
	u8 maximum_resolution_count;
} __packed;

struct sv_screen_info {
	__le16 width;
	__le16 height;
} __packed;

struct sv_resolution_resp {
	u8 edid_block[128];
	u8 resolution_count;
	u8 default_resolution_index;
	u8 is_standard;
	struct sv_screen_info supported_resolution[64];
} __packed;

/* ---- module parameters: message shape ---------------------------------- */
static unsigned int msg_type = SV_VERSION_REQUEST;
module_param(msg_type, uint, 0644);
MODULE_PARM_DESC(msg_type, "Synthvid vid_hdr.type (1=VERSION_REQ,3=VRAM,5=SITUATION,7=PTR_POS,8=PTR_SHAPE,9=FEATURE,10=DIRT,13=RES_REQ,14=RES_RESP)");

static unsigned int declared_size;	/* vid_hdr.size, 0 = 8 + payload_len */
module_param(declared_size, uint, 0644);
MODULE_PARM_DESC(declared_size, "vid_hdr.size field value (0 = automatic 8 + payload length)");

static unsigned int wire_len;		/* bytes passed to vmbus_sendpacket, 0 = 8 + vid_hdr.size */
module_param(wire_len, uint, 0644);
MODULE_PARM_DESC(wire_len, "total bytes sent to vmbus_sendpacket incl. 8-byte pipe hdr (0 = 8 + declared_size)");

static unsigned int payload_len;	/* 0 = automatic per msg_type */
module_param(payload_len, uint, 0644);
MODULE_PARM_DESC(payload_len, "payload bytes after the 16-byte header (0 = automatic per msg_type)");

static char *payload_hex;
module_param(payload_hex, charp, 0644);
MODULE_PARM_DESC(payload_hex, "raw hex payload placed after the 16-byte header (overrides typed payload)");

static unsigned int send_flags;
module_param(send_flags, uint, 0644);
MODULE_PARM_DESC(send_flags, "flags argument of vmbus_sendpacket (default 0)");

/* Wire encoding is (minor << 16) | major: SYNTHVID_VERSION(3,5) = 0x00050003. */
static unsigned int sv_version = 0x00050003;
module_param(sv_version, uint, 0644);
MODULE_PARM_DESC(sv_version, "version value for VERSION_REQUEST / VERSION_RESPONSE (default 0x00050003 = SYNTHVID_VERSION(3,5)); 3.2=0x00020003, 5.3=0x00030005");

/* ---- typed field parameters -------------------------------------------- */
static unsigned long long user_ctx;
module_param(user_ctx, ullong, 0644);
static unsigned long long vram_gpa;
module_param(vram_gpa, ullong, 0644);
static unsigned int vram_gpa_specified = 1;
module_param(vram_gpa_specified, uint, 0644);

static unsigned int situ_active = 1;
module_param(situ_active, uint, 0644);
static unsigned int situ_vram_offset;
module_param(situ_vram_offset, uint, 0644);
static unsigned int situ_depth_bits = 32;
module_param(situ_depth_bits, uint, 0644);
static unsigned int situ_width = 800;
module_param(situ_width, uint, 0644);
static unsigned int situ_height = 600;
module_param(situ_height, uint, 0644);
static unsigned int situ_pitch = 3200;
module_param(situ_pitch, uint, 0644);

static unsigned int ptr_is_visible = 1;
module_param(ptr_is_visible, uint, 0644);
static unsigned int ptr_video_output;
module_param(ptr_video_output, uint, 0644);
static int ptr_image_x;
module_param(ptr_image_x, int, 0644);
static int ptr_image_y;
module_param(ptr_image_y, int, 0644);

static int cur_part_idx = -1;		/* SYNTHVID_CURSOR_COMPLETE */
module_param(cur_part_idx, int, 0644);
static unsigned int cur_is_argb = 1;
module_param(cur_is_argb, uint, 0644);
static unsigned int cur_width = 1;
module_param(cur_width, uint, 0644);
static unsigned int cur_height = 1;
module_param(cur_height, uint, 0644);
static unsigned int cur_hot_x;
module_param(cur_hot_x, uint, 0644);
static unsigned int cur_hot_y;
module_param(cur_hot_y, uint, 0644);
static char *cur_data_hex;
module_param(cur_data_hex, charp, 0644);
MODULE_PARM_DESC(cur_data_hex, "hex cursor pixel bytes appended after the 18-byte pointer_shape header");

static unsigned int feature_dirt_needed = 1;
module_param(feature_dirt_needed, uint, 0644);
static unsigned int feature_ptr_pos_needed;
module_param(feature_ptr_pos_needed, uint, 0644);
static unsigned int feature_ptr_shape_needed;
module_param(feature_ptr_shape_needed, uint, 0644);
static unsigned int feature_situ_needed;
module_param(feature_situ_needed, uint, 0644);

static unsigned int dirt_video_output;
module_param(dirt_video_output, uint, 0644);
static unsigned int dirt_count = 1;
module_param(dirt_count, uint, 0644);
static int rect_x1, rect_y1 = 1, rect_x2 = 100, rect_y2 = 100;
module_param(rect_x1, int, 0644);
module_param(rect_y1, int, 0644);
module_param(rect_x2, int, 0644);
module_param(rect_y2, int, 0644);

static unsigned int res_max_count = 64;
module_param(res_max_count, uint, 0644);
static unsigned int res_count;
module_param(res_count, uint, 0644);
static unsigned int res_default_index;
module_param(res_default_index, uint, 0644);
static unsigned int res_is_standard;
module_param(res_is_standard, uint, 0644);
static unsigned int res_width = 1024;
module_param(res_width, uint, 0644);
static unsigned int res_height = 768;
module_param(res_height, uint, 0644);
static char *edid_hex;
module_param(edid_hex, charp, 0644);
MODULE_PARM_DESC(edid_hex, "up to 128 EDID bytes (hex) placed in RESOLUTION_RESPONSE.edid_block");

/* ---- behaviour parameters ---------------------------------------------- */
static unsigned int handshake;		/* 0=off, 1=VERSION_REQUEST, 2=+RESOLUTION_REQUEST */
module_param(handshake, uint, 0644);
MODULE_PARM_DESC(handshake, "0=send crafted msg right after open, 1=version handshake first, 2=version+resolution request");

static unsigned int send_on_probe = 1;
module_param(send_on_probe, uint, 0644);
static unsigned int repeats = 1;
module_param(repeats, uint, 0644);
static unsigned int interval_ms;
module_param(interval_ms, uint, 0644);

static unsigned int require_instance = 1;
module_param(require_instance, uint, 0644);
MODULE_PARM_DESC(require_instance, "only bind when dev_instance == 5620e0c7-8062-4dce-aeb7-520c7ef76171");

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
/* Phase 0-3: structured VSP reply feedback (always surfaced in result JSON). */
static unsigned int recv_len;
module_param(recv_len, uint, 0444);
static unsigned int reply_msg_type;
module_param(reply_msg_type, uint, 0444);
static unsigned int reply_status;
module_param(reply_status, uint, 0444);
static char reply_head_hex[129] = "";
module_param_string(reply_head_hex, reply_head_hex, sizeof(reply_head_hex), 0444);

/* ---- device state ------------------------------------------------------ */
struct sv_dev {
	struct hv_device *hdev;
	bool opened;
	u8 *tx;
	u8 *rx;
	struct completion rx_done;
	atomic64_t reqid;
};

static struct sv_dev *sv_cur;
static DEFINE_MUTEX(sv_lock);

static const guid_t sv_instance_guid =
	GUID_INIT(0x5620e0c7, 0x8062, 0x4dce, 0xae, 0xb7, 0x52, 0x0c, 0x7e, 0xf7, 0x61, 0x71);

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

static void sv_log_rx(struct sv_dev *d, u32 bytes)
{
	struct sv_vid_hdr *vh = (struct sv_vid_hdr *)(d->rx + 8);
	u32 n = min_t(u32, bytes, 64);
	u32 i, pos = 0;

	rx_count++;
	last_rx_len = bytes;
	recv_len = bytes;
	last_rx_type = (bytes >= 16) ? le32_to_cpu(vh->type) : 0xffffffffu;
	reply_msg_type = (bytes >= 16) ? le32_to_cpu(vh->type) : 0xffffffffu;
	/* VERSION_RESPONSE: byte 20 is is_accepted; other answers expose the
	 * first status/type-bearing word after the pipe header. */
	if (reply_msg_type == 2 && bytes >= 21)
		reply_status = (u32)d->rx[20];
	else if (bytes >= 16)
		reply_status = le32_to_cpu(*(__le32 *)(d->rx + 12));
	else
		reply_status = 0xffffffffu;
	reply_head_hex[0] = '\0';
	for (i = 0; i < n && pos + 2 < sizeof(reply_head_hex); i++)
		pos += scnprintf(reply_head_hex + pos, sizeof(reply_head_hex) - pos, "%02x", d->rx[i]);
	pr_info(DRV_NAME ": rx %u bytes vid_type=%u vid_size=%u status=%u\n",
		bytes, (bytes >= 16) ? le32_to_cpu(vh->type) : 0xffffffffu,
		(bytes >= 16) ? le32_to_cpu(vh->size) : 0xffffffffu,
		reply_status);
	print_hex_dump(KERN_INFO, DRV_NAME " rx: ", DUMP_PREFIX_OFFSET,
		       16, 1, d->rx, min_t(u32, bytes, 256), false);
}

static void sv_onchannel(void *ctx)
{
	struct sv_dev *d = ctx;
	u32 bytes;
	u64 reqid;
	int ret;

	do {
		bytes = 0;
		reqid = 0;
		ret = vmbus_recvpacket(d->hdev->channel, d->rx, MAX_PKT,
				       &bytes, &reqid);
		if (bytes > 0) {
			sv_log_rx(d, bytes);
			complete(&d->rx_done);
		}
	} while (bytes > 0 && ret == 0);
}

static u32 sv_build_payload(u8 *out)
{
	u32 plen = payload_len;
	int n;

	if (payload_hex && payload_hex[0]) {
		n = hex_to_bytes(payload_hex, out, MAX_PAYLOAD);
		return n > 0 ? (u32)n : 0;
	}

	switch (msg_type) {
	case SV_VERSION_REQUEST: {
		struct sv_version_req *m = (void *)out;
		if (!plen)
			plen = sizeof(*m);
		m->version = cpu_to_le32(sv_version);
		break;
	}
	case SV_VERSION_RESPONSE: {
		struct sv_version_resp *m = (void *)out;
		if (!plen)
			plen = sizeof(*m);
		m->version = cpu_to_le32(sv_version);
		m->is_accepted = 1;
		m->max_video_outputs = 1;
		break;
	}
	case SV_VRAM_LOCATION: {
		struct sv_vram_location *m = (void *)out;
		if (!plen)
			plen = sizeof(*m);
		m->user_ctx = cpu_to_le64(user_ctx);
		m->is_vram_gpa_specified = vram_gpa_specified ? 1 : 0;
		m->vram_gpa = cpu_to_le64(vram_gpa);
		break;
	}
	case SV_VRAM_LOCATION_ACK:
	case SV_SITUATION_UPDATE_ACK: {
		struct sv_vram_location_ack *m = (void *)out;
		if (!plen)
			plen = sizeof(*m);
		m->user_ctx = cpu_to_le64(user_ctx);
		break;
	}
	case SV_SITUATION_UPDATE: {
		struct sv_situation_update *m = (void *)out;
		if (!plen)
			plen = sizeof(*m);
		m->user_ctx = cpu_to_le64(user_ctx);
		m->video_output_count = 1;
		m->video_output[0].active = situ_active ? 1 : 0;
		m->video_output[0].vram_offset = cpu_to_le32(situ_vram_offset);
		m->video_output[0].depth_bits = situ_depth_bits;
		m->video_output[0].width_pixels = cpu_to_le32(situ_width);
		m->video_output[0].height_pixels = cpu_to_le32(situ_height);
		m->video_output[0].pitch_bytes = cpu_to_le32(situ_pitch);
		break;
	}
	case SV_POINTER_POSITION: {
		struct sv_pointer_position *m = (void *)out;
		if (!plen)
			plen = sizeof(*m);
		m->is_visible = ptr_is_visible ? 1 : 0;
		m->video_output = ptr_video_output;
		m->image_x = cpu_to_le32((u32)ptr_image_x);
		m->image_y = cpu_to_le32((u32)ptr_image_y);
		break;
	}
	case SV_POINTER_SHAPE: {
		struct sv_pointer_shape *m = (void *)out;
		u32 data_len;

		if (payload_len) {
			data_len = plen > sizeof(*m) ? plen - sizeof(*m) : 0;
			if (cur_data_hex && cur_data_hex[0] && data_len)
				hex_to_bytes(cur_data_hex, m->data,
					     min_t(u32, data_len, MAX_PAYLOAD - sizeof(*m)));
		} else if (cur_data_hex && cur_data_hex[0]) {
			n = hex_to_bytes(cur_data_hex, m->data,
					 MAX_PAYLOAD - sizeof(*m));
			data_len = n > 0 ? (u32)n : 0;
			plen = sizeof(*m) + data_len;
		} else {
			data_len = 4;
			m->data[0] = 0; m->data[1] = 1; m->data[2] = 1; m->data[3] = 1;
			plen = sizeof(*m) + data_len;
		}
		m->part_idx = (u8)cur_part_idx;
		m->is_argb = cur_is_argb ? 1 : 0;
		m->width = cpu_to_le32(cur_width);
		m->height = cpu_to_le32(cur_height);
		m->hot_x = cpu_to_le32(cur_hot_x);
		m->hot_y = cpu_to_le32(cur_hot_y);
		break;
	}
	case SV_FEATURE_CHANGE: {
		struct sv_feature_change *m = (void *)out;
		if (!plen)
			plen = sizeof(*m);
		m->is_dirt_needed = feature_dirt_needed ? 1 : 0;
		m->is_ptr_pos_needed = feature_ptr_pos_needed ? 1 : 0;
		m->is_ptr_shape_needed = feature_ptr_shape_needed ? 1 : 0;
		m->is_situ_needed = feature_situ_needed ? 1 : 0;
		break;
	}
	case SV_DIRT: {
		struct sv_dirt *m = (void *)out;
		u32 cnt = dirt_count > 64 ? 64 : dirt_count;
		u32 i;

		if (!plen)
			plen = 2 + cnt * sizeof(struct sv_rect);
		m->video_output = dirt_video_output;
		m->dirt_count = (u8)cnt;
		for (i = 0; i < cnt; i++) {
			m->rect[i].x1 = cpu_to_le32((u32)rect_x1);
			m->rect[i].y1 = cpu_to_le32((u32)rect_y1);
			m->rect[i].x2 = cpu_to_le32((u32)rect_x2);
			m->rect[i].y2 = cpu_to_le32((u32)rect_y2);
		}
		break;
	}
	case SV_RESOLUTION_REQUEST: {
		struct sv_resolution_req *m = (void *)out;
		if (!plen)
			plen = sizeof(*m);
		m->maximum_resolution_count = (u8)res_max_count;
		break;
	}
	case SV_RESOLUTION_RESPONSE: {
		struct sv_resolution_resp *m = (void *)out;
		u32 cnt = res_count > 64 ? 64 : res_count;
		u32 i;

		if (!plen)
			plen = 131 + cnt * sizeof(struct sv_screen_info);
		if (edid_hex && edid_hex[0])
			hex_to_bytes(edid_hex, m->edid_block, 128);
		m->resolution_count = (u8)cnt;
		m->default_resolution_index = (u8)res_default_index;
		m->is_standard = res_is_standard ? 1 : 0;
		for (i = 0; i < cnt; i++) {
			m->supported_resolution[i].width = cpu_to_le16((u16)res_width);
			m->supported_resolution[i].height = cpu_to_le16((u16)res_height);
		}
		break;
	}
	default:
		/* unknown type: payload_len zeros (or 0) */
		break;
	}
	if (plen > MAX_PAYLOAD)
		plen = MAX_PAYLOAD;
	return plen;
}

static int sv_send_locked(struct sv_dev *d)
{
	struct sv_pipe_hdr *ph;
	struct sv_vid_hdr *vh;
	u32 plen, vsize, total;
	u64 reqid;
	int ret;

	if (!d || !d->opened)
		return -ENODEV;

	memset(d->tx, 0, MAX_PKT);
	plen = sv_build_payload(d->tx + 16);
	vsize = declared_size ? declared_size : 8 + plen;
	total = wire_len ? wire_len : 8 + vsize;
	if (total > MAX_PKT)
		total = MAX_PKT;
	if (total < 1)
		total = 1;

	ph = (struct sv_pipe_hdr *)d->tx;
	vh = (struct sv_vid_hdr *)(d->tx + 8);
	ph->type = cpu_to_le32(PIPE_MSG_DATA);
	ph->size = cpu_to_le32(vsize);
	vh->type = cpu_to_le32(msg_type);
	vh->size = cpu_to_le32(vsize);

	reqid = atomic64_inc_return(&d->reqid);
	ret = vmbus_sendpacket(d->hdev->channel, d->tx, total, reqid,
			       VM_PKT_DATA_INBAND, send_flags);
	last_send_ret = ret;
	sent_count++;
	pr_info(DRV_NAME ": send type=%u declared_size=%u wire_len=%u payload=%u ret=%d\n",
		msg_type, vsize, total, plen, ret);
	return ret;
}

static int sv_send_locked_retries(struct sv_dev *d)
{
	unsigned int i;
	int ret = 0;

	for (i = 0; i < (repeats ? repeats : 1); i++) {
		ret = sv_send_locked(d);
		if (ret)
			break;
		if (interval_ms && i + 1 < repeats)
			msleep(interval_ms);
	}
	return ret;
}

static int sv_wait_rx(struct sv_dev *d, unsigned int timeout_ms)
{
	unsigned long t;

	reinit_completion(&d->rx_done);
	t = wait_for_completion_timeout(&d->rx_done, msecs_to_jiffies(timeout_ms));
	if (!t) {
		pr_warn(DRV_NAME ": timeout waiting for host response (%u ms)\n",
			timeout_ms);
		return -ETIMEDOUT;
	}
	return 0;
}

/* Version / resolution handshake mirroring hyperv_drm_proto.c */
static void sv_handshake(struct sv_dev *d)
{
	unsigned int saved_type = msg_type;
	unsigned int saved_len = payload_len;

	msg_type = SV_VERSION_REQUEST;
	payload_len = 0;
	sv_send_locked(d);
	if (!sv_wait_rx(d, 10000)) {
		pr_info(DRV_NAME ": version response: version=0x%08x accepted=%u max_outputs=%u\n",
			last_rx_len >= 16 ? le32_to_cpu(*(__le32 *)(d->rx + 16)) : 0,
			last_rx_len >= 20 ? d->rx[20] : 0,
			last_rx_len >= 21 ? d->rx[21] : 0);
	}

	if (handshake >= 2) {
		msg_type = SV_RESOLUTION_REQUEST;
		payload_len = 0;
		sv_send_locked(d);
		sv_wait_rx(d, 10000);
	}

	msg_type = saved_type;
	payload_len = saved_len;
}

static int synthvid_probe(struct hv_device *hdev,
			  const struct hv_vmbus_device_id *dev_id)
{
	struct sv_dev *d;
	int ret;

	if (require_instance && !guid_equal(&hdev->dev_instance, &sv_instance_guid)) {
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
	atomic64_set(&d->reqid, 0);

	mutex_lock(&sv_lock);
	sv_cur = d;
	mutex_unlock(&sv_lock);
	hv_set_drvdata(hdev, d);

	ret = vmbus_open(hdev->channel, RING_BUFSIZE, RING_BUFSIZE,
			 NULL, 0, sv_onchannel, d);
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

	mutex_lock(&sv_lock);
	if (handshake)
		sv_handshake(d);
	if (send_on_probe)
		ret = sv_send_locked_retries(d);
	mutex_unlock(&sv_lock);
	if (ret)
		pr_warn(DRV_NAME ": initial crafted send failed (%d); channel stays open for trigger\n",
			ret);
	return 0;

err_unset:
	hv_set_drvdata(hdev, NULL);
	mutex_lock(&sv_lock);
	if (sv_cur == d)
		sv_cur = NULL;
	mutex_unlock(&sv_lock);
	kfree(d->tx);
	kfree(d->rx);
	kfree(d);
	return ret;
}

static void synthvid_remove(struct hv_device *hdev)
{
	struct sv_dev *d = hv_get_drvdata(hdev);

	if (!d)
		return;
	mutex_lock(&sv_lock);
	if (d->opened) {
		vmbus_close(hdev->channel);
		d->opened = false;
		opened = 0;
	}
	if (sv_cur == d)
		sv_cur = NULL;
	hv_set_drvdata(hdev, NULL);
	mutex_unlock(&sv_lock);
	kfree(d->tx);
	kfree(d->rx);
	kfree(d);
	pr_info(DRV_NAME ": removed\n");
}

/* trigger: echo 1 > /sys/module/synthvid_fuzz/parameters/trigger */
static int trigger_set(const char *val, const struct kernel_param *kp)
{
	unsigned int v;
	struct sv_dev *d;
	int ret;

	ret = kstrtouint(val, 0, &v);
	if (ret)
		return ret;
	if (!v)
		return 0;

	mutex_lock(&sv_lock);
	d = sv_cur;
	ret = d ? sv_send_locked_retries(d) : -ENODEV;
	mutex_unlock(&sv_lock);
	return ret;
}

static int hvlab_fuzz_exec(struct hvlab_fuzz_cmd *cmd, u8 *in, u8 *out)
{
	struct sv_dev *d;
	u32 plen = min_t(u32, cmd->payload_len, MAX_PKT);
	u32 reply_n = 0;
	u32 out_cap = cmd->out_len;
	int ret = 0;

	mutex_lock(&sv_lock);
	d = sv_cur;
	if (!d || !d->opened) {
		mutex_unlock(&sv_lock);
		return -ENODEV;
	}
	if (cmd->op == 1 && plen > 0) {
		/* Raw VMBus wire packet path: full 16 KiB packets bypass charp. */
		memset(d->tx, 0, MAX_PKT);
		memcpy(d->tx, in, plen);
		reinit_completion(&d->rx_done);
		ret = vmbus_sendpacket(d->hdev->channel, d->tx, plen,
				       atomic64_inc_return(&d->reqid),
				       VM_PKT_DATA_INBAND, send_flags);
		last_send_ret = ret;
		sent_count++;
	} else if (plen > 0) {
		/* Payload path: hdr[0..3] override msg_type/declared_size/wire_len/sv_version. */
		u32 saved_type = msg_type, saved_decl = declared_size;
		u32 saved_wire = wire_len, saved_ver = sv_version;

		if (cmd->hdr_words >= 1 && cmd->hdr[0])
			msg_type = cmd->hdr[0];
		if (cmd->hdr_words >= 2)
			declared_size = cmd->hdr[1];
		if (cmd->hdr_words >= 3)
			wire_len = cmd->hdr[2];
		if (cmd->hdr_words >= 4)
			sv_version = cmd->hdr[3];
		memset(d->tx, 0, MAX_PKT);
		/* Copy user payload after the 16-byte pipe+vid header. */
		if (plen + 16 <= MAX_PKT)
			memcpy(d->tx + 16, in, plen);
		{
			/* Build headers with the payload already in place by
			 * temporarily reusing the normal sender. */
			struct sv_pipe_hdr *ph = (struct sv_pipe_hdr *)d->tx;
			struct sv_vid_hdr *vh = (struct sv_vid_hdr *)(d->tx + 8);
			u32 vsize = declared_size ? declared_size : 8 + plen;
			u32 total = wire_len ? wire_len : 8 + vsize;
			if (total > MAX_PKT) total = MAX_PKT;
			ph->type = cpu_to_le32(PIPE_MSG_DATA);
			ph->size = cpu_to_le32(vsize);
			vh->type = cpu_to_le32(msg_type);
			vh->size = cpu_to_le32(vsize);
			reinit_completion(&d->rx_done);
			ret = vmbus_sendpacket(d->hdev->channel, d->tx, total,
					       atomic64_inc_return(&d->reqid),
					       VM_PKT_DATA_INBAND, send_flags);
			last_send_ret = ret;
			sent_count++;
		}
		msg_type = saved_type; declared_size = saved_decl;
		wire_len = saved_wire; sv_version = saved_ver;
	} else {
		reinit_completion(&d->rx_done);
		ret = sv_send_locked_retries(d);
	}
	if (!ret && (cmd->flags & HVLAB_F_RECEIVE)) {
		unsigned long left = wait_for_completion_timeout(&d->rx_done,
			msecs_to_jiffies(cmd->timeout_ms ? cmd->timeout_ms : 1000));
		if (!left) {
			ret = -ETIMEDOUT;
		} else {
			reply_n = min_t(u32, last_rx_len, out_cap >= 64 ? 64 : out_cap);
			if (reply_n > 0)
				memcpy(out, d->rx, reply_n);
		}
	}
	mutex_unlock(&sv_lock);
	{
		u32 bytes = last_rx_len;
		if (out_cap >= 64)
			memset(out + reply_n, 0, 64 - reply_n);
		if (out_cap >= 76) {
			memcpy(out + 64, &bytes, sizeof(bytes));
			memcpy(out + 68, &reply_msg_type, sizeof(reply_msg_type));
			memcpy(out + 72, &reply_status, sizeof(reply_status));
			cmd->out_len = max_t(u32, reply_n, 76);
		} else {
			cmd->out_len = reply_n;
		}
	}
	return ret;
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

static const struct hv_vmbus_device_id synthvid_id_table[] = {
	{ HV_SYNTHVID_GUID },
	{ }
};
MODULE_DEVICE_TABLE(vmbus, synthvid_id_table);

static struct hv_driver synthvid_driver = {
	.name = DRV_NAME,
	.id_table = synthvid_id_table,
	.probe = synthvid_probe,
	.remove = synthvid_remove,
	.driver = {
		.probe_type = PROBE_PREFER_ASYNCHRONOUS,
	},
};

static int __init synthvid_init(void)
{
	int dev_ret;

	pr_info(DRV_NAME ": loaded (msg_type=%u handshake=%u send_on_probe=%u sv_version=0x%08x)\n",
		msg_type, handshake, send_on_probe, sv_version);
	dev_ret = hvlab_fuzz_dev_init();
	if (dev_ret)
		pr_warn(DRV_NAME ": /dev/hvlab_fuzz registration failed (%d)\n", dev_ret);
	return vmbus_driver_register(&synthvid_driver);
}

static void __exit synthvid_exit(void)
{
	vmbus_driver_unregister(&synthvid_driver);
	hvlab_fuzz_dev_exit();
	pr_info(DRV_NAME ": unloaded\n");
}

module_init(synthvid_init);
module_exit(synthvid_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("ARTEX lab");
MODULE_DESCRIPTION("Hyper-V Synthvid VMBus channel fuzz harness (lab only, unsigned)");
