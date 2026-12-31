/* SPDX-License-Identifier: GPL-2.0 */
/*
 * hvlab_fuzz_ioctl.h - shared /dev/hvlab_fuzz user/kernel ABI.
 *
 * Every hvlab L2 fuzz module exposes the same miscdevice (/dev/hvlab_fuzz)
 * with a 64 KiB mmap buffer so payloads far beyond the sysfs charp 1024-byte
 * limit (16 KiB VMBus packets, 4 KiB hypercall pages, large SynthVid structs)
 * can be exchanged without -ENOSPC.
 */
#ifndef _HVLAB_FUZZ_IOCTL_H
#define _HVLAB_FUZZ_IOCTL_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define HVLAB_FUZZ_BUF_SIZE 65536U
#define HVLAB_FUZZ_IN_SIZE  32768U
#define HVLAB_FUZZ_OUT_OFF  32768U

/* Common command flags */
#define HVLAB_F_USE_MMAP      (1U << 0)
#define HVLAB_F_RECEIVE       (1U << 1)
#define HVLAB_F_AUTO_GPADL    (1U << 2)
#define HVLAB_F_RESTORE_GUARD (1U << 3)

/* Race modes (HVLAB_IOC_RACE) */
#define HVLAB_RACE_DOUBLE_FETCH      1U
#define HVLAB_RACE_GPADL_TEARDOWN    2U
#define HVLAB_RACE_CHANNEL_LIFECYCLE 3U

struct hvlab_fuzz_cmd {
	__u32 op;          /* module-specific op; 0 = use current parameters */
	__u32 payload_len; /* bytes in input area (<= HVLAB_FUZZ_IN_SIZE) */
	__u32 hdr_words;   /* number of valid u32 words in hdr[] */
	__u32 flags;
	__u32 timeout_ms;
	__u32 out_len;     /* in: output capacity; out: bytes written */
	__u32 threads;     /* race threads 2..8 */
	__u32 race_mode;   /* HVLAB_RACE_* */
	__u32 race_iters;
	__u32 race_offset; /* double-fetch field offset in shared page/ring */
	__u32 race_len;    /* field width in bytes (2/4/8) */
	__u32 hdr[8];
};

#define HVLAB_IOC_MAGIC 'H'
#define HVLAB_IOC_EXEC _IOWR(HVLAB_IOC_MAGIC, 0x01, struct hvlab_fuzz_cmd)
#define HVLAB_IOC_RACE _IOWR(HVLAB_IOC_MAGIC, 0x02, struct hvlab_fuzz_cmd)

#endif /* _HVLAB_FUZZ_IOCTL_H */
