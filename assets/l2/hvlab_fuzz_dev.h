/* SPDX-License-Identifier: GPL-2.0 */
/*
 * hvlab_fuzz_dev.h - optional shared miscdevice implementation.
 *
 * Include once in a fuzz module after defining:
 *   static int hvlab_fuzz_exec(struct hvlab_fuzz_cmd *cmd, u8 *in, u8 *out);
 *   static int hvlab_fuzz_race(struct hvlab_fuzz_cmd *cmd, u8 *in, u8 *out);
 * (a stub returning -EOPNOTSUPP satisfies modules without a race mode).
 * The module must call hvlab_fuzz_dev_init()/_exit() from its module init/exit.
 */
#ifndef _HVLAB_FUZZ_DEV_H
#define _HVLAB_FUZZ_DEV_H

#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/gfp.h>
#include <linux/ioctl.h>
#include "hvlab_fuzz_ioctl.h"

static u8 *hvlab_fuzz_buf;
static unsigned long hvlab_fuzz_buf_pfn;
static bool hvlab_fuzz_buf_present;

static int hvlab_fuzz_dev_open(struct inode *inode, struct file *file)
{
	return 0;
}

static int hvlab_fuzz_dev_release(struct inode *inode, struct file *file)
{
	return 0;
}

static int hvlab_fuzz_dev_mmap(struct file *file, struct vm_area_struct *vma)
{
	unsigned long size = vma->vm_end - vma->vm_start;

	if (!hvlab_fuzz_buf_present || !hvlab_fuzz_buf)
		return -ENODEV;
	if (size == 0 || size > HVLAB_FUZZ_BUF_SIZE)
		return -EINVAL;
	if (vma->vm_pgoff != 0)
		return -EINVAL;
	/* The 64 KiB buffer is order-4 physically contiguous and page aligned. */
	if (remap_pfn_range(vma, vma->vm_start, hvlab_fuzz_buf_pfn,
			    size, vma->vm_page_prot))
		return -EAGAIN;
	vm_flags_set(vma, VM_DONTEXPAND | VM_DONTDUMP);
	return 0;
}

static long hvlab_fuzz_dev_ioctl(struct file *file, unsigned int cmd,
				 unsigned long arg)
{
	struct hvlab_fuzz_cmd kcmd;
	u8 *in, *out;
	int ret;

	if (!hvlab_fuzz_buf_present || !hvlab_fuzz_buf)
		return -ENODEV;
	if (cmd != HVLAB_IOC_EXEC && cmd != HVLAB_IOC_RACE)
		return -ENOTTY;
	if (copy_from_user(&kcmd, (void __user *)arg, sizeof(kcmd)))
		return -EFAULT;
	if (kcmd.payload_len > HVLAB_FUZZ_IN_SIZE)
		return -EINVAL;
	if (kcmd.out_len > HVLAB_FUZZ_OUT_OFF)
		kcmd.out_len = HVLAB_FUZZ_OUT_OFF;
	if (kcmd.out_len == 0)
		kcmd.out_len = 76; /* always enough for 64B reply + 12B metadata */
	if (kcmd.hdr_words > ARRAY_SIZE(kcmd.hdr))
		return -EINVAL;
	in = hvlab_fuzz_buf;
	out = hvlab_fuzz_buf + HVLAB_FUZZ_OUT_OFF;
	memset(out, 0, kcmd.out_len);
	if (cmd == HVLAB_IOC_EXEC)
		ret = hvlab_fuzz_exec(&kcmd, in, out);
	else
		ret = hvlab_fuzz_race(&kcmd, in, out);
	if (copy_to_user((void __user *)arg, &kcmd, sizeof(kcmd)))
		return -EFAULT;
	return ret;
}

static const struct file_operations hvlab_fuzz_fops = {
	.owner = THIS_MODULE,
	.open = hvlab_fuzz_dev_open,
	.release = hvlab_fuzz_dev_release,
	.mmap = hvlab_fuzz_dev_mmap,
	.unlocked_ioctl = hvlab_fuzz_dev_ioctl,
	.compat_ioctl = hvlab_fuzz_dev_ioctl,
};

static struct miscdevice hvlab_fuzz_miscdev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "hvlab_fuzz",
	.fops = &hvlab_fuzz_fops,
	.mode = 0600,
};

static int hvlab_fuzz_dev_init(void)
{
	struct page *pages;
	int ret;

	pages = alloc_pages(GFP_KERNEL | __GFP_ZERO,
			    get_order(HVLAB_FUZZ_BUF_SIZE));
	if (!pages)
		return -ENOMEM;
	hvlab_fuzz_buf = page_address(pages);
	hvlab_fuzz_buf_pfn = page_to_pfn(pages);
	ret = misc_register(&hvlab_fuzz_miscdev);
	if (ret) {
		free_pages((unsigned long)hvlab_fuzz_buf,
			   get_order(HVLAB_FUZZ_BUF_SIZE));
		hvlab_fuzz_buf = NULL;
		hvlab_fuzz_buf_pfn = 0;
		hvlab_fuzz_buf_present = false;
		return ret;
	}
	hvlab_fuzz_buf_present = true;
	return 0;
}

static void hvlab_fuzz_dev_exit(void)
{
	if (hvlab_fuzz_buf_present) {
		misc_deregister(&hvlab_fuzz_miscdev);
		hvlab_fuzz_buf_present = false;
		if (hvlab_fuzz_buf) {
			free_pages((unsigned long)hvlab_fuzz_buf,
				   get_order(HVLAB_FUZZ_BUF_SIZE));
			hvlab_fuzz_buf = NULL;
		}
	}
}

#endif /* _HVLAB_FUZZ_DEV_H */
