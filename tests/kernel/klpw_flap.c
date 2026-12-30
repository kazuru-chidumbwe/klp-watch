// SPDX-License-Identifier: GPL-2.0
/*
 * klp-watch kernel tests: a live patch whose enable sleeps and wakes for flap_ms. The pre-patch callback runs inside
 * klp_enable_patch(), after the kernel has shown the patch in sysfs, and changes between a short sleep and a short
 * busy wait. A reader that checks the enabling thread's state and then reads its stack meets it running about every
 * other time. The patch itself replaces cmdline_proc_show, as the kernel's livepatch-sample does. Built by modules.sh
 * with the kernel's own test modules. Throwaway test VMs only.
 */
#include <linux/delay.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/livepatch.h>
#include <linux/module.h>
#include <linux/seq_file.h>

static unsigned int flap_ms = 400;
module_param(flap_ms, uint, 0444);
MODULE_PARM_DESC(flap_ms, "milliseconds the enable sleeps and wakes before the kernel patches");

static int livepatch_cmdline_proc_show(struct seq_file *m, void *v)
{
	seq_printf(m, "%s\n", "klpw_flap: this has been live patched");
	return 0;
}

static struct klp_func funcs[] = {
	{
		.old_name = "cmdline_proc_show",
		.new_func = livepatch_cmdline_proc_show,
	},
	{}
};

static int flap(struct klp_object *obj)
{
	unsigned long end = jiffies + msecs_to_jiffies(flap_ms);

	while (time_before(jiffies, end)) {
		usleep_range(20, 30);
		udelay(20);
	}
	return 0;
}

static struct klp_object objs[] = {
	{
		/* name NULL: vmlinux */
		.funcs = funcs,
		.callbacks = {
			.pre_patch = flap,
		},
	},
	{}
};

static struct klp_patch patch = {
	.mod = THIS_MODULE,
	.objs = objs,
};

static int __init klpw_flap_init(void)
{
	return klp_enable_patch(&patch);
}

static void __exit klpw_flap_exit(void)
{
}

module_init(klpw_flap_init);
module_exit(klpw_flap_exit);
MODULE_LICENSE("GPL");
MODULE_INFO(livepatch, "Y");
MODULE_DESCRIPTION("klp-watch lab: a live patch whose enable sleeps and wakes many times");
