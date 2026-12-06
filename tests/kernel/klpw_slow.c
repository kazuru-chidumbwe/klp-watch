// SPDX-License-Identifier: GPL-2.0
/*
 * klp-watch kernel tests: a live patch whose init waits delay_ms before it enables its patch, so the module sits in
 * /sys/module with taint K and initstate "coming" and has no directory in /sys/kernel/livepatch yet. A module
 * caught in that window must not be reported as a live patch module without a patch. The patch itself replaces
 * cmdline_proc_show, as the kernel's livepatch-sample does. Built by modules.sh with the kernel's own test modules.
 * Throwaway test VMs only.
 */
#include <linux/delay.h>
#include <linux/kernel.h>
#include <linux/livepatch.h>
#include <linux/module.h>
#include <linux/seq_file.h>

static unsigned int delay_ms = 3000;
module_param(delay_ms, uint, 0444);
MODULE_PARM_DESC(delay_ms, "milliseconds the init waits before it enables the patch");

static int livepatch_cmdline_proc_show(struct seq_file *m, void *v)
{
	seq_printf(m, "%s\n", "klpw_slow: this has been live patched");
	return 0;
}

static struct klp_func funcs[] = {
	{
		.old_name = "cmdline_proc_show",
		.new_func = livepatch_cmdline_proc_show,
	},
	{}
};

static struct klp_object objs[] = {
	{
		/* name NULL: vmlinux */
		.funcs = funcs,
	},
	{}
};

static struct klp_patch patch = {
	.mod = THIS_MODULE,
	.objs = objs,
};

static int __init klpw_slow_init(void)
{
	msleep(delay_ms);
	return klp_enable_patch(&patch);
}

static void __exit klpw_slow_exit(void)
{
}

module_init(klpw_slow_init);
module_exit(klpw_slow_exit);
MODULE_LICENSE("GPL");
MODULE_INFO(livepatch, "Y");
MODULE_DESCRIPTION("klp-watch lab: a live patch that waits before it enables its patch");
