// SPDX-License-Identifier: GPL-2.0
/*
 * klp-watch kernel tests: a live patch whose target function does not exist, so klp_enable_patch() fails while
 * it looks the symbol up (the kernel logs "symbol ... not found in symbol table" and returns -EINVAL) and insmod
 * fails. Built by modules.sh with the kernel's own test modules. Throwaway test VMs only.
 */
#include <linux/kernel.h>
#include <linux/livepatch.h>
#include <linux/module.h>

static int klpw_replacement(void)
{
	return 0;
}

static struct klp_func funcs[] = {
	{
		.old_name = "klpw_lab_no_such_function",
		.new_func = klpw_replacement,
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

static int __init klpw_fail_init(void)
{
	return klp_enable_patch(&patch);
}

static void __exit klpw_fail_exit(void)
{
}

module_init(klpw_fail_init);
module_exit(klpw_fail_exit);
MODULE_LICENSE("GPL");
MODULE_INFO(livepatch, "Y");
MODULE_DESCRIPTION("klp-watch lab: a live patch that fails to enable");
