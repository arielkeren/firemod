#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>

#include "init.h"
#include "parser.h"
#include "registration.h"

static char* blocked = "";
static char* redirected = "";

static struct hook_config config;

int __init init() {
    if (parse_blocked(blocked, &config.blocked_addresses,
                      &config.blocked_addresses_count)) {
        printk(KERN_ERR "Failed to parse blocked addresses\n");
        return 1;
    }

    if (!parse_redirected(redirected, &config.redirected_addresses,
                          &config.redirected_addresses_count)) {
        printk(KERN_ERR "Failed to parse redirected addresses\n");
        kfree(config.blocked_addresses);
        return 1;
    }

    if (register_firewall(&config)) {
        printk(KERN_ERR "Failed to register firewall\n");
        kfree(config.blocked_addresses);
        kfree(config.redirected_addresses);
        return 1;
    }

    return 0;
}

void __exit exit() {
    unregister_firewall();
    kfree(config.blocked_addresses);
    kfree(config.redirected_addresses);
}

module_init(init);
module_exit(exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Ariel Keren");
MODULE_DESCRIPTION("Firewall module that blocks and redirects packets");
MODULE_VERSION("1.0");

module_param(blocked, charp, 0000);
MODULE_PARM_DESC(blocked, "Comma-separated list of IP:port pairs to block");

module_param(redirected, charp, 0000);
MODULE_PARM_DESC(redirected,
                 "Comma-separated list of IP:port pairs to redirect");
