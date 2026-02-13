#include "registration.h"

#include <linux/netfilter.h>

#include "config.h"
#include "hook.h"

static struct nf_hook_ops hook_ops = {
    .hook = firewall_hook,
    .pf = PF_INET,
    .hooknum = NF_INET_PRE_ROUTING,
    .priority = NF_IP_PRI_FIRST,
};

int register_firewall(struct hook_config* config) {
    hook_ops.priv = config;
    return nf_register_net_hook(&hook_ops);
}

void unregister_firewall() { nf_unregister_net_hook(&hook_ops); }
