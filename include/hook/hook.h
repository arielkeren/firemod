#pragma once

#include <linux/netfilter.h>
#include <linux/skbuff.h>

unsigned firewall_hook(void* priv, struct sk_buff* skb,
                       const struct nf_hook_state* state);
