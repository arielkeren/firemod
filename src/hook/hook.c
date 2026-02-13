#include "hook.h"

#include <linux/netfilter.h>
#include <linux/skbuff.h>

#include "block.h"
#include "config.h"
#include "filter.h"
#include "packet.h"
#include "redirect.h"

unsigned firewall_hook(void* priv, struct sk_buff* skb,
                       const struct nf_hook_state* state) {
    struct hook_config* config = priv;

    if (!should_handle(skb)) {
        return NF_ACCEPT;
    }

    struct packet pkt = make_packet(skb);

    try_redirect(&pkt, config->redirected_addresses,
                 config->redirected_addresses_count);

    if (is_blocked(&pkt, config->blocked_addresses,
                   config->blocked_addresses_count)) {
        return NF_DROP;
    }

    return NF_ACCEPT;
}
