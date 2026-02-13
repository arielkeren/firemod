#include "filter.h"

#include <linux/ip.h>
#include <linux/skbuff.h>
#include <linux/tcp.h>
#include <linux/udp.h>

int should_handle(struct sk_buff* skb) {
    if (!skb || !skb_try_make_writable(skb, skb->len)) {
        return 0;
    }

    struct iphdr* ip_header = ip_hdr(skb);
    if (!ip_header || ip_header->version != 4) {
        return 0;
    }

    return (ip_header->protocol == IPPROTO_TCP && tcp_hdr(skb)) ||
           (ip_header->protocol == IPPROTO_UDP && udp_hdr(skb));
}
