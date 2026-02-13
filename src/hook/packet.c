#include "packet.h"

#include <linux/ip.h>
#include <linux/skbuff.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include "config.h"

struct packet make_packet(struct sk_buff* skb) {
    struct packet pkt;
    pkt.ip_header = ip_hdr(skb);
    pkt.protocol = pkt.ip_header->protocol;

    pkt.src.ip = pkt.ip_header->saddr;
    pkt.dest.ip = pkt.ip_header->daddr;

    if (pkt.protocol == IPPROTO_TCP) {
        pkt.tcp_header = tcp_hdr(skb);
        pkt.udp_header = NULL;

        pkt.src.port = pkt.tcp_header->source;
        pkt.dest.port = pkt.tcp_header->dest;
    } else if (pkt.protocol == IPPROTO_UDP) {
        pkt.udp_header = udp_hdr(skb);
        pkt.tcp_header = NULL;

        pkt.src.port = pkt.udp_header->source;
        pkt.dest.port = pkt.udp_header->dest;
    }

    return pkt;
}
