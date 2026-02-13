#include "block.h"

#include <linux/ip.h>
#include <linux/skbuff.h>
#include <linux/tcp.h>
#include <linux/udp.h>

#include "utils.h"

int is_blocked(struct packet* pkt, struct net_pair* blocked_addresses,
               size_t blocked_addresses_count) {
    for (size_t i = 0; i < blocked_addresses_count; i++) {
        if (does_address_match(&pkt->src, &blocked_addresses[i]) ||
            does_address_match(&pkt->dest, &blocked_addresses[i])) {
            return 1;
        }
    }

    return 0;
}
