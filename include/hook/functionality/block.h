#pragma once

#include <linux/types.h>

#include "config.h"

int is_blocked(struct packet* pkt, struct net_pair* blocked_addresses,
               size_t blocked_addresses_count);
