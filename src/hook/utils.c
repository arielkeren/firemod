#include "utils.h"

#include "config.h"

int does_address_match(struct net_pair* address_to_check,
                       struct net_pair* address) {
    return address_to_check->ip == address->ip &&
           (!address->port || address_to_check->port == address->port);
}
