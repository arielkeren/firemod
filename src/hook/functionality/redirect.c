#include "redirect.h"

#include <linux/types.h>

#include "config.h"
#include "utils.h"

void try_redirect(struct packet* pkt,
                  const struct redirected_address* redirected_addresses,
                  size_t redirected_addresses_count) {
    for (size_t i = 0; i < redirected_addresses_count; i++) {
        if (does_address_match(&pkt->dest, &redirected_addresses[i].original)) {
            pkt->dest = redirected_addresses[i].redirect_to;
            break;
        }
    }
}
