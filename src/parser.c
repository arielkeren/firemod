#include "parser.h"

#include <linux/byteorder/generic.h>
#include <linux/inet.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/types.h>

static int is_digit(char c) { return c >= '0' && c <= '9'; }

static int is_valid_octet(int octet) { return octet >= 0 && octet <= 255; }

static int is_valid_ipv4(const char* ip) {
    int a, b, c, d;
    char extra;

    if (!ip || !is_digit(*ip)) {
        return 0;
    }

    if (sscanf(ip, "%d.%d.%d.%d%c", &a, &b, &c, &d, &extra) != 4) {
        return 0;
    }

    return is_valid_octet(a) && is_valid_octet(b) && is_valid_octet(c) &&
           is_valid_octet(d);
}

int parse_blocked(const char* blocked_addresses_string,
                  struct net_pair** blocked_addresses,
                  size_t* blocked_addresses_count) {
    size_t count = 0;
    char* str_copy = kstrdup(blocked_addresses_string, GFP_KERNEL);
    if (!str_copy) {
        return 1;
    }

    char* token;
    char* rest = str_copy;
    while ((token = strsep(&rest, ",")) != NULL) {
        count++;
    }

    struct net_pair* pairs =
        kmalloc_array(count, sizeof(struct net_pair), GFP_KERNEL);
    if (!pairs) {
        kfree(str_copy);
        return 1;
    }

    size_t index = 0;
    rest = str_copy;
    while ((token = strsep(&rest, ",")) != NULL) {
        char ip[16];
        unsigned short port = 0;

        int scan_result = sscanf(token, "%15[^:]:%hu", ip, &port);
        if (scan_result == 0 || scan_result > 2 || !is_valid_ipv4(ip)) {
            kfree(pairs);
            kfree(str_copy);
            return 1;
        }

        pairs[index].ip = in_aton(ip);
        pairs[index].port = htons(port);
        index++;
    }

    *blocked_addresses = pairs;
    *blocked_addresses_count = count;

    kfree(str_copy);
    return 0;
}

int parse_redirected(const char* redirected_addresses_string,
                     struct redirection_pair** redirected_addresses,
                     size_t* redirected_addresses_count) {
    size_t count = 0;
    char* str_copy = kstrdup(redirected_addresses_string, GFP_KERNEL);
    if (!str_copy) {
        return 1;
    }

    char* token;
    char* rest = str_copy;
    while ((token = strsep(&rest, ",")) != NULL) {
        count++;
    }

    struct redirection_pair* pairs =
        kmalloc_array(count, sizeof(struct redirection_pair), GFP_KERNEL);
    if (!pairs) {
        kfree(str_copy);
        return 1;
    }

    size_t index = 0;
    rest = str_copy;
    while ((token = strsep(&rest, ",")) != NULL) {
        char original_ip[16], redirect_ip[16];
        unsigned short original_port = 0, redirect_port = 0;
        char* redirect_part = strchr(token, '>');

        if (!redirect_part) {
            kfree(pairs);
            kfree(str_copy);
            return 1;
        }

        *redirect_part = '\0';
        redirect_part++;

        int scan_result =
            sscanf(token, "%15[^:]:%hu", original_ip, &original_port);
        if (scan_result == 0 || scan_result > 2 ||
            !is_valid_ipv4(original_ip)) {
            kfree(pairs);
            kfree(str_copy);
            return 1;
        }

        scan_result =
            sscanf(redirect_part, "%15[^:]:%hu", redirect_ip, &redirect_port);
        if (scan_result == 0 || scan_result > 2 ||
            !is_valid_ipv4(redirect_ip)) {
            kfree(pairs);
            kfree(str_copy);
            return 1;
        }

        pairs[index].original.ip = in_aton(original_ip);
        pairs[index].original.port = htons(original_port);
        pairs[index].redirect_to.ip = in_aton(redirect_ip);
        pairs[index].redirect_to.port = htons(redirect_port);
        index++;
    }

    *redirected_addresses = pairs;
    *redirected_addresses_count = count;

    kfree(str_copy);
    return 0;
}
