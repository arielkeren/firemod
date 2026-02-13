#pragma once

#include <linux/types.h>

struct net_pair {
    unsigned ip;
    unsigned short port;
};

struct packet {
    struct iphdr* ip_header;
    int protocol;
    union {
        struct tcphdr* tcp_header;
        struct udphdr* udp_header;
    };
    struct net_pair src;
    struct net_pair dest;
};

struct redirection_pair {
    struct net_pair original;
    struct net_pair redirect_to;
};

struct hook_config {
    struct net_pair* blocked_addresses;
    struct redirection_pair* redirected_addresses;
    size_t blocked_addresses_count;
    size_t redirected_addresses_count;
};
