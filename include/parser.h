#pragma once

int parse_blocked(const char* blocked_addresses_string,
                  struct net_pair** blocked_addresses,
                  size_t* blocked_addresses_count);

int parse_redirected(const char* redirected_addresses_string,
                     struct redirection_pair** redirected_addresses,
                     size_t* redirected_addresses_count);
