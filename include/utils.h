#ifndef UTILS_H
#define UTILS_H

#include <pcap.h>

void print_hex_ascii_dump(const u_char *payload, int len, int offset);
void print_mac_address(const u_char *mac);
char* get_common_port_name(u_int16_t port);

#endif // UTILS_H