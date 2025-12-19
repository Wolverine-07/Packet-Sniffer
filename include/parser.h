#ifndef PARSER_H
#define PARSER_H

#include <pcap.h>
#include "storage.h" // Depends on the captured_packet struct

void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet);
void inspect_packet_details(const captured_packet *cp);

#endif // PARSER_H