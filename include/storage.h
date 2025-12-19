#ifndef STORAGE_H
#define STORAGE_H

#include <pcap.h>

// Structure to hold a single captured packet's data
typedef struct {
    struct pcap_pkthdr header;
    u_char *packet_data;
    int id;
} captured_packet;

void init_storage();
void store_packet(int id, const struct pcap_pkthdr *header, const u_char *packet);
void clear_storage();
captured_packet* get_packet_by_id(int id);
int get_packet_count();
void list_captured_packets_summary();

#endif // STORAGE_H