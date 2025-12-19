#include "common.h"

static captured_packet *session_packets = NULL;
static int packet_count = 0;

/**
 * @brief Initializes the packet storage.
 */
void init_storage() {
    if (session_packets == NULL) {
        session_packets = (captured_packet*) malloc(sizeof(captured_packet) * MAX_PACKETS);
        if (session_packets == NULL) {
            perror("Failed to allocate memory for packet storage");
            exit(EXIT_FAILURE);
        }
    }
    clear_storage();
}

/**
 * @brief Stores a copy of a captured packet.
 */
void store_packet(int id, const struct pcap_pkthdr *header, const u_char *packet) {
    if (packet_count >= MAX_PACKETS) {
        // Storage is full, could implement a circular buffer if needed
        return;
    }

    session_packets[packet_count].id = id;
    session_packets[packet_count].header = *header;

    // Allocate memory and copy packet data
    session_packets[packet_count].packet_data = (u_char*) malloc(header->caplen);
    if (session_packets[packet_count].packet_data == NULL) {
        perror("Failed to allocate memory for packet data");
        return;
    }
    memcpy(session_packets[packet_count].packet_data, packet, header->caplen);

    packet_count++;
}

/**
 * @brief Frees all memory associated with the stored packets.
 */
void clear_storage() {
    for (int i = 0; i < packet_count; i++) {
        if (session_packets[i].packet_data != NULL) {
            free(session_packets[i].packet_data);
            session_packets[i].packet_data = NULL;
        }
    }
    packet_count = 0;
}

/**
 * @brief Retrieves a stored packet by its ID.
 */
captured_packet* get_packet_by_id(int id) {
    // Since IDs are 1-based and array is 0-based
    if (id > 0 && id <= packet_count) {
        return &session_packets[id - 1];
    }
    return NULL;
}

int get_packet_count() {
    return packet_count;
}

/**
 * @brief Lists a summary of all captured packets for inspection selection.
 */
void list_captured_packets_summary() {
    printf("\n--- Last Session Summary ---\n");
    if (packet_count == 0) {
        printf("No packets were captured in the last session.\n");
        return;
    }

    printf("ID   | Timestamp           | Length | Summary\n");
    printf("-----|---------------------|--------|---------------------------------\n");

    for (int i = 0; i < packet_count; i++) {
        struct pcap_pkthdr *header = &session_packets[i].header;
        const u_char *packet = session_packets[i].packet_data;

        char time_buf[64];
        strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", localtime(&header->ts.tv_sec));

        printf("%-4d | %s.%06ld | %-6d | ",
               session_packets[i].id, time_buf, header->ts.tv_usec, header->len);

        // A very brief summary
        struct ether_header *eth_header = (struct ether_header *)packet;
        u_int16_t eth_type = ntohs(eth_header->ether_type);

        if (eth_type == ETHERTYPE_IP) {
            struct ip *ip_header = (struct ip*)(packet + sizeof(struct ether_header));
            printf("IPv4 %s -> %s", inet_ntoa(ip_header->ip_src), inet_ntoa(ip_header->ip_dst));
        } else if (eth_type == ETHERTYPE_IPV6) {
            printf("IPv6 Packet");
        } else if (eth_type == ETHERTYPE_ARP) {
            printf("ARP Packet");
        } else {
            printf("Unknown L3");
        }
        printf("\n");
    }
     printf("--------------------------------------------------------------------------\n");
     printf("Enter a Packet ID to inspect it in detail: ");
}