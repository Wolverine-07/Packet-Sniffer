#include "common.h"

// Forward declarations for internal parsing functions
static void parse_ethernet(const u_char *packet, int verbosity);
static void parse_ip(const u_char *packet, int verbosity);
static void parse_ipv6(const u_char *packet, int verbosity);
static void parse_arp(const u_char *packet, int verbosity);
static void parse_tcp(const u_char *packet, int size_ip, int verbosity);
static void parse_udp(const u_char *packet, int size_ip, int verbosity);
static void parse_payload(const u_char *payload, int payload_len, u_int16_t dport, u_int16_t sport, int verbosity);


// Global counter for live sniffing
static int live_packet_id = 0;

/**
 * @brief The callback function for pcap_loop. Processes each captured packet.
 */
void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    (void)args; // Unused
    live_packet_id++;

    // Store the packet for later inspection
    store_packet(live_packet_id, header, packet);

    // Print live details
    char time_buf[64];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", localtime(&header->ts.tv_sec));
    printf("-----------------------------------------\n");
    printf("Packet #%d | Timestamp: %s.%06ld | Length: %d bytes\n",
           live_packet_id, time_buf, header->ts.tv_usec, header->len);

    parse_ethernet(packet, 0); // Verbosity 0 for live view
}


/**
 * @brief Parses the Ethernet (Layer 2) header.
 */
static void parse_ethernet(const u_char *packet, int verbosity) {
    struct ether_header *eth_header;
    eth_header = (struct ether_header *)packet;

    if (verbosity > 0) printf("\n--- Layer 2: Ethernet Header ---\n");
    printf("L2 (Ethernet): Dst MAC: ");
    print_mac_address(eth_header->ether_dhost);
    printf(" | Src MAC: ");
    print_mac_address(eth_header->ether_shost);
    printf(" | ");

    u_int16_t eth_type = ntohs(eth_header->ether_type);
    printf("EtherType: ");
    switch (eth_type) {
        case ETHERTYPE_IP:
            printf("IPv4 (0x%04x)\n", eth_type);
            parse_ip(packet + sizeof(struct ether_header), verbosity);
            break;
        case ETHERTYPE_IPV6:
            printf("IPv6 (0x%04x)\n", eth_type);
            parse_ipv6(packet + sizeof(struct ether_header), verbosity);
            break;
        case ETHERTYPE_ARP:
            printf("ARP (0x%04x)\n", eth_type);
            parse_arp(packet + sizeof(struct ether_header), verbosity);
            break;
        default:
            printf("Unknown (0x%04x)\n", eth_type);
            break;
    }
}

/**
 * @brief Parses the IPv4 (Layer 3) header.
 */
// In src/parser.c

// In src/parser.c

static void parse_ip(const u_char *packet, int verbosity) {
    struct ip *ip_header = (struct ip *)packet;
    int size_ip = ip_header->ip_hl * 4;

    if (size_ip < 20) {
        printf("   [Invalid IP header length: %u bytes]\n", size_ip);
        return;
    }

    // --- START OF FIX ---
    char src_ip_str[INET_ADDRSTRLEN];
    char dst_ip_str[INET_ADDRSTRLEN];
    strcpy(src_ip_str, inet_ntoa(ip_header->ip_src));
    strcpy(dst_ip_str, inet_ntoa(ip_header->ip_dst));
    // --- END OF FIX ---

    if (verbosity > 0) printf("\n--- Layer 3: IPv4 Header ---\n");
    printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: ",
           src_ip_str, dst_ip_str); // Use our saved strings

    u_char protocol = ip_header->ip_p;
    switch (protocol) {
        case IPPROTO_TCP:
            printf("TCP (%d) | TTL: %d\n", protocol, ip_header->ip_ttl);
            break;
        case IPPROTO_UDP:
            printf("UDP (%d) | TTL: %d\n", protocol, ip_header->ip_ttl);
            break;
        case IPPROTO_ICMP:
            printf("ICMP (%d) | TTL: %d\n", protocol, ip_header->ip_ttl);
            break;
        default:
            printf("Unknown (%d) | TTL: %d\n", protocol, ip_header->ip_ttl);
            break;
    }
    
    if (verbosity == 0) {
         printf("ID: 0x%x | Total Length: %d | Header Length: %d bytes\n",
           ntohs(ip_header->ip_id), ntohs(ip_header->ip_len), size_ip);
    }

    if (verbosity > 0) {
        printf("   Version: %d | Header Length: %d bytes | ToS: 0x%02x\n", ip_header->ip_v, size_ip, ip_header->ip_tos);
        printf("   Total Length: %d | ID: 0x%04x\n", ntohs(ip_header->ip_len), ntohs(ip_header->ip_id));
    }
    
    if (protocol == IPPROTO_TCP) {
        parse_tcp(packet, size_ip, verbosity);
    } else if (protocol == IPPROTO_UDP) {
        parse_udp(packet, size_ip, verbosity);
    }
}
/**
 * @brief Parses the IPv6 (Layer 3) header.
 */
static void parse_ipv6(const u_char *packet, int verbosity) {
    struct ip6_hdr *ipv6_header = (struct ip6_hdr *)packet;
    char src_ip_str[INET6_ADDRSTRLEN];
    char dst_ip_str[INET6_ADDRSTRLEN];

    inet_ntop(AF_INET6, &(ipv6_header->ip6_src), src_ip_str, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, &(ipv6_header->ip6_dst), dst_ip_str, INET6_ADDRSTRLEN);

    if (verbosity > 0) printf("\n--- Layer 3: IPv6 Header ---\n");
    printf("L3 (IPv6): Src IP: %s | Dst IP: %s\n", src_ip_str, dst_ip_str);
    printf("Next Header: ");
    
    u_int8_t next_header = ipv6_header->ip6_ctlun.ip6_un1.ip6_un1_nxt;
    switch (next_header) {
        case IPPROTO_TCP:
            printf("TCP (%d) | Hop Limit: %d\n", next_header, ipv6_header->ip6_ctlun.ip6_un1.ip6_un1_hlim);
            parse_tcp(packet, sizeof(struct ip6_hdr), verbosity);
            break;
        case IPPROTO_UDP:
            printf("UDP (%d) | Hop Limit: %d\n", next_header, ipv6_header->ip6_ctlun.ip6_un1.ip6_un1_hlim);
            parse_udp(packet, sizeof(struct ip6_hdr), verbosity);
            break;
        default:
            printf("Unknown (%d) | Hop Limit: %d\n", next_header, ipv6_header->ip6_ctlun.ip6_un1.ip6_un1_hlim);
            break;
    }
}

/**
 * @brief Parses the ARP (Layer 3) header.
 */
// In src/parser.c

static void parse_arp(const u_char *packet, int verbosity) {
    struct arphdr *arp_header = (struct arphdr*) packet;
    struct ether_arp *arp_payload = (struct ether_arp *)packet;

    // --- START OF FIX ---
    char sender_ip_str[INET_ADDRSTRLEN];
    char target_ip_str[INET_ADDRSTRLEN];
    strcpy(sender_ip_str, inet_ntoa(*(struct in_addr*)arp_payload->arp_spa));
    strcpy(target_ip_str, inet_ntoa(*(struct in_addr*)arp_payload->arp_tpa));
    // --- END OF FIX ---
    
    if (verbosity > 0) printf("\n--- Layer 3: ARP Header ---\n");

    printf("L3 (ARP): Operation: %s (%d) | Sender IP: %s | Target IP: %s\n",
        (ntohs(arp_header->ar_op) == ARPOP_REQUEST) ? "Request" : "Reply",
        ntohs(arp_header->ar_op),
        sender_ip_str, // Use our saved strings
        target_ip_str);

    printf("Sender MAC: ");
    print_mac_address(arp_payload->arp_sha);
    printf(" | Target MAC: ");
    print_mac_address(arp_payload->arp_tha);
    printf("\n");
}

/**
 * @brief Parses the TCP (Layer 4) header.
 */
static void parse_tcp(const u_char *packet, int size_ip, int verbosity) {
    const struct tcphdr *tcp_header = (const struct tcphdr *)(packet + size_ip);
    int size_tcp = tcp_header->th_off * 4;
    u_int16_t sport = ntohs(tcp_header->th_sport);
    u_int16_t dport = ntohs(tcp_header->th_dport);

    if (size_tcp < 20) {
        printf("   [Invalid TCP header length: %u bytes]\n", size_tcp);
        return;
    }
    
    if (verbosity > 0) printf("\n--- Layer 4: TCP Header ---\n");

    printf("L4 (TCP): Src Port: %d (%s) | Dst Port: %d (%s) | Seq: %u | Ack: %u\n",
        sport, get_common_port_name(sport),
        dport, get_common_port_name(dport),
        ntohl(tcp_header->th_seq),
        ntohl(tcp_header->th_ack));
    
    printf("Flags: [");
    if (tcp_header->th_flags & TH_FIN) printf("FIN ");
    if (tcp_header->th_flags & TH_SYN) printf("SYN ");
    if (tcp_header->th_flags & TH_RST) printf("RST ");
    if (tcp_header->th_flags & TH_PUSH) printf("PSH ");
    if (tcp_header->th_flags & TH_ACK) printf("ACK ");
    if (tcp_header->th_flags & TH_URG) printf("URG ");
    printf("\b] | Window: %d | Checksum: 0x%x | Header Length: %d bytes\n",
        ntohs(tcp_header->th_win), ntohs(tcp_header->th_sum), size_tcp);

    const u_char *payload = packet + size_ip + size_tcp;
    int payload_len = ntohs(((struct ip*)packet)->ip_len) - (size_ip + size_tcp);
    parse_payload(payload, payload_len, dport, sport, verbosity);
}

/**
 * @brief Parses the UDP (Layer 4) header.
 */
static void parse_udp(const u_char *packet, int size_ip, int verbosity) {
    const struct udphdr *udp_header = (const struct udphdr *)(packet + size_ip);
    u_int16_t sport = ntohs(udp_header->uh_sport);
    u_int16_t dport = ntohs(udp_header->uh_dport);
    int len = ntohs(udp_header->uh_ulen);

    if (verbosity > 0) printf("\n--- Layer 4: UDP Header ---\n");

    printf("L4 (UDP): Src Port: %d (%s) | Dst Port: %d (%s) | Length: %d | Checksum: 0x%x\n",
        sport, get_common_port_name(sport),
        dport, get_common_port_name(dport),
        len, ntohs(udp_header->uh_sum));

    const u_char *payload = packet + size_ip + sizeof(struct udphdr);
    int payload_len = len - sizeof(struct udphdr);
    parse_payload(payload, payload_len, dport, sport, verbosity);
}

/**
 * @brief Parses the Payload (Layer 7).
 */
static void parse_payload(const u_char *payload, int payload_len, u_int16_t dport, u_int16_t sport, int verbosity) {
    if (payload_len <= 0) return;

    if (verbosity > 0) printf("\n--- Layer 7: Payload ---\n");

    char *protocol_name = "Unknown";
    if (strcmp(get_common_port_name(dport), "Unknown") != 0) {
        protocol_name = get_common_port_name(dport);
    } else if (strcmp(get_common_port_name(sport), "Unknown") != 0) {
        protocol_name = get_common_port_name(sport);
    }
    
    printf("L7 (Payload): Identified as %s on port %d - %d bytes\n",
           protocol_name, (strcmp(get_common_port_name(dport), "Unknown") != 0) ? dport : sport, payload_len);
    
    int bytes_to_print = payload_len < 64 ? payload_len : 64;
    print_hex_ascii_dump(payload, bytes_to_print, 0);

    if (verbosity > 0 && payload_len > 64) {
        printf("... (and %d more bytes)\n", payload_len - 64);
    }
}


/**
 * @brief Main function for in-depth packet inspection (Phase 5).
 */
void inspect_packet_details(const captured_packet *cp) {
    if (!cp) {
        printf("Invalid packet selected.\n");
        return;
    }

    char time_buf[64];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", localtime(&cp->header.ts.tv_sec));
    printf("\n=======================================================\n");
    printf("       Inspecting Packet #%d\n", cp->id);
    printf("=======================================================\n");
    printf("Timestamp: %s.%06ld\n", time_buf, cp->header.ts.tv_usec);
    printf("Captured Length: %d bytes\n", cp->header.caplen);
    printf("Original Length: %d bytes\n", cp->header.len);
    
    // Start parsing from Layer 2 with high verbosity
    parse_ethernet(cp->packet_data, 1);

    printf("\n--- Full Packet Hex Dump ---\n");
    print_hex_ascii_dump(cp->packet_data, cp->header.caplen, 0);
    printf("=======================================================\n");
}