#ifndef COMMON_H
#define COMMON_H

// Standard Libraries
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <ctype.h>
#include <unistd.h>
#include <time.h>

// Networking and PCAP Libraries
#include <pcap.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>
#include <net/if_arp.h>
#include <netinet/if_ether.h> // <-- ADD THIS LINE

// Project-specific Headers
#include "sniffer.h"
#include "parser.h"
#include "storage.h"
#include "utils.h"

// Constants
#define MAX_PACKETS 10000   // Maximum number of packets to store in a session

// Global variable to handle Ctrl+C
extern volatile sig_atomic_t stop_capture;

#endif // COMMON_H