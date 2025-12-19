#include "common.h"

// Global handle for the pcap session
static pcap_t *handle = NULL;
extern volatile sig_atomic_t stop_capture;

/**
 * @brief Signal handler for Ctrl+C (SIGINT).
 */
void signal_handler(int signum) {
    if (signum == SIGINT) {
        stop_capture = 1;
        if (handle) {
            pcap_breakloop(handle);
        }
    }
}

/**
 * @brief Finds and lists all available network interfaces.
 */
void list_devices() {
    pcap_if_t *alldevs, *dev;
    char errbuf[PCAP_ERRBUF_SIZE];
    int i = 0;

    printf("[C-Shark] Searching for available interfaces... ");
    if (pcap_findalldevs(&alldevs, errbuf) == -1) {
        fprintf(stderr, "Error in pcap_findalldevs: %s\n", errbuf);
        exit(EXIT_FAILURE);
    }
    printf("Found!\n\n");

    for (dev = alldevs; dev; dev = dev->next) {
        printf("%d. %s", ++i, dev->name);
        if (dev->description) {
            printf(" (%s)", dev->description);
        }
        printf("\n");
    }

    if (i == 0) {
        printf("No interfaces found. Make sure you have permission and libpcap is installed.\n");
        exit(EXIT_FAILURE);
    }

    pcap_freealldevs(alldevs);
}

/**
 * @brief Starts the packet sniffing loop on a given device.
 * @param dev_name The name of the device to sniff on.
 * @param filter_exp The BPF filter string.
 */
void start_sniffing(const char *dev_name, const char *filter_exp) {
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program fp;
    bpf_u_int32 net, mask;

    // Get network number and mask for the device
    if (pcap_lookupnet(dev_name, &net, &mask, errbuf) == -1) {
        fprintf(stderr, "Couldn't get netmask for device %s: %s\n", dev_name, errbuf);
        net = 0;
        mask = 0;
    }

    // Open the session in promiscuous mode
    handle = pcap_open_live(dev_name, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "Couldn't open device %s: %s\n", dev_name, errbuf);
        return;
    }

    // Compile and apply the filter
    if (pcap_compile(handle, &fp, filter_exp, 0, net) == -1) {
        fprintf(stderr, "Couldn't parse filter %s: %s\n", filter_exp, pcap_geterr(handle));
        return;
    }

    if (pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Couldn't install filter %s: %s\n", filter_exp, pcap_geterr(handle));
        return;
    }
    
    // Clear previous session and reset global state
    clear_storage();
    stop_capture = 0;

    printf("\n[C-Shark] Starting capture on '%s'. Press Ctrl+C to stop.\n", dev_name);
    
    // Start the capture loop
    pcap_loop(handle, -1, packet_handler, NULL);

    // Cleanup after loop is broken
    pcap_freecode(&fp);
    pcap_close(handle);
    handle = NULL;
    printf("\n[C-Shark] Capture stopped. %d packets captured.\n", get_packet_count());
}