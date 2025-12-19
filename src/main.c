#include "common.h"

// Initialize the global stop flag
volatile sig_atomic_t stop_capture = 0;

void print_main_menu(const char* dev_name) {
    printf("\n[C-Shark] Interface '%s' selected. What's next?\n\n", dev_name);
    printf("1. Start Sniffing (All Packets)\n");
    printf("2. Start Sniffing (With Filters)\n");
    printf("3. Inspect Last Session\n");
    printf("4. Exit C-Shark\n");
    printf("Enter your choice: ");
}

void handle_filtering(const char* dev_name) {
    int choice;
    char filter_exp[256] = {0};

    printf("\n--- Filter by Protocol ---\n");
    printf("1. TCP\n");
    printf("2. UDP\n");
    printf("3. ARP\n");
    printf("4. DNS (port 53)\n");
    printf("5. HTTP (port 80)\n");
    printf("6. HTTPS (port 443)\n");
    printf("Enter filter choice: ");

    if (scanf("%d", &choice) != 1) {
        printf("Invalid input.\n");
        while(getchar() != '\n'); // Clear buffer
        return;
    }
    while(getchar() != '\n'); // Clear buffer

    switch (choice) {
        case 1: strcpy(filter_exp, "tcp"); break;
        case 2: strcpy(filter_exp, "udp"); break;
        case 3: strcpy(filter_exp, "arp"); break;
        case 4: strcpy(filter_exp, "udp port 53 or tcp port 53"); break;
        case 5: strcpy(filter_exp, "tcp port 80"); break;
        case 6: strcpy(filter_exp, "tcp port 443"); break;
        default: printf("Invalid choice. No filter applied.\n"); return;
    }
    start_sniffing(dev_name, filter_exp);
}

void handle_inspection() {
    if (get_packet_count() == 0) {
        printf("\n[Error] No session has been run yet. Sniff some packets first!\n");
        return;
    }
    list_captured_packets_summary();

    int packet_id;
    if (scanf("%d", &packet_id) != 1) {
        printf("Invalid packet ID.\n");
        while(getchar() != '\n'); // Clear buffer
        return;
    }
    while(getchar() != '\n'); // Clear buffer

    captured_packet *cp = get_packet_by_id(packet_id);
    if (cp) {
        inspect_packet_details(cp);
    } else {
        printf("Packet ID #%d not found in the last session.\n", packet_id);
    }
}

int main() {
    pcap_if_t *alldevs, *d;
    char errbuf[PCAP_ERRBUF_SIZE];
    int dev_count = 0, choice = 0;
    char selected_dev[100];

    // Handle Ctrl+C for graceful shutdown and Ctrl+D for EOF
    signal(SIGINT, signal_handler);
    printf("[C-Shark] The Command-Line Packet Predator\n");
    printf("==============================================\n");

    // Phase 1.1: Device Discovery
    list_devices();
    
    // Get all devices again to let user choose
    if (pcap_findalldevs(&alldevs, errbuf) == -1) exit(EXIT_FAILURE);
    for(d=alldevs; d; d=d->next) dev_count++;
    
    printf("\nSelect an interface to sniff (1-%d): ", dev_count);
    if (scanf("%d", &choice) != 1) {
        printf("Invalid input. Exiting.\n");
        pcap_freealldevs(alldevs);
        return 1;
    }
    while(getchar() != '\n'); // Clear input buffer

    if (choice < 1 || choice > dev_count) {
        printf("Invalid selection. Exiting.\n");
        pcap_freealldevs(alldevs);
        return 1;
    }

    d = alldevs;
    for (int i = 0; i < choice - 1; i++) d = d->next;
    strcpy(selected_dev, d->name);
    pcap_freealldevs(alldevs);

    init_storage(); // Initialize the packet storage system

    // Phase 1.2: Main Menu
    int menu_choice;
    while (1) {
        print_main_menu(selected_dev);
        int result = scanf("%d", &menu_choice);
        if (result == EOF) { // Ctrl+D was pressed
             printf("\n[C-Shark] Ctrl+D detected. Exiting gracefully.\n");
             break;
        }
        if (result != 1) {
            printf("Invalid input. Please enter a number.\n");
            while(getchar() != '\n'); // Clear buffer
            continue;
        }
        while(getchar() != '\n'); // Clear buffer
        
        switch (menu_choice) {
            case 1:
                start_sniffing(selected_dev, ""); // Empty filter
                break;
            case 2:
                handle_filtering(selected_dev);
                break;
            case 3:
                handle_inspection();
                break;
            case 4:
                printf("[C-Shark] Shutting down. Goodbye!\n");
                clear_storage(); // Clean up memory before exit
                return 0;
            default:
                printf("Invalid choice. Please try again.\n");
                break;
        }
    }

    clear_storage();
    return 0;
}