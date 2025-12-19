#include "common.h"

/**
 * @brief Prints a hex and ASCII dump of the payload.
 * @param payload Pointer to the payload data.
 * @param len Length of the payload.
 * @param offset Starting offset for printing.
 */
void print_hex_ascii_dump(const u_char *payload, int len, int offset) {
   (void)offset;
    const int bytes_per_line = 16;
    int i;
    int gap;
    const u_char *ch;

    // Print header
    printf("Data (first %d bytes):\n", len);

    ch = payload;
    for (i = 0; i < len; i++) {
        // Print hex value
        printf("%02x ", *ch);
        ch++;

        // Print extra space after 8 bytes for readability
        if (i == 7) printf(" ");

        // At the end of a line, print the ASCII representation
        if ((i % bytes_per_line == (bytes_per_line - 1)) || (i == len - 1)) {
            // Fill with spaces if the line is not full
            if (i == len - 1) {
                int line_len = len % bytes_per_line;
                if (line_len == 0) line_len = bytes_per_line;
                gap = bytes_per_line - line_len;
                for (int j = 0; j < gap; j++) {
                    printf("   ");
                }
                if (gap >= 8) printf(" ");
            }
            printf(" ");

            // Print ASCII characters
            ch = payload + (i / bytes_per_line * bytes_per_line);
            for (int j = 0; j < (i % bytes_per_line) + 1; j++) {
                if (isprint(*ch)) {
                    printf("%c", *ch);
                } else {
                    printf(".");
                }
                ch++;
            }
            printf("\n");
        }
    }
}

/**
 * @brief Prints a MAC address in a human-readable format.
 * @param mac Pointer to the 6-byte MAC address.
 */
void print_mac_address(const u_char *mac) {
    printf("%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/**
 * @brief Returns a string name for common TCP/UDP ports.
 * @param port The port number.
 * @return A string literal or "Unknown".
 */
char* get_common_port_name(u_int16_t port) {
    switch (port) {
        case 80: return "HTTP";
        case 443: return "HTTPS";
        case 53: return "DNS";
        case 20: return "FTP (Data)";
        case 21: return "FTP (Control)";
        case 22: return "SSH";
        case 25: return "SMTP";
        case 110: return "POP3";
        case 143: return "IMAP";
        default: return "Unknown";
    }
}