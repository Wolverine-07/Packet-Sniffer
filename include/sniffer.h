#ifndef SNIFFER_H
#define SNIFFER_H

#include <pcap.h>

void list_devices();
void start_sniffing(const char *dev_name, const char *filter_exp);
void stop_sniffing();
void signal_handler(int signum);

#endif // SNIFFER_H