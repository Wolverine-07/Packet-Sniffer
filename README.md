# Packet Sniffer (C-Shark)

A professional command-line network packet analyzer built in C using libpcap. This tool provides real-time packet capture, multi-layer protocol dissection, flexible filtering, and comprehensive packet inspection capabilities for network analysis and debugging.

## Table of Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Installation](#installation)
- [Usage](#usage)
  - [Quick Start](#quick-start)
  - [Interface Selection](#interface-selection)
  - [Capture Modes](#capture-modes)
  - [Packet Inspection](#packet-inspection)
- [Protocol Support](#protocol-support)
- [Filtering](#filtering)
- [Project Structure](#project-structure)
- [Technical Implementation](#technical-implementation)
- [Security Considerations](#security-considerations)
- [Examples](#examples)
- [Troubleshooting](#troubleshooting)
- [Contributing](#contributing)
- [License](#license)

## Overview

C-Shark is a network packet sniffer that captures and analyzes network traffic at the packet level. Built with libpcap, it provides detailed protocol dissection across multiple layers of the OSI model, from Ethernet frames to application-layer payloads. The tool is designed for network engineers, security professionals, and developers who need to inspect network traffic for debugging, analysis, or monitoring purposes.

### Key Capabilities

- **Real-time Capture**: Live packet sniffing with immediate protocol dissection
- **Multi-layer Analysis**: Layer 2 through Layer 7 protocol parsing
- **Session Storage**: In-memory storage of captured packets for retrospective analysis
- **Flexible Filtering**: BPF (Berkeley Packet Filter) support for targeted capture
- **Interactive Interface**: Menu-driven CLI for easy operation
- **Detailed Inspection**: Comprehensive packet breakdown with hex/ASCII dumps

## Features

### Packet Capture
- **Interface Discovery**: Automatic detection and listing of all network interfaces
- **Promiscuous Mode**: Capture all packets on the network segment
- **Live Monitoring**: Real-time packet capture with statistics
- **Graceful Interruption**: Ctrl+C handling without data loss

### Protocol Dissection

**Layer 2 (Data Link):**
- Ethernet frame parsing
- Source and destination MAC addresses
- EtherType identification (IPv4, IPv6, ARP)

**Layer 3 (Network):**
- **IPv4**: Source/destination IP, protocol, TTL, ID, header flags
- **IPv6**: Source/destination IPv6 addresses, next header, hop limit
- **ARP**: Operation type, sender/target MAC and IP addresses

**Layer 4 (Transport):**
- **TCP**: Port numbers, sequence/acknowledgment numbers, flags (SYN, ACK, FIN, etc.), window size
- **UDP**: Source/destination ports, length, checksum
- **ICMP**: Basic ICMP packet identification

**Layer 7 (Application):**
- Protocol identification by port number
- HTTP, HTTPS, DNS, FTP, SSH recognition
- Payload hex/ASCII dump (first 64 bytes)

### Filtering Capabilities
- TCP packets only
- UDP packets only
- ARP packets only
- DNS traffic (port 53)
- HTTP traffic (port 80)
- HTTPS traffic (port 443)
- Custom BPF filter expressions

### Session Management
- Store up to 10,000 packets per session
- Session-based packet inspection
- Packet ID tracking
- Timestamp recording
- Automatic memory management

### Inspection Tools
- Summary list of all captured packets
- Detailed packet breakdown by ID
- Full frame hex dump
- Layer-by-layer field extraction
- Common port identification

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                     User Interface                       │
│              (Menu System & Controls)                    │
└───────────────────────┬─────────────────────────────────┘
                        │
                        ▼
┌─────────────────────────────────────────────────────────┐
│                  Packet Capture Engine                   │
│              (libpcap Interface Layer)                   │
└─────┬───────────────────────────────────────────────────┘
      │
      ├─────────────┬──────────────┬────────────────────┐
      │             │              │                    │
      ▼             ▼              ▼                    ▼
┌──────────┐  ┌──────────┐  ┌──────────┐      ┌──────────────┐
│  Parser  │  │ Storage  │  │ Filters  │      │   Utilities  │
│  Layer   │  │  Manager │  │   (BPF)  │      │   (Helpers)  │
└──────────┘  └──────────┘  └──────────┘      └──────────────┘
     │              │
     │              │
     ▼              ▼
┌──────────────────────────────────────┐
│     Protocol Dissectors              │
│  L2: Ethernet                        │
│  L3: IPv4, IPv6, ARP                 │
│  L4: TCP, UDP, ICMP                  │
│  L7: Application Protocol Detection  │
└──────────────────────────────────────┘
```

## Prerequisites

### Operating System
- **Linux**: Ubuntu 16.04+, Fedora, CentOS, Debian, Arch Linux
- **macOS**: 10.12+ (with Xcode Command Line Tools)
- **BSD**: FreeBSD, OpenBSD (native libpcap support)

### Required Packages

**Ubuntu/Debian:**
```bash
sudo apt-get update
sudo apt-get install build-essential libpcap-dev
```

**Fedora/RHEL/CentOS:**
```bash
sudo dnf install gcc make libpcap-devel
# or
sudo yum install gcc make libpcap-devel
```

**macOS:**
```bash
# libpcap is pre-installed
# Install Xcode Command Line Tools if needed
xcode-select --install
```

**Arch Linux:**
```bash
sudo pacman -S gcc make libpcap
```

### Development Tools
- **GCC**: Version 7.0+ or compatible C compiler
- **Make**: GNU Make 4.0+
- **libpcap**: Version 1.8.0+ (library and headers)

### Permissions
Root/sudo privileges are required for packet capture in promiscuous mode.

## Installation

### Quick Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/yourusername/Packet-Sniffer.git
   cd Packet-Sniffer/packet-sniffer
   ```

2. **Build the project**
   ```bash
   make
   ```

3. **Verify installation**
   ```bash
   ./cshark --help
   # or simply run
   sudo ./cshark
   ```

### Build Options

**Standard build:**
```bash
make
```

**Debug build (with symbols):**
```bash
make CFLAGS="-Wall -Wextra -g -O0 -I./include"
```

**Optimized release build:**
```bash
make CFLAGS="-Wall -O3 -DNDEBUG -I./include"
```

**Clean build artifacts:**
```bash
make clean
```

**Rebuild from scratch:**
```bash
make clean && make
```

## Usage

### Quick Start

```bash
# Run with root privileges
sudo ./cshark
```

### Interface Selection

When launched, C-Shark will display all available network interfaces:

```
[C-Shark] The Command-Line Packet Predator
==============================================
Available network interfaces:
1. eth0 (192.168.1.100) - Ethernet adapter
2. wlan0 (192.168.1.101) - Wireless adapter
3. lo (127.0.0.1) - Loopback
4. docker0 (172.17.0.1) - Docker bridge

Select an interface to sniff (1-4):
```

**Tip**: Use `lo` (loopback) for testing without network traffic.

### Capture Modes

After selecting an interface, you'll see the main menu:

```
[C-Shark] Interface 'eth0' selected. What's next?

1. Start Sniffing (All Packets)
2. Start Sniffing (With Filters)
3. Inspect Last Session
4. Exit C-Shark
Enter your choice:
```

#### Option 1: Capture All Packets

Captures all traffic on the selected interface with real-time dissection:

```bash
# Select option 1
# Press Ctrl+C to stop capture
```

**Output Example:**
```
-----------------------------------------
Packet #1 | Timestamp: 2025-12-19 14:32:45.123456 | Length: 74 bytes
L2 (Ethernet): Dst MAC: aa:bb:cc:dd:ee:ff | Src MAC: 11:22:33:44:55:66 | EtherType: IPv4 (0x0800)
L3 (IPv4): Src IP: 192.168.1.100 | Dst IP: 8.8.8.8 | Protocol: UDP (17) | TTL: 64
L4 (UDP): Src Port: 54321 | Dst Port: 53 (DNS) | Length: 40 bytes
L7: DNS request detected
-----------------------------------------
```

#### Option 2: Filtered Capture

Apply BPF filters for targeted packet capture:

```
--- Filter by Protocol ---
1. TCP
2. UDP
3. ARP
4. DNS (port 53)
5. HTTP (port 80)
6. HTTPS (port 443)
Enter filter choice:
```

**Example**: Select option 5 to capture only HTTP traffic.

#### Option 3: Inspect Last Session

Review previously captured packets:

```
--- Last Session Summary ---
#1  | 2025-12-19 14:32:45.123456 | 74 bytes  | IPv4: 192.168.1.100 -> 8.8.8.8
#2  | 2025-12-19 14:32:46.234567 | 60 bytes  | ARP Request
#3  | 2025-12-19 14:32:47.345678 | 1514 bytes | IPv4: 192.168.1.100 -> 93.184.216.34

Enter Packet ID to inspect (or 0 to go back):
```

### Packet Inspection

Enter a packet ID to view detailed breakdown:

```
============================================
Packet #1 - Detailed Inspection
============================================

--- Layer 2: Ethernet Header ---
Destination MAC: aa:bb:cc:dd:ee:ff
Source MAC:      11:22:33:44:55:66
EtherType:       IPv4 (0x0800)

--- Layer 3: IPv4 Header ---
Source IP:       192.168.1.100
Destination IP:  8.8.8.8
Protocol:        UDP (17)
TTL:             64
Identification:  0x1234
Total Length:    60 bytes
Header Length:   20 bytes

--- Layer 4: UDP Header ---
Source Port:     54321
Destination Port: 53 (DNS)
Length:          40 bytes
Checksum:        0xabcd

--- Layer 7: Payload ---
Protocol:        DNS
Payload Length:  32 bytes

Hex/ASCII Dump (first 64 bytes):
0000: 12 34 01 00 00 01 00 00  00 00 00 00 03 77 77 77  .4...........www
0010: 06 67 6f 6f 67 6c 65 03  63 6f 6d 00 00 01 00 01  .google.com.....
```

### Interactive Controls

- **Ctrl+C during capture**: Stop capture gracefully, return to menu
- **Ctrl+D at prompt**: Exit application cleanly
- **Invalid input**: Error message with prompt retry

## Protocol Support

### Supported Protocols

| Layer | Protocol | Status | Features |
|-------|----------|--------|----------|
| L2 | Ethernet II | Full | MAC addresses, EtherType |
| L3 | IPv4 | Full | All header fields, flags |
| L3 | IPv6 | Full | All header fields |
| L3 | ARP | Full | Request/Reply, addresses |
| L4 | TCP | Full | Ports, flags, seq/ack, window |
| L4 | UDP | Full | Ports, length, checksum |
| L4 | ICMP | Basic | Type identification |
| L7 | HTTP | Detection | Port-based identification |
| L7 | HTTPS/TLS | Detection | Port-based identification |
| L7 | DNS | Detection | Port-based identification |
| L7 | FTP | Detection | Port-based identification |
| L7 | SSH | Detection | Port-based identification |

### Common Port Recognition

C-Shark automatically identifies common services by port number:

| Port | Service | Protocol |
|------|---------|----------|
| 20/21 | FTP | TCP |
| 22 | SSH | TCP |
| 23 | Telnet | TCP |
| 25 | SMTP | TCP |
| 53 | DNS | TCP/UDP |
| 80 | HTTP | TCP |
| 110 | POP3 | TCP |
| 143 | IMAP | TCP |
| 443 | HTTPS | TCP |
| 3306 | MySQL | TCP |
| 5432 | PostgreSQL | TCP |
| 8080 | HTTP-Alt | TCP |

## Filtering

### Berkeley Packet Filter (BPF)

C-Shark uses libpcap's BPF for efficient packet filtering at the kernel level.

### Available Filters

**Protocol-based:**
```
tcp                     # All TCP packets
udp                     # All UDP packets
arp                     # All ARP packets
icmp                    # All ICMP packets
```

**Port-based:**
```
tcp port 80             # HTTP traffic
tcp port 443            # HTTPS traffic
udp port 53             # DNS queries
tcp port 22             # SSH connections
```

**Host-based:**
```
host 192.168.1.1        # Specific host
src host 10.0.0.1       # Source host
dst host 8.8.8.8        # Destination host
```

**Network-based:**
```
net 192.168.1.0/24      # Entire subnet
```

**Complex Filters:**
```
tcp and port 80                    # TCP on port 80
host 192.168.1.1 and tcp port 443  # HTTPS to/from host
tcp port 80 or tcp port 443        # HTTP or HTTPS
not arp                            # Exclude ARP
```

### Custom Filter Examples

While C-Shark provides menu-driven filters, you can modify the code to add custom filters:

```c
// In main.c, modify filter_exp for custom filters
strcpy(filter_exp, "tcp and (port 80 or port 443)");
```

## Project Structure

```
Packet-Sniffer/
├── packet-sniffer/
│   ├── include/
│   │   ├── common.h          # Global definitions and includes
│   │   ├── sniffer.h         # Packet capture interface
│   │   ├── parser.h          # Protocol parsing interface
│   │   ├── storage.h         # Session storage interface
│   │   └── utils.h           # Utility functions interface
│   │
│   ├── src/
│   │   ├── main.c            # Entry point, menu system
│   │   ├── sniffer.c         # Packet capture engine
│   │   ├── parser.c          # Protocol dissectors
│   │   ├── storage.c         # Packet storage management
│   │   └── utils.c           # Helper functions
│   │
│   ├── obj/                  # Object files (generated)
│   ├── Makefile              # Build configuration
│   ├── cshark                # Compiled executable (generated)
│   └── README.md             # Detailed usage documentation
│
└── README.md                 # This file
```

### Module Descriptions

**common.h**: Central header file with includes, constants, and type definitions used across all modules.

**sniffer.c/h**: 
- Interface discovery using `pcap_findalldevs()`
- Packet capture setup with `pcap_open_live()`
- BPF filter compilation and application
- Packet capture loop with `pcap_loop()`

**parser.c/h**:
- Layer-by-layer protocol dissection
- Ethernet frame parsing
- IPv4/IPv6 header extraction
- TCP/UDP header parsing
- Payload identification and hex dump

**storage.c/h**:
- In-memory packet storage (circular buffer)
- Packet retrieval by ID
- Session management
- Memory allocation and cleanup

**utils.c/h**:
- MAC address formatting
- IP address conversion
- Port number to service name mapping
- Hex/ASCII dump generation
- Signal handling

**main.c**:
- Program initialization
- User interface and menu system
- Interface selection
- Filter configuration
- Session inspection orchestration

## Technical Implementation

### Packet Capture Flow

```c
// 1. Open capture device
pcap_t *handle = pcap_open_live(device, BUFSIZ, 1, 1000, errbuf);

// 2. Compile and apply filter
struct bpf_program fp;
pcap_compile(handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN);
pcap_setfilter(handle, &fp);

// 3. Start capture loop
pcap_loop(handle, -1, packet_handler, NULL);

// 4. Cleanup
pcap_freecode(&fp);
pcap_close(handle);
```

### Packet Dissection Strategy

**Top-down parsing:**
1. Extract Ethernet header (14 bytes)
2. Determine EtherType to identify L3 protocol
3. Parse L3 header (IPv4: variable, IPv6: 40 bytes)
4. Determine L3 protocol field for L4 protocol
5. Parse L4 header (TCP: variable, UDP: 8 bytes)
6. Extract payload and identify application protocol

### Memory Management

```c
typedef struct {
    int id;
    struct timeval timestamp;
    u_int32_t len;
    u_char *data;  // Dynamically allocated
} captured_packet;

static captured_packet packets[MAX_PACKETS];
static int packet_count = 0;

void store_packet(int id, const struct pcap_pkthdr *header, const u_char *packet) {
    if (packet_count >= MAX_PACKETS) {
        // Free oldest packet
        free(packets[0].data);
        // Shift array left
        memmove(&packets[0], &packets[1], sizeof(captured_packet) * (MAX_PACKETS - 1));
        packet_count--;
    }
    
    // Store new packet
    packets[packet_count].id = id;
    packets[packet_count].timestamp = header->ts;
    packets[packet_count].len = header->len;
    packets[packet_count].data = malloc(header->len);
    memcpy(packets[packet_count].data, packet, header->len);
    packet_count++;
}
```

### Signal Handling

```c
volatile sig_atomic_t stop_capture = 0;

void signal_handler(int sig) {
    if (sig == SIGINT) {
        stop_capture = 1;
        printf("\n[Capture stopped by user]\n");
    }
}

// In capture loop
void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    if (stop_capture) {
        pcap_breakloop((pcap_t *)args);
        return;
    }
    // Process packet...
}
```

### Performance Considerations

- **Zero-copy**: Direct access to packet buffers
- **Kernel-level filtering**: BPF filters in kernel space
- **Efficient storage**: Circular buffer for packet history
- **Minimal overhead**: Optimized parsing routines

## Security Considerations

### Permissions and Privileges

**Why root is required:**
- Promiscuous mode requires CAP_NET_RAW capability
- Access to raw network interfaces
- Binding to system network stack

**Best practices:**
```bash
# Option 1: Run with sudo (temporary elevation)
sudo ./cshark

# Option 2: Set capabilities (Linux only, persistent)
sudo setcap cap_net_raw,cap_net_admin=eip ./cshark
./cshark  # Can now run without sudo

# Option 3: Add user to privileged group
sudo usermod -a -G wireshark $USER
# Logout and login required
```

### Privacy and Legal Considerations

**Important warnings:**
- Only capture traffic on networks you own or have authorization to monitor
- Network sniffing may be illegal without proper authorization
- Captured packets may contain sensitive information (passwords, personal data)
- Follow your organization's security policies
- Comply with applicable laws (GDPR, CCPA, HIPAA, etc.)

### Data Handling

- Packets are stored in memory only (not written to disk by default)
- Clear sessions before capturing sensitive networks
- Be mindful of memory consumption with large captures
- Consider encryption if extending to log files

## Examples

### Example 1: Capture DNS Traffic

```bash
sudo ./cshark

# Select your active network interface
1

# Choose filtered capture
2

# Select DNS filter
4

# Watch DNS queries and responses
# Press Ctrl+C when done
```

### Example 2: Monitor HTTP Traffic

```bash
sudo ./cshark

# Select interface
1

# Choose filtered capture
2

# Select HTTP filter
5

# Observe HTTP requests
# Press Ctrl+C to stop

# Inspect captured packets
3

# Enter packet ID for details
1
```

### Example 3: ARP Inspection

```bash
sudo ./cshark

# Select interface
1

# Filtered capture
2

# ARP filter
3

# Capture ARP requests and replies
# Useful for detecting ARP spoofing
```

### Example 4: Full Session Workflow

```bash
# 1. Start capture
sudo ./cshark
> 1  # Select eth0
> 1  # Capture all packets

# 2. Generate some traffic
# (Open browser, ping, etc.)

# 3. Stop capture with Ctrl+C

# 4. Inspect session
> 3  # Inspect last session

# 5. View summary
# (Lists all captured packets)

# 6. Examine specific packet
> 5  # Enter packet ID 5

# 7. View another packet
> 0  # Back to summary
> 10 # Packet ID 10

# 8. Return to main menu
> 0

# 9. Exit
> 4
```

## Troubleshooting

### Common Issues

**No interfaces found:**
```bash
# Check permissions
sudo ./cshark

# Verify libpcap installation
ldconfig -p | grep libpcap

# List interfaces manually
ip link show
ifconfig
```

**Permission denied:**
```bash
# Run with sudo
sudo ./cshark

# Or set capabilities
sudo setcap cap_net_raw,cap_net_admin=eip ./cshark
```

**Compilation errors:**
```bash
# Install libpcap headers
sudo apt-get install libpcap-dev

# Check GCC version
gcc --version  # Should be 7.0+

# Clean and rebuild
make clean
make
```

**No packets captured:**
- Verify interface is up: `ip link show`
- Check if interface is in use by another sniffer
- Try different interface (e.g., loopback `lo`)
- Disable hardware offloading: `sudo ethtool -K eth0 gro off lro off`
- Check firewall rules

**Segmentation fault:**
- Update libpcap: `sudo apt-get upgrade libpcap-dev`
- Rebuild with debug symbols: `make clean && make CFLAGS="-g -O0"`
- Run with GDB: `sudo gdb ./cshark`

**Interface not in promiscuous mode:**
```bash
# Verify promiscuous mode
ip link show eth0 | grep PROMISC

# Manually enable (testing)
sudo ip link set eth0 promisc on
```

## Contributing

Contributions are welcome! This project is open for enhancements and bug fixes.

### Development Guidelines

**Code style:**
- Follow K&R C style
- Use 4-space indentation
- Comment complex logic
- Keep functions focused and modular

**Before submitting:**
1. Test on multiple interfaces
2. Verify memory leaks: `valgrind --leak-check=full sudo ./cshark`
3. Check compilation warnings: `make CFLAGS="-Wall -Wextra -Werror"`
4. Document new features

**How to contribute:**
1. Fork the repository
2. Create feature branch: `git checkout -b feature/new-protocol`
3. Commit changes: `git commit -m "Add IPv6 extension header parsing"`
4. Push to branch: `git push origin feature/new-protocol`
5. Submit pull request

### Enhancement Ideas

- [ ] VLAN tag support (802.1Q)
- [ ] MPLS label parsing
- [ ] GRE tunnel detection
- [ ] IPv6 extension headers
- [ ] Packet statistics dashboard
- [ ] Export to PCAP file
- [ ] Import from PCAP file
- [ ] Real-time bandwidth calculation
- [ ] TCP stream reconstruction
- [ ] Deep packet inspection (DPI)
- [ ] Anomaly detection
- [ ] Colorized output
- [ ] ncurses-based UI

## License

This project is available for educational and professional review purposes. Please contact the repository owner for licensing information.

## Acknowledgments

### Technologies Used
- **libpcap**: Packet capture library by tcpdump.org
- **BPF**: Berkeley Packet Filter for efficient filtering
- **POSIX**: Standard Unix APIs

### References
- [libpcap Programming Tutorial](https://www.tcpdump.org/pcap.html)
- [Berkeley Packet Filter Guide](https://biot.com/capstats/bpf.html)
- [RFC 791 - Internet Protocol](https://tools.ietf.org/html/rfc791)
- [RFC 793 - Transmission Control Protocol](https://tools.ietf.org/html/rfc793)
- [RFC 768 - User Datagram Protocol](https://tools.ietf.org/html/rfc768)
- [RFC 826 - Address Resolution Protocol](https://tools.ietf.org/html/rfc826)

### Educational Resources
- *TCP/IP Illustrated, Volume 1* by W. Richard Stevens
- *Computer Networks* by Andrew S. Tanenbaum
- Wireshark documentation and dissector code

---

**Built with C and libpcap for network analysis and education**