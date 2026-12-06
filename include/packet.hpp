#pragma once
#include <string>
#include <cstdint>
#include <vector>
#include <utility>
#include <sys/time.h>

static constexpr int SNAPLEN = 1500;

enum class Proto : uint8_t {
    UNKNOWN = 0,
    TCP,
    UDP,
    ICMP,
    ICMPV6,
    IGMP,
    GRE,
    ESP,
    AH,
    SCTP,
    OSPF,
    ARP,
    OTHER,
};

struct Packet {
    std::string src_ip;
    std::string dst_ip;
    Proto       proto    = Proto::UNKNOWN;
    uint16_t    src_port = 0;
    uint16_t    dst_port = 0;
    uint32_t    length   = 0;
    uint32_t    wire_length = 0;
    double      timestamp = 0.0;
    std::vector<uint8_t> raw_bytes;
    std::vector<uint8_t> tcp_payload;
    std::vector<std::string> details;
    uint32_t    tcp_sequence = 0;
    uint32_t    tcp_acknowledgment = 0;
    uint16_t    tcp_window = 0;
    uint8_t     tcp_flags = 0;
    uint32_t    payload_offset = 0;
    bool        tcp_syn = false;
    bool        tcp_fin = false;
    bool        tcp_rst = false;
    bool        is_ipv6  = false;
    std::string hostname;
    std::string application_protocol;
    std::string application_info;
    std::string dhcp_client_hostname;
    std::string dhcp_assigned_ip;
    std::string dhcp_message_type;
    std::string ssh_banner;
    std::vector<std::pair<std::string, std::string>> dns_answers; // IP, hostname
    std::string http_method;
    std::string http_path;

    bool is_dns()   const { return src_port == 53 || dst_port == 53 || is_mdns() || is_llmnr(); }
    bool is_mdns()  const { return src_port == 5353 || dst_port == 5353; }
    bool is_llmnr() const { return src_port == 5355 || dst_port == 5355; }
    bool is_dhcp()  const { return proto == Proto::UDP && (src_port == 67 || src_port == 68 || dst_port == 67 || dst_port == 68); }
    bool is_ssh()   const { return proto == Proto::TCP && (src_port == 22 || dst_port == 22); }
    bool is_smb()   const { return proto == Proto::TCP && (src_port == 139 || src_port == 445 || dst_port == 139 || dst_port == 445); }
    bool is_http()  const { return dst_port == 80  || src_port == 80;  }
    bool is_https() const { return dst_port == 443 || src_port == 443; }

    std::string proto_str() const;
    std::string service()   const;
};

bool parse_packet(const uint8_t* data, uint32_t caplen, Packet& out);
