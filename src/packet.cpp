#include "packet.hpp"
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/ip_icmp.h>
#include <arpa/inet.h>
#include <cstring>
#include <algorithm>
#include <cctype>
#include <unordered_map>
#include <sstream>
#include <iomanip>

#ifndef ETH_P_IPV6
#define ETH_P_IPV6 0x86DD
#endif
#ifndef ETH_P_ARP
#define ETH_P_ARP 0x0806
#endif
#ifndef IPPROTO_SCTP
#define IPPROTO_SCTP 132
#endif
#ifndef IPPROTO_OSPFIGP
#define IPPROTO_OSPFIGP 89
#endif

static std::string ip4_str(uint32_t addr_net)
{
    char buf[INET_ADDRSTRLEN];
    ::inet_ntop(AF_INET, &addr_net, buf, sizeof(buf));
    return buf;
}

static std::string ip6_str(const uint8_t* addr)
{
    char buf[INET6_ADDRSTRLEN];
    ::inet_ntop(AF_INET6, addr, buf, sizeof(buf));
    return buf;
}

static std::string mac_str(const uint8_t* addr)
{
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (int i = 0; i < 6; ++i) {
        if (i) out << ':';
        out << std::setw(2) << unsigned(addr[i]);
    }
    return out.str();
}

static void parse_arp(const uint8_t* data, uint32_t len, Packet& pkt)
{
    if (len < 28) return;
    uint16_t ptype = (uint16_t(data[2]) << 8) | data[3];
    if (ptype != 0x0800) return;
    uint32_t spa, tpa;
    std::memcpy(&spa, data + 14, 4);
    std::memcpy(&tpa, data + 24, 4);
    pkt.src_ip = ip4_str(spa);
    pkt.dst_ip = ip4_str(tpa);
}

static void parse_http(const uint8_t* payload, uint32_t plen, Packet& pkt)
{
    if (plen < 8) return;

    static const char* methods[] = {
        "GET ", "POST ", "PUT ", "DELETE ",
        "HEAD ", "OPTIONS ", "PATCH ", "CONNECT "
    };
    bool found = false;
    for (auto* m : methods) {
        if (std::strncmp(reinterpret_cast<const char*>(payload),
                         m, std::strlen(m)) == 0) { found = true; break; }
    }
    if (!found) return;

    const char* text = reinterpret_cast<const char*>(payload);
    uint32_t    tlen = std::min(plen, uint32_t(1024));

    const char* sp1 = static_cast<const char*>(std::memchr(text, ' ', tlen));
    if (!sp1) return;
    pkt.http_method.assign(text, sp1 - text);

    const char* sp2 = static_cast<const char*>(
        std::memchr(sp1 + 1, ' ', tlen - (sp1 + 1 - text)));
    if (!sp2) return;
    pkt.http_path.assign(sp1 + 1, sp2 - sp1 - 1);

    std::string request(text, tlen);
    std::string lowered = request;
    std::transform(lowered.begin(), lowered.end(), lowered.begin(),
        [](unsigned char c) { return char(std::tolower(c)); });
    const std::string host_hdr = "\r\nhost: ";
    const size_t host_pos = lowered.find(host_hdr);
    if (host_pos != std::string::npos) {
        size_t value = host_pos + host_hdr.size();
        size_t end = request.find("\r\n", value);
        if (end != std::string::npos) pkt.hostname.assign(request, value, end - value);
    }
    pkt.details.push_back("HTTP method: " + pkt.http_method);
    pkt.details.push_back("HTTP path: " + pkt.http_path);
    if (!pkt.hostname.empty()) pkt.details.push_back("HTTP Host: " + pkt.hostname);
}

static void parse_tls_sni(const uint8_t* data, uint32_t dlen, Packet& pkt)
{
    if (dlen < 5 || data[0] != 0x16) return;
    std::ostringstream record;
    record << "TLS record: type 0x" << std::hex << unsigned(data[0])
           << ", version " << unsigned(data[1]) << '.' << unsigned(data[2]);
    pkt.details.push_back(record.str());
    if (dlen < 43 || data[5] != 0x01) return;
    pkt.details.push_back("TLS handshake: ClientHello");

    uint32_t off = 5 + 1 + 3 + 2 + 32;
    std::ostringstream legacy;
    legacy << "TLS ClientHello legacy version: " << unsigned(data[9]) << '.' << unsigned(data[10]);
    pkt.details.push_back(legacy.str());
    if (off >= dlen) return;

    uint8_t sid = data[off++];
    off += sid;
    if (off + 2 > dlen) return;

    uint16_t cs = (uint16_t(data[off]) << 8) | data[off+1];
    pkt.details.push_back("TLS cipher suites: " + std::to_string(cs / 2));
    off += 2 + cs;
    if (off + 1 > dlen) return;

    off += data[off] + 1;
    if (off + 2 > dlen) return;

    uint16_t ext_total = (uint16_t(data[off]) << 8) | data[off+1];
    off += 2;
    uint32_t ext_end = std::min(off + uint32_t(ext_total), dlen);
    std::string extensions = "TLS extensions:";

    while (off + 4 <= ext_end) {
        uint16_t etype = (uint16_t(data[off]) << 8) | data[off+1];
        uint16_t elen  = (uint16_t(data[off+2]) << 8) | data[off+3];
        off += 4;
        extensions += " " + std::to_string(etype);
        if (etype == 0x0000) {
            if (off + 5 > ext_end) break;
            uint8_t  ntype = data[off+2];
            uint16_t nlen  = (uint16_t(data[off+3]) << 8) | data[off+4];
            off += 5;
            if (ntype == 0 && off + nlen <= ext_end)
                pkt.hostname.assign(reinterpret_cast<const char*>(data + off), nlen);
            if (!pkt.hostname.empty()) pkt.details.push_back("TLS SNI: " + pkt.hostname);
            break;
        }
        off += elen;
    }
    pkt.details.push_back(extensions);
}

static void parse_quic_sni(const uint8_t* data, uint32_t dlen, Packet& pkt)
{
    if (dlen < 6) return;

    if ((data[0] & 0x80) == 0) return;
    if ((data[0] & 0x30) != 0x00) return;
    uint32_t version = (uint32_t(data[1]) << 24) | (uint32_t(data[2]) << 16)
                     | (uint32_t(data[3]) << 8)  |  uint32_t(data[4]);
    if (version == 0) return;

    uint32_t off = 5;
    if (off >= dlen) return;
    uint8_t dcil = data[off++];
    off += dcil;
    if (off >= dlen) return;
    uint8_t scil = data[off++];
    off += scil;
    if (off >= dlen) return;
    uint8_t token_len_byte = data[off++];
    uint64_t token_len = 0;
    if ((token_len_byte & 0xC0) == 0x00) {
        token_len = token_len_byte & 0x3F;
    } else if ((token_len_byte & 0xC0) == 0x40) {
        if (off >= dlen) return;
        token_len = (uint64_t(token_len_byte & 0x3F) << 8) | data[off++];
    } else {
        return;
    }
    off += (uint32_t)token_len;
    if (off + 2 > dlen) return;
    uint8_t len_byte = data[off++];
    if ((len_byte & 0xC0) == 0x40) {
        off++;
    } else if ((len_byte & 0xC0) == 0x80) {
        off += 3;
    } else if ((len_byte & 0xC0) == 0xC0) {
        off += 7;
    }
    uint8_t pn_len = (data[0] & 0x03) + 1;
    off += pn_len;

    if (off >= dlen) return;
    const uint8_t* payload = data + off;
    uint32_t       plen    = dlen - off;
    for (uint32_t i = 0; i + 8 < plen; ++i) {
        if (payload[i] == 0x06) {
            for (uint32_t j = i + 1; j + 6 < plen; ++j) {
                if (payload[j] == 0x01) {
                    parse_tls_sni(payload + j - 1, plen - j + 1, pkt);
                    if (!pkt.hostname.empty()) return;
                }
            }
            break;
        }
    }
}

static bool dns_read_name(const uint8_t* data, uint32_t dlen, uint32_t offset,
                          std::string& name, uint32_t& next)
{
    uint32_t pos = offset;
    bool jumped = false;
    unsigned hops = 0;
    name.clear();

    while (pos < dlen && hops++ < 32) {
        uint8_t length = data[pos];
        if (length == 0) {
            if (!jumped) next = pos + 1;
            return true;
        }
        if ((length & 0xC0) == 0xC0) {
            if (pos + 1 >= dlen) return false;
            uint32_t pointer = ((uint32_t(length & 0x3F) << 8) | data[pos + 1]);
            if (pointer >= dlen) return false;
            if (!jumped) next = pos + 2;
            pos = pointer;
            jumped = true;
            continue;
        }
        if (length & 0xC0 || pos + 1 + length > dlen) return false;
        if (!name.empty()) name += '.';
        name.append(reinterpret_cast<const char*>(data + pos + 1), length);
        pos += 1 + length;
    }
    return false;
}

static void parse_dns(const uint8_t* data, uint32_t dlen, Packet& pkt)
{
    if (dlen < 12) return;
    const bool response = (data[2] & 0x80) != 0;
    const uint16_t qdcount = (uint16_t(data[4]) << 8) | data[5];
    const uint16_t ancount = (uint16_t(data[6]) << 8) | data[7];
    uint32_t off = 12;
    std::string question;

    for (uint16_t i = 0; i < qdcount; ++i) {
        std::string name;
        uint32_t next = 0;
        if (!dns_read_name(data, dlen, off, name, next) || next + 4 > dlen) return;
        if (i == 0) question = name;
        off = next + 4; // QTYPE and QCLASS
    }
    if (!response) {
        if (!question.empty()) {
            pkt.hostname = question;
            pkt.details.push_back("DNS query: " + question);
        }
        return;
    }

    std::vector<std::pair<std::string, std::string>> addresses; // owner, IP
    std::vector<std::pair<std::string, std::string>> aliases;   // alias, target
    for (uint16_t i = 0; i < ancount; ++i) {
        std::string owner;
        uint32_t next = 0;
        if (!dns_read_name(data, dlen, off, owner, next) || next + 10 > dlen) break;
        uint16_t type = (uint16_t(data[next]) << 8) | data[next + 1];
        uint16_t klass = (uint16_t(data[next + 2]) << 8) | data[next + 3];
        uint16_t rdlength = (uint16_t(data[next + 8]) << 8) | data[next + 9];
        uint32_t rdata = next + 10;
        if (rdata + rdlength > dlen) break;

        if (klass == 1 && type == 1 && rdlength == 4) {
            uint32_t address;
            std::memcpy(&address, data + rdata, 4);
            addresses.emplace_back(owner, ip4_str(address));
        } else if (klass == 1 && type == 28 && rdlength == 16) {
            addresses.emplace_back(owner, ip6_str(data + rdata));
        } else if (klass == 1 && type == 5) {
            std::string target;
            uint32_t ignored = 0;
            if (dns_read_name(data, dlen, rdata, target, ignored) &&
                ignored <= rdata + rdlength)
                aliases.emplace_back(owner, target);
        }
        off = rdata + rdlength;
    }

    for (const auto& address : addresses)
        pkt.dns_answers.emplace_back(address.second, address.first);
    for (const auto& alias : aliases) {
        std::string target = alias.second;
        for (unsigned hop = 0; hop < 8; ++hop) {
            bool resolved = false;
            for (const auto& address : addresses) {
                if (address.first == target) {
                    pkt.dns_answers.emplace_back(address.second, alias.first);
                    resolved = true;
                }
            }
            if (resolved) break;
            auto next = std::find_if(aliases.begin(), aliases.end(),
                [&](const auto& item) { return item.first == target; });
            if (next == aliases.end()) break;
            target = next->second;
        }
    }
    for (const auto& answer : pkt.dns_answers)
        pkt.details.push_back("DNS answer: " + answer.second + " -> " + answer.first);
}

static std::string dhcp_message_name(uint8_t type)
{
    switch (type) {
        case 1: return "Discover";
        case 2: return "Offer";
        case 3: return "Request";
        case 4: return "Decline";
        case 5: return "ACK";
        case 6: return "NAK";
        case 7: return "Release";
        case 8: return "Inform";
        default: return "Unknown";
    }
}

static void parse_dhcp(const uint8_t* data, uint32_t dlen, Packet& pkt)
{
    if (dlen < 240 || data[236] != 99 || data[237] != 130 ||
        data[238] != 83 || data[239] != 99) return;
    pkt.application_protocol = "DHCP";
    uint32_t xid = (uint32_t(data[4]) << 24) | (uint32_t(data[5]) << 16) |
                   (uint32_t(data[6]) << 8) | data[7];
    std::ostringstream bootp;
    bootp << "BOOTP operation: " << (data[0] == 1 ? "request" : "reply")
          << ", transaction ID: 0x" << std::hex << xid;
    pkt.details.push_back(bootp.str());
    uint32_t offered_address;
    std::memcpy(&offered_address, data + 16, 4);
    pkt.dhcp_assigned_ip = ip4_str(offered_address);
    if (pkt.dhcp_assigned_ip != "0.0.0.0")
        pkt.details.push_back("DHCP offered address: " + pkt.dhcp_assigned_ip);

    uint8_t message_type = 0;
    for (uint32_t off = 240; off < dlen;) {
        uint8_t code = data[off++];
        if (code == 0) continue;
        if (code == 255) break;
        if (off >= dlen) break;
        uint8_t length = data[off++];
        if (off + length > dlen) break;
        const uint8_t* value = data + off;
        if (code == 12 && length > 0) {
            pkt.dhcp_client_hostname.assign(reinterpret_cast<const char*>(value), length);
            pkt.details.push_back("DHCP client hostname: " + pkt.dhcp_client_hostname);
        } else if (code == 53 && length == 1) {
            message_type = value[0];
            pkt.dhcp_message_type = dhcp_message_name(message_type);
            pkt.details.push_back("DHCP message type: " + pkt.dhcp_message_type);
        } else if ((code == 50 || code == 54 || code == 1 || code == 3 || code == 6) && length >= 4) {
            std::string option_name = code == 50 ? "requested address" :
                code == 54 ? "server identifier" : code == 1 ? "subnet mask" :
                code == 3 ? "router" : "DNS server";
            for (uint32_t i = 0; i + 4 <= length; i += 4) {
                uint32_t address;
                std::memcpy(&address, value + i, 4);
                pkt.details.push_back("DHCP " + option_name + ": " + ip4_str(address));
            }
        }
        off += length;
    }
    pkt.application_info = "DHCP " + (pkt.dhcp_message_type.empty()
        ? std::string("message") : pkt.dhcp_message_type);
    if (!pkt.dhcp_client_hostname.empty())
        pkt.application_info += " from " + pkt.dhcp_client_hostname;
}

static uint16_t read_le16(const uint8_t* p)
{
    return uint16_t(p[0]) | (uint16_t(p[1]) << 8);
}

static uint32_t read_le32(const uint8_t* p)
{
    return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static uint64_t read_le64(const uint8_t* p)
{
    return uint64_t(read_le32(p)) | (uint64_t(read_le32(p + 4)) << 32);
}

static void parse_ssh(const uint8_t* data, uint32_t dlen, Packet& pkt)
{
    if (!pkt.is_ssh()) return;
    pkt.application_protocol = "SSH";
    pkt.application_info = "SSH traffic";
    if (dlen == 0) return;
    uint32_t length = std::min<uint32_t>(dlen, 255);
    const char* text = reinterpret_cast<const char*>(data);
    std::string payload(text, length);
    size_t marker = payload.find("SSH-");
    if (marker == std::string::npos) return;
    size_t end = payload.find_first_of("\r\n", marker);
    pkt.ssh_banner = payload.substr(marker, end == std::string::npos
        ? std::string::npos : end - marker);
    pkt.application_info = "SSH " + pkt.ssh_banner;
    pkt.details.push_back("SSH identification: " + pkt.ssh_banner);
    size_t dash = pkt.ssh_banner.find('-', 4);
    if (dash != std::string::npos)
        pkt.details.push_back("SSH software: " + pkt.ssh_banner.substr(dash + 1));
}

static std::string smb2_command_name(uint16_t command)
{
    static const char* names[] = {"Negotiate", "SessionSetup", "Logoff", "TreeConnect",
        "TreeDisconnect", "Create", "Close", "Flush", "Read", "Write", "Lock",
        "IOCTL", "Cancel", "Echo", "QueryDirectory", "ChangeNotify", "QueryInfo",
        "SetInfo", "OplockBreak"};
    return command < sizeof(names) / sizeof(names[0]) ? names[command] : "Command";
}

static std::string smb1_command_name(uint8_t command)
{
    switch (command) {
        case 0x04: return "Close";
        case 0x25: return "ReadAndX";
        case 0x2B: return "Echo";
        case 0x2D: return "LockingAndX";
        case 0x2E: return "WriteAndX";
        case 0x72: return "Negotiate";
        case 0x73: return "SessionSetupAndX";
        case 0x75: return "TreeConnectAndX";
        case 0xA0: return "NTTransact";
        case 0xA2: return "NTCreateAndX";
        default: return "Command";
    }
}

static void parse_smb(const uint8_t* data, uint32_t dlen, Packet& pkt)
{
    if (!pkt.is_smb()) return;
    pkt.application_protocol = "SMB";
    pkt.application_info = "SMB traffic";
    uint32_t off = 0;
    if (dlen >= 4 && data[0] == 0x00) {
        uint32_t netbios_length = (uint32_t(data[1]) << 16) |
            (uint32_t(data[2]) << 8) | data[3];
        off = 4;
        pkt.details.push_back("NetBIOS session payload: " + std::to_string(netbios_length) + " bytes");
    }
    if (off + 4 > dlen || data[off + 1] != 'S' || data[off + 2] != 'M' || data[off + 3] != 'B') return;

    if (data[off] == 0xFE && off + 64 <= dlen) {
        uint16_t command = read_le16(data + off + 12);
        uint32_t flags = read_le32(data + off + 16);
        uint64_t message_id = read_le64(data + off + 24);
        const bool response = (flags & 1u) != 0;
        pkt.application_info = std::string("SMB2 ") + smb2_command_name(command) +
            (response ? " response" : " request");
        pkt.details.push_back("SMB dialect family: SMB2/3");
        pkt.details.push_back("SMB2 command: " + smb2_command_name(command) +
                              " (" + std::to_string(command) + ")");
        pkt.details.push_back("SMB2 message ID: " + std::to_string(message_id));
        pkt.details.push_back("SMB2 tree ID: " + std::to_string(read_le32(data + off + 36)));
        pkt.details.push_back("SMB2 session ID: " + std::to_string(read_le64(data + off + 40)));
        if (response)
            pkt.details.push_back("SMB2 status: 0x" + [&] { std::ostringstream s; s << std::hex << read_le32(data + off + 8); return s.str(); }());
    } else if (data[off] == 0xFF && off + 32 <= dlen) {
        uint8_t command = data[off + 4];
        uint32_t status = read_le32(data + off + 5);
        const bool response = (data[off + 9] & 0x80) != 0;
        std::ostringstream detail;
        detail << "SMB1 command: " << smb1_command_name(command) << " (0x"
               << std::hex << unsigned(command) << ')'
               << ", status: 0x" << status;
        pkt.application_info = "SMB1 " + smb1_command_name(command) +
            (response ? " response" : " request");
        pkt.details.push_back("SMB dialect family: SMB1");
        pkt.details.push_back(detail.str());
        pkt.details.push_back("SMB1 tree ID: " + std::to_string(read_le16(data + off + 24)));
        pkt.details.push_back("SMB1 user ID: " + std::to_string(read_le16(data + off + 28)));
    }
}

std::string Packet::proto_str() const
{
    switch (proto) {
        case Proto::TCP:    return "TCP";
        case Proto::UDP:    return "UDP";
        case Proto::ICMP:   return "ICMP";
        case Proto::ICMPV6: return "ICMPv6";
        case Proto::IGMP:   return "IGMP";
        case Proto::GRE:    return "GRE";
        case Proto::ESP:    return "ESP";
        case Proto::AH:     return "AH";
        case Proto::SCTP:   return "SCTP";
        case Proto::OSPF:   return "OSPF";
        case Proto::ARP:    return "ARP";
        case Proto::OTHER:  return "OTHER";
        default:            return "???";
    }
}

std::string Packet::service() const
{
    if (src_port == 0 && dst_port == 0) return proto_str();

    static const std::unordered_map<uint16_t, const char*> svc = {
        {20,"FTP-data"},{21,"FTP"},{22,"SSH"},{23,"Telnet"},
        {25,"SMTP"},{53,"DNS"},{67,"DHCP"},{68,"DHCP"},
        {80,"HTTP"},{110,"POP3"},{123,"NTP"},{143,"IMAP"},{443,"HTTPS"},
        {465,"SMTPS"},{500,"IKE"},{587,"SMTP"},{853,"DoT"},{993,"IMAPS"},
        {995,"POP3S"},{1723,"PPTP"},{3389,"RDP"},{4500,"IPSec-NAT"},{5353,"mDNS"},
        {5355,"LLMNR"},{139,"NetBIOS"},{445,"SMB"},
    };
    auto dst = svc.find(dst_port);
    if (dst != svc.end()) return dst->second;
    auto src = svc.find(src_port);
    if (src != svc.end()) return src->second;
    uint16_t p = dst_port ? dst_port : src_port;
    return std::to_string(p);
}

static bool parse_l4(uint8_t protocol, const uint8_t* data, uint32_t caplen,
                     uint32_t packet_end, uint32_t l4off, Packet& pkt)
{
    uint32_t l7off = l4off;
    uint32_t l7len = 0;

    switch (protocol) {
        case IPPROTO_TCP: {
            pkt.proto = Proto::TCP;
            if (packet_end < l4off + sizeof(tcphdr)) break;
            const auto* tcp = reinterpret_cast<const tcphdr*>(data + l4off);
            if (tcp->doff < 5 || l4off + uint32_t(tcp->doff) * 4u > packet_end) break;
            pkt.src_port    = ntohs(tcp->source);
            pkt.dst_port    = ntohs(tcp->dest);
            pkt.tcp_sequence = ntohl(tcp->seq);
            pkt.tcp_acknowledgment = ntohl(tcp->ack_seq);
            pkt.tcp_window = ntohs(tcp->window);
            pkt.tcp_flags = data[l4off + 13];
            pkt.tcp_syn = tcp->syn;
            pkt.tcp_fin = tcp->fin;
            pkt.tcp_rst = tcp->rst;
            l7off = l4off + tcp->doff * 4u;
            l7len = (packet_end > l7off) ? packet_end - l7off : 0;
            pkt.payload_offset = l7off;
            if (l7len) pkt.tcp_payload.assign(data + l7off, data + l7off + l7len);
            {
                std::ostringstream d;
                d << "TCP sequence: " << pkt.tcp_sequence << ", acknowledgment: "
                  << pkt.tcp_acknowledgment;
                pkt.details.push_back(d.str());
                d.str(""); d.clear(); d << "TCP flags:";
                if (tcp->syn) d << " SYN";
                if (tcp->ack) d << " ACK";
                if (tcp->fin) d << " FIN";
                if (tcp->rst) d << " RST";
                if (tcp->psh) d << " PSH";
                if (tcp->urg) d << " URG";
                if (pkt.tcp_flags & 0x40) d << " ECE";
                if (pkt.tcp_flags & 0x80) d << " CWR";
                if (!(pkt.tcp_flags & 0x3f)) d << " none";
                pkt.details.push_back(d.str());
                pkt.details.push_back("TCP window: " + std::to_string(pkt.tcp_window));
            }
            break;
        }
        case IPPROTO_UDP: {
            pkt.proto = Proto::UDP;
            if (packet_end < l4off + sizeof(udphdr)) break;
            const auto* udp = reinterpret_cast<const udphdr*>(data + l4off);
            pkt.src_port    = ntohs(udp->source);
            pkt.dst_port    = ntohs(udp->dest);
            l7off = l4off + sizeof(udphdr);
            l7len = (packet_end > l7off) ? packet_end - l7off : 0;
            pkt.payload_offset = l7off;
            pkt.details.push_back("UDP datagram length: " + std::to_string(ntohs(udp->len)));
            break;
        }
        case IPPROTO_ICMP:
            pkt.proto = Proto::ICMP;
            break;
        case IPPROTO_ICMPV6:
            pkt.proto = Proto::ICMPV6;
            break;
        case IPPROTO_IGMP:
            pkt.proto = Proto::IGMP;
            break;
        case IPPROTO_GRE:
            pkt.proto = Proto::GRE;
            break;
        case IPPROTO_ESP:
            pkt.proto = Proto::ESP;
            break;
        case IPPROTO_AH:
            pkt.proto = Proto::AH;
            break;
        case IPPROTO_SCTP:
            pkt.proto = Proto::SCTP;
            if (caplen >= l4off + 4) {
                pkt.src_port = ntohs(*reinterpret_cast<const uint16_t*>(data + l4off));
                pkt.dst_port = ntohs(*reinterpret_cast<const uint16_t*>(data + l4off + 2));
            }
            break;
        case IPPROTO_OSPFIGP:
            pkt.proto = Proto::OSPF;
            break;
        default:
            pkt.proto = Proto::OTHER;
            break;
    }

    if (l7len > 0) {
        const uint8_t* l7 = data + l7off;
        if (pkt.is_dhcp()) {
            parse_dhcp(l7, l7len, pkt);
        } else if (pkt.is_dns() && pkt.proto == Proto::TCP && l7len >= 14) {
            if (pkt.is_mdns()) pkt.application_protocol = "MDNS";
            else if (pkt.is_llmnr()) pkt.application_protocol = "LLMNR";
            else pkt.application_protocol = "DNS";
            uint32_t dnslen = (uint32_t(l7[0]) << 8) | l7[1];
            if (dnslen >= 12 && dnslen <= l7len - 2)
                parse_dns(l7 + 2, dnslen, pkt);
            else
                parse_dns(l7, l7len, pkt);
        }
        else if (pkt.is_dns()) {
            if (pkt.is_mdns()) pkt.application_protocol = "MDNS";
            else if (pkt.is_llmnr()) pkt.application_protocol = "LLMNR";
            else pkt.application_protocol = "DNS";
            parse_dns(l7, l7len, pkt);
        }
        else if (pkt.is_ssh())   parse_ssh(l7, l7len, pkt);
        else if (pkt.is_smb())   parse_smb(l7, l7len, pkt);
        else if (pkt.is_http())  parse_http(l7, l7len, pkt);
        else if (pkt.is_https()) {
            if (pkt.proto == Proto::TCP) parse_tls_sni(l7, l7len, pkt);
            else                         parse_quic_sni(l7, l7len, pkt);
        }
        if (pkt.payload_offset && pkt.payload_offset <= caplen)
            pkt.details.push_back("Payload offset: " + std::to_string(pkt.payload_offset) +
                " (" + std::to_string(caplen - pkt.payload_offset) + " captured bytes)");
    }
    return true;
}

bool parse_packet(const uint8_t* data, uint32_t caplen, Packet& pkt)
{
    if (caplen < sizeof(ethhdr)) return false;
    pkt.raw_bytes.assign(data, data + caplen);
    const auto* eth = reinterpret_cast<const ethhdr*>(data);
    uint16_t etype  = ntohs(eth->h_proto);
    pkt.details.push_back("Ethernet source: " + mac_str(eth->h_source));
    pkt.details.push_back("Ethernet destination: " + mac_str(eth->h_dest));
    uint32_t l3off  = sizeof(ethhdr);

    if (etype == 0x8100) {
        if (caplen < l3off + 4) return false;
        etype  = ntohs(*reinterpret_cast<const uint16_t*>(data + l3off + 2));
        l3off += 4;
    }

    if (etype == ETH_P_ARP) {
        if (caplen < l3off + 28) return false;
        pkt.proto  = Proto::ARP;
        pkt.length = caplen;
        parse_arp(data + l3off, caplen - l3off, pkt);
        pkt.details.push_back("EtherType: ARP");
        return true;
    }

    if (etype == ETH_P_IPV6) {
        if (caplen < l3off + 40) return false;
        const uint8_t* ip6 = data + l3off;
        uint16_t payload_len = (uint16_t(ip6[4]) << 8) | ip6[5];
        uint8_t  next_header = ip6[6];

        pkt.is_ipv6 = true;
        pkt.src_ip  = ip6_str(ip6 + 8);
        pkt.dst_ip  = ip6_str(ip6 + 24);
        pkt.length  = uint32_t(payload_len) + 40;
        pkt.details.push_back("IPv6 payload length: " + std::to_string(payload_len));
        pkt.details.push_back("IPv6 hop limit: " + std::to_string(ip6[7]));

        uint32_t l4off = l3off + 40;
        uint32_t packet_end = std::min(caplen, l3off + 40u + uint32_t(payload_len));
        return parse_l4(next_header, data, caplen, packet_end, l4off, pkt);
    }

    if (etype != ETH_P_IP) return false;

    if (caplen < l3off + sizeof(iphdr)) return false;
    const auto* iph = reinterpret_cast<const iphdr*>(data + l3off);
    if (iph->version != 4) return false;

    pkt.src_ip = ip4_str(iph->saddr);
    pkt.dst_ip = ip4_str(iph->daddr);
    pkt.length = ntohs(iph->tot_len);
    pkt.details.push_back("IPv4 header length: " + std::to_string(iph->ihl * 4) + " bytes");
    pkt.details.push_back("IPv4 TTL: " + std::to_string(iph->ttl));
    pkt.details.push_back("IPv4 identification: " + std::to_string(ntohs(iph->id)));
    pkt.details.push_back("IPv4 total length: " + std::to_string(pkt.length));

    uint32_t l4off = l3off + iph->ihl * 4u;
    uint32_t packet_end = std::min(caplen, l3off + uint32_t(ntohs(iph->tot_len)));
    return parse_l4(iph->protocol, data, caplen, packet_end, l4off, pkt);
}
