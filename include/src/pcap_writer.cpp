#include "pcap_writer.hpp"
#include <stdexcept>

PcapWriter::PcapWriter(const std::string& path) : path_(path)
{
    dead_ = pcap_open_dead(DLT_EN10MB, SNAPLEN);
    if (!dead_) throw std::runtime_error("pcap_open_dead failed");
    dumper_ = pcap_dump_open(dead_, path_.c_str());
    if (!dumper_) {
        std::string error = pcap_geterr(dead_);
        pcap_close(dead_);
        dead_ = nullptr;
        throw std::runtime_error("pcap_dump_open: " + error);
    }
}

PcapWriter::~PcapWriter()
{
    if (dumper_) {
        pcap_dump_flush(dumper_);
        pcap_dump_close(dumper_);
    }
    if (dead_) pcap_close(dead_);
}

void PcapWriter::write(const Packet& packet)
{
    if (!dumper_ || packet.raw_bytes.empty()) return;
    pcap_pkthdr header{};
    header.ts.tv_sec = static_cast<decltype(header.ts.tv_sec)>(packet.timestamp);
    header.ts.tv_usec = static_cast<decltype(header.ts.tv_usec)>(
        (packet.timestamp - static_cast<double>(header.ts.tv_sec)) * 1000000.0);
    header.caplen = static_cast<bpf_u_int32>(packet.raw_bytes.size());
    header.len = packet.wire_length ? packet.wire_length : header.caplen;
    pcap_dump(reinterpret_cast<u_char*>(dumper_), &header, packet.raw_bytes.data());
}
