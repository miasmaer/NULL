#pragma once

#include "packet.hpp"
#include <pcap/pcap.h>
#include <string>

class PcapWriter {
public:
    explicit PcapWriter(const std::string& path);
    ~PcapWriter();

    PcapWriter(const PcapWriter&) = delete;
    PcapWriter& operator=(const PcapWriter&) = delete;

    void write(const Packet& packet);
    const std::string& path() const { return path_; }

private:
    std::string path_;
    pcap_t* dead_ = nullptr;
    pcap_dumper_t* dumper_ = nullptr;
};
