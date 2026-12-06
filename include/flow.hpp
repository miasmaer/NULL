#pragma once

#include "packet.hpp"
#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

struct FlowEvent {
    double timestamp = 0.0;
    bool forward = true;
    uint32_t bytes = 0;
    uint8_t flags = 0;
};

struct FlowSummary {
    std::string id;
    std::string proto;
    std::string endpoint_a;
    std::string endpoint_b;
    std::string host;
    std::string payload_preview;
    uint64_t packets = 0;
    uint64_t bytes = 0;
    uint64_t payload_bytes = 0;
    bool saw_to = false;
    bool saw_from = false;
    uint64_t retransmissions = 0;
    uint64_t gaps = 0;
    double first_seen = 0.0;
    double last_seen = 0.0;
    double last_turnaround_ms = -1.0;
    std::vector<uint8_t> stream_a_to_b;
    std::vector<uint8_t> stream_b_to_a;
    std::vector<FlowEvent> events;
};

class FlowTracker {
public:
    void observe(const Packet& packet, const std::string& host = {},
                 const std::string& host_direction = {});
    std::vector<FlowSummary> snapshot() const;
    FlowSummary detail(const std::string& id) const;

private:
    struct TcpStream {
        bool initialized = false;
        bool gap_open = false;
        uint32_t next_sequence = 0;
        std::map<uint32_t, std::vector<uint8_t>> pending;
        std::vector<uint8_t> assembled;
    };

    struct FlowState {
        FlowSummary summary;
        TcpStream a_to_b;
        TcpStream b_to_a;
        bool have_direction = false;
        bool last_forward = true;
        double last_direction_time = 0.0;
    };

    mutable std::mutex mutex_;
    std::unordered_map<std::string, FlowState> flows_;
};
