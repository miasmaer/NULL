#include "flow.hpp"
#include <algorithm>
#include <chrono>

namespace {
constexpr size_t MAX_STREAM_BYTES = 1024 * 1024;
constexpr size_t MAX_PENDING_SEGMENTS = 2048;
constexpr size_t MAX_EVENTS = 300;

std::string endpoint(const std::string& ip, uint16_t port)
{
    return ip + (port ? ":" + std::to_string(port) : "");
}

std::string packet_protocol(const Packet& packet)
{
    if (!packet.application_protocol.empty()) return packet.application_protocol;
    if (packet.is_dhcp()) return "DHCP";
    if (packet.is_mdns()) return "MDNS";
    if (packet.is_llmnr()) return "LLMNR";
    if (packet.is_dns()) return "DNS";
    if (packet.is_ssh()) return "SSH";
    if (packet.is_smb()) return "SMB";
    if (packet.is_https()) return "TLS";
    if (packet.is_http()) return "HTTP";
    return packet.proto_str();
}

double packet_time(const Packet& packet)
{
    if (packet.timestamp > 0.0) return packet.timestamp;
    using clock = std::chrono::system_clock;
    return std::chrono::duration<double>(clock::now().time_since_epoch()).count();
}

template <typename Stream>
void append_stream(Stream& stream, uint32_t sequence,
                   const std::vector<uint8_t>& payload, bool syn,
                   uint64_t& retransmissions, uint64_t& gaps)
{
    if (payload.empty() && !syn) return;
    uint32_t data_sequence = sequence + (syn ? 1u : 0u);
    if (!stream.initialized) {
        stream.initialized = true;
        stream.next_sequence = data_sequence;
    }
    if (payload.empty()) {
        if (syn && stream.next_sequence == sequence) ++stream.next_sequence;
        return;
    }

    int32_t distance = static_cast<int32_t>(data_sequence - stream.next_sequence);
    if (distance > 0) {
        auto inserted = stream.pending.emplace(data_sequence, payload).second;
        if (!stream.gap_open) { ++gaps; stream.gap_open = true; }
        if (!inserted) ++retransmissions;
        if (stream.pending.size() > MAX_PENDING_SEGMENTS) stream.pending.clear();
        return;
    }

    std::vector<uint8_t> chunk = payload;
    if (distance < 0) {
        ++retransmissions;
        size_t overlap = size_t(-int64_t(distance));
        if (overlap >= chunk.size()) return;
        chunk.erase(chunk.begin(), chunk.begin() + overlap);
    }

    auto consume = [&](const std::vector<uint8_t>& bytes) {
        size_t room = stream.assembled.size() < MAX_STREAM_BYTES
            ? MAX_STREAM_BYTES - stream.assembled.size() : 0;
        size_t keep = std::min(room, bytes.size());
        stream.assembled.insert(stream.assembled.end(), bytes.begin(), bytes.begin() + keep);
        stream.next_sequence += uint32_t(bytes.size());
    };
    consume(chunk);

    while (!stream.pending.empty()) {
        auto next = stream.pending.begin();
        int32_t overlap = static_cast<int32_t>(next->first - stream.next_sequence);
        if (overlap > 0) break;
        auto bytes = std::move(next->second);
        stream.pending.erase(next);
        if (overlap < 0) {
            ++retransmissions;
            size_t trim = size_t(-int64_t(overlap));
            if (trim >= bytes.size()) continue;
            bytes.erase(bytes.begin(), bytes.begin() + trim);
        }
        consume(bytes);
    }
    if (stream.pending.empty()) stream.gap_open = false;
}
}

void FlowTracker::observe(const Packet& packet, const std::string& host,
                          const std::string& host_direction)
{
    const std::string source = endpoint(packet.src_ip, packet.src_port);
    const std::string destination = endpoint(packet.dst_ip, packet.dst_port);
    const bool forward = source <= destination;
    const std::string a = forward ? source : destination;
    const std::string b = forward ? destination : source;
    const std::string proto = packet_protocol(packet);
    const std::string id = proto + " " + a + " <-> " + b;
    const double now = packet_time(packet);

    std::lock_guard<std::mutex> lock(mutex_);
    auto& state = flows_[id];
    auto& summary = state.summary;
    if (summary.packets == 0) {
        summary.id = id;
        summary.proto = proto;
        summary.endpoint_a = a;
        summary.endpoint_b = b;
        summary.first_seen = now;
    }
    summary.last_seen = now;
    ++summary.packets;
    summary.bytes += packet.length;
    summary.payload_bytes += packet.tcp_payload.size();
    if (host_direction == "TO") summary.saw_to = true;
    if (host_direction == "FROM") summary.saw_from = true;
    if (!host.empty()) summary.host = host;
    else if (!packet.hostname.empty()) summary.host = packet.hostname;

    if (state.have_direction && state.last_forward != forward &&
        now >= state.last_direction_time) {
        summary.last_turnaround_ms = (now - state.last_direction_time) * 1000.0;
    }
    state.have_direction = true;
    state.last_forward = forward;
    state.last_direction_time = now;

    if (packet.proto == Proto::TCP) {
        TcpStream& stream = forward ? state.a_to_b : state.b_to_a;
        append_stream(stream, packet.tcp_sequence, packet.tcp_payload, packet.tcp_syn,
                      summary.retransmissions, summary.gaps);
        summary.payload_preview.clear();
        summary.payload_preview.reserve(8192);
        for (const auto* direction_stream : {&state.a_to_b.assembled, &state.b_to_a.assembled}) {
            for (unsigned char c : *direction_stream) {
                if (summary.payload_preview.size() >= 8192) break;
                summary.payload_preview += (c >= 32 && c <= 126) ? char(c) : ' ';
            }
            if (summary.payload_preview.size() >= 8192) break;
        }
    }

    summary.events.push_back({now, forward, packet.length, packet.tcp_flags});
    if (summary.events.size() > MAX_EVENTS)
        summary.events.erase(summary.events.begin(), summary.events.begin() +
                             (summary.events.size() - MAX_EVENTS));
}

std::vector<FlowSummary> FlowTracker::snapshot() const
{
    std::vector<FlowSummary> result;
    std::lock_guard<std::mutex> lock(mutex_);
    result.reserve(flows_.size());
    for (const auto& entry : flows_) {
        const FlowSummary& source = entry.second.summary;
        FlowSummary view;
        view.id = source.id;
        view.proto = source.proto;
        view.endpoint_a = source.endpoint_a;
        view.endpoint_b = source.endpoint_b;
        view.host = source.host;
        view.payload_preview = source.payload_preview;
        view.packets = source.packets;
        view.bytes = source.bytes;
        view.payload_bytes = source.payload_bytes;
        view.saw_to = source.saw_to;
        view.saw_from = source.saw_from;
        view.retransmissions = source.retransmissions;
        view.gaps = source.gaps;
        view.first_seen = source.first_seen;
        view.last_seen = source.last_seen;
        view.last_turnaround_ms = source.last_turnaround_ms;
        result.push_back(std::move(view));
    }
    std::sort(result.begin(), result.end(), [](const FlowSummary& a, const FlowSummary& b) {
        return a.last_seen > b.last_seen;
    });
    return result;
}

FlowSummary FlowTracker::detail(const std::string& id) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = flows_.find(id);
    if (it == flows_.end()) return {};
    FlowSummary result = it->second.summary;
    result.stream_a_to_b = it->second.a_to_b.assembled;
    result.stream_b_to_a = it->second.b_to_a.assembled;
    return result;
}
