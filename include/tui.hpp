#pragma once
#include "packet.hpp"
#include "cli.hpp"
#include "flow.hpp"
#include <deque>
#include <string>
#include <cstdint>
#include <ctime>
#include <atomic>
#include <mutex>
#include <vector>
#include <unordered_map>

struct DisplayRow {
    std::string proto;
    std::string src;
    std::string dst;
    std::string info;
    std::string service;
    std::string host;
    std::string host_direction;
    std::string searchable;
    std::vector<uint8_t> raw_bytes;
    std::vector<std::string> details;
    double timestamp = 0.0;
    uint32_t payload_offset = 0;
    uint32_t    length;
    uint64_t    number;
    std::time_t ts;
};

class Tui {
public:
    explicit Tui(const CliOptions& opts, const std::string& iface,
                 const std::string& filter);
    ~Tui();

    void push(const Packet& pkt);

    int  run(int limit);

    bool done() const;
    void set_done();

private:
    struct ProtocolPill {
        int x;
        int width;
        std::string proto;
    };

    void draw();
    void draw_header();
    void draw_table();
    void draw_flow_table();
    void draw_explorer();
    void draw_flow_explorer();
    void draw_inspector();
    void draw_footer();
    void handle_key(int ch);
    void scroll_tree(int amount);
    void save_filter();
    void load_filter();
    bool matches(const DisplayRow& row) const;
    bool matches(const FlowSummary& flow) const;
    void open_search();

    const CliOptions& opts_;
    std::string iface_;
    std::string filter_;

    std::deque<DisplayRow> rows_;
    std::mutex              rows_mtx_;
    FlowTracker flow_tracker_;
    std::vector<size_t> visible_rows_;
    std::vector<FlowSummary> visible_flows_;
    std::vector<std::pair<std::string, int>> tree_lines_;
    std::vector<ProtocolPill> protocol_pills_;
    std::unordered_map<std::string, std::string> ip_to_hostname_;

    std::atomic<int>      total_{ 0 };
    std::atomic<int>      dns_cnt_{ 0 };
    std::atomic<int>      mdns_cnt_{ 0 };
    std::atomic<int>      llmnr_cnt_{ 0 };
    std::atomic<int>      dhcp_cnt_{ 0 };
    std::atomic<int>      ssh_cnt_{ 0 };
    std::atomic<int>      smb_cnt_{ 0 };
    std::atomic<int>      http_cnt_{ 0 };
    std::atomic<int>      tls_cnt_{ 0 };
    std::atomic<int>      tcp_cnt_{ 0 };
    std::atomic<int>      udp_cnt_{ 0 };
    std::atomic<int>      icmp_cnt_{ 0 };
    std::atomic<int>      arp_cnt_{ 0 };
    std::atomic<int>      other_cnt_{ 0 };
    std::atomic<uint64_t> bytes_{ 0 };

    std::atomic<bool>     done_{ false };

    int scroll_  = -1;
    int selected_index_ = -1;
    int max_rows_= 0;
    int tree_scroll_ = -1;
    int tree_view_rows_ = 0;
    bool follow_tail_ = true;
    bool tree_focus_ = false;
    bool flow_view_ = false;
    bool inspector_open_ = false;
    bool reverse_stream_ = false;
    int table_bottom_ = 0;
    int inspector_scroll_ = 0;
    bool search_open_ = false;
    bool alt_pending_ = false;
    std::string search_query_;
    std::string protocol_filter_;
    std::vector<std::string> saved_filters_;
    size_t saved_filter_index_ = 0;
    std::string status_message_;
    std::string selected_flow_id_;
};
