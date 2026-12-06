#include "tui.hpp"
#include <ncurses.h>
#include <ctime>
#include <cstring>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <chrono>
#include <thread>
#include <map>
#include <cctype>
#include <vector>
#include <fstream>
#include <filesystem>
#include <cstdlib>
#include <cmath>
#include <stdexcept>

enum {
    CP_NORM   = 0,
    CP_HEADER = 1,
    CP_DNS    = 2,
    CP_HTTP   = 3,
    CP_TLS    = 4,
    CP_UDP    = 5,
    CP_ICMP   = 6,
    CP_TCP    = 7,
    CP_DIM    = 8,
    CP_STAT   = 9,
    CP_SEL    = 10,
    CP_BORDER = 11,
    CP_ALERT  = 12,
    CP_ACCENT = 13,
    CP_BADGE_DNS  = 14,
    CP_BADGE_HTTP = 15,
    CP_BADGE_TLS  = 16,
    CP_BADGE_UDP  = 17,
    CP_BADGE_ICMP = 18,
    CP_BADGE_TCP  = 19,
    CP_ARP        = 20,
    CP_BADGE_ARP  = 21,
    CP_OTHER      = 22,
    CP_BADGE_OTHER= 23,
    CP_DHCP = 24, CP_BADGE_DHCP = 25,
    CP_MDNS = 26, CP_BADGE_MDNS = 27,
    CP_LLMNR = 28, CP_BADGE_LLMNR = 29,
    CP_SSH = 30, CP_BADGE_SSH = 31,
    CP_SMB = 32, CP_BADGE_SMB = 33,
};

static void init_colors()
{
    start_color();
    use_default_colors();

    init_pair(CP_HEADER, COLOR_WHITE,   COLOR_BLUE);
    init_pair(CP_DNS,    COLOR_CYAN,    -1);
    init_pair(CP_HTTP,   COLOR_YELLOW,  -1);
    init_pair(CP_TLS,    COLOR_GREEN,   -1);
    init_pair(CP_UDP,    COLOR_BLUE,    -1);
    init_pair(CP_ICMP,   COLOR_MAGENTA, -1);
    init_pair(CP_TCP,    COLOR_WHITE,   -1);
    init_pair(CP_DIM,    8,             -1);
    init_pair(CP_STAT,   COLOR_CYAN,    -1);
    init_pair(CP_SEL,    COLOR_BLACK,   COLOR_CYAN);
    init_pair(CP_BORDER, COLOR_BLUE,    -1);
    init_pair(CP_ALERT,  COLOR_RED,     -1);
    init_pair(CP_ACCENT, COLOR_WHITE,   -1);
    init_pair(CP_ARP,    COLOR_RED,     -1);
    init_pair(CP_OTHER,  COLOR_WHITE,   -1);
    init_pair(CP_DHCP,   COLOR_YELLOW,  -1);
    init_pair(CP_MDNS,   COLOR_CYAN,    -1);
    init_pair(CP_LLMNR,  COLOR_MAGENTA, -1);
    init_pair(CP_SSH,    COLOR_GREEN,   -1);
    init_pair(CP_SMB,    COLOR_RED,     -1);

    init_pair(CP_BADGE_DNS,  COLOR_BLACK, COLOR_CYAN);
    init_pair(CP_BADGE_HTTP, COLOR_BLACK, COLOR_YELLOW);
    init_pair(CP_BADGE_TLS,  COLOR_BLACK, COLOR_GREEN);
    init_pair(CP_BADGE_UDP,  COLOR_BLACK, COLOR_BLUE);
    init_pair(CP_BADGE_ICMP, COLOR_BLACK, COLOR_MAGENTA);
    init_pair(CP_BADGE_TCP,  COLOR_WHITE, 8);
    init_pair(CP_BADGE_ARP,  COLOR_WHITE, COLOR_RED);
    init_pair(CP_BADGE_OTHER,COLOR_BLACK, COLOR_WHITE);
    init_pair(CP_BADGE_DHCP, COLOR_BLACK, COLOR_YELLOW);
    init_pair(CP_BADGE_MDNS, COLOR_BLACK, COLOR_CYAN);
    init_pair(CP_BADGE_LLMNR,COLOR_WHITE, COLOR_MAGENTA);
    init_pair(CP_BADGE_SSH,  COLOR_BLACK, COLOR_GREEN);
    init_pair(CP_BADGE_SMB,  COLOR_WHITE, COLOR_RED);
}

static int proto_cp(const std::string& p)
{
    if (p == "DHCP")   return CP_DHCP;
    if (p == "MDNS")   return CP_MDNS;
    if (p == "LLMNR")  return CP_LLMNR;
    if (p == "SSH")    return CP_SSH;
    if (p == "SMB")    return CP_SMB;
    if (p == "DNS")    return CP_DNS;
    if (p == "HTTP")   return CP_HTTP;
    if (p == "TLS")    return CP_TLS;
    if (p == "UDP")    return CP_UDP;
    if (p == "ICMP")   return CP_ICMP;
    if (p == "TCP")    return CP_TCP;
    if (p == "ARP")    return CP_ARP;
    return CP_OTHER;
}

static int proto_badge_cp(const std::string& p)
{
    if (p == "DHCP")   return CP_BADGE_DHCP;
    if (p == "MDNS")   return CP_BADGE_MDNS;
    if (p == "LLMNR")  return CP_BADGE_LLMNR;
    if (p == "SSH")    return CP_BADGE_SSH;
    if (p == "SMB")    return CP_BADGE_SMB;
    if (p == "DNS")    return CP_BADGE_DNS;
    if (p == "HTTP")   return CP_BADGE_HTTP;
    if (p == "TLS")    return CP_BADGE_TLS;
    if (p == "UDP")    return CP_BADGE_UDP;
    if (p == "ICMP")   return CP_BADGE_ICMP;
    if (p == "TCP")    return CP_BADGE_TCP;
    if (p == "ARP")    return CP_BADGE_ARP;
    return CP_BADGE_OTHER;
}

static std::string trunc(const std::string& s, int width)
{
    if (width <= 0) return "";
    if ((int)s.size() <= width) return s;
    return s.substr(0, std::max(0, width - 1)) + "~";
}

struct TableLayout {
    int number, time, proto, src, dst, service, host, info, length;
    int number_w, time_w, proto_w, src_w, dst_w, service_w, host_w, info_w, length_w;
};

static TableLayout table_layout(int cols)
{
    TableLayout l{};
    l.number_w = 5;
    l.time_w = 8;
    l.proto_w = 8;
    l.src_w = std::max(8, std::min(18, cols * 15 / 100));
    l.dst_w = l.src_w;
    l.service_w = std::max(5, std::min(8, cols * 7 / 100));
    l.length_w = 6;
    int spare = std::max(2, cols - 1 - l.number_w - l.time_w - l.proto_w -
        l.src_w - l.dst_w - l.service_w - l.length_w - 8);
    l.host_w = std::max(1, spare * 55 / 100);
    l.info_w = std::max(1, spare - l.host_w);

    int x = 1;
    auto place = [&](int& at, int width) { at = x; x += width + 1; };
    place(l.number, l.number_w);
    place(l.time, l.time_w);
    place(l.proto, l.proto_w);
    place(l.src, l.src_w);
    place(l.dst, l.dst_w);
    place(l.service, l.service_w);
    place(l.host, l.host_w);
    place(l.info, l.info_w);
    place(l.length, l.length_w);
    return l;
}

static bool is_service_port(uint16_t port)
{
    switch (port) {
        case 20: case 21: case 22: case 23: case 25: case 53: case 67: case 68:
        case 139: case 445:
        case 80: case 110: case 123: case 143: case 443: case 465: case 500:
        case 587: case 853: case 993: case 995: case 1723: case 3389: case 4500:
        case 5353: case 5355:
            return true;
        default:
            return false;
    }
}

static std::string fmt_bytes(uint64_t b)
{
    if (b < 1024)      return std::to_string(b) + " B";
    if (b < 1048576)   return std::to_string(b / 1024) + " KB";
    return std::to_string(b / 1048576) + " MB";
}

static std::string fmt_time(std::time_t t)
{
    char buf[16];
    struct tm* tm = std::localtime(&t);
    std::strftime(buf, sizeof(buf), "%H:%M:%S", tm);
    return buf;
}

static std::string lower_copy(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) { return char(std::tolower(c)); });
    return value;
}

static std::vector<std::string> split_filter_terms(const std::string& query)
{
    std::vector<std::string> terms;
    std::string term;
    char quote = 0;
    for (char c : query) {
        if (quote) {
            if (c == quote) quote = 0;
            else term += c;
        } else if (c == '\'' || c == '"') {
            quote = c;
        } else if (std::isspace(static_cast<unsigned char>(c))) {
            if (!term.empty()) { terms.push_back(std::move(term)); term.clear(); }
        } else term += c;
    }
    if (!term.empty()) terms.push_back(std::move(term));
    return terms;
}

static bool contains_ci(const std::string& value, const std::string& needle)
{
    return lower_copy(value).find(lower_copy(needle)) != std::string::npos;
}

static bool port_matches(const std::string& endpoint, const std::string& port)
{
    size_t colon = endpoint.rfind(':');
    return colon != std::string::npos && endpoint.substr(colon + 1) == port;
}

Tui::Tui(const CliOptions& opts, const std::string& iface,
         const std::string& filter)
    : opts_(opts), iface_(iface), filter_(filter)
{
    initscr();
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    nodelay(stdscr, TRUE);
    mousemask(ALL_MOUSE_EVENTS, nullptr);
    curs_set(0);
    init_colors();
}

Tui::~Tui()
{
    endwin();
}

void Tui::push(const Packet& pkt)
{
    auto remember_hostname = [&](const std::string& ip, const std::string& hostname) {
        if (ip.empty() || hostname.empty()) return;
        ip_to_hostname_[ip] = hostname;
        std::lock_guard<std::mutex> lock(rows_mtx_);
        const std::string prefix = ip + ":";
        for (auto& old : rows_) {
            if (old.host == ip || old.host.compare(0, prefix.size(), prefix) == 0)
                old.host = hostname;
        }
    };
    for (const auto& answer : pkt.dns_answers)
        remember_hostname(answer.first, answer.second);

    DisplayRow row;
    if      (!pkt.application_protocol.empty()) row.proto = pkt.application_protocol;
    else if (pkt.is_dhcp())            row.proto = "DHCP";
    else if (pkt.is_mdns())            row.proto = "MDNS";
    else if (pkt.is_llmnr())           row.proto = "LLMNR";
    else if (pkt.is_dns())             row.proto = "DNS";
    else if (pkt.is_ssh())             row.proto = "SSH";
    else if (pkt.is_smb())             row.proto = "SMB";
    else if (pkt.is_https())           row.proto = "TLS";
    else if (pkt.is_http())            row.proto = "HTTP";
    else if (pkt.proto == Proto::UDP)  row.proto = "UDP";
    else if (pkt.proto == Proto::ICMP) row.proto = "ICMP";
    else if (pkt.proto == Proto::TCP)  row.proto = "TCP";
    else if (pkt.proto == Proto::ARP)  row.proto = "ARP";
    else                                row.proto = pkt.proto_str();

    row.src  = pkt.src_ip + ":" + std::to_string(pkt.src_port);
    row.dst  = pkt.dst_ip + ":" + std::to_string(pkt.dst_port);
    if (!pkt.application_info.empty()) {
        row.info = pkt.application_info;
    } else if (!pkt.http_method.empty()) {
        row.info = pkt.http_method + " " + pkt.http_path;
    } else if (row.proto == "DNS") {
        row.info = "DNS traffic";
    } else if (row.proto == "TLS") {
        row.info = pkt.proto == Proto::UDP ? "QUIC/HTTPS traffic" : "TLS/HTTPS traffic";
    } else if (row.proto == "HTTP") {
        row.info = "HTTP traffic";
    } else if (row.proto == "TCP") {
        row.info = "TCP traffic";
    } else if (row.proto == "UDP") {
        row.info = "UDP traffic";
    } else {
        row.info = row.proto + " traffic";
    }

    row.service = pkt.service();
    const bool src_is_service = is_service_port(pkt.src_port);
    const bool dst_is_service = is_service_port(pkt.dst_port);
    const bool source_is_host = pkt.is_dhcp()
        ? (pkt.src_port == 68 && pkt.dst_port == 67)
        : ((src_is_service && !dst_is_service) ||
           (!src_is_service && !dst_is_service && pkt.dst_port >= 32768 &&
            pkt.src_port > 0 && pkt.src_port < 32768));
    row.host_direction = source_is_host ? "FROM" : "TO";
    const std::string& endpoint_ip = row.host_direction == "FROM" ? pkt.src_ip : pkt.dst_ip;
    if (pkt.is_dhcp() && !pkt.dhcp_client_hostname.empty()) {
        row.host = pkt.dhcp_client_hostname;
    } else if (!pkt.hostname.empty()) {
        row.host = pkt.hostname;
        if (!pkt.is_dns() && !endpoint_ip.empty())
            remember_hostname(endpoint_ip, pkt.hostname);
    } else if (auto known = ip_to_hostname_.find(endpoint_ip); known != ip_to_hostname_.end()) {
        row.host = known->second;
    } else if (row.host_direction == "FROM") {
        row.host = pkt.src_ip + (pkt.src_port ? ":" + std::to_string(pkt.src_port) : "");
    } else if (!pkt.dst_ip.empty()) {
        row.host = pkt.dst_ip + (pkt.dst_port ? ":" + std::to_string(pkt.dst_port) : "");
    } else {
        row.host = pkt.src_ip + (pkt.src_port ? ":" + std::to_string(pkt.src_port) : "");
    }
    flow_tracker_.observe(pkt, row.host, row.host_direction);
    row.searchable = row.info + " " + row.host + " " + row.service;
    for (const auto& detail : pkt.details) row.searchable += " " + detail;
    for (size_t i = 0; i < std::min<size_t>(pkt.tcp_payload.size(), 4096); ++i) {
        unsigned char c = pkt.tcp_payload[i];
        row.searchable += (c >= 32 && c <= 126) ? char(c) : ' ';
    }
    row.raw_bytes = pkt.raw_bytes;
    row.details = pkt.details;
    row.timestamp = pkt.timestamp;
    row.payload_offset = pkt.payload_offset;
    row.length  = pkt.length;
    row.ts      = pkt.timestamp > 0.0 ? static_cast<std::time_t>(pkt.timestamp) : std::time(nullptr);

    row.number = uint64_t(total_.fetch_add(1, std::memory_order_relaxed)) + 1;
    bytes_.fetch_add(pkt.length, std::memory_order_relaxed);
    if      (row.proto == "DNS")  dns_cnt_.fetch_add(1,   std::memory_order_relaxed);
    else if (row.proto == "MDNS") mdns_cnt_.fetch_add(1, std::memory_order_relaxed);
    else if (row.proto == "LLMNR") llmnr_cnt_.fetch_add(1, std::memory_order_relaxed);
    else if (row.proto == "DHCP") dhcp_cnt_.fetch_add(1,  std::memory_order_relaxed);
    else if (row.proto == "SSH")  ssh_cnt_.fetch_add(1,   std::memory_order_relaxed);
    else if (row.proto == "SMB")  smb_cnt_.fetch_add(1,   std::memory_order_relaxed);
    else if (row.proto == "HTTP") http_cnt_.fetch_add(1,  std::memory_order_relaxed);
    else if (row.proto == "TLS")  tls_cnt_.fetch_add(1,   std::memory_order_relaxed);
    else if (row.proto == "UDP")  udp_cnt_.fetch_add(1,   std::memory_order_relaxed);
    else if (row.proto == "ICMP") icmp_cnt_.fetch_add(1,  std::memory_order_relaxed);
    else if (row.proto == "TCP")  tcp_cnt_.fetch_add(1,   std::memory_order_relaxed);
    else if (row.proto == "ARP")  arp_cnt_.fetch_add(1,   std::memory_order_relaxed);
    else                          other_cnt_.fetch_add(1, std::memory_order_relaxed);

    std::lock_guard<std::mutex> lock(rows_mtx_);
    rows_.push_back(std::move(row));
}

bool Tui::done() const { return done_.load(std::memory_order_acquire); }
void Tui::set_done()   { done_.store(true, std::memory_order_release); }

int Tui::run(int limit)
{
    using clock = std::chrono::steady_clock;
    auto next_draw = clock::now();

    while (!done_.load(std::memory_order_acquire)) {
        int ch = getch();
        handle_key(ch);

        if (limit > 0 && total_.load() >= limit)
            done_.store(true, std::memory_order_release);

        auto now = clock::now();
        if (now >= next_draw) {
            draw();
            next_draw = now + std::chrono::milliseconds(80);
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return total_.load();
}

void Tui::handle_key(int ch)
{
    if (inspector_open_) {
        if (ch == 27 || ch == 'i' || ch == 'I') inspector_open_ = false;
        else if (ch == KEY_UP && inspector_scroll_ > 0) --inspector_scroll_;
        else if (ch == KEY_DOWN) ++inspector_scroll_;
        else if (ch == KEY_PPAGE) inspector_scroll_ = std::max(0, inspector_scroll_ - 8);
        else if (ch == KEY_NPAGE) inspector_scroll_ += 8;
        return;
    }

    if (search_open_) {
        if (ch == 27) { search_open_ = false; return; }
        if (ch == '\n' || ch == KEY_ENTER) { search_open_ = false; scroll_ = 0; follow_tail_ = false; return; }
        if (ch == KEY_BACKSPACE || ch == 127 || ch == 8) {
            if (!search_query_.empty()) search_query_.pop_back();
            scroll_ = 0; follow_tail_ = false;
            return;
        }
        if (ch >= 32 && ch <= 126) { search_query_.push_back(char(ch)); scroll_ = 0; follow_tail_ = false; }
        return;
    }

    if (ch != ERR) status_message_.clear();

    if (alt_pending_) {
        alt_pending_ = false;
        if (ch == 's' || ch == 'S') { open_search(); return; }
        if (ch == 27) { done_.store(true, std::memory_order_release); return; }
    }

    const int item_count = flow_view_ ? int(visible_flows_.size()) : int(visible_rows_.size());

    switch (ch) {
        case 27:
            alt_pending_ = true;
            break;
        case 'q': case 'Q':
            done_.store(true, std::memory_order_release);
            break;
        case 's': case 'S':
            open_search();
            break;
        case 'c': case 'C':
            search_query_.clear(); scroll_ = 0;
            break;
        case 'h': case 'H':
            search_query_.clear();
            protocol_filter_.clear();
            search_open_ = false;
            follow_tail_ = true;
            selected_index_ = -1;
            selected_flow_id_.clear();
            tree_scroll_ = -1;
            status_message_ = "Live view: all traffic";
            break;
        case 'f': case 'F':
            flow_view_ = !flow_view_;
            selected_index_ = -1;
            selected_flow_id_.clear();
            scroll_ = 0;
            follow_tail_ = true;
            tree_focus_ = false;
            tree_scroll_ = -1;
            status_message_ = flow_view_ ? "Conversation flow view" : "Packet view";
            break;
        case 'i': case 'I':
            if (!flow_view_ && !visible_rows_.empty()) {
                inspector_open_ = true;
                inspector_scroll_ = 0;
            }
            break;
        case 'b': case 'B':
            if (flow_view_) reverse_stream_ = !reverse_stream_;
            break;
        case 'w': case 'W':
            save_filter();
            break;
        case 'r': case 'R':
            load_filter();
            break;
        case KEY_MOUSE: {
            MEVENT event{};
            if (getmouse(&event) == OK) {
                const bool clicked = (event.bstate & BUTTON1_CLICKED) != 0;
                if (clicked && event.y == 1) {
                    for (const auto& pill : protocol_pills_) {
                        if (event.x >= pill.x && event.x < pill.x + pill.width) {
                            protocol_filter_ = protocol_filter_ == pill.proto ? "" : pill.proto;
                            follow_tail_ = true;
                            selected_index_ = -1;
                            selected_flow_id_.clear();
                            tree_scroll_ = -1;
                            tree_focus_ = false;
                            return;
                        }
                    }
                }

                int rows, cols;
                getmaxyx(stdscr, rows, cols);
                const int split = std::max(1, cols * 52 / 100);
                const int tree_top = table_bottom_ + 1;
                const bool in_tree = !flow_view_ && event.x > split &&
                    event.y >= tree_top && event.y < rows - 2;
                if (in_tree) {
                    tree_focus_ = true;
                    if (event.bstate & BUTTON4_PRESSED) scroll_tree(-3);
                    else if (event.bstate & BUTTON5_PRESSED) scroll_tree(3);
                } else if (clicked && event.y >= 5 && event.y < table_bottom_) {
                    tree_focus_ = false;
                    const int selected = scroll_ + (event.y - 5);
                    const int visible_count = flow_view_ ? int(visible_flows_.size()) : int(visible_rows_.size());
                    if (selected >= 0 && selected < visible_count) {
                        selected_index_ = selected;
                        if (flow_view_) selected_flow_id_ = visible_flows_[selected].id;
                        follow_tail_ = false;
                    }
                }
            }
            break;
        }
        case KEY_DOWN: case 'j':
            if (tree_focus_) { scroll_tree(1); break; }
            selected_flow_id_.clear();
            follow_tail_ = false;
            if (scroll_ < 0) scroll_ = std::max(0, item_count - max_rows_);
            ++scroll_;
            break;
        case KEY_UP: case 'k':
            if (tree_focus_) { scroll_tree(-1); break; }
            selected_flow_id_.clear();
            follow_tail_ = false;
            if (scroll_ < 0) scroll_ = std::max(0, item_count - max_rows_);
            if (scroll_ > 0) scroll_--;
            break;
        case KEY_NPAGE:
            if (tree_focus_) { scroll_tree(std::max(1, tree_view_rows_ - 1)); break; }
            selected_flow_id_.clear();
            follow_tail_ = false;
            if (scroll_ < 0) scroll_ = std::max(0, item_count - max_rows_);
            scroll_ += std::max(1, max_rows_ - 1);
            break;
        case KEY_PPAGE:
            if (tree_focus_) { scroll_tree(-std::max(1, tree_view_rows_ - 1)); break; }
            selected_flow_id_.clear();
            follow_tail_ = false;
            if (scroll_ < 0) scroll_ = std::max(0, item_count - max_rows_);
            scroll_ = std::max(0, scroll_ - std::max(1, max_rows_ - 1));
            break;
        case 'g': case KEY_HOME:
            if (tree_focus_) { tree_scroll_ = 0; break; }
            scroll_ = 0;
            follow_tail_ = false;
            break;
        case 'G': case KEY_END: {
            if (tree_focus_) { tree_scroll_ = -1; break; }
            scroll_ = 0;
            follow_tail_ = true;
            break;
        }
        case '\t':
            tree_focus_ = !tree_focus_;
            break;
        default: break;
    }
}

void Tui::scroll_tree(int amount)
{
    const int max_scroll = std::max(0, int(tree_lines_.size()) - tree_view_rows_);
    const int current = tree_scroll_ < 0 ? max_scroll : tree_scroll_;
    const int next = std::max(0, std::min(max_scroll, current + amount));
    tree_scroll_ = next >= max_scroll ? -1 : next;
}

void Tui::save_filter()
{
    std::string query = search_query_;
    if (!protocol_filter_.empty()) query = "proto:" + protocol_filter_ + " " + query;
    if (query.empty()) { status_message_ = "Set a filter before saving it"; return; }
    const char* home = std::getenv("HOME");
    if (!home) { status_message_ = "Cannot find home directory for saved filters"; return; }
    try {
        const std::filesystem::path directory = std::filesystem::path(home) / ".config" / "null";
        std::filesystem::create_directories(directory);
        std::ofstream file(directory / "filters", std::ios::app);
        if (!file) throw std::runtime_error("open failed");
        file << query << '\n';
        status_message_ = "Saved filter: " + query;
    } catch (...) {
        status_message_ = "Could not save filter to ~/.config/null/filters";
    }
}

void Tui::load_filter()
{
    const char* home = std::getenv("HOME");
    if (!home) { status_message_ = "Cannot find saved filters"; return; }
    std::ifstream file(std::filesystem::path(home) / ".config" / "null" / "filters");
    if (!file) { status_message_ = "No saved filters found"; return; }
    saved_filters_.clear();
    std::string line;
    while (std::getline(file, line)) if (!line.empty()) saved_filters_.push_back(line);
    if (saved_filters_.empty()) { status_message_ = "No saved filters found"; return; }
    if (saved_filter_index_ >= saved_filters_.size()) saved_filter_index_ = 0;
    search_query_ = saved_filters_[saved_filter_index_++];
    protocol_filter_.clear();
    selected_index_ = -1;
    scroll_ = 0;
    follow_tail_ = false;
    status_message_ = "Loaded filter: " + search_query_;
}

void Tui::open_search()
{
    search_open_ = true;
    search_query_.clear();
    scroll_ = 0;
    selected_index_ = -1;
    follow_tail_ = false;
}

bool Tui::matches(const DisplayRow& row) const
{
    if (!protocol_filter_.empty()) {
        if (protocol_filter_ == "OTH") {
            if (row.proto == "DNS" || row.proto == "HTTP" || row.proto == "TLS" ||
                row.proto == "UDP" || row.proto == "ICMP" || row.proto == "TCP" ||
                row.proto == "ARP" || row.proto == "DHCP" || row.proto == "MDNS" ||
                row.proto == "LLMNR" || row.proto == "SSH" || row.proto == "SMB") return false;
        } else if (row.proto != protocol_filter_) return false;
    }
    const std::string haystack = std::to_string(row.number) + " " + row.proto + " " +
        row.src + " " + row.dst + " " + row.host_direction + " " + row.host +
        " " + row.info + " " + row.service + " " + row.searchable;
    for (const auto& raw : split_filter_terms(search_query_)) {
        const std::string term = lower_copy(raw);
        const size_t colon = term.find(':');
        if (colon == std::string::npos) {
            if (!contains_ci(haystack, raw)) return false;
            continue;
        }
        const std::string field = term.substr(0, colon);
        const std::string value = raw.substr(colon + 1);
        const std::string lowered_value = lower_copy(value);
        if (field == "proto" || field == "protocol") {
            if (!contains_ci(row.proto, value) && !contains_ci(row.service, value)) return false;
        } else if (field == "host") {
            if (!contains_ci(row.host, value) && !contains_ci(row.src, value) &&
                !contains_ci(row.dst, value)) return false;
        } else if (field == "port") {
            bool found = false;
            size_t start = 0;
            while (start <= lowered_value.size()) {
                size_t end = lowered_value.find(',', start);
                std::string part = lowered_value.substr(start, end == std::string::npos
                    ? end : end - start);
                if (port_matches(row.src, part) || port_matches(row.dst, part)) found = true;
                if (end == std::string::npos) break;
                start = end + 1;
            }
            if (!found) return false;
        } else if (field == "dir" || field == "direction") {
            const bool to = row.host_direction == "TO";
            if ((lowered_value == "to" || lowered_value == "out" || lowered_value == "outbound") && !to) return false;
            if ((lowered_value == "from" || lowered_value == "in" || lowered_value == "inbound") && to) return false;
        } else if (field == "text") {
            if (!contains_ci(haystack, value)) return false;
        } else if (!contains_ci(haystack, raw)) return false;
    }
    return true;
}

bool Tui::matches(const FlowSummary& flow) const
{
    if (!protocol_filter_.empty()) {
        if (protocol_filter_ == "OTH") {
            if (flow.proto == "DNS" || flow.proto == "HTTP" || flow.proto == "TLS" ||
                flow.proto == "UDP" || flow.proto == "ICMP" || flow.proto == "TCP" ||
                flow.proto == "ARP" || flow.proto == "DHCP" || flow.proto == "MDNS" ||
                flow.proto == "LLMNR" || flow.proto == "SSH" || flow.proto == "SMB") return false;
        } else if (flow.proto != protocol_filter_) return false;
    }
    const std::string haystack = flow.id + " " + flow.host + " " + flow.endpoint_a +
        " " + flow.endpoint_b + " " + flow.payload_preview;
    for (const auto& raw : split_filter_terms(search_query_)) {
        const std::string term = lower_copy(raw);
        const size_t colon = term.find(':');
        if (colon == std::string::npos) {
            if (!contains_ci(haystack, raw)) return false;
            continue;
        }
        const std::string field = term.substr(0, colon);
        const std::string value = raw.substr(colon + 1);
        if (field == "proto" || field == "protocol") {
            if (!contains_ci(flow.proto, value)) return false;
        } else if (field == "host") {
            if (!contains_ci(flow.host, value) && !contains_ci(flow.endpoint_a, value) &&
                !contains_ci(flow.endpoint_b, value)) return false;
        } else if (field == "port") {
            bool found = false;
            size_t start = 0;
            while (start <= value.size()) {
                size_t end = value.find(',', start);
                std::string part = value.substr(start, end == std::string::npos
                    ? end : end - start);
                if (port_matches(flow.endpoint_a, part) || port_matches(flow.endpoint_b, part)) found = true;
                if (end == std::string::npos) break;
                start = end + 1;
            }
            if (!found) return false;
        } else if (field == "dir" || field == "direction") {
            const std::string direction = lower_copy(value);
            if ((direction == "to" || direction == "out" || direction == "outbound") && !flow.saw_to) return false;
            if ((direction == "from" || direction == "in" || direction == "inbound") && !flow.saw_from) return false;
            if (direction == "both" && !(flow.saw_to && flow.saw_from)) return false;
        } else if (!contains_ci(haystack, value)) return false;
    }
    return true;
}

void Tui::draw()
{
    erase();
    draw_header();
    draw_table();
    draw_explorer();
    draw_footer();
    if (inspector_open_) draw_inspector();
    else if (search_open_) {
        int rows, cols; getmaxyx(stdscr, rows, cols);
        int y = std::max(0, rows / 2 - 1);
        int x = std::max(0, cols / 6);
        int w = std::max(1, cols * 2 / 3);
        attron(COLOR_PAIR(CP_HEADER) | A_BOLD);
        mvhline(y, x, ' ', w);
        mvaddnstr(y, x + 1, ("Filter proto: host: port: dir: text: " + search_query_).c_str(), std::max(0, w - 2));
        attroff(COLOR_PAIR(CP_HEADER) | A_BOLD);
        mvhline(y + 1, x, ' ', w);
        attron(COLOR_PAIR(CP_DIM));
        mvaddnstr(y + 1, x + 1, "Enter: apply   Esc: close   C: clear search", std::max(0, w - 2));
        attroff(COLOR_PAIR(CP_DIM));
    }
    refresh();
}

void Tui::draw_header()
{
    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    (void)rows;

    attron(COLOR_PAIR(CP_HEADER) | A_BOLD);
    for (int x = 0; x < cols; x++) mvaddch(0, x, ' ');
    mvaddstr(0, 2, "NULL");
    attroff(A_BOLD);

    std::string centre = std::string(flow_view_ ? "FLOW VIEW  " : "") + "iface: " + iface_;
    if (!filter_.empty()) centre += "  filter: " + filter_;
    if (!protocol_filter_.empty()) centre += "  proto: " + protocol_filter_;
    int cx = std::max(0, (cols - (int)centre.size()) / 2);
    mvaddstr(0, cx, centre.c_str());

    char timebuf[16];
    time_t now = std::time(nullptr);
    strftime(timebuf, sizeof(timebuf), "%H:%M:%S", std::localtime(&now));
    std::string ts(timebuf);
    mvaddstr(0, cols - (int)ts.size() - 2, ts.c_str());
    attroff(COLOR_PAIR(CP_HEADER));

    int x = 1;
    protocol_pills_.clear();
    auto pill = [&](const char* label, const char* proto, int cnt, int badge_cp, int fg_cp) {
        if (x + 14 > cols) return;
        const bool selected = protocol_filter_ == proto;
        attron(COLOR_PAIR(badge_cp) | A_BOLD | (selected ? A_UNDERLINE : 0));
        mvaddstr(1, x, label);
        attroff(A_BOLD | (selected ? A_UNDERLINE : 0));
        attroff(COLOR_PAIR(badge_cp));
        attron(COLOR_PAIR(fg_cp));
        std::string n = " " + std::to_string(cnt) + " ";
        mvaddstr(1, x + (int)strlen(label), n.c_str());
        attroff(COLOR_PAIR(fg_cp));
        int width = (int)strlen(label) + (int)n.size() + 1;
        protocol_pills_.push_back({x, width, proto});
        x += width;
    };

    mvaddch(1, 0, ' ');
    pill(" DNS",  "DNS",  dns_cnt_.load(),   CP_BADGE_DNS,   CP_DNS);
    pill(" MDNS", "MDNS", mdns_cnt_.load(),  CP_BADGE_MDNS,  CP_MDNS);
    pill(" DHCP", "DHCP", dhcp_cnt_.load(),  CP_BADGE_DHCP,  CP_DHCP);
    pill(" HTTP", "HTTP", http_cnt_.load(),  CP_BADGE_HTTP,  CP_HTTP);
    pill(" TLS",  "TLS",  tls_cnt_.load(),   CP_BADGE_TLS,   CP_TLS);
    pill(" SSH",  "SSH",  ssh_cnt_.load(),   CP_BADGE_SSH,   CP_SSH);
    pill(" SMB",  "SMB",  smb_cnt_.load(),   CP_BADGE_SMB,   CP_SMB);
    pill(" LLMNR","LLMNR",llmnr_cnt_.load(), CP_BADGE_LLMNR, CP_LLMNR);
    pill(" UDP",  "UDP",  udp_cnt_.load(),   CP_BADGE_UDP,   CP_UDP);
    pill(" ICMP", "ICMP", icmp_cnt_.load(),  CP_BADGE_ICMP,  CP_ICMP);
    pill(" TCP",  "TCP",  tcp_cnt_.load(),   CP_BADGE_TCP,   CP_TCP);
    pill(" ARP",  "ARP",  arp_cnt_.load(),   CP_BADGE_ARP,   CP_ARP);
    pill(" OTH",  "OTH",  other_cnt_.load(), CP_BADGE_OTHER, CP_OTHER);

    std::string tot = std::to_string(total_.load()) + " pkts";
    std::string byt = fmt_bytes(bytes_.load());
    std::string right = tot + "  " + byt;
    int rx = cols - (int)right.size() - 2;
    if (rx > x) {
        attron(COLOR_PAIR(CP_DIM));
        mvaddstr(1, rx, right.c_str());
        attroff(COLOR_PAIR(CP_DIM));
    }

    attron(COLOR_PAIR(CP_BORDER));
    for (int c = 0; c < cols; c++) mvaddch(2, c, ACS_HLINE);
    attroff(COLOR_PAIR(CP_BORDER));

    attron(A_BOLD | COLOR_PAIR(CP_DIM));
    if (!flow_view_) {
        const TableLayout layout = table_layout(cols);
        mvaddnstr(3, layout.number, "#", layout.number_w);
        mvaddnstr(3, layout.time, "TIME", layout.time_w);
        mvaddnstr(3, layout.proto, "PROTO", layout.proto_w);
        mvaddnstr(3, layout.src, "SOURCE", layout.src_w);
        mvaddnstr(3, layout.dst, "DEST", layout.dst_w);
        mvaddnstr(3, layout.service, "SVC", layout.service_w);
        mvaddnstr(3, layout.host, "HOST", layout.host_w);
        mvaddnstr(3, layout.info, "INFO", layout.info_w);
        mvaddnstr(3, layout.length, "LEN", layout.length_w);
    } else {
        int x = 1;
        auto header = [&](const char* text, int width) {
            mvaddnstr(3, x, text, width);
            x += width + 1;
        };
        header("#", 5); header("PROTO", 6);
        header("ENDPOINTS", std::max(12, std::min(34, (cols - 55) * 45 / 100)));
        header("HOST", std::max(8, std::min(24, (cols - 55) * 30 / 100)));
        header("PKTS", 6); header("BYTES", 8); header("DURATION", 7);
        header("TURN ms", 7); header("RETX", 5); header("GAPS", 5);
    }
    attroff(A_BOLD | COLOR_PAIR(CP_DIM));

    attron(COLOR_PAIR(CP_BORDER));
    for (int c = 0; c < cols; c++) mvaddch(4, c, ACS_HLINE);
    attroff(COLOR_PAIR(CP_BORDER));
}

void Tui::draw_table()
{
    if (flow_view_) { draw_flow_table(); return; }
    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    const TableLayout layout = table_layout(cols);

    const int TABLE_TOP    = 5;
    table_bottom_ = std::min(rows - 3, std::max(TABLE_TOP + 1, rows * 2 / 3));
    const int TABLE_BOTTOM = table_bottom_;
    max_rows_ = std::max(1, TABLE_BOTTOM - TABLE_TOP);

    std::lock_guard<std::mutex> lock(rows_mtx_);
    visible_rows_.clear();
    for (size_t i = 0; i < rows_.size(); ++i)
        if (matches(rows_[i])) visible_rows_.push_back(i);
    int total = (int)visible_rows_.size();

    if (follow_tail_) scroll_ = std::max(0, total - max_rows_);
    if (scroll_ > std::max(0, total - max_rows_))
        scroll_ = std::max(0, total - max_rows_);

    int screen_row = TABLE_TOP;
    for (int i = scroll_; i < total && screen_row < TABLE_BOTTOM; ++i, ++screen_row) {
        const DisplayRow& r = rows_[visible_rows_[i]];
        bool alt = (i % 2 == 0);

        if (alt) attron(A_DIM);
        if (i == selected_index_) {
            mvaddch(screen_row, 0, '>');
            attron(A_BOLD);
        }

        attron(COLOR_PAIR(CP_DIM));
        mvaddnstr(screen_row, layout.number, (std::to_string(r.number) + "|").c_str(), layout.number_w);
        mvaddnstr(screen_row, layout.time, fmt_time(r.ts).c_str(), layout.time_w);
        attroff(COLOR_PAIR(CP_DIM));

        int bcp = proto_badge_cp(r.proto);
        attron(COLOR_PAIR(bcp) | A_BOLD);
        std::string badge = " " + r.proto + " ";
        mvaddnstr(screen_row, layout.proto, trunc(badge, layout.proto_w).c_str(), layout.proto_w);
        attroff(COLOR_PAIR(bcp) | A_BOLD);

        int fcp = proto_cp(r.proto);
        attron(COLOR_PAIR(fcp));
        mvaddnstr(screen_row, layout.src, trunc(r.src, layout.src_w).c_str(), layout.src_w);
        attroff(COLOR_PAIR(fcp));

        attron(COLOR_PAIR(CP_ACCENT));
        mvaddnstr(screen_row, layout.dst, trunc(r.dst, layout.dst_w).c_str(), layout.dst_w);
        attroff(COLOR_PAIR(CP_ACCENT));

        attron(COLOR_PAIR(CP_DIM));
        mvaddnstr(screen_row, layout.service, trunc(r.service, layout.service_w).c_str(), layout.service_w);
        attroff(COLOR_PAIR(CP_DIM));

        attron(COLOR_PAIR(CP_ACCENT) | A_BOLD);
        mvaddnstr(screen_row, layout.host,
                  trunc(r.host_direction + " " + r.host, layout.host_w).c_str(), layout.host_w);
        attroff(COLOR_PAIR(CP_ACCENT) | A_BOLD);

        attron(COLOR_PAIR(fcp));
        mvaddnstr(screen_row, layout.info, trunc(r.info, layout.info_w).c_str(), layout.info_w);
        attroff(COLOR_PAIR(fcp));

        attron(COLOR_PAIR(CP_DIM));
        mvaddnstr(screen_row, layout.length, std::to_string(r.length).c_str(), layout.length_w);
        attroff(COLOR_PAIR(CP_DIM));

        if (i == selected_index_) attroff(A_BOLD);
        if (alt) attroff(A_DIM);
    }

    attron(COLOR_PAIR(CP_BORDER));
    for (int c = 0; c < cols; ++c) mvaddch(table_bottom_, c, ACS_HLINE);
    attroff(COLOR_PAIR(CP_BORDER));

    if (total == 0) {
        attron(COLOR_PAIR(CP_DIM));
        const char* msg = search_query_.empty() && protocol_filter_.empty()
            ? "LISTENING..." : "NO MATCHING TRAFFIC";
        int msglen = (int)strlen(msg);
        mvaddstr(TABLE_TOP + max_rows_ / 2, std::max(0, (cols - msglen) / 2), msg);
        attroff(COLOR_PAIR(CP_DIM));
    }
}

void Tui::draw_flow_table()
{
    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    table_bottom_ = std::min(rows - 3, std::max(6, rows * 2 / 3));
    const int table_bottom = table_bottom_;
    max_rows_ = std::max(1, table_bottom - 5);

    visible_flows_.clear();
    for (auto& flow : flow_tracker_.snapshot())
        if (matches(flow)) visible_flows_.push_back(std::move(flow));
    const int total = int(visible_flows_.size());
    if (!selected_flow_id_.empty()) {
        auto selected = std::find_if(visible_flows_.begin(), visible_flows_.end(),
            [&](const FlowSummary& flow) { return flow.id == selected_flow_id_; });
        if (selected == visible_flows_.end()) {
            selected_flow_id_.clear();
            selected_index_ = -1;
        } else {
            selected_index_ = int(selected - visible_flows_.begin());
        }
    }
    if (follow_tail_) scroll_ = 0;
    const int max_scroll = std::max(0, total - max_rows_);
    scroll_ = std::max(0, std::min(scroll_, max_scroll));

    const int id_w = 5, proto_w = 6, packets_w = 6, bytes_w = 8;
    const int duration_w = 7, turnaround_w = 7, retrans_w = 5, gaps_w = 5;
    const int endpoints_w = std::max(12, std::min(34, (cols - 55) * 45 / 100));
    const int host_w = std::max(8, std::min(24, (cols - 55) * 30 / 100));
    int x = 1;
    auto next_x = [&](int width) { int at = x; x += width + 1; return at; };
    const int id_x = next_x(id_w), proto_x = next_x(proto_w);
    const int endpoints_x = next_x(endpoints_w), host_x = next_x(host_w);
    const int packets_x = next_x(packets_w), bytes_x = next_x(bytes_w);
    const int duration_x = next_x(duration_w), turnaround_x = next_x(turnaround_w);
    const int retrans_x = next_x(retrans_w), gaps_x = next_x(gaps_w);

    int y = 5;
    for (int i = scroll_; i < total && y < table_bottom; ++i, ++y) {
        const FlowSummary& flow = visible_flows_[i];
        if (i == selected_index_) { mvaddch(y, 0, '>'); attron(A_BOLD); }
        mvaddnstr(y, id_x, std::to_string(i + 1).c_str(), id_w);
        attron(COLOR_PAIR(proto_badge_cp(flow.proto)) | A_BOLD);
        mvaddnstr(y, proto_x, trunc(flow.proto, proto_w).c_str(), proto_w);
        attroff(COLOR_PAIR(proto_badge_cp(flow.proto)) | A_BOLD);
        const int cp = proto_cp(flow.proto);
        attron(COLOR_PAIR(cp));
        mvaddnstr(y, endpoints_x, trunc(flow.endpoint_a + " <-> " + flow.endpoint_b, endpoints_w).c_str(), endpoints_w);
        attroff(COLOR_PAIR(cp));
        attron(COLOR_PAIR(CP_ACCENT));
        mvaddnstr(y, host_x, trunc(flow.host.empty() ? "-" : flow.host, host_w).c_str(), host_w);
        attroff(COLOR_PAIR(CP_ACCENT));
        mvaddnstr(y, packets_x, std::to_string(flow.packets).c_str(), packets_w);
        mvaddnstr(y, bytes_x, std::to_string(flow.bytes).c_str(), bytes_w);
        std::ostringstream duration;
        duration << std::fixed << std::setprecision(2)
                 << std::max(0.0, flow.last_seen - flow.first_seen) << 's';
        mvaddnstr(y, duration_x, trunc(duration.str(), duration_w).c_str(), duration_w);
        std::ostringstream turnaround;
        if (flow.last_turnaround_ms < 0) turnaround << "-";
        else turnaround << std::fixed << std::setprecision(1) << flow.last_turnaround_ms;
        mvaddnstr(y, turnaround_x, turnaround.str().c_str(), turnaround_w);
        mvaddnstr(y, retrans_x, std::to_string(flow.retransmissions).c_str(), retrans_w);
        mvaddnstr(y, gaps_x, std::to_string(flow.gaps).c_str(), gaps_w);
        if (i == selected_index_) attroff(A_BOLD);
    }

    attron(COLOR_PAIR(CP_BORDER));
    for (int c = 0; c < cols; ++c) mvaddch(table_bottom, c, ACS_HLINE);
    attroff(COLOR_PAIR(CP_BORDER));
    if (total == 0) {
        attron(COLOR_PAIR(CP_DIM));
        mvaddstr(5 + max_rows_ / 2, std::max(0, cols / 2 - 10), "NO MATCHING FLOWS");
        attroff(COLOR_PAIR(CP_DIM));
    }
}

void Tui::draw_explorer()
{
    if (flow_view_) { draw_flow_explorer(); return; }
    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    const int top = table_bottom_ + 1;
    const int bottom = rows - 2;
    if (top >= bottom) return;
    const int split = std::max(1, cols * 52 / 100);
    for (int y = top; y < bottom; ++y) mvaddch(y, split, ACS_VLINE);

    attron(A_BOLD | COLOR_PAIR(CP_ACCENT));
    mvaddnstr(top, 2, "HEX / ASCII", std::max(1, split - 4));
    const std::string tree_title = tree_focus_ ? "TRAFFIC TREE [FOCUS]" : "TRAFFIC TREE";
    mvaddnstr(top, split + 2, tree_title.c_str(), std::max(1, cols - split - 4));
    attroff(A_BOLD | COLOR_PAIR(CP_ACCENT));

    std::lock_guard<std::mutex> lock(rows_mtx_);
    if (!visible_rows_.empty()) {
        int selected = selected_index_ >= 0 ? selected_index_ :
            (follow_tail_ ? int(visible_rows_.size()) - 1 : scroll_);
        selected = std::max(0, std::min(selected, int(visible_rows_.size()) - 1));
        const DisplayRow& r = rows_[visible_rows_[std::max(0, selected)]];
        std::ostringstream title;
        title << "#" << r.number << "  " << r.proto << "  " << r.length << " bytes";
        attron(COLOR_PAIR(proto_cp(r.proto)) | A_BOLD);
        mvaddnstr(top + 1, 2, title.str().c_str(), std::max(1, split - 4));
        attroff(COLOR_PAIR(proto_cp(r.proto)) | A_BOLD);
        mvaddnstr(top + 2, 2, (r.host_direction + " " + r.host + " | " + r.src + " -> " + r.dst).c_str(), std::max(1, split - 4));
        int max_lines = bottom - top - 3;
        for (int line = 0; line < max_lines; ++line) {
            size_t offset = size_t(line) * 16;
            if (offset >= r.raw_bytes.size()) break;
            std::ostringstream hex, ascii;
            hex << std::hex << std::setfill('0') << std::setw(4) << offset << "  ";
            for (int j = 0; j < 16; ++j) {
                if (offset + j < r.raw_bytes.size()) {
                    unsigned char b = r.raw_bytes[offset + j];
                    hex << std::setw(2) << unsigned(b) << ' ';
                    ascii << (std::isprint(b) ? char(b) : '.');
                } else { hex << "   "; ascii << ' '; }
            }
            int hex_width = std::max(1, split - 24);
            attron(COLOR_PAIR(CP_DIM));
            mvaddnstr(top + 3 + line, 2, hex.str().c_str(), hex_width);
            attroff(COLOR_PAIR(CP_DIM));
            mvaddnstr(top + 3 + line, std::max(2, split - 20), ascii.str().c_str(), std::min(16, std::max(0, split - std::max(2, split - 20) - 1)));
        }
    }

    std::map<std::string, std::vector<const DisplayRow*>> groups;
    for (const auto& r : rows_) if (matches(r))
        groups[r.host_direction + " " + r.host].push_back(&r);
    tree_lines_.clear();
    for (auto& group : groups) {
        const DisplayRow& last = *group.second.back();
        tree_lines_.emplace_back("v " + group.first + "/", proto_cp(last.proto));
        for (const DisplayRow* item : group.second) {
            std::string child = "  +-- " + std::to_string(item->number) + "| " +
                item->proto + " " + item->src + " -> " + item->dst;
            tree_lines_.emplace_back(std::move(child), proto_cp(item->proto));
        }
    }

    tree_view_rows_ = std::max(0, bottom - top - 1);
    const int max_scroll = std::max(0, int(tree_lines_.size()) - tree_view_rows_);
    if (tree_scroll_ < 0) tree_scroll_ = -1;
    else if (tree_scroll_ > max_scroll) tree_scroll_ = max_scroll;
    const int start = tree_scroll_ < 0 ? max_scroll : tree_scroll_;
    for (int i = 0; i < tree_view_rows_ && start + i < int(tree_lines_.size()); ++i) {
        const auto& item = tree_lines_[start + i];
        const bool folder = item.first.rfind("v ", 0) == 0;
        attron(COLOR_PAIR(item.second) | (folder ? A_BOLD : 0));
        mvaddnstr(top + 1 + i, split + 2, item.first.c_str(), std::max(1, cols - split - 4));
        attroff(COLOR_PAIR(item.second) | (folder ? A_BOLD : 0));
    }
}

void Tui::draw_flow_explorer()
{
    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    const int top = table_bottom_ + 1;
    const int bottom = rows - 2;
    if (top >= bottom) return;
    const int split = std::max(1, cols * 52 / 100);
    for (int y = top; y < bottom; ++y) mvaddch(y, split, ACS_VLINE);
    attron(A_BOLD | COLOR_PAIR(CP_ACCENT));
    mvaddnstr(top, 2, reverse_stream_ ? "STREAM B -> A" : "STREAM A -> B", std::max(1, split - 4));
    mvaddnstr(top, split + 2, "FLOW STATS / TIMELINE", std::max(1, cols - split - 4));
    attroff(A_BOLD | COLOR_PAIR(CP_ACCENT));
    if (visible_flows_.empty()) return;

    int selected = selected_index_ >= 0 ? selected_index_ :
        (follow_tail_ ? 0 : std::min(scroll_, int(visible_flows_.size()) - 1));
    selected = std::max(0, std::min(selected, int(visible_flows_.size()) - 1));
    FlowSummary selected_detail = flow_tracker_.detail(visible_flows_[selected].id);
    const FlowSummary& flow = selected_detail;
    const auto& stream = reverse_stream_ ? flow.stream_b_to_a : flow.stream_a_to_b;
    const int stream_rows = bottom - top - 1;
    const size_t bytes_per_line = size_t(std::max(16, split - 16));
    const size_t visible_bytes = bytes_per_line * size_t(std::max(0, stream_rows));
    const size_t begin = stream.size() > visible_bytes ? stream.size() - visible_bytes : 0;
    for (int line = 0; line < stream_rows; ++line) {
        const size_t offset = begin + size_t(line) * bytes_per_line;
        if (offset >= stream.size()) break;
        std::ostringstream out;
        out << std::hex << std::setw(8) << std::setfill('0') << offset << "  ";
        size_t end = std::min(stream.size(), offset + bytes_per_line);
        for (size_t i = offset; i < end; ++i) {
            unsigned char c = stream[i];
            out << (std::isprint(c) ? char(c) : '.');
        }
        mvaddnstr(top + 1 + line, 2, out.str().c_str(), std::max(1, split - 4));
    }
    if (stream.empty()) {
        attron(COLOR_PAIR(CP_DIM));
        mvaddnstr(top + 1, 2, "Waiting for reassembled TCP payload", std::max(1, split - 4));
        attroff(COLOR_PAIR(CP_DIM));
    }

    const int right_x = split + 2;
    const int right_w = std::max(1, cols - split - 4);
    int y = top + 1;
    auto stat = [&](const std::string& text) {
        if (y < bottom) mvaddnstr(y++, right_x, text.c_str(), right_w);
    };
    stat("A: " + flow.endpoint_a);
    stat("B: " + flow.endpoint_b);
    stat("Host: " + (flow.host.empty() ? "unknown" : flow.host));
    stat("Packets: " + std::to_string(flow.packets) + "  Bytes: " + std::to_string(flow.bytes));
    stat("Payload bytes: " + std::to_string(flow.payload_bytes));
    std::ostringstream timing;
    timing << std::fixed << std::setprecision(3)
           << "Duration: " << std::max(0.0, flow.last_seen - flow.first_seen) << " s";
    stat(timing.str());
    timing.str(""); timing.clear();
    if (flow.last_turnaround_ms < 0) timing << "Last turn: -";
    else timing << std::fixed << std::setprecision(1) << "Last turn: " << flow.last_turnaround_ms << " ms";
    stat(timing.str());
    stat("Retransmissions: " + std::to_string(flow.retransmissions) +
         "  Gaps: " + std::to_string(flow.gaps));
    if (y < bottom) {
        attron(A_BOLD | COLOR_PAIR(CP_DIM));
        mvaddnstr(y++, right_x, "RECENT TIMELINE", right_w);
        attroff(A_BOLD | COLOR_PAIR(CP_DIM));
    }
    const int event_rows = bottom - y;
    const size_t first_event = flow.events.size() > size_t(event_rows)
        ? flow.events.size() - size_t(event_rows) : 0;
    for (size_t i = first_event; i < flow.events.size() && y < bottom; ++i) {
        const FlowEvent& event = flow.events[i];
        std::ostringstream item;
        item << '+' << std::fixed << std::setprecision(3)
             << std::max(0.0, event.timestamp - flow.first_seen) << "s "
             << (event.forward ? "A>B " : "B>A ") << event.bytes << "B";
        if (event.flags & 0x02) item << " SYN";
        if (event.flags & 0x01) item << " FIN";
        if (event.flags & 0x04) item << " RST";
        attron(COLOR_PAIR(event.forward ? CP_HTTP : CP_TLS));
        mvaddnstr(y++, right_x, item.str().c_str(), right_w);
        attroff(COLOR_PAIR(event.forward ? CP_HTTP : CP_TLS));
    }
}

void Tui::draw_inspector()
{
    std::lock_guard<std::mutex> lock(rows_mtx_);
    if (visible_rows_.empty()) return;
    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    int selected = selected_index_ >= 0 ? selected_index_ :
        (follow_tail_ ? int(visible_rows_.size()) - 1 : scroll_);
    selected = std::max(0, std::min(selected, int(visible_rows_.size()) - 1));
    const DisplayRow& packet = rows_[visible_rows_[selected]];

    std::vector<std::string> lines;
    lines.push_back("Packet #" + std::to_string(packet.number) + "  " + packet.proto);
    lines.push_back(packet.host_direction + " " + packet.host);
    lines.push_back(packet.src + " -> " + packet.dst);
    lines.push_back("Service: " + packet.service + "  Length: " + std::to_string(packet.length));
    lines.push_back("Captured frame bytes: " + std::to_string(packet.raw_bytes.size()));
    lines.push_back("Payload offset: " + std::to_string(packet.payload_offset));
    lines.insert(lines.end(), packet.details.begin(), packet.details.end());
    lines.push_back("Raw frame (hex / ASCII):");
    for (size_t offset = 0; offset < packet.raw_bytes.size(); offset += 16) {
        std::ostringstream raw;
        raw << std::hex << std::setfill('0') << std::setw(4) << offset << "  ";
        std::string ascii;
        for (size_t i = offset; i < std::min(packet.raw_bytes.size(), offset + 16); ++i) {
            const unsigned char byte = packet.raw_bytes[i];
            raw << std::setw(2) << unsigned(byte) << ' ';
            ascii += std::isprint(byte) ? char(byte) : '.';
        }
        lines.push_back(raw.str() + " |" + ascii + "|");
    }

    const int box_w = std::max(1, cols * 4 / 5);
    const int box_h = std::max(1, rows - 4);
    const int x = std::max(0, (cols - box_w) / 2);
    const int y = std::max(0, (rows - box_h) / 2);
    attron(COLOR_PAIR(CP_HEADER) | A_BOLD);
    for (int row = 0; row < box_h; ++row) mvhline(y + row, x, ' ', box_w);
    mvaddnstr(y, x + 1, "PACKET INSPECTOR  |  Up/Down scroll  |  I/Esc close", std::max(1, box_w - 2));
    attroff(COLOR_PAIR(CP_HEADER) | A_BOLD);
    attron(COLOR_PAIR(CP_BORDER));
    for (int row = 1; row < box_h - 1; ++row) mvaddch(y + row, x, ACS_VLINE), mvaddch(y + row, x + box_w - 1, ACS_VLINE);
    attroff(COLOR_PAIR(CP_BORDER));
    const int page = std::max(0, box_h - 2);
    inspector_scroll_ = std::max(0, std::min(inspector_scroll_, std::max(0, int(lines.size()) - page)));
    for (int row = 0; row < page && inspector_scroll_ + row < int(lines.size()); ++row)
        mvaddnstr(y + row + 1, x + 2, lines[inspector_scroll_ + row].c_str(), std::max(1, box_w - 4));
}

void Tui::draw_footer()
{
    int rows, cols;
    getmaxyx(stdscr, rows, cols);

    attron(COLOR_PAIR(CP_BORDER));
    for (int c = 0; c < cols; c++) mvaddch(rows - 2, c, ACS_HLINE);
    attroff(COLOR_PAIR(CP_BORDER));

    attron(COLOR_PAIR(CP_DIM));
    std::string hint = !status_message_.empty() ? status_message_ :
        (flow_view_ ? "F packets  B stream direction  W/R saved filters  H live  Tab/tree scroll"
        : "F flows  I inspector  Alt+S filter  W save  R load  Click protocol to filter  H live");
    mvaddnstr(rows - 1, 1, hint.c_str(), std::max(1, cols - 20));
    attroff(COLOR_PAIR(CP_DIM));

    int total;
    {
        std::lock_guard<std::mutex> lock(rows_mtx_);
        total = flow_view_ ? int(visible_flows_.size()) : int(visible_rows_.size());
    }

    if (total > 0) {
        int shown = std::min(scroll_ + max_rows_, total);
        std::string ind = std::to_string(shown) + "/" + std::to_string(total) +
            (flow_view_ ? " flows" : " lines");
        attron(COLOR_PAIR(CP_STAT) | A_BOLD);
        mvaddstr(rows - 1, cols - (int)ind.size() - 2, ind.c_str());
        attroff(COLOR_PAIR(CP_STAT) | A_BOLD);
    }
}
