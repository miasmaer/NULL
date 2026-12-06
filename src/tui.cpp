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

    init_pair(CP_BADGE_DNS,  COLOR_BLACK, COLOR_CYAN);
    init_pair(CP_BADGE_HTTP, COLOR_BLACK, COLOR_YELLOW);
    init_pair(CP_BADGE_TLS,  COLOR_BLACK, COLOR_GREEN);
    init_pair(CP_BADGE_UDP,  COLOR_BLACK, COLOR_BLUE);
    init_pair(CP_BADGE_ICMP, COLOR_BLACK, COLOR_MAGENTA);
    init_pair(CP_BADGE_TCP,  COLOR_WHITE, 8);
    init_pair(CP_BADGE_ARP,  COLOR_WHITE, COLOR_RED);
    init_pair(CP_BADGE_OTHER,COLOR_BLACK, COLOR_WHITE);
}

static int proto_cp(const std::string& p)
{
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
    if      (pkt.is_dns())             row.proto = "DNS";
    else if (pkt.is_https())           row.proto = "TLS";
    else if (pkt.is_http())            row.proto = "HTTP";
    else if (pkt.proto == Proto::UDP)  row.proto = "UDP";
    else if (pkt.proto == Proto::ICMP) row.proto = "ICMP";
    else if (pkt.proto == Proto::TCP)  row.proto = "TCP";
    else if (pkt.proto == Proto::ARP)  row.proto = "ARP";
    else                                row.proto = pkt.proto_str();

    row.src  = pkt.src_ip + ":" + std::to_string(pkt.src_port);
    row.dst  = pkt.dst_ip + ":" + std::to_string(pkt.dst_port);
    if (!pkt.http_method.empty()) {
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
    const bool source_is_server = (src_is_service && !dst_is_service) ||
        (!src_is_service && !dst_is_service && pkt.dst_port >= 32768 &&
         pkt.src_port > 0 && pkt.src_port < 32768);
    row.host_direction = source_is_server ? "FROM" : "TO";
    const std::string& endpoint_ip = row.host_direction == "FROM" ? pkt.src_ip : pkt.dst_ip;
    if (!pkt.hostname.empty()) {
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
    row.raw_bytes = pkt.raw_bytes;
    row.length  = pkt.length;
    row.ts      = std::time(nullptr);

    row.number = uint64_t(total_.fetch_add(1, std::memory_order_relaxed)) + 1;
    bytes_.fetch_add(pkt.length, std::memory_order_relaxed);
    if      (row.proto == "DNS")  dns_cnt_.fetch_add(1,   std::memory_order_relaxed);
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

    if (alt_pending_) {
        alt_pending_ = false;
        if (ch == 's' || ch == 'S') { open_search(); return; }
        if (ch == 27) { done_.store(true, std::memory_order_release); return; }
    }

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
            tree_scroll_ = -1;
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
                const bool in_tree = event.x > split && event.y >= tree_top && event.y < rows - 2;
                if (in_tree) {
                    tree_focus_ = true;
                    if (event.bstate & BUTTON4_PRESSED) scroll_tree(-3);
                    else if (event.bstate & BUTTON5_PRESSED) scroll_tree(3);
                } else if (clicked && event.y >= 5 && event.y < table_bottom_) {
                    tree_focus_ = false;
                    const int selected = scroll_ + (event.y - 5);
                    if (selected >= 0 && selected < int(visible_rows_.size())) {
                        selected_index_ = selected;
                        follow_tail_ = false;
                    }
                }
            }
            break;
        }
        case KEY_DOWN: case 'j':
            if (tree_focus_) { scroll_tree(1); break; }
            follow_tail_ = false;
            if (scroll_ < 0) scroll_ = std::max(0, int(visible_rows_.size()) - max_rows_);
            ++scroll_;
            break;
        case KEY_UP: case 'k':
            if (tree_focus_) { scroll_tree(-1); break; }
            follow_tail_ = false;
            if (scroll_ < 0) scroll_ = std::max(0, int(visible_rows_.size()) - max_rows_);
            if (scroll_ > 0) scroll_--;
            break;
        case KEY_NPAGE:
            if (tree_focus_) { scroll_tree(std::max(1, tree_view_rows_ - 1)); break; }
            follow_tail_ = false;
            if (scroll_ < 0) scroll_ = std::max(0, int(visible_rows_.size()) - max_rows_);
            scroll_ += std::max(1, max_rows_ - 1);
            break;
        case KEY_PPAGE:
            if (tree_focus_) { scroll_tree(-std::max(1, tree_view_rows_ - 1)); break; }
            follow_tail_ = false;
            if (scroll_ < 0) scroll_ = std::max(0, int(visible_rows_.size()) - max_rows_);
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
                row.proto == "ARP") return false;
        } else if (row.proto != protocol_filter_) return false;
    }
    if (search_query_.empty()) return true;
    std::string haystack = std::to_string(row.number) + " " + row.proto + " " +
        row.src + " " + row.dst + " " + row.host_direction + " " + row.host +
        " " + row.info + " " + row.service;
    std::string needle = search_query_;
    std::transform(haystack.begin(), haystack.end(), haystack.begin(),
                   [](unsigned char c) { return char(std::tolower(c)); });
    std::transform(needle.begin(), needle.end(), needle.begin(),
                   [](unsigned char c) { return char(std::tolower(c)); });
    return haystack.find(needle) != std::string::npos;
}

void Tui::draw()
{
    erase();
    draw_header();
    draw_table();
    draw_explorer();
    draw_footer();
    if (search_open_) {
        int rows, cols; getmaxyx(stdscr, rows, cols);
        int y = std::max(0, rows / 2 - 1);
        int x = std::max(0, cols / 6);
        int w = std::max(1, cols * 2 / 3);
        attron(COLOR_PAIR(CP_HEADER) | A_BOLD);
        mvhline(y, x, ' ', w);
        mvaddnstr(y, x + 1, ("Search traffic lines (text or protocol): " + search_query_).c_str(), std::max(0, w - 2));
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

    std::string centre = "iface: " + iface_;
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
    pill(" HTTP", "HTTP", http_cnt_.load(),  CP_BADGE_HTTP,  CP_HTTP);
    pill(" TLS",  "TLS",  tls_cnt_.load(),   CP_BADGE_TLS,   CP_TLS);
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

    const TableLayout layout = table_layout(cols);
    attron(A_BOLD | COLOR_PAIR(CP_DIM));
    mvaddnstr(3, layout.number, "#", layout.number_w);
    mvaddnstr(3, layout.time, "TIME", layout.time_w);
    mvaddnstr(3, layout.proto, "PROTO", layout.proto_w);
    mvaddnstr(3, layout.src, "SOURCE", layout.src_w);
    mvaddnstr(3, layout.dst, "DEST", layout.dst_w);
    mvaddnstr(3, layout.service, "SVC", layout.service_w);
    mvaddnstr(3, layout.host, "HOST", layout.host_w);
    mvaddnstr(3, layout.info, "INFO", layout.info_w);
    mvaddnstr(3, layout.length, "LEN", layout.length_w);
    attroff(A_BOLD | COLOR_PAIR(CP_DIM));

    attron(COLOR_PAIR(CP_BORDER));
    for (int c = 0; c < cols; c++) mvaddch(4, c, ACS_HLINE);
    attroff(COLOR_PAIR(CP_BORDER));
}

void Tui::draw_table()
{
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

void Tui::draw_explorer()
{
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

void Tui::draw_footer()
{
    int rows, cols;
    getmaxyx(stdscr, rows, cols);

    attron(COLOR_PAIR(CP_BORDER));
    for (int c = 0; c < cols; c++) mvaddch(rows - 2, c, ACS_HLINE);
    attroff(COLOR_PAIR(CP_BORDER));

    attron(COLOR_PAIR(CP_DIM));
    std::string hint = search_open_ ? "Type search or protocol | Enter apply | Esc close"
        : "Click protocol to filter | Tab/tree click then wheel/arrows to scroll tree | H live | q quit";
    mvaddnstr(rows - 1, 1, hint.c_str(), std::max(1, cols - 20));
    attroff(COLOR_PAIR(CP_DIM));

    int total;
    {
        std::lock_guard<std::mutex> lock(rows_mtx_);
        total = int(visible_rows_.size());
    }

    if (total > 0) {
        int shown = follow_tail_ ? total : std::min(scroll_ + max_rows_, total);
        std::string ind = std::to_string(shown) + "/" + std::to_string(total) + " lines";
        attron(COLOR_PAIR(CP_STAT) | A_BOLD);
        mvaddstr(rows - 1, cols - (int)ind.size() - 2, ind.c_str());
        attroff(COLOR_PAIR(CP_STAT) | A_BOLD);
    }
}
