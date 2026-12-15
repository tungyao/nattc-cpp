// NATTC P2P Windows 桌面客户端（Win32 原生界面，无第三方依赖）。
// 复刻旧 Rust GPUI 桌面版的交互与信息展示，后端使用新的 C++20 客户端核心。
#if !defined(_WIN32)

#include <cstdio>
int main() {
    std::fprintf(stderr, "p2p_gui is a Windows desktop application\n");
    return 0;
}

#else

#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include "client.h"
#include "common.h"
#include "log.h"

#include <windows.h>
#include <wincrypt.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

namespace {

// ---------------------------------------------------------------------------
// 基础工具
// ---------------------------------------------------------------------------

double g_scale = 1.0;

inline int sc(int v) { return (int)std::lround(v * g_scale); }
inline int scf(double v) { return (int)std::lround(v * g_scale); }

inline COLORREF C(uint32_t v) {
    return RGB((v >> 16) & 0xff, (v >> 8) & 0xff, v & 0xff);
}

inline COLORREF mixc(COLORREF fg, COLORREF bg, double a) {
    int r = (int)std::lround(GetRValue(fg) * a + GetRValue(bg) * (1.0 - a));
    int g = (int)std::lround(GetGValue(fg) * a + GetGValue(bg) * (1.0 - a));
    int b = (int)std::lround(GetBValue(fg) * a + GetBValue(bg) * (1.0 - a));
    return RGB(r, g, b);
}

const COLORREF COL_BG = C(0xf7f5fc);
const COLORREF COL_CARD = C(0xffffff);
const COLORREF COL_CARD2 = C(0xf5f2fc);
const COLORREF COL_CARD3 = C(0xece5fa);
const COLORREF COL_BORDER = C(0xddd2f2);
const COLORREF COL_BORDER_SOFT = C(0xece6f7);
const COLORREF COL_TEXT = C(0x241c3a);
const COLORREF COL_MUTED = C(0x6e6584);
const COLORREF COL_FAINT = C(0x9b94ae);
const COLORREF COL_ACCENT = C(0x7c3aed);
const COLORREF COL_MAGENTA = C(0xd946ef);
const COLORREF COL_GREEN = C(0x16a34a);
const COLORREF COL_RED = C(0xe11d48);
const COLORREF COL_AMBER = C(0xd97706);

std::wstring widen(const std::string &s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

std::string narrow(const std::wstring &w) {
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return "";
    std::string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

bool is_space_w(wchar_t c) {
    return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n' || c == 0x3000;
}

std::wstring trim_w(const std::wstring &s) {
    size_t a = 0, b = s.size();
    while (a < b && is_space_w(s[a])) a++;
    while (b > a && is_space_w(s[b - 1])) b--;
    return s.substr(a, b - a);
}

std::wstring two_digits(int v) {
    std::wstring s = v < 10 ? L"0" : L"";
    return s + std::to_wstring(v);
}

std::wstring fmt_uptime(uint64_t secs) {
    uint64_t h = secs / 3600, m = (secs % 3600) / 60, s = secs % 60;
    return two_digits((int)h) + L":" + two_digits((int)m) + L":" + two_digits((int)s);
}

std::wstring fmt_size(uint64_t n) {
    static const wchar_t *units[] = {L"B", L"KB", L"MB", L"GB", L"TB"};
    int i = 0;
    unsigned decimal = 0;
    while (n >= 1024 && i < 4) {
        decimal = (unsigned)((n % 1024) * 10 / 1024);
        n /= 1024;
        ++i;
    }
    if (i == 0) return std::to_wstring(n) + L" B";
    return std::to_wstring(n) + L"." + std::to_wstring(decimal) + L" " + units[i];
}

std::wstring fmt_ip_w(uint32_t ip) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
             (ip >> 24) & 0xff, (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff);
    return widen(buf);
}

std::wstring fmt_addr_w(const SocketAddr &a) {
    char buf[48];
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u:%u",
             (a.ip >> 24) & 0xff, (a.ip >> 16) & 0xff, (a.ip >> 8) & 0xff, a.ip & 0xff, a.port);
    return widen(buf);
}

std::wstring clock_now() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    return two_digits(st.wHour) + L":" + two_digits(st.wMinute) + L":" + two_digits(st.wSecond);
}

bool parse_ipv4_strict(const std::string &s, uint32_t &out) {
    if (s.empty()) return false;
    in_addr a{};
    if (InetPtonA(AF_INET, s.c_str(), &a) != 1) return false;
    uint32_t v = ntohl(a.s_addr);
    if (v == 0) return false;
    out = v;
    return true;
}

bool parse_port_strict(const std::string &s, uint16_t &out) {
    if (s.empty()) return false;
    unsigned long v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        v = v * 10 + (unsigned long)(c - '0');
        if (v > 65535) return false;
    }
    if (v == 0) return false;
    out = (uint16_t)v;
    return true;
}

// ---------------------------------------------------------------------------
// 字体与 GDI 绘制辅助
// ---------------------------------------------------------------------------

std::map<std::tuple<int, bool, bool>, HFONT> g_fonts;

HFONT get_font(int logical_px, bool bold = false, bool mono = false) {
    auto key = std::make_tuple(logical_px, bold, mono);
    auto it = g_fonts.find(key);
    if (it != g_fonts.end()) return it->second;
    int h = -sc(logical_px);
    HFONT f = CreateFontW(h, 0, 0, 0, bold ? FW_BOLD : FW_NORMAL, FALSE, FALSE, FALSE,
                          DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                          CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE,
                          mono ? L"Consolas" : L"Microsoft YaHei UI");
    g_fonts[key] = f;
    return f;
}

int text_w(HDC dc, const std::wstring &s, HFONT f) {
    if (s.empty()) return 0;
    HGDIOBJ old = SelectObject(dc, f);
    SIZE sz{};
    GetTextExtentPoint32W(dc, s.c_str(), (int)s.size(), &sz);
    SelectObject(dc, old);
    return sz.cx;
}

// dx[i] = 前 i 个字符的像素宽度（dx[0] = 0）。
void prefix_widths(HDC dc, const std::wstring &s, HFONT f, std::vector<int> &dx) {
    int n = (int)s.size();
    dx.assign((size_t)n + 1, 0);
    if (n == 0) return;
    HGDIOBJ old = SelectObject(dc, f);
    for (int i = 1; i <= n; ++i) {
        SIZE sz{};
        GetTextExtentPoint32W(dc, s.c_str(), i, &sz);
        dx[(size_t)i] = sz.cx;
    }
    SelectObject(dc, old);
}

void draw_text(HDC dc, const std::wstring &s, int x, int y, int w, int h, HFONT f,
               COLORREF col, UINT align = DT_LEFT) {
    if (w <= 0 || h <= 0 || s.empty()) return;
    RECT r{x, y, x + w, y + h};
    HGDIOBJ old = SelectObject(dc, f);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, col);
    DrawTextW(dc, s.c_str(), (int)s.size(), &r,
              align | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS);
    SelectObject(dc, old);
}

void fill_round(HDC dc, int x, int y, int w, int h, int r, COLORREF fill,
                bool border = false, COLORREF bc = 0, int bw = 1) {
    if (w <= 0 || h <= 0) return;
    int rr = std::max(0, std::min(r, std::min(w, h) / 2));
    HBRUSH br = CreateSolidBrush(fill);
    HPEN pen = border ? CreatePen(PS_SOLID, bw, bc) : (HPEN)GetStockObject(NULL_PEN);
    HGDIOBJ ob = SelectObject(dc, br);
    HGDIOBJ op = SelectObject(dc, pen);
    RoundRect(dc, x, y, x + w, y + h, rr * 2, rr * 2);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(br);
    if (border) DeleteObject(pen);
}

void fill_rect(HDC dc, int x, int y, int w, int h, COLORREF col) {
    RECT r{x, y, x + w, y + h};
    HBRUSH br = CreateSolidBrush(col);
    FillRect(dc, &r, br);
    DeleteObject(br);
}

void fill_circle(HDC dc, int cx, int cy, int r, COLORREF col) {
    HBRUSH br = CreateSolidBrush(col);
    HPEN pen = (HPEN)GetStockObject(NULL_PEN);
    HGDIOBJ ob = SelectObject(dc, br);
    HGDIOBJ op = SelectObject(dc, pen);
    Ellipse(dc, cx - r, cy - r, cx + r + 1, cy + r + 1);
    SelectObject(dc, ob);
    SelectObject(dc, op);
    DeleteObject(br);
}

void stroke_line(HDC dc, int x1, int y1, int x2, int y2, COLORREF col, int width = 1) {
    HPEN pen = CreatePen(PS_SOLID, width, col);
    HGDIOBJ op = SelectObject(dc, pen);
    MoveToEx(dc, x1, y1, nullptr);
    LineTo(dc, x2, y2);
    SelectObject(dc, op);
    DeleteObject(pen);
}

// ---------------------------------------------------------------------------
// 配置读写（兼容旧版 %APPDATA%\nattc\client.conf，密钥用 DPAPI 加密）
// ---------------------------------------------------------------------------

struct Config {
    std::string id;
    std::string vip;
    std::string server = "127.0.0.1";
    std::string port = "10020";
    std::string key;
};

std::wstring appdata_dir() {
    wchar_t buf[32768];
    DWORD n = GetEnvironmentVariableW(L"APPDATA", buf, 32768);
    if (n > 0 && n < 32768) return std::wstring(buf, n);
    return L".";
}

std::filesystem::path config_path() {
    return std::filesystem::path(appdata_dir()) / L"nattc" / L"client.conf";
}

std::string to_hex(const uint8_t *p, size_t n) {
    static const char *dig = "0123456789abcdef";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(dig[p[i] >> 4]);
        out.push_back(dig[p[i] & 0x0f]);
    }
    return out;
}

bool from_hex(const std::string &s, std::vector<uint8_t> &out) {
    out.clear();
    if (s.size() % 2 != 0) return false;
    out.reserve(s.size() / 2);
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < s.size(); i += 2) {
        int hi = val(s[i]), lo = val(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back((uint8_t)((hi << 4) | lo));
    }
    return true;
}

bool dpapi_apply(bool encrypt, const std::vector<uint8_t> &in,
                 std::vector<uint8_t> &out, std::string &err) {
    out.clear();
    if (in.empty()) return true;
    DATA_BLOB din{};
    din.cbData = (DWORD)in.size();
    din.pbData = const_cast<BYTE *>(in.data());
    DATA_BLOB dout{};
    BOOL ok = encrypt
                  ? CryptProtectData(&din, nullptr, nullptr, nullptr, nullptr, 0, &dout)
                  : CryptUnprotectData(&din, nullptr, nullptr, nullptr, nullptr, 0, &dout);
    if (!ok) {
        err = "DPAPI 操作失败（错误码 " + std::to_string(GetLastError()) + "）";
        return false;
    }
    out.assign(dout.pbData, dout.pbData + dout.cbData);
    if (dout.pbData) LocalFree(dout.pbData);
    return true;
}

void load_config_from_disk(Config &c) {
    try {
        std::ifstream in(config_path(), std::ios::binary);
        if (!in) return;
        std::vector<std::string> lines;
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            lines.push_back(line);
        }
        auto decode = [&](size_t idx, std::string &dst) {
            if (idx >= lines.size()) return;
            std::vector<uint8_t> b;
            if (from_hex(lines[idx], b)) dst.assign(b.begin(), b.end());
        };
        decode(0, c.id);
        decode(1, c.vip);
        decode(2, c.server);
        decode(3, c.port);
        if (lines.size() >= 5) {
            std::vector<uint8_t> blob;
            if (from_hex(lines[4], blob) && !blob.empty()) {
                std::vector<uint8_t> plain;
                std::string err;
                if (dpapi_apply(false, blob, plain, err))
                    c.key.assign(plain.begin(), plain.end());
            }
        }
    } catch (...) {
        // 配置损坏时用默认值，不阻塞启动
    }
}

bool save_config_to_disk(const Config &c, std::string &err) {
    try {
        auto p = config_path();
        std::error_code ec;
        std::filesystem::create_directories(p.parent_path(), ec);
        if (ec) {
            err = ec.message();
            return false;
        }
        std::vector<uint8_t> blob;
        if (!c.key.empty()) {
            std::vector<uint8_t> key((const uint8_t *)c.key.data(),
                                     (const uint8_t *)c.key.data() + c.key.size());
            if (!dpapi_apply(true, key, blob, err)) return false;
        }
        auto hexstr = [](const std::string &s) {
            return to_hex((const uint8_t *)s.data(), s.size());
        };
        std::string content = hexstr(c.id) + "\n" + hexstr(c.vip) + "\n" +
                              hexstr(c.server) + "\n" + hexstr(c.port) + "\n" +
                              to_hex(blob.data(), blob.size());
        std::ofstream out(p, std::ios::binary | std::ios::trunc);
        if (!out) {
            err = "无法写入配置文件";
            return false;
        }
        out.write(content.data(), (std::streamsize)content.size());
        if (!out) {
            err = "写入配置文件失败";
            return false;
        }
        return true;
    } catch (const std::exception &e) {
        err = e.what();
        return false;
    }
}

// ---------------------------------------------------------------------------
// 状态模型
// ---------------------------------------------------------------------------

struct GuiPeer {
    std::string id;
    std::string vip;
    std::string state;
    std::string public_addr;
    std::string local_addr;
    std::string active_addr;
    std::string route;
    bool encrypted = false;
    int attempts = 0;
    bool has_last_rx = false;
    uint64_t last_rx_age_s = 0;
};

struct GuiStatus {
    std::string phase = "未连接";
    bool connected = false;
    bool tunnel_up = false;
    std::string id;
    std::string vip;
    std::string server;
    std::string observed;
    uint64_t uptime = 0;
    uint64_t tx_bytes = 0;
    uint64_t rx_bytes = 0;
    uint64_t tx_packets = 0;
    uint64_t rx_packets = 0;
    uint64_t punch_attempts = 0;
    uint64_t punch_successes = 0;
    uint64_t resets = 0;
    uint64_t timeouts = 0;
    uint64_t drops = 0;
    std::vector<GuiPeer> peers;
};

bool is_error_phase(const std::string &phase) {
    return phase.find("失败") != std::string::npos ||
           phase.find("拒绝") != std::string::npos;
}

GuiStatus to_gui_status(const ClientSnapshot &s) {
    GuiStatus g;
    g.id = s.id;
    g.vip = narrow(fmt_ip_w(s.vip));
    g.server = narrow(fmt_addr_w(s.server));
    g.connected = s.logged_in;
    g.tunnel_up = s.any_connected;
    g.observed = s.have_observed ? narrow(fmt_addr_w(s.observed)) : "";
    g.uptime = s.uptime_ms / 1000;
    g.tx_bytes = s.tx_bytes;
    g.rx_bytes = s.rx_bytes;
    g.tx_packets = s.tx_packets;
    g.rx_packets = s.rx_packets;
    g.punch_attempts = s.punch_attempts;
    g.punch_successes = s.punch_successes;
    g.resets = s.resets;
    g.timeouts = s.timeouts;
    g.drops = s.drops;
    for (const auto &p : s.peers) {
        GuiPeer gp;
        gp.id = p.id;
        gp.vip = narrow(fmt_ip_w(p.vip));
        gp.state = p.connected ? "ESTABLISHED" : "PUNCHING";
        gp.public_addr = narrow(fmt_addr_w(p.signaled));
        if (p.local.ip != 0 || p.local.port != 0)
            gp.local_addr = narrow(fmt_addr_w(p.local));
        if (p.has_active) gp.active_addr = narrow(fmt_addr_w(p.active));
        if (!p.connected) {
            gp.route = "—";
        } else if (p.has_active && addr_eq(p.active, p.local)) {
            gp.route = "LAN";
        } else {
            gp.route = "WAN";
        }
        gp.encrypted = p.encrypted;
        gp.attempts = p.attempts;
        gp.has_last_rx = p.has_last_rx;
        gp.last_rx_age_s = p.last_rx_age_ms / 1000;
        g.peers.push_back(std::move(gp));
    }
    return g;
}

// ---------------------------------------------------------------------------
// 交互组件
// ---------------------------------------------------------------------------

enum class Tone { Info, Ok, Err, Warn };

COLORREF tone_color(Tone t) {
    switch (t) {
        case Tone::Info: return COL_ACCENT;
        case Tone::Ok: return COL_GREEN;
        case Tone::Err: return COL_RED;
        case Tone::Warn: return COL_AMBER;
    }
    return COL_MUTED;
}
COLORREF tone_bg(Tone t) { return mixc(tone_color(t), COL_CARD, 0.08); }
COLORREF tone_border(Tone t) { return mixc(tone_color(t), COL_CARD, 0.32); }

struct LogEntry {
    std::wstring time;
    std::wstring text;
    Tone tone;
};

struct Notice {
    std::wstring text;
    Tone tone = Tone::Info;
    uint64_t at_ms = 0;
    bool sticky = false;
    bool has = false;
};

struct TextBox {
    std::wstring text;
    std::wstring placeholder;
    size_t cursor = 0;
    size_t anchor = 0;
    bool masked = false;
    bool enabled = true;
    bool invalid = false;
    RECT rect{0, 0, 0, 0};
    RECT clip{0, 0, 0, 0};
    int scroll = 0;

    bool has_selection() const { return cursor != anchor; }
    void selection(size_t &a, size_t &b) const {
        a = std::min(cursor, anchor);
        b = std::max(cursor, anchor);
        if (b > text.size()) b = text.size();
        if (a > b) a = b;
    }
    std::wstring display_text() const {
        if (masked && !text.empty()) return std::wstring(text.size(), L'•');
        return text;
    }
    void clamp() {
        if (cursor > text.size()) cursor = text.size();
        if (anchor > text.size()) anchor = text.size();
    }
    void replace_selection(const std::wstring &ins) {
        if (!enabled) return;
        clamp();
        size_t a, b;
        selection(a, b);
        text.erase(a, b - a);
        text.insert(a, ins);
        cursor = anchor = a + ins.size();
        invalid = false;
        clamp();
    }
};

enum class HitType {
    Input,
    SettingsToggle,
    Save,
    Connect,
    Disconnect,
    ClearKey,
    PeerRow,
    PeerClose
};

struct HitRegion {
    RECT r{};
    HitType type = HitType::Input;
    int idx = 0;
    std::string payload;
};

// ---------------------------------------------------------------------------
// 主应用
// ---------------------------------------------------------------------------

class App {
public:
    bool init(HINSTANCE hinst, HWND hwnd);
    LRESULT handle(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);

private:
    enum BoxId { BOX_ID = 0, BOX_VIP = 1, BOX_SERVER = 2, BOX_PORT = 3, BOX_KEY = 4 };

    HINSTANCE hinst_ = nullptr;
    HWND hwnd_ = nullptr;
    std::vector<TextBox> boxes_;
    Config saved_config_;

    std::mutex mu_;
    GuiStatus status_;
    std::atomic<bool> run_flag_{false};
    std::atomic<bool> worker_done_{true};
    std::thread worker_;
    bool has_worker_ = false;

    bool settings_collapsed_ = false;
    bool clear_key_ = false;
    bool selected_has_ = false;
    std::string selected_peer_id_;
    Notice notice_;
    std::vector<LogEntry> logs_;
    bool was_connected_ = false;
    bool was_tunnel_up_ = false;
    bool inputs_enabled_ = true;
    int focus_box_ = -1;
    bool caret_visible_ = true;

    uint64_t last_sample_ms_ = 0;
    uint64_t last_tx_ = 0;
    uint64_t last_rx_ = 0;
    uint64_t tx_rate_ = 0;
    uint64_t rx_rate_ = 0;
    std::deque<uint64_t> tx_history_;
    std::deque<uint64_t> rx_history_;

    int narrow_scroll_ = 0;
    int sidebar_scroll_ = 0;
    int main_scroll_ = 0;
    int narrow_content_h_ = 0;
    int sidebar_content_h_ = 0;
    int main_content_h_ = 0;

    POINT mouse_{-1, -1};
    std::vector<HitRegion> hits_;
    RECT cur_clip_{0, 0, 0, 0};

    // ---- 初始化 / 配置 ----
    void setup_boxes();
    void add_log(const std::wstring &text, Tone tone);
    void set_notice(const std::wstring &text, Tone tone, bool sticky);
    void warn(const std::wstring &msg);
    bool validate();
    Config current_config() const;
    bool save_ui();
    std::wstring key_placeholder() const;

    // ---- 连接线程 ----
    void worker_main(const ClientConfig &cfg);
    void start_connection();
    void disconnect();
    void sync_state();
    void sample(const GuiStatus &s, uint64_t now);

    // ---- 交互 ----
    void add_hit(RECT r, HitType type, int idx = 0, const std::string &payload = "");
    int hit_at(POINT p) const;
    void on_click(POINT p, bool shift);
    void on_key(UINT vk, bool ctrl, bool shift);
    void on_char(wchar_t ch);
    void on_wheel(int delta);
    void add_char(TextBox &b, wchar_t ch);
    void edit_key(TextBox &b, UINT vk, bool ctrl, bool shift);
    std::wstring get_clipboard();
    void set_clipboard(const std::wstring &s);
    int box_index_at(HDC dc, const TextBox &b, int screen_x);

    // ---- 绘制 ----
    void paint(HDC dc);
    void paint_textbox(HDC dc, int idx, int x, int y, int w);
    void draw_header(HDC dc, const GuiStatus &s, bool narrow, bool busy, bool failed, int w);
    int draw_hero(HDC dc, const GuiStatus &s, bool narrow, bool busy, bool failed,
                  int x, int y, int w);
    int draw_metrics(HDC dc, const GuiStatus &s, bool narrow, int x, int y, int w);
    void draw_metric_card(HDC dc, int x, int y, int w, int h, const std::wstring &label,
                          const std::wstring &value, const std::wstring &foot,
                          COLORREF foot_col);
    int draw_traffic(HDC dc, const GuiStatus &s, bool narrow, int x, int y, int w);
    int draw_peers(HDC dc, const GuiStatus &s, bool narrow, int x, int y, int w);
    int draw_information(HDC dc, const GuiStatus &s, int x, int y, int w);
    int draw_log_card(HDC dc, int x, int y, int w);
    int draw_settings(HDC dc, const GuiStatus &s, int x, int y, int w, bool busy);
    void draw_button(HDC dc, int x, int y, int w, int h, const std::wstring &label,
                     int kind, bool hover);
    int draw_state_badge(HDC dc, int x, int y, const std::wstring &state, bool center_y);
    int state_badge_width(HDC dc, const std::wstring &state);
    void draw_route_badge(HDC dc, int x, int y, const std::wstring &route);
    int route_badge_width(HDC dc, const std::wstring &route);
    int draw_controls_width(HDC dc) const;
    bool hovered(const RECT &r) const { return PtInRect(&r, mouse_) != 0; }
};

std::wstring App::key_placeholder() const {
    return saved_config_.key.empty() ? L"可选" : L"已保存，留空保留";
}

void App::setup_boxes() {
    load_config_from_disk(saved_config_);
    boxes_.clear();
    boxes_.resize(5);
    const wchar_t *labels[5] = {L"Peer ID", L"虚拟 IP", L"服务器 IP", L"端口", L"共享密钥"};
    (void)labels;
    boxes_[BOX_ID].text = widen(saved_config_.id);
    boxes_[BOX_ID].placeholder = L"例如 office-pc";
    boxes_[BOX_VIP].text = widen(saved_config_.vip);
    boxes_[BOX_VIP].placeholder = L"10.0.0.1";
    boxes_[BOX_SERVER].text = widen(saved_config_.server);
    boxes_[BOX_SERVER].placeholder = L"";
    boxes_[BOX_PORT].text = widen(saved_config_.port);
    boxes_[BOX_PORT].placeholder = L"";
    boxes_[BOX_KEY].placeholder = key_placeholder();
    boxes_[BOX_KEY].masked = true;
    for (auto &b : boxes_) {
        b.cursor = b.anchor = b.text.size();
    }
}

bool App::init(HINSTANCE hinst, HWND hwnd) {
    hinst_ = hinst;
    hwnd_ = hwnd;
    setup_boxes();
    add_log(L"控制台已启动", Tone::Ok);
    SetTimer(hwnd_, 1, 500, nullptr);
    return true;
}

void App::add_log(const std::wstring &text, Tone tone) {
    logs_.insert(logs_.begin(), LogEntry{clock_now(), text, tone});
    while (logs_.size() > 60) logs_.pop_back();
}

void App::set_notice(const std::wstring &text, Tone tone, bool sticky) {
    notice_.text = text;
    notice_.tone = tone;
    notice_.at_ms = GetTickCount64();
    notice_.sticky = sticky;
    notice_.has = true;
}

void App::warn(const std::wstring &msg) {
    add_log(msg, Tone::Err);
    set_notice(msg, Tone::Err, false);
    if (hwnd_) InvalidateRect(hwnd_, nullptr, FALSE);
}

Config App::current_config() const {
    Config c;
    c.id = narrow(trim_w(boxes_[BOX_ID].text));
    c.vip = narrow(trim_w(boxes_[BOX_VIP].text));
    c.server = narrow(trim_w(boxes_[BOX_SERVER].text));
    c.port = narrow(trim_w(boxes_[BOX_PORT].text));
    if (clear_key_) {
        c.key.clear();
    } else {
        std::string typed = narrow(boxes_[BOX_KEY].text);
        c.key = typed.empty() ? saved_config_.key : typed;
    }
    return c;
}

bool App::validate() {
    std::string id = narrow(trim_w(boxes_[BOX_ID].text));
    std::string vip_s = narrow(trim_w(boxes_[BOX_VIP].text));
    std::string srv_s = narrow(trim_w(boxes_[BOX_SERVER].text));
    std::string port_s = narrow(trim_w(boxes_[BOX_PORT].text));

    bool id_bad = id.empty() || id.size() > 31;
    uint32_t dummy = 0;
    bool vip_bad = !parse_ipv4_strict(vip_s, dummy);
    bool srv_bad = !parse_ipv4_strict(srv_s, dummy);
    uint16_t dummy_port = 0;
    bool port_bad = !parse_port_strict(port_s, dummy_port);

    boxes_[BOX_ID].invalid = id_bad;
    boxes_[BOX_VIP].invalid = vip_bad;
    boxes_[BOX_SERVER].invalid = srv_bad;
    boxes_[BOX_PORT].invalid = port_bad;
    boxes_[BOX_KEY].invalid = false;

    bool ok = !(id_bad || vip_bad || srv_bad || port_bad);
    if (!ok) warn(L"请先修正标红的连接参数");
    return ok;
}

bool App::save_ui() {
    Config c = current_config();
    std::string err;
    if (!save_config_to_disk(c, err)) {
        warn(L"保存失败：" + widen(err));
        return false;
    }
    saved_config_ = c;
    boxes_[BOX_KEY].text.clear();
    boxes_[BOX_KEY].cursor = boxes_[BOX_KEY].anchor = 0;
    boxes_[BOX_KEY].scroll = 0;
    boxes_[BOX_KEY].placeholder = key_placeholder();
    clear_key_ = false;
    add_log(L"连接信息已保存到本机", Tone::Ok);
    set_notice(L"连接信息已保存", Tone::Ok, false);
    if (hwnd_) InvalidateRect(hwnd_, nullptr, FALSE);
    return true;
}

// ---------------------------------------------------------------------------
// 连接线程与状态同步
// ---------------------------------------------------------------------------

void App::worker_main(const ClientConfig &cfg) {
    ClientSnapshot last;
    uint64_t started = GetTickCount64();
    Client client(cfg);
    std::string err;
    int rc = client.run(&run_flag_, [&](const ClientSnapshot &snap) {
        last = snap;
        GuiStatus g = to_gui_status(snap);
        if (!snap.logged_in) {
            g.phase = "正在连接";
        } else if (snap.any_connected) {
            g.phase = "隧道已建立";
        } else {
            g.phase = "已连接（正在打洞）";
        }
        {
            std::lock_guard<std::mutex> lk(mu_);
            status_ = std::move(g);
        }
    }, &err);

    std::string phase;
    if (rc != 0 || !err.empty()) {
        phase = "启动失败：" + (err.empty() ? std::string("未知错误") : err);
    } else if (!last.logged_in && GetTickCount64() - started <= 8000) {
        phase = "服务器无响应或连接失败";
    } else {
        phase = "已停止";
    }
    {
        std::lock_guard<std::mutex> lk(mu_);
        status_ = GuiStatus{};
        status_.phase = phase;
    }
    worker_done_.store(true);
}

void App::start_connection() {
    if (has_worker_ && !worker_done_.load()) return;
    if (!validate()) return;
    Config c = current_config();
    uint32_t vip = 0, srv_ip = 0;
    uint16_t port = 0;
    if (!parse_ipv4_strict(c.vip, vip)) {
        warn(L"虚拟 IP 无效");
        return;
    }
    if (!parse_ipv4_strict(c.server, srv_ip)) {
        warn(L"服务器 IPv4 地址无效");
        return;
    }
    if (!parse_port_strict(c.port, port)) {
        warn(L"服务器端口无效");
        return;
    }
    if (!save_ui()) return;
    c = current_config();
    if (has_worker_) {
        if (worker_.joinable()) worker_.join();
        has_worker_ = false;
    }

    last_sample_ms_ = 0;
    last_tx_ = 0;
    last_rx_ = 0;
    tx_rate_ = rx_rate_ = 0;
    tx_history_.clear();
    rx_history_.clear();
    settings_collapsed_ = true;
    was_connected_ = false;
    was_tunnel_up_ = false;
    add_log(L"发起连接到 " + widen(c.server + ":" + c.port), Tone::Warn);
    set_notice(L"正在连接，请稍候…", Tone::Info, true);

    {
        std::lock_guard<std::mutex> lk(mu_);
        status_ = GuiStatus{};
        status_.phase = "正在初始化";
    }
    run_flag_.store(true);
    worker_done_.store(false);
    ClientConfig cfg;
    cfg.id = c.id;
    cfg.vip = vip;
    cfg.server = SocketAddr{srv_ip, port};
    cfg.secret.assign(c.key.begin(), c.key.end());
    cfg.debug = false;
    worker_ = std::thread([this, cfg]() { worker_main(cfg); });
    has_worker_ = true;
    sync_state();
    if (hwnd_) InvalidateRect(hwnd_, nullptr, FALSE);
}

void App::disconnect() {
    if (has_worker_ && !worker_done_.load()) {
        run_flag_.store(false);
        settings_collapsed_ = false;
        add_log(L"正在断开连接…", Tone::Warn);
        set_notice(L"正在断开连接…", Tone::Warn, true);
        if (hwnd_) InvalidateRect(hwnd_, nullptr, FALSE);
    }
}

void App::sync_state() {
    GuiStatus s;
    {
        std::lock_guard<std::mutex> lk(mu_);
        s = status_;
    }

    if (s.connected && !was_connected_) {
        was_connected_ = true;
        settings_collapsed_ = true;
        set_notice(L"已连接信令服务器", Tone::Info, false);
        add_log(L"登录成功，等待对端打洞…", Tone::Ok);
    } else if (!s.connected && was_connected_) {
        was_connected_ = false;
        add_log(L"信令连接已断开", Tone::Warn);
    }
    if (s.tunnel_up && !was_tunnel_up_) {
        was_tunnel_up_ = true;
        set_notice(L"隧道已建立", Tone::Ok, false);
        add_log(L"隧道已建立，可以开始传输数据", Tone::Ok);
    } else if (!s.tunnel_up && was_tunnel_up_) {
        was_tunnel_up_ = false;
        add_log(L"隧道已断开，正在重新打洞…", Tone::Warn);
    }

    if (has_worker_ && worker_done_.load()) {
        if (worker_.joinable()) worker_.join();
        has_worker_ = false;
        was_connected_ = false;
        was_tunnel_up_ = false;
        settings_collapsed_ = false;
        GuiStatus ended;
        {
            std::lock_guard<std::mutex> lk(mu_);
            ended = status_;
        }
        std::string phase = ended.phase.empty() ? "已停止" : ended.phase;
        Tone tone = is_error_phase(phase) ? Tone::Err : Tone::Warn;
        add_log(L"连接已结束：" + widen(phase), tone);
        set_notice(widen(phase), tone, false);
        s = ended;
    }

    if (notice_.has && !notice_.sticky &&
        GetTickCount64() - notice_.at_ms >= 4000) {
        notice_.has = false;
    }

    bool running = has_worker_ && !worker_done_.load();
    bool can_edit = !running && !s.connected;
    if (can_edit != inputs_enabled_) {
        inputs_enabled_ = can_edit;
        for (auto &b : boxes_) b.enabled = can_edit;
        if (!can_edit) focus_box_ = -1;
    }
}

void App::sample(const GuiStatus &s, uint64_t now) {
    if (last_sample_ms_ != 0 && now - last_sample_ms_ < 900) return;
    uint64_t tx = 0, rx = 0;
    if (last_sample_ms_ != 0) {
        double secs = (double)(now - last_sample_ms_) / 1000.0;
        if (secs < 0.1) secs = 0.1;
        uint64_t dtx = s.tx_bytes >= last_tx_ ? s.tx_bytes - last_tx_ : 0;
        uint64_t drx = s.rx_bytes >= last_rx_ ? s.rx_bytes - last_rx_ : 0;
        tx = (uint64_t)(dtx / secs);
        rx = (uint64_t)(drx / secs);
    }
    last_sample_ms_ = now;
    last_tx_ = s.tx_bytes;
    last_rx_ = s.rx_bytes;
    tx_rate_ = tx;
    rx_rate_ = rx;
    tx_history_.push_back(tx);
    rx_history_.push_back(rx);
    if (tx_history_.size() > 60) {
        tx_history_.pop_front();
        rx_history_.pop_front();
    }
}

// ---------------------------------------------------------------------------
// 输入与事件
// ---------------------------------------------------------------------------

void App::add_hit(RECT r, HitType type, int idx, const std::string &payload) {
    RECT out{};
    if (!IntersectRect(&out, &r, &cur_clip_)) return;
    if (out.right <= out.left || out.bottom <= out.top) return;
    hits_.push_back(HitRegion{out, type, idx, payload});
}

int App::hit_at(POINT p) const {
    for (int i = (int)hits_.size() - 1; i >= 0; --i) {
        if (PtInRect(&hits_[i].r, p)) return i;
    }
    return -1;
}

std::wstring App::get_clipboard() {
    std::wstring out;
    if (!OpenClipboard(hwnd_)) return out;
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    if (h) {
        const wchar_t *p = (const wchar_t *)GlobalLock(h);
        if (p) {
            out = p;
            GlobalUnlock(h);
        }
    }
    CloseClipboard();
    return out;
}

void App::set_clipboard(const std::wstring &s) {
    if (!OpenClipboard(hwnd_)) return;
    EmptyClipboard();
    size_t bytes = (s.size() + 1) * sizeof(wchar_t);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (mem) {
        void *p = GlobalLock(mem);
        if (p) {
            memcpy(p, s.c_str(), bytes);
            GlobalUnlock(mem);
            SetClipboardData(CF_UNICODETEXT, mem);
        } else {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
}

void App::add_char(TextBox &b, wchar_t ch) {
    b.replace_selection(std::wstring(1, ch));
    caret_visible_ = true;
}

void App::edit_key(TextBox &b, UINT vk, bool ctrl, bool shift) {
    if (!b.enabled) return;
    b.clamp();
    bool changed = false;
    if (ctrl) {
        if (vk == 'A') {
            b.anchor = 0;
            b.cursor = b.text.size();
            changed = true;
        } else if (vk == 'C') {
            if (b.has_selection()) {
                size_t a, c;
                b.selection(a, c);
                set_clipboard(b.text.substr(a, c - a));
            }
        } else if (vk == 'X') {
            if (b.has_selection()) {
                size_t a, c;
                b.selection(a, c);
                set_clipboard(b.text.substr(a, c - a));
                b.replace_selection(L"");
                changed = true;
            }
        } else if (vk == 'V') {
            std::wstring s = get_clipboard();
            for (auto &ch : s) {
                if (ch == L'\r' || ch == L'\n') ch = L' ';
            }
            b.replace_selection(s);
            changed = true;
        }
        if (changed) caret_visible_ = true;
        return;
    }
    switch (vk) {
        case VK_LEFT:
            if (!shift && b.has_selection()) {
                size_t a, c;
                b.selection(a, c);
                b.cursor = b.anchor = a;
            } else {
                if (b.cursor > 0) b.cursor--;
                if (!shift) b.anchor = b.cursor;
            }
            changed = true;
            break;
        case VK_RIGHT:
            if (!shift && b.has_selection()) {
                size_t a, c;
                b.selection(a, c);
                b.cursor = b.anchor = c;
            } else {
                if (b.cursor < b.text.size()) b.cursor++;
                if (!shift) b.anchor = b.cursor;
            }
            changed = true;
            break;
        case VK_HOME:
            b.cursor = 0;
            if (!shift) b.anchor = 0;
            changed = true;
            break;
        case VK_END:
            b.cursor = b.text.size();
            if (!shift) b.anchor = b.cursor;
            changed = true;
            break;
        case VK_BACK:
            if (b.has_selection()) {
                b.replace_selection(L"");
            } else if (b.cursor > 0) {
                b.text.erase(b.cursor - 1, 1);
                b.cursor--;
                b.anchor = b.cursor;
                b.invalid = false;
            }
            changed = true;
            break;
        case VK_DELETE:
            if (b.has_selection()) {
                b.replace_selection(L"");
            } else if (b.cursor < b.text.size()) {
                b.text.erase(b.cursor, 1);
                b.invalid = false;
            }
            changed = true;
            break;
        default:
            break;
    }
    if (changed) {
        caret_visible_ = true;
        if (hwnd_) InvalidateRect(hwnd_, nullptr, FALSE);
    }
}

void App::on_key(UINT vk, bool ctrl, bool shift) {
    if (vk == VK_TAB) {
        int n = (int)boxes_.size();
        int cur = focus_box_ >= 0 ? focus_box_ : (shift ? 0 : -1);
        for (int step = 1; step <= n; ++step) {
            int idx = shift ? (cur - step + n * 2) % n : (cur + step + n) % n;
            if (boxes_[idx].enabled) {
                focus_box_ = idx;
                caret_visible_ = true;
                InvalidateRect(hwnd_, nullptr, FALSE);
                return;
            }
        }
        return;
    }
    if (focus_box_ < 0 || focus_box_ >= (int)boxes_.size()) return;
    if (!boxes_[focus_box_].enabled) return;
    if (vk == VK_ESCAPE) {
        focus_box_ = -1;
        InvalidateRect(hwnd_, nullptr, FALSE);
        return;
    }
    edit_key(boxes_[focus_box_], vk, ctrl, shift);
}

void App::on_char(wchar_t ch) {
    if (focus_box_ < 0 || focus_box_ >= (int)boxes_.size()) return;
    TextBox &b = boxes_[focus_box_];
    if (!b.enabled) return;
    if (ch < 32 || ch == 127) return;
    add_char(b, ch);
    InvalidateRect(hwnd_, nullptr, FALSE);
}

int App::box_index_at(HDC dc, const TextBox &b, int screen_x) {
    std::wstring disp = b.display_text();
    if (disp.empty()) return 0;
    HFONT f = get_font(13, false, false);
    int len = (int)disp.size();
    std::vector<int> dx;
    prefix_widths(dc, disp, f, dx);
    int pad = sc(8);
    int tx = screen_x - (b.rect.left + pad) + b.scroll;
    int best = 0;
    int bestd = std::abs(tx);
    for (int i = 1; i <= len; ++i) {
        int d = std::abs(tx - dx[i]);
        if (d < bestd) {
            bestd = d;
            best = i;
        }
    }
    return best;
}

void App::on_click(POINT p, bool shift) {
    int idx = hit_at(p);
    if (idx < 0) {
        focus_box_ = -1;
        InvalidateRect(hwnd_, nullptr, FALSE);
        return;
    }
    const HitRegion hit = hits_[idx];
    if (hit.type != HitType::Input) focus_box_ = -1;
    switch (hit.type) {
        case HitType::Input: {
            int bi = hit.idx;
            if (bi < 0 || bi >= (int)boxes_.size()) break;
            focus_box_ = bi;
            caret_visible_ = true;
            HDC dc = GetDC(hwnd_);
            int ni = box_index_at(dc, boxes_[bi], p.x);
            ReleaseDC(hwnd_, dc);
            boxes_[bi].cursor = (size_t)ni;
            if (!shift) boxes_[bi].anchor = boxes_[bi].cursor;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        }
        case HitType::SettingsToggle:
            settings_collapsed_ = !settings_collapsed_;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitType::Save:
            if (validate()) save_ui();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitType::Connect:
            start_connection();
            break;
        case HitType::Disconnect:
            disconnect();
            break;
        case HitType::ClearKey: {
            bool active;
            {
                std::lock_guard<std::mutex> lk(mu_);
                active = (has_worker_ && !worker_done_.load()) || status_.connected;
            }
            if (!active) {
                clear_key_ = !clear_key_;
                InvalidateRect(hwnd_, nullptr, FALSE);
            }
            break;
        }
        case HitType::PeerRow:
            selected_has_ = true;
            selected_peer_id_ = hit.payload;
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
        case HitType::PeerClose:
            selected_has_ = false;
            selected_peer_id_.clear();
            InvalidateRect(hwnd_, nullptr, FALSE);
            break;
    }
}

void App::on_wheel(int delta) {
    int step = -(delta / WHEEL_DELTA) * sc(60);
    if (step == 0) step = delta > 0 ? -sc(60) : sc(60);
    RECT cr{};
    GetClientRect(hwnd_, &cr);
    int W = cr.right, H = cr.bottom;
    int header_h = sc(52);
    if (W < sc(900)) {
        int maxs = std::max(0, narrow_content_h_ - (H - header_h));
        narrow_scroll_ = std::max(0, std::min(maxs, narrow_scroll_ + step));
    } else if (mouse_.x < sc(348)) {
        int maxs = std::max(0, sidebar_content_h_ - (H - header_h));
        sidebar_scroll_ = std::max(0, std::min(maxs, sidebar_scroll_ + step));
    } else {
        int maxs = std::max(0, main_content_h_ - (H - header_h));
        main_scroll_ = std::max(0, std::min(maxs, main_scroll_ + step));
    }
    InvalidateRect(hwnd_, nullptr, FALSE);
}

// ---------------------------------------------------------------------------
// 界面绘制
// ---------------------------------------------------------------------------

void App::paint(HDC real_dc) {
    sync_state();
    GuiStatus s;
    bool running = has_worker_ && !worker_done_.load();
    {
        std::lock_guard<std::mutex> lk(mu_);
        s = status_;
    }
    uint64_t now = GetTickCount64();
    sample(s, now);

    RECT cr{};
    GetClientRect(hwnd_, &cr);
    int W = cr.right, H = cr.bottom;
    if (W <= 0 || H <= 0) return;

    HDC mem = CreateCompatibleDC(real_dc);
    HBITMAP bmp = CreateCompatibleBitmap(real_dc, W, H);
    HGDIOBJ old_bmp = SelectObject(mem, bmp);
    HBRUSH bg = CreateSolidBrush(COL_BG);
    FillRect(mem, &cr, bg);
    DeleteObject(bg);

    hits_.clear();
    cur_clip_ = RECT{0, 0, 0, 0};

    bool narrow = W < sc(900);
    bool busy = running;
    bool failed = is_error_phase(s.phase);
    int header_h = sc(52);

    draw_header(mem, s, narrow, busy, failed, W);

    if (narrow) {
        int max_old = std::max(0, narrow_content_h_ - (H - header_h));
        narrow_scroll_ = std::max(0, std::min(max_old, narrow_scroll_));
        RECT clip{0, header_h, W, H};
        int saved = SaveDC(mem);
        IntersectClipRect(mem, clip.left, clip.top, clip.right, clip.bottom);
        cur_clip_ = clip;
        int x = sc(10), w = W - sc(20);
        int y = header_h + sc(10) - narrow_scroll_;
        y += draw_settings(mem, s, x, y, w, busy) + sc(12);
        y += draw_hero(mem, s, true, busy, failed, x, y, w) + sc(12);
        y += draw_metrics(mem, s, true, x, y, w) + sc(12);
        y += draw_traffic(mem, s, true, x, y, w) + sc(12);
        y += draw_peers(mem, s, true, x, y, w) + sc(12);
        y += draw_information(mem, s, x, y, w) + sc(12);
        y += draw_log_card(mem, x, y, w);
        narrow_content_h_ = y + narrow_scroll_ - header_h;
        RestoreDC(mem, saved);
        int max_new = std::max(0, narrow_content_h_ - (H - header_h));
        if (narrow_scroll_ > max_new) narrow_scroll_ = max_new;
    } else {
        int side_w = sc(348);
        int body_h = H - header_h;

        int max_side = std::max(0, sidebar_content_h_ - body_h);
        sidebar_scroll_ = std::max(0, std::min(max_side, sidebar_scroll_));
        RECT side_clip{0, header_h, side_w, H};
        int saved = SaveDC(mem);
        IntersectClipRect(mem, side_clip.left, side_clip.top, side_clip.right, side_clip.bottom);
        cur_clip_ = side_clip;
        int sx = sc(16), sw = side_w - sc(32);
        int sy = header_h + sc(16) - sidebar_scroll_;
        sy += draw_settings(mem, s, sx, sy, sw, busy) + sc(12);
        sy += draw_information(mem, s, sx, sy, sw) + sc(12);
        sy += draw_log_card(mem, sx, sy, sw);
        sidebar_content_h_ = sy + sidebar_scroll_ - header_h;
        RestoreDC(mem, saved);
        int max_side_new = std::max(0, sidebar_content_h_ - body_h);
        if (sidebar_scroll_ > max_side_new) sidebar_scroll_ = max_side_new;

        int max_main = std::max(0, main_content_h_ - body_h);
        main_scroll_ = std::max(0, std::min(max_main, main_scroll_));
        RECT main_clip{side_w, header_h, W, H};
        saved = SaveDC(mem);
        IntersectClipRect(mem, main_clip.left, main_clip.top, main_clip.right, main_clip.bottom);
        cur_clip_ = main_clip;
        int mx = side_w + sc(18), mw = W - side_w - sc(36);
        int my = header_h + sc(18) - main_scroll_;
        my += draw_hero(mem, s, false, busy, failed, mx, my, mw) + sc(12);
        my += draw_metrics(mem, s, false, mx, my, mw) + sc(12);
        my += draw_traffic(mem, s, false, mx, my, mw) + sc(12);
        my += draw_peers(mem, s, false, mx, my, mw);
        main_content_h_ = my + main_scroll_ - header_h;
        RestoreDC(mem, saved);
        int max_main_new = std::max(0, main_content_h_ - body_h);
        if (main_scroll_ > max_main_new) main_scroll_ = max_main_new;
    }

    cur_clip_ = RECT{0, 0, 0, 0};
    BitBlt(real_dc, 0, 0, W, H, mem, 0, 0, SRCCOPY);
    SelectObject(mem, old_bmp);
    DeleteObject(bmp);
    DeleteDC(mem);
}

void App::paint_textbox(HDC dc, int idx, int x, int y, int w) {
    TextBox &b = boxes_[idx];
    int h = sc(30);
    b.rect = RECT{x, y, x + w, y + h};
    b.clamp();
    bool focused = (focus_box_ == idx);
    COLORREF border = b.invalid ? COL_RED : (focused ? COL_ACCENT : COL_BORDER);
    COLORREF fill = COL_CARD2;
    if (!b.enabled) fill = mixc(COL_CARD2, COL_CARD, 0.55);
    fill_round(dc, x, y, w, h, sc(9), fill, true, border, 1);

    RECT out{};
    IntersectRect(&out, &b.rect, &cur_clip_);
    b.clip = out;
    if (b.enabled) add_hit(b.rect, HitType::Input, idx);

    int pad = sc(8);
    int inner_x = x + pad;
    int inner_w = w - pad * 2;
    std::wstring disp = b.display_text();
    HFONT f = get_font(13, false, false);
    int len = (int)disp.size();
    std::vector<int> dx;
    prefix_widths(dc, disp, f, dx);
    int total = dx.back();

    if (focused && b.enabled) {
        int cx = dx[b.cursor <= (size_t)len ? b.cursor : (size_t)len];
        if (cx - b.scroll < 0) b.scroll = cx;
        else if (cx - b.scroll > inner_w) b.scroll = cx - inner_w;
    }
    int max_scroll = std::max(0, total - inner_w);
    if (b.scroll > max_scroll) b.scroll = max_scroll;
    if (b.scroll < 0) b.scroll = 0;

    RECT text_clip{inner_x, y + 1, inner_x + inner_w, y + h - 1};
    int saved = SaveDC(dc);
    IntersectClipRect(dc, text_clip.left, text_clip.top, text_clip.right, text_clip.bottom);
    HGDIOBJ old_f = SelectObject(dc, f);
    SetBkMode(dc, TRANSPARENT);

    if (b.text.empty()) {
        SetTextColor(dc, b.enabled ? COL_FAINT : mixc(COL_FAINT, COL_CARD2, 0.5));
        RECT tr{inner_x, y, inner_x + inner_w, y + h};
        DrawTextW(dc, b.placeholder.c_str(), (int)b.placeholder.size(), &tr,
                  DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS);
    } else {
        if (b.has_selection()) {
            size_t a, c;
            b.selection(a, c);
            int sx1 = inner_x - b.scroll + dx[(int)a];
            int sx2 = inner_x - b.scroll + dx[(int)c];
            RECT sr{sx1, y + sc(4), sx2, y + h - sc(4)};
            HBRUSH sb = CreateSolidBrush(mixc(COL_ACCENT, COL_CARD2, 0.22));
            FillRect(dc, &sr, sb);
            DeleteObject(sb);
        }
        SetTextColor(dc, b.enabled ? COL_TEXT : mixc(COL_TEXT, COL_CARD2, 0.55));
        RECT tr{inner_x - b.scroll, y, inner_x - b.scroll + total + sc(8), y + h};
        DrawTextW(dc, disp.c_str(), len, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }
    if (focused && b.enabled && caret_visible_ && !b.has_selection()) {
        int cx = inner_x - b.scroll + dx[b.cursor <= (size_t)len ? b.cursor : (size_t)len];
        fill_rect(dc, cx, y + sc(6), std::max(1, sc(1)), h - sc(12), COL_ACCENT);
    }
    SelectObject(dc, old_f);
    RestoreDC(dc, saved);
    (void)text_clip;
}

void App::draw_header(HDC dc, const GuiStatus &s, bool narrow, bool busy, bool failed, int w) {
    int h = sc(52);
    fill_rect(dc, 0, 0, w, h, COL_CARD);
    fill_rect(dc, 0, h - 1, w, 1, COL_BORDER_SOFT);

    int bx = sc(16), by = (h - sc(28)) / 2;
    fill_round(dc, bx, by, sc(28), sc(28), sc(9), COL_ACCENT);
    draw_text(dc, L"N", bx, by, sc(28), sc(28), get_font(14, true), C(0xffffff), DT_CENTER);

    int nx = bx + sc(28) + sc(12);
    draw_text(dc, L"NATTC", nx, 0, sc(100), h, get_font(15, true), COL_TEXT, DT_LEFT);
    if (!narrow) {
        int nw = text_w(dc, L"NATTC", get_font(15, true));
        draw_text(dc, L"P2P 控制台", nx + nw + sc(12), 0, sc(120), h,
                  get_font(11, false), COL_FAINT, DT_LEFT);
    }

    std::wstring label;
    COLORREF fg = COL_MUTED, bg = COL_CARD, border = COL_BORDER;
    if (s.tunnel_up) {
        label = L"已连接";
        fg = COL_ACCENT;
        bg = mixc(COL_ACCENT, COL_CARD, 0.07);
        border = mixc(COL_ACCENT, COL_CARD, 0.35);
    } else if (s.connected) {
        label = L"打洞中…";
        fg = COL_AMBER;
        bg = mixc(COL_AMBER, COL_CARD, 0.07);
        border = mixc(COL_AMBER, COL_CARD, 0.35);
    } else if (busy) {
        label = L"正在连接…";
        fg = COL_AMBER;
        bg = mixc(COL_AMBER, COL_CARD, 0.07);
        border = mixc(COL_AMBER, COL_CARD, 0.35);
    } else if (failed) {
        label = L"连接失败";
        fg = COL_RED;
        bg = mixc(COL_RED, COL_CARD, 0.08);
        border = mixc(COL_RED, COL_CARD, 0.30);
    } else {
        label = L"未连接";
    }
    HFONT lf = get_font(12, false);
    int tw = text_w(dc, label, lf);
    int ph = sc(26);
    int pw = sc(10) + sc(7) + sc(6) + tw + sc(10);
    int px = w - sc(16) - pw;
    int py = (h - ph) / 2;
    fill_round(dc, px, py, pw, ph, ph / 2, bg, true, border, 1);
    fill_circle(dc, px + sc(10) + sc(3), py + ph / 2, sc(3), fg);
    draw_text(dc, label, px + sc(10) + sc(7) + sc(6), py, tw + sc(4), ph, lf, fg, DT_LEFT);
}

int App::draw_hero(HDC dc, const GuiStatus &s, bool narrow, bool busy, bool failed,
                   int x, int y, int w) {
    int h = sc(70);
    fill_round(dc, x, y, w, h, sc(14), C(0xfaf8ff), true, COL_BORDER_SOFT, 1);

    std::wstring title, sub;
    if (s.tunnel_up) {
        title = L"隧道已建立";
        sub = L"数据通道已建立，正在转发流量。";
    } else if (s.connected && s.peers.empty()) {
        title = L"已连接信令服务器";
        sub = L"等待对端上线后自动打洞。";
    } else if (s.connected) {
        title = L"正在打洞…";
        sub = L"信令已就绪，正在建立对端数据通道。";
    } else if (busy) {
        title = L"正在连接…";
        sub = L"正在向 " + widen(s.server) + L" 发起信令连接…";
    } else if (failed) {
        title = L"连接失败";
        sub = widen(s.phase);
    } else {
        title = L"尚未连接";
        sub = L"填写连接信息，然后点击「连接」。";
    }

    int ix = x + sc(14), iy = y + sc(14);
    bool active = s.tunnel_up;
    fill_round(dc, ix, iy, sc(42), sc(42), sc(12),
               active ? mixc(COL_ACCENT, COL_CARD, 0.10) : mixc(COL_FAINT, COL_CARD, 0.10),
               true, active ? mixc(COL_ACCENT, COL_CARD, 0.25) : COL_BORDER, 1);
    draw_text(dc, busy ? L"◌" : L"↕", ix, iy, sc(42), sc(42), get_font(18, false),
              active ? COL_ACCENT : COL_MUTED, DT_CENTER);

    int tx = ix + sc(42) + sc(12);
    int right_extra = 0;
    bool show_meta = !narrow && w >= sc(420);
    if (show_meta) right_extra = sc(166);
    int tw = std::max(0, x + w - sc(14) - tx - right_extra);
    draw_text(dc, title, tx, y + sc(15), tw, sc(22), get_font(15, true), COL_TEXT, DT_LEFT);
    draw_text(dc, sub, tx, y + sc(37), tw, sc(18), get_font(11, false), COL_MUTED, DT_LEFT);

    if (show_meta) {
        bool enc = false;
        for (const auto &p : s.peers) if (p.encrypted) enc = true;
        int rx = x + w - sc(14);
        int block_w = sc(70);
        int gap = sc(16);
        int x2 = rx - block_w;
        int x1 = x2 - gap - block_w;
        draw_text(dc, L"已连接 Peer", x1, y + sc(17), block_w, sc(14),
                  get_font(10, false), COL_FAINT, DT_CENTER);
        draw_text(dc, std::to_wstring(s.peers.size()), x1, y + sc(33), block_w, sc(18),
                  get_font(12, false, true), COL_TEXT, DT_CENTER);
        draw_text(dc, L"加密", x2, y + sc(17), block_w, sc(14),
                  get_font(10, false), COL_FAINT, DT_CENTER);
        draw_text(dc, enc ? L"已启用" : L"未启用", x2, y + sc(33), block_w, sc(18),
                  get_font(12, false, true), COL_TEXT, DT_CENTER);
    }
    return h;
}

void App::draw_metric_card(HDC dc, int x, int y, int w, int h, const std::wstring &label,
                           const std::wstring &value, const std::wstring &foot,
                           COLORREF foot_col) {
    fill_round(dc, x, y, w, h, sc(12), COL_CARD, true, COL_BORDER_SOFT, 1);
    int pad = sc(12);
    draw_text(dc, label, x + pad, y + sc(10), w - pad * 2, sc(15),
              get_font(10, false), COL_MUTED, DT_LEFT);
    draw_text(dc, value, x + pad, y + sc(27), w - pad * 2, sc(27),
              get_font(19, true, true), COL_TEXT, DT_LEFT);
    draw_text(dc, foot, x + pad, y + sc(56), w - pad * 2, sc(15),
              get_font(10, false), foot_col, DT_LEFT);
}

int App::draw_metrics(HDC dc, const GuiStatus &s, bool narrow, int x, int y, int w) {
    int card_h = sc(84);
    int gap = sc(8);
    std::wstring punch = s.punch_attempts == 0
                             ? L"—"
                             : (std::to_wstring(s.punch_successes * 100 / s.punch_attempts) + L"%");
    struct M { std::wstring label, value, foot; COLORREF col; };
    M m[4] = {
        {L"上传速度", fmt_size(tx_rate_) + L"/s", L"↑ " + fmt_size(s.tx_bytes) + L" 累计", COL_ACCENT},
        {L"下载速度", fmt_size(rx_rate_) + L"/s", L"↓ " + fmt_size(s.rx_bytes) + L" 累计", COL_MAGENTA},
        {L"数据包", std::to_wstring(s.tx_packets) + L" / " + std::to_wstring(s.rx_packets),
         L"发送 / 接收", COL_FAINT},
        {L"打洞成功率", punch,
         std::to_wstring(s.punch_successes) + L" / " + std::to_wstring(s.punch_attempts) +
             L" 成功 / 尝试",
         COL_FAINT},
    };
    if (narrow) {
        int cw = (w - gap) / 2;
        draw_metric_card(dc, x, y, cw, card_h, m[0].label, m[0].value, m[0].foot, m[0].col);
        draw_metric_card(dc, x + cw + gap, y, cw, card_h, m[1].label, m[1].value, m[1].foot, m[1].col);
        draw_metric_card(dc, x, y + card_h + gap, cw, card_h, m[2].label, m[2].value, m[2].foot, m[2].col);
        draw_metric_card(dc, x + cw + gap, y + card_h + gap, cw, card_h, m[3].label, m[3].value, m[3].foot, m[3].col);
        return card_h * 2 + gap;
    } else {
        int cw = (w - gap * 3) / 4;
        for (int i = 0; i < 4; ++i)
            draw_metric_card(dc, x + i * (cw + gap), y, cw, card_h, m[i].label, m[i].value, m[i].foot, m[i].col);
        return card_h;
    }
}

int App::draw_traffic(HDC dc, const GuiStatus &s, bool narrow, int x, int y, int w) {
    (void)s;
    int pad = sc(14);
    int chart_h = narrow ? sc(120) : sc(150);
    int h = pad * 2 + sc(20) + sc(8) + chart_h;
    fill_round(dc, x, y, w, h, sc(14), COL_CARD, true, COL_BORDER_SOFT, 1);

    draw_text(dc, L"实时流量", x + pad, y + pad, sc(140), sc(20), get_font(14, true), COL_TEXT, DT_LEFT);
    int lx = x + w - pad;
    HFONT lf = get_font(10, false);
    int w2 = text_w(dc, L"下载", lf);
    lx -= w2;
    draw_text(dc, L"下载", lx, y + pad, w2 + 2, sc(20), lf, COL_MUTED, DT_LEFT);
    lx -= sc(8 + 8);
    fill_circle(dc, lx + sc(4), y + pad + sc(10), sc(4), COL_MAGENTA);
    lx -= sc(2);
    int w1 = text_w(dc, L"上传", lf);
    lx -= w1;
    draw_text(dc, L"上传", lx, y + pad, w1 + 2, sc(20), lf, COL_MUTED, DT_LEFT);
    lx -= sc(8 + 8);
    fill_circle(dc, lx + sc(4), y + pad + sc(10), sc(4), COL_ACCENT);

    int cx = x + pad, cy = y + pad + sc(20) + sc(8), cw = w - pad * 2, ch = chart_h;
    for (int i = 0; i <= 3; ++i) {
        int gy = cy + (int)std::lround(ch * i / 3.0);
        stroke_line(dc, cx, gy, cx + cw, gy, mixc(COL_ACCENT, COL_CARD, 0.08), 1);
    }
    uint64_t mx = 1024;
    for (auto v : tx_history_) mx = std::max(mx, v);
    for (auto v : rx_history_) mx = std::max(mx, v);
    auto draw_series = [&](const std::deque<uint64_t> &hist, COLORREF col) {
        if (hist.size() < 2) return;
        HPEN pen = CreatePen(PS_SOLID, std::max(1, sc(2)), col);
        HGDIOBJ op = SelectObject(dc, pen);
        int n = (int)hist.size();
        for (int i = 0; i < n; ++i) {
            int px = cx + (int)std::lround(i * (double)cw / 59.0);
            double ratio = (double)hist[i] / (double)mx;
            int py = cy + ch - sc(6) - (int)std::lround(ratio * std::max(1, ch - sc(16)));
            if (i == 0) MoveToEx(dc, px, py, nullptr);
            else LineTo(dc, px, py);
        }
        SelectObject(dc, op);
        DeleteObject(pen);
    };
    draw_series(rx_history_, COL_MAGENTA);
    draw_series(tx_history_, COL_ACCENT);
    return h;
}

int App::state_badge_width(HDC dc, const std::wstring &state) {
    HFONT f = get_font(10, false);
    return sc(8) + sc(7) + sc(4) + text_w(dc, state, f) + sc(8);
}

int App::draw_state_badge(HDC dc, int x, int y, const std::wstring &state, bool center_y) {
    HFONT f = get_font(10, false);
    int tw = text_w(dc, state, f);
    int bw = sc(8) + sc(7) + sc(4) + tw + sc(8);
    int bh = sc(18);
    if (center_y) y += (sc(28) - bh) / 2;
    bool ok = (state == L"ESTABLISHED");
    COLORREF fg = ok ? COL_GREEN : COL_MUTED;
    COLORREF bg = ok ? mixc(COL_GREEN, COL_CARD, 0.07) : COL_CARD2;
    COLORREF border = ok ? mixc(COL_GREEN, COL_CARD, 0.30) : COL_BORDER;
    fill_round(dc, x, y, bw, bh, bh / 2, bg, true, border, 1);
    fill_circle(dc, x + sc(8) + sc(3), y + bh / 2, sc(3), fg);
    draw_text(dc, state, x + sc(8) + sc(7) + sc(4), y, tw + sc(2), bh, f, fg, DT_LEFT);
    return bw;
}

int App::route_badge_width(HDC dc, const std::wstring &route) {
    return sc(8) + text_w(dc, route, get_font(10, false)) + sc(8);
}

void App::draw_route_badge(HDC dc, int x, int y, const std::wstring &route) {
    int bw = route_badge_width(dc, route);
    int bh = sc(18);
    COLORREF fg = COL_MUTED, bg = COL_CARD2, border = COL_BORDER;
    if (route == L"WAN") {
        fg = COL_AMBER;
        bg = mixc(COL_AMBER, COL_CARD, 0.07);
        border = mixc(COL_AMBER, COL_CARD, 0.25);
    } else if (route == L"LAN") {
        fg = COL_ACCENT;
        bg = mixc(COL_ACCENT, COL_CARD, 0.07);
        border = mixc(COL_ACCENT, COL_CARD, 0.25);
    }
    fill_round(dc, x, y, bw, bh, bh / 2, bg, true, border, 1);
    draw_text(dc, route, x, y, bw, bh, get_font(10, false), fg, DT_CENTER);
}

int App::draw_peers(HDC dc, const GuiStatus &s, bool narrow, int x, int y, int w) {
    int pad = sc(14);
    int inner_x = x + pad, inner_w = w - pad * 2;
    int header_h = sc(20), header_mb = sc(12);

    const GuiPeer *selected = nullptr;
    if (selected_has_) {
        for (const auto &p : s.peers) {
            if (p.id == selected_peer_id_) {
                selected = &p;
                break;
            }
        }
    }

    int content_h = 0;
    if (s.peers.empty()) {
        content_h = sc(100);
    } else if (narrow) {
        content_h = (int)s.peers.size() * sc(60) + ((int)s.peers.size() - 1) * sc(8);
    } else {
        content_h = sc(30) + (int)s.peers.size() * sc(32);
    }

    int detail_h = 0;
    int per_row = narrow ? 2 : 3;
    int item_h = sc(33), grid_gap = sc(12);
    int detail_rows = (8 + per_row - 1) / per_row;
    if (selected) {
        detail_h = sc(12) + 1 + sc(12) + sc(24) + sc(8) +
                   detail_rows * item_h + (detail_rows - 1) * grid_gap;
    }

    int total_h = pad * 2 + header_h + header_mb + content_h + detail_h;
    fill_round(dc, x, y, w, total_h, sc(14), COL_CARD, true, COL_BORDER_SOFT, 1);

    int cy = y + pad;
    draw_text(dc, L"Peer 列表", inner_x, cy, sc(160), header_h, get_font(14, true), COL_TEXT, DT_LEFT);
    draw_text(dc, std::to_wstring(s.peers.size()) + L" 个 Peer", inner_x + inner_w - sc(120),
              cy, sc(120), header_h, get_font(10, false), COL_FAINT, DT_RIGHT);
    cy += header_h + header_mb;

    if (s.peers.empty()) {
        draw_text(dc, L"○", inner_x, cy + sc(18), inner_w, sc(28),
                  get_font(22, false), COL_FAINT, DT_CENTER);
        draw_text(dc, L"暂无 Peer，连接后将在这里显示", inner_x, cy + sc(54), inner_w, sc(20),
                  get_font(12, false), COL_FAINT, DT_CENTER);
    } else if (narrow) {
        HFONT idf = get_font(12, true, true);
        HFONT metaf = get_font(10, false);
        int card_h = sc(60);
        for (size_t i = 0; i < s.peers.size(); ++i) {
            const GuiPeer &p = s.peers[i];
            std::wstring pid = widen(p.id);
            std::wstring st = widen(p.state);
            bool sel = selected == &p;
            int yi = cy + (int)i * (card_h + sc(8));
            RECT rr{inner_x, yi, inner_x + inner_w, yi + card_h};
            bool hov = hovered(rr);
            fill_round(dc, rr.left, rr.top, inner_w, card_h, sc(10),
                       sel ? COL_CARD3 : (hov ? COL_CARD3 : COL_CARD2),
                       true, sel ? COL_BORDER : COL_BORDER_SOFT, 1);
            draw_text(dc, pid, inner_x + sc(10), yi + sc(8), inner_w - sc(20) - sc(130),
                      sc(20), idf, COL_TEXT, DT_LEFT);
            int bw = state_badge_width(dc, st);
            draw_state_badge(dc, inner_x + inner_w - sc(10) - bw, yi + sc(8), st, false);

            std::wstring meta = widen(p.vip) + L"   路径 " + widen(p.route) +
                                (p.encrypted ? L"   加密" : L"   明文");
            draw_text(dc, meta, inner_x + sc(10), yi + sc(32), inner_w - sc(20), sc(17),
                      metaf, COL_MUTED, DT_LEFT);
            add_hit(rr, HitType::PeerRow, 0, p.id);
        }
    } else {
        int base_w[5] = {150, 105, 105, 65, 70};
        int base_total = 0;
        for (int v : base_w) base_total += v;
        double k = std::min(1.0, (double)inner_w / (double)sc(base_total));
        int cw[5];
        int colx[5];
        int acc = 0;
        for (int i = 0; i < 5; ++i) {
            cw[i] = (int)std::floor(sc(base_w[i]) * k);
            colx[i] = inner_x + acc;
            acc += cw[i];
        }
        HFONT hf = get_font(10, true);
        const wchar_t *heads[5] = {L"Peer ID", L"虚拟 IP", L"状态", L"路径", L"加密"};
        for (int i = 0; i < 5; ++i)
            draw_text(dc, heads[i], colx[i], cy, cw[i], sc(30), hf, COL_FAINT, DT_LEFT);
        fill_rect(dc, inner_x, cy + sc(30) - 1, inner_w, 1, COL_BORDER_SOFT);
        int row_top = cy + sc(30);
        for (size_t i = 0; i < s.peers.size(); ++i) {
            const GuiPeer &p = s.peers[i];
            int yi = row_top + (int)i * sc(32);
            RECT rr{inner_x, yi, inner_x + inner_w, yi + sc(32)};
            bool sel = selected == &p;
            if (sel) fill_rect(dc, rr.left, rr.top, inner_w, sc(32), COL_CARD3);
            else if (hovered(rr)) fill_rect(dc, rr.left, rr.top, inner_w, sc(32), COL_CARD2);
            fill_rect(dc, rr.left, rr.bottom - 1, inner_w, 1, COL_BORDER_SOFT);
            draw_text(dc, widen(p.id), colx[0], yi, cw[0] - sc(4), sc(32),
                      get_font(11, false, true), COL_TEXT, DT_LEFT);
            draw_text(dc, widen(p.vip), colx[1], yi, cw[1] - sc(4), sc(32),
                      get_font(11, false, true), COL_MUTED, DT_LEFT);
            draw_state_badge(dc, colx[2], yi + sc(7), widen(p.state), false);
            draw_route_badge(dc, colx[3], yi + sc(7), widen(p.route));
            draw_text(dc, p.encrypted ? L"已启用" : L"未启用", colx[4], yi, cw[4] - sc(2), sc(32),
                      get_font(11, false), p.encrypted ? COL_ACCENT : COL_FAINT, DT_LEFT);
            add_hit(rr, HitType::PeerRow, 0, p.id);
        }
    }

    if (selected) {
        int dy = cy + content_h;
        dy += sc(12);
        fill_rect(dc, inner_x, dy, inner_w, 1, COL_BORDER);
        dy += 1 + sc(12);

        std::wstring pid = widen(selected->id);
        std::wstring st = widen(selected->state);
        int close_sz = sc(24);
        int close_x = inner_x + inner_w - close_sz;
        RECT cr{close_x, dy, close_x + close_sz, dy + close_sz};
        draw_button(dc, cr.left, cr.top, close_sz, close_sz, L"×", 3, hovered(cr));
        add_hit(cr, HitType::PeerClose);

        int max_id_w = std::max(0, close_x - sc(8) - inner_x - sc(8));
        int idw = std::min(text_w(dc, pid, get_font(13, true, true)), max_id_w);
        draw_text(dc, pid, inner_x, dy, max_id_w, sc(24),
                  get_font(13, true, true), COL_TEXT, DT_LEFT);
        int bx = inner_x + idw + sc(8);
        int bw = state_badge_width(dc, st);
        if (bx + bw < close_x - sc(4)) draw_state_badge(dc, bx, dy + sc(3), st, false);

        dy += sc(24) + sc(8);
        std::vector<std::pair<std::wstring, std::wstring>> items;
        items.push_back({L"公网地址", widen(selected->public_addr)});
        items.push_back({L"局域网地址", selected->local_addr.empty() ? L"—" : widen(selected->local_addr)});
        items.push_back({L"数据路径", selected->active_addr.empty() ? L"—" : widen(selected->active_addr)});
        items.push_back({L"虚拟 IP", widen(selected->vip)});
        items.push_back({L"连接路径", widen(selected->route)});
        items.push_back({L"端到端加密", selected->encrypted ? L"已启用" : L"未启用"});
        items.push_back({L"打洞次数", std::to_wstring(selected->attempts)});
        items.push_back({L"上次接收",
                         selected->has_last_rx ? (std::to_wstring(selected->last_rx_age_s) + L" 秒前")
                                               : L"—"});
        int gap = sc(12);
        int iw = (inner_w - (per_row - 1) * gap) / per_row;
        for (size_t i = 0; i < items.size(); ++i) {
            int r = (int)i / per_row, c = (int)i % per_row;
            int ix = inner_x + c * (iw + gap);
            int iy = dy + r * (item_h + grid_gap);
            draw_text(dc, items[i].first, ix, iy, iw, sc(14), get_font(10, false), COL_FAINT, DT_LEFT);
            draw_text(dc, items[i].second, ix, iy + sc(16), iw, sc(17),
                      get_font(12, false, true), COL_TEXT, DT_LEFT);
        }
    }
    return total_h;
}

int App::draw_information(HDC dc, const GuiStatus &s, int x, int y, int w) {
    int pad = sc(14);
    int header_h = sc(20), mb = sc(12), row_h = sc(22);
    int rows = 8;
    int h = pad * 2 + header_h + mb + rows * row_h;
    fill_round(dc, x, y, w, h, sc(14), COL_CARD, true, COL_BORDER_SOFT, 1);
    int ix = x + pad, iw = w - pad * 2;
    int cy = y + pad;
    draw_text(dc, L"运行信息", ix, cy, sc(160), header_h, get_font(14, true), COL_TEXT, DT_LEFT);
    draw_text(dc, L"实时", ix + iw - sc(80), cy, sc(80), header_h,
              get_font(10, false), COL_FAINT, DT_RIGHT);
    cy += header_h + mb;

    std::vector<std::pair<std::wstring, std::wstring>> rows_data;
    rows_data.push_back({L"客户端", widen(s.id)});
    rows_data.push_back({L"虚拟 IP", widen(s.vip)});
    rows_data.push_back({L"信令服务器", widen(s.server)});
    rows_data.push_back({L"公网映射", s.observed.empty() ? L"" : widen(s.observed)});
    rows_data.push_back({L"运行时间", fmt_uptime(s.uptime)});
    rows_data.push_back({L"打洞成功",
                         std::to_wstring(s.punch_successes) + L" / " + std::to_wstring(s.punch_attempts)});
    rows_data.push_back({L"重连 / 超时",
                         std::to_wstring(s.resets) + L" / " + std::to_wstring(s.timeouts)});
    rows_data.push_back({L"队列丢包", std::to_wstring(s.drops)});
    for (auto &r : rows_data) {
        draw_text(dc, r.first, ix, cy, sc(100), row_h, get_font(11, false), COL_MUTED, DT_LEFT);
        std::wstring v = r.second.empty() ? L"—" : r.second;
        draw_text(dc, v, ix + sc(110), cy, iw - sc(110), row_h, get_font(11, false, true),
                  r.second.empty() ? COL_FAINT : COL_TEXT, DT_RIGHT);
        cy += row_h;
    }
    return h;
}

int App::draw_log_card(HDC dc, int x, int y, int w) {
    int pad = sc(14);
    int header_h = sc(20), mb = sc(12);
    size_t shown = std::min<size_t>(12, logs_.size());
    int content_h = logs_.empty() ? sc(18) : (int)shown * sc(19);
    int h = pad * 2 + header_h + mb + content_h;
    fill_round(dc, x, y, w, h, sc(14), COL_CARD, true, COL_BORDER_SOFT, 1);
    int ix = x + pad, iw = w - pad * 2;
    int cy = y + pad;
    draw_text(dc, L"事件日志", ix, cy, sc(160), header_h, get_font(14, true), COL_TEXT, DT_LEFT);
    draw_text(dc, std::to_wstring(logs_.size()) + L" 条", ix + iw - sc(80), cy, sc(80), header_h,
              get_font(10, false), COL_FAINT, DT_RIGHT);
    cy += header_h + mb;
    if (logs_.empty()) {
        draw_text(dc, L"连接后在这里显示事件，不再重复弹窗。", ix, cy, iw, sc(18),
                  get_font(11, false), COL_FAINT, DT_LEFT);
    } else {
        int time_w = sc(52);
        for (size_t i = 0; i < shown; ++i) {
            const auto &e = logs_[i];
            int ey = cy + (int)i * sc(19);
            draw_text(dc, e.time, ix, ey, time_w, sc(19), get_font(10, false, true),
                      COL_FAINT, DT_LEFT);
            draw_text(dc, e.text, ix + time_w + sc(4), ey, iw - time_w - sc(4), sc(19),
                      get_font(10, false, true), tone_color(e.tone), DT_LEFT);
        }
    }
    return h;
}

void App::draw_button(HDC dc, int x, int y, int w, int h, const std::wstring &label,
                      int kind, bool hover) {
    COLORREF fill = COL_CARD2, border = COL_BORDER, fg = COL_TEXT;
    bool border_on = true;
    HFONT f = get_font(12, false);
    if (kind == 0) { // primary
        fill = hover ? mixc(COL_ACCENT, COL_CARD, 0.90) : COL_ACCENT;
        border_on = false;
        fg = C(0xffffff);
        f = get_font(12, true);
    } else if (kind == 1) { // secondary
        fill = hover ? COL_CARD3 : COL_CARD2;
    } else if (kind == 2) { // danger
        fill = hover ? mixc(COL_RED, COL_CARD, 0.14) : mixc(COL_RED, COL_CARD, 0.08);
        border = mixc(COL_RED, COL_CARD, 0.30);
        fg = COL_RED;
    } else { // ghost
        fill = hover ? COL_CARD3 : COL_CARD2;
        fg = COL_MUTED;
    }
    fill_round(dc, x, y, w, h, sc(9), fill, border_on, border, 1);
    draw_text(dc, label, x, y, w, h, f, fg, DT_CENTER);
}

int App::draw_settings(HDC dc, const GuiStatus &s, int x, int y, int w, bool busy) {
    (void)s;
    bool active = busy || s.connected;
    int pad = sc(14);
    int header_h = sc(24);
    int field_base = sc(15 + 3 + 30 + 8);
    int hint_h = sc(3 + 15);
    const wchar_t *labels[5] = {L"Peer ID", L"虚拟 IP", L"服务器 IP", L"端口", L"共享密钥"};
    const wchar_t *hints[5] = {
        L"Peer ID 长度须为 1–31 字节",
        L"请输入有效的 IPv4 地址",
        L"请输入有效的服务器 IPv4 地址",
        L"端口须为 1–65535",
        L""
    };

    int h = pad * 2 + header_h;
    if (!settings_collapsed_) {
        h += sc(12);
        for (int i = 0; i < 5; ++i) {
            h += field_base;
            if (boxes_[i].invalid && hints[i][0]) h += hint_h;
        }
        h += sc(4 + 20);
        h += sc(12 + 33);
        if (notice_.has) h += sc(8 + 30);
        h += sc(8 + 15);
    }

    fill_round(dc, x, y, w, h, sc(14), COL_CARD, true, COL_BORDER_SOFT, 1);
    int ix = x + pad, iw = w - pad * 2;
    int toggle_sz = sc(24);
    int tx = ix + iw - toggle_sz;
    RECT tr{tx, y + pad, tx + toggle_sz, y + pad + toggle_sz};
    draw_button(dc, tr.left, tr.top, toggle_sz, toggle_sz,
                settings_collapsed_ ? L"▾" : L"▴", 3, hovered(tr));
    add_hit(tr, HitType::SettingsToggle);

    draw_text(dc, L"连接设置", ix, y + pad, sc(100), header_h,
              get_font(14, true), COL_TEXT, DT_LEFT);
    if (settings_collapsed_) {
        std::wstring summary = boxes_[BOX_ID].text + L" · " + boxes_[BOX_VIP].text + L" · " +
                               boxes_[BOX_SERVER].text + L":" + boxes_[BOX_PORT].text;
        int title_w = text_w(dc, L"连接设置", get_font(14, true));
        int sx = ix + title_w + sc(8);
        int sw = tx - sc(8) - sx;
        draw_text(dc, summary, sx, y + pad, std::max(0, sw), header_h,
                  get_font(10, false, true), COL_FAINT, DT_RIGHT);
    } else {
        draw_text(dc, L"保存在本机", tx - sc(8) - sc(100), y + pad, sc(100), header_h,
                  get_font(10, false), COL_FAINT, DT_RIGHT);
    }
    if (settings_collapsed_) return h;

    int cy = y + pad + header_h + sc(12);
    for (int i = 0; i < 5; ++i) {
        draw_text(dc, labels[i], ix, cy, iw, sc(15), get_font(11, false), COL_MUTED, DT_LEFT);
        cy += sc(15 + 3);
        paint_textbox(dc, i, ix, cy, iw);
        cy += sc(30);
        if (boxes_[i].invalid && hints[i][0]) {
            cy += sc(3);
            draw_text(dc, hints[i], ix, cy, iw, sc(15), get_font(10, false), COL_RED, DT_LEFT);
            cy += sc(15);
        }
        cy += sc(8);
    }

    // 清除已保存的密钥
    cy += sc(4);
    int cb = sc(15);
    int cby = cy + (sc(20) - cb) / 2;
    RECT clear_row{ix, cy, ix + iw, cy + sc(20)};
    fill_round(dc, ix, cby, cb, cb, sc(4), clear_key_ ? COL_ACCENT : COL_CARD2,
               true, clear_key_ ? COL_ACCENT : COL_BORDER, 1);
    if (clear_key_) {
        HPEN pen = CreatePen(PS_SOLID, std::max(1, sc(2)), C(0xffffff));
        HGDIOBJ op = SelectObject(dc, pen);
        MoveToEx(dc, ix + sc(3), cby + sc(8), nullptr);
        LineTo(dc, ix + sc(6), cby + sc(11));
        LineTo(dc, ix + sc(12), cby + sc(5));
        SelectObject(dc, op);
        DeleteObject(pen);
    }
    COLORREF clear_col = active ? mixc(COL_MUTED, COL_CARD, 0.55) : COL_MUTED;
    draw_text(dc, L"清除已保存的密钥", ix + cb + sc(8), cy, iw - cb - sc(8), sc(20),
              get_font(11, false), clear_col, DT_LEFT);
    if (!active) add_hit(clear_row, HitType::ClearKey);
    cy += sc(20);

    cy += sc(12);
    if (active) {
        RECT dr{ix, cy, ix + iw, cy + sc(33)};
        draw_button(dc, dr.left, dr.top, iw, sc(33), L"断开", 2, hovered(dr));
        add_hit(dr, HitType::Disconnect);
    } else {
        HFONT bf = get_font(12, false);
        int save_w = std::max(sc(60), text_w(dc, L"保存", bf) + sc(28));
        RECT sr{ix, cy, ix + save_w, cy + sc(33)};
        draw_button(dc, sr.left, sr.top, save_w, sc(33), L"保存", 1, hovered(sr));
        add_hit(sr, HitType::Save);
        int cx = ix + save_w + sc(8);
        RECT cr{ix + save_w + sc(8), cy, ix + iw, cy + sc(33)};
        draw_button(dc, cr.left, cr.top, ix + iw - cx, sc(33), L"连接", 0, hovered(cr));
        add_hit(cr, HitType::Connect);
    }
    cy += sc(33);

    if (notice_.has) {
        cy += sc(8);
        COLORREF bg = tone_bg(notice_.tone);
        COLORREF border = tone_border(notice_.tone);
        COLORREF fg = tone_color(notice_.tone);
        fill_round(dc, ix, cy, iw, sc(30), sc(9), bg, true, border, 1);
        draw_text(dc, notice_.text, ix + sc(10), cy, iw - sc(20), sc(30),
                  get_font(11, false), fg, DT_LEFT);
        cy += sc(30);
    }

    cy += sc(8);
    draw_text(dc, L"密钥由 Windows 当前用户加密保存", ix, cy, iw, sc(15),
              get_font(10, false), COL_FAINT, DT_LEFT);
    return h;
}

// ---------------------------------------------------------------------------
// 窗口过程
// ---------------------------------------------------------------------------

LRESULT App::handle(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
        case WM_SIZE:
            if (hwnd_) InvalidateRect(hwnd_, nullptr, FALSE);
            return 0;
        case WM_GETMINMAXINFO: {
            auto *mmi = (MINMAXINFO *)lp;
            mmi->ptMinTrackSize.x = sc(340);
            mmi->ptMinTrackSize.y = sc(480);
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC dc = BeginPaint(hwnd, &ps);
            if (dc) paint(dc);
            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_TIMER:
            if (wp == 1) {
                caret_visible_ = !caret_visible_;
                sync_state();
                if (hwnd_) InvalidateRect(hwnd_, nullptr, FALSE);
            }
            return 0;
        case WM_LBUTTONDOWN: {
            POINT p{(short)LOWORD(lp), (short)HIWORD(lp)};
            SetFocus(hwnd);
            bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
            on_click(p, shift);
            return 0;
        }
        case WM_MOUSEMOVE: {
            POINT p{(short)LOWORD(lp), (short)HIWORD(lp)};
            int old = hit_at(mouse_);
            mouse_ = p;
            int now = hit_at(p);
            if (old != now && old >= 0 && now >= 0) {
                const auto &a = hits_[old];
                const auto &b = hits_[now];
                if (a.type != b.type || a.idx != b.idx || a.payload != b.payload)
                    InvalidateRect(hwnd, nullptr, FALSE);
            } else if (old != now) {
                InvalidateRect(hwnd, nullptr, FALSE);
            }
            return 0;
        }
        case WM_SETCURSOR:
            if (LOWORD(lp) == HTCLIENT) {
                POINT p{};
                GetCursorPos(&p);
                ScreenToClient(hwnd, &p);
                int hi = hit_at(p);
                if (hi >= 0) {
                    if (hits_[hi].type == HitType::Input)
                        SetCursor(LoadCursor(nullptr, IDC_IBEAM));
                    else
                        SetCursor(LoadCursor(nullptr, IDC_HAND));
                } else {
                    SetCursor(LoadCursor(nullptr, IDC_ARROW));
                }
                return TRUE;
            }
            break;
        case WM_LBUTTONDBLCLK:
            // treat as normal click
            return handle(hwnd, WM_LBUTTONDOWN, wp, lp);
        case WM_KEYDOWN: {
            bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
            bool shift = (GetKeyState(VK_SHIFT) & 0x8000) != 0;
            on_key((UINT)wp, ctrl, shift);
            return 0;
        }
        case WM_CHAR:
        case WM_IME_CHAR: {
            on_char((wchar_t)wp);
            return 0;
        }
        case WM_MOUSEWHEEL: {
            POINT p{(short)LOWORD(lp), (short)HIWORD(lp)};
            ScreenToClient(hwnd, &p);
            mouse_ = p;
            on_wheel(GET_WHEEL_DELTA_WPARAM(wp));
            return 0;
        }
        case WM_DESTROY:
            run_flag_.store(false);
            if (has_worker_) {
                if (worker_.joinable()) worker_.join();
                has_worker_ = false;
            }
            KillTimer(hwnd, 1);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

App g_app;

LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    return g_app.handle(hwnd, msg, wp, lp);
}

} // namespace

int WINAPI WinMain(HINSTANCE hinst, HINSTANCE, LPSTR, int show_cmd) {
    SetProcessDPIAware();
    HDC screen = GetDC(nullptr);
    if (screen) {
        int dpi = GetDeviceCaps(screen, LOGPIXELSX);
        if (dpi > 0) g_scale = (double)dpi / 96.0;
        ReleaseDC(nullptr, screen);
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hinst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr;
    wc.lpszClassName = L"NattcGuiWindow";
    if (!RegisterClassExW(&wc)) return 1;

    DWORD style = WS_OVERLAPPEDWINDOW;
    RECT wr{0, 0, sc(340), sc(750)};
    AdjustWindowRectEx(&wr, style, FALSE, 0);
    int ww = wr.right - wr.left, wh = wr.bottom - wr.top;
    int sw = GetSystemMetrics(SM_CXSCREEN), sh = GetSystemMetrics(SM_CYSCREEN);
    int wx = (sw - ww) / 2, wy = (sh - wh) / 2;
    if (wx < 0) wx = 0;
    if (wy < 0) wy = 0;

    HWND hwnd = CreateWindowExW(0, L"NattcGuiWindow", L"NATTC — P2P 控制台",
                                style, wx, wy, ww, wh, nullptr, nullptr, hinst, nullptr);
    if (!hwnd) return 1;
    if (!g_app.init(hinst, hwnd)) return 1;
    ShowWindow(hwnd, show_cmd);
    UpdateWindow(hwnd);
    SetFocus(hwnd);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

#endif // _WIN32
