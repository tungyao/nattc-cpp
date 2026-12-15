#if defined(_WIN32)
// Windows L3 TUN via wintun.dll（运行时 LoadLibrary，无需导入库）。
#include "tun.h"
#include "common.h"
#include "log.h"
#include <cstring>
#include <string>

namespace {

using WINTUN_ADAPTER_HANDLE = void *;
using WINTUN_SESSION_HANDLE = void *;
using WintunCreateAdapterFn = WINTUN_ADAPTER_HANDLE(WINAPI *)(const WCHAR *, const WCHAR *, const GUID *);
using WintunOpenAdapterFn = WINTUN_ADAPTER_HANDLE(WINAPI *)(const WCHAR *);
using WintunCloseAdapterFn = void(WINAPI *)(WINTUN_ADAPTER_HANDLE);
using WintunStartSessionFn = WINTUN_SESSION_HANDLE(WINAPI *)(WINTUN_ADAPTER_HANDLE, DWORD);
using WintunEndSessionFn = void(WINAPI *)(WINTUN_SESSION_HANDLE);
using WintunGetReadWaitEventFn = HANDLE(WINAPI *)(WINTUN_SESSION_HANDLE);
using WintunReceivePacketFn = BYTE *(WINAPI *)(WINTUN_SESSION_HANDLE, DWORD *);
using WintunReleaseReceivePacketFn = void(WINAPI *)(WINTUN_SESSION_HANDLE, const BYTE *);
using WintunAllocateSendPacketFn = BYTE *(WINAPI *)(WINTUN_SESSION_HANDLE, DWORD);
using WintunSendPacketFn = void(WINAPI *)(WINTUN_SESSION_HANDLE, const BYTE *);

std::wstring widen(const std::string &s) {
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, nullptr, 0);
    std::wstring w(n > 0 ? n - 1 : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, 0, s.c_str(), -1, w.data(), n);
    return w;
}

std::string ip_str(uint32_t ip) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%u.%u.%u.%u", (ip >> 24) & 0xff, (ip >> 16) & 0xff, (ip >> 8) & 0xff, ip & 0xff);
    return buf;
}

// 运行一条 cmd 命令（不弹黑框）。
int run_cmd(const std::string &cmd) {
    std::string full = "cmd.exe /C " + cmd;
    std::wstring w = widen(full);
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring mutable_cmd = w;
    if (!CreateProcessW(nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi))
        return -1;
    WaitForSingleObject(pi.hProcess, 15000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return (int)code;
}

class WindowsTun : public TunDevice {
public:
    WindowsTun(HMODULE lib, std::string name) : lib_(lib), name_(std::move(name)) {}
    ~WindowsTun() override {
        if (session_ && end_session_) end_session_(session_);
        if (adapter_ && close_adapter_) close_adapter_(adapter_);
        if (lib_) FreeLibrary(lib_);
    }

    bool load(HMODULE lib) {
        auto get = [lib](const char *n) { return GetProcAddress(lib, n); };
        create_adapter_ = (WintunCreateAdapterFn)get("WintunCreateAdapter");
        open_adapter_ = (WintunOpenAdapterFn)get("WintunOpenAdapter");
        close_adapter_ = (WintunCloseAdapterFn)get("WintunCloseAdapter");
        start_session_ = (WintunStartSessionFn)get("WintunStartSession");
        end_session_ = (WintunEndSessionFn)get("WintunEndSession");
        receive_packet_ = (WintunReceivePacketFn)get("WintunReceivePacket");
        release_packet_ = (WintunReleaseReceivePacketFn)get("WintunReleaseReceivePacket");
        allocate_packet_ = (WintunAllocateSendPacketFn)get("WintunAllocateSendPacket");
        send_packet_ = (WintunSendPacketFn)get("WintunSendPacket");
        return create_adapter_ && start_session_ && receive_packet_ && allocate_packet_ && send_packet_;
    }

    bool open_adapter(const std::wstring &name) {
        adapter_ = create_adapter_(name.c_str(), L"NATTC", nullptr);
        if (!adapter_ && open_adapter_) adapter_ = open_adapter_(name.c_str());
        if (!adapter_) return false;
        session_ = start_session_(adapter_, 0x400000);
        return session_ != nullptr;
    }

    int read(uint8_t *buf, size_t len) override {
        DWORD size = 0;
        BYTE *pkt = receive_packet_(session_, &size);
        if (!pkt) return 0; // 无数据（非阻塞）
        if (size > len) size = (DWORD)len;
        memcpy(buf, pkt, size);
        release_packet_(session_, pkt);
        return (int)size;
    }

    int write(const uint8_t *buf, size_t len) override {
        BYTE *pkt = allocate_packet_(session_, (DWORD)len);
        if (!pkt) return -1;
        memcpy(pkt, buf, len);
        send_packet_(session_, pkt);
        return (int)len;
    }

    io_fd_t poll_fd() const override { return 0; } // 无 poll 句柄：非阻塞轮询

    bool add_route(uint32_t vip) override {
        std::string r = "netsh interface ipv4 add route " + ip_str(vip) + "/32 \"" + name_ + "\"";
        return run_cmd(r) == 0;
    }
    void del_route(uint32_t vip) override {
        std::string r = "netsh interface ipv4 delete route " + ip_str(vip) + "/32 \"" + name_ + "\"";
        run_cmd(r);
    }

    std::string name_;

private:
    HMODULE lib_ = nullptr;
    WINTUN_ADAPTER_HANDLE adapter_ = nullptr;
    WINTUN_SESSION_HANDLE session_ = nullptr;
    WintunCreateAdapterFn create_adapter_ = nullptr;
    WintunOpenAdapterFn open_adapter_ = nullptr;
    WintunCloseAdapterFn close_adapter_ = nullptr;
    WintunStartSessionFn start_session_ = nullptr;
    WintunEndSessionFn end_session_ = nullptr;
    WintunReceivePacketFn receive_packet_ = nullptr;
    WintunReleaseReceivePacketFn release_packet_ = nullptr;
    WintunAllocateSendPacketFn allocate_packet_ = nullptr;
    WintunSendPacketFn send_packet_ = nullptr;
};

} // namespace

std::unique_ptr<TunDevice> TunDevice::create(const std::string &name, uint32_t vip, int mtu) {
    HMODULE lib = LoadLibraryW(L"wintun.dll");
    if (!lib) {
        LOG_ERROR("cannot load wintun.dll (put it next to the exe)");
        return nullptr;
    }
    auto tun = std::make_unique<WindowsTun>(lib, name);
    if (!tun->load(lib)) {
        LOG_ERROR("wintun.dll missing required exports");
        return nullptr;
    }
    std::wstring wname = widen(name);
    if (!tun->open_adapter(wname)) {
        LOG_ERROR("cannot create/open wintun adapter %s", name.c_str());
        return nullptr;
    }
    std::string ip = ip_str(vip);
    run_cmd("netsh interface ipv4 set address name=\"" + name + "\" static " + ip + " 255.255.255.255");
    char mtu_cmd[256];
    snprintf(mtu_cmd, sizeof(mtu_cmd),
             "netsh interface ipv4 set subinterface \"%s\" mtu=%d store=persistent", name.c_str(), mtu);
    run_cmd(mtu_cmd);
    run_cmd("netsh interface ipv4 set interface \"" + name + "\" metric=1");
    LOG_INFO("wintun adapter %s ready, ip=%s mtu=%d", name.c_str(), ip.c_str(), mtu);
    return tun;
}

#endif // _WIN32
