#include "client.h"
#include "log.h"
#include <cstdlib>
#include <cstring>
#include <string>


static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s <client_id> <virtual_ip> [server_ip] [server_port] [-k shared_secret] [--debug]\n", prog);
    fprintf(stderr, "  client_id   唯一客户端标识（如 op / gs）\n");
    fprintf(stderr, "  virtual_ip  虚拟 IP（如 10.0.0.2）\n");
    fprintf(stderr, "  server_ip   信令服务器地址（默认 127.0.0.1）\n");
    fprintf(stderr, "  server_port 信令服务器端口（默认 10020）\n");
    fprintf(stderr, "  -k/--key    共享密钥（也可用环境变量 NATTC_KEY）\n");
    fprintf(stderr, "  --debug     输出调试日志\n");
}

int main(int argc, char **argv) {
    std::vector<std::string> pos;
    std::string key;
    if (const char *env = getenv("NATTC_KEY")) key = env;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if ((a == "-k" || a == "--key") && i + 1 < argc) key = argv[++i];
        else if (a == "--debug") g_debug = true;
        else if (a == "-h" || a == "--help") { usage(argv[0]); return 0; }
        else pos.push_back(a);
    }
    if (pos.size() < 2) { usage(argv[0]); return 1; }

    ClientConfig cfg;
    cfg.id = pos[0];
    cfg.vip = parse_ip(pos[1].c_str());
    cfg.server.ip = pos.size() > 2 ? parse_ip(pos[2].c_str()) : 0x7f000001u;
    cfg.server.port = pos.size() > 3 ? (uint16_t)atoi(pos[3].c_str()) : 10020;
    cfg.secret.assign(key.begin(), key.end());
    cfg.debug = g_debug;
    if (cfg.vip == 0 || cfg.server.ip == 0) { usage(argv[0]); return 1; }

    Client c(std::move(cfg));
    return c.run();
}
