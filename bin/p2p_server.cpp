#include "log.h"
#include "server.h"
#include <cstdlib>
#include <cstring>
#include <string>


static void usage(const char *prog) {
    fprintf(stderr, "Usage: %s [-p port] [-k shared_secret] [--debug]\n", prog);
    fprintf(stderr, "  -p/--port   UDP 监听端口（默认 10020）\n");
    fprintf(stderr, "  -k/--key    共享密钥（启用登录认证；也可用环境变量 NATTC_KEY）\n");
    fprintf(stderr, "  --debug     输出调试日志\n");
}

int main(int argc, char **argv) {
    uint16_t port = 10020;
    std::string key;
    if (const char *env = getenv("NATTC_KEY")) key = env;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if ((a == "-p" || a == "--port") && i + 1 < argc) port = (uint16_t)atoi(argv[++i]);
        else if ((a == "-k" || a == "--key") && i + 1 < argc) key = argv[++i];
        else if (a == "--debug") g_debug = true;
        else if (a == "-h" || a == "--help") { usage(argv[0]); return 0; }
        else { usage(argv[0]); return 1; }
    }
    std::vector<uint8_t> secret(key.begin(), key.end());
    SignalingServer srv(port, secret, g_debug);
    srv.run();
    return 0;
}
