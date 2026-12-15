# NATTC P2P - C++20
CXX ?= g++
CXXFLAGS ?= -std=c++20 -O2 -Wall -Wextra -Wno-unused-parameter
INCLUDES := -Isrc -Isrc/crypto

SRC_COMMON := src/proto.cpp src/net.cpp src/rng.cpp src/log.cpp \
              src/crypto/sha256.cpp src/crypto/hmac.cpp src/crypto/crypto.cpp \
              src/crypto/chacha_merged.c src/crypto/poly1305-donna.c src/crypto/chacha20poly1305.c
SRC_SERVER := src/server.cpp
SRC_CLIENT := src/client.cpp
HDRS := $(wildcard src/*.h src/crypto/*.h)

all: p2p_server p2p_client

p2p_server: $(SRC_COMMON) $(SRC_SERVER) bin/p2p_server.cpp $(HDRS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(filter %.cpp %.c,$^) -o $@

p2p_client: $(SRC_COMMON) src/tun_linux.cpp $(SRC_CLIENT) bin/p2p_client.cpp $(HDRS)
	$(CXX) $(CXXFLAGS) $(INCLUDES) $(filter %.cpp %.c,$^) -o $@

# OpenWrt / aarch64 静态客户端
aarch64: p2p_client_aarch64
p2p_client_aarch64: $(SRC_COMMON) src/tun_linux.cpp $(SRC_CLIENT) bin/p2p_client.cpp $(HDRS)
	aarch64-linux-gnu-g++ -std=c++20 -O2 -static $(INCLUDES) $(filter %.cpp %.c,$^) -o $@

# Windows x86_64 客户端（命令行 + 原生桌面 GUI）
windows: p2p_client.exe p2p_gui.exe
p2p_client.exe: $(SRC_COMMON) src/tun_windows.cpp $(SRC_CLIENT) bin/p2p_client.cpp $(HDRS)
	x86_64-w64-mingw32-g++ -std=c++20 -O2 -static $(INCLUDES) $(filter %.cpp %.c,$^) -o $@ -lws2_32 -lbcrypt
p2p_gui.exe: $(SRC_COMMON) src/tun_windows.cpp $(SRC_CLIENT) bin/p2p_gui.cpp $(HDRS)
	x86_64-w64-mingw32-g++ -std=c++20 -O2 -static -mwindows $(INCLUDES) $(filter %.cpp %.c,$^) -o $@ -lws2_32 -lbcrypt -lcrypt32 -lgdi32 -luser32

clean:
	rm -f p2p_server p2p_client p2p_client.exe p2p_gui.exe p2p_client_aarch64

.PHONY: all clean aarch64 windows
