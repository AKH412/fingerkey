#pragma once
#include "common.h"

// RFCOMM server that registers an SDP record with FINGERKEY_SERVICE_GUID.
class BtListener {
public:
    ~BtListener() { Stop(); }
    bool Start();
    // Returns INVALID_SOCKET on timeout / stop.
    SOCKET Accept(DWORD timeoutMs, HANDLE stopEvt);
    void Stop();

private:
    bool m_wsa = false;
    SOCKET m_sock = INVALID_SOCKET;
    SOCKADDR_BTH m_addr = {};
    CSADDR_INFO m_csa = {};
    WSAQUERYSETW m_qs = {};
    bool m_registered = false;
};

// Frame: [type:1][len:2 big-endian][payload]
bool SendFrame(SOCKET s, BYTE type, const BYTE* data, size_t len);
bool RecvFrame(SOCKET s, BYTE& type, std::vector<BYTE>& payload, DWORD timeoutMs, HANDLE stopEvt);
