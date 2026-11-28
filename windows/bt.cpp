#include "bt.h"

#include <cstring>

bool BtListener::Start() {
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return false;
    m_wsa = true;

    m_sock = socket(AF_BTH, SOCK_STREAM, BTHPROTO_RFCOMM);
    if (m_sock == INVALID_SOCKET) {
        ZLog(L"BT: socket() failed, WSA error %d", WSAGetLastError());
        Stop();
        return false;
    }

    SOCKADDR_BTH sa = {};
    sa.addressFamily = AF_BTH;
    sa.port = BT_PORT_ANY;
    if (bind(m_sock, reinterpret_cast<SOCKADDR*>(&sa), sizeof(sa)) == SOCKET_ERROR) {
        ZLog(L"BT: bind() failed, WSA error %d", WSAGetLastError());
        Stop();
        return false;
    }

    int len = sizeof(m_addr);
    if (getsockname(m_sock, reinterpret_cast<SOCKADDR*>(&m_addr), &len) == SOCKET_ERROR) {
        ZLog(L"BT: getsockname() failed, WSA error %d", WSAGetLastError());
        Stop();
        return false;
    }

    if (listen(m_sock, 2) == SOCKET_ERROR) {
        ZLog(L"BT: listen() failed, WSA error %d", WSAGetLastError());
        Stop();
        return false;
    }

    m_csa.LocalAddr.lpSockaddr = reinterpret_cast<LPSOCKADDR>(&m_addr);
    m_csa.LocalAddr.iSockaddrLength = sizeof(m_addr);
    m_csa.iSocketType = SOCK_STREAM;
    m_csa.iProtocol = BTHPROTO_RFCOMM;

    m_qs.dwSize = sizeof(m_qs);
    m_qs.lpServiceClassId = const_cast<LPGUID>(&FINGERKEY_SERVICE_GUID);
    m_qs.lpszServiceInstanceName = const_cast<LPWSTR>(L"FingerKey");
    m_qs.lpszComment = const_cast<LPWSTR>(L"FingerKey phone unlock");
    m_qs.dwNameSpace = NS_BTH;
    m_qs.dwNumberOfCsAddrs = 1;
    m_qs.lpcsaBuffer = &m_csa;

    if (WSASetService(&m_qs, RNRSERVICE_REGISTER, 0) != 0) {
        ZLog(L"BT: WSASetService(register) failed, WSA error %d", WSAGetLastError());
        Stop();
        return false;
    }
    m_registered = true;
    return true;
}

SOCKET BtListener::Accept(DWORD timeoutMs, HANDLE stopEvt) {
    if (m_sock == INVALID_SOCKET) return INVALID_SOCKET;
    ULONGLONG end = GetTickCount64() + timeoutMs;
    while (GetTickCount64() < end) {
        if (stopEvt && WaitForSingleObject(stopEvt, 0) == WAIT_OBJECT_0) break;
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(m_sock, &rd);
        timeval tv = {0, 250000};
        int r = select(0, &rd, nullptr, nullptr, &tv);
        if (r > 0) {
            SOCKET c = accept(m_sock, nullptr, nullptr);
            if (c != INVALID_SOCKET) return c;
        } else if (r == SOCKET_ERROR) {
            break;
        }
    }
    return INVALID_SOCKET;
}

void BtListener::Stop() {
    if (m_registered) {
        WSASetService(&m_qs, RNRSERVICE_DELETE, 0);
        m_registered = false;
    }
    if (m_sock != INVALID_SOCKET) {
        closesocket(m_sock);
        m_sock = INVALID_SOCKET;
    }
    if (m_wsa) {
        WSACleanup();
        m_wsa = false;
    }
}

bool SendFrame(SOCKET s, BYTE type, const BYTE* data, size_t len) {
    if (len > zproto::MAX_PAYLOAD) return false;
    std::vector<BYTE> buf(3 + len);
    buf[0] = type;
    buf[1] = (BYTE)(len >> 8);
    buf[2] = (BYTE)(len & 0xff);
    if (len) memcpy(buf.data() + 3, data, len);
    size_t sent = 0;
    while (sent < buf.size()) {
        int k = send(s, reinterpret_cast<const char*>(buf.data()) + sent, (int)(buf.size() - sent), 0);
        if (k <= 0) return false;
        sent += (size_t)k;
    }
    return true;
}

static bool RecvExact(SOCKET s, BYTE* buf, int n, ULONGLONG deadline, HANDLE stopEvt) {
    int got = 0;
    while (got < n) {
        if (GetTickCount64() > deadline) return false;
        if (stopEvt && WaitForSingleObject(stopEvt, 0) == WAIT_OBJECT_0) return false;
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(s, &rd);
        timeval tv = {0, 250000};
        int r = select(0, &rd, nullptr, nullptr, &tv);
        if (r == SOCKET_ERROR) return false;
        if (r == 0) continue;
        int k = recv(s, reinterpret_cast<char*>(buf) + got, n - got, 0);
        if (k <= 0) return false;
        got += k;
    }
    return true;
}

bool RecvFrame(SOCKET s, BYTE& type, std::vector<BYTE>& payload, DWORD timeoutMs, HANDLE stopEvt) {
    ULONGLONG deadline = GetTickCount64() + timeoutMs;
    BYTE hdr[3];
    if (!RecvExact(s, hdr, 3, deadline, stopEvt)) return false;
    size_t len = ((size_t)hdr[1] << 8) | hdr[2];
    if (len > zproto::MAX_PAYLOAD) return false;
    payload.assign(len, 0);
    if (len && !RecvExact(s, payload.data(), (int)len, deadline, stopEvt)) return false;
    type = hdr[0];
    return true;
}
