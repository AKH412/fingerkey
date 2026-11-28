// fingerkey-setup.exe : installs the credential provider, pairs the phone, uninstalls.
// Console text is plain English/ASCII on purpose (cmd.exe does not render Arabic well).
#include <winsock2.h>
#include <ws2bth.h>
#include <windows.h>
#include <objbase.h>

#include <cstdio>
#include <string>
#include <vector>

#include "bt.h"
#include "common.h"


static std::wstring Prompt(const std::wstring& label, bool hidden = false) {
    wprintf(L"%ls", label.c_str());
    fflush(stdout);
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    GetConsoleMode(in, &mode);
    if (hidden) SetConsoleMode(in, mode & ~ENABLE_ECHO_INPUT);
    wchar_t buf[256];
    DWORD n = 0;
    ReadConsoleW(in, buf, 255, &n, nullptr);
    if (hidden) {
        SetConsoleMode(in, mode);
        wprintf(L"\n");
    }
    std::wstring s(buf, n);
    SecureZeroMemory(buf, sizeof(buf));
    while (!s.empty() && (s.back() == L'\r' || s.back() == L'\n')) s.pop_back();
    return s;
}

static void Wipe(std::wstring& s) {
    if (!s.empty()) SecureZeroMemory(&s[0], s.size() * sizeof(wchar_t));
    s.clear();
}

static std::wstring ClsidString() {
    wchar_t buf[64];
    StringFromGUID2(CLSID_FingerKeyProvider, buf, 64);
    return buf;  // "{B3A1F0D4-...}"
}

static bool SetRegString(const std::wstring& subkey, const wchar_t* name, const std::wstring& value) {
    HKEY k = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, subkey.c_str(), 0, nullptr, 0, KEY_WRITE | KEY_WOW64_64KEY, nullptr, &k,
                        nullptr) != ERROR_SUCCESS)
        return false;
    LONG r = RegSetValueExW(k, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()),
                            (DWORD)((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(k);
    return r == ERROR_SUCCESS;
}

static std::wstring InstallDir() {
    wchar_t buf[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"ProgramFiles", buf, MAX_PATH);
    std::wstring base = (n > 0 && n < MAX_PATH) ? std::wstring(buf) : std::wstring(L"C:\\Program Files");
    return base + L"\\FingerKey";
}

static bool InstallProvider() {
    wchar_t self[MAX_PATH];
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring src(self);
    src = src.substr(0, src.find_last_of(L'\\')) + L"\\FingerKeyProvider.dll";
    if (GetFileAttributesW(src.c_str()) == INVALID_FILE_ATTRIBUTES) {
        wprintf(L"ERROR: FingerKeyProvider.dll must be in the same folder as this exe.\n");
        return false;
    }
    std::wstring dir = InstallDir();
    CreateDirectoryW(dir.c_str(), nullptr);
    std::wstring dst = dir + L"\\FingerKeyProvider.dll";
    if (!CopyFileW(src.c_str(), dst.c_str(), FALSE)) {
        wprintf(L"ERROR: cannot copy DLL (error %lu)\n", GetLastError());
        return false;
    }
    std::wstring clsid = ClsidString();
    bool ok = SetRegString(L"SOFTWARE\\Classes\\CLSID\\" + clsid, nullptr, FINGERKEY_PROVIDER_NAME) &&
              SetRegString(L"SOFTWARE\\Classes\\CLSID\\" + clsid + L"\\InprocServer32", nullptr, dst) &&
              SetRegString(L"SOFTWARE\\Classes\\CLSID\\" + clsid + L"\\InprocServer32", L"ThreadingModel",
                           L"Apartment") &&
              SetRegString(L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\" +
                               clsid,
                           nullptr, FINGERKEY_PROVIDER_NAME);
    if (!ok) wprintf(L"ERROR: cannot write registry keys.\n");
    return ok;
}

static void UninstallProvider() {
    std::wstring clsid = ClsidString();
    RegDeleteTreeW(HKEY_LOCAL_MACHINE,
                   (L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\" + clsid)
                       .c_str());
    RegDeleteTreeW(HKEY_LOCAL_MACHINE, (L"SOFTWARE\\Classes\\CLSID\\" + clsid).c_str());

    std::wstring dll = InstallDir() + L"\\FingerKeyProvider.dll";
    if (!DeleteFileW(dll.c_str()) && GetFileAttributesW(dll.c_str()) != INVALID_FILE_ATTRIBUTES)
        MoveFileExW(dll.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT);
    RemoveDirectoryW(InstallDir().c_str());

    std::wstring cfg = ConfigDir();
    DeleteFileW((cfg + L"\\config.bin").c_str());
    DeleteFileW((cfg + L"\\log.txt").c_str());
    RemoveDirectoryW(cfg.c_str());
    wprintf(L"Uninstalled. Reboot to finish removing the DLL if it was in use.\n");
}

static bool DoEnroll() {
    wchar_t cur[256] = {};
    DWORD n = 256;
    GetUserNameW(cur, &n);
    wchar_t pc[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD pn = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(pc, &pn);

    std::wstring user = Prompt(L"Windows account name [" + std::wstring(cur) + L"]: ");
    if (user.empty()) user = cur;
    std::wstring domain = Prompt(L"Domain / computer name [" + std::wstring(pc) + L"]: ");
    if (domain.empty()) domain = pc;

    std::wstring pw1 = Prompt(L"Windows password (typing is hidden): ", true);
    std::wstring pw2 = Prompt(L"Repeat password: ", true);
    if (pw1.empty() || pw1 != pw2) {
        wprintf(L"Passwords are empty or do not match.\n");
        Wipe(pw1);
        Wipe(pw2);
        return false;
    }
    Wipe(pw2);

    HANDLE tok = nullptr;
    if (LogonUserW(user.c_str(), domain.c_str(), pw1.c_str(), LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT,
                   &tok)) {
        CloseHandle(tok);
        wprintf(L"Password verified.\n");
    } else {
        wprintf(L"WARNING: Windows rejected this account/password (error %lu).\n", GetLastError());
        std::wstring a = Prompt(L"Continue anyway? (y/N): ");
        if (a != L"y" && a != L"Y") {
            Wipe(pw1);
            return false;
        }
    }

    Config cfg;
    cfg.user = user;
    cfg.domain = domain;
    if (!EncryptPassword(pw1, cfg.encPassword)) {
        wprintf(L"ERROR: cannot encrypt password.\n");
        Wipe(pw1);
        return false;
    }
    Wipe(pw1);

    BYTE r[4];
    RandomBytes(r, 4);
    unsigned v = (((unsigned)r[0] << 24) | (r[1] << 16) | (r[2] << 8) | r[3]) % 1000000u;
    char code[8];
    sprintf_s(code, "%06u", v);

    BtListener bt;
    if (!bt.Start()) {
        wprintf(L"ERROR: Bluetooth is not available. Turn Bluetooth on and try again.\n");
        return false;
    }
    wprintf(L"\n=====================================\n");
    wprintf(L" Pairing code:  %hs\n", code);
    wprintf(L"=====================================\n");
    wprintf(L"On the phone: open FingerKey, choose this laptop, type the code, press Pair.\n");
    wprintf(L"Waiting up to 5 minutes...\n");

    bool done = false;
    int tries = 0;
    ULONGLONG end = GetTickCount64() + 300000;
    while (!done && tries < 5 && GetTickCount64() < end) {
        SOCKET c = bt.Accept(1000, nullptr);
        if (c == INVALID_SOCKET) continue;
        BYTE type = 0;
        std::vector<BYTE> pl;
        bool good = false;
        if (RecvFrame(c, type, pl, 15000, nullptr) && type == zproto::ENROLL_REQ &&
            pl.size() == zproto::ENROLL_CODE_LEN + zproto::SPKI_LEN) {
            std::string got(reinterpret_cast<char*>(pl.data()), zproto::ENROLL_CODE_LEN);
            if (got == code) {
                good = ExtractP256Pub(pl.data() + zproto::ENROLL_CODE_LEN, zproto::SPKI_LEN, cfg.pubkey) &&
                       SaveConfig(cfg);
                if (!good) wprintf(L"ERROR: could not save pairing data.\n");
            } else {
                tries++;
                wprintf(L"Wrong code received (%d/5).\n", tries);
            }
        }
        SendFrame(c, good ? zproto::ENROLL_OK : zproto::ENROLL_FAIL, nullptr, 0);
        shutdown(c, SD_SEND);
        Sleep(300);
        closesocket(c);
        done = good;
    }
    bt.Stop();
    if (done) wprintf(L"Phone paired successfully.\n");
    else wprintf(L"Pairing failed or timed out.\n");
    return done;
}

int wmain() {
    wprintf(L"==== FingerKey setup ====\n");
    for (;;) {
        wprintf(L"\n1) Install and pair phone\n2) Uninstall\n3) Exit\n");
        std::wstring c = Prompt(L"Choose: ");
        if (c == L"1") {
            if (!DoEnroll()) continue;
            if (InstallProvider())
                wprintf(L"\nDONE. Lock the PC (Win+L), wake the sign-in screen, then press Unlock on the phone.\n");
        } else if (c == L"2") {
            UninstallProvider();
        } else if (c == L"3") {
            break;
        }
    }
    return 0;
}
