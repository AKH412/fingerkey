#include "common.h"

#include <aclapi.h>
#include <bcrypt.h>
#include <sddl.h>
#include <wincrypt.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>

// ---------------------------------------------------------------- paths
std::wstring ConfigDir() {
    wchar_t buf[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH);
    std::wstring base = (n > 0 && n < MAX_PATH) ? std::wstring(buf) : std::wstring(L"C:\\ProgramData");
    return base + L"\\FingerKey";
}

static std::wstring ConfigFile() { return ConfigDir() + L"\\config.bin"; }

// Only SYSTEM and Administrators may touch the folder / files.
bool LockDownPath(const std::wstring& path) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &sd, nullptr))
        return false;
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    bool ok = GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) && present;
    if (ok) {
        ok = SetNamedSecurityInfoW(const_cast<LPWSTR>(path.c_str()), SE_FILE_OBJECT,
                                   DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                   nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
    }
    LocalFree(sd);
    return ok;
}

// ---------------------------------------------------------------- log
void ZLog(const wchar_t* fmt, ...) {
    wchar_t msg[512];
    va_list ap;
    va_start(ap, fmt);
    _vsnwprintf_s(msg, _TRUNCATE, fmt, ap);
    va_end(ap);

    std::wstring path = ConfigDir() + L"\\log.txt";
    WIN32_FILE_ATTRIBUTE_DATA fad;
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad) && fad.nFileSizeLow > 512 * 1024)
        DeleteFileW(path.c_str());

    HANDLE h = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;

    SYSTEMTIME st;
    GetLocalTime(&st);
    wchar_t line[640];
    _snwprintf_s(line, _TRUNCATE, L"[%04d-%02d-%02d %02d:%02d:%02d] %ls\r\n", st.wYear, st.wMonth, st.wDay,
                 st.wHour, st.wMinute, st.wSecond, msg);
    char utf8[2048];
    int n = WideCharToMultiByte(CP_UTF8, 0, line, -1, utf8, sizeof(utf8), nullptr, nullptr);
    if (n > 1) {
        DWORD w = 0;
        WriteFile(h, utf8, (DWORD)(n - 1), &w, nullptr);
    }
    CloseHandle(h);
}

// ---------------------------------------------------------------- DPAPI
static const BYTE kEntropy[] = "FingerKey-entropy-v1";

bool EncryptPassword(const std::wstring& pw, std::vector<BYTE>& blob) {
    DATA_BLOB in = {(DWORD)(pw.size() * sizeof(wchar_t)), (BYTE*)pw.data()};
    DATA_BLOB ent = {(DWORD)(sizeof(kEntropy) - 1), (BYTE*)kEntropy};
    DATA_BLOB out = {};
    if (!CryptProtectData(&in, L"FingerKey", &ent, nullptr, nullptr,
                          CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &out))
        return false;
    blob.assign(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    return true;
}

bool DecryptPassword(const Config& cfg, std::wstring& pw) {
    DATA_BLOB in = {(DWORD)cfg.encPassword.size(), const_cast<BYTE*>(cfg.encPassword.data())};
    DATA_BLOB ent = {(DWORD)(sizeof(kEntropy) - 1), (BYTE*)kEntropy};
    DATA_BLOB out = {};
    if (!CryptUnprotectData(&in, nullptr, &ent, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out))
        return false;
    pw.assign(reinterpret_cast<wchar_t*>(out.pbData), out.cbData / sizeof(wchar_t));
    SecureZeroMemory(out.pbData, out.cbData);
    LocalFree(out.pbData);
    return true;
}

// ---------------------------------------------------------------- config file
static void PutU16(std::vector<BYTE>& v, uint16_t x) {
    v.push_back((BYTE)(x >> 8));
    v.push_back((BYTE)(x & 0xff));
}
static void PutU32(std::vector<BYTE>& v, uint32_t x) {
    for (int s = 24; s >= 0; s -= 8) v.push_back((BYTE)((x >> s) & 0xff));
}
static void PutBytes(std::vector<BYTE>& v, const void* p, size_t n) {
    const BYTE* b = static_cast<const BYTE*>(p);
    v.insert(v.end(), b, b + n);
}

struct Reader {
    const BYTE* p;
    size_t n;
    bool ok = true;
    bool Take(void* dst, size_t k) {
        if (!ok || n < k) { ok = false; return false; }
        if (dst) memcpy(dst, p, k);
        p += k;
        n -= k;
        return true;
    }
    uint16_t U16() {
        BYTE b[2] = {};
        if (!Take(b, 2)) return 0;
        return (uint16_t)((b[0] << 8) | b[1]);
    }
    uint32_t U32() {
        BYTE b[4] = {};
        if (!Take(b, 4)) return 0;
        return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
    }
    bool Str(std::wstring& s) {
        uint16_t len = U16();
        if (!ok || (len & 1) || len > 1024) { ok = false; return false; }
        s.assign(len / 2, L'\0');
        if (len) Take(&s[0], len);
        return ok;
    }
};

bool SaveConfig(const Config& c) {
    std::vector<BYTE> buf;
    PutBytes(buf, "ZUC1", 4);
    PutU16(buf, (uint16_t)(c.user.size() * 2));
    PutBytes(buf, c.user.data(), c.user.size() * 2);
    PutU16(buf, (uint16_t)(c.domain.size() * 2));
    PutBytes(buf, c.domain.data(), c.domain.size() * 2);
    PutBytes(buf, c.pubkey, 64);
    PutU32(buf, (uint32_t)c.encPassword.size());
    PutBytes(buf, c.encPassword.data(), c.encPassword.size());

    std::wstring dir = ConfigDir();
    CreateDirectoryW(dir.c_str(), nullptr);
    if (!LockDownPath(dir)) return false;

    std::wstring file = ConfigFile();
    HANDLE h = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD w = 0;
    BOOL ok = WriteFile(h, buf.data(), (DWORD)buf.size(), &w, nullptr);
    CloseHandle(h);
    if (!ok || w != buf.size()) return false;
    return LockDownPath(file);
}

bool LoadConfig(Config& out) {
    std::wstring file = ConfigFile();
    HANDLE h = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD size = GetFileSize(h, nullptr);
    if (size == INVALID_FILE_SIZE || size > 65536) { CloseHandle(h); return false; }
    std::vector<BYTE> buf(size);
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf.data(), size, &got, nullptr);
    CloseHandle(h);
    if (!ok || got != size) return false;

    Reader r{buf.data(), buf.size()};
    char magic[4] = {};
    r.Take(magic, 4);
    if (!r.ok || memcmp(magic, "ZUC1", 4) != 0) return false;
    Config c;
    r.Str(c.user);
    r.Str(c.domain);
    r.Take(c.pubkey, 64);
    uint32_t blobLen = r.U32();
    if (!r.ok || blobLen == 0 || blobLen > 8192) return false;
    c.encPassword.resize(blobLen);
    r.Take(c.encPassword.data(), blobLen);
    if (!r.ok || c.user.empty()) return false;
    out = c;
    return true;
}

// ---------------------------------------------------------------- crypto
bool RandomBytes(BYTE* p, ULONG n) {
    return BCryptGenRandom(nullptr, p, n, BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
}

// X.509 SubjectPublicKeyInfo for EC P-256: 26 byte fixed header + 0x04 || X || Y
bool ExtractP256Pub(const BYTE* spki, size_t n, BYTE out[64]) {
    static const BYTE hdr[26] = {0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                                 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00};
    if (n != zproto::SPKI_LEN) return false;
    if (memcmp(spki, hdr, sizeof(hdr)) != 0) return false;
    if (spki[26] != 0x04) return false;
    memcpy(out, spki + 27, 64);
    return true;
}

static bool DerLen(const BYTE*& p, const BYTE* end, size_t& len) {
    if (p >= end) return false;
    BYTE b = *p++;
    if (b < 0x80) { len = b; return true; }
    int n = b & 0x7f;
    if (n == 0 || n > 2 || (end - p) < n) return false;
    len = 0;
    for (int i = 0; i < n; i++) len = (len << 8) | *p++;
    return true;
}

static bool DerInt32(const BYTE*& p, const BYTE* end, BYTE out[32]) {
    if (p >= end || *p != 0x02) return false;
    p++;
    size_t l;
    if (!DerLen(p, end, l) || l == 0 || (size_t)(end - p) < l) return false;
    const BYTE* v = p;
    p += l;
    while (l > 0 && *v == 0) { v++; l--; }
    if (l > 32) return false;
    memset(out, 0, 32);
    memcpy(out + 32 - l, v, l);
    return true;
}

static bool ParseDerSig(const BYTE* sig, size_t n, BYTE out[64]) {
    const BYTE* p = sig;
    const BYTE* end = sig + n;
    if (p >= end || *p != 0x30) return false;
    p++;
    size_t l;
    if (!DerLen(p, end, l) || (size_t)(end - p) != l) return false;
    return DerInt32(p, end, out) && DerInt32(p, end, out + 32);
}

bool VerifyP256(const BYTE pub[64], const BYTE* msg, ULONG msgLen, const BYTE* derSig, size_t derLen) {
    BYTE rs[64];
    if (!ParseDerSig(derSig, derLen, rs)) return false;

    BYTE hash[32];
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<PUCHAR>(msg), msgLen, hash, 32) != 0)
        return false;

    BYTE blob[sizeof(BCRYPT_ECCKEY_BLOB) + 64];
    BCRYPT_ECCKEY_BLOB* hdr = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob);
    hdr->dwMagic = BCRYPT_ECDSA_PUBLIC_P256_MAGIC;
    hdr->cbKey = 32;
    memcpy(blob + sizeof(BCRYPT_ECCKEY_BLOB), pub, 64);

    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptImportKeyPair(alg, nullptr, BCRYPT_ECCPUBLIC_BLOB, &key, blob, sizeof(blob), 0) == 0) {
            ok = BCryptVerifySignature(key, nullptr, hash, 32, rs, 64, 0) == 0;
            BCryptDestroyKey(key);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    return ok;
}
