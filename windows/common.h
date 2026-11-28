#pragma once
// FingerKey - shared definitions (Windows side)
#include <winsock2.h>
#include <ws2bth.h>
#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

// Bluetooth service UUID - MUST match the Android app (Proto.kt)
// {7D9F6E52-3C1A-4B8E-9A47-5E2F0C8D1B36}
static const GUID FINGERKEY_SERVICE_GUID =
    {0x7d9f6e52, 0x3c1a, 0x4b8e, {0x9a, 0x47, 0x5e, 0x2f, 0x0c, 0x8d, 0x1b, 0x36}};

// Credential Provider CLSID {B3A1F0D4-6C2E-4F58-9D7A-1E4C5A8B2F90}
static const GUID CLSID_FingerKeyProvider =
    {0xb3a1f0d4, 0x6c2e, 0x4f58, {0x9d, 0x7a, 0x1e, 0x4c, 0x5a, 0x8b, 0x2f, 0x90}};

#define FINGERKEY_PROVIDER_NAME L"FingerKey"

namespace zproto {
constexpr BYTE CHALLENGE = 0x01;   // laptop -> phone : 32 random bytes
constexpr BYTE RESPONSE = 0x02;    // phone  -> laptop: DER ECDSA signature
constexpr BYTE RESULT = 0x03;      // laptop -> phone : 1 byte (1 = ok)
constexpr BYTE ENROLL_REQ = 0x10;  // phone  -> laptop: 6 ascii digits + 91 byte SPKI
constexpr BYTE ENROLL_OK = 0x11;
constexpr BYTE ENROLL_FAIL = 0x12;
constexpr size_t NONCE_LEN = 32;
constexpr size_t MAX_PAYLOAD = 512;
constexpr size_t ENROLL_CODE_LEN = 6;
constexpr size_t SPKI_LEN = 91;
inline const char* SignPrefix() { return "FINGERKEY-UNLOCK-v1"; }
}  // namespace zproto

struct Config {
    std::wstring user;
    std::wstring domain;
    BYTE pubkey[64] = {};            // raw P-256 public key X||Y
    std::vector<BYTE> encPassword;   // DPAPI (machine scope) blob
};

std::wstring ConfigDir();
bool LoadConfig(Config& out);
bool SaveConfig(const Config& cfg);
bool EncryptPassword(const std::wstring& pw, std::vector<BYTE>& blob);
bool DecryptPassword(const Config& cfg, std::wstring& pw);
bool LockDownPath(const std::wstring& path);
void ZLog(const wchar_t* fmt, ...);

bool RandomBytes(BYTE* p, ULONG n);
bool ExtractP256Pub(const BYTE* spki, size_t n, BYTE out[64]);
bool VerifyP256(const BYTE pub[64], const BYTE* msg, ULONG msgLen,
                const BYTE* derSig, size_t derLen);
