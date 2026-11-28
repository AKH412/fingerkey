// FingerKey - Windows Credential Provider
// Shows a tile on the lock / sign-in screen. When the enrolled phone proves (by a
// fingerprint-protected ECDSA signature over Bluetooth) that it is the owner,
// the stored password is submitted automatically.
#include <winsock2.h>
#include <windows.h>
#include <shobjidl.h>
#include <wincred.h>
#include <credentialprovider.h>
#include <ntsecapi.h>

#include <new>
#include <string>
#include <vector>

#include "bt.h"
#include "common.h"

static LONG g_dllRefs = 0;
static HMODULE g_module = nullptr;
// GetTickCount64() at the moment the phone was verified (0 = not verified)
static volatile LONG64 g_authedAt = 0;

enum FieldId : DWORD { F_TITLE = 0, F_STATUS = 1, F_SUBMIT = 2, F_COUNT = 3 };

struct FieldDef {
    DWORD id;
    CREDENTIAL_PROVIDER_FIELD_TYPE type;
    const wchar_t* label;
};
static const FieldDef kFields[F_COUNT] = {
    {F_TITLE, CPFT_LARGE_TEXT, L"فتح بالبصمة من الموبايل"},
    {F_STATUS, CPFT_SMALL_TEXT, L"الحالة"},
    {F_SUBMIT, CPFT_SUBMIT_BUTTON, L"فتح"},
};

static HRESULT DupW(const wchar_t* s, PWSTR* out) {
    size_t n = (wcslen(s) + 1) * sizeof(wchar_t);
    *out = static_cast<PWSTR>(CoTaskMemAlloc(n));
    if (!*out) return E_OUTOFMEMORY;
    memcpy(*out, s, n);
    return S_OK;
}

// ------------------------------------------------------------ serialization helpers
static bool NegotiatePackage(ULONG* pkg) {
    HANDLE h = nullptr;
    if (LsaConnectUntrusted(&h) != 0) return false;
    char name[] = "Negotiate";
    LSA_STRING ls;
    ls.Buffer = name;
    ls.Length = (USHORT)strlen(name);
    ls.MaximumLength = (USHORT)(ls.Length + 1);
    NTSTATUS st = LsaLookupAuthenticationPackage(h, &ls, pkg);
    LsaDeregisterLogonProcess(h);
    return st == 0;
}

static HRESULT PackCredential(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, const std::wstring& domain,
                              const std::wstring& user, const std::wstring& pw, BYTE** out, DWORD* cb) {
    USHORT dl = (USHORT)(domain.size() * sizeof(wchar_t));
    USHORT ul = (USHORT)(user.size() * sizeof(wchar_t));
    USHORT pl = (USHORT)(pw.size() * sizeof(wchar_t));
    DWORD total = (DWORD)sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) + dl + ul + pl;
    BYTE* base = static_cast<BYTE*>(CoTaskMemAlloc(total));
    if (!base) return E_OUTOFMEMORY;
    ZeroMemory(base, total);
    KERB_INTERACTIVE_UNLOCK_LOGON* k = reinterpret_cast<KERB_INTERACTIVE_UNLOCK_LOGON*>(base);
    BYTE* p = base + sizeof(KERB_INTERACTIVE_UNLOCK_LOGON);
    k->Logon.MessageType = (cpus == CPUS_UNLOCK_WORKSTATION) ? KerbWorkstationUnlockLogon : KerbInteractiveLogon;

    auto put = [&](UNICODE_STRING& us, const std::wstring& s, USHORT len) {
        if (len) memcpy(p, s.data(), len);
        us.Length = len;
        us.MaximumLength = len;
        us.Buffer = reinterpret_cast<PWSTR>(static_cast<ULONG_PTR>(p - base));  // self-relative offset
        p += len;
    };
    put(k->Logon.LogonDomainName, domain, dl);
    put(k->Logon.UserName, user, ul);
    put(k->Logon.Password, pw, pl);
    *out = base;
    *cb = total;
    return S_OK;
}

// ------------------------------------------------------------ credential (the tile)
class ZCredential : public ICredentialProviderCredential {
public:
    explicit ZCredential(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus) : m_cpus(cpus) { InterlockedIncrement(&g_dllRefs); }
    virtual ~ZCredential() {
        if (m_ev) m_ev->Release();
        InterlockedDecrement(&g_dllRefs);
    }

    // IUnknown
    STDMETHODIMP_(ULONG) AddRef() override { return (ULONG)InterlockedIncrement(&m_ref); }
    STDMETHODIMP_(ULONG) Release() override {
        LONG r = InterlockedDecrement(&m_ref);
        if (r == 0) delete this;
        return (ULONG)r;
    }
    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(ICredentialProviderCredential))) {
            *ppv = static_cast<ICredentialProviderCredential*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    // ICredentialProviderCredential
    STDMETHODIMP Advise(ICredentialProviderCredentialEvents* pcpce) override {
        if (m_ev) m_ev->Release();
        m_ev = pcpce;
        if (m_ev) m_ev->AddRef();
        return S_OK;
    }
    STDMETHODIMP UnAdvise() override {
        if (m_ev) { m_ev->Release(); m_ev = nullptr; }
        return S_OK;
    }
    STDMETHODIMP SetSelected(BOOL* pbAutoLogon) override {
        *pbAutoLogon = FALSE;
        return S_OK;
    }
    STDMETHODIMP SetDeselected() override { return S_OK; }

    STDMETHODIMP GetFieldState(DWORD id, CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
                               CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override {
        switch (id) {
            case F_TITLE:
                *pcpfs = CPFS_DISPLAY_IN_BOTH;
                *pcpfis = CPFIS_NONE;
                return S_OK;
            case F_STATUS:
                *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
                *pcpfis = CPFIS_NONE;
                return S_OK;
            case F_SUBMIT:
                *pcpfs = CPFS_DISPLAY_IN_SELECTED_TILE;
                *pcpfis = CPFIS_FOCUSED;
                return S_OK;
        }
        return E_INVALIDARG;
    }
    STDMETHODIMP GetStringValue(DWORD id, PWSTR* ppsz) override {
        switch (id) {
            case F_TITLE:
                return DupW(L"فتح بالبصمة من الموبايل", ppsz);
            case F_STATUS:
                return DupW(L"افتح تطبيق FingerKey على الموبايل واضغط «افتح اللاب»", ppsz);
        }
        return E_INVALIDARG;
    }
    STDMETHODIMP GetBitmapValue(DWORD, HBITMAP*) override { return E_NOTIMPL; }
    STDMETHODIMP GetCheckboxValue(DWORD, BOOL*, PWSTR*) override { return E_NOTIMPL; }
    STDMETHODIMP GetSubmitButtonValue(DWORD id, DWORD* pdwAdjacentTo) override {
        if (id != F_SUBMIT) return E_INVALIDARG;
        *pdwAdjacentTo = F_STATUS;
        return S_OK;
    }
    STDMETHODIMP GetComboBoxValueCount(DWORD, DWORD*, DWORD*) override { return E_NOTIMPL; }
    STDMETHODIMP GetComboBoxValueAt(DWORD, DWORD, PWSTR*) override { return E_NOTIMPL; }
    STDMETHODIMP SetStringValue(DWORD, PCWSTR) override { return E_NOTIMPL; }
    STDMETHODIMP SetCheckboxValue(DWORD, BOOL) override { return E_NOTIMPL; }
    STDMETHODIMP SetComboBoxSelectedValue(DWORD, DWORD) override { return E_NOTIMPL; }
    STDMETHODIMP CommandLinkClicked(DWORD) override { return E_NOTIMPL; }

    STDMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
                                  CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs, PWSTR* ppszStatus,
                                  CREDENTIAL_PROVIDER_STATUS_ICON* pcpsi) override {
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        *ppszStatus = nullptr;
        *pcpsi = CPSI_NONE;

        // one-shot: consume the "phone verified" flag, valid for 30 seconds
        ULONGLONG at = (ULONGLONG)InterlockedExchange64(&g_authedAt, 0);
        bool fresh = at != 0 && (GetTickCount64() - at) < 30000;
        if (!fresh) {
            DupW(L"لسه مفيش تأكيد من الموبايل. افتح التطبيق واضغط «افتح اللاب»", ppszStatus);
            *pcpsi = CPSI_WARNING;
            return S_OK;
        }

        Config cfg;
        std::wstring pw;
        if (!LoadConfig(cfg) || !DecryptPassword(cfg, pw)) {
            ZLog(L"GetSerialization: cannot load/decrypt config");
            DupW(L"مشكلة في بيانات الربط. شغّل fingerkey-setup تاني", ppszStatus);
            *pcpsi = CPSI_ERROR;
            return S_OK;
        }

        ULONG pkg = 0;
        BYTE* bytes = nullptr;
        DWORD cb = 0;
        HRESULT hr = E_FAIL;
        if (NegotiatePackage(&pkg)) hr = PackCredential(m_cpus, cfg.domain, cfg.user, pw, &bytes, &cb);
        if (!pw.empty()) SecureZeroMemory(&pw[0], pw.size() * sizeof(wchar_t));
        if (FAILED(hr)) {
            ZLog(L"GetSerialization: pack failed 0x%08X", (unsigned)hr);
            DupW(L"فشل تجهيز بيانات الدخول", ppszStatus);
            *pcpsi = CPSI_ERROR;
            return S_OK;
        }

        pcpcs->clsidCredentialProvider = CLSID_FingerKeyProvider;
        pcpcs->rgbSerialization = bytes;
        pcpcs->cbSerialization = cb;
        pcpcs->ulAuthenticationPackage = pkg;
        *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
        ZLog(L"GetSerialization: credentials submitted");
        return S_OK;
    }

    STDMETHODIMP ReportResult(NTSTATUS ntsStatus, NTSTATUS ntsSubstatus, PWSTR* ppszStatus,
                              CREDENTIAL_PROVIDER_STATUS_ICON* pcpsi) override {
        ZLog(L"ReportResult: status=0x%08X substatus=0x%08X", (unsigned)ntsStatus, (unsigned)ntsSubstatus);
        *ppszStatus = nullptr;
        *pcpsi = CPSI_NONE;
        return S_OK;
    }

private:
    LONG m_ref = 1;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO m_cpus;
    ICredentialProviderCredentialEvents* m_ev = nullptr;
};

// ------------------------------------------------------------ provider
class ZProvider : public ICredentialProvider {
public:
    ZProvider() {
        InitializeCriticalSection(&m_cs);
        InterlockedIncrement(&g_dllRefs);
    }
    virtual ~ZProvider() {
        StopThread();
        if (m_ev) m_ev->Release();
        if (m_cred) m_cred->Release();
        DeleteCriticalSection(&m_cs);
        InterlockedDecrement(&g_dllRefs);
    }

    STDMETHODIMP_(ULONG) AddRef() override { return (ULONG)InterlockedIncrement(&m_ref); }
    STDMETHODIMP_(ULONG) Release() override {
        LONG r = InterlockedDecrement(&m_ref);
        if (r == 0) delete this;
        return (ULONG)r;
    }
    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(ICredentialProvider))) {
            *ppv = static_cast<ICredentialProvider*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    STDMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD) override {
        if (cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION) return E_NOTIMPL;
        m_cpus = cpus;
        Config cfg;
        if (!LoadConfig(cfg)) {
            ZLog(L"SetUsageScenario: no config (not enrolled) - provider stays hidden");
            return S_OK;
        }
        if (!m_cred) m_cred = new (std::nothrow) ZCredential(cpus);
        return S_OK;
    }
    STDMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION*) override {
        return E_NOTIMPL;
    }

    STDMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override {
        EnterCriticalSection(&m_cs);
        if (m_ev) m_ev->Release();
        m_ev = pcpe;
        if (m_ev) m_ev->AddRef();
        m_ctx = upAdviseContext;
        LeaveCriticalSection(&m_cs);
        if (m_cred) StartThread();
        return S_OK;
    }
    STDMETHODIMP UnAdvise() override {
        StopThread();
        EnterCriticalSection(&m_cs);
        if (m_ev) { m_ev->Release(); m_ev = nullptr; }
        LeaveCriticalSection(&m_cs);
        return S_OK;
    }

    STDMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override {
        *pdwCount = F_COUNT;
        return S_OK;
    }
    STDMETHODIMP GetFieldDescriptorAt(DWORD idx, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override {
        if (idx >= F_COUNT || !ppcpfd) return E_INVALIDARG;
        CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* d = static_cast<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*>(
            CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR)));
        if (!d) return E_OUTOFMEMORY;
        ZeroMemory(d, sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR));
        d->dwFieldID = kFields[idx].id;
        d->cpft = kFields[idx].type;
        HRESULT hr = DupW(kFields[idx].label, &d->pszLabel);
        if (FAILED(hr)) { CoTaskMemFree(d); return hr; }
        *ppcpfd = d;
        return S_OK;
    }

    STDMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override {
        *pdwCount = m_cred ? 1 : 0;
        *pdwDefault = CREDENTIAL_PROVIDER_NO_DEFAULT;
        *pbAutoLogonWithDefault = FALSE;
        if (m_cred && InterlockedExchange(&m_autoLogon, 0) == 1) {
            *pdwDefault = 0;
            *pbAutoLogonWithDefault = TRUE;
        }
        return S_OK;
    }
    STDMETHODIMP GetCredentialAt(DWORD idx, ICredentialProviderCredential** ppcpc) override {
        if (idx != 0 || !m_cred || !ppcpc) return E_INVALIDARG;
        return m_cred->QueryInterface(__uuidof(ICredentialProviderCredential), reinterpret_cast<void**>(ppcpc));
    }

private:
    void StartThread() {
        if (m_thread) return;
        m_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!m_stop) return;
        m_thread = CreateThread(nullptr, 0, &ZProvider::ThreadProc, this, 0, nullptr);
        if (!m_thread) { CloseHandle(m_stop); m_stop = nullptr; }
    }
    void StopThread() {
        if (!m_thread) return;
        SetEvent(m_stop);
        if (WaitForSingleObject(m_thread, 4000) == WAIT_OBJECT_0) {
            CloseHandle(m_thread);
            CloseHandle(m_stop);
        }  // else: leak the handles rather than risk a crash
        m_thread = nullptr;
        m_stop = nullptr;
    }
    static DWORD WINAPI ThreadProc(LPVOID p) {
        static_cast<ZProvider*>(p)->ListenLoop();
        return 0;
    }

    void ListenLoop() {
        BtListener bt;
        // Bluetooth may not be ready yet at boot / after resume: retry until it is.
        while (WaitForSingleObject(m_stop, 0) != WAIT_OBJECT_0) {
            if (bt.Start()) break;
            if (WaitForSingleObject(m_stop, 5000) == WAIT_OBJECT_0) return;
        }
        ZLog(L"Listening for phone over Bluetooth");
        while (WaitForSingleObject(m_stop, 0) != WAIT_OBJECT_0) {
            SOCKET c = bt.Accept(1000, m_stop);
            if (c == INVALID_SOCKET) continue;
            bool ok = HandleClient(c);
            shutdown(c, SD_SEND);
            closesocket(c);
            if (ok) NotifyAuthenticated();
        }
        bt.Stop();
    }

    bool HandleClient(SOCKET c) {
        Config cfg;
        if (!LoadConfig(cfg)) return false;
        BYTE nonce[zproto::NONCE_LEN];
        if (!RandomBytes(nonce, sizeof(nonce))) return false;
        if (!SendFrame(c, zproto::CHALLENGE, nonce, sizeof(nonce))) return false;

        BYTE type = 0;
        std::vector<BYTE> pl;
        if (!RecvFrame(c, type, pl, 60000, m_stop) || type != zproto::RESPONSE) {
            ZLog(L"Phone: no valid response");
            return false;
        }
        std::vector<BYTE> msg;
        const char* prefix = zproto::SignPrefix();
        msg.insert(msg.end(), prefix, prefix + strlen(prefix));
        msg.insert(msg.end(), nonce, nonce + sizeof(nonce));
        bool ok = VerifyP256(cfg.pubkey, msg.data(), (ULONG)msg.size(), pl.data(), pl.size());
        BYTE r = ok ? 1 : 0;
        SendFrame(c, zproto::RESULT, &r, 1);
        ZLog(ok ? L"Phone verified OK" : L"Phone signature INVALID");
        return ok;
    }

    void NotifyAuthenticated() {
        InterlockedExchange64(&g_authedAt, (LONG64)GetTickCount64());
        InterlockedExchange(&m_autoLogon, 1);
        ICredentialProviderEvents* ev = nullptr;
        UINT_PTR ctx = 0;
        EnterCriticalSection(&m_cs);
        if (m_ev) { ev = m_ev; ev->AddRef(); ctx = m_ctx; }
        LeaveCriticalSection(&m_cs);
        if (ev) {  // call outside the lock: LogonUI may re-enter us synchronously
            ev->CredentialsChanged(ctx);
            ev->Release();
        }
    }

    LONG m_ref = 1;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO m_cpus = CPUS_INVALID;
    ICredentialProviderEvents* m_ev = nullptr;
    UINT_PTR m_ctx = 0;
    ZCredential* m_cred = nullptr;
    volatile LONG m_autoLogon = 0;
    CRITICAL_SECTION m_cs;
    HANDLE m_thread = nullptr;
    HANDLE m_stop = nullptr;
};

// ------------------------------------------------------------ COM boilerplate
class ZFactory : public IClassFactory {
public:
    STDMETHODIMP_(ULONG) AddRef() override { return 2; }
    STDMETHODIMP_(ULONG) Release() override { return 1; }
    STDMETHODIMP QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (IsEqualIID(riid, __uuidof(IUnknown)) || IsEqualIID(riid, __uuidof(IClassFactory))) {
            *ppv = static_cast<IClassFactory*>(this);
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    STDMETHODIMP CreateInstance(IUnknown* outer, REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        *ppv = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        ZProvider* p = new (std::nothrow) ZProvider();
        if (!p) return E_OUTOFMEMORY;
        HRESULT hr = p->QueryInterface(riid, ppv);
        p->Release();
        return hr;
    }
    STDMETHODIMP LockServer(BOOL lock) override {
        if (lock) InterlockedIncrement(&g_dllRefs); else InterlockedDecrement(&g_dllRefs);
        return S_OK;
    }
};

static ZFactory g_factory;

STDAPI DllGetClassObject(REFCLSID rclsid, REFIID riid, LPVOID* ppv) {
    if (!ppv) return E_POINTER;
    *ppv = nullptr;
    if (!IsEqualCLSID(rclsid, CLSID_FingerKeyProvider)) return CLASS_E_CLASSNOTAVAILABLE;
    return g_factory.QueryInterface(riid, ppv);
}

STDAPI DllCanUnloadNow() { return g_dllRefs == 0 ? S_OK : S_FALSE; }

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_module = h;
        DisableThreadLibraryCalls(h);
    }
    return TRUE;
}
