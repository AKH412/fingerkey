<p align="center"><img src="assets/banner.png" alt="FingerKey" width="100%"></p>

# FingerKey

<p align="center"><img src="assets/demo.gif" alt="How FingerKey works (concept animation)" width="80%"></p>

Unlock your **Windows 10 11** PC with your **Android phone's fingerprint**, over **Bluetooth**.

> 🇪🇬 الشرح بالعربي: [README-AR.md](README-AR.md)

## How it works

1. The phone holds a private key (EC P-256) inside the **Android Keystore**. The key can only be used after a successful fingerprint scan, and it never leaves the phone.
2. When you tap *Unlock*, the PC sends a fresh random challenge over Bluetooth (RFCOMM).
3. You scan your fingerprint, the phone signs the challenge, and the PC verifies the signature against the public key stored when you paired.
4. If it is valid, a Windows **Credential Provider** submits your stored password and signs you in with the same account.

Your normal password / PIN sign-in keeps working next to it.

## What you get

| Part | Folder |
|------|--------|
| Android app (Kotlin) | `android/` |
| Windows Credential Provider (C++) | `windows/provider.cpp` |
| Windows setup / pairing tool | `windows/setup.cpp` |
| CI that builds everything | `.github/workflows/build.yml` |

Ready-made files are on the **Releases** page.

## Install

1. **Create a System Restore point** on the PC first.
2. Install the APK on the phone and pair the phone with the PC in Bluetooth settings.
3. Extract the Windows zip, right-click `fingerkey-setup.exe` → **Run as administrator**, choose `1`, enter your Windows account password.
4. Enter the 6-digit code shown on the PC into the app and press **Pair**.
5. Lock the PC (Win+L), wake the sign-in screen, then press **Unlock** in the app and scan your fingerprint.

Full step-by-step guide (Arabic): [README-AR.md](README-AR.md)

## ⚠️ Read before you use it

- **Experimental software.** It has only been tested on a small number of devices. Use it at your own risk.
- Your Windows password is stored **on the PC**, encrypted with Windows DPAPI (machine scope), in a folder readable only by SYSTEM and Administrators. **Anyone with administrator rights on the PC can recover it.** Turn on BitLocker.
- A bug in a credential provider can break the sign-in screen. If that happens, boot into **Safe Mode** (third-party providers are disabled there) and run `remove-provider.reg` or choose *Uninstall* in the setup tool.
- If you change your Windows password you must run the setup tool again.
- Adding or removing a fingerprint on the phone deliberately invalidates the key. Pair again.
- Binaries are **not code-signed**, so SmartScreen or antivirus may warn about them. You can read every line of source and build them yourself with GitHub Actions.
- Microsoft accounts: turn off *"Require Windows Hello sign-in for Microsoft accounts"* so the password option is available.

## Build it yourself

Fork the repo and run the **build** workflow in the *Actions* tab. It produces the APK (debug-signed) and the Windows files as artifacts.

## License

[MIT](LICENSE)
