# fileseal

A file integrity and encryption utility built on OpenSSL's EVP API —
SHA-256 hashing, hash verification, and AES-256-CBC encryption with
PBKDF2 (100,000 rounds) key derivation from a password. The CLI is fully
functional today, verified with a full encrypt→decrypt round trip and
wrong-password rejection; a Dear ImGui drag-and-drop GUI is the next
milestone.

## Features (CLI, working now)
- `hash` — SHA-256 of a file
- `verify` — compare a file's hash against an expected value
- `encrypt` / `decrypt` — AES-256-CBC with a random salt + IV per file
  (format: `[16-byte salt][16-byte IV][ciphertext]`), password-derived key
  via PBKDF2-HMAC-SHA256

## Build
Requires OpenSSL (`apt install libssl-dev`, `brew install openssl`, or the
vcpkg/Conan equivalent).
```bash
cmake -S . -B build
cmake --build build
./build/fileseal hash document.pdf
./build/fileseal encrypt document.pdf "a strong passphrase" --out document.sealed
./build/fileseal decrypt document.sealed "a strong passphrase" --out document.pdf
```

### GUI build (in progress)
```bash
cmake -S . -B build -DBUILD_GUI=ON
```
This fetches [Dear ImGui](https://github.com/ocornut/imgui) via CMake
`FetchContent` so the GUI target has a base to build from. The
drag-and-drop window itself is not implemented yet — see the `TODO` in
`CMakeLists.txt`.

## Usage
```bash
fileseal hash <file>
fileseal verify <file> <expected-sha256>
fileseal encrypt <file> <password> --out <file.sealed>
fileseal decrypt <file.sealed> <password> --out <file>
```

## Security notes
This is a portfolio/learning project, not an audited cryptographic tool.
AES-256-CBC without an HMAC is vulnerable to ciphertext tampering —
adding an authenticated mode (AES-GCM) or an HMAC-then-encrypt scheme is
on the roadmap before this should be trusted with anything sensitive.

## Roadmap
- [ ] Switch to AES-256-GCM (authenticated encryption)
- [ ] Dear ImGui drag-and-drop window (GLFW file-drop callback)
- [ ] Batch mode for hashing/verifying whole directories

## License
MIT (suggested — add a LICENSE file before publishing).
# fileseal
# fileseal
