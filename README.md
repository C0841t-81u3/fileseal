# fileseal

A file integrity and authenticated encryption utility built on OpenSSL's EVP
API — streaming SHA-256 hashing, constant-time hash verification, batch
directory manifests, and **AES-256-GCM** authenticated encryption with
PBKDF2-HMAC-SHA256 (200,000 rounds). Includes both a CLI (`fileseal`) and a
Dear ImGui drag-and-drop desktop frontend (`fileseal-gui`).

## Features
- `hash` / `verify` — streaming SHA-256 hashing and case-insensitive constant-time verification
- `hash-dir` / `verify-dir` — recursive directory SHA-256 manifest generation and verification
- `encrypt` / `decrypt` — authenticated **AES-256-GCM** (`[4B "FSL2"][16B salt][12B nonce][ciphertext][16B GCM tag]`) with tamper detection and backward-compatible legacy CBC decryption
- **Dear ImGui GUI (`fileseal-gui`)**: native GLFW drag-and-drop window for hashing, verification, and encryption/decryption

## Build
Requires OpenSSL (`libssl-dev`).
```bash
cmake -S . -B build
cmake --build build
ctest --test-dir build --output-on-failure
```

### Build with Dear ImGui GUI
Requires `libglfw3-dev` and OpenGL (`libgl-dev`).
```bash
cmake -S . -B build -DBUILD_GUI=ON
cmake --build build
./build/fileseal-gui
```

## License
MIT — see [LICENSE](LICENSE).
