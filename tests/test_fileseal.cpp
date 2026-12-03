#include "fileseal/crypto.hpp"

#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

namespace fs = std::filesystem;

int main() {
    fs::path tmp = "/tmp/fileseal_unit_test";
    fs::remove_all(tmp);
    fs::create_directories(tmp / "sub");

    fs::path plain = tmp / "secret.txt";
    fs::path sealed = tmp / "secret.sealed";
    fs::path restored = tmp / "secret.out";
    fs::path subfile = tmp / "sub" / "data.txt";
    fs::path manifest = tmp / "manifest.sha256";

    {
        std::ofstream f(plain);
        f << "Top secret payload for AES-256-GCM test!";
        std::ofstream g(subfile);
        g << "nested file content";
    }

    // 1. Streaming SHA-256 + case-insensitive verify
    std::string h = fileseal::sha256File(plain.string());
    assert(h.size() == 64);
    std::string upper = h;
    for (auto& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    assert(fileseal::verifySha256File(plain.string(), upper));

    // 2. AES-256-GCM round-trip
    fileseal::encryptFileGcm(plain.string(), sealed.string(), "s3cr3t-pass!");
    fileseal::decryptFile(sealed.string(), restored.string(), "s3cr3t-pass!");
    assert(fileseal::sha256File(restored.string()) == h);

    // 3. Wrong password rejection
    bool caughtWrongPw = false;
    try {
        fileseal::decryptFile(sealed.string(), restored.string(), "wrong-pass");
    } catch (...) {
        caughtWrongPw = true;
    }
    assert(caughtWrongPw);

    // 4. Ciphertext tampering detection (GCM auth tag check!)
    {
        std::fstream f(sealed, std::ios::binary | std::ios::in | std::ios::out);
        f.seekg(34);
        char b = 0;
        f.get(b);
        b ^= 0xFF;
        f.seekp(34);
        f.put(b);
    }
    bool caughtTamper = false;
    try {
        fileseal::decryptFile(sealed.string(), restored.string(), "s3cr3t-pass!");
    } catch (...) {
        caughtTamper = true;
    }
    assert(caughtTamper);

    // 5. Batch directory manifest hashing & verification
    auto entries = fileseal::hashDirectory(tmp.string());
    assert(entries.size() >= 2);
    fileseal::writeManifest(manifest.string(), entries);
    auto rep = fileseal::verifyDirectory(tmp.string(), manifest.string());
    assert(rep.allOk() && rep.okCount == entries.size());

    fs::remove_all(tmp);
    std::cout << "fileseal_tests: ALL PASSED\n";
    return 0;
}
