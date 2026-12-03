#pragma once

#include <string>
#include <utility>
#include <vector>

namespace fileseal {

struct DirVerifyReport {
    size_t okCount = 0;
    size_t mismatchCount = 0;
    size_t missingCount = 0;
    std::vector<std::string> details;
    bool allOk() const { return mismatchCount == 0 && missingCount == 0; }
};

std::string sha256File(const std::string& path);
bool verifySha256File(const std::string& path, const std::string& expectedHex, std::string* actualOut = nullptr);

// Authenticated AES-256-GCM encryption (format v2: "FSL2" + 16B salt + 12B nonce + ciphertext + 16B tag)
void encryptFileGcm(const std::string& inPath, const std::string& outPath, const std::string& password);

// Decrypts both v2 (AES-256-GCM) and legacy v1 (AES-256-CBC) archives
void decryptFile(const std::string& inPath, const std::string& outPath, const std::string& password);

// Batch directory hashing & manifest verification
std::vector<std::pair<std::string, std::string>> hashDirectory(const std::string& dirPath);
void writeManifest(const std::string& manifestPath,
                   const std::vector<std::pair<std::string, std::string>>& entries);
DirVerifyReport verifyDirectory(const std::string& dirPath, const std::string& manifestPath);

}  // namespace fileseal
