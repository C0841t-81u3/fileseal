#include "fileseal/crypto.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sstream>
#include <stdexcept>

namespace fs = std::filesystem;

namespace fileseal {

namespace {

constexpr char kMagicV2[4] = {'F', 'S', 'L', '2'};
constexpr int kPbkdf2RoundsV2 = 200000;
constexpr int kPbkdf2RoundsV1 = 100000;
constexpr size_t kChunkSize = 65536;

std::string toLowerHex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    for (size_t i = 0; i < len; ++i) {
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(data[i]);
    }
    return oss.str();
}

std::string normalizeHex(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (!std::isspace(c)) out += static_cast<char>(std::tolower(c));
    }
    return out;
}

std::vector<uint8_t> readAll(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open file: " + path);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
}

void writeAll(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) throw std::runtime_error("cannot write file: " + path);
    if (!data.empty()) {
        f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }
    f.flush();
    if (!f.good()) throw std::runtime_error("I/O error writing file: " + path);
}

std::vector<uint8_t> deriveKey(const std::string& password, const uint8_t* salt, size_t saltLen, int rounds) {
    std::vector<uint8_t> key(32);
    if (PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()),
                          salt, static_cast<int>(saltLen), rounds,
                          EVP_sha256(), static_cast<int>(key.size()), key.data()) != 1) {
        throw std::runtime_error("PBKDF2 key derivation failed");
    }
    return key;
}

void decryptLegacyCbc(const std::vector<uint8_t>& blob, const std::string& outPath, const std::string& password) {
    if (blob.size() < 32) throw std::runtime_error("file too small to be a fileseal archive");
    const uint8_t* salt = blob.data();
    const uint8_t* iv = blob.data() + 16;
    const uint8_t* ct = blob.data() + 32;
    size_t ctLen = blob.size() - 32;

    auto key = deriveKey(password, salt, 16, kPbkdf2RoundsV1);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { OPENSSL_cleanse(key.data(), key.size()); throw std::runtime_error("EVP_CIPHER_CTX_new failed"); }

    std::vector<uint8_t> pt(ctLen + EVP_CIPHER_block_size(EVP_aes_256_cbc()));
    int len1 = 0, len2 = 0;
    bool ok = (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv) == 1) &&
              (EVP_DecryptUpdate(ctx, pt.data(), &len1, ct, static_cast<int>(ctLen)) == 1) &&
              (EVP_DecryptFinal_ex(ctx, pt.data() + len1, &len2) == 1);
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(key.data(), key.size());
    if (!ok) throw std::runtime_error("decryption failed — wrong password or corrupted file");
    pt.resize(static_cast<size_t>(len1 + len2));
    writeAll(outPath, pt);
}

}  // namespace

std::string sha256File(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open file: " + path);

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_MD_CTX_new failed");
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("EVP_DigestInit_ex failed");
    }

    std::vector<char> buf(kChunkSize);
    while (f) {
        f.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        std::streamsize got = f.gcount();
        if (got > 0) {
            if (EVP_DigestUpdate(ctx, buf.data(), static_cast<size_t>(got)) != 1) {
                EVP_MD_CTX_free(ctx);
                throw std::runtime_error("EVP_DigestUpdate failed");
            }
        }
    }

    uint8_t hash[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (EVP_DigestFinal_ex(ctx, hash, &len) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("EVP_DigestFinal_ex failed");
    }
    EVP_MD_CTX_free(ctx);
    return toLowerHex(hash, len);
}

bool verifySha256File(const std::string& path, const std::string& expectedHex, std::string* actualOut) {
    std::string actual = sha256File(path);
    if (actualOut) *actualOut = actual;
    std::string expected = normalizeHex(expectedHex);
    if (actual.size() != expected.size()) return false;
    return CRYPTO_memcmp(actual.data(), expected.data(), actual.size()) == 0;
}

void encryptFileGcm(const std::string& inPath, const std::string& outPath, const std::string& password) {
    auto pt = readAll(inPath);
    uint8_t salt[16], nonce[12];
    if (RAND_bytes(salt, sizeof(salt)) != 1 || RAND_bytes(nonce, sizeof(nonce)) != 1) {
        throw std::runtime_error("RAND_bytes failed");
    }

    auto key = deriveKey(password, salt, sizeof(salt), kPbkdf2RoundsV2);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) { OPENSSL_cleanse(key.data(), key.size()); throw std::runtime_error("EVP_CIPHER_CTX_new failed"); }

    uint8_t header[32];
    std::memcpy(header, kMagicV2, 4);
    std::memcpy(header + 4, salt, 16);
    std::memcpy(header + 20, nonce, 12);

    std::vector<uint8_t> ct(pt.size());
    uint8_t tag[16];
    int len = 0, aadLen = 0, finalLen = 0;

    bool ok = (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1) &&
              (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, sizeof(nonce), nullptr) == 1) &&
              (EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce) == 1) &&
              (EVP_EncryptUpdate(ctx, nullptr, &aadLen, header, sizeof(header)) == 1);

    size_t offset = 0;
    size_t outPos = 0;
    while (ok && offset < pt.size()) {
        int chunk = static_cast<int>(std::min<size_t>(kChunkSize, pt.size() - offset));
        ok = (EVP_EncryptUpdate(ctx, ct.data() + outPos, &len, pt.data() + offset, chunk) == 1);
        offset += static_cast<size_t>(chunk);
        outPos += static_cast<size_t>(len);
    }

    if (ok) {
        ok = (EVP_EncryptFinal_ex(ctx, ct.data() + outPos, &finalLen) == 1) &&
             (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, sizeof(tag), tag) == 1);
        outPos += static_cast<size_t>(finalLen);
    }

    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(key.data(), key.size());
    if (!ok) throw std::runtime_error("AES-256-GCM encryption failed");

    ct.resize(outPos);
    std::vector<uint8_t> out;
    out.reserve(sizeof(header) + ct.size() + sizeof(tag));
    out.insert(out.end(), header, header + sizeof(header));
    out.insert(out.end(), ct.begin(), ct.end());
    out.insert(out.end(), tag, tag + sizeof(tag));
    writeAll(outPath, out);
}

void decryptFile(const std::string& inPath, const std::string& outPath, const std::string& password) {
    auto blob = readAll(inPath);
    if (blob.size() >= 48 && std::memcmp(blob.data(), kMagicV2, 4) == 0) {
        const uint8_t* header = blob.data();
        const uint8_t* salt = blob.data() + 4;
        const uint8_t* nonce = blob.data() + 20;
        const uint8_t* ct = blob.data() + 32;
        size_t ctLen = blob.size() - 48;
        const uint8_t* tag = blob.data() + blob.size() - 16;

        auto key = deriveKey(password, salt, 16, kPbkdf2RoundsV2);
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) { OPENSSL_cleanse(key.data(), key.size()); throw std::runtime_error("EVP_CIPHER_CTX_new failed"); }

        std::vector<uint8_t> pt(ctLen);
        int aadLen = 0, len = 0, finalLen = 0;
        bool ok = (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1) &&
                  (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1) &&
                  (EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce) == 1) &&
                  (EVP_DecryptUpdate(ctx, nullptr, &aadLen, header, 32) == 1);

        size_t offset = 0, outPos = 0;
        while (ok && offset < ctLen) {
            int chunk = static_cast<int>(std::min<size_t>(kChunkSize, ctLen - offset));
            ok = (EVP_DecryptUpdate(ctx, pt.data() + outPos, &len, ct + offset, chunk) == 1);
            offset += static_cast<size_t>(chunk);
            outPos += static_cast<size_t>(len);
        }

        if (ok) {
            ok = (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<uint8_t*>(tag)) == 1) &&
                 (EVP_DecryptFinal_ex(ctx, pt.data() + outPos, &finalLen) == 1);
            outPos += static_cast<size_t>(finalLen);
        }

        EVP_CIPHER_CTX_free(ctx);
        OPENSSL_cleanse(key.data(), key.size());
        if (!ok) {
            throw std::runtime_error("authentication failed — wrong password or tampered/corrupted file");
        }
        pt.resize(outPos);
        writeAll(outPath, pt);
    } else {
        decryptLegacyCbc(blob, outPath, password);
    }
}

std::vector<std::pair<std::string, std::string>> hashDirectory(const std::string& dirPath) {
    fs::path root(dirPath);
    if (!fs::exists(root) || !fs::is_directory(root)) {
        throw std::runtime_error("not a directory: " + dirPath);
    }
    std::vector<std::pair<std::string, std::string>> entries;
    for (const auto& entry : fs::recursive_directory_iterator(root)) {
        if (!entry.is_regular_file()) continue;
        std::string rel = fs::relative(entry.path(), root).generic_string();
        entries.emplace_back(rel, sha256File(entry.path().string()));
    }
    std::sort(entries.begin(), entries.end());
    return entries;
}

void writeManifest(const std::string& manifestPath,
                   const std::vector<std::pair<std::string, std::string>>& entries) {
    std::ofstream out(manifestPath, std::ios::trunc);
    if (!out) throw std::runtime_error("cannot write manifest: " + manifestPath);
    for (const auto& [rel, hash] : entries) {
        out << hash << "  " << rel << "\n";
    }
    if (!out.good()) throw std::runtime_error("failed writing manifest: " + manifestPath);
}

DirVerifyReport verifyDirectory(const std::string& dirPath, const std::string& manifestPath) {
    fs::path root(dirPath);
    std::ifstream in(manifestPath);
    if (!in) throw std::runtime_error("cannot open manifest: " + manifestPath);
    DirVerifyReport rep;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        auto sep = line.find("  ");
        if (sep == std::string::npos) continue;
        std::string expected = line.substr(0, sep);
        std::string rel = line.substr(sep + 2);
        fs::path full = root / rel;
        if (!fs::exists(full)) {
            rep.missingCount++;
            rep.details.push_back("MISSING  " + rel);
            continue;
        }
        if (verifySha256File(full.string(), expected)) {
            rep.okCount++;
        } else {
            rep.mismatchCount++;
            rep.details.push_back("MISMATCH " + rel);
        }
    }
    return rep;
}

}  // namespace fileseal
