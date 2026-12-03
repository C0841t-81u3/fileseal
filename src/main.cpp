// fileseal — CLI file integrity & encryption utility, built on OpenSSL's EVP API
// GUI frontend (Dear ImGui, drag-and-drop) is wired up in CMakeLists.txt behind
// -DBUILD_GUI=ON but not yet implemented — this binary is the working CLI core.

#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> readFile(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open file: " + path);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
}

void writeFile(const std::string& path, const std::vector<uint8_t>& data) {
    std::ofstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot write file: " + path);
    f.write(reinterpret_cast<const char*>(data.data()), (std::streamsize)data.size());
}

std::string toHex(const uint8_t* data, size_t len) {
    std::ostringstream oss;
    for (size_t i = 0; i < len; ++i) oss << std::hex << std::setw(2) << std::setfill('0') << (int)data[i];
    return oss.str();
}

std::string sha256File(const std::string& path) {
    auto data = readFile(path);
    uint8_t hash[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_MD_CTX_new failed");
    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(ctx, data.data(), data.size()) != 1 ||
        EVP_DigestFinal_ex(ctx, hash, &len) != 1) {
        EVP_MD_CTX_free(ctx);
        throw std::runtime_error("SHA-256 digest failed");
    }
    EVP_MD_CTX_free(ctx);
    return toHex(hash, len);
}

// Derive a 256-bit key from a password with a random salt via PBKDF2.
std::vector<uint8_t> deriveKey(const std::string& password, const uint8_t* salt, size_t saltLen) {
    std::vector<uint8_t> key(32);
    if (PKCS5_PBKDF2_HMAC(password.c_str(), (int)password.size(), salt, (int)saltLen, 100000,
                            EVP_sha256(), (int)key.size(), key.data()) != 1)
        throw std::runtime_error("key derivation failed");
    return key;
}

// File layout: [16-byte salt][16-byte IV][ciphertext...]
void encryptFile(const std::string& inPath, const std::string& outPath, const std::string& password) {
    auto plaintext = readFile(inPath);

    uint8_t salt[16], iv[16];
    if (RAND_bytes(salt, sizeof(salt)) != 1 || RAND_bytes(iv, sizeof(iv)) != 1)
        throw std::runtime_error("RAND_bytes failed");

    auto key = deriveKey(password, salt, sizeof(salt));

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptInit failed");
    }

    std::vector<uint8_t> ciphertext(plaintext.size() + EVP_CIPHER_block_size(EVP_aes_256_cbc()));
    int outLen1 = 0, outLen2 = 0;
    if (EVP_EncryptUpdate(ctx, ciphertext.data(), &outLen1, plaintext.data(), (int)plaintext.size()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptUpdate failed");
    }
    if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + outLen1, &outLen2) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("EncryptFinal failed");
    }
    ciphertext.resize(outLen1 + outLen2);
    EVP_CIPHER_CTX_free(ctx);

    std::vector<uint8_t> out;
    out.insert(out.end(), salt, salt + sizeof(salt));
    out.insert(out.end(), iv, iv + sizeof(iv));
    out.insert(out.end(), ciphertext.begin(), ciphertext.end());
    writeFile(outPath, out);
}

void decryptFile(const std::string& inPath, const std::string& outPath, const std::string& password) {
    auto blob = readFile(inPath);
    if (blob.size() < 32) throw std::runtime_error("file too small to be a fileseal archive");

    const uint8_t* salt = blob.data();
    const uint8_t* iv = blob.data() + 16;
    const uint8_t* ciphertext = blob.data() + 32;
    size_t ciphertextLen = blob.size() - 32;

    auto key = deriveKey(password, salt, 16);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("EVP_CIPHER_CTX_new failed");
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, key.data(), iv) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("DecryptInit failed");
    }

    std::vector<uint8_t> plaintext(ciphertextLen + EVP_CIPHER_block_size(EVP_aes_256_cbc()));
    int outLen1 = 0, outLen2 = 0;
    if (EVP_DecryptUpdate(ctx, plaintext.data(), &outLen1, ciphertext, (int)ciphertextLen) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("DecryptUpdate failed");
    }
    if (EVP_DecryptFinal_ex(ctx, plaintext.data() + outLen1, &outLen2) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        throw std::runtime_error("DecryptFinal failed — wrong password or corrupted file");
    }
    plaintext.resize(outLen1 + outLen2);
    EVP_CIPHER_CTX_free(ctx);

    writeFile(outPath, plaintext);
}

void printUsage() {
    std::cout << "fileseal — file integrity & encryption utility (OpenSSL EVP)\n\n"
                  "Usage:\n"
                  "  fileseal hash <file>\n"
                  "  fileseal verify <file> <expected-sha256>\n"
                  "  fileseal encrypt <file> <password> --out <file.sealed>\n"
                  "  fileseal decrypt <file.sealed> <password> --out <file>\n";
}

std::string argStr(const std::vector<std::string>& args, const std::string& flag,
                    const std::string& def) {
    for (size_t i = 0; i + 1 < args.size(); ++i)
        if (args[i] == flag) return args[i + 1];
    return def;
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty()) {
        printUsage();
        return 1;
    }
    try {
        if (args[0] == "hash" && args.size() >= 2) {
            std::cout << sha256File(args[1]) << "  " << args[1] << "\n";
        } else if (args[0] == "verify" && args.size() >= 3) {
            std::string actual = sha256File(args[1]);
            bool match = actual == args[2];
            std::cout << (match ? "OK — hash matches\n" : "MISMATCH\n");
            std::cout << "expected: " << args[2] << "\n";
            std::cout << "actual  : " << actual << "\n";
            return match ? 0 : 1;
        } else if (args[0] == "encrypt" && args.size() >= 3) {
            std::string out = argStr(args, "--out", args[1] + ".sealed");
            encryptFile(args[1], out, args[2]);
            std::cout << "Encrypted -> " << out << "\n";
        } else if (args[0] == "decrypt" && args.size() >= 3) {
            std::string out = argStr(args, "--out", args[1] + ".decrypted");
            decryptFile(args[1], out, args[2]);
            std::cout << "Decrypted -> " << out << "\n";
        } else {
            printUsage();
            return 1;
        }
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
