// fileseal — CLI file integrity & AES-256-GCM encryption utility (OpenSSL EVP)

#include "fileseal/crypto.hpp"

#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

std::string argStr(const std::vector<std::string>& args, const std::string& flag, const std::string& def) {
    for (size_t i = 0; i + 1 < args.size(); ++i)
        if (args[i] == flag) return args[i + 1];
    return def;
}

void printUsage() {
    std::cout << "fileseal — SHA-256 integrity & AES-256-GCM encryption utility (OpenSSL)\n\n"
                 "Usage:\n"
                 "  fileseal hash <file>\n"
                 "  fileseal verify <file> <expected-sha256>\n"
                 "  fileseal hash-dir <dir> [--out manifest.sha256]\n"
                 "  fileseal verify-dir <dir> <manifest.sha256>\n"
                 "  fileseal encrypt <file> <password> [--out <file.sealed>]\n"
                 "  fileseal decrypt <file.sealed> <password> [--out <file>]\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<std::string> args(argv + 1, argv + argc);
    if (args.empty() || args[0] == "--help" || args[0] == "-h") {
        printUsage();
        return args.empty() ? 1 : 0;
    }

    try {
        if (args[0] == "hash" && args.size() >= 2) {
            std::cout << fileseal::sha256File(args[1]) << "  " << args[1] << "\n";
        } else if (args[0] == "verify" && args.size() >= 3) {
            std::string actual;
            bool match = fileseal::verifySha256File(args[1], args[2], &actual);
            std::cout << (match ? "OK — hash matches\n" : "MISMATCH\n");
            std::cout << "expected: " << args[2] << "\n";
            std::cout << "actual  : " << actual << "\n";
            return match ? 0 : 1;
        } else if (args[0] == "hash-dir" && args.size() >= 2) {
            auto entries = fileseal::hashDirectory(args[1]);
            std::string out = argStr(args, "--out", "");
            if (!out.empty()) {
                fileseal::writeManifest(out, entries);
                std::cout << "Wrote " << entries.size() << " SHA-256 entries to " << out << "\n";
            } else {
                for (const auto& [rel, h] : entries) std::cout << h << "  " << rel << "\n";
            }
        } else if (args[0] == "verify-dir" && args.size() >= 3) {
            auto rep = fileseal::verifyDirectory(args[1], args[2]);
            for (const auto& d : rep.details) std::cout << d << "\n";
            std::cout << "Verified: " << rep.okCount << " OK, " << rep.mismatchCount
                      << " mismatch, " << rep.missingCount << " missing\n";
            return rep.allOk() ? 0 : 1;
        } else if (args[0] == "encrypt" && args.size() >= 3) {
            std::string out = argStr(args, "--out", args[1] + ".sealed");
            fileseal::encryptFileGcm(args[1], out, args[2]);
            std::cout << "Encrypted (AES-256-GCM) -> " << out << "\n";
        } else if (args[0] == "decrypt" && args.size() >= 3) {
            std::string out = argStr(args, "--out", args[1] + ".decrypted");
            fileseal::decryptFile(args[1], out, args[2]);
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
