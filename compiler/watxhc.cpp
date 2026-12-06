#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace fs = std::filesystem;
using Bytes = std::vector<unsigned char>;

static Bytes read_bytes(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open input: " + p.string());
    return Bytes(std::istreambuf_iterator<char>(f), {});
}

static void write_bytes(const fs::path& p, const Bytes& b) {
    std::ofstream f(p, std::ios::binary);
    if (!f) throw std::runtime_error("cannot create output: " + p.string());
    f.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size()));
    if (!f) throw std::runtime_error("failed writing output: " + p.string());
}

static std::string read_text(const fs::path& p) {
    auto b = read_bytes(p);
    return std::string(b.begin(), b.end());
}

static std::string ask_password() {
    std::string p;
    std::cerr << "WAT!XH passphrase: ";
    if (!std::getline(std::cin, p) || p.empty()) throw std::runtime_error("empty passphrase");
    return p;
}

static Bytes derive_key(const std::string& pass, const unsigned char* salt) {
    Bytes key(32);
    if (PKCS5_PBKDF2_HMAC(pass.data(), static_cast<int>(pass.size()), salt, 16, 300000, EVP_sha256(), 32, key.data()) != 1)
        throw std::runtime_error("key derivation failed");
    return key;
}

static Bytes seal_bytes(const Bytes& plain, const std::string& pass) {
    if (plain.size() > static_cast<size_t>(0x7fffffff)) throw std::runtime_error("source is too large");
    Bytes out(4 + 16 + 12 + 16 + plain.size() + 16);
    out[0] = 'W'; out[1] = 'X'; out[2] = 'E'; out[3] = '1';
    auto* salt = out.data() + 4;
    auto* nonce = out.data() + 20;
    auto* tag = out.data() + 32;
    if (RAND_bytes(salt, 16) != 1 || RAND_bytes(nonce, 12) != 1) throw std::runtime_error("secure random generation failed");
    auto key = derive_key(pass, salt);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("cipher initialization failed");
    int n = 0, total = 0;
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce) == 1 &&
              EVP_EncryptUpdate(ctx, out.data() + 48, &n, plain.data(), static_cast<int>(plain.size())) == 1;
    total = n;
    ok = ok && EVP_EncryptFinal_ex(ctx, out.data() + 48 + total, &n) == 1;
    total += n;
    ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(key.data(), key.size());
    if (!ok) throw std::runtime_error("encryption failed");
    out.resize(48 + static_cast<size_t>(total));
    return out;
}

static Bytes open_bytes(const Bytes& in, const std::string& pass) {
    if (in.size() < 48 || in[0] != 'W' || in[1] != 'X' || in[2] != 'E' || in[3] != '1')
        throw std::runtime_error("not a WAT!XH encrypted source (WXE1)");
    const auto* salt = in.data() + 4;
    const auto* nonce = in.data() + 20;
    const auto* tag = in.data() + 32;
    auto key = derive_key(pass, salt);
    Bytes plain(in.size() - 48 + 16);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw std::runtime_error("cipher initialization failed");
    int n = 0, total = 0;
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce) == 1 &&
              EVP_DecryptUpdate(ctx, plain.data(), &n, in.data() + 48, static_cast<int>(in.size() - 48)) == 1;
    total = n;
    ok = ok && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<unsigned char*>(tag)) == 1 &&
         EVP_DecryptFinal_ex(ctx, plain.data() + total, &n) == 1;
    total += n;
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(key.data(), key.size());
    if (!ok) throw std::runtime_error("wrong passphrase or damaged encrypted source");
    plain.resize(static_cast<size_t>(total));
    return plain;
}

static std::string unescape(const std::string& s) {
    std::string out;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] != '\\') { out.push_back(s[i]); continue; }
        if (++i == s.size()) throw std::runtime_error("unfinished escape sequence");
        switch (s[i]) {
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case '\\': out.push_back('\\'); break;
            case '"': out.push_back('"'); break;
            default: throw std::runtime_error("unsupported string escape");
        }
    }
    return out;
}

static std::string jau_string(const std::string& s) {
    std::ostringstream o;
    o << '"';
    for (unsigned char c : s) {
        switch (c) {
            case '\\': o << "\\\\"; break;
            case '"': o << "\\\""; break;
            case '\n': o << "\\n"; break;
            case '\r': o << "\\r"; break;
            case '\t': o << "\\t"; break;
            default:
                if (c < 32 || c >= 127) {
                    const char* h = "0123456789abcdef";
                    o << "\\x" << h[c >> 4] << h[c & 15];
                } else o << static_cast<char>(c);
        }
    }
    o << '"';
    return o.str();
}

static std::string compile_source(const std::string& source) {
    const std::regex program(R"(^\s*w232349wd98s\s*\{([\s\S]*)\}\s*$)");
    std::smatch match;
    if (!std::regex_match(source, match, program))
        throw std::runtime_error("expected program block: w232349wd98s { ... }");
    const std::string body = match[1].str();
    const std::regex statement(R"REGEX(\s*(?:wiei2:dol:we20\s*\(\s*(?:"((?:\\.|[^"\\])*)"|(-?[0-9]+))\s*\)\s*;|r3turn\s*:\s*(-?[0-9]+)\s*;)\s*)REGEX");
    std::string jau = "func main() {\n";
    size_t pos = 0;
    bool returned = false;
    while (pos < body.size()) {
        while (pos < body.size() && std::isspace(static_cast<unsigned char>(body[pos]))) ++pos;
        if (pos == body.size()) break;
        std::smatch st;
        auto begin = body.cbegin() + static_cast<std::ptrdiff_t>(pos);
        if (!std::regex_search(begin, body.cend(), st, statement, std::regex_constants::match_continuous))
            throw std::runtime_error("invalid statement near: " + body.substr(pos, std::min<size_t>(32, body.size() - pos)));
        if (!st[3].matched) {
            if (returned) throw std::runtime_error("no statements are allowed after return");
            if (st[1].matched) jau += "    print(" + jau_string(unescape(st[1].str())) + ");\n";
            else jau += "    print(" + st[2].str() + ");\n";
        } else {
            if (returned) throw std::runtime_error("duplicate return statement");
            jau += "    return " + st[3].str() + ";\n";
            returned = true;
        }
        pos += static_cast<size_t>(st.length());
    }
    if (!returned) jau += "    return 0;\n";
    jau += "}\n";
    return jau;
}

static std::string shell_quote(const std::string& s) {
#ifdef _WIN32
    std::string q = "\"";
    for (char c : s) { if (c == '"') q += '\\'; q += c; }
    return q + "\"";
#else
    std::string q = "'";
    for (char c : s) { if (c == '\'') q += "'\\''"; else q += c; }
    return q + "'";
#endif
}

static void usage() {
    std::cout <<
        "WAT!XH Compiler 1.0\n"
        "  watxhc compile <file.watxh|file.wxe> -o <output> --target <target> --jauc <path>\n"
        "  watxhc asm <file.watxh|file.wxe> -o <output.s> --target <target> --jauc <path>\n"
        "  watxhc seal <file.watxh> <file.wxe>\n"
        "  watxhc check <file.watxh|file.wxe>\n"
        "Targets: windows-x86, windows-x86_64, linux-x86, linux-x86_64\n";
}

int main(int argc, char** argv) {
    try {
        if (argc < 2) { usage(); return 2; }
        const std::string command = argv[1];
        if (command == "seal") {
            if (argc != 4) { usage(); return 2; }
            auto plain = read_bytes(argv[2]);
            auto sealed = seal_bytes(plain, ask_password());
            write_bytes(argv[3], sealed);
            std::cout << "Sealed source: " << argv[3] << "\n";
            return 0;
        }
        if (command != "compile" && command != "asm" && command != "check") { usage(); return 2; }
        if (argc < 3) { usage(); return 2; }
        const fs::path input = argv[2];
        auto bytes = read_bytes(input);
        if (bytes.size() >= 4 && bytes[0] == 'W' && bytes[1] == 'X' && bytes[2] == 'E' && bytes[3] == '1')
            bytes = open_bytes(bytes, ask_password());
        const std::string source(bytes.begin(), bytes.end());
        const std::string jau = compile_source(source);
        if (command == "check") {
            std::cout << "WAT!XH source is valid.\n";
            return 0;
        }
        std::string output, target, jauc = "jauc";
        for (int i = 3; i < argc; ++i) {
            const std::string a = argv[i];
            if ((a == "-o" || a == "--target" || a == "--jauc") && i + 1 < argc) {
                const std::string v = argv[++i];
                if (a == "-o") output = v;
                else if (a == "--target") target = v;
                else jauc = v;
            } else throw std::runtime_error("unknown or incomplete option: " + a);
        }
        if (output.empty() || target.empty()) throw std::runtime_error("output and target are required");
        const auto temp = fs::temp_directory_path() / ("watxh_" + std::to_string(
#ifdef _WIN32
            GetCurrentProcessId()
#else
            static_cast<unsigned long long>(::getpid())
#endif
        ) + ".jau");
        {
            std::ofstream f(temp, std::ios::binary);
            if (!f) throw std::runtime_error("cannot create temporary Jau source");
            f << jau;
        }
        const std::string mode = command == "asm" ? " asm " : " native ";
        const std::string cmd = shell_quote(jauc) + mode + shell_quote(temp.string()) + " -o " +
            shell_quote(output) + " --target " + shell_quote(target);
        const int result = std::system(cmd.c_str());
        std::error_code ec;
        fs::remove(temp, ec);
        if (result != 0) throw std::runtime_error("Jau backend failed with exit code " + std::to_string(result));
        std::cout << (command == "asm" ? "Assembly generated: " : "Native executable generated: ") << output << "\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "WAT!XH: " << e.what() << "\n";
        return 1;
    }
}
