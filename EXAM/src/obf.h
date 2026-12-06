#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>

namespace obf {

constexpr char ToUpperConstA(char c) {
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c;
}

constexpr wchar_t ToLowerConstW(wchar_t c) {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + (L'a' - L'A')) : c;
}

// 自定义非线性加盐 64 位哈希（不使用标准 FNV-1a 魔数，防止特征识别与标准词典秒撞）
namespace detail {
    constexpr uint64_t kSeedA      = 0x6D4A91E7C3825B1FULL;
    constexpr uint64_t kSeedUpperA = 0x9C21F7B45E60D83BULL;
    constexpr uint64_t kSeedLowerW = 0x4E83B52A91D7C06DULL;
    constexpr uint64_t kMulStep    = 0x8F4B9C2D6E1A7359ULL;
    constexpr uint64_t kMulFinal   = 0xC73A51E94B2D86F3ULL;

    constexpr uint64_t MixStep(uint64_t h, uint64_t val) {
        h ^= val;
        h *= kMulStep;
        h ^= (h >> 29);
        return (h << 13) | (h >> 51);
    }

    constexpr uint64_t Finalize(uint64_t h) {
        h ^= (h >> 33);
        h *= kMulFinal;
        h ^= (h >> 31);
        return h;
    }
} // namespace detail

constexpr uint64_t HashA(const char* s, uint64_t h = detail::kSeedA) {
    return (*s == '\0')
               ? detail::Finalize(h)
               : HashA(s + 1, detail::MixStep(h, static_cast<uint8_t>(*s)));
}

constexpr uint64_t HashUpperA(const char* s, uint64_t h = detail::kSeedUpperA) {
    return (*s == '\0')
               ? detail::Finalize(h)
               : HashUpperA(s + 1, detail::MixStep(h, static_cast<uint8_t>(ToUpperConstA(*s))));
}

constexpr uint64_t HashLowerW(const wchar_t* s, uint64_t h = detail::kSeedLowerW) {
    return (*s == L'\0')
               ? detail::Finalize(h)
               : HashLowerW(s + 1, detail::MixStep(h, static_cast<uint16_t>(ToLowerConstW(*s))));
}

inline uint64_t RuntimeHashA(const char* s) {
    uint64_t h = detail::kSeedA;
    for (; *s; ++s) {
        h = detail::MixStep(h, static_cast<uint8_t>(*s));
    }
    return detail::Finalize(h);
}

inline uint64_t RuntimeHashLowerW(const std::wstring& s) {
    uint64_t h = detail::kSeedLowerW;
    for (wchar_t c : s) {
        h = detail::MixStep(h, static_cast<uint16_t>(ToLowerConstW(c)));
    }
    return detail::Finalize(h);
}

inline bool StartsWithHashA(const char* s, size_t prefixLen, uint64_t prefixHash) {
    if (!s) return false;
    uint64_t h = detail::kSeedA;
    for (size_t i = 0; i < prefixLen; ++i) {
        if (s[i] == '\0') return false;
        h = detail::MixStep(h, static_cast<uint8_t>(s[i]));
    }
    return detail::Finalize(h) == prefixHash;
}

inline bool ContainsSubHashIA(const char* s, size_t needleLen, uint64_t upperNeedleHash) {
    if (!s || needleLen == 0) return false;
    size_t slen = std::strlen(s);
    if (slen < needleLen) return false;
    for (size_t i = 0; i + needleLen <= slen; ++i) {
        uint64_t h = detail::kSeedUpperA;
        for (size_t j = 0; j < needleLen; ++j) {
            h = detail::MixStep(h, static_cast<uint8_t>(ToUpperConstA(s[i + j])));
        }
        if (detail::Finalize(h) == upperNeedleHash) return true;
    }
    return false;
}

inline bool StartsWithHashIW(const std::wstring& s, size_t prefixLen, uint64_t lowerPrefixHash) {
    if (s.size() < prefixLen) return false;
    uint64_t h = detail::kSeedLowerW;
    for (size_t i = 0; i < prefixLen; ++i) {
        h = detail::MixStep(h, static_cast<uint16_t>(ToLowerConstW(s[i])));
    }
    return detail::Finalize(h) == lowerPrefixHash;
}

inline bool ContainsSubHashIW(const std::wstring& s, size_t needleLen, uint64_t lowerNeedleHash) {
    if (needleLen == 0) return true;
    if (s.size() < needleLen) return false;
    for (size_t i = 0; i + needleLen <= s.size(); ++i) {
        uint64_t h = detail::kSeedLowerW;
        for (size_t j = 0; j < needleLen; ++j) {
            h = detail::MixStep(h, static_cast<uint16_t>(ToLowerConstW(s[i + j])));
        }
        if (detail::Finalize(h) == lowerNeedleHash) return true;
    }
    return false;
}

// 运行期魔数解掩码（阻止常量直接暴露在 .rdata / 立即数中）
inline uint32_t UnmaskU32(uint32_t masked, uint32_t mask) {
    volatile uint32_t v = masked;
    return v ^ mask;
}

inline uint16_t UnmaskU16(uint16_t masked, uint16_t mask) {
    volatile uint16_t v = masked;
    return static_cast<uint16_t>(v ^ mask);
}

template <size_t N>
struct PackedW {
    uint16_t data[N]{};
    constexpr PackedW(const wchar_t (&str)[N], uint16_t key) : data{} {
        for (size_t i = 0; i < N; ++i) {
            data[i] = static_cast<uint16_t>(str[i]) ^ static_cast<uint16_t>(key + i * 17u);
        }
    }
};

inline std::wstring UnpackW(const uint16_t* data, size_t n, uint16_t key) {
    std::wstring out(n, L'\0');
    for (size_t i = 0; i < n; ++i) {
        volatile uint16_t enc = data[i];
        out[i] = static_cast<wchar_t>(enc ^ static_cast<uint16_t>(key + i * 17u));
    }
    while (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

} // namespace obf

#define HASH_A(lit)  (::obf::HashA(lit))
#define HASH_IA(lit) (::obf::HashUpperA(lit))
#define HASH_IW(lit) (::obf::HashLowerW(lit))
#define MATCH_SUB_IA(str, lit)    (::obf::ContainsSubHashIA((str), sizeof(lit) - 1, ::obf::HashUpperA(lit)))
#define MATCH_PREFIX_A(str, lit)  (::obf::StartsWithHashA((str), sizeof(lit) - 1, ::obf::HashA(lit)))
#define MATCH_SUB_IW(str, lit)    (::obf::ContainsSubHashIW((str), (sizeof(lit) / sizeof(wchar_t)) - 1, ::obf::HashLowerW(lit)))
#define MATCH_PREFIX_IW(str, lit) (::obf::StartsWithHashIW((str), (sizeof(lit) / sizeof(wchar_t)) - 1, ::obf::HashLowerW(lit)))
#define MASK_U32(val, m) (::obf::UnmaskU32(static_cast<uint32_t>(val) ^ static_cast<uint32_t>(m), static_cast<uint32_t>(m)))
#define MASK_U16(val, m) (::obf::UnmaskU16(static_cast<uint16_t>((val) ^ (m)), static_cast<uint16_t>(m)))
