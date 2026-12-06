#include "secret.hpp"

#include <openssl/crypto.h>

namespace smithproxy::gui::secret {

void cleanse(char* data, const std::size_t size) noexcept {
    if(data != nullptr && size != 0U) OPENSSL_cleanse(data, size);
}

void cleanse(std::string& value) noexcept {
    cleanse(value.data(), value.size());
}

bool matches(const std::string_view supplied, const std::string_view expected) noexcept {
    if(supplied.size() != expected.size()) return false;
    if(supplied.empty()) return true;
    return CRYPTO_memcmp(supplied.data(), expected.data(), supplied.size()) == 0;
}

}  // namespace smithproxy::gui::secret
