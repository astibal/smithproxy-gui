#pragma once

#include <cstddef>
#include <string>
#include <string_view>

namespace smithproxy::gui::secret {

// Irreversibly wipes mutable secret storage. The implementation owns the
// crypto-library choice so callers do not depend on a particular backend.
void cleanse(char* data, std::size_t size) noexcept;
void cleanse(std::string& value) noexcept;

// Compares equal-length secrets without data-dependent early exits.
bool matches(std::string_view supplied, std::string_view expected) noexcept;

}  // namespace smithproxy::gui::secret
