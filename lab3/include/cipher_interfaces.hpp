#pragma once

#include <cstdint>
#include <span>
#include <vector>

namespace crypto_lab {

// 1.2.1: Интерфейс процедуры расширения ключа
class IKeyExpander {
public:
  virtual ~IKeyExpander() = default;
  virtual void set_key(std::span<const uint8_t> key) = 0;
  virtual void clear_key() noexcept = 0;
};

// 1.2.2: Интерфейс раундового преобразования
class IRoundTransform {
public:
  virtual ~IRoundTransform() = default;
  virtual void encrypt_round(std::span<uint8_t> state,
                             size_t round_index) const = 0;
  virtual void decrypt_round(std::span<uint8_t> state,
                             size_t round_index) const = 0;
};

// 1.2.3: Интерфейс блочного шифра
class IBlockCipher {
public:
  virtual ~IBlockCipher() = default;
  virtual size_t block_size_bytes() const noexcept = 0;
  virtual void encrypt_block(std::span<const uint8_t> in,
                             std::span<uint8_t> out) const = 0;
  virtual void decrypt_block(std::span<const uint8_t> in,
                             std::span<uint8_t> out) const = 0;
};

} // namespace crypto_lab
