#pragma once

#include "gf256_service.hpp"
#include "i_block_cipher.hpp"
#include "i_key_expander.hpp"
#include "i_round_transform.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <span>
#include <vector>

namespace crypto_lab {

enum class RijndaelKeySizeBits : std::size_t {
  Bits128 = 128,
  Bits192 = 192,
  Bits256 = 256
};

enum class RijndaelBlockSizeBits : std::size_t {
  Bits128 = 128,
  Bits192 = 192,
  Bits256 = 256
};

// Предвычисленные таблицы умножения в GF(2^8) по проверенному неприводимому
// модулю и лениво инициализируемые прямой и обратный S-блоки.
class rijndael_tables {
public:
  explicit rijndael_tables(uint8_t gf_mod_low = 0x1BU);

  uint8_t modulus_low() const noexcept { return mod_low_; }

  uint8_t mul02(uint8_t x) const noexcept { return mul02_[x]; }
  uint8_t mul03(uint8_t x) const noexcept { return mul03_[x]; }
  uint8_t mul09(uint8_t x) const noexcept { return mul09_[x]; }
  uint8_t mul0b(uint8_t x) const noexcept { return mul0b_[x]; }
  uint8_t mul0d(uint8_t x) const noexcept { return mul0d_[x]; }
  uint8_t mul0e(uint8_t x) const noexcept { return mul0e_[x]; }

  const std::array<uint8_t, 256> &direct_sbox() const;
  const std::array<uint8_t, 256> &inverse_sbox() const;

private:
  static uint8_t affine_transform_direct(uint8_t b) noexcept;
  static uint8_t affine_transform_inverse(uint8_t s) noexcept;

  uint8_t mod_low_;
  std::array<uint8_t, 256> mul02_{};
  std::array<uint8_t, 256> mul03_{};
  std::array<uint8_t, 256> mul09_{};
  std::array<uint8_t, 256> mul0b_{};
  std::array<uint8_t, 256> mul0d_{};
  std::array<uint8_t, 256> mul0e_{};

  mutable std::once_flag direct_sbox_once_;
  mutable std::once_flag inverse_sbox_once_;
  mutable std::array<uint8_t, 256> sbox_{};
  mutable std::array<uint8_t, 256> inv_sbox_{};
};

// Расширение ключа Rijndael (реализует lab1::i_key_expander)
class rijndael_key_expander final : public lab1::i_key_expander {
public:
  rijndael_key_expander(RijndaelBlockSizeBits block_bits,
                        RijndaelKeySizeBits key_bits,
                        std::shared_ptr<const rijndael_tables> tables);

  [[nodiscard]] std::vector<std::vector<std::uint8_t>>
  expand_key(std::span<const std::uint8_t> key) const override;

  std::size_t key_size_bytes() const noexcept { return nk_ * 4; }
  std::size_t block_size_bytes() const noexcept { return nb_ * 4; }
  std::size_t num_rounds() const noexcept { return nr_; }

private:
  std::size_t nb_;
  std::size_t nk_;
  std::size_t nr_;
  std::shared_ptr<const rijndael_tables> tables_;
};

// Раундовое преобразование Rijndael (реализует lab1::i_round_transform)
class rijndael_round_transform final : public lab1::i_round_transform {
public:
  rijndael_round_transform(std::size_t nb, std::size_t nr,
                           std::shared_ptr<const rijndael_tables> tables);

  // Прямой раунд: round_index задаётся через round_key или отдельный метод;
  // для совместимости с lab1::i_round_transform::transform(block, round_key)
  // выполняется полный внутренний раунд (SubBytes -> ShiftRows -> MixColumns ->
  // AddRoundKey).
  [[nodiscard]] std::vector<std::uint8_t>
  transform(std::span<const std::uint8_t> block,
            std::span<const std::uint8_t> round_key) const override;

  void encrypt_round_in_place(std::span<std::uint8_t> state,
                              std::span<const std::uint8_t> round_key,
                              bool is_final_round) const;

  void decrypt_round_in_place(std::span<std::uint8_t> state,
                              std::span<const std::uint8_t> round_key,
                              bool is_first_inv_round) const;

  void add_round_key(std::span<std::uint8_t> state,
                     std::span<const std::uint8_t> round_key) const noexcept;

private:
  void sub_bytes(std::span<std::uint8_t> state) const;
  void inv_sub_bytes(std::span<std::uint8_t> state) const;
  void shift_rows(std::span<std::uint8_t> state) const noexcept;
  void inv_shift_rows(std::span<std::uint8_t> state) const noexcept;
  void mix_columns(std::span<std::uint8_t> state) const noexcept;
  void inv_mix_columns(std::span<std::uint8_t> state) const noexcept;

  std::size_t nb_;
  std::size_t nr_;
  std::shared_ptr<const rijndael_tables> tables_;
};

// Блочный шифр Rijndael (реализует lab1::i_block_cipher)
class rijndael_cipher final : public lab1::i_block_cipher {
public:
  explicit rijndael_cipher(
      RijndaelBlockSizeBits block_bits = RijndaelBlockSizeBits::Bits128,
      RijndaelKeySizeBits key_bits = RijndaelKeySizeBits::Bits128,
      uint8_t gf_mod_low = 0x1BU);

  rijndael_cipher(std::unique_ptr<lab1::i_key_expander> key_expander,
                  std::unique_ptr<rijndael_round_transform> round_transform,
                  RijndaelBlockSizeBits block_bits,
                  RijndaelKeySizeBits key_bits,
                  std::shared_ptr<const rijndael_tables> tables);

  void set_key(std::span<const std::uint8_t> key) override;
  [[nodiscard]] std::size_t block_size() const override;
  [[nodiscard]] std::vector<std::uint8_t>
  encrypt_block(std::span<const std::uint8_t> block) const override;
  [[nodiscard]] std::vector<std::uint8_t>
  decrypt_block(std::span<const std::uint8_t> block) const override;

  // Перегрузки без аллокаций выходного буфера
  void encrypt_block_to(std::span<const std::uint8_t> in,
                        std::span<std::uint8_t> out) const;
  void decrypt_block_to(std::span<const std::uint8_t> in,
                        std::span<std::uint8_t> out) const;

  std::size_t key_size_bytes() const noexcept { return nk_ * 4; }
  std::size_t num_rounds() const noexcept { return nr_; }
  uint8_t modulus_low() const noexcept { return tables_->modulus_low(); }

  const std::array<uint8_t, 256> &direct_sbox() const {
    return tables_->direct_sbox();
  }
  const std::array<uint8_t, 256> &inverse_sbox() const {
    return tables_->inverse_sbox();
  }

private:
  std::size_t nb_;
  std::size_t nk_;
  std::size_t nr_;
  std::shared_ptr<const rijndael_tables> tables_;
  std::unique_ptr<lab1::i_key_expander> key_expander_;
  std::unique_ptr<rijndael_round_transform> round_transform_;
  std::vector<std::vector<std::uint8_t>> round_keys_;
};

} // namespace crypto_lab