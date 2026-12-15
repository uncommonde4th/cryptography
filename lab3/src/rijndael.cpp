#include "rijndael.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>
#include <utility>

namespace crypto_lab {

rijndael_tables::rijndael_tables(uint8_t gf_mod_low) : mod_low_(gf_mod_low) {
  GF256Service gf;
  if (!gf.is_irreducible_deg8(mod_low_)) {
    throw ReducibleModulusException("Передан приводимый модуль над GF(2^8) при "
                                    "инициализации таблиц Rijndael");
  }

  for (int i = 0; i < 256; ++i) {
    const uint8_t x = static_cast<uint8_t>(i);
    mul02_[i] = GF256Service::multiply_unchecked(x, 0x02U, mod_low_);
    mul03_[i] = GF256Service::multiply_unchecked(x, 0x03U, mod_low_);
    mul09_[i] = GF256Service::multiply_unchecked(x, 0x09U, mod_low_);
    mul0b_[i] = GF256Service::multiply_unchecked(x, 0x0BU, mod_low_);
    mul0d_[i] = GF256Service::multiply_unchecked(x, 0x0DU, mod_low_);
    mul0e_[i] = GF256Service::multiply_unchecked(x, 0x0EU, mod_low_);
  }
}

uint8_t rijndael_tables::affine_transform_direct(uint8_t b) noexcept {
  constexpr uint8_t c = 0x63U;
  uint8_t out = 0;
  for (int i = 0; i < 8; ++i) {
    const uint8_t bit = static_cast<uint8_t>(
        ((b >> i) & 1U) ^ ((b >> ((i + 4) % 8)) & 1U) ^
        ((b >> ((i + 5) % 8)) & 1U) ^ ((b >> ((i + 6) % 8)) & 1U) ^
        ((b >> ((i + 7) % 8)) & 1U) ^ ((c >> i) & 1U));
    out = static_cast<uint8_t>(out | (bit << i));
  }
  return out;
}

uint8_t rijndael_tables::affine_transform_inverse(uint8_t s) noexcept {
  constexpr uint8_t d = 0x05U;
  uint8_t out = 0;
  for (int i = 0; i < 8; ++i) {
    const uint8_t bit = static_cast<uint8_t>(
        ((s >> ((i + 2) % 8)) & 1U) ^ ((s >> ((i + 5) % 8)) & 1U) ^
        ((s >> ((i + 7) % 8)) & 1U) ^ ((d >> i) & 1U));
    out = static_cast<uint8_t>(out | (bit << i));
  }
  return out;
}

const std::array<uint8_t, 256> &rijndael_tables::direct_sbox() const {
  std::call_once(direct_sbox_once_, [this]() {
    for (int i = 0; i < 256; ++i) {
      const uint8_t inv =
          GF256Service::inverse_unchecked(static_cast<uint8_t>(i), mod_low_);
      sbox_[static_cast<std::size_t>(i)] = affine_transform_direct(inv);
    }
  });
  return sbox_;
}

const std::array<uint8_t, 256> &rijndael_tables::inverse_sbox() const {
  std::call_once(inverse_sbox_once_, [this]() {
    for (int i = 0; i < 256; ++i) {
      const uint8_t inv_aff = affine_transform_inverse(static_cast<uint8_t>(i));
      inv_sbox_[static_cast<std::size_t>(i)] =
          GF256Service::inverse_unchecked(inv_aff, mod_low_);
    }
  });
  return inv_sbox_;
}

rijndael_key_expander::rijndael_key_expander(
    RijndaelBlockSizeBits block_bits, RijndaelKeySizeBits key_bits,
    std::shared_ptr<const rijndael_tables> tables)
    : nb_(static_cast<std::size_t>(block_bits) / 32),
      nk_(static_cast<std::size_t>(key_bits) / 32), nr_(std::max(nb_, nk_) + 6),
      tables_(std::move(tables)) {
  if (!tables_) {
    throw std::invalid_argument("rijndael_key_expander: tables is null");
  }
}

std::vector<std::vector<std::uint8_t>>
rijndael_key_expander::expand_key(std::span<const std::uint8_t> key) const {
  if (key.size() != key_size_bytes()) {
    throw std::invalid_argument(
        "Неверная длина ключа для выбранного размера ключа Rijndael");
  }

  const auto &sbox = tables_->direct_sbox();
  const std::size_t total_words = nb_ * (nr_ + 1);
  std::vector<std::array<uint8_t, 4>> words(total_words);

  for (std::size_t i = 0; i < nk_; ++i) {
    words[i] = {key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]};
  }

  uint8_t rcon_byte = 1;
  for (std::size_t i = nk_; i < total_words; ++i) {
    std::array<uint8_t, 4> temp = words[i - 1];
    if (i % nk_ == 0) {
      temp = {temp[1], temp[2], temp[3], temp[0]};
      for (auto &b : temp) {
        b = sbox[b];
      }
      temp[0] = static_cast<uint8_t>(temp[0] ^ rcon_byte);
      rcon_byte = tables_->mul02(rcon_byte);
    } else if (nk_ > 6 && (i % nk_) == 4) {
      for (auto &b : temp) {
        b = sbox[b];
      }
    }

    const auto &prev = words[i - nk_];
    for (std::size_t c = 0; c < 4; ++c) {
      words[i][c] = static_cast<uint8_t>(prev[c] ^ temp[c]);
    }
  }

  const std::size_t bsize = block_size_bytes();
  std::vector<std::vector<std::uint8_t>> round_keys(
      nr_ + 1, std::vector<std::uint8_t>(bsize));

  for (std::size_t r = 0; r <= nr_; ++r) {
    for (std::size_t col = 0; col < nb_; ++col) {
      const auto &w = words[r * nb_ + col];
      for (std::size_t row = 0; row < 4; ++row) {
        round_keys[r][row + 4 * col] = w[row];
      }
    }
  }

  return round_keys;
}

rijndael_round_transform::rijndael_round_transform(
    std::size_t nb, std::size_t nr,
    std::shared_ptr<const rijndael_tables> tables)
    : nb_(nb), nr_(nr), tables_(std::move(tables)) {
  if (!tables_) {
    throw std::invalid_argument("rijndael_round_transform: tables is null");
  }
}

void rijndael_round_transform::sub_bytes(std::span<std::uint8_t> state) const {
  const auto &sbox = tables_->direct_sbox();
  for (auto &b : state) {
    b = sbox[b];
  }
}

void rijndael_round_transform::inv_sub_bytes(
    std::span<std::uint8_t> state) const {
  const auto &inv_sbox = tables_->inverse_sbox();
  for (auto &b : state) {
    b = inv_sbox[b];
  }
}

void rijndael_round_transform::shift_rows(
    std::span<std::uint8_t> state) const noexcept {
  std::array<uint8_t, 32> copy{};
  std::copy(state.begin(), state.end(), copy.begin());

  for (std::size_t row = 1; row < 4; ++row) {
    // Для Nb = 4 и Nb = 6 смещения: 1, 2, 3. Для Nb = 8: 1, 3, 4.
    const std::size_t shift = (nb_ == 8) ? ((row == 1)   ? 1
                                            : (row == 2) ? 3
                                                         : 4)
                                         : row;
    for (std::size_t col = 0; col < nb_; ++col) {
      state[row + 4 * col] = copy[row + 4 * ((col + shift) % nb_)];
    }
  }
}

void rijndael_round_transform::inv_shift_rows(
    std::span<std::uint8_t> state) const noexcept {
  std::array<uint8_t, 32> copy{};
  std::copy(state.begin(), state.end(), copy.begin());

  for (std::size_t row = 1; row < 4; ++row) {
    const std::size_t shift = (nb_ == 8) ? ((row == 1)   ? 1
                                            : (row == 2) ? 3
                                                         : 4)
                                         : row;
    for (std::size_t col = 0; col < nb_; ++col) {
      state[row + 4 * ((col + shift) % nb_)] = copy[row + 4 * col];
    }
  }
}

void rijndael_round_transform::mix_columns(
    std::span<std::uint8_t> state) const noexcept {
  for (std::size_t col = 0; col < nb_; ++col) {
    const uint8_t s0 = state[4 * col + 0];
    const uint8_t s1 = state[4 * col + 1];
    const uint8_t s2 = state[4 * col + 2];
    const uint8_t s3 = state[4 * col + 3];

    state[4 * col + 0] =
        static_cast<uint8_t>(tables_->mul02(s0) ^ tables_->mul03(s1) ^ s2 ^ s3);
    state[4 * col + 1] =
        static_cast<uint8_t>(s0 ^ tables_->mul02(s1) ^ tables_->mul03(s2) ^ s3);
    state[4 * col + 2] =
        static_cast<uint8_t>(s0 ^ s1 ^ tables_->mul02(s2) ^ tables_->mul03(s3));
    state[4 * col + 3] =
        static_cast<uint8_t>(tables_->mul03(s0) ^ s1 ^ s2 ^ tables_->mul02(s3));
  }
}

void rijndael_round_transform::inv_mix_columns(
    std::span<std::uint8_t> state) const noexcept {
  for (std::size_t col = 0; col < nb_; ++col) {
    const uint8_t s0 = state[4 * col + 0];
    const uint8_t s1 = state[4 * col + 1];
    const uint8_t s2 = state[4 * col + 2];
    const uint8_t s3 = state[4 * col + 3];

    state[4 * col + 0] =
        static_cast<uint8_t>(tables_->mul0e(s0) ^ tables_->mul0b(s1) ^
                             tables_->mul0d(s2) ^ tables_->mul09(s3));
    state[4 * col + 1] =
        static_cast<uint8_t>(tables_->mul09(s0) ^ tables_->mul0e(s1) ^
                             tables_->mul0b(s2) ^ tables_->mul0d(s3));
    state[4 * col + 2] =
        static_cast<uint8_t>(tables_->mul0d(s0) ^ tables_->mul09(s1) ^
                             tables_->mul0e(s2) ^ tables_->mul0b(s3));
    state[4 * col + 3] =
        static_cast<uint8_t>(tables_->mul0b(s0) ^ tables_->mul0d(s1) ^
                             tables_->mul09(s2) ^ tables_->mul0e(s3));
  }
}

void rijndael_round_transform::add_round_key(
    std::span<std::uint8_t> state,
    std::span<const std::uint8_t> round_key) const noexcept {
  for (std::size_t i = 0; i < state.size(); ++i) {
    state[i] = static_cast<uint8_t>(state[i] ^ round_key[i]);
  }
}

std::vector<std::uint8_t> rijndael_round_transform::transform(
    std::span<const std::uint8_t> block,
    std::span<const std::uint8_t> round_key) const {
  if (block.size() != nb_ * 4 || round_key.size() != nb_ * 4) {
    throw std::invalid_argument(
        "rijndael_round_transform: неверный размер блока или раундового ключа");
  }
  std::vector<std::uint8_t> state(block.begin(), block.end());
  encrypt_round_in_place(state, round_key, false);
  return state;
}

void rijndael_round_transform::encrypt_round_in_place(
    std::span<std::uint8_t> state, std::span<const std::uint8_t> round_key,
    bool is_final_round) const {
  sub_bytes(state);
  shift_rows(state);
  if (!is_final_round) {
    mix_columns(state);
  }
  add_round_key(state, round_key);
}

void rijndael_round_transform::decrypt_round_in_place(
    std::span<std::uint8_t> state, std::span<const std::uint8_t> round_key,
    bool is_first_inv_round) const {
  add_round_key(state, round_key);
  if (!is_first_inv_round) {
    inv_mix_columns(state);
  }
  inv_shift_rows(state);
  inv_sub_bytes(state);
}

rijndael_cipher::rijndael_cipher(RijndaelBlockSizeBits block_bits,
                                 RijndaelKeySizeBits key_bits,
                                 uint8_t gf_mod_low)
    : nb_(static_cast<std::size_t>(block_bits) / 32),
      nk_(static_cast<std::size_t>(key_bits) / 32), nr_(std::max(nb_, nk_) + 6),
      tables_(std::make_shared<rijndael_tables>(gf_mod_low)),
      key_expander_(std::make_unique<rijndael_key_expander>(block_bits,
                                                            key_bits, tables_)),
      round_transform_(
          std::make_unique<rijndael_round_transform>(nb_, nr_, tables_)) {}

rijndael_cipher::rijndael_cipher(
    std::unique_ptr<lab1::i_key_expander> key_expander,
    std::unique_ptr<rijndael_round_transform> round_transform,
    RijndaelBlockSizeBits block_bits, RijndaelKeySizeBits key_bits,
    std::shared_ptr<const rijndael_tables> tables)
    : nb_(static_cast<std::size_t>(block_bits) / 32),
      nk_(static_cast<std::size_t>(key_bits) / 32), nr_(std::max(nb_, nk_) + 6),
      tables_(std::move(tables)), key_expander_(std::move(key_expander)),
      round_transform_(std::move(round_transform)) {
  if (!tables_ || !key_expander_ || !round_transform_) {
    throw std::invalid_argument("rijndael_cipher: null dependency");
  }
}

void rijndael_cipher::set_key(std::span<const std::uint8_t> key) {
  auto expanded = key_expander_->expand_key(key);
  if (expanded.size() != nr_ + 1) {
    throw std::logic_error("rijndael_cipher: неверное число раундовых ключей");
  }
  round_keys_ = std::move(expanded);
}

std::size_t rijndael_cipher::block_size() const { return nb_ * 4; }

void rijndael_cipher::encrypt_block_to(std::span<const std::uint8_t> in,
                                       std::span<std::uint8_t> out) const {
  const std::size_t bsize = block_size();
  if (in.size() != bsize || out.size() != bsize) {
    throw std::invalid_argument("Неверный размер входного или выходного блока");
  }
  if (round_keys_.empty()) {
    throw std::logic_error("Ключ шифрования не установлен");
  }

  std::array<uint8_t, 32> state_buf{};
  std::span<uint8_t> state(state_buf.data(), bsize);
  std::copy(in.begin(), in.end(), state.begin());

  round_transform_->add_round_key(state, round_keys_[0]);
  for (std::size_t round = 1; round <= nr_; ++round) {
    round_transform_->encrypt_round_in_place(state, round_keys_[round],
                                             round == nr_);
  }

  std::copy(state.begin(), state.end(), out.begin());
}

void rijndael_cipher::decrypt_block_to(std::span<const std::uint8_t> in,
                                       std::span<std::uint8_t> out) const {
  const std::size_t bsize = block_size();
  if (in.size() != bsize || out.size() != bsize) {
    throw std::invalid_argument("Неверный размер входного или выходного блока");
  }
  if (round_keys_.empty()) {
    throw std::logic_error("Ключ шифрования не установлен");
  }

  std::array<uint8_t, 32> state_buf{};
  std::span<uint8_t> state(state_buf.data(), bsize);
  std::copy(in.begin(), in.end(), state.begin());

  for (std::size_t round = nr_; round >= 1; --round) {
    round_transform_->decrypt_round_in_place(state, round_keys_[round],
                                             round == nr_);
  }
  round_transform_->add_round_key(state, round_keys_[0]);

  std::copy(state.begin(), state.end(), out.begin());
}

std::vector<std::uint8_t>
rijndael_cipher::encrypt_block(std::span<const std::uint8_t> block) const {
  std::vector<std::uint8_t> out(block_size());
  encrypt_block_to(block, out);
  return out;
}

std::vector<std::uint8_t>
rijndael_cipher::decrypt_block(std::span<const std::uint8_t> block) const {
  std::vector<std::uint8_t> out(block_size());
  decrypt_block_to(block, out);
  return out;
}

} // namespace crypto_lab