#pragma once

#include <cstdint>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace crypto_lab {

class ReducibleModulusException : public std::logic_error {
public:
  explicit ReducibleModulusException(const std::string &msg)
      : std::logic_error(msg) {}
};

// Двоичный полином произвольной степени над GF(2):
// words[k] хранит коэффициенты при x^(64*k .. 64*k + 63).
struct BinaryPoly {
  std::vector<uint64_t> words;

  static BinaryPoly zero();
  static BinaryPoly one();
  static BinaryPoly x();
  static BinaryPoly from_u64(uint64_t val);
  static BinaryPoly from_degree8_byte(uint8_t mod_low);

  bool is_zero() const noexcept;
  bool is_one() const noexcept;
  int degree() const noexcept;
  bool get_bit(int idx) const noexcept;
  void set_bit(int idx, bool val);
  void normalize() noexcept;

  bool operator==(const BinaryPoly &other) const noexcept;
  bool operator!=(const BinaryPoly &other) const noexcept {
    return !(*this == other);
  }
};

class GF256Service {
public:
  GF256Service() = default;

  uint8_t add(uint8_t a, uint8_t b) const noexcept;
  uint8_t multiply(uint8_t a, uint8_t b, uint8_t mod_low) const;
  uint8_t inverse(uint8_t a, uint8_t mod_low) const;

  // Быстрые unchecked-методы (модуль заранее проверен на неприводимость)
  static uint8_t multiply_unchecked(uint8_t a, uint8_t b,
                                    uint8_t mod_low) noexcept;
  static uint8_t inverse_unchecked(uint8_t a, uint8_t mod_low) noexcept;
  static uint8_t xtime_mod(uint8_t x, uint8_t mod_low) noexcept;

  bool is_irreducible_deg8(uint8_t poly_low) const noexcept;
  std::vector<uint8_t> get_all_irreducible_deg8() const;

  // Проверка неприводимости (тест Рабина) и разложение полинома произвольной
  // степени (Юн + DDF + Кантор-Цассенхаус)
  bool is_irreducible_poly(const BinaryPoly &p) const;
  std::vector<std::pair<BinaryPoly, int>>
  factor_polynomial(const BinaryPoly &poly) const;

  static BinaryPoly poly_add(const BinaryPoly &a, const BinaryPoly &b);
  static BinaryPoly poly_mul(const BinaryPoly &a, const BinaryPoly &b);
  static std::pair<BinaryPoly, BinaryPoly>
  poly_divmod(const BinaryPoly &dividend, const BinaryPoly &divisor);
  static BinaryPoly poly_mod(const BinaryPoly &a, const BinaryPoly &m);
  static BinaryPoly poly_gcd(BinaryPoly a, BinaryPoly b);
  static BinaryPoly poly_pow_mod(BinaryPoly base, uint64_t exp,
                                 const BinaryPoly &mod);
  static BinaryPoly poly_pow2_mod(BinaryPoly base, int k,
                                  const BinaryPoly &mod);
};

} // namespace crypto_lab