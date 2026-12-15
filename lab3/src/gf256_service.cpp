#include "gf256_service.hpp"

#include <algorithm>
#include <bit>
#include <random>

namespace crypto_lab {

BinaryPoly BinaryPoly::zero() { return BinaryPoly{}; }

BinaryPoly BinaryPoly::one() {
  BinaryPoly p;
  p.words = {1ULL};
  return p;
}

BinaryPoly BinaryPoly::x() {
  BinaryPoly p;
  p.words = {2ULL};
  return p;
}

BinaryPoly BinaryPoly::from_u64(uint64_t val) {
  BinaryPoly p;
  if (val != 0ULL) {
    p.words = {val};
  }
  return p;
}

BinaryPoly BinaryPoly::from_degree8_byte(uint8_t mod_low) {
  BinaryPoly p;
  p.words = {static_cast<uint64_t>(mod_low) | (1ULL << 8)};
  p.normalize();
  return p;
}

void BinaryPoly::normalize() noexcept {
  while (!words.empty() && words.back() == 0ULL) {
    words.pop_back();
  }
}

bool BinaryPoly::is_zero() const noexcept { return words.empty(); }

bool BinaryPoly::is_one() const noexcept {
  return words.size() == 1 && words[0] == 1ULL;
}

int BinaryPoly::degree() const noexcept {
  if (words.empty()) {
    return -1;
  }
  const int word_idx = static_cast<int>(words.size()) - 1;
  const uint64_t top = words[word_idx];
  const int bit_in_word = 63 - std::countl_zero(top);
  return word_idx * 64 + bit_in_word;
}

bool BinaryPoly::get_bit(int idx) const noexcept {
  if (idx < 0) {
    return false;
  }
  const size_t w = static_cast<size_t>(idx) / 64;
  const int b = idx % 64;
  if (w >= words.size()) {
    return false;
  }
  return ((words[w] >> b) & 1ULL) != 0ULL;
}

void BinaryPoly::set_bit(int idx, bool val) {
  if (idx < 0) {
    return;
  }
  const size_t w = static_cast<size_t>(idx) / 64;
  const int b = idx % 64;
  if (w >= words.size()) {
    if (!val) {
      return;
    }
    words.resize(w + 1, 0ULL);
  }
  if (val) {
    words[w] |= (1ULL << b);
  } else {
    words[w] &= ~(1ULL << b);
  }
  normalize();
}

bool BinaryPoly::operator==(const BinaryPoly &other) const noexcept {
  return words == other.words;
}

uint8_t GF256Service::add(uint8_t a, uint8_t b) const noexcept {
  return static_cast<uint8_t>(a ^ b);
}

uint8_t GF256Service::xtime_mod(uint8_t x, uint8_t mod_low) noexcept {
  const uint8_t high_bit = static_cast<uint8_t>((x >> 7) & 1U);
  const uint8_t shifted = static_cast<uint8_t>(x << 1);
  const uint8_t mask = static_cast<uint8_t>(0U - high_bit);
  return static_cast<uint8_t>(shifted ^ (mod_low & mask));
}

uint8_t GF256Service::multiply_unchecked(uint8_t a, uint8_t b,
                                         uint8_t mod_low) noexcept {
  uint8_t acc = 0;
  uint8_t cur = a;
  uint8_t multiplier = b;

  for (int i = 0; i < 8; ++i) {
    const uint8_t bit = static_cast<uint8_t>(multiplier & 1U);
    const uint8_t mask = static_cast<uint8_t>(0U - bit);
    acc = static_cast<uint8_t>(acc ^ (cur & mask));
    multiplier = static_cast<uint8_t>(multiplier >> 1);
    if (i < 7) {
      cur = xtime_mod(cur, mod_low);
    }
  }
  return acc;
}

uint8_t GF256Service::inverse_unchecked(uint8_t a, uint8_t mod_low) noexcept {
  if (a == 0) {
    return 0;
  }

  uint16_t r0 = static_cast<uint16_t>(0x100U | static_cast<uint16_t>(mod_low));
  uint16_t r1 = static_cast<uint16_t>(a);
  uint16_t t0 = 0;
  uint16_t t1 = 1;

  auto deg16 = [](uint16_t v) noexcept -> int {
    return v == 0 ? -1 : (31 - std::countl_zero(static_cast<unsigned int>(v)));
  };

  while (r1 != 0) {
    int deg_r0 = deg16(r0);
    int deg_r1 = deg16(r1);
    while (deg_r0 >= deg_r1 && r1 != 0) {
      const int shift = deg_r0 - deg_r1;
      r0 = static_cast<uint16_t>(r0 ^ static_cast<uint16_t>(r1 << shift));
      t0 = static_cast<uint16_t>(t0 ^ static_cast<uint16_t>(t1 << shift));
      deg_r0 = deg16(r0);
    }
    std::swap(r0, r1);
    std::swap(t0, t1);
  }

  return static_cast<uint8_t>(t0 & 0xFFU);
}

uint8_t GF256Service::multiply(uint8_t a, uint8_t b, uint8_t mod_low) const {
  if (!is_irreducible_deg8(mod_low)) {
    throw ReducibleModulusException(
        "Попытка умножения в GF(2^8) по приводимому модулю");
  }
  return multiply_unchecked(a, b, mod_low);
}

uint8_t GF256Service::inverse(uint8_t a, uint8_t mod_low) const {
  if (!is_irreducible_deg8(mod_low)) {
    throw ReducibleModulusException(
        "Попытка взятия обратного элемента в GF(2^8) по приводимому модулю");
  }
  return inverse_unchecked(a, mod_low);
}

bool GF256Service::is_irreducible_deg8(uint8_t poly_low) const noexcept {
  if ((poly_low & 1U) == 0U) {
    return false;
  }

  const uint32_t f = 0x100U | static_cast<uint32_t>(poly_low);

  auto deg32 = [](uint32_t v) noexcept -> int {
    return v == 0U ? -1 : (31 - std::countl_zero(v));
  };

  auto mod_f = [&](uint32_t a) noexcept -> uint32_t {
    int da = deg32(a);
    while (da >= 8) {
      a ^= (f << (da - 8));
      da = deg32(a);
    }
    return a;
  };

  auto mul_mod_f = [&](uint32_t a, uint32_t b) noexcept -> uint32_t {
    uint32_t res = 0U;
    while (b != 0U) {
      if ((b & 1U) != 0U) {
        res ^= a;
      }
      b >>= 1U;
      a <<= 1U;
      if ((a & 0x100U) != 0U) {
        a ^= f;
      }
    }
    return res;
  };

  auto gcd32 = [&](uint32_t a, uint32_t b) noexcept -> uint32_t {
    while (b != 0U) {
      int da = deg32(a);
      const int db = deg32(b);
      while (da >= db && a != 0U) {
        a ^= (b << (da - db));
        da = deg32(a);
      }
      std::swap(a, b);
    }
    return a;
  };

  uint32_t x_pow = 0x02U;
  for (int i = 0; i < 4; ++i) {
    x_pow = mul_mod_f(x_pow, x_pow);
  }
  if (gcd32(f, mod_f(x_pow ^ 0x02U)) != 1U) {
    return false;
  }

  for (int i = 4; i < 8; ++i) {
    x_pow = mul_mod_f(x_pow, x_pow);
  }
  return x_pow == 0x02U;
}

std::vector<uint8_t> GF256Service::get_all_irreducible_deg8() const {
  std::vector<uint8_t> result;
  result.reserve(30);
  for (int val = 1; val <= 255; val += 2) {
    const uint8_t candidate = static_cast<uint8_t>(val);
    if (is_irreducible_deg8(candidate)) {
      result.push_back(candidate);
    }
  }
  return result;
}

BinaryPoly GF256Service::poly_add(const BinaryPoly &a, const BinaryPoly &b) {
  const size_t n = std::max(a.words.size(), b.words.size());
  BinaryPoly res;
  res.words.resize(n, 0ULL);
  for (size_t i = 0; i < n; ++i) {
    const uint64_t wa = (i < a.words.size()) ? a.words[i] : 0ULL;
    const uint64_t wb = (i < b.words.size()) ? b.words[i] : 0ULL;
    res.words[i] = wa ^ wb;
  }
  res.normalize();
  return res;
}

BinaryPoly GF256Service::poly_mul(const BinaryPoly &a, const BinaryPoly &b) {
  if (a.is_zero() || b.is_zero()) {
    return BinaryPoly::zero();
  }
  const int deg_a = a.degree();
  const int deg_b = b.degree();
  BinaryPoly res;
  res.words.resize(static_cast<size_t>((deg_a + deg_b) / 64 + 1), 0ULL);

  for (int i = 0; i <= deg_a; ++i) {
    if (!a.get_bit(i)) {
      continue;
    }
    const size_t word_shift = static_cast<size_t>(i) / 64;
    const int bit_shift = i % 64;
    if (bit_shift == 0) {
      for (size_t j = 0; j < b.words.size(); ++j) {
        res.words[j + word_shift] ^= b.words[j];
      }
    } else {
      const int inv_shift = 64 - bit_shift;
      for (size_t j = 0; j < b.words.size(); ++j) {
        res.words[j + word_shift] ^= (b.words[j] << bit_shift);
        res.words[j + word_shift + 1] ^= (b.words[j] >> inv_shift);
      }
    }
  }
  res.normalize();
  return res;
}

std::pair<BinaryPoly, BinaryPoly>
GF256Service::poly_divmod(const BinaryPoly &dividend,
                          const BinaryPoly &divisor) {
  if (divisor.is_zero()) {
    throw std::domain_error("Деление полинома на ноль");
  }
  BinaryPoly rem = dividend;
  rem.normalize();
  const int deg_d = divisor.degree();
  if (rem.is_zero() || rem.degree() < deg_d) {
    return {BinaryPoly::zero(), rem};
  }

  BinaryPoly quot;
  quot.words.resize(static_cast<size_t>((rem.degree() - deg_d) / 64 + 1), 0ULL);

  while (!rem.is_zero() && rem.degree() >= deg_d) {
    const int shift = rem.degree() - deg_d;
    quot.words[static_cast<size_t>(shift) / 64] ^= (1ULL << (shift % 64));

    const size_t word_shift = static_cast<size_t>(shift) / 64;
    const int bit_shift = shift % 64;
    if (bit_shift == 0) {
      for (size_t j = 0; j < divisor.words.size(); ++j) {
        rem.words[j + word_shift] ^= divisor.words[j];
      }
    } else {
      const int inv_shift = 64 - bit_shift;
      for (size_t j = 0; j < divisor.words.size(); ++j) {
        rem.words[j + word_shift] ^= (divisor.words[j] << bit_shift);
        if (j + word_shift + 1 < rem.words.size()) {
          rem.words[j + word_shift + 1] ^= (divisor.words[j] >> inv_shift);
        }
      }
    }
    rem.normalize();
  }
  quot.normalize();
  return {quot, rem};
}

BinaryPoly GF256Service::poly_mod(const BinaryPoly &a, const BinaryPoly &m) {
  return poly_divmod(a, m).second;
}

BinaryPoly GF256Service::poly_gcd(BinaryPoly a, BinaryPoly b) {
  a.normalize();
  b.normalize();
  while (!b.is_zero()) {
    BinaryPoly r = poly_mod(a, b);
    a = std::move(b);
    b = std::move(r);
  }
  return a;
}

BinaryPoly GF256Service::poly_pow_mod(BinaryPoly base, uint64_t exp,
                                      const BinaryPoly &mod) {
  BinaryPoly result = BinaryPoly::one();
  base = poly_mod(base, mod);
  while (exp > 0ULL) {
    if ((exp & 1ULL) != 0ULL) {
      result = poly_mod(poly_mul(result, base), mod);
    }
    exp >>= 1ULL;
    if (exp > 0ULL) {
      base = poly_mod(poly_mul(base, base), mod);
    }
  }
  return result;
}

BinaryPoly GF256Service::poly_pow2_mod(BinaryPoly base, int k,
                                       const BinaryPoly &mod) {
  base = poly_mod(base, mod);
  for (int i = 0; i < k; ++i) {
    base = poly_mod(poly_mul(base, base), mod);
  }
  return base;
}

namespace {

BinaryPoly poly_derivative_gf2(const BinaryPoly &f) {
  const int deg = f.degree();
  if (deg <= 0) {
    return BinaryPoly::zero();
  }
  BinaryPoly res;
  res.words.resize(f.words.size(), 0ULL);
  for (int i = 1; i <= deg; i += 2) {
    if (f.get_bit(i)) {
      res.set_bit(i - 1, true);
    }
  }
  res.normalize();
  return res;
}

BinaryPoly poly_sqrt_gf2(const BinaryPoly &f) {
  const int deg = f.degree();
  if (deg < 0) {
    return BinaryPoly::zero();
  }
  BinaryPoly res;
  res.words.resize(static_cast<size_t>((deg / 2) / 64 + 1), 0ULL);
  for (int i = 0; i <= deg; i += 2) {
    if (f.get_bit(i)) {
      res.set_bit(i / 2, true);
    }
  }
  res.normalize();
  return res;
}

BinaryPoly random_poly(int max_deg, std::mt19937_64 &rng) {
  if (max_deg <= 0) {
    return BinaryPoly::zero();
  }
  BinaryPoly res;
  const size_t num_words = static_cast<size_t>((max_deg - 1) / 64 + 1);
  res.words.resize(num_words, 0ULL);
  for (size_t w = 0; w < num_words; ++w) {
    res.words[w] = rng();
  }
  const int rem_bits = max_deg % 64;
  if (rem_bits != 0) {
    res.words.back() &= ((1ULL << rem_bits) - 1ULL);
  }
  res.normalize();
  return res;
}

void cantor_zassenhaus_edf(const BinaryPoly &f, int d,
                           std::vector<BinaryPoly> &out_factors,
                           std::mt19937_64 &rng) {
  const int deg_f = f.degree();
  if (deg_f == 0) {
    return;
  }
  if (deg_f == d) {
    out_factors.push_back(f);
    return;
  }

  while (true) {
    BinaryPoly a = random_poly(deg_f, rng);
    if (a.is_zero() || a.is_one()) {
      continue;
    }
    BinaryPoly g = GF256Service::poly_gcd(a, f);
    if (!g.is_one() && g != f) {
      auto [q, r] = GF256Service::poly_divmod(f, g);
      cantor_zassenhaus_edf(g, d, out_factors, rng);
      cantor_zassenhaus_edf(q, d, out_factors, rng);
      return;
    }

    BinaryPoly trace = a;
    BinaryPoly cur = a;
    for (int i = 1; i < d; ++i) {
      cur = GF256Service::poly_mod(GF256Service::poly_mul(cur, cur), f);
      trace = GF256Service::poly_add(trace, cur);
    }

    g = GF256Service::poly_gcd(trace, f);
    if (!g.is_one() && g != f) {
      auto [q, r] = GF256Service::poly_divmod(f, g);
      cantor_zassenhaus_edf(g, d, out_factors, rng);
      cantor_zassenhaus_edf(q, d, out_factors, rng);
      return;
    }
  }
}

std::vector<std::pair<BinaryPoly, int>>
square_free_factorization_gf2(BinaryPoly f) {
  std::vector<std::pair<BinaryPoly, int>> result;
  f.normalize();
  if (f.degree() <= 0) {
    return result;
  }

  int multiplicity_scale = 1;
  while (f.degree() > 0) {
    BinaryPoly df = poly_derivative_gf2(f);
    if (df.is_zero()) {
      f = poly_sqrt_gf2(f);
      multiplicity_scale *= 2;
      continue;
    }

    BinaryPoly c = GF256Service::poly_gcd(f, df);
    BinaryPoly w = GF256Service::poly_divmod(f, c).first;

    int i = 1;
    while (!w.is_one()) {
      BinaryPoly y = GF256Service::poly_gcd(w, c);
      BinaryPoly z = GF256Service::poly_divmod(w, y).first;
      if (z.degree() > 0) {
        result.emplace_back(std::move(z), i * multiplicity_scale);
      }
      w = std::move(y);
      c = GF256Service::poly_divmod(c, w).first;
      ++i;
    }

    if (c.degree() > 0) {
      f = poly_sqrt_gf2(c);
      multiplicity_scale *= 2;
    } else {
      break;
    }
  }

  return result;
}

} // namespace

bool GF256Service::is_irreducible_poly(const BinaryPoly &p) const {
  const int n = p.degree();
  if (n <= 0) {
    return false;
  }
  if (n == 1) {
    return true;
  }
  if (!p.get_bit(0)) {
    return false;
  }
  if (n == 8 && p.words.size() == 1 && (p.words[0] >> 9) == 0ULL) {
    return is_irreducible_deg8(static_cast<uint8_t>(p.words[0] & 0xFFULL));
  }

  std::vector<int> prime_factors;
  int tmp = n;
  for (int d = 2; d * d <= tmp; ++d) {
    if (tmp % d == 0) {
      prime_factors.push_back(d);
      while (tmp % d == 0) {
        tmp /= d;
      }
    }
  }
  if (tmp > 1) {
    prime_factors.push_back(tmp);
  }

  const BinaryPoly x_poly = BinaryPoly::x();
  for (int q : prime_factors) {
    const int k = n / q;
    const BinaryPoly x_pow = poly_pow2_mod(x_poly, k, p);
    const BinaryPoly diff = poly_add(x_pow, x_poly);
    if (!poly_gcd(p, diff).is_one()) {
      return false;
    }
  }

  const BinaryPoly x_pow_n = poly_pow2_mod(x_poly, n, p);
  return x_pow_n == x_poly;
}

std::vector<std::pair<BinaryPoly, int>>
GF256Service::factor_polynomial(const BinaryPoly &poly) const {
  std::vector<std::pair<BinaryPoly, int>> raw_factors;
  BinaryPoly cur = poly;
  cur.normalize();
  if (cur.degree() <= 0) {
    return raw_factors;
  }

  std::mt19937_64 rng(0x9E3779B97F4A7C15ULL);
  const auto sqfree_parts = square_free_factorization_gf2(cur);

  for (const auto &[sqf, mult] : sqfree_parts) {
    BinaryPoly f = sqf;
    BinaryPoly h = BinaryPoly::x();
    int d = 1;

    while (f.degree() >= 2 * d) {
      h = poly_mod(poly_mul(h, h), f);
      const BinaryPoly h_minus_x = poly_add(h, BinaryPoly::x());
      BinaryPoly g = poly_gcd(h_minus_x, f);
      if (!g.is_one()) {
        std::vector<BinaryPoly> irr_factors;
        cantor_zassenhaus_edf(g, d, irr_factors, rng);
        for (auto &irr : irr_factors) {
          raw_factors.emplace_back(std::move(irr), mult);
        }
        f = poly_divmod(f, g).first;
        h = poly_mod(h, f);
      }
      ++d;
    }

    if (f.degree() > 0) {
      raw_factors.emplace_back(std::move(f), mult);
    }
  }

  std::vector<std::pair<BinaryPoly, int>> merged;
  for (auto &[f, m] : raw_factors) {
    auto it = std::find_if(merged.begin(), merged.end(),
                           [&](const auto &item) { return item.first == f; });
    if (it != merged.end()) {
      it->second += m;
    } else {
      merged.emplace_back(std::move(f), m);
    }
  }

  std::sort(merged.begin(), merged.end(), [](const auto &a, const auto &b) {
    if (a.first.degree() != b.first.degree()) {
      return a.first.degree() < b.first.degree();
    }
    return a.first.words < b.first.words;
  });

  return merged;
}

} // namespace crypto_lab