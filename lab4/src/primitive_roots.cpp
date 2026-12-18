#include "primitive_roots.hpp"

#include <stdexcept>

#include "number_theory.hpp"

namespace lab4 {

std::vector<std::uint32_t> primitive_roots(std::uint32_t n) {
  using lab2::number_theory;
  if (n < 2)
    throw std::invalid_argument("Модуль должен быть не меньше 2");
  if (n == 2) return {1};
  if (n == 4) return {3};

  auto odd = n % 2 == 0 ? n / 2 : n;
  if (odd % 2 == 0) return {};
  auto factors = number_theory::factorize(odd);
  if (factors.size() != 1) return {};

  auto p = factors.front().first.convert_to<std::uint32_t>();
  auto order = odd - odd / p;
  auto divisors = number_theory::factorize(order);
  std::uint32_t g = 2;
  for (; g < n; ++g) {
    if (number_theory::mod_pow(g, order, n) != 1) continue;
    bool primitive = true;
    for (const auto& factor : divisors) {
      if (number_theory::mod_pow(g, order / factor.first, n) == 1) {
        primitive = false;
        break;
      }
    }
    if (primitive) break;
  }

  std::vector<bool> coprime(order, true);
  for (const auto& factor : divisors) {
    auto prime = factor.first.convert_to<std::uint32_t>();
    for (std::uint64_t i = prime; i < order; i += prime)
      coprime[i] = false;
  }

  std::vector<std::uint32_t> roots;
  std::uint64_t power = g;
  for (std::uint32_t i = 1; i < order; ++i) {
    if (coprime[i]) roots.push_back(power);
    power = power * g % n;
  }
  return roots;
}

}
