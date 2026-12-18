#include <charconv>
#include <iostream>
#include <stdexcept>
#include <string_view>

#include "diffie_hellman.hpp"
#include "primitive_roots.hpp"

namespace {

void print_roots(std::uint32_t n) {
  auto roots = lab4::primitive_roots(n);
  std::cout << n << ':';
  for (auto root : roots) std::cout << ' ' << root;
  if (roots.empty()) std::cout << " нет";
  std::cout << '\n';
}

}

int main(int argc, char** argv) {
  std::ios::sync_with_stdio(false);
  try {
    if (argc != 3)
      throw std::invalid_argument("Запуск: main roots <n|all> или main dh <des|rijndael>");
    std::string_view command = argv[1];
    std::string_view arg = argv[2];
    if (command == "dh") {
      lab4::diffie_hellman(arg);
    } else if (command == "roots" && arg == "all") {
      for (std::uint32_t n = 2; n <= 1000; ++n) print_roots(n);
    } else if (command == "roots") {
      std::uint32_t n;
      auto end = arg.data() + arg.size();
      auto [ptr, error] = std::from_chars(arg.data(), end, n);
      if (error != std::errc{} || ptr != end)
        throw std::invalid_argument("Ожидается целое число от 2 до 4294967295");
      print_roots(n);
    } else {
      throw std::invalid_argument("Неизвестная команда");
    }
  } catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
