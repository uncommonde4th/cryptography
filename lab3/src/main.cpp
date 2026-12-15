#include "cipher_context.hpp"
#include "gf256_service.hpp"
#include "rijndael.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace crypto_lab;
namespace fs = std::filesystem;

namespace {

bool check(bool cond, const std::string &msg) {
  if (!cond) {
    std::cerr << "[FAIL] " << msg << "\n";
    return false;
  }
  return true;
}

std::vector<uint8_t> generate_secure_random_bytes(std::size_t count) {
  std::random_device rd;
  std::vector<uint8_t> bytes(count);

  for (std::size_t i = 0; i < count; ++i) {
    bytes[i] = static_cast<uint8_t>(rd() & 0xFFU);
  }

  return bytes;
}

std::vector<uint8_t> make_prng_bytes(std::size_t count, uint64_t seed) {
  std::mt19937_64 rng(seed);
  std::vector<uint8_t> bytes(count);

  for (std::size_t i = 0; i < count; ++i) {
    bytes[i] = static_cast<uint8_t>(rng() & 0xFFULL);
  }

  return bytes;
}

std::vector<uint8_t> parse_hex(const std::string &hex_in) {
  std::string s = hex_in;

  if (s.rfind("0x", 0) == 0 || s.rfind("0X", 0) == 0) {
    s = s.substr(2);
  }

  if (s.size() % 2 != 0) {
    throw std::invalid_argument("Нечётная длина hex-строки");
  }

  std::vector<uint8_t> out(s.size() / 2);

  for (std::size_t i = 0; i < out.size(); ++i) {
    std::size_t pos = 0;
    const auto value = std::stoul(s.substr(i * 2, 2), &pos, 16);

    if (pos != 2 || value > 0xFFUL) {
      throw std::invalid_argument("Некорректная hex-строка");
    }

    out[i] = static_cast<uint8_t>(value);
  }

  return out;
}

std::string to_hex(std::span<const uint8_t> data) {
  std::ostringstream oss;
  oss << std::hex << std::setfill('0');

  for (uint8_t b : data) {
    oss << std::setw(2) << static_cast<unsigned int>(b);
  }

  return oss.str();
}

uint64_t hash_file_fnv1a(const fs::path &path) {
  std::ifstream ifs(path, std::ios::binary);

  if (!ifs) {
    throw std::runtime_error("Не удалось открыть файл для хэширования: " +
                             path.string());
  }

  uint64_t hash = 14695981039346656037ULL;
  std::array<char, 4096> buf{};

  while (ifs) {
    ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));

    const auto got = static_cast<std::size_t>(ifs.gcount());

    for (std::size_t i = 0; i < got; ++i) {
      hash ^= static_cast<uint8_t>(buf[i]);
      hash *= 1099511628211ULL;
    }
  }

  return hash;
}

const char *mode_name(lab1::cipher_mode m) {
  switch (m) {
  case lab1::cipher_mode::ecb:
    return "ECB";
  case lab1::cipher_mode::cbc:
    return "CBC";
  case lab1::cipher_mode::pcbc:
    return "PCBC";
  case lab1::cipher_mode::cfb:
    return "CFB";
  case lab1::cipher_mode::ofb:
    return "OFB";
  case lab1::cipher_mode::ctr:
    return "CTR";
  case lab1::cipher_mode::random_delta:
    return "RandomDelta";
  }

  return "Unknown";
}

const char *pad_name(lab1::padding_mode p) {
  switch (p) {
  case lab1::padding_mode::zeros:
    return "Zeros";
  case lab1::padding_mode::ansi_x923:
    return "ANSI_X923";
  case lab1::padding_mode::pkcs7:
    return "PKCS7";
  case lab1::padding_mode::iso_10126:
    return "ISO_10126";
  }

  return "Unknown";
}

bool parse_mode(const std::string &s, lab1::cipher_mode &out) {
  if (s == "ECB") {
    out = lab1::cipher_mode::ecb;
  } else if (s == "CBC") {
    out = lab1::cipher_mode::cbc;
  } else if (s == "PCBC") {
    out = lab1::cipher_mode::pcbc;
  } else if (s == "CFB") {
    out = lab1::cipher_mode::cfb;
  } else if (s == "OFB") {
    out = lab1::cipher_mode::ofb;
  } else if (s == "CTR") {
    out = lab1::cipher_mode::ctr;
  } else if (s == "RandomDelta") {
    out = lab1::cipher_mode::random_delta;
  } else {
    return false;
  }

  return true;
}

bool parse_pad(const std::string &s, lab1::padding_mode &out) {
  if (s == "Zeros") {
    out = lab1::padding_mode::zeros;
  } else if (s == "ANSI_X923" || s == "AnsiX923") {
    out = lab1::padding_mode::ansi_x923;
  } else if (s == "PKCS7") {
    out = lab1::padding_mode::pkcs7;
  } else if (s == "ISO_10126" || s == "ISO10126") {
    out = lab1::padding_mode::iso_10126;
  } else {
    return false;
  }

  return true;
}

bool parse_algorithm(const std::string &s, RijndaelBlockSizeBits &block,
                     RijndaelKeySizeBits &key) {
  if (s == "AES-128") {
    block = RijndaelBlockSizeBits::Bits128;
    key = RijndaelKeySizeBits::Bits128;
  } else if (s == "AES-192") {
    block = RijndaelBlockSizeBits::Bits128;
    key = RijndaelKeySizeBits::Bits192;
  } else if (s == "AES-256") {
    block = RijndaelBlockSizeBits::Bits128;
    key = RijndaelKeySizeBits::Bits256;
  } else {
    return false;
  }

  return true;
}

bool parse_block_bits(const std::string &s, RijndaelBlockSizeBits &out) {
  if (s == "128") {
    out = RijndaelBlockSizeBits::Bits128;
  } else if (s == "192") {
    out = RijndaelBlockSizeBits::Bits192;
  } else if (s == "256") {
    out = RijndaelBlockSizeBits::Bits256;
  } else {
    return false;
  }

  return true;
}

bool parse_key_bits(const std::string &s, RijndaelKeySizeBits &out) {
  if (s == "128") {
    out = RijndaelKeySizeBits::Bits128;
  } else if (s == "192") {
    out = RijndaelKeySizeBits::Bits192;
  } else if (s == "256") {
    out = RijndaelKeySizeBits::Bits256;
  } else {
    return false;
  }

  return true;
}

bool parse_mod_byte(const std::string &s, uint8_t &out) {
  try {
    std::size_t idx = 0;
    const unsigned long val = std::stoul(s, &idx, 0);

    if (idx != s.size() || val > 0xFFUL) {
      return false;
    }

    out = static_cast<uint8_t>(val);
    return true;
  } catch (...) {
    return false;
  }
}

bool test_fips_and_256bit_block() {
  bool ok = true;

  // AES-128: тест из FIPS-197
  {
    const auto pt = parse_hex("3243f6a8885a308d313198a2e0370734");

    const auto key = parse_hex("2b7e151628aed2a6abf7158809cf4f3c");

    const auto expected = parse_hex("3925841d02dc09fbdc118597196a0b32");

    rijndael_cipher cipher(RijndaelBlockSizeBits::Bits128,
                           RijndaelKeySizeBits::Bits128, 0x1BU);

    cipher.set_key(key);

    const auto ct = cipher.encrypt_block(pt);
    const auto dec = cipher.decrypt_block(ct);

    ok &= check(ct == expected, "FIPS-197 AES-128 шифрование не совпало");

    ok &= check(dec == pt, "FIPS-197 AES-128 дешифрование не совпало");
  }

  // Rijndael с блоком 256 бит.
  // Для Nb = 8 сдвиги ShiftRows: 1, 3, 4.
  {
    const auto pt = parse_hex("00112233445566778899aabbccddeeff"
                              "ffeeddccbbaa99887766554433221100");

    const auto key = parse_hex("000102030405060708090a0b0c0d0e0f"
                               "101112131415161718191a1b1c1d1e1f");

    const auto expected_ct = parse_hex("410c9914a4dd2ef4827c58362c13ae55"
                                       "1782b82e62ade538d9d3dc1390ce8732");

    rijndael_cipher cipher(RijndaelBlockSizeBits::Bits256,
                           RijndaelKeySizeBits::Bits256, 0x1BU);

    cipher.set_key(key);

    const auto ct = cipher.encrypt_block(pt);
    const auto dec = cipher.decrypt_block(ct);

    ok &= check(ct == expected_ct,
                "Rijndael 256-бит блок (ShiftRows 1,3,4) не совпал: " +
                    to_hex(ct));

    ok &= check(dec == pt, "Rijndael 256-бит блок: round-trip не совпал");
  }

  return ok;
}

void print_help(const char *program) {
  std::cout << "Использование:\n"
            << "  " << program << " [параметры] <файл>\n\n"

            << "Алгоритм:\n"
            << "  -algo=AES-128 | AES-192 | AES-256\n\n"

            << "Режим шифрования:\n"
            << "  -mod=ECB | CBC | PCBC | CFB | OFB | CTR | RandomDelta\n\n"

            << "Набивка:\n"
            << "  -pad=Zeros | ANSI_X923 | PKCS7 | ISO_10126\n\n"

            << "Дополнительные параметры:\n"
            << "  -gf-mod=0x1B       Модуль GF(2^8)\n"
            << "  -block=128|192|256 Размер блока Rijndael\n"
            << "  -key=128|192|256   Размер ключа Rijndael\n"
            << "  -key-hex=<hex>     Задать ключ вручную\n"
            << "  -iv=<hex>          Задать IV вручную\n"
            << "  -h, --help         Показать справку\n\n"

            << "Примеры:\n"
            << "  " << program
            << " -algo=AES-128 -mod=CBC -pad=Zeros file.txt\n"

            << "  " << program
            << " -algo=AES-256 -mod=CTR -pad=PKCS7 file.txt\n"

            << "  " << program
            << " -block=256 -key=192 -mod=OFB -pad=ISO_10126 file.txt\n";
}
} // namespace

int main(int argc, char *argv[]) {
  try {
    fs::path input_path;

    lab1::cipher_mode file_mode = lab1::cipher_mode::cbc;

    lab1::padding_mode file_pad = lab1::padding_mode::pkcs7;

    RijndaelBlockSizeBits block_bits = RijndaelBlockSizeBits::Bits128;

    RijndaelKeySizeBits key_bits = RijndaelKeySizeBits::Bits128;

    uint8_t gf_mod = 0x1BU;

    std::string key_hex;
    std::string iv_hex;

    bool algo_selected = false;
    bool block_selected = false;
    bool key_selected = false;

    for (int i = 1; i < argc; ++i) {
      const std::string arg = argv[i];

      if (arg == "-h" || arg == "--help") {
        print_help(argv[0]);
        return 0;
      }

      if (arg.rfind("-algo=", 0) == 0) {
        if (!parse_algorithm(arg.substr(6), block_bits, key_bits)) {
          std::cerr << "Неизвестный алгоритм: " << arg.substr(6)
                    << "\nДопустимо: AES-128, AES-192, AES-256\n";

          return 2;
        }

        algo_selected = true;
      }

      else if (arg.rfind("-mod=", 0) == 0) {
        if (!parse_mode(arg.substr(5), file_mode)) {
          std::cerr << "Неизвестный режим: " << arg.substr(5) << "\n";

          return 2;
        }
      }

      else if (arg.rfind("-pad=", 0) == 0) {
        if (!parse_pad(arg.substr(5), file_pad)) {
          std::cerr << "Неизвестная набивка: " << arg.substr(5) << "\n";

          return 2;
        }
      }

      else if (arg.rfind("-block=", 0) == 0) {
        if (!parse_block_bits(arg.substr(7), block_bits)) {
          std::cerr << "Неверный размер блока. "
                    << "Допустимо: 128, 192, 256\n";

          return 2;
        }

        block_selected = true;
      }

      else if (arg.rfind("-key=", 0) == 0) {
        if (!parse_key_bits(arg.substr(5), key_bits)) {
          std::cerr << "Неверный размер ключа. "
                    << "Допустимо: 128, 192, 256\n";

          return 2;
        }

        key_selected = true;
      }

      else if (arg.rfind("-gf-mod=", 0) == 0) {
        if (!parse_mod_byte(arg.substr(8), gf_mod)) {
          std::cerr << "Неверный модуль GF(2^8). "
                    << "Пример: -gf-mod=0x1B\n";

          return 2;
        }
      }

      else if (arg.rfind("-key-hex=", 0) == 0) {
        key_hex = arg.substr(9);
      }

      else if (arg.rfind("-iv=", 0) == 0) {
        iv_hex = arg.substr(4);
      }

      else if (!arg.empty() && arg[0] != '-') {
        if (!input_path.empty()) {
          std::cerr << "Можно указать только один входной файл\n";
          return 2;
        }

        input_path = arg;
      }

      else {
        std::cerr << "Неизвестный аргумент: " << arg << "\n";
        print_help(argv[0]);
        return 2;
      }
    }

    (void)algo_selected;
    (void)block_selected;
    (void)key_selected;

    if (!input_path.empty()) {
      if (!fs::exists(input_path) || !fs::is_regular_file(input_path)) {
        std::cerr << "Файл не найден: " << input_path.string() << "\n";

        return 1;
      }

      auto cipher =
          std::make_unique<rijndael_cipher>(block_bits, key_bits, gf_mod);

      const std::size_t k_bytes = cipher->key_size_bytes();
      const std::size_t b_bytes = cipher->block_size();

      // Генерация или получение ключа
      const std::vector<uint8_t> key =
          key_hex.empty() ? generate_secure_random_bytes(k_bytes)
                          : parse_hex(key_hex);

      if (key.size() != k_bytes) {
        std::cerr << "Длина ключа должна быть " << k_bytes << " байт\n";

        return 2;
      }

      // Генерация или получение IV
      std::optional<std::vector<uint8_t>> iv_opt;

      if (file_mode != lab1::cipher_mode::ecb) {
        std::vector<uint8_t> iv = iv_hex.empty()
                                      ? generate_secure_random_bytes(b_bytes)
                                      : parse_hex(iv_hex);

        if (iv.size() != b_bytes) {
          std::cerr << "Длина IV должна быть " << b_bytes << " байт\n";

          return 2;
        }

        iv_opt = std::move(iv);
      }

      // Пути выходных файлов
      const fs::path cur_dir = fs::current_path();

      const std::string base_name = input_path.filename().string();

      const fs::path enc_path = cur_dir / (base_name + ".enc");

      const fs::path dec_path = cur_dir / (base_name + ".dec");

      // Контекст шифрования из lab1
      lab1::cipher_context ctx(std::move(cipher), key, file_mode, file_pad,
                               iv_opt,
                               std::vector<uint64_t>{0x9E3779B97F4A7C15ULL});

      // Шифрование и дешифрование
      const uint64_t hash_before = hash_file_fnv1a(input_path);

      const auto t0 = std::chrono::steady_clock::now();

      ctx.encrypt(input_path, enc_path).get();
      ctx.decrypt(enc_path, dec_path).get();

      const double elapsed =
          std::chrono::duration<double>(std::chrono::steady_clock::now() - t0)
              .count();

      const uint64_t hash_after = hash_file_fnv1a(dec_path);

      // Вывод результатов
      std::cout << "\nПараметры шифрования:\n"
                << "Алгоритм: AES/Rijndael\n"
                << "Размер блока: " << static_cast<std::size_t>(block_bits)
                << " бит\n"
                << "Размер ключа: " << static_cast<std::size_t>(key_bits)
                << " бит\n"
                << "Модуль GF(2^8): 0x" << std::hex << std::uppercase
                << static_cast<int>(gf_mod) << std::dec << "\n"
                << "Режим: " << mode_name(file_mode) << "\n"
                << "Набивка: " << pad_name(file_pad) << "\n\n";

      std::cout << "Ключ (hex): " << to_hex(key) << "\n";

      if (iv_opt) {
        std::cout << "IV (hex): " << to_hex(*iv_opt) << "\n";
      }

      std::cout << "\nХэш исходного файла: 0x" << std::hex << hash_before
                << "\n";

      std::cout << "Хэш расшифрованного файла: 0x" << hash_after << std::dec
                << "\n";

      std::cout << "Время шифрования и дешифрования: " << std::fixed
                << std::setprecision(4) << elapsed << " с\n";

      if (hash_before != hash_after) {
        std::cerr << "\nОШИБКА: хэши исходного и расшифрованного "
                  << "файлов не совпадают!\n";

        return 1;
      }

      std::cout << "\nРезультат: OK (файлы идентичны)\n"
                << "Зашифрованный файл: " << enc_path.string() << "\n"
                << "Расшифрованный файл: " << dec_path.string() << "\n";

      return 0;
    }

    GF256Service gf;
    const auto irr_list = gf.get_all_irreducible_deg8();

    bool all_ok = true;

    std::cout << "=== ЗАДАНИЕ 1: GF(2^8) и полиномы "
              << "произвольной степени ===\n";

    constexpr uint8_t aes_mod = 0x1BU;

    const uint8_t sum = gf.add(0x57U, 0x83U);
    const uint8_t prod = gf.multiply(0x57U, 0x83U, aes_mod);
    const uint8_t inv_prod = gf.inverse(prod, aes_mod);
    const uint8_t inv_57 = gf.inverse(0x57U, aes_mod);

    std::cout << "0x57 + 0x83 = 0x" << std::hex << std::uppercase
              << static_cast<int>(sum) << ", 0x57 * 0x83 = 0x"
              << static_cast<int>(prod) << ", (0x57)^(-1) = 0x"
              << static_cast<int>(inv_57) << std::dec << "\n";

    all_ok &= check(gf.multiply(prod, inv_prod, aes_mod) == 0x01U,
                    "Проверка мультипликативного обратного");

    all_ok &= check(gf.multiply(0x57U, inv_57, aes_mod) == 0x01U,
                    "Проверка обратного элемента 0x57");

    all_ok &= check(irr_list.size() == 30,
                    "Ожидалось 30 неприводимых полиномов степени 8");

    bool caught_mul = false;

    try {
      (void)gf.multiply(0x02U, 0x03U, 0x00U);
    } catch (const ReducibleModulusException &) {
      caught_mul = true;
    }

    all_ok &= check(caught_mul, "Исключение при приводимом модуле в multiply");

    // Факторизация полинома степени 70
    BinaryPoly high_poly;

    high_poly.set_bit(70, true);
    high_poly.set_bit(33, true);
    high_poly.set_bit(12, true);
    high_poly.set_bit(5, true);
    high_poly.set_bit(0, true);

    const auto t_fac0 = std::chrono::steady_clock::now();

    const auto factors = gf.factor_polynomial(high_poly);

    const double fac_ms = std::chrono::duration<double, std::milli>(
                              std::chrono::steady_clock::now() - t_fac0)
                              .count();

    BinaryPoly reconstructed = BinaryPoly::one();

    for (const auto &[f, mult] : factors) {
      all_ok &= check(gf.is_irreducible_poly(f),
                      "Найденный множитель должен быть неприводимым");

      for (int k = 0; k < mult; ++k) {
        reconstructed = GF256Service::poly_mul(reconstructed, f);
      }
    }

    all_ok &= check(reconstructed == high_poly,
                    "Произведение множителей не совпало с исходным полиномом");

    std::cout << "Факторизация полинома deg=" << high_poly.degree()
              << " выполнена за " << std::fixed << std::setprecision(2)
              << fac_ms << " мс (" << factors.size() << " множителей)\n";

    std::cout << "\n=== ЗАДАНИЕ 2: Rijndael "
              << "(128/192/256) на интерфейсах lab1 ===\n";

    const bool rijndael_ok = test_fips_and_256bit_block();

    all_ok &= rijndael_ok;

    if (rijndael_ok) {
      std::cout << "Тесты Rijndael: OK\n";
    } else {
      std::cout << "Тесты Rijndael: FAILED\n";
    }

    std::cout << "\n=== ЗАДАНИЕ 3: lab1::cipher_context "
              << "(все режимы и набивки) ===\n";

    const auto prng_data = make_prng_bytes(1024, 20261215ULL);

    const std::array<lab1::cipher_mode, 7> modes = {
        lab1::cipher_mode::ecb,         lab1::cipher_mode::cbc,
        lab1::cipher_mode::pcbc,        lab1::cipher_mode::cfb,
        lab1::cipher_mode::ofb,         lab1::cipher_mode::ctr,
        lab1::cipher_mode::random_delta};

    const std::array<lab1::padding_mode, 4> pads = {
        lab1::padding_mode::zeros, lab1::padding_mode::ansi_x923,
        lab1::padding_mode::pkcs7, lab1::padding_mode::iso_10126};

    const std::array<std::pair<RijndaelBlockSizeBits, RijndaelKeySizeBits>, 3>
        configs = {
            {{RijndaelBlockSizeBits::Bits128, RijndaelKeySizeBits::Bits128},
             {RijndaelBlockSizeBits::Bits192, RijndaelKeySizeBits::Bits192},
             {RijndaelBlockSizeBits::Bits256, RijndaelKeySizeBits::Bits256}}};

    for (std::size_t idx = 0; idx < configs.size(); ++idx) {
      const auto [b_bits, k_bits] = configs[idx];

      const uint8_t mod = irr_list[idx * 5];

      for (auto m : modes) {
        for (auto p : pads) {
          auto c = std::make_unique<rijndael_cipher>(b_bits, k_bits, mod);

          const auto key = generate_secure_random_bytes(c->key_size_bytes());

          std::optional<std::vector<uint8_t>> iv;

          if (m != lab1::cipher_mode::ecb) {
            iv = generate_secure_random_bytes(c->block_size());
          }

          lab1::cipher_context ctx(
              std::move(c), key, m, p, iv,
              std::vector<uint64_t>{0x9E3779B97F4A7C15ULL});

          std::vector<uint8_t> enc;
          std::vector<uint8_t> dec;

          ctx.encrypt(prng_data, enc).get();
          ctx.decrypt(enc, dec).get();

          all_ok &=
              check(dec == prng_data, std::string("Ошибка round-trip: ") +
                                          mode_name(m) + " / " + pad_name(p));
        }
      }

      std::cout << "Конфигурация блок=" << static_cast<std::size_t>(b_bits)
                << " / ключ=" << static_cast<std::size_t>(k_bits) << " / mod=0x"
                << std::hex << static_cast<int>(mod) << std::dec
                << ": 7 режимов x 4 набивки OK\n";
    }

    fs::path samples_dir = "samples";

    if (!fs::exists(samples_dir)) {
      samples_dir = "../samples";
    }

    if (fs::exists(samples_dir) && fs::is_directory(samples_dir)) {

      const fs::path tmp_out =
          fs::temp_directory_path() / "lab3_real_files_check";

      fs::create_directories(tmp_out);

      struct SampleCfg {
        std::string filename;
        RijndaelBlockSizeBits b;
        RijndaelKeySizeBits k;
        uint8_t mod;
        lab1::cipher_mode mode;
        lab1::padding_mode pad;
      };

      const std::vector<SampleCfg> sample_cases = {
          {"notes.txt", RijndaelBlockSizeBits::Bits128,
           RijndaelKeySizeBits::Bits128, 0x1BU, lab1::cipher_mode::cbc,
           lab1::padding_mode::pkcs7},
          {"track.wav", RijndaelBlockSizeBits::Bits192,
           RijndaelKeySizeBits::Bits192, irr_list[3], lab1::cipher_mode::ctr,
           lab1::padding_mode::ansi_x923},
          {"photo.png", RijndaelBlockSizeBits::Bits256,
           RijndaelKeySizeBits::Bits256, irr_list[7], lab1::cipher_mode::pcbc,
           lab1::padding_mode::iso_10126},
          {"clip.mp4", RijndaelBlockSizeBits::Bits128,
           RijndaelKeySizeBits::Bits256, irr_list[12], lab1::cipher_mode::ofb,
           lab1::padding_mode::zeros}};

      for (const auto &sc : sample_cases) {
        const fs::path src = samples_dir / sc.filename;

        if (!fs::exists(src)) {
          continue;
        }

        const fs::path enc = tmp_out / (sc.filename + ".enc");

        const fs::path dec = tmp_out / (sc.filename + ".dec");

        auto c = std::make_unique<rijndael_cipher>(sc.b, sc.k, sc.mod);

        const auto key = generate_secure_random_bytes(c->key_size_bytes());

        std::optional<std::vector<uint8_t>> iv;

        if (sc.mode != lab1::cipher_mode::ecb) {
          iv = generate_secure_random_bytes(c->block_size());
        }

        lab1::cipher_context ctx(std::move(c), key, sc.mode, sc.pad, iv,
                                 std::vector<uint64_t>{0x9E3779B97F4A7C15ULL});

        const uint64_t h1 = hash_file_fnv1a(src);

        const auto t0 = std::chrono::steady_clock::now();

        ctx.encrypt(src, enc).get();
        ctx.decrypt(enc, dec).get();

        const double ms = std::chrono::duration<double, std::milli>(
                              std::chrono::steady_clock::now() - t0)
                              .count();

        const uint64_t h2 = hash_file_fnv1a(dec);

        all_ok &= check(h1 == h2, "Хэши файла не совпали: " + sc.filename);

        std::cout << "Файл [" << sc.filename << "] (" << fs::file_size(src)
                  << " байт) | " << mode_name(sc.mode) << " / "
                  << pad_name(sc.pad) << " | хэш=0x" << std::hex << h1
                  << std::dec << " | " << std::fixed << std::setprecision(2)
                  << ms << " мс -> " << (h1 == h2 ? "OK" : "FAILED") << "\n";
      }

      fs::remove_all(tmp_out);
    } else {
      std::cout << "Каталог samples не найден. "
                << "Проверка реальных файлов пропущена.\n";
    }

    if (!all_ok) {
      std::cerr << "\nОбнаружены ошибки при проверке!\n";

      return 1;
    }

    std::cout << "\nВсе проверки успешно пройдены.\n";

    return 0;

  } catch (const std::exception &ex) {
    std::cerr << "Критическая ошибка: " << ex.what() << "\n";

    return 1;
  }
}
