#pragma once

#include "cipher_interfaces.hpp"

#include <cstdint>
#include <filesystem>
#include <span>
#include <vector>

namespace crypto_lab {

enum class CipherMode { ECB, CBC, PCBC, CFB, OFB, CTR, RandomDelta };

enum class PaddingMode { Zeros, AnsiX923, PKCS7, ISO10126 };

class CipherModeRunner {
public:
  static std::vector<uint8_t> apply_padding(std::span<const uint8_t> data,
                                            size_t block_size, PaddingMode pad);

  static std::vector<uint8_t> remove_padding(std::span<const uint8_t> data,
                                             size_t block_size,
                                             PaddingMode pad);

  static std::vector<uint8_t> encrypt(const IBlockCipher &cipher,
                                      std::span<const uint8_t> plaintext,
                                      CipherMode mode, PaddingMode pad,
                                      std::span<const uint8_t> iv = {},
                                      uint64_t seed = 0x123456789ABCDEF0ULL);

  static std::vector<uint8_t> decrypt(const IBlockCipher &cipher,
                                      std::span<const uint8_t> ciphertext,
                                      CipherMode mode, PaddingMode pad,
                                      std::span<const uint8_t> iv = {},
                                      uint64_t seed = 0x123456789ABCDEF0ULL);

  static void encrypt_file(const IBlockCipher &cipher,
                           const std::filesystem::path &input_path,
                           const std::filesystem::path &output_path,
                           CipherMode mode, PaddingMode pad,
                           std::span<const uint8_t> iv = {},
                           uint64_t seed = 0x123456789ABCDEF0ULL);

  static void decrypt_file(const IBlockCipher &cipher,
                           const std::filesystem::path &input_path,
                           const std::filesystem::path &output_path,
                           CipherMode mode, PaddingMode pad,
                           std::span<const uint8_t> iv = {},
                           uint64_t seed = 0x123456789ABCDEF0ULL);
};

} // namespace crypto_lab
