#include "cipher_modes.hpp"

#include <algorithm>
#include <fstream>
#include <random>
#include <stdexcept>

namespace crypto_lab {

namespace {

void xor_blocks(std::span<uint8_t> dst, std::span<const uint8_t> src) noexcept {
  for (size_t i = 0; i < dst.size(); ++i) {
    dst[i] ^= src[i];
  }
}

void increment_counter_be(std::span<uint8_t> ctr) noexcept {
  for (size_t idx = ctr.size(); idx > 0; --idx) {
    const size_t i = idx - 1;
    ctr[i] = static_cast<uint8_t>(ctr[i] + 1U);
    if (ctr[i] != 0U) {
      break;
    }
  }
}

bool needs_padding(CipherMode mode) noexcept {
  return mode == CipherMode::ECB || mode == CipherMode::CBC ||
         mode == CipherMode::PCBC || mode == CipherMode::RandomDelta;
}

} // namespace

std::vector<uint8_t>
CipherModeRunner::apply_padding(std::span<const uint8_t> data,
                                size_t block_size, PaddingMode pad) {
  if (block_size == 0) {
    throw std::invalid_argument("Размер блока не может быть равен 0");
  }
  const size_t rem = data.size() % block_size;
  const size_t pad_len = (rem == 0) ? block_size : (block_size - rem);

  std::vector<uint8_t> out(data.size() + pad_len, 0U);
  std::copy(data.begin(), data.end(), out.begin());

  switch (pad) {
  case PaddingMode::Zeros:
    break;
  case PaddingMode::AnsiX923:
    out.back() = static_cast<uint8_t>(pad_len);
    break;
  case PaddingMode::PKCS7:
    std::fill(out.end() - static_cast<ptrdiff_t>(pad_len), out.end(),
              static_cast<uint8_t>(pad_len));
    break;
  case PaddingMode::ISO10126: {
    std::random_device rd;
    std::mt19937_64 rng(rd());
    for (size_t i = 0; i + 1 < pad_len; ++i) {
      out[data.size() + i] = static_cast<uint8_t>(rng() & 0xFFULL);
    }
    out.back() = static_cast<uint8_t>(pad_len);
    break;
  }
  }
  return out;
}

std::vector<uint8_t>
CipherModeRunner::remove_padding(std::span<const uint8_t> data,
                                 size_t block_size, PaddingMode pad) {
  if (data.empty() || data.size() % block_size != 0) {
    throw std::invalid_argument("Некорректная длина данных для снятия набивки");
  }

  size_t pad_len = 0;
  switch (pad) {
  case PaddingMode::Zeros:
    while (pad_len < data.size() && data[data.size() - 1 - pad_len] == 0U) {
      ++pad_len;
    }
    return std::vector<uint8_t>(data.begin(),
                                data.end() - static_cast<ptrdiff_t>(pad_len));

  case PaddingMode::AnsiX923: {
    pad_len = static_cast<size_t>(data.back());
    if (pad_len == 0 || pad_len > block_size || pad_len > data.size()) {
      throw std::runtime_error("Некорректное дополнение ANSI X.923");
    }
    for (size_t i = 1; i < pad_len; ++i) {
      if (data[data.size() - 1 - i] != 0U) {
        throw std::runtime_error("Некорректные байты заполнения ANSI X.923");
      }
    }
    return std::vector<uint8_t>(data.begin(),
                                data.end() - static_cast<ptrdiff_t>(pad_len));
  }

  case PaddingMode::PKCS7: {
    pad_len = static_cast<size_t>(data.back());
    if (pad_len == 0 || pad_len > block_size || pad_len > data.size()) {
      throw std::runtime_error("Некорректное дополнение PKCS#7");
    }
    for (size_t i = 0; i < pad_len; ++i) {
      if (data[data.size() - 1 - i] != static_cast<uint8_t>(pad_len)) {
        throw std::runtime_error("Некорректные байты заполнения PKCS#7");
      }
    }
    return std::vector<uint8_t>(data.begin(),
                                data.end() - static_cast<ptrdiff_t>(pad_len));
  }

  case PaddingMode::ISO10126: {
    pad_len = static_cast<size_t>(data.back());
    if (pad_len == 0 || pad_len > block_size || pad_len > data.size()) {
      throw std::runtime_error("Некорректное дополнение ISO 10126");
    }
    return std::vector<uint8_t>(data.begin(),
                                data.end() - static_cast<ptrdiff_t>(pad_len));
  }
  }
  return {};
}

std::vector<uint8_t>
CipherModeRunner::encrypt(const IBlockCipher &cipher,
                          std::span<const uint8_t> plaintext, CipherMode mode,
                          PaddingMode pad, std::span<const uint8_t> iv,
                          uint64_t seed) {
  const size_t bsize = cipher.block_size_bytes();
  const bool is_stream = (mode == CipherMode::CFB || mode == CipherMode::OFB ||
                          mode == CipherMode::CTR);

  const uint64_t orig_size = static_cast<uint64_t>(plaintext.size());
  std::vector<uint8_t> payload(sizeof(orig_size) + plaintext.size(), 0U);
  for (size_t i = 0; i < sizeof(orig_size); ++i) {
    payload[i] = static_cast<uint8_t>((orig_size >> (i * 8)) & 0xFFULL);
  }
  std::copy(plaintext.begin(), plaintext.end(),
            payload.begin() + sizeof(orig_size));

  std::vector<uint8_t> input =
      is_stream ? payload : apply_padding(payload, bsize, pad);

  const size_t num_blocks = (input.size() + bsize - 1) / bsize;
  std::vector<uint8_t> out(is_stream ? input.size() : num_blocks * bsize, 0U);
  std::vector<uint8_t> prev_ct(bsize, 0U);
  std::vector<uint8_t> prev_pt(bsize, 0U);

  if (!iv.empty()) {
    if (iv.size() != bsize) {
      throw std::invalid_argument("Размер IV не совпадает с размером блока");
    }
    std::copy(iv.begin(), iv.end(), prev_ct.begin());
    std::copy(iv.begin(), iv.end(), prev_pt.begin());
  }

  std::mt19937_64 rng(seed);
  std::vector<uint8_t> delta(bsize, 0U);
  if (mode == CipherMode::RandomDelta) {
    for (size_t i = 0; i < bsize; ++i) {
      delta[i] = static_cast<uint8_t>(rng() & 0xFFULL);
    }
  }

  std::vector<uint8_t> reg = prev_ct;

  for (size_t blk = 0; blk < num_blocks; ++blk) {
    const size_t off = blk * bsize;
    const size_t chunk = std::min(bsize, input.size() - off);
    std::vector<uint8_t> pt_blk(bsize, 0U);
    std::copy(input.begin() + static_cast<ptrdiff_t>(off),
              input.begin() + static_cast<ptrdiff_t>(off + chunk),
              pt_blk.begin());

    std::vector<uint8_t> ct_blk(bsize, 0U);

    switch (mode) {
    case CipherMode::ECB:
      cipher.encrypt_block(pt_blk, ct_blk);
      break;

    case CipherMode::CBC: {
      xor_blocks(pt_blk, prev_ct);
      cipher.encrypt_block(pt_blk, ct_blk);
      std::copy(ct_blk.begin(), ct_blk.end(), prev_ct.begin());
      break;
    }

    case CipherMode::PCBC: {
      std::vector<uint8_t> buf = pt_blk;
      xor_blocks(buf, prev_ct);
      xor_blocks(buf, prev_pt);
      cipher.encrypt_block(buf, ct_blk);
      std::copy(pt_blk.begin(), pt_blk.end(), prev_pt.begin());
      std::copy(ct_blk.begin(), ct_blk.end(), prev_ct.begin());
      break;
    }

    case CipherMode::CFB: {
      std::vector<uint8_t> gamma(bsize, 0U);
      cipher.encrypt_block(reg, gamma);
      for (size_t i = 0; i < chunk; ++i) {
        ct_blk[i] = static_cast<uint8_t>(pt_blk[i] ^ gamma[i]);
      }
      std::copy(ct_blk.begin(), ct_blk.end(), reg.begin());
      break;
    }

    case CipherMode::OFB: {
      std::vector<uint8_t> gamma(bsize, 0U);
      cipher.encrypt_block(reg, gamma);
      std::copy(gamma.begin(), gamma.end(), reg.begin());
      for (size_t i = 0; i < chunk; ++i) {
        ct_blk[i] = static_cast<uint8_t>(pt_blk[i] ^ gamma[i]);
      }
      break;
    }

    case CipherMode::CTR: {
      std::vector<uint8_t> gamma(bsize, 0U);
      cipher.encrypt_block(reg, gamma);
      for (size_t i = 0; i < chunk; ++i) {
        ct_blk[i] = static_cast<uint8_t>(pt_blk[i] ^ gamma[i]);
      }
      increment_counter_be(reg);
      break;
    }

    case CipherMode::RandomDelta: {
      xor_blocks(pt_blk, reg);
      cipher.encrypt_block(pt_blk, ct_blk);
      for (size_t i = 0; i < bsize; ++i) {
        reg[i] = static_cast<uint8_t>(reg[i] + delta[i]);
      }
      break;
    }
    }

    std::copy(ct_blk.begin(), ct_blk.begin() + static_cast<ptrdiff_t>(chunk),
              out.begin() + static_cast<ptrdiff_t>(off));
  }

  return out;
}

std::vector<uint8_t>
CipherModeRunner::decrypt(const IBlockCipher &cipher,
                          std::span<const uint8_t> ciphertext, CipherMode mode,
                          PaddingMode pad, std::span<const uint8_t> iv,
                          uint64_t seed) {
  const size_t bsize = cipher.block_size_bytes();
  const bool is_stream = (mode == CipherMode::CFB || mode == CipherMode::OFB ||
                          mode == CipherMode::CTR);

  if (ciphertext.empty()) {
    throw std::invalid_argument("Неверная длина шифротекста");
  }
  if (!is_stream && ciphertext.size() % bsize != 0) {
    throw std::invalid_argument("Неверная длина шифротекста");
  }

  std::vector<uint8_t> out(ciphertext.size(), 0U);
  std::vector<uint8_t> prev_ct(bsize, 0U);
  std::vector<uint8_t> prev_pt(bsize, 0U);

  if (!iv.empty()) {
    if (iv.size() != bsize) {
      throw std::invalid_argument("Размер IV не совпадает с размером блока");
    }
    std::copy(iv.begin(), iv.end(), prev_ct.begin());
    std::copy(iv.begin(), iv.end(), prev_pt.begin());
  }

  std::mt19937_64 rng(seed);
  std::vector<uint8_t> delta(bsize, 0U);
  if (mode == CipherMode::RandomDelta) {
    for (size_t i = 0; i < bsize; ++i) {
      delta[i] = static_cast<uint8_t>(rng() & 0xFFULL);
    }
  }

  std::vector<uint8_t> reg = prev_ct;
  const size_t num_blocks = (ciphertext.size() + bsize - 1) / bsize;

  for (size_t blk = 0; blk < num_blocks; ++blk) {
    const size_t off = blk * bsize;
    const size_t chunk = std::min(bsize, ciphertext.size() - off);
    std::vector<uint8_t> ct_blk(bsize, 0U);
    std::copy(ciphertext.begin() + static_cast<ptrdiff_t>(off),
              ciphertext.begin() + static_cast<ptrdiff_t>(off + chunk),
              ct_blk.begin());

    std::vector<uint8_t> pt_blk(bsize, 0U);

    switch (mode) {
    case CipherMode::ECB:
      cipher.decrypt_block(ct_blk, pt_blk);
      break;

    case CipherMode::CBC: {
      cipher.decrypt_block(ct_blk, pt_blk);
      xor_blocks(pt_blk, prev_ct);
      std::copy(ct_blk.begin(), ct_blk.end(), prev_ct.begin());
      break;
    }

    case CipherMode::PCBC: {
      cipher.decrypt_block(ct_blk, pt_blk);
      xor_blocks(pt_blk, prev_ct);
      xor_blocks(pt_blk, prev_pt);
      std::copy(pt_blk.begin(), pt_blk.end(), prev_pt.begin());
      std::copy(ct_blk.begin(), ct_blk.end(), prev_ct.begin());
      break;
    }

    case CipherMode::CFB: {
      std::vector<uint8_t> gamma(bsize, 0U);
      cipher.encrypt_block(reg, gamma);
      for (size_t i = 0; i < chunk; ++i) {
        pt_blk[i] = static_cast<uint8_t>(ct_blk[i] ^ gamma[i]);
      }
      std::copy(ct_blk.begin(), ct_blk.end(), reg.begin());
      break;
    }

    case CipherMode::OFB: {
      std::vector<uint8_t> gamma(bsize, 0U);
      cipher.encrypt_block(reg, gamma);
      std::copy(gamma.begin(), gamma.end(), reg.begin());
      for (size_t i = 0; i < chunk; ++i) {
        pt_blk[i] = static_cast<uint8_t>(ct_blk[i] ^ gamma[i]);
      }
      break;
    }

    case CipherMode::CTR: {
      std::vector<uint8_t> gamma(bsize, 0U);
      cipher.encrypt_block(reg, gamma);
      for (size_t i = 0; i < chunk; ++i) {
        pt_blk[i] = static_cast<uint8_t>(ct_blk[i] ^ gamma[i]);
      }
      increment_counter_be(reg);
      break;
    }

    case CipherMode::RandomDelta: {
      cipher.decrypt_block(ct_blk, pt_blk);
      xor_blocks(pt_blk, reg);
      for (size_t i = 0; i < bsize; ++i) {
        reg[i] = static_cast<uint8_t>(reg[i] + delta[i]);
      }
      break;
    }
    }

    std::copy(pt_blk.begin(), pt_blk.begin() + static_cast<ptrdiff_t>(chunk),
              out.begin() + static_cast<ptrdiff_t>(off));
  }

  std::vector<uint8_t> unpadded =
      is_stream ? out : remove_padding(out, bsize, pad);
  if (unpadded.size() < sizeof(uint64_t)) {
    throw std::runtime_error("Повреждённый заголовок длины при дешифровании");
  }

  uint64_t orig_size = 0ULL;
  for (size_t i = 0; i < sizeof(orig_size); ++i) {
    orig_size |= static_cast<uint64_t>(unpadded[i]) << (i * 8);
  }

  if (orig_size > unpadded.size() - sizeof(orig_size)) {
    throw std::runtime_error("Некорректный исходный размер в заголовке");
  }

  return std::vector<uint8_t>(
      unpadded.begin() + static_cast<ptrdiff_t>(sizeof(orig_size)),
      unpadded.begin() + static_cast<ptrdiff_t>(sizeof(orig_size) + orig_size));
}

void CipherModeRunner::encrypt_file(const IBlockCipher &cipher,
                                    const std::filesystem::path &input_path,
                                    const std::filesystem::path &output_path,
                                    CipherMode mode, PaddingMode pad,
                                    std::span<const uint8_t> iv,
                                    uint64_t seed) {
  std::ifstream ifs(input_path, std::ios::binary);
  if (!ifs) {
    throw std::runtime_error(
        "Не удалось открыть входной файл для шифрования: " +
        input_path.string());
  }
  std::vector<uint8_t> content((std::istreambuf_iterator<char>(ifs)),
                               std::istreambuf_iterator<char>());
  const auto enc = encrypt(cipher, content, mode, pad, iv, seed);

  std::ofstream ofs(output_path, std::ios::binary | std::ios::trunc);
  if (!ofs) {
    throw std::runtime_error("Не удалось открыть выходной файл для записи: " +
                             output_path.string());
  }
  ofs.write(reinterpret_cast<const char *>(enc.data()),
            static_cast<std::streamsize>(enc.size()));
}

void CipherModeRunner::decrypt_file(const IBlockCipher &cipher,
                                    const std::filesystem::path &input_path,
                                    const std::filesystem::path &output_path,
                                    CipherMode mode, PaddingMode pad,
                                    std::span<const uint8_t> iv,
                                    uint64_t seed) {
  std::ifstream ifs(input_path, std::ios::binary);
  if (!ifs) {
    throw std::runtime_error(
        "Не удалось открыть входной файл для дешифрования: " +
        input_path.string());
  }
  std::vector<uint8_t> content((std::istreambuf_iterator<char>(ifs)),
                               std::istreambuf_iterator<char>());
  const auto dec = decrypt(cipher, content, mode, pad, iv, seed);

  std::ofstream ofs(output_path, std::ios::binary | std::ios::trunc);
  if (!ofs) {
    throw std::runtime_error("Не удалось открыть выходной файл для записи: " +
                             output_path.string());
  }
  ofs.write(reinterpret_cast<const char *>(dec.data()),
            static_cast<std::streamsize>(dec.size()));
}

} // namespace crypto_lab
