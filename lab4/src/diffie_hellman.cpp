#include "diffie_hellman.hpp"

#include <cerrno>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>

#include "des.hpp"
#include "number_theory.hpp"
#include "random.hpp"
#include "rijndael.hpp"

namespace lab4 {
namespace {

using bytes = std::vector<std::uint8_t>;
using lab2::big_int;
using lab2::number_theory;

const big_int modulus(
    "0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA051015"
    "728E5A8AACAA68FFFFFFFFFFFFFFFF");

void send_packet(int fd, const bytes& packet) {
  if (write(fd, packet.data(), packet.size()) !=
      static_cast<ssize_t>(packet.size()))
    throw std::runtime_error("Ошибка отправки");
}

bytes receive_packet(int fd, std::size_t size) {
  bytes packet(size);
  std::size_t offset = 0;
  while (offset < size) {
    auto count = read(fd, packet.data() + offset, size - offset);
    if (count < 0 && errno == EINTR) continue;
    if (count <= 0) throw std::runtime_error("Ошибка получения блока");
    offset += count;
  }
  return packet;
}

bytes to_bytes(big_int value, std::size_t size) {
  bytes result(size);
  for (auto i = size; i > 0; --i) {
    result[i - 1] = static_cast<std::uint8_t>(value & 255);
    value >>= 8;
  }
  return result;
}

void exchange(int input, int output, bool alice, std::string_view algorithm) {
  auto secret = lab2::random_between(2, (modulus - 1) / 2 - 1);
  auto public_key = number_theory::mod_pow(2, secret, modulus);
  send_packet(output, to_bytes(public_key, 256));

  big_int peer = 0;
  for (auto byte : receive_packet(input, 256))
    peer = (peer << 8) + byte;
  if (peer < 2 || peer > modulus - 2 ||
      number_theory::mod_pow(peer, (modulus - 1) / 2, modulus) != 1)
    throw std::runtime_error("Некорректный открытый ключ");
  auto shared = number_theory::mod_pow(peer, secret, modulus);

  std::unique_ptr<lab1::i_block_cipher> cipher;
  if (algorithm == "des")
    cipher = std::make_unique<lab1::des>();
  else
    cipher = std::make_unique<crypto_lab::rijndael_cipher>();
  cipher->set_key(to_bytes(shared, cipher->block_size()));

  if (alice) {
    auto message = lab2::random_bits(cipher->block_size() * 8);
    auto block = to_bytes(message, cipher->block_size());
    send_packet(output, cipher->encrypt_block(block));
    if (receive_packet(input, block.size()) != block)
      throw std::runtime_error("Расшифрованный блок не совпал с исходным");
  } else {
    auto encrypted = receive_packet(input, cipher->block_size());
    send_packet(output, cipher->decrypt_block(encrypted));
  }
}

}

void diffie_hellman(std::string_view algorithm) {
  if (algorithm != "des" && algorithm != "rijndael")
    throw std::invalid_argument("Выберите des или rijndael");
  int forward[2], backward[2];
  if (pipe(forward) < 0)
    throw std::runtime_error("Не удалось создать канал связи");
  if (pipe(backward) < 0) {
    close(forward[0]);
    close(forward[1]);
    throw std::runtime_error("Не удалось создать обратный канал");
  }
  std::signal(SIGPIPE, SIG_IGN);
  auto pid = fork();
  if (pid < 0) {
    for (int fd : forward) close(fd);
    for (int fd : backward) close(fd);
    throw std::runtime_error("Не удалось создать процесс");
  }
  bool alice = pid != 0;
  auto incoming = alice ? backward : forward;
  auto outgoing = alice ? forward : backward;
  close(incoming[1]);
  close(outgoing[0]);
  bool ok = true;
  try {
    exchange(incoming[0], outgoing[1], alice, algorithm);
  } catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    ok = false;
  }
  close(incoming[0]);
  close(outgoing[1]);
  if (!alice) std::_Exit(ok ? 0 : 1);

  int status;
  pid_t waited;
  do {
    waited = waitpid(pid, &status, 0);
  } while (waited < 0 && errno == EINTR);
  if (!ok || waited < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
    throw std::runtime_error("Обмен завершился ошибкой");
  std::cout << algorithm << ": процесс " << getpid() << " зашифровал блок, процесс "
            << pid << " расшифровал. Блоки совпали.\n";
}

}
