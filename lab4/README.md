cd ~/Projects/cryptography/lab4
cmake -S . -B build
cmake --build build

./build/main roots 14
./build/main roots all > roots.txt
./build/main dh des
./build/main dh rijndael