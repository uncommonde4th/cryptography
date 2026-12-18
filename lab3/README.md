```bash
cd ~/Projects/cryptography/lab3
cmake -S . -B build
cmake --build build

./build/rijndael_demo
./build/rijndael_demo --help
./build/rijndael_demo -algo=AES-128 -mod=CBC -pad=PKCS7 samples/lab1.zip
```
