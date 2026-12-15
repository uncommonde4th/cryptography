cmake_minimum_required(VERSION 3.20)
project(lab3_rijndael LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(Threads REQUIRED)

add_executable(rijndael_demo
    src/main.cpp
    ../lab1/src/cipher_context.cpp
    src/gf256_service.cpp
    src/rijndael.cpp
)

target_include_directories(rijndael_demo PRIVATE
    include
    ../lab1/include
)

target_link_libraries(rijndael_demo PRIVATE Threads::Threads)

if(MSVC)
    target_compile_options(rijndael_demo PRIVATE /W4 /O2)
else()
    target_compile_options(rijndael_demo PRIVATE -Wall -Wextra -Wpedantic -O2)
endif()