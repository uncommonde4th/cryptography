cmake_minimum_required(VERSION 3.20)
project(lab4 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

find_package(Boost 1.70 REQUIRED)

add_executable(main
    src/main.cpp
    src/primitive_roots.cpp
    src/diffie_hellman.cpp
    ../lab1/src/bit_utils.cpp
    ../lab1/src/feistel_network.cpp
    ../lab1/src/des.cpp
    ../lab2/src/number_theory.cpp
    ../lab2/src/random.cpp
    ../lab3/src/gf256_service.cpp
    ../lab3/src/rijndael.cpp
)

target_include_directories(main PRIVATE include ../lab1/include ../lab2/include ../lab3/include)
target_link_libraries(main PRIVATE Boost::headers)
target_compile_options(main PRIVATE -Wall -Wextra)
