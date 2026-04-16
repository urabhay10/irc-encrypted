cmake_minimum_required(VERSION 3.14)
project(QuantumIRC LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# ---------------------------------------------------------------------------
# OpenSSL (required by pqc library and server's PBKDF2 password hashing)
# ---------------------------------------------------------------------------
find_package(OpenSSL 3.0 REQUIRED)

# ---------------------------------------------------------------------------
# pqc library — ML-KEM-768 + AES-256-GCM
# Builds the static `mlkem` target from the sibling pqc/ directory.
# ---------------------------------------------------------------------------
add_subdirectory(../pqc ${CMAKE_BINARY_DIR}/pqc_build)

# ---------------------------------------------------------------------------
# Server
#   Blind relay — no crypto primitives.
#   Links only OpenSSL (for PBKDF2 password hashing) and pthreads.
# ---------------------------------------------------------------------------
add_executable(server server.cpp)
target_compile_options(server PRIVATE -O2 -Wall -Wextra)
target_link_libraries(server PRIVATE pthread OpenSSL::Crypto)

# ---------------------------------------------------------------------------
# Client
#   Full ML-KEM-768 + AES-256-GCM via the mlkem static library.
#   crypto.hpp includes mlkem768.hpp and aead.hpp from pqc/include/mlkem/.
# ---------------------------------------------------------------------------
add_executable(client client.cpp)
target_include_directories(client PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../pqc/include/mlkem)
target_compile_options(client PRIVATE -O2 -Wall -Wextra)
target_link_libraries(client PRIVATE pthread mlkem)
