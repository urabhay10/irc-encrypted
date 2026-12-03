cmake_minimum_required(VERSION 3.14)
project(mlkem VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(BUILD_TESTS      "Build tests"            OFF)
option(BUILD_BENCHMARKS "Build benchmarks"       OFF)
option(ENABLE_SANITIZERS "Enable ASan + UBSan"  OFF)
option(ENABLE_AVX2       "Enable AVX2 NTT"       ON)

# ---------------------------------------------------------------------------
# Find OpenSSL (required for AEAD layer)
# ---------------------------------------------------------------------------
find_package(OpenSSL 3.0 REQUIRED)

# ---------------------------------------------------------------------------
# Core library: mlkem
# ---------------------------------------------------------------------------
add_library(mlkem STATIC
    src/field.cpp
    src/ntt.cpp
    src/poly.cpp
    src/polyvec.cpp
    src/cbd.cpp
    src/sampling.cpp
    src/compress.cpp
    src/serialize.cpp
    src/symmetric.cpp
    src/kpke.cpp
    src/mlkem.cpp
    src/aead.cpp
)

target_include_directories(mlkem PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)
target_include_directories(mlkem PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/mlkem)

target_link_libraries(mlkem PUBLIC OpenSSL::Crypto)

target_compile_options(mlkem PRIVATE
    -O2 -Wall -Wextra -Wpedantic
    $<$<BOOL:${ENABLE_SANITIZERS}>:-fsanitize=address,undefined>
)
target_link_options(mlkem INTERFACE
    $<$<BOOL:${ENABLE_SANITIZERS}>:-fsanitize=address,undefined>
)

# ---------------------------------------------------------------------------
# AVX2 NTT — compiled separately with -mavx2 so the rest of the lib
# doesn't require AVX2 support (runtime dispatch selects at startup).
# ---------------------------------------------------------------------------
if(ENABLE_AVX2)
    add_library(mlkem_avx2 STATIC src/ntt_avx2.cpp)
    target_include_directories(mlkem_avx2 PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include/mlkem)
    target_compile_options(mlkem_avx2 PRIVATE -O3 -mavx2 -Wall)
    target_link_libraries(mlkem PUBLIC mlkem_avx2)
    target_compile_definitions(mlkem PUBLIC MLKEM_AVX2_AVAILABLE)
else()
    # Provide stub symbols so ntt_dispatch falls back to scalar
    add_library(mlkem_avx2 STATIC src/ntt_avx2.cpp)
    target_include_directories(mlkem_avx2 PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include/mlkem)
    target_compile_options(mlkem_avx2 PRIVATE -O2)
    target_link_libraries(mlkem PUBLIC mlkem_avx2)
endif()

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
if(BUILD_TESTS)
    include(FetchContent)
    FetchContent_Declare(
        googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.zip
    )
    FetchContent_MakeAvailable(googletest)

    enable_testing()

    # Helper macro to reduce repetition
    macro(add_mlkem_test name src)
        add_executable(${name} ${src})
        target_link_libraries(${name} mlkem gtest_main)
        target_include_directories(${name} PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include/mlkem)
        add_test(NAME ${name} COMMAND ${name})
    endmacro()

    add_mlkem_test(test_field           tests/test_field.cpp)
    add_mlkem_test(test_ntt             tests/test_ntt.cpp)
    add_mlkem_test(test_poly            tests/test_poly.cpp)
    add_mlkem_test(test_compress        tests/test_compress.cpp)
    add_mlkem_test(test_serialize       tests/test_serialize.cpp)
    add_mlkem_test(test_kpke            tests/test_kpke.cpp)
    add_mlkem_test(test_mlkem           tests/test_mlkem.cpp)
    add_mlkem_test(test_kat             tests/test_kat.cpp)
    add_mlkem_test(test_secure_buffer   tests/test_secure_buffer.cpp)
    add_mlkem_test(test_aead            tests/test_aead.cpp)
    add_mlkem_test(test_ntt_avx2        tests/test_ntt_avx2.cpp)
    add_mlkem_test(test_mlkem768        tests/test_mlkem768.cpp)
endif()

# ---------------------------------------------------------------------------
# Demo application (full AEAD stack)
# ---------------------------------------------------------------------------
add_executable(demo src/demo.cpp)
target_link_libraries(demo mlkem)
target_include_directories(demo PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include/mlkem)

# ---------------------------------------------------------------------------
# Benchmarks
# ---------------------------------------------------------------------------
if(BUILD_BENCHMARKS AND EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/bench_mlkem.cpp)
    add_executable(bench_mlkem benchmarks/bench_mlkem.cpp)
    target_link_libraries(bench_mlkem mlkem)
    target_include_directories(bench_mlkem PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include/mlkem)
    target_compile_options(bench_mlkem PRIVATE -O3 -march=native)

    # ML-KEM vs OpenSSL RSA-OAEP; same flags as the library (-O2) for both.
    add_executable(bench_pqc_vs_rsa benchmarks/bench_pqc_vs_rsa.cpp)
    target_link_libraries(bench_pqc_vs_rsa mlkem OpenSSL::Crypto)
    target_include_directories(bench_pqc_vs_rsa PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/include/mlkem)
    target_compile_options(bench_pqc_vs_rsa PRIVATE -O2)
endif()

# ---------------------------------------------------------------------------
# CLI applications
# ---------------------------------------------------------------------------
add_executable(kyber_sender   apps/kyber_sender.cpp)
target_link_libraries(kyber_sender mlkem)
target_include_directories(kyber_sender PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include/mlkem)

add_executable(kyber_receiver apps/kyber_receiver.cpp)
target_link_libraries(kyber_receiver mlkem)
target_include_directories(kyber_receiver PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include/mlkem)

add_executable(walkthrough apps/walkthrough.cpp)
target_link_libraries(walkthrough mlkem)
target_include_directories(walkthrough PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include/mlkem)
add_executable(explain apps/explain.cpp)
target_link_libraries(explain mlkem)
target_include_directories(explain PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include/mlkem)

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------
install(TARGETS mlkem
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
)
install(DIRECTORY include/mlkem DESTINATION include)
