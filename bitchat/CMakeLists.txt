# Self-contained: build with  mkdir build && cd build && cmake .. && make
cmake_minimum_required(VERSION 3.14)
project(bitchat LANGUAGES CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()
find_package(OpenSSL 3.0 REQUIRED)
add_subdirectory(../pqc ${CMAKE_BINARY_DIR}/pqc_build)
add_executable(bitchat bitchat.cpp)
target_include_directories(bitchat PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../irc
    ${CMAKE_CURRENT_SOURCE_DIR}/../pqc/include/mlkem)
target_compile_options(bitchat PRIVATE -O2 -Wall -Wextra)
target_link_libraries(bitchat PRIVATE pthread mlkem bluetooth)
