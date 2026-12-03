# Builds libpqc_ffi.so (C API over pqc/) for the Python BLE mesh node.
cmake_minimum_required(VERSION 3.14)
project(pqc_ffi LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)   # static mlkem must be PIC to link into a .so
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()
find_package(OpenSSL 3.0 REQUIRED)
add_subdirectory(../../pqc ${CMAKE_BINARY_DIR}/pqc_build)
add_library(pqc_ffi SHARED pqc_ffi.cpp)
target_include_directories(pqc_ffi PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/../../pqc/include/mlkem)
target_link_libraries(pqc_ffi PRIVATE mlkem OpenSSL::Crypto)
