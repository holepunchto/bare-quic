cmake_minimum_required(VERSION 4.0)

find_package(cmake-bare REQUIRED PATHS node_modules/cmake-bare)
find_package(cmake-fetch REQUIRED PATHS node_modules/cmake-fetch)

project(bare_quic C CXX)

bare_target(target)

if(target MATCHES "win32")
  add_definitions(-DWIN32_LEAN_AND_MEAN)
endif()

if(target MATCHES "win32-x64")
  enable_language(ASM_NASM)
else()
  enable_language(ASM)
endif()

set(BUILD_TESTING OFF)

fetch_package("github:google/boringssl#0.20261208.0")

set(ENABLE_LIB_ONLY ON)
set(ENABLE_SHARED_LIB OFF)
set(ENABLE_STATIC_LIB ON)
set(ENABLE_OPENSSL OFF)

fetch_package("github:ngtcp2/ngtcp2@1.26.0" SOURCE_DIR ngtcp2 BINARY_DIR ngtcp2_build)

set_target_properties(
  ngtcp2_static
  PROPERTIES
  POSITION_INDEPENDENT_CODE ON
)

fetch_package("github:ngtcp2/nghttp3@1.19.0" SOURCE_DIR nghttp3 BINARY_DIR nghttp3_build PATCHES patches/01-nghttp3-check-target.patch)

set_target_properties(
  nghttp3_static
  PROPERTIES
  POSITION_INDEPENDENT_CODE ON
)

target_include_directories(
  nghttp3_static
  INTERFACE
    "$<BUILD_INTERFACE:${nghttp3}/lib/includes>"
    "$<BUILD_INTERFACE:${nghttp3_build}/lib/includes>"
)

add_library(ngtcp2_crypto_boringssl STATIC)

set_target_properties(
  ngtcp2_crypto_boringssl
  PROPERTIES
  C_VISIBILITY_PRESET hidden
  POSITION_INDEPENDENT_CODE ON
)

target_sources(
  ngtcp2_crypto_boringssl
  PRIVATE
    "${ngtcp2}/crypto/boringssl/boringssl.c"
    "${ngtcp2}/crypto/shared.c"
)

target_compile_definitions(
  ngtcp2_crypto_boringssl
  PRIVATE
    HAVE_CONFIG_H
    BUILDING_NGTCP2
)

target_include_directories(
  ngtcp2_crypto_boringssl
  PUBLIC
    "${ngtcp2}/crypto/includes"
  PRIVATE
    "${ngtcp2}/crypto"
    "${ngtcp2}/lib"
    "${ngtcp2_build}"
)

target_link_libraries(
  ngtcp2_crypto_boringssl
  PUBLIC
    ngtcp2_static
    ssl
)

set(certificates_bundle "${CMAKE_CURRENT_BINARY_DIR}/certificates.pem")

file(DOWNLOAD
  "https://curl.se/ca/cacert-2026-12-03.pem"
  "${certificates_bundle}"
  EXPECTED_HASH SHA256=e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12
  TLS_VERSION 1.2
  TLS_VERIFY ON
)

file(READ "${certificates_bundle}" certificates_data HEX)

string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," certificates_array "${certificates_data}")

set(certificates "${CMAKE_CURRENT_BINARY_DIR}/certificates.h")

configure_file(lib/certificates.h.in "${certificates}" @ONLY)

add_bare_module(bare_quic)

target_sources(
  ${bare_quic}
  PRIVATE
    binding.c
    lib/endpoint.c
    "${certificates}"
)

target_include_directories(
  ${bare_quic}
  PRIVATE
    "${CMAKE_CURRENT_BINARY_DIR}"
)

target_link_libraries(
  ${bare_quic}
  PRIVATE
    ngtcp2_crypto_boringssl
    ngtcp2_static
    nghttp3_static
    ssl
)
