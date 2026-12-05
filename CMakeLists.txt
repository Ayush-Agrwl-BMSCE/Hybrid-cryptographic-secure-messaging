cmake_minimum_required(VERSION 3.16)
project(HybridCryptographicSecureMessaging VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(OpenSSL REQUIRED)

set(CORE_CRYPTO_SOURCES
    src/key_manager.cpp
    src/aes_encryption.cpp
    src/rsa_encryption.cpp
    src/messaging.cpp
)

add_executable(hybrid_messaging
    ${CORE_CRYPTO_SOURCES}
    src/main.cpp
    tests/test_crypto.cpp
)

target_include_directories(hybrid_messaging PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(hybrid_messaging PRIVATE OpenSSL::Crypto)

if(MSVC)
    target_compile_options(hybrid_messaging PRIVATE /W4)
else()
    target_compile_options(hybrid_messaging PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(test_crypto
    ${CORE_CRYPTO_SOURCES}
    tests/test_crypto.cpp
)

target_compile_definitions(test_crypto PRIVATE BUILD_TEST_EXECUTABLE)

target_include_directories(test_crypto PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(test_crypto PRIVATE OpenSSL::Crypto)

if(MSVC)
    target_compile_options(test_crypto PRIVATE /W4)
else()
    target_compile_options(test_crypto PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME HybridCryptoTests COMMAND test_crypto)
