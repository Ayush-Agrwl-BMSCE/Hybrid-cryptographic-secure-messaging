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

add_executable(attack_suite
    ${CORE_CRYPTO_SOURCES}
    attacks/rsa_factorization.cpp
    attacks/mitm_tamper_attack.cpp
    attacks/gcm_nonce_reuse.cpp
    attacks/rsa_malleability.cpp
    attacks/replay_attack.cpp
    attacks/attack_suite.cpp
)

target_include_directories(attack_suite PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/attacks
)

target_link_libraries(attack_suite PRIVATE OpenSSL::Crypto)

if(MSVC)
    target_compile_options(attack_suite PRIVATE /W4)
else()
    target_compile_options(attack_suite PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME HybridCryptoTests COMMAND test_crypto)
add_test(NAME HybridCryptoAttacks COMMAND attack_suite)

add_custom_target(run_all_tests
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
    DEPENDS test_crypto attack_suite
    USES_TERMINAL
)
