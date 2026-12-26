cmake_minimum_required (VERSION 2.8.11)
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Debug and Optimization Flags
set(CMAKE_C_FLAGS_DEBUG "${CMAKE_C_FLAGS_DEBUG} -O0 -g")
set(CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG} -O0 -g")
set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -O3")
set(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} -O3")

# Architecture-specific flag
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -march=native")

project (mpcauth)
set(NAME "mpcauth")

set(PAPER_AUTH_PARTIES "3" CACHE STRING "Number of nodes for the paper_auth MPC binary")
if(NOT PAPER_AUTH_PARTIES MATCHES "^[0-9]+$" OR PAPER_AUTH_PARTIES LESS 2)
    message(FATAL_ERROR "PAPER_AUTH_PARTIES must be an integer >= 2")
endif()

set(MPCAUTH_CIRCUIT_DIR "${CMAKE_BINARY_DIR}/files")
set(MPCAUTH_COMPARISON_CIRCUIT "${MPCAUTH_CIRCUIT_DIR}/comparison256.txt")
add_custom_command(
    OUTPUT "${MPCAUTH_COMPARISON_CIRCUIT}"
    COMMAND ${CMAKE_COMMAND} -E make_directory "${MPCAUTH_CIRCUIT_DIR}"
    COMMAND ${CMAKE_COMMAND} -DOUTPUT="${MPCAUTH_COMPARISON_CIRCUIT}" -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/generate_comparison256.cmake"
    DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/generate_comparison256.cmake"
)
add_custom_target(generate_comparison256 DEPENDS "${MPCAUTH_COMPARISON_CIRCUIT}")

# Required Packages
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)

# Includes
include_directories(${OPENSSL_INCLUDE_DIR})
link_libraries(OpenSSL::Crypto)
link_libraries(${CMAKE_THREAD_LIBS_INIT})

include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/emp-tool/
    ${CMAKE_CURRENT_SOURCE_DIR}/emp-ot/
    ${CMAKE_CURRENT_SOURCE_DIR}/emp-agmpc/
    ${CMAKE_CURRENT_SOURCE_DIR}/external/jsoncpp/include
    ${CMAKE_CURRENT_SOURCE_DIR}/utils
)

# Add Subdirectories
add_subdirectory(emp-tool)
add_subdirectory(emp-ot)
add_subdirectory(emp-agmpc)
add_subdirectory(./external/jsoncpp)

add_executable(paper_auth_mpc_${PAPER_AUTH_PARTIES} paper_auth/native/compare.cpp)
target_compile_definitions(paper_auth_mpc_${PAPER_AUTH_PARTIES} PRIVATE PAPER_AUTH_PARTIES=${PAPER_AUTH_PARTIES})
target_link_libraries(paper_auth_mpc_${PAPER_AUTH_PARTIES} PRIVATE emp-tool jsoncpp_lib OpenSSL::Crypto OpenSSL::SSL)

# Independent TLS-in-SMPC runtime diagnostics. These do not implement gateway TLS.
set(TLS_SMPC_PARTIES "2;3;4" CACHE STRING "Participant counts for native TLS-SMPC diagnostic binaries")
set(TLS_SMPC_BUILD_COUNTS ${TLS_SMPC_PARTIES})
list(REMOVE_DUPLICATES TLS_SMPC_BUILD_COUNTS)
foreach(TLS_SMPC_COUNT ${TLS_SMPC_BUILD_COUNTS})
    if(NOT TLS_SMPC_COUNT MATCHES "^[1-9][0-9]*$" OR TLS_SMPC_COUNT LESS 2)
        message(FATAL_ERROR "TLS_SMPC_PARTIES must be a semicolon-separated list of integers >= 2")
    endif()
    add_executable(tls_smpc_native_${TLS_SMPC_COUNT}
        tls_smpc/native/main.cpp tls_smpc/native/smoke_test.cpp tls_smpc/native/crypto/circuit.cpp
        tls_smpc/native/crypto/aes128.cpp tls_smpc/native/crypto/gcm.cpp)
    target_compile_definitions(tls_smpc_native_${TLS_SMPC_COUNT} PRIVATE TLS_SMPC_PARTIES=${TLS_SMPC_COUNT})
    target_link_libraries(tls_smpc_native_${TLS_SMPC_COUNT} PRIVATE emp-tool jsoncpp_lib OpenSSL::Crypto OpenSSL::SSL)
endforeach()

# Explicit test-only plaintext circuit evaluator, never used by the native backend.
add_executable(tls_smpc_crypto_circuit_test
    tls_smpc/tests/crypto_circuit_test.cpp tls_smpc/native/crypto/circuit.cpp tls_smpc/native/crypto/aes128.cpp)
target_link_libraries(tls_smpc_crypto_circuit_test PRIVATE jsoncpp_lib OpenSSL::Crypto)

add_executable(tls_smpc_aead_circuit_test tls_smpc/tests/aead_circuit_test.cpp
    tls_smpc/native/crypto/circuit.cpp tls_smpc/native/crypto/aes128.cpp tls_smpc/native/crypto/gcm.cpp)
target_link_libraries(tls_smpc_aead_circuit_test PRIVATE jsoncpp_lib OpenSSL::Crypto)

add_executable(tls_smpc_boolean_optimization_test tls_smpc/tests/boolean_optimization_test.cpp)
target_link_libraries(tls_smpc_boolean_optimization_test PRIVATE jsoncpp_lib OpenSSL::Crypto)


add_executable(auth_passcode_2PC ./apps/auth_passcode_2PC.cpp ./utils/base64.cpp)
add_dependencies(auth_passcode_2PC generate_comparison256)
target_compile_definitions(auth_passcode_2PC PRIVATE MPCAUTH_DEFAULT_CIRCUIT_DIR="${MPCAUTH_CIRCUIT_DIR}")
target_link_libraries(
    auth_passcode_2PC
    PRIVATE
    emp-tool
    jsoncpp_lib
    OpenSSL::Crypto # <-- explicitly link against OpenSSL's crypto library
    OpenSSL::SSL    # <-- explicitly link against OpenSSL's SSL library
)

add_executable(auth_passcode_3PC ./apps/auth_passcode_3PC.cpp ./utils/base64.cpp)
add_dependencies(auth_passcode_3PC generate_comparison256)
target_compile_definitions(auth_passcode_3PC PRIVATE MPCAUTH_DEFAULT_CIRCUIT_DIR="${MPCAUTH_CIRCUIT_DIR}")
target_link_libraries(
    auth_passcode_3PC
    PRIVATE
    emp-tool
    jsoncpp_lib
    OpenSSL::Crypto # <-- explicitly link against OpenSSL's crypto library
    OpenSSL::SSL    # <-- explicitly link against OpenSSL's SSL library
)

add_executable(aes_ctr "./apps/aes_ctr.cpp")
add_dependencies(aes_ctr generate_comparison256)
target_compile_definitions(aes_ctr PRIVATE MPCAUTH_DEFAULT_CIRCUIT_DIR="${MPCAUTH_CIRCUIT_DIR}")
target_link_libraries(
    aes_ctr
    PRIVATE
    jsoncpp_lib
    OpenSSL::Crypto # <-- explicitly link against OpenSSL's crypto library
    OpenSSL::SSL    # <-- explicitly link against OpenSSL's SSL library
)

add_executable(create_authshare_3PC "./apps/create_authshare_3PC.cpp")
target_link_libraries(
    create_authshare_3PC
    PRIVATE
    OpenSSL::Crypto # <-- explicitly link against OpenSSL's crypto library
    OpenSSL::SSL    # <-- explicitly link against OpenSSL's SSL library
)

add_executable(create_authshare_2PC "./apps/create_authshare_2PC.cpp")
target_link_libraries(
    create_authshare_2PC
    PRIVATE
    OpenSSL::Crypto # <-- explicitly link against OpenSSL's crypto library
    OpenSSL::SSL    # <-- explicitly link against OpenSSL's SSL library
)

add_executable(sharding "./apps/sharding.cpp")
add_dependencies(sharding generate_comparison256)
target_compile_definitions(sharding PRIVATE MPCAUTH_DEFAULT_CIRCUIT_DIR="${MPCAUTH_CIRCUIT_DIR}")
target_link_libraries(
    sharding
    PRIVATE
    emp-tool
    jsoncpp_lib
    OpenSSL::Crypto
    OpenSSL::SSL
)
