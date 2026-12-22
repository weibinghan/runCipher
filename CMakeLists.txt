cmake_minimum_required(VERSION 3.30)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
project(runCipher)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_EXTENSIONS ON)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_BUILD_TYPE Release)
#if(DEP_DIR_OPENSSL)
#    SET(OPENSSL_CUSTOM_DIR "${DEP_DIR_OPENSSL}")
#elseif(DEFINED ENV{DEP_DIR_OPENSSL} AND NOT "$ENV{DEP_DIR_OPENSSL}" STREQUAL "")
#    SET(OPENSSL_CUSTOM_DIR "$ENV{DEP_DIR_OPENSSL}")
#endif()

set (OPENSSL_CUSTOM_DIR  ${CMAKE_CURRENT_SOURCE_DIR}/deps/local)

#if(OPENSSL_CUSTOM_DIR)
    if(EXISTS "${OPENSSL_CUSTOM_DIR}/include")
        set(OPENSSL_INCLUDE_DIR ${OPENSSL_CUSTOM_DIR}/include)
    else()
        message(FATAL_ERROR "not found openssl include")
    endif()
    if(EXISTS "${OPENSSL_CUSTOM_DIR}/lib/libcrypto.a" AND EXISTS  "${OPENSSL_CUSTOM_DIR}/lib/libssl.a")
        set(OPENSSL_LIBRARIES "${OPENSSL_CUSTOM_DIR}/lib/libcrypto.a;${OPENSSL_CUSTOM_DIR}/lib/libssl.a")
    elseif(EXISTS "${OPENSSL_CUSTOM_DIR}/lib64/libcrypto.a" AND EXISTS  "${OPENSSL_CUSTOM_DIR}/lib64/libssl.a")
        set(OPENSSL_LIBRARIES "${OPENSSL_CUSTOM_DIR}/lib64/libcrypto.a;${OPENSSL_CUSTOM_DIR}/lib64/libssl.a")
    else()
        message(FATAL_ERROR "not found openssl include")
    endif()
#else()
#    set(OPENSSL_USE_STATIC_LIBS TRUE)
#    set(OPENSSL_USE_STATIC_LIBS TRUE)
#    find_package(OpenSSL  3.5.0 REQUIRED)
#endif()


message("OPENSSL_INCLUDE_DIR: ${OPENSSL_INCLUDE_DIR}")
message("OPENSSL_LIBRARIES: ${OPENSSL_LIBRARIES}")


include_directories(${OPENSSL_INCLUDE_DIR})



aux_source_directory(${CMAKE_CURRENT_SOURCE_DIR}/src  SRC)
add_executable(${PROJECT_NAME} main.c ${SRC})
target_compile_options(${PROJECT_NAME} PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    #-Werror              # 警告即错误，逼迫自己写出零警告的高质量代码
    -Wshadow
    -Wcast-align
    -Wconversion
    -Wsign-conversion
    -Wnull-dereference
    -Wformat=2
)
target_link_libraries(${PROJECT_NAME} ${OPENSSL_LIBRARIES})
