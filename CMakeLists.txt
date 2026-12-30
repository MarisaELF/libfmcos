cmake_minimum_required(VERSION 3.16)

project(libfmcos VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(FMCOS_BUILD_TESTS "Build libfmcos and PAM unit tests" ON)
option(FMCOS_BUILD_PAM "Build the PAM module and login-card tool" ON)

# 各单元产物统一输出到构建目录根，便于直接运行与安装。
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")

if(FMCOS_BUILD_TESTS)
    enable_testing()
endif()

add_subdirectory(src)

add_subdirectory(cli)

if(FMCOS_BUILD_PAM)
    add_subdirectory(pam)
endif()

if(FMCOS_BUILD_TESTS)
    add_subdirectory(tests)
endif()
