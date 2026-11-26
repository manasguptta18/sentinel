cmake_minimum_required(VERSION 3.20)

project(Sentinel VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(sentinel src/main.cpp)
target_compile_features(sentinel PRIVATE cxx_std_20)
target_compile_definitions(sentinel PRIVATE SENTINEL_VERSION="${PROJECT_VERSION}")

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(sentinel PRIVATE -Wall -Wextra -Wpedantic)
endif()

include(CTest)
if(BUILD_TESTING)
    foreach(case IN ITEMS default version help invalid extra)
        add_test(NAME cli.${case}
            COMMAND "${CMAKE_COMMAND}"
                "-DPROGRAM=$<TARGET_FILE:sentinel>"
                "-DCASE=${case}"
                "-DVERSION=${PROJECT_VERSION}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_cli.cmake")
    endforeach()
endif()

# Optional packet capture support
option(SENTINEL_ENABLE_PCAP "Enable libpcap support" OFF)

if(SENTINEL_ENABLE_PCAP)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(PCAP REQUIRED IMPORTED_TARGET libpcap)

    target_link_libraries(sentinel PRIVATE PkgConfig::PCAP)
    target_compile_definitions(sentinel PRIVATE SENTINEL_HAS_PCAP=1)
endif()
