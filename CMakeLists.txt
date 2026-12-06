cmake_minimum_required(VERSION 3.20)

project(Sentinel VERSION 0.1.0 LANGUAGES CXX)
set(CMAKE_CXX_EXTENSIONS OFF)

option(SENTINEL_ENABLE_PCAP "Enable offline and passive inspection libpcap support" OFF)
option(SENTINEL_ENABLE_LEGACY_DATASET_TESTS "Run archived dataset/ML contracts outside revised Phase 1" OFF)
option(SENTINEL_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

add_library(sentinel_core
    src/capture/packet.cpp
    src/capture/decoder.cpp
    src/cic/engine.cpp
    src/offline/engine.cpp
    src/offline/features.cpp
    src/offline/reader.cpp)
target_include_directories(sentinel_core PUBLIC src)
target_compile_features(sentinel_core PUBLIC cxx_std_20)

if(SENTINEL_ENABLE_PCAP)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(PCAP QUIET IMPORTED_TARGET libpcap>=1.5.1)
    if(NOT PCAP_FOUND)
        message(FATAL_ERROR "SENTINEL_ENABLE_PCAP requires libpcap development files and pkg-config. Install libpcap-dev or set PKG_CONFIG_PATH. Disable with -DSENTINEL_ENABLE_PCAP=OFF.")
    endif()
    target_link_libraries(sentinel_core PRIVATE PkgConfig::PCAP)
    target_compile_definitions(sentinel_core PRIVATE SENTINEL_HAS_PCAP=1)
endif()

add_executable(sentinel-cic src/cic/main.cpp)
target_link_libraries(sentinel-cic PRIVATE sentinel_core)
add_executable(sentinel src/main.cpp)
target_link_libraries(sentinel PRIVATE sentinel_core)
target_compile_definitions(sentinel PRIVATE SENTINEL_VERSION="${PROJECT_VERSION}")

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(sentinel_core PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    target_compile_options(sentinel PRIVATE -Wall -Wextra -Wpedantic)
    if(SENTINEL_ENABLE_SANITIZERS)
        target_compile_options(sentinel_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
        target_link_options(sentinel_core PUBLIC -fsanitize=address,undefined)
    endif()
elseif(SENTINEL_ENABLE_SANITIZERS)
    message(FATAL_ERROR "Sanitizers require GCC or Clang")
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_executable(sentinel-inspect src/inspection/main.cpp)
    target_link_libraries(sentinel-inspect PRIVATE sentinel_core)
    if(SENTINEL_ENABLE_PCAP)
        target_link_libraries(sentinel-inspect PRIVATE PkgConfig::PCAP)
        target_compile_definitions(sentinel-inspect PRIVATE SENTINEL_HAS_PCAP=1)
    endif()
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(sentinel-inspect PRIVATE -Wall -Wextra -Wpedantic -Wconversion)
    endif()
endif()

include(CTest)
if(BUILD_TESTING)
    add_executable(cic_tests tests/cic_engine.cpp)
    target_link_libraries(cic_tests PRIVATE sentinel_core)
    add_test(NAME cic.engine COMMAND cic_tests)
    foreach(case IN ITEMS default version help invalid extra)
        add_test(NAME cli.${case}
            COMMAND "${CMAKE_COMMAND}"
                "-DPROGRAM=$<TARGET_FILE:sentinel>"
                "-DCASE=${case}"
                "-DVERSION=${PROJECT_VERSION}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/check_cli.cmake")
    endforeach()
    add_executable(selective_tests tests/selective_tests.cpp)
    target_link_libraries(selective_tests PRIVATE sentinel_core)
    add_test(NAME features.selective COMMAND selective_tests)
    set_tests_properties(features.selective PROPERTIES TIMEOUT 60)
    add_executable(core_tests tests/core_tests.cpp)
    target_link_libraries(core_tests PRIVATE sentinel_core)
    add_test(NAME offline.core COMMAND core_tests)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_test(NAME cic.cli COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/cic_cli.py" "$<TARGET_FILE:sentinel-cic>")
    add_test(NAME dataset.v2_pilot COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/dataset/test_v2_pilot.py"
        "$<TARGET_FILE:sentinel>" "${SENTINEL_ENABLE_PCAP}")
    set_tests_properties(dataset.v2_pilot PROPERTIES TIMEOUT 60)
    add_test(NAME dataset.collection COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/dataset/test_collection.py")
    set_tests_properties(dataset.collection PROPERTIES TIMEOUT 60)
    add_test(NAME offline.integration COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/offline_integration.py"
        "$<TARGET_FILE:sentinel>" "${SENTINEL_ENABLE_PCAP}")
    add_executable(acceptance_tests tests/acceptance_tests.cpp)
    target_link_libraries(acceptance_tests PRIVATE sentinel_core)
    add_test(NAME offline.acceptance COMMAND acceptance_tests)
    add_test(NAME offline.acceptance.integration COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/acceptance_integration.py"
        "$<TARGET_FILE:sentinel>" "${SENTINEL_ENABLE_PCAP}" "$<TARGET_FILE:acceptance_tests>")
    set_tests_properties(offline.core offline.integration offline.acceptance
        offline.acceptance.integration PROPERTIES TIMEOUT 60)
    if(SENTINEL_ENABLE_LEGACY_DATASET_TESTS)
    add_test(NAME dataset.pipeline COMMAND "${Python3_EXECUTABLE}"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/dataset/test_pipeline.py"
        "$<TARGET_FILE:sentinel>" "${SENTINEL_ENABLE_PCAP}")
    set_tests_properties(dataset.pipeline PROPERTIES TIMEOUT 120)
    endif()
    if(TARGET sentinel-inspect)
        set(INSPECTION_FIXTURE "-")
        if(SENTINEL_ENABLE_PCAP)
            add_executable(inspection_fixture src/inspection/main.cpp tests/inspection_pcap_stub.cpp)
            target_link_libraries(inspection_fixture PRIVATE sentinel_core PkgConfig::PCAP)
            target_compile_definitions(inspection_fixture PRIVATE SENTINEL_HAS_PCAP=1)
            set(INSPECTION_FIXTURE "$<TARGET_FILE:inspection_fixture>")
        endif()
        add_test(NAME inspection.contracts COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/inspection.py" "$<TARGET_FILE:sentinel-inspect>"
            "$<TARGET_FILE:sentinel>" "${SENTINEL_ENABLE_PCAP}" "${INSPECTION_FIXTURE}")
        set_tests_properties(inspection.contracts PROPERTIES TIMEOUT 60)
        add_test(NAME features.adapters COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/selective_integration.py" "$<TARGET_FILE:sentinel>"
            "$<TARGET_FILE:sentinel-inspect>" "${SENTINEL_ENABLE_PCAP}" "${INSPECTION_FIXTURE}")
        set_tests_properties(features.adapters PROPERTIES TIMEOUT 60)
    endif()
endif()

# Separate CSV-first experiment; existing engines and UNSW inference remain intact.
add_executable(sentinel-cic-features csv_first/features.cpp)
target_link_libraries(sentinel-cic-features PRIVATE sentinel_core)

add_executable(sentinel-csv-predict csv_first/infer.cpp)
target_include_directories(sentinel-csv-predict PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(sentinel-csv-predict PRIVATE cxx_std_20)
add_executable(sentinel-csv-baseline csv_first/infer.cpp)
target_include_directories(sentinel-csv-baseline PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_features(sentinel-csv-baseline PRIVATE cxx_std_20)
target_compile_definitions(sentinel-csv-baseline PRIVATE SENTINEL_CSV_BASELINE=1)
foreach(csv_target sentinel-csv-predict sentinel-csv-baseline)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(${csv_target} PRIVATE -Wall -Wextra -Wpedantic -fno-fast-math -ffp-contract=off)
        if(SENTINEL_ENABLE_SANITIZERS)
            target_compile_options(${csv_target} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer)
            target_link_options(${csv_target} PRIVATE -fsanitize=address,undefined)
        endif()
    endif()
endforeach()

add_executable(sentinel-cic-shadow csv_first/shadow.cpp)
target_link_libraries(sentinel-cic-shadow PRIVATE sentinel_core)
target_include_directories(sentinel-cic-shadow PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
if(SENTINEL_ENABLE_PCAP)
    target_link_libraries(sentinel-cic-shadow PRIVATE PkgConfig::PCAP)
    target_compile_definitions(sentinel-cic-shadow PRIVATE SENTINEL_HAS_PCAP=1)
endif()
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(sentinel-cic-shadow PRIVATE -Wall -Wextra -Wpedantic -fno-fast-math -ffp-contract=off)
endif()
if(BUILD_TESTING AND SENTINEL_ENABLE_PCAP)
    add_executable(sentinel-csv-live-fixture csv_first/shadow.cpp csv_first/live_stub.cpp)
    target_include_directories(sentinel-csv-live-fixture PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_link_libraries(sentinel-csv-live-fixture PRIVATE sentinel_core PkgConfig::PCAP)
    target_compile_definitions(sentinel-csv-live-fixture PRIVATE SENTINEL_HAS_PCAP=1)
    if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(sentinel-csv-live-fixture PRIVATE -fno-fast-math -ffp-contract=off)
    endif()
endif()
option(SENTINEL_ENABLE_CSV_TESTS "Run separate CSV-first Python/native integration tests (requires research dependencies)" OFF)
if(BUILD_TESTING AND SENTINEL_ENABLE_CSV_TESTS)
    add_test(NAME csv-first.pipeline COMMAND "${Python3_EXECUTABLE}" -m unittest csv_first.test_pipeline csv_first.test_live -v)
    set_tests_properties(csv-first.pipeline PROPERTIES WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" ENVIRONMENT "SENTINEL_CSV_BUILD=$<TARGET_FILE_DIR:sentinel-csv-predict>;OPENBLAS_NUM_THREADS=1;OMP_NUM_THREADS=1")
endif()
