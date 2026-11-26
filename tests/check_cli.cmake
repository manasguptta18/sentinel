set(usage "Usage: sentinel [--help | --version]\n")
set(expected_status 0)
set(expected_stdout "${usage}")
set(expected_stderr "")

if(CASE STREQUAL "version")
    set(args --version)
    set(expected_stdout "SENTINEL ${VERSION}\n")
elseif(CASE STREQUAL "help")
    set(args --help)
elseif(CASE STREQUAL "invalid" OR CASE STREQUAL "extra")
    if(CASE STREQUAL "invalid")
        set(args --unknown)
    else()
        set(args --version extra)
    endif()
    set(expected_status 2)
    set(expected_stdout "")
    set(expected_stderr "${usage}")
elseif(NOT CASE STREQUAL "default")
    message(FATAL_ERROR "Unknown CLI test case: ${CASE}")
endif()

execute_process(
    COMMAND "${PROGRAM}" ${args}
    RESULT_VARIABLE status
    OUTPUT_VARIABLE stdout
    ERROR_VARIABLE stderr
    TIMEOUT 5
)

if(NOT "${status}" STREQUAL "${expected_status}"
        OR NOT "${stdout}" STREQUAL "${expected_stdout}"
        OR NOT "${stderr}" STREQUAL "${expected_stderr}")
    message(FATAL_ERROR "Unexpected CLI result for ${CASE}\n"
        "status: [${status}] expected [${expected_status}]\n"
        "stdout: [${stdout}] expected [${expected_stdout}]\n"
        "stderr: [${stderr}] expected [${expected_stderr}]")
endif()
