cmake_minimum_required(VERSION 3.21)
project(keel_hwinfo VERSION 1.0.0 LANGUAGES CXX)

option(KEEL_HWINFO_NO_EXCEPTIONS_RTTI "Compile keel_hwinfo without C++ exceptions and RTTI" OFF)
option(KEEL_HWINFO_BUILD_TESTS "Build keel_hwinfo unit tests and header purity checks" ${PROJECT_IS_TOP_LEVEL})
option(KEEL_HWINFO_WARNINGS_AS_ERRORS "Treat compiler warnings as errors" ${PROJECT_IS_TOP_LEVEL})

if(NOT TARGET keel::keel)
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/third_party/keel/CMakeLists.txt")
        set(KEEL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        set(KEEL_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
        add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/third_party/keel" "${CMAKE_CURRENT_BINARY_DIR}/_deps/keel" EXCLUDE_FROM_ALL)
    elseif(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../keel/CMakeLists.txt")
        set(KEEL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
        set(KEEL_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
        add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../keel" "${CMAKE_CURRENT_BINARY_DIR}/_deps/keel" EXCLUDE_FROM_ALL)
    else()
        find_package(keel QUIET CONFIG)
    endif()
endif()
if(NOT TARGET keel::keel)
    include(FetchContent)
    if(KEEL_HWINFO_NO_EXCEPTIONS_RTTI)
        set(KEEL_NO_EXCEPTIONS_RTTI ON CACHE BOOL "" FORCE)
    endif()
    set(KEEL_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(KEEL_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(
        keel
        GIT_REPOSITORY https://github.com/keelcpp/keel.git
        GIT_TAG        main
    )
    FetchContent_MakeAvailable(keel)
endif()

add_library(keel_hwinfo STATIC
    src/hwinfo_internal.hpp
    src/hwinfo_common.cpp
    src/hw_bus_win32.cpp
    src/hw_bus_posix.cpp
    src/hw_net_win32.cpp
    src/hw_net_posix.cpp
)
add_library(keel::hwinfo ALIAS keel_hwinfo)

target_compile_features(keel_hwinfo PUBLIC cxx_std_20)
set_target_properties(keel_hwinfo PROPERTIES
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED ON
    CXX_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON
)

target_include_directories(keel_hwinfo PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

target_link_libraries(keel_hwinfo PUBLIC keel::keel)

if(WIN32)
    target_link_libraries(keel_hwinfo PRIVATE setupapi iphlpapi ws2_32 advapi32)
elseif(APPLE)
    find_library(_KEEL_HWINFO_IOKIT_FW IOKit REQUIRED)
    find_library(_KEEL_HWINFO_CF_FW CoreFoundation REQUIRED)
    target_link_libraries(keel_hwinfo PRIVATE ${_KEEL_HWINFO_IOKIT_FW} ${_KEEL_HWINFO_CF_FW})
elseif(UNIX AND NOT EMSCRIPTEN)
    find_package(Threads REQUIRED)
    target_link_libraries(keel_hwinfo PRIVATE Threads::Threads)
endif()

if(MSVC)
    if(KEEL_HWINFO_NO_EXCEPTIONS_RTTI)
        string(REGEX REPLACE "/EH[a-z]+" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        string(REGEX REPLACE "/GR" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")
        target_compile_options(keel_hwinfo PUBLIC /EHs-c- /GR-)
        target_compile_definitions(keel_hwinfo PUBLIC _HAS_EXCEPTIONS=0)
    endif()
else()
    if(KEEL_HWINFO_NO_EXCEPTIONS_RTTI)
        target_compile_options(keel_hwinfo PUBLIC -fno-exceptions -fno-rtti)
    endif()
endif()

if(KEEL_HWINFO_BUILD_TESTS)
    enable_testing()
endif()

if(COMMAND keel_enforce_guidelines)
    keel_enforce_guidelines(keel_hwinfo
        SCOPE ALL
        BAN_STL ON
        BAN_RAW_INTS ALL
        BAN_RAW_FLOATS ALL
        BAN_ARITHMETIC_STATIC_CAST ALL
        BAN_VOID_CAST ALL
        ALLOW_STDEXCEPT OFF
        ALLOW_STDEXCEPT_IN_HEADERS OFF
        HEADERS_DIR "${CMAKE_CURRENT_SOURCE_DIR}/include"
        SCAN_DIRS "${CMAKE_CURRENT_SOURCE_DIR}/src"
        STANDALONE_HEADERS ${KEEL_HWINFO_BUILD_TESTS}
        TEST_NAME test_guidelines_headers
        WARNINGS ON
        WARNINGS_AS_ERRORS ${KEEL_HWINFO_WARNINGS_AS_ERRORS}
    )
endif()

include(CMakePackageConfigHelpers)
install(TARGETS keel_hwinfo EXPORT keel_hwinfoTargets
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib
    RUNTIME DESTINATION bin
)
install(DIRECTORY include/keel DESTINATION include)
install(EXPORT keel_hwinfoTargets
    FILE keel_hwinfoTargets.cmake
    NAMESPACE keel::
    DESTINATION lib/cmake/keel_hwinfo
)
configure_package_config_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/cmake/keel_hwinfoConfig.cmake.in"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_hwinfoConfig.cmake"
    INSTALL_DESTINATION lib/cmake/keel_hwinfo
)
write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/keel_hwinfoConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/keel_hwinfoConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/keel_hwinfoConfigVersion.cmake"
    DESTINATION lib/cmake/keel_hwinfo
)

if(KEEL_HWINFO_BUILD_TESTS)
    add_executable(test_hwinfo tests/test_hwinfo.cpp)
    target_link_libraries(test_hwinfo PRIVATE keel::hwinfo)
    if(COMMAND keel_enforce_guidelines)
        keel_enforce_guidelines(test_hwinfo
            SCOPE ALL
            BAN_STL ON
            BAN_RAW_INTS ALL
            BAN_RAW_FLOATS ALL
            BAN_ARITHMETIC_STATIC_CAST ALL
            BAN_VOID_CAST ALL
            ALLOW_STDEXCEPT OFF
            ALLOW_STDEXCEPT_IN_HEADERS OFF
            WARNINGS ON
            WARNINGS_AS_ERRORS ${KEEL_HWINFO_WARNINGS_AS_ERRORS}
        )
    endif()

    add_test(NAME test_hwinfo COMMAND test_hwinfo)

    set(KEEL_STD_INC_ALL ${CMAKE_CXX_STANDARD_INCLUDE_DIRECTORIES} ${CMAKE_CXX_IMPLICIT_INCLUDE_DIRECTORIES})
    string(REPLACE ";" "|" KEEL_STD_INC_JOINED "${KEEL_STD_INC_ALL}")
    get_target_property(KEEL_CORE_INC_DIRS keel::keel INTERFACE_INCLUDE_DIRECTORIES)
    set(KEEL_DEP_INC_LIST "")
    foreach(INC_ENTRY IN LISTS KEEL_CORE_INC_DIRS)
        string(REGEX REPLACE "^\\$<BUILD_INTERFACE:(.+)>$" "\\1" CLEAN_INC "${INC_ENTRY}")
        if(EXISTS "${CLEAN_INC}")
            list(APPEND KEEL_DEP_INC_LIST "${CLEAN_INC}")
        endif()
    endforeach()
    string(REPLACE ";" "|" KEEL_DEP_INC_JOINED "${KEEL_DEP_INC_LIST}")

    add_test(
        NAME test_header_purity
        COMMAND ${CMAKE_COMMAND}
            "-DKEEL_INCLUDE_DIR=${CMAKE_CURRENT_SOURCE_DIR}/include"
            "-DKEEL_DEP_INC_DIRS=${KEEL_DEP_INC_JOINED}"
            "-DCOMPILER_PATH=${CMAKE_CXX_COMPILER}"
            "-DCOMPILER_ID=${CMAKE_CXX_COMPILER_ID}"
            "-DSTD_INC_DIRS=${KEEL_STD_INC_JOINED}"
            "-DCMAKE_BINARY_DIR=${CMAKE_CURRENT_BINARY_DIR}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/CheckHeaderPurity.cmake"
    )
endif()
