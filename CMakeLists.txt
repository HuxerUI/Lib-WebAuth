cmake_minimum_required(VERSION 3.20)

# CMake initializes Apple deployment defaults during the first project() call.
# Explicit settings and toolchains retain ownership of their target platform.
if (CMAKE_HOST_APPLE AND (NOT CMAKE_SYSTEM_NAME OR CMAKE_SYSTEM_NAME STREQUAL "Darwin")
        AND NOT CMAKE_TOOLCHAIN_FILE AND "$ENV{CMAKE_TOOLCHAIN_FILE}" STREQUAL ""
        AND NOT DEFINED CMAKE_OSX_DEPLOYMENT_TARGET AND "$ENV{MACOSX_DEPLOYMENT_TARGET}" STREQUAL "")
    set(CMAKE_OSX_DEPLOYMENT_TARGET "12.0" CACHE STRING "Minimum macOS deployment target")
endif ()

project(web_auth VERSION 0.1.0 LANGUAGES NONE)

include("${CMAKE_CURRENT_SOURCE_DIR}/HuxerUIProject.cmake")
if (HUXERUI_PROJECT_PLAN_ONLY)
    return()
endif ()

file(GLOB_RECURSE LIBRARY_SOURCE_FILES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cc"
        "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cxx"
)
if (ANDROID)
    file(GLOB_RECURSE LIBRARY_ANDROID_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/android/src/main/cpp/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/android/src/main/cpp/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/android/src/main/cpp/*.cxx"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_ANDROID_SOURCE_FILES})
endif ()
if (WIN32)
    file(GLOB_RECURSE LIBRARY_WINDOWS_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/windows/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/windows/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/windows/src/*.cxx"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_WINDOWS_SOURCE_FILES})
endif ()
if (CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    file(GLOB_RECURSE LIBRARY_LINUX_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/linux/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/linux/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/linux/src/*.cxx"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_LINUX_SOURCE_FILES})
endif ()
if (APPLE AND NOT IOS)
    file(GLOB_RECURSE LIBRARY_MACOS_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos/src/*.cxx"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/macos/src/*.mm"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_MACOS_SOURCE_FILES})
endif ()
if (IOS)
    enable_language(OBJCXX)
    file(GLOB_RECURSE LIBRARY_IOS_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/ios/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/ios/src/*.mm"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_IOS_SOURCE_FILES})
endif ()
if (EMSCRIPTEN)
    file(GLOB_RECURSE LIBRARY_WEB_SOURCE_FILES CONFIGURE_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/web/src/*.cpp"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/web/src/*.cc"
            "${CMAKE_CURRENT_SOURCE_DIR}/platform/web/src/*.cxx"
    )
    list(APPEND LIBRARY_SOURCE_FILES ${LIBRARY_WEB_SOURCE_FILES})
endif ()

huxerui_add_library(huxerui_webauth
        SOURCES
            ${LIBRARY_SOURCE_FILES}
        RESOURCES
            resources
        RESOURCE_NAMESPACE
            huxerui_webauth
)

add_library(HuxerUI::WebAuth ALIAS huxerui_webauth)

if (HUXERUI_LIBRARY_GRAPH_ONLY)
    return()
endif ()

target_include_directories(huxerui_webauth PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:include>"
)

target_compile_features(huxerui_webauth PUBLIC cxx_std_20)

if (WIN32)
    target_compile_definitions(huxerui_webauth PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(huxerui_webauth PRIVATE bcrypt shell32 ws2_32)
elseif (IOS)
    target_compile_options(huxerui_webauth PRIVATE "$<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>")
    target_link_libraries(huxerui_webauth PRIVATE
            "-framework AuthenticationServices"
            "-framework Foundation"
            "-framework Security"
            "-framework UIKit"
    )
elseif (APPLE)
    target_compile_options(huxerui_webauth PRIVATE "$<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>")
    target_link_libraries(huxerui_webauth PRIVATE
            "-framework AppKit"
            "-framework AuthenticationServices"
            "-framework Foundation"
            "-framework Security"
    )
endif ()

option(HUXERUI_WEBAUTH_BUILD_TESTS "Build Lib-WebAuth unit and platform test suites" OFF)
if (HUXERUI_WEBAUTH_BUILD_TESTS)
    enable_testing()

    function(huxerui_webauth_configure_test_target target_name)
        target_include_directories(${target_name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
        target_compile_features(${target_name} PRIVATE cxx_std_20)
        target_compile_options(${target_name} PRIVATE "$<$<CXX_COMPILER_ID:MSVC>:/utf-8>")
        if (TARGET HuxerUI::huxerui)
            target_link_libraries(${target_name} PRIVATE HuxerUI::WebAuth HuxerUI::huxerui)
        else ()
            target_link_libraries(${target_name} PRIVATE HuxerUI::WebAuth HuxerUI::huxerui_static)
        endif ()
        if (WIN32)
            target_link_libraries(${target_name} PRIVATE ws2_32)
            if (TARGET HuxerUI::huxerui)
                add_custom_command(TARGET ${target_name} POST_BUILD
                        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                                $<TARGET_FILE:HuxerUI::huxerui>
                                $<TARGET_FILE_DIR:${target_name}>
                )
            endif ()
        endif ()
    endfunction()

    if (IOS)
        add_library(webauth_ios_tests STATIC
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/ios_backend_test.mm"
        )
        huxerui_webauth_configure_test_target(webauth_ios_tests)
        target_compile_options(webauth_ios_tests PRIVATE "$<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>")
    elseif (EMSCRIPTEN)
        add_library(webauth_web_test_env INTERFACE)
        target_link_options(webauth_web_test_env INTERFACE
                "-sENVIRONMENT=web,node"
                "-sEXIT_RUNTIME=1"
                "-sEXPORTED_RUNTIME_METHODS=UTF8ToString,stringToUTF8,lengthBytesUTF8"
                "-sEXPORTED_FUNCTIONS=_main,_malloc,_free"
        )
        add_executable(webauth_web_tests
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/web_backend_test.cpp"
        )
        huxerui_webauth_configure_test_target(webauth_web_tests)
        target_link_libraries(webauth_web_tests PRIVATE webauth_web_test_env)
        find_program(HUXERUI_WEBAUTH_NODE_EXECUTABLE NAMES node REQUIRED)
        add_test(NAME webauth_web_tests
                COMMAND "${HUXERUI_WEBAUTH_NODE_EXECUTABLE}"
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests/web_test_runner.mjs"
                        "$<TARGET_FILE:webauth_web_tests>"
        )
    elseif (ANDROID)
        add_executable(webauth_android_tests
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/android_backend_test.cpp"
        )
        huxerui_webauth_configure_test_target(webauth_android_tests)
    else ()
        add_executable(webauth_contract_tests
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/webauth_contract_test.cpp"
        )
        huxerui_webauth_configure_test_target(webauth_contract_tests)
        add_test(NAME webauth_contract_tests COMMAND webauth_contract_tests)

        if (WIN32)
            add_executable(webauth_windows_tests
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows_backend_test.cpp"
            )
            huxerui_webauth_configure_test_target(webauth_windows_tests)
            add_test(NAME webauth_windows_tests COMMAND webauth_windows_tests)
        elseif (APPLE)
            add_executable(webauth_macos_tests
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/macos_backend_test.mm"
            )
            huxerui_webauth_configure_test_target(webauth_macos_tests)
            target_compile_options(webauth_macos_tests PRIVATE "$<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>")
            add_test(NAME webauth_macos_tests COMMAND webauth_macos_tests)
        elseif (CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_executable(webauth_linux_tests
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests/linux_backend_test.cpp"
            )
            huxerui_webauth_configure_test_target(webauth_linux_tests)
            add_test(NAME webauth_linux_tests COMMAND webauth_linux_tests)
        endif ()
    endif ()
endif ()
