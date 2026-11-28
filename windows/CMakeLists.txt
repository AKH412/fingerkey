cmake_minimum_required(VERSION 3.20)
project(FingerKey CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
# static CRT: no Visual C++ redistributable needed on the laptop
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

add_compile_options(/utf-8 /W3 /EHsc)
add_compile_definitions(UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX _WINSOCK_DEPRECATED_NO_WARNINGS
                        _CRT_SECURE_NO_WARNINGS)

add_library(zcommon STATIC common.cpp bt.cpp)

add_library(FingerKeyProvider SHARED provider.cpp provider.def)
target_link_libraries(FingerKeyProvider PRIVATE zcommon ws2_32 bcrypt crypt32 advapi32 ole32 secur32)

add_executable(fingerkey-setup setup.cpp)
target_link_libraries(fingerkey-setup PRIVATE zcommon ws2_32 bcrypt crypt32 advapi32 ole32)
# make Windows ask for administrator rights when the exe is started
target_link_options(fingerkey-setup PRIVATE "/MANIFEST:EMBED" "/MANIFESTUAC:level='requireAdministrator' uiAccess='false'")
