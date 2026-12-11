cmake_minimum_required(VERSION 3.16)
project(PacketAnalyzer VERSION 1.0)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_compile_options(-Wall -Wextra)
endif()

# Header files
include_directories(${CMAKE_SOURCE_DIR}/include)

# DPI Engine sources
set(DPI_SOURCES
    src/main_dpi.cpp
    src/dpi_engine.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/connection_tracker.cpp
    src/fast_path.cpp
    src/load_balancer.cpp
    src/rule_manager.cpp
    src/sni_extractor.cpp
    src/types.cpp
)

# Packet Analyzer (inspector) sources
set(ANALYZER_SOURCES
    src/main.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
)

# Simple single-threaded DPI sources
set(SIMPLE_DPI_SOURCES
    src/main_working.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
)

# Standalone multi-threaded DPI v2.0 sources
set(DPI_MT_SOURCES
    src/dpi_mt.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
)

# Minimal SNI extractor test tool sources
set(MAIN_SIMPLE_SOURCES
    src/main_simple.cpp
    src/pcap_reader.cpp
    src/packet_parser.cpp
    src/sni_extractor.cpp
    src/types.cpp
)

# Create executables
add_executable(dpi_engine ${DPI_SOURCES})
add_executable(packet_analyzer ${ANALYZER_SOURCES})
add_executable(dpi_simple ${SIMPLE_DPI_SOURCES})
add_executable(dpi_mt ${DPI_MT_SOURCES})
add_executable(dpi_sni_test ${MAIN_SIMPLE_SOURCES})

# Threading support
find_package(Threads REQUIRED)
target_link_libraries(dpi_engine PRIVATE Threads::Threads)
target_link_libraries(dpi_mt PRIVATE Threads::Threads)

# Static link MinGW runtime on Windows so executables run without MSYS2/MinGW in PATH
if(MINGW)
    target_link_options(dpi_engine PRIVATE -static)
    target_link_options(packet_analyzer PRIVATE -static)
    target_link_options(dpi_simple PRIVATE -static)
    target_link_options(dpi_mt PRIVATE -static)
    target_link_options(dpi_sni_test PRIVATE -static)
endif()