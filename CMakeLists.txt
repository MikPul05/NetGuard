cmake_minimum_required(VERSION 3.16...4.0)
project(NetGuard LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 14)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_path(PCAP_INCLUDE_DIR NAMES pcap/pcap.h REQUIRED)
find_library(PCAP_LIBRARY NAMES pcap REQUIRED)
find_package(RapidJSON CONFIG REQUIRED)

add_library(netguard_core
        importer/src/pcap_importer/input_file.cpp
        importer/src/pcap_importer/packet_reader.cpp
        importer/src/pcap_importer/validate_link.cpp
        importer/src/flow_extractor/packet_decoder.cpp
        importer/src/flow_extractor/flow_extractor.cpp
        importer/src/flow_extractor/flow_serializer.cpp
)

target_include_directories(netguard_core PUBLIC
        importer/include
        ${PCAP_INCLUDE_DIR}
        ${RAPIDJSON_INCLUDE_DIRS}
        ${RapidJSON_INCLUDE_DIRS}
)

target_link_libraries(netguard_core PUBLIC ${PCAP_LIBRARY})

if(TARGET rapidjson)
    target_link_libraries(netguard_core PUBLIC rapidjson)
elseif(TARGET RapidJSON)
    target_link_libraries(netguard_core PUBLIC RapidJSON)
endif()

add_executable(NetGuard importer/src/main.cpp)
target_link_libraries(NetGuard PRIVATE netguard_core)

include(CTest)

if(BUILD_TESTING)
    find_package(Catch2 3 CONFIG REQUIRED)

    add_executable(NetGuardTests
            importer/tests/importer_component_tests.cpp
    )

    target_link_libraries(NetGuardTests
            PRIVATE netguard_core Catch2::Catch2WithMain
    )

    include(Catch)
    catch_discover_tests(NetGuardTests)
endif()

install(TARGETS NetGuard RUNTIME DESTINATION bin)