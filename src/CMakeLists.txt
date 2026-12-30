add_library(fmcos STATIC
    commands.cpp
    crypto.cpp
    highlevel.cpp
    mock.cpp
    pcsc.cpp
    pn532.cpp
    scan.cpp
    transport.cpp
    types.cpp
)

add_library(fmcos::fmcos ALIAS fmcos)

target_compile_features(fmcos PUBLIC cxx_std_17)

target_include_directories(fmcos PUBLIC
    "${PROJECT_SOURCE_DIR}/include"
)

target_compile_options(fmcos PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

# PAM 模块以动态库形式链接本静态库，因此统一生成位置无关代码。
set_target_properties(fmcos PROPERTIES
    POSITION_INDEPENDENT_CODE ON
)

target_link_libraries(fmcos PUBLIC ${CMAKE_DL_LIBS})
