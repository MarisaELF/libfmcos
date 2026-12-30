find_path(PAM_INCLUDE_DIR NAMES security/pam_appl.h)
find_library(PAM_LIBRARY NAMES pam)

if(NOT PAM_INCLUDE_DIR OR NOT PAM_LIBRARY)
    message(FATAL_ERROR
        "未找到 PAM 开发文件（security/pam_appl.h 与 libpam）。"
        "请安装 PAM 开发包，或使用 -DFMCOS_BUILD_PAM=OFF 跳过 PAM 单元。")
endif()

# PAM 登录卡核心逻辑，供 PAM 模块、管理工具与测试共用。
add_library(fmcos_login_core OBJECT
    login_card.cpp
)

target_compile_features(fmcos_login_core PUBLIC cxx_std_17)

target_include_directories(fmcos_login_core PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
)

target_compile_options(fmcos_login_core PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

set_target_properties(fmcos_login_core PROPERTIES
    POSITION_INDEPENDENT_CODE ON
)

target_link_libraries(fmcos_login_core PUBLIC fmcos)

# PAM 动态模块，输出为 pam_fmcos.so。
add_library(pam_fmcos MODULE
    pam_fmcos.cpp
)

target_compile_features(pam_fmcos PRIVATE cxx_std_17)

target_compile_options(pam_fmcos PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

target_include_directories(pam_fmcos PRIVATE
    "${PAM_INCLUDE_DIR}"
)

target_link_libraries(pam_fmcos PRIVATE
    fmcos_login_core
    fmcos
    "${PAM_LIBRARY}"
)

set_target_properties(pam_fmcos PROPERTIES
    PREFIX ""
    OUTPUT_NAME "pam_fmcos"
)

# 登录卡管理工具。
add_executable(fmcos-login-card
    fmcos_login_card.cpp
)

target_compile_features(fmcos-login-card PRIVATE cxx_std_17)

target_compile_options(fmcos-login-card PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

target_link_libraries(fmcos-login-card PRIVATE fmcos_login_core)

if(FMCOS_BUILD_TESTS)
    add_executable(fmcos-pam-tests
        tests/test_login_card.cpp
    )

    target_compile_features(fmcos-pam-tests PRIVATE cxx_std_17)

    target_compile_options(fmcos-pam-tests PRIVATE
        -Wall
        -Wextra
        -Wpedantic
    )

    target_link_libraries(fmcos-pam-tests PRIVATE fmcos_login_core)

    add_test(NAME fmcos-pam-tests COMMAND fmcos-pam-tests)
endif()
