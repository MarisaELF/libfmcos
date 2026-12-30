add_executable(fmcos-tests
    test_main.cpp
)

target_compile_features(fmcos-tests PRIVATE cxx_std_17)

target_compile_options(fmcos-tests PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

target_link_libraries(fmcos-tests PRIVATE fmcos)

add_test(NAME fmcos-tests COMMAND fmcos-tests)
