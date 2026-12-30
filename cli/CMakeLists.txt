add_executable(fmcos-cli
    main.cpp
)

target_compile_features(fmcos-cli PRIVATE cxx_std_17)

target_compile_options(fmcos-cli PRIVATE
    -Wall
    -Wextra
    -Wpedantic
)

target_link_libraries(fmcos-cli PRIVATE fmcos)
