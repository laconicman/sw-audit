# Minimal fixture tree for sw-audit CLI tests: one trivial C program.
cmake_minimum_required(VERSION 3.16)
project(minimal C)
enable_testing()
add_library(pool STATIC src/pool.c)
add_executable(hello src/hello.c)
target_link_libraries(hello PRIVATE pool)
add_test(NAME hello COMMAND hello)
