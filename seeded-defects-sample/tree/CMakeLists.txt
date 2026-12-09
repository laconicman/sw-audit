# Sample "parcel locker" tree for sw-audit verification - part of the
# fabricated sample. The deliberate defects live in defects/ and are
# listed in seeded-defects-sample/DEFECTS.md.
cmake_minimum_required(VERSION 3.16)
project(parcel-locker C CXX)

set(CMAKE_C_STANDARD 17)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_compile_options(-Wall -Wextra)

option(LOCKER_DEFECTS "Compile the deliberate-defect overlay" OFF)

add_library(locker STATIC src/locker.c)
target_include_directories(locker PUBLIC include)

add_library(locker_alloc STATIC src/alloc.cpp)
target_include_directories(locker_alloc PUBLIC include)
target_link_libraries(locker_alloc PUBLIC locker)

add_executable(locker-app app/main.cpp)
target_link_libraries(locker-app PRIVATE locker locker_alloc)

enable_testing()

add_executable(test_locker tests/test_locker.c)
target_link_libraries(test_locker PRIVATE locker)
target_include_directories(test_locker PRIVATE tests)
add_test(NAME test_locker COMMAND test_locker)

add_executable(test_alloc tests/test_alloc.cpp)
target_link_libraries(test_alloc PRIVATE locker_alloc)
target_include_directories(test_alloc PRIVATE tests)
add_test(NAME test_alloc COMMAND test_alloc)

if(LOCKER_DEFECTS)
    add_library(locker_defects STATIC defects/defects.c defects/defects.cpp)
    target_include_directories(locker_defects PUBLIC defects)

    add_executable(test_static tests/test_static.cpp)
    target_link_libraries(test_static PRIVATE locker_defects)
    target_include_directories(test_static PRIVATE tests)
    add_test(NAME test_static COMMAND test_static)

    foreach(d IN ITEMS d04_oob d05_uaf d06_leak d07_shift d08_overflow d11_fuzz)
        add_executable(test_${d} defects/tests/test_${d}.c)
        target_link_libraries(test_${d} PRIVATE locker_defects)
        add_test(NAME test_${d} COMMAND test_${d})
    endforeach()
endif()
