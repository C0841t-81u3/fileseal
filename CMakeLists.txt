cmake_minimum_required(VERSION 3.16)
project(fileseal LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

find_package(OpenSSL REQUIRED)

add_library(fileseal_core STATIC src/crypto.cpp)
target_include_directories(fileseal_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)
target_compile_options(fileseal_core PRIVATE -Wall -Wextra)
target_link_libraries(fileseal_core PUBLIC OpenSSL::SSL OpenSSL::Crypto)

add_executable(fileseal src/main.cpp)
target_compile_options(fileseal PRIVATE -Wall -Wextra)
target_link_libraries(fileseal PRIVATE fileseal_core)

enable_testing()
add_executable(fileseal_tests tests/test_fileseal.cpp)
target_compile_options(fileseal_tests PRIVATE -Wall -Wextra)
target_link_libraries(fileseal_tests PRIVATE fileseal_core)
add_test(NAME fileseal_tests COMMAND fileseal_tests)

option(BUILD_GUI "Build the Dear ImGui drag-and-drop GUI frontend (fileseal-gui)" OFF)
if(BUILD_GUI)
    include(FetchContent)
    FetchContent_Declare(
        imgui
        GIT_REPOSITORY https://github.com/ocornut/imgui.git
        GIT_TAG v1.90.9
    )
    FetchContent_MakeAvailable(imgui)

    find_package(glfw3 REQUIRED)
    find_package(OpenGL REQUIRED)

    add_executable(fileseal-gui
        src/gui_main.cpp
        ${imgui_SOURCE_DIR}/imgui.cpp
        ${imgui_SOURCE_DIR}/imgui_draw.cpp
        ${imgui_SOURCE_DIR}/imgui_tables.cpp
        ${imgui_SOURCE_DIR}/imgui_widgets.cpp
        ${imgui_SOURCE_DIR}/backends/imgui_impl_glfw.cpp
        ${imgui_SOURCE_DIR}/backends/imgui_impl_opengl3.cpp
    )
    target_include_directories(fileseal-gui PRIVATE
        ${imgui_SOURCE_DIR}
        ${imgui_SOURCE_DIR}/backends
    )
    target_compile_options(fileseal-gui PRIVATE -Wall -Wextra)
    target_link_libraries(fileseal-gui PRIVATE fileseal_core glfw OpenGL::GL)
endif()
