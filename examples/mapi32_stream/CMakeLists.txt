cmake_minimum_required(VERSION "3.10")
set(CMAKE_CXX_STANDARD 20)

if (WIN32)
  add_executable(mapi32_stream_harness
    mapi32_stream_harness.cpp
  )

  target_link_libraries(mapi32_stream_harness
    ole32
    oleaut32
    shlwapi
    psapi
  )

  add_executable(fuzzer_mapi32_stream
    ${CMAKE_SOURCE_DIR}/main.cpp
  )

  target_include_directories(fuzzer_mapi32_stream PRIVATE
    ${CMAKE_SOURCE_DIR}
  )

  target_link_libraries(fuzzer_mapi32_stream
    fuzzerlib
  )
endif()
