cmake_minimum_required(VERSION "3.10")
set(CMAKE_CXX_STANDARD 20)

if (WIN32)
  add_executable(outlmime_mime_harness
    outlmime_mime_harness.cpp
  )

  target_link_libraries(outlmime_mime_harness
    ole32
    oleaut32
    shlwapi
    psapi
    crypt32
  )

  add_executable(fuzzer_outlmime_mime
    ${CMAKE_SOURCE_DIR}/main.cpp
  )

  target_include_directories(fuzzer_outlmime_mime PRIVATE
    ${CMAKE_SOURCE_DIR}
  )

  target_link_libraries(fuzzer_outlmime_mime
    fuzzerlib
  )
endif()
