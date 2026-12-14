cmake_minimum_required(VERSION "3.10")
set(CMAKE_CXX_STANDARD 20)

if (WIN32)
  add_executable(acexbe_dbf_harness
    acexbe_dbf_harness.cpp
  )

  if (MSVC)
    target_compile_options(acexbe_dbf_harness PRIVATE /EHa)
  endif()

  target_link_libraries(acexbe_dbf_harness
    odbc32
    ole32
    oleaut32
    psapi
  )

  add_executable(fuzzer_xbase
    ${CMAKE_SOURCE_DIR}/main.cpp
  )

  target_include_directories(fuzzer_xbase PRIVATE
    ${CMAKE_SOURCE_DIR}
  )

  target_link_libraries(fuzzer_xbase
    fuzzerlib
  )
endif()
