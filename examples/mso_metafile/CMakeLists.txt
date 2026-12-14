cmake_minimum_required(VERSION "3.10")
set(CMAKE_CXX_STANDARD 20)

if (WIN32)
  add_executable(mso_metafile_test
    mso_metafile_test.cpp
  )

  target_link_libraries(mso_metafile_test
    gdi32
    gdiplus
    ole32
    psapi
    shlwapi
  )

  add_library(mso_docex_harness SHARED
    mso_docex_harness.cpp
  )

  target_link_libraries(mso_docex_harness
    gdi32
    ole32
    psapi
    shell32
  )

  add_executable(metafile_mutator_bench
    metafile_mutator_bench.cpp
  )

  target_include_directories(metafile_mutator_bench PRIVATE
    ${CMAKE_SOURCE_DIR}
  )

  target_link_libraries(metafile_mutator_bench
    fuzzerlib
  )

  add_executable(fuzzer_mso_metafile
    ${CMAKE_SOURCE_DIR}/main.cpp
  )

  target_include_directories(fuzzer_mso_metafile PRIVATE
    ${CMAKE_SOURCE_DIR}
  )

  target_link_libraries(fuzzer_mso_metafile
    fuzzerlib
  )
endif()
