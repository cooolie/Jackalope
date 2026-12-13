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

  add_executable(metafile_mutator_bench
    metafile_mutator_bench.cpp
  )

  target_include_directories(metafile_mutator_bench PRIVATE
    ${CMAKE_SOURCE_DIR}
  )

  target_link_libraries(metafile_mutator_bench
    fuzzerlib
  )
endif()
