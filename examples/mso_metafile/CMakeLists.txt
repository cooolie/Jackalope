cmake_minimum_required(VERSION "3.10")
set(CMAKE_CXX_STANDARD 17)

if (WIN32)
  add_executable(mso_metafile_test
    mso_metafile_test.cpp
  )

  target_link_libraries(mso_metafile_test
    gdi32
    ole32
  )
endif()
