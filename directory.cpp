/*
Copyright 2020 Google LLC

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#include <string.h>
#include <string>
#include <list>
#include "directory.h"

#if defined(WIN32) || defined(_WIN32) || defined(__WIN32)

size_t GetFilesInDirectory(std::string directory, std::list<std::string> &list)
{
  std::string dir = directory;

  // append the separator to out_dir
  if (dir.size() == 0) {
    dir = DIR_SEPARATOR;
  } else {
    if (dir.back() != DIR_SEPARATOR && dir.back() != '/') {
      dir += DIR_SEPARATOR;
    }
  }

  // get all files
  std::string search = dir + "*";

  WIN32_FIND_DATAA fd;
  HANDLE h = FindFirstFileA(search.c_str(), &fd);

  if (h == INVALID_HANDLE_VALUE) return list.size();

  do {
    if (strcmp(fd.cFileName, ".") == 0) continue;
    if (strcmp(fd.cFileName, "..") == 0) continue;

    std::string path = dir + fd.cFileName;
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
      GetFilesInDirectory(path, list);
    } else {
      list.push_back(path);
    }
  } while (FindNextFileA(h, &fd));

  FindClose(h);

  return list.size();
}

int CreateDirectory(std::string &directory) {
  return(!_mkdir(directory.c_str()));
}


#else

size_t GetFilesInDirectory(std::string directory, std::list<std::string> &list)
{
  struct dirent **listing;
  int n;

  n = scandir(directory.c_str(), &listing, NULL, alphasort);
  if (n < 0) return list.size();

  for(int i = 0; i < n; i++) {
    if (strcmp(listing[i]->d_name, ".") == 0) continue;
    if (strcmp(listing[i]->d_name, "..") == 0) continue;
    if (strcmp(listing[i]->d_name, ".DS_Store") == 0) continue;

    std::string path = DirJoin(directory, listing[i]->d_name);
    struct stat st;
    if (stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode)) {
      GetFilesInDirectory(path, list);
    } else {
      list.push_back(path);
    }
    free(listing[i]);
  }
  free(listing);

  return list.size();
}


int CreateDirectory(std::string &directory) {
  return(!mkdir(directory.c_str(), 0755));
}

#endif

std::string DirJoin(std::string dir1, std::string dir2) {
  if (dir1.empty()) return dir2;

  std::string ret = dir1;

  if (ret.back() != DIR_SEPARATOR) {
    ret += DIR_SEPARATOR;
  }

  ret += dir2;

  return ret;
}
