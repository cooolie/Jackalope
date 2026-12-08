/*
Copyright 2020 Google LLC

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https ://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

#define  _CRT_SECURE_NO_WARNINGS

#include "common.h"
#include "coverage.h"
#include <algorithm>
#include <iterator>

ModuleCoverage::ModuleCoverage() = default;

ModuleCoverage::ModuleCoverage(const std::string& name, const OffsetSet& offsets)
  : module_name(name), offsets(offsets) {}

ModuleCoverage::ModuleCoverage(const std::string& name, const std::set<uint64_t>& offsets)
  : module_name(name) {
  this->offsets.insert(offsets.begin(), offsets.end());
}

ModuleCoverage::ModuleCoverage(std::string name, OffsetSet&& offsets)
  : module_name(std::move(name)), offsets(std::move(offsets)) {}

ModuleCoverage *GetModuleCoverage(Coverage &coverage, std::string& name) {
  for (auto iter = coverage.begin(); iter != coverage.end(); iter++) {
    if (_stricmp(iter->module_name.c_str(), name.c_str()) == 0) {
      return &(*iter);
    }
  }
  return NULL;
}

void MergeCoverage(Coverage &coverage, Coverage &toAdd) {
  for (auto iter = toAdd.begin(); iter != toAdd.end(); iter++) {
    ModuleCoverage *module_coverage = GetModuleCoverage(coverage, iter->module_name);
    if (module_coverage) {
      const auto &src = iter->offsets.raw();
      auto &dst = module_coverage->offsets.raw();
      if (src.empty()) continue;
      if (dst.empty()) {
        dst = src;
      } else {
        std::vector<uint64_t> merged;
        merged.reserve(dst.size() + src.size());
        std::set_union(dst.begin(), dst.end(), src.begin(), src.end(), std::back_inserter(merged));
        dst.swap(merged);
      }
    } else {
      coverage.push_back({ iter->module_name, iter->offsets });
    }
  }
}

void CoverageIntersection(Coverage &coverage1,
  Coverage &coverage2,
  Coverage &result)
{
  for (auto iter = coverage1.begin(); iter != coverage1.end(); iter++) {
    ModuleCoverage *module1 = &(*iter);
    ModuleCoverage *module2 = GetModuleCoverage(coverage2, iter->module_name);
    if (!module2) continue;
    OffsetSet offsets;
    const auto &a = module1->offsets.raw();
    const auto &b = module2->offsets.raw();
    offsets.reserve((std::min)(a.size(), b.size()));
    std::set_intersection(a.begin(), a.end(), b.begin(), b.end(), std::back_inserter(offsets.raw()));
    if (!offsets.empty()) {
      result.push_back(ModuleCoverage(iter->module_name, std::move(offsets)));
    }
  }
}

void CoverageSymmetricDifference(Coverage &coverage1,
  Coverage &coverage2,
  Coverage &result)
{
  for (auto iter = coverage1.begin(); iter != coverage1.end(); iter++) {
    ModuleCoverage *module1 = &(*iter);
    ModuleCoverage *module2 = GetModuleCoverage(coverage2, iter->module_name);
    if (!module2) {
      result.push_back({ iter->module_name, iter->offsets });
    } else {
      OffsetSet offsets;
      const auto &a = module1->offsets.raw();
      const auto &b = module2->offsets.raw();
      std::set_symmetric_difference(a.begin(), a.end(), b.begin(), b.end(), std::back_inserter(offsets.raw()));
      if (!offsets.empty()) {
        result.push_back(ModuleCoverage(iter->module_name, std::move(offsets)));
      }
    }
  }
  // still need to add coverage for modules in coverage2
  // not present in coverage1
  for (auto iter = coverage2.begin(); iter != coverage2.end(); iter++) {
    ModuleCoverage *module2 = &(*iter);
    ModuleCoverage *module1 = GetModuleCoverage(coverage1, iter->module_name);
    if (!module1) {
      result.push_back({ iter->module_name, iter->offsets });
    }
  }
}

// returns coverage2 not present in coverage1
void CoverageDifference(Coverage &coverage1,
  Coverage &coverage2,
  Coverage &result)
{
  for (auto iter = coverage2.begin(); iter != coverage2.end(); iter++) {
    ModuleCoverage *module1 = GetModuleCoverage(coverage1, iter->module_name);
    ModuleCoverage *module2 = &(*iter);
    if (!module1) {
      result.push_back({ iter->module_name, iter->offsets });
    } else {
      OffsetSet offsets;
      const auto &a = module1->offsets.raw();
      const auto &b = module2->offsets.raw();
      if (b.size() * 16 < a.size()) {
        for (uint64_t val : b) {
          if (!std::binary_search(a.begin(), a.end(), val)) {
            offsets.raw().push_back(val);
          }
        }
      } else {
        std::set_difference(b.begin(), b.end(), a.begin(), a.end(), std::back_inserter(offsets.raw()));
      }
      if (!offsets.empty()) {
        result.push_back(ModuleCoverage(iter->module_name, std::move(offsets)));
      }
    }
  }
}

bool CoverageContains(Coverage &coverage1, Coverage &coverage2) {
  for (auto iter = coverage2.begin(); iter != coverage2.end(); iter++) {
    ModuleCoverage *module2 = &(*iter);
    ModuleCoverage *module1 = GetModuleCoverage(coverage1, iter->module_name);
    if (!module1) {
      return false;
    }
    const auto &a = module1->offsets.raw();
    const auto &b = module2->offsets.raw();
    if (!std::includes(a.begin(), a.end(), b.begin(), b.end())) {
      return false;
    }
  }
  return true;
}


void WriteCoverage(Coverage& coverage, const char *filename) {
  FILE *fp = fopen(filename, "w");
  if (!fp) {
    printf("Error opening %s\n", filename);
    return;
  }
  for (auto iter = coverage.begin(); iter != coverage.end(); iter++) {
    for (auto offsetiter = iter->offsets.begin();
         offsetiter != iter->offsets.end(); offsetiter++)
    {
      // skip cmp and other special coverage types
      if(*offsetiter & 0x8000000000000000ULL) continue;
      
      fprintf(fp, "%s+%llx\n", iter->module_name.c_str(), *offsetiter);
    }
  }
  fclose(fp);
}

void WriteCoverageBinary(Coverage& coverage, FILE *fp) {
  uint64_t num_modules = coverage.size();
  fwrite(&num_modules, sizeof(num_modules), 1, fp);
  for (auto iter = coverage.begin(); iter != coverage.end(); iter++) {
    uint64_t str_size = iter->module_name.size();
    fwrite(&str_size, sizeof(str_size), 1, fp);
    fwrite(iter->module_name.data(), str_size, 1, fp);
    uint64_t num_offsets = iter->offsets.size();
    fwrite(&num_offsets, sizeof(num_offsets), 1, fp);
    if (num_offsets) {
      fwrite(iter->offsets.data(), sizeof(uint64_t), (size_t)num_offsets, fp);
    }
  }
}

void WriteCoverageBinary(Coverage& coverage, char *filename) {
  FILE *fp = fopen(filename, "wb");
  if (!fp) {
    printf("Error opening %s\n", filename);
    return;
  }
  WriteCoverageBinary(coverage, fp);
  fclose(fp);
}

void ReadCoverageBinary(Coverage& coverage, FILE *fp) {
  uint64_t num_modules;
  fread(&num_modules, sizeof(num_modules), 1, fp);
  for (size_t m = 0; m < num_modules; m++) {
    ModuleCoverage module_coverage;
    uint64_t str_size;
    fread(&str_size, sizeof(str_size), 1, fp);
    char* str_data = (char*)malloc(str_size);
    fread(str_data, str_size, 1, fp);
    module_coverage.module_name = std::string(str_data, str_size);
    free(str_data);
    uint64_t num_offsets;
    fread(&num_offsets, sizeof(num_offsets), 1, fp);
    if (num_offsets) {
      module_coverage.offsets.raw().resize((size_t)num_offsets);
      fread(module_coverage.offsets.raw().data(), sizeof(uint64_t), (size_t)num_offsets, fp);
      std::sort(module_coverage.offsets.raw().begin(), module_coverage.offsets.raw().end());
      module_coverage.offsets.raw().erase(
          std::unique(module_coverage.offsets.raw().begin(), module_coverage.offsets.raw().end()),
          module_coverage.offsets.raw().end());
    }
    coverage.push_back(std::move(module_coverage));
  }
}

void ReadCoverageBinary(Coverage& coverage, char *filename) {
  FILE *fp = fopen(filename, "rb");
  if (!fp) {
    printf("Error opening %s\n", filename);
    return;
  }
  ReadCoverageBinary(coverage, fp);
  fclose(fp);
}

void PrintCoverage(Coverage& coverage) {
  for (auto iter = coverage.begin(); iter != coverage.end(); iter++) {
    printf("%s\n", iter->module_name.c_str());
    for (auto offsetiter = iter->offsets.begin();
      offsetiter != iter->offsets.end(); offsetiter++)
    {
      printf("0x%llx ", *offsetiter);
    }
    printf("\n");
  }
}



