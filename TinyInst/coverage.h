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

#ifndef COVERAGE_H
#define COVERAGE_H

#include <inttypes.h>
#include <string>
#include <set>
#include <vector>
#include <algorithm>

class OffsetSet {
public:
  using iterator = std::vector<uint64_t>::iterator;
  using const_iterator = std::vector<uint64_t>::const_iterator;

  iterator begin() { return data_.begin(); }
  iterator end() { return data_.end(); }
  const_iterator begin() const { return data_.begin(); }
  const_iterator end() const { return data_.end(); }

  bool empty() const { return data_.empty(); }
  size_t size() const { return data_.size(); }
  void clear() { data_.clear(); }
  void reserve(size_t n) { data_.reserve(n); }
  const uint64_t *data() const { return data_.data(); }

  const_iterator find(uint64_t val) const {
    auto it = std::lower_bound(data_.begin(), data_.end(), val);
    if (it != data_.end() && *it == val) return it;
    return data_.end();
  }

  size_t count(uint64_t val) const {
    return std::binary_search(data_.begin(), data_.end(), val) ? 1 : 0;
  }

  std::pair<iterator, bool> insert(uint64_t val) {
    auto it = std::lower_bound(data_.begin(), data_.end(), val);
    if (it != data_.end() && *it == val) {
      return {it, false};
    }
    return {data_.insert(it, val), true};
  }

  template <typename InputIt>
  void insert(InputIt first, InputIt last) {
    if (first == last) return;
    size_t old_sz = data_.size();
    data_.insert(data_.end(), first, last);
    if (old_sz == 0) {
      std::sort(data_.begin(), data_.end());
    } else {
      std::sort(data_.begin() + old_sz, data_.end());
      std::inplace_merge(data_.begin(), data_.begin() + old_sz, data_.end());
    }
    data_.erase(std::unique(data_.begin(), data_.end()), data_.end());
  }

  void assign_sorted_unique(std::vector<uint64_t> &&v) {
    data_ = std::move(v);
  }

  std::vector<uint64_t> &raw() { return data_; }
  const std::vector<uint64_t> &raw() const { return data_; }

private:
  std::vector<uint64_t> data_;
};

class ModuleCoverage {
public:
  ModuleCoverage();
  ModuleCoverage(const std::string& name, const OffsetSet& offsets);
  ModuleCoverage(const std::string& name, const std::set<uint64_t>& offsets);
  ModuleCoverage(std::string name, OffsetSet&& offsets);

  std::string module_name;
  OffsetSet offsets;
};

typedef std::vector<ModuleCoverage> Coverage;

ModuleCoverage *GetModuleCoverage(Coverage &coverage, std::string &name);

void PrintCoverage(Coverage& coverage);
void WriteCoverage(Coverage& coverage, const char *filename);

void MergeCoverage(Coverage &coverage, Coverage &toAdd);
void CoverageIntersection(Coverage &coverage1,
                       Coverage &coverage2,
                       Coverage &result);
// returns coverage2 not present in coverage1
void CoverageDifference(Coverage &coverage1,
                        Coverage &coverage2,
                        Coverage &result);
// returns coverage2 not present in coverage1 and vice versa
void CoverageSymmetricDifference(Coverage &coverage1,
                                Coverage &coverage2,
                                Coverage &result);
bool CoverageContains(Coverage &coverage1, Coverage &coverage2);

void ReadCoverageBinary(Coverage& coverage, char *filename);
void ReadCoverageBinary(Coverage& coverage, FILE *fp);
void WriteCoverageBinary(Coverage& coverage, char *filename);
void WriteCoverageBinary(Coverage& coverage, FILE *fp);

#endif // COVERAGE_H

