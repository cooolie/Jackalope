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

#include "common.h"
#include "fuzzer.h"
#include "mutator.h"
#include "mersenne.h"
#include "mutators/grammar/grammar.h"
#include "mutators/grammar/grammarmutator.h"
#include "mutators/grammar/grammarminimizer.h"
#include "mutators/metafile/jackalope_metafile_mutator.h"
#include "mutators/xbase/jackalope_xbase_mutator.h"


class BinaryFuzzer : public Fuzzer {
  Mutator *CreateMutator(int argc, char **argv, ThreadContext *tc) override;
  bool TrackHotOffsets() override { return track_hot_offsets; }
  bool track_hot_offsets = false;
};

Mutator * BinaryFuzzer::CreateMutator(int argc, char **argv, ThreadContext *tc) {
  bool use_deterministic_mutations = GetBinaryOption("-deterministic_mutations",
                                                     argc, argv,
                                                     false);

  bool deterministic_only = GetBinaryOption("-deterministic_only",
                                            argc, argv,
                                            false);
  track_hot_offsets = (use_deterministic_mutations || deterministic_only);

  int nrounds = GetIntOption("-iterations_per_round", argc, argv, 1000);

  char* dictionary = GetOption("-dict", argc, argv);

  // a pretty simple mutation strategy

  PSelectMutator *pselect = new PSelectMutator();

  // select one of the mutators below with corresponding
  // probablilities
  pselect->AddMutator(new ByteFlipMutator(), 0.8);
  pselect->AddMutator(new ArithmeticMutator(), 0.2);
  pselect->AddMutator(new AppendMutator(1, 128), 0.2);
  pselect->AddMutator(new BlockInsertMutator(1, 128), 0.1);
  pselect->AddMutator(new BlockFlipMutator(2, 16), 0.1);
  pselect->AddMutator(new BlockFlipMutator(16, 64), 0.1);
  pselect->AddMutator(new BlockFlipMutator(1, 64, true), 0.1);
  pselect->AddMutator(new BlockDuplicateMutator(1, 128, 1, 8), 0.05);
  pselect->AddMutator(new BlockDuplicateMutator(1, 16, 1, 64), 0.05);

  InterestingValueMutator *iv_mutator = NULL;
  if(dictionary) {
    iv_mutator = new InterestingValueMutator(false);
    iv_mutator->AddDictionary(dictionary);
  } else {
    iv_mutator = new InterestingValueMutator(true);
  }
  pselect->AddMutator(iv_mutator, 0.1);

  // SpliceMutator is not compatible with -keep_samples_in_memory=0
  // as it requires other samples in memory besides the one being
  // fuzzed.
  if (GetBinaryOption("-keep_samples_in_memory", argc, argv, true)) {
    pselect->AddMutator(new SpliceMutator(1, 0.5), 0.1);
    pselect->AddMutator(new SpliceMutator(2, 0.5), 0.1);
  }

  Mutator* pselect_or_range = pselect;

  // if we are tracking ranges, insert a RangeMutator
  // between RepeatMutator and individual mutators
  if (GetBinaryOption("-track_ranges", argc, argv, false)) {
    RangeMutator* range_mutator = new RangeMutator(pselect);
    pselect_or_range = range_mutator;
  }

  // potentially repeat the mutation
  // (do two or more mutations in a single cycle
  // 0 indicates that actual mutation rate will be adapted
  RepeatMutator *repeater = new RepeatMutator(pselect_or_range, 0);

  if(!use_deterministic_mutations && !deterministic_only) {
    
    // and have nrounds of this per sample cycle
    NRoundMutator *mutator = new NRoundMutator(repeater, nrounds);
    return mutator;
    
  } else {
    
    MutatorSequence *deterministic_sequence = new MutatorSequence(false, true);
    // do deterministic byte flip mutations (around hot bits)
    deterministic_sequence->AddMutator(new DeterministicByteFlipMutator());
    // ..followed by deterministc interesting values
    deterministic_sequence->AddMutator(new DeterministicInterestingValueMutator(true));
    
    size_t deterministic_rounds, nondeterministic_rounds;
    if (deterministic_only) {
      deterministic_rounds = nrounds;
    } else {
      deterministic_rounds = nrounds / 2;
    }
    nondeterministic_rounds = nrounds - deterministic_rounds;

    // do 1000 rounds of derministic mutations, will switch to nondeterministic mutations
    // once deterministic mutator is "done"
    DtermininsticNondeterministicMutator *mutator = 
      new DtermininsticNondeterministicMutator(
        deterministic_sequence, 
        deterministic_rounds,
        repeater,
        nondeterministic_rounds);

    return mutator;
  }
}

class GrammarFuzzer : public Fuzzer {
public:
  GrammarFuzzer(const char *grammar_file);
protected:
  Grammar grammar;
  Mutator* CreateMutator(int argc, char** argv, ThreadContext* tc) override;
  Minimizer* CreateMinimizer(int argc, char** argv, ThreadContext* tc) override;
  bool OutputFilter(Sample* original_sample, Sample* output_sample, ThreadContext* tc) override;

  bool IsReturnValueInteresting(uint64_t return_value) override;
};

GrammarFuzzer::GrammarFuzzer(const char* grammar_file) {
  if (!grammar.Read(grammar_file)) {
    FATAL("Error reading grammar");
  }
  skip_initial_server_sync = true;
}

Mutator* GrammarFuzzer::CreateMutator(int argc, char** argv, ThreadContext* tc) {
  double mutation_falloff = 1.1;
  char *fallof_option = GetOption("-grammar_mutation_falloff", argc, argv);
  if(fallof_option) mutation_falloff = atof(fallof_option);

  GrammarMutator* grammar_mutator = new GrammarMutator(&grammar, mutation_falloff);

  NRoundMutator* mutator = new NRoundMutator(grammar_mutator, 20);

  return mutator;
}

Minimizer* GrammarFuzzer::CreateMinimizer(int argc, char** argv, ThreadContext* tc) {
  int minimization_limit = GetIntOption("-grammar_minimization_limit", argc, argv, 500);
  return new GrammarMinimizer(&grammar, minimization_limit);
}

bool GrammarFuzzer::OutputFilter(Sample* original_sample, Sample* output_sample, ThreadContext* tc) {
  uint64_t string_size = *((uint64_t*)original_sample->bytes);
  if (original_sample->size < (string_size + sizeof(string_size))) {
    FATAL("Incorrectly encoded grammar sample");
  }

  output_sample->Init(original_sample->bytes + sizeof(string_size), string_size);
  return true;
}

bool GrammarFuzzer::IsReturnValueInteresting(uint64_t return_value) {
  return (return_value == 0);
}

void TestGrammar(char* grammar_path) {
  Grammar grammar;
  grammar.Read(grammar_path);
  PRNG* prng = new MTPRNG();
  Grammar::TreeNode *tree = grammar.GenerateTree("root", prng);
  if (!tree) {
    printf("Grammar failed to generate sample\n");
  } else {
    std::string out;
    grammar.ToString(tree, out);
    printf("Generated sample:\n%s\n", out.c_str());
  }
}

class MetafileFuzzer : public Fuzzer {
protected:
  Mutator* CreateMutator(int argc, char** argv, ThreadContext* tc) override;
  Minimizer* CreateMinimizer(int argc, char** argv, ThreadContext* tc) override;
};

Mutator* MetafileFuzzer::CreateMutator(int argc, char** argv, ThreadContext* tc) {
  bool metafile_only = GetBinaryOption("-metafile_only", argc, argv, false);
  int max_steps = GetIntOption("-metafile_max_steps", argc, argv, 4);
  if (max_steps < 1) max_steps = 1;
  bool full_fixup = GetBinaryOption("-metafile_full_fixup", argc, argv, false);
  bool valid_only = GetBinaryOption("-metafile_valid_only", argc, argv, false);
  int crossover_pct = GetIntOption("-metafile_crossover_pct", argc, argv, 25);
  if (crossover_pct < 0) crossover_pct = 0;
  if (crossover_pct > 100) crossover_pct = 100;
  int nrounds = GetIntOption("-nrounds", argc, argv,
      GetIntOption("-iterations_per_round", argc, argv, 1000));
  if (nrounds < 1) nrounds = 1;
  int max_sample_size = GetIntOption("-max_sample_size", argc, argv, 1 << 20);
  if (max_sample_size < 1024) max_sample_size = 1024;

  metafile::MutateOptions opts;
  opts.max_size = static_cast<size_t>(max_sample_size);
  opts.min_steps = 1;
  opts.max_steps = static_cast<uint32_t>(max_steps);
  opts.fixup = (full_fixup || valid_only)
      ? metafile::FixupMode::Full
      : metafile::FixupMode::Random;
  opts.allow_invalid = !valid_only;

  auto* mf_mutator = new metafile::JackalopeMetafileMutator(
      opts, static_cast<uint32_t>(crossover_pct), 0);

  if (metafile_only) {
    return new NRoundMutator(mf_mutator, static_cast<size_t>(nrounds));
  }

  PSelectMutator* pselect = new PSelectMutator();
  pselect->AddMutator(mf_mutator, 0.85);
  pselect->AddMutator(new ByteFlipMutator(), 0.08);
  pselect->AddMutator(new InterestingValueMutator(true), 0.07);
  return new NRoundMutator(pselect, static_cast<size_t>(nrounds));
}

Minimizer* MetafileFuzzer::CreateMinimizer(int argc, char** argv, ThreadContext* tc) {
  int max_sample_size = GetIntOption("-max_sample_size", argc, argv, 1 << 20);
  if (max_sample_size < 1024) max_sample_size = 1024;
  return new metafile::JackalopeMetafileMinimizer(static_cast<size_t>(max_sample_size));
}

class XBaseFuzzer : public Fuzzer {
protected:
  Mutator* CreateMutator(int argc, char** argv, ThreadContext* tc) override;
  Minimizer* CreateMinimizer(int argc, char** argv, ThreadContext* tc) override;
};

Mutator* XBaseFuzzer::CreateMutator(int argc, char** argv, ThreadContext* tc) {
  bool xbase_only = GetBinaryOption("-xbase_only", argc, argv, false);
  int max_steps = GetIntOption("-xbase_max_steps", argc, argv, 4);
  if (max_steps < 1) max_steps = 1;
  bool full_fixup = GetBinaryOption("-xbase_full_fixup", argc, argv, false);
  bool valid_only = GetBinaryOption("-xbase_valid_only", argc, argv, false);
  int crossover_pct = GetIntOption("-xbase_crossover_pct", argc, argv, 25);
  if (crossover_pct < 0) crossover_pct = 0;
  if (crossover_pct > 100) crossover_pct = 100;
  int nrounds = GetIntOption("-nrounds", argc, argv,
      GetIntOption("-iterations_per_round", argc, argv, 1000));
  if (nrounds < 1) nrounds = 1;
  int max_sample_size = GetIntOption("-max_sample_size", argc, argv, 1 << 20);
  if (max_sample_size < 1024) max_sample_size = 1024;

  xbase::MutateOptions opts;
  opts.max_size = static_cast<size_t>(max_sample_size);
  opts.min_steps = 1;
  opts.max_steps = static_cast<uint32_t>(max_steps);
  opts.fixup = (full_fixup || valid_only)
      ? xbase::FixupMode::Full
      : xbase::FixupMode::Random;
  opts.allow_invalid = !valid_only;

  auto* xb_mutator = new xbase::JackalopeXBaseMutator(
      opts, static_cast<uint32_t>(crossover_pct), 0);

  if (xbase_only) {
    return new NRoundMutator(xb_mutator, static_cast<size_t>(nrounds));
  }

  PSelectMutator* pselect = new PSelectMutator();
  pselect->AddMutator(xb_mutator, 0.85);
  pselect->AddMutator(new ByteFlipMutator(), 0.08);
  pselect->AddMutator(new InterestingValueMutator(true), 0.07);
  return new NRoundMutator(pselect, static_cast<size_t>(nrounds));
}

Minimizer* XBaseFuzzer::CreateMinimizer(int argc, char** argv, ThreadContext* tc) {
  int max_sample_size = GetIntOption("-max_sample_size", argc, argv, 1 << 20);
  if (max_sample_size < 1024) max_sample_size = 1024;
  return new xbase::JackalopeXBaseMinimizer(static_cast<size_t>(max_sample_size));
}

int main(int argc, char **argv)
{
  Fuzzer* fuzzer;

  char* grammar = GetOption("-test_grammar", argc, argv);
  if (grammar) {
    TestGrammar(grammar);
    return 0;
  }

  grammar = GetOption("-grammar", argc, argv);
  bool is_xbase = false;
  if (grammar) {
    fuzzer = new GrammarFuzzer(grammar);
  } else if (GetBinaryOption("-metafile", argc, argv, false) ||
             GetBinaryOption("-metafile_only", argc, argv, false)) {
    fuzzer = new MetafileFuzzer();
  } else if (GetBinaryOption("-xbase", argc, argv, false) ||
             GetBinaryOption("-xbase_only", argc, argv, false)) {
    fuzzer = new XBaseFuzzer();
    is_xbase = true;
  } else {
    fuzzer = new BinaryFuzzer();
  }

  if (is_xbase) {
    // Default -fast_loop false and -generate_unwind for heavy ODBC/ACE targets
    // unless user explicitly overrides them (needed for x64 SEH unwind across instrumented ACEXBE.DLL).
    bool has_fast_loop = false;
    bool has_unwind_opt = false;
    int dash_idx = argc;
    for (int i = 1; i < argc; ++i) {
      if (strcmp(argv[i], "--") == 0) {
        dash_idx = i;
        break;
      }
      if (strcmp(argv[i], "-fast_loop") == 0) {
        has_fast_loop = true;
      } else if (strcmp(argv[i], "-generate_unwind") == 0 ||
                 strcmp(argv[i], "-patch_return_addresses") == 0) {
        has_unwind_opt = true;
      }
    }
    if (!has_fast_loop || !has_unwind_opt) {
      std::vector<char*> new_argv;
      new_argv.reserve(static_cast<size_t>(argc) + 4);
      for (int i = 0; i < dash_idx; ++i) new_argv.push_back(argv[i]);
      if (!has_fast_loop) {
        static char kFastLoopFlag[] = "-fast_loop";
        static char kFastLoopFalse[] = "false";
        new_argv.push_back(kFastLoopFlag);
        new_argv.push_back(kFastLoopFalse);
      }
      if (!has_unwind_opt) {
        static char kGenUnwindFlag[] = "-generate_unwind";
        new_argv.push_back(kGenUnwindFlag);
      }
      for (int i = dash_idx; i < argc; ++i) new_argv.push_back(argv[i]);
      fuzzer->Run(static_cast<int>(new_argv.size()), new_argv.data());
      return 0;
    }
  }

  fuzzer->Run(argc, argv);
  return 0;
}
