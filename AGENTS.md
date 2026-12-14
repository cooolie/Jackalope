# Jackalope Workspace Rules

## Independent Fuzzer Image per Harness Target

- Every harness target under `examples/<target>/` MUST define and build its own dedicated fuzzer executable target with a unique image name (e.g. `fuzzer_<target>.exe`, such as `fuzzer_xbase.exe` for `examples/acexbe_dbf/` or `fuzzer_mso_metafile.exe` for `examples/mso_metafile/`), linking `main.cpp` + `fuzzerlib`.
- Do NOT overwrite, relink, or kill a shared `build/Release/fuzzer.exe` while another fuzzing campaign may be running it. Always build and launch the target-specific `fuzzer_<target>.exe` binary so concurrent fuzzing tasks never collide on file locks (`LNK1104`) or overwrite each other's running binaries.
- When adding a new harness under `examples/<target>/`, include its dedicated `fuzzer_<target>` target in `examples/<target>/CMakeLists.txt`.
