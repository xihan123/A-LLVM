# Frida and inotify detector checks

Run the host-side checks from the repository root:

```bash
python -m unittest discover -s tests/frida-inotify -p 'test_*.py' -v
```

Both runtime options default to off. Frida detection requires `-irobf-cse` so its maps and diagnostic strings pass through the existing CSE stage. Select at least three `ndkp.frida-sensitive` functions in the module where the pass runs, for example with `__attribute__((annotate("ndkp.frida-sensitive")))`. The final ELF link must retain ordinary section and symbol tables until Clang's post-link step stamps the first 64 machine-code bytes; `--strip-all` at link time is rejected. If compilation and linking are separate commands, also pass `-mllvm -irobf-frida-detect` on the final Clang link command to require the stamp.

`-irobf-inotify-watch` works independently and does not require CSE. The policy defaults to `degrade`; `kill` is applied only after a confirmed Frida, code-integrity, or watched-file event. Startup and monitoring setup errors are reported through stderr and status rather than killing the process. Applications can query `extern "C" unsigned __ndkp_antihook_status(void)`: 0 means no reported condition, 1 snapshot mismatch, 2 maps signature, 3 local port, 4 watched DSO change, 5 inotify setup/runtime failure, and 6 worker startup failure. `report` records and logs the first confirmed event. `degrade` reports through this status interface and stops monitoring after a confirmed event; inotify failure does not stop Frida checks when both features are enabled.

Host tests exercise the actual Python ELF stamp parser on a synthetic ELF image, inspect the Clang/LLVM wiring and verify that the three detector pass copies match. They do not establish Android runtime behavior, linker compatibility across every NDK release, or device-level inotify/Frida behavior.
