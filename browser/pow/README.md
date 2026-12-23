# Bounded QWork check

This check replays three historical 80-byte headers at heights 0, 2016 and 6048. They cover genesis and two retarget boundaries. Both engines recompute each block ID, QWork digest and target comparison. No nonce search runs. This check alone does not validate a chain or a block body.

Use an existing 528,482,328-byte QWork table with SHA-256
`8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03`.
The offline comparison was tested with Node 25.9.0, Python 3 and the system C compiler. Run from this directory.

```sh
python3 -B native.py "$QWORK_TABLE"
node check.mjs "$QWORK_TABLE"
```

The native check compiles the repository's unmodified `exec/qwork.c` in a temporary directory. The offline comparison uses real table bytes from disk for WebAssembly, compares all three results against native and verifies that a changed byte in the first layer is rejected. The browser reads each layer once from the local host over HTTP. The 22 MiB WebAssembly memory holds one 21 MiB layer plus scratch space. The host and Web Crypto use additional temporary buffers. The complete table stays on disk.

## Rebuild

The checked-in kernel was built with Clang and wasm-ld 22.1.8. Override `CLANG` and `WASM_LD` for nonstandard executable locations.

```sh
python3 -B build.py
shasum -a 256 qwork.wasm
```

The expected kernel SHA-256 is `63ede7b14645181e8cce0c447d393c133dad45848e1215c9a9e19d577b1af508`. The browser checks this before instantiation. The build uses the pinned node's expansion, matrix operations, layer decision rules and output fold verbatim. The adapter retains three sign states across layer calls. Different toolchains can emit different binaries, so review a changed digest before repinning.

To regenerate the sample and layer digests, set `HASHFUN_HEADERS` to hashfun's `hashfun/tests/data/qwen_headers.json` from the 189-header reference set. The source JSON and table must match the SHA-256 pins in `build.py`.

```sh
python3 -B build.py --fixtures "$QWORK_TABLE" "$HASHFUN_HEADERS"
shasum -a 256 vectors.json
```

The expected JSON SHA-256 is `f25b330d24fdb92d1081fd503a355779357bd401e9f5c45fdcdc3db71f4d52b6`.
