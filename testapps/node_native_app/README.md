# node_native_app (Task 106)

sqlite3 5.1.7 and bcrypt 5.1.0, both native modules. autosp supplies their prebuilt binaries from
`config/node_binaries.toml` and never runs their install scripts. tests/test_node_binaries.py runs
`node --test` here on Node 22, 24 and 26 with no network. The same test also runs with
the other listed versions, sqlite3 6.0.1 and 5.1.6, bcrypt 5.1.1 and 5.0.1, from the locks in
tests/fixtures/node_native (Task 108).
The lock was made with `npm install --package-lock-only --ignore-scripts` (npm 11), so no script
ran to make it.

`overrides` moves tar and @tootallnate/once to fixed versions. They come only with the two packages'
install tools (node-pre-gyp, node-gyp), which autosp never runs.
