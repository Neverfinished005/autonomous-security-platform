# node_runners_app

autosp test app (Task 100 push 2): one module with a jest, a vitest and a mocha suite, and an npm
lock (378 packages) that autosp fetches by hash, unpacks without running any install script, and
mounts read-only. jest needs `@parcel/watcher`, whose install script autosp never runs, so the
tests list it in the operator's `npm_skip_install_scripts`. Runs only in autosp's sandbox.

The lock was made with `npm install --package-lock-only --ignore-scripts`.
