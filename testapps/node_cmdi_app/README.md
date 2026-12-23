# node_cmdi_app

autosp test app (Task 101): `wordCount` in `src/files.js` builds a shell command from its path
argument, so a path with `;` or `$(...)` runs more than `wc` (CWE-78). The finding's line ends with
`// FINDING`. The suite counts the words of a real file, so a fix must keep `wc` working. No
dependencies. Runs only in autosp's sandbox; Gate 2's recorder never runs an attack.
