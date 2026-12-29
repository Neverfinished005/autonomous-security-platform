# node_group_app

autosp test app (Task 114): input put into HTML unescaped (CWE-79), with several reported lines in
one function. No dependencies.

- `src/list.js`: two bugs in one function; the second line also uses the first one's text.
- `src/contact.js`: two bugs in one function that have nothing to do with each other.
- `src/badge.js`: one bug, reported on two lines.
- `src/lookup.js`: one bug, and one safe line that the scanner also reports.
- `src/frame.js`: the same class of bug in two different functions.
