# node_xss_app

autosp test app (Task 101): `renderCard` in `src/render.js` puts a user's name and website into
HTML without escaping either, and `src/server.js` serves that card from a `node:http` handler
(CWE-79). The finding's line ends with `// FINDING`. The suite renders a real card and fetches the
page from a server on a free local port, so a fix must keep both working. No dependencies.
