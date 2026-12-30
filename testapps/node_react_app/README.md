# node_react_app

Deliberately vulnerable browser code for autosp's tests (Task 116 part 5, D-127). Never deploy it.

- `src/Comment.jsx`: a comment's text goes into `dangerouslySetInnerHTML`.
- `src/Profile.jsx`: a member's website becomes a link with no check of its scheme.
- `src/notice.js` and `src/banner.js`: `innerHTML` and `document.write`, without React.
- `src/Post.jsx`: React's own output only; correct, and never reported.
