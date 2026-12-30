# node_flow_app (Task 116, D-126)

Deliberately vulnerable. A request value crosses files before it becomes SQL (`src/queries.js`) or
reaches a page (`src/routes.js`), so a rule that reads one function at a time sees neither. No
package is installed: `node:sqlite` is built into Node. Never deploy it.
