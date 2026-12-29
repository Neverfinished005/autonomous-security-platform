"use strict";
// Two bugs in one function: the names, and the title on a line that also uses the names' text.

function listPage(page, people) {
  const rows = people.map((person) => `<li>${person.profile.name}</li>`).join("");
  return `<h1>${page.meta.title}</h1><ul>${rows}</ul>`;
}

module.exports = { listPage };
