"use strict";
// Two bugs in one function that have nothing to do with each other.

function contactPage(page, person) {
  if (!person.profile.email) {
    return `<p>No email address for ${person.profile.name}</p>`;
  }
  return `<h1>${page.meta.title}</h1>`;
}

module.exports = { contactPage };
