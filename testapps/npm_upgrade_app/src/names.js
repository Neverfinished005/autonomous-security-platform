'use strict';
const _ = require('lodash');

// Title-cases each name and drops duplicates.
function tidy(names) {
  return _.uniq(names.map((n) => _.startCase(_.toLower(n))));
}

module.exports = { tidy };
