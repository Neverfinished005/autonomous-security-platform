// "type": "module" makes this .js file an ES module, with top-level await.
const table = await Promise.resolve("orders");

export function orderQuery(id) {
  return `SELECT * FROM ${table} WHERE id = ${id}`; // FINDING
}
