// JSX: only a build step (babel, esbuild) can run this; node --test can't load it.
export function UserLink({ name }) {
  const query = `SELECT * FROM users WHERE name = '${name}'`; // FINDING
  return <a href={"/users?q=" + encodeURIComponent(query)}>{name}</a>;
}
