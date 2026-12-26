# ts_plain_app

autosp test app (Task 200, D-200). A TypeScript app with no dependencies whose imports Node can't
resolve on its own: `./text.js` for `text.ts`, an extensionless `../src/words`, and the tsconfig
alias `@lib/*`, set in `tsconfig.base.json` (comments and trailing commas) through `extends`. Its
suite passes under `node --test` only with autosp's `ts-hooks.cjs` preloaded.
