# ts_sqli_app

autosp test app (Task 201, D-200). A NestJS-style service: a class decorator, constructor parameter
properties, an enum, a namespace, a type imported without `type`, and `__dirname`. Node can't run any
of these by stripping types, so it loads only through the repo's own `typescript`. `findByName`
builds SQL from its input on purpose (CWE-89).

`src/web/` (Task 202) has one function per class autosp checks, each vulnerable on purpose: SQL on
better-sqlite3 (`accounts.ts`), a shell command (`files.ts`), HTML (`cards.ts`). Never deploy it.
