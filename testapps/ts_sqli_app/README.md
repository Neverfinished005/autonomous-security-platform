# ts_sqli_app

autosp test app (Task 201, D-200). A NestJS-style service: a class decorator, constructor parameter
properties, an enum, a namespace, a type imported without `type`, and `__dirname`. Node can't run any
of these by stripping types, so it loads only through the repo's own `typescript`. `findByName`
builds SQL from its input on purpose (CWE-89). Never deploy it.
