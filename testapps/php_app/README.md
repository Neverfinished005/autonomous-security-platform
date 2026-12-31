# php_app

autosp test app (Task 118): a small plain PHP notes store on PDO and SQLite with a real suite, half
PHPUnit classes (`phpunit.xml`) and half Pest (`pest.xml`). Used to check autosp's PHP images,
Composer installs and runners. `NoteStore::search` builds its SQL from its argument on purpose: a
later stage's SQL injection case. Never deploy it.
