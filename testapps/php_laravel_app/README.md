# php_laravel_app

autosp test app (Task 120): a small Laravel 12 app with two planted bugs, on purpose. The note
search builds SQL from the request (`app/Models/Note.php`), and the greeting prints
the request's text without escaping (`resources/views/greeting.blade.php`). Used by `tests/test_php_frameworks.py`.
Never deploy it.
