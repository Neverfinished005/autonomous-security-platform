# php_symfony_app

autosp test app (Task 120): a small Symfony 7.4 app with Doctrine and two planted bugs, on purpose.
The note search builds DQL from the request (`src/Repository/NoteRepository.php`), and the greeting
prints the request's text without escaping (`templates/greeting.html.twig`). Used by
`tests/test_php_frameworks.py`. Never deploy it.
