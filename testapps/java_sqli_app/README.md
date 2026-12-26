# java_sqli_app

autosp test app (Task 303): a single-module Maven-layout Java project with a SQL injection on
purpose (`UserDao.findByName` concatenates the caller's text into SQL). It uses Spring's
JdbcTemplate over an in-memory H2 database, and its dependencies come from `autosp-java.lock`,
made with `python -m autosp java-lock --repo testapps/java_sqli_app`. Used to check autosp's Java
dependency steps and check-repo. Runs only in autosp's sandbox; autosp compiles it with javac and
never runs Maven.
