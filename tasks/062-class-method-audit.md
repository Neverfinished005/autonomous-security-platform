# Task 062: Gate 3 audits class methods and nested functions

Status: BUILT 2026-12-19 on branch `class-method-audit`, local only, not pushed. No migration, no new
dependency, no model call.

## Goal
Gate 3's diff audit (`audit_diff`, verifier/trigate.py) looked at module-level functions only. A patch
that left string-built SQL or unescaped HTML in a class method, stubbed a method, or removed a
public one got no audit problem. Django and FastAPI code is often written as methods.

## As built
- `_functions` walks the whole file: methods, async methods, nested functions, and functions under
  if/try. Names are qualified (`UserRepo.find`, `outer.inner`).
- A name defined twice in one scope (property and setter) keeps both definitions.
- "Public function removed" covers public methods of public classes. Anything inside a function, or in
  a class whose name starts with `_`, is not public.
- A nested or class-level function counts as stubbed only if it existed before and did real work. A new
  exception `__str__` or an interface method is not a stub. Module-level rules are unchanged.
- A problem found through both a function and its parent is reported once.

## Acceptance criteria
- [x] String-built SQL and unescaped HTML in a changed method are NOT_FIXED.
- [x] A stubbed or removed public method is REGRESSION, named with its class.
- [x] A correct fix in a class-based app reaches VERIFIED_FIXED through all three gates (Docker).
- [x] Existing audit tests pass unchanged.
- [x] `bash scripts/verify.sh` with Docker running (2026-12-19): 1402 passed, 1 failed. The failure was a
      PyPI read timeout in test_real_postgres_suite_ready_with_the_service on a slow connection; that
      test passed when run again on its own. No single all-green run yet on this commit.

## Known limits
- Code directly in a module or class body is still not audited.
- Only functions the patch changed are audited, as before.
- Moving a public method to a parent class reads as removed: a false REGRESSION, never a false pass.
- The HTML rule sees parameters used by name, not attributes such as `self.name`.
