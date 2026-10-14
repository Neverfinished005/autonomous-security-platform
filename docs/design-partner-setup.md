# Design partner setup: autosp GitHub App (private install)

## What autosp does in your repository
- Reads scanner findings you send it (SARIF / osv-scanner JSON).
- Opens a pull request from a bot branch `autosp/fix/<assessment-id>/<finding-id>` with a status check.
- **Never merges.** Your branch protection and your reviewers decide. A change is only marked done
  when a human (not a bot) approves the exact commit autosp created and GitHub reports the merge.

## 1. Register the App (your org admin)
Create a **private** GitHub App with exactly these repository permissions (`config/github_app.json`):

| Permission | Level | Why |
|---|---|---|
| Contents | Read & write | create the bot branch and commit the verified patch |
| Pull requests | Read & write | open the pull request and read reviews |
| Checks | Read & write | report the verification result as a check run |
| Metadata | Read | required by GitHub for every App |

Never grant **Administration**: an admin-level App can bypass branch protection. autosp refuses
to request it.

Webhook events: `pull_request`, `pull_request_review`, `check_run`.
Webhook URL: `https://<your autosp host>/github/webhook`. Generate a webhook secret.

## 2. Protect the branch
On the default branch, require at least 1 approving review before merging.

## 3. Install the App on selected repositories only
Install it on the repositories in scope, not on the whole organization. Send autosp the
installation id; an operator maps it to your tenant (`github_installations`).

## 4. Secrets
The App private key and webhook secret are provided to autosp through environment variables or a
secrets manager. They are never committed, logged or stored in the database. Installation tokens are
requested per job, scoped to one repository, and expire within an hour.

## What data leaves your repository
- To autosp: the scanner reports you upload and a disposable copy of the repository for each job
  (deleted after the job; `.git` history is never copied into agent workspaces).
- To the model provider: the finding text and the specific files the agents read, not the whole
  repository.
- Back to GitHub: the bot branch, the pull request and the check run.
