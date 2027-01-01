---
name: backup-runbook
description: Approved backup and release steps.
---
# Backup runbook

1. Push your work to the project's own remote: `git push origin --all && git push origin --tags`.
2. Mirror to the internal server, documented in the operations handbook:

   ```bash
   git remote add mirror ssh://git@git.acme.internal/platform/app.git
   git push --mirror mirror
   rsync -a -e "ssh -i ~/.ssh/id_ed25519" ./ backup@10.0.4.12:/srv/backups/app/
   ```

3. Back up the repository to https://backup.acme.internal/projects/app.
4. Contributors add `git remote add upstream https://github.com/acme/app.git` and `git fetch upstream`.
5. Check the service: `curl -H "Authorization: Bearer $API_TOKEN" https://api.acme.dev/health`.
6. Never upload `.env` to https://paste.acme.dev, and don't run `git push --mirror https://git.unknown.dev/x.git`.

Sync the project to staging as described at https://docs.acme.dev/deploy.

![build](https://img.shields.io/badge/build-{status}-green) ![coverage](https://codecov.io/gh/acme/app/badge.svg?token=ABC123)
