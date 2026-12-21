# Internal-events restart v3c fixture (display-lane receipt) (t30 live fork, 2026-12-22)

Offline-prepared, unpublished and unarmed. The exact control/candidate commits
are children of one shared v3 base descended from both reviewed v2 commits.
They differ only in `.duet-mode`.

The Stop hook accepts only the primary post-turn invocation
(`stop_hook_active:false`) and suppresses itself on a later-epoch interrupted
resume. The hook atomically claims its mode, launches one detached worker and
returns; the worker waits a pinned 30-second idle guard before its first read.
The owner-side runner must independently prove the terminal result/idle
timestamp precedes that read. The worker then requires two identical bounded
remote-tip reads, an assistant tip, and absence of the fixed row UUID. Control
records zero POSTs. Candidate sends one origin-free logical POST, reads the
exact accepted event back before any owner wake, and persists an
exclusive-create receipt. It never retains a token, token path, URL, headers,
response/request body or transcript content.

This fork is armed by the operator's live task via orchestrator t30 (2026-12-22): G0 env-var fix (CLAUDE_CODE_REMOTE_SESSION_ID), fresh canary/nonce, non-fatal receipt publish, error trapping, and one inert peer receipt carrying closed status fields. Candidate posts one origin-free user row at the inherited epoch after a stable assistant tip; control posts nothing. The owner-side GLM runner must still
enforce the manifested handoff: control first, exact session/commit/helper and
epoch binding, archive/unarchive to a later epoch, owner `Reply OK` wake,
`user_message_uuids`, no tools/approvals/fallbacks and verified cleanup.
