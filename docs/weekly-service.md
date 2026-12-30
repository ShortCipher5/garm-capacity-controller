# Weekly service review

Use a weekly [scheduled summary](operational-reporting.md) with the existing
repository scope. Open `/#summaries` as the approved developer with the
delegated certificate. Refresh, expand the week and use the text tables.
The authorized source table is keyboard scrollable. The fleet operator can
preview schedules. Delegates see published editions in their own scope.

The report worker keeps the first matching rule seen while the attempt is
queued. It compares this objective to the rule seen at first observed start
and the last sampled rule within the completion week. These are observation
points. Policy changes between observations and pre-observation history
remain unknown. The first queued rule also supplies the original maximum
in the queue target history. Backfilled jobs keep the earlier first-assessment
behavior in the general summary. Weekly original attainment excludes them
unless a queued objective and an exact wait are available. A retrospective
result never changes attainment. The P95 shown per job is the class goal.

The table counts all authorized completions in the existing cohort and
shows up to 16 source rows in stable order. Unobserved or cancelled work
stays outside that cohort. Keep partial feed coverage visible when comparing
editions. Pending observations are bounded to 2,048 identities and 31 days.
Old editions remain readable without these fields. Retain the private report
directory with its matching binary when rolling back. Older writers can omit
new observations on republish. No new account, scope or write route is needed.

The synthetic regression uses two repositories, a 60-second maximum that
changes to 20 during an 80-second wait, then a 100-second closing objective.
The original should breach while the retrospective result would meet the
later objective. Record the source commit and edition revision when checking
these expectations. Execution and installed review remain deferred.
