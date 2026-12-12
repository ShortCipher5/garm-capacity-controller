package admission

import "database/sql"

// readGuardedDirRunnerStates projects the durable original's own events for
// the console. Guarded Dir keeps these observations in its phase and job
// journals while the ordinary reservation continues to carry the charge.
func readGuardedDirRunnerStates(tx *sql.Tx) (map[string]string, error) {
	var charges, jobs bool
	if err := tx.QueryRow(`SELECT
 EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='guarded_dir_charges'),
 EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='table' AND name='guarded_dir_job_events')`).Scan(&charges, &jobs); err != nil || !charges {
		return nil, err
	}
	jobFacts := `0,0,0`
	if jobs {
		jobFacts = `EXISTS(SELECT 1 FROM guarded_dir_job_events j WHERE j.request_key=c.request_key AND j.kind='assigned'),
 EXISTS(SELECT 1 FROM guarded_dir_job_events j WHERE j.request_key=c.request_key AND j.kind='completed'),
 EXISTS(SELECT 1 FROM guarded_dir_job_events j WHERE j.request_key=c.request_key AND j.kind='conflict')`
	}
	rows, err := tx.Query(`SELECT c.request_key,
 EXISTS(SELECT 1 FROM guarded_dir_identity_events e WHERE e.request_key=c.request_key AND e.event='started'),
 EXISTS(SELECT 1 FROM guarded_dir_identity_events e WHERE e.request_key=c.request_key AND e.event='delete'),
 EXISTS(SELECT 1 FROM audit a WHERE a.request_key=c.request_key AND a.kind='dir_original_start_claim_issued'),
 EXISTS(SELECT 1 FROM audit a WHERE a.request_key=c.request_key AND a.kind IN ('dir_original_stop_claim_issued','dir_original_delete_claim_issued')),
 ` + jobFacts + `
 FROM guarded_dir_charges c
 JOIN reservations r ON r.request_key=c.request_key
 WHERE r.state='creating' AND NOT EXISTS(SELECT 1 FROM releases rel WHERE rel.request_key=c.request_key)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	states := map[string]string{}
	for rows.Next() {
		var key string
		var started, deleted, startClaimed, retirementClaimed, assigned, completed, conflict bool
		if err := rows.Scan(&key, &started, &deleted, &startClaimed, &retirementClaimed, &assigned, &completed, &conflict); err != nil {
			return nil, err
		}
		switch {
		case conflict || deleted || retirementClaimed || completed:
			states[key] = "unknown"
		case started && assigned:
			states[key] = "running"
		case started || startClaimed:
			// A start without an exact job observation supplies no idle proof.
			states[key] = "unknown"
		}
	}
	return states, rows.Err()
}
