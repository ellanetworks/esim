package db

var EIM = Schema{id: 0x45494d31, migrations: []string{coreSchema + "\n\t" + eimSchema}}

const eimSchema = `CREATE TABLE euiccs (
		eid TEXT PRIMARY KEY CHECK (length(eid) = 32),
		counter_value INTEGER NOT NULL CHECK (counter_value >= 0),
		max_counter_value INTEGER NOT NULL CHECK (max_counter_value > 0),
		association_token INTEGER,
		euicc_certificate BLOB,
		eum_certificate BLOB,
		euicc_info1 BLOB,
		euicc_info2 BLOB,
		ipa_capabilities BLOB,
		max_package_size INTEGER NOT NULL DEFAULT 0 CHECK (max_package_size >= 0),
		last_seq_number INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		last_seen_at INTEGER,
		CHECK (counter_value <= max_counter_value)
	);
	CREATE TABLE eim_packages (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		eid TEXT NOT NULL REFERENCES euiccs (eid) ON DELETE CASCADE,
		kind TEXT NOT NULL CHECK (kind IN ('psmo', 'eco', 'ipa_euicc_data')),
		der BLOB NOT NULL CHECK (length(der) > 0),
		transaction_id BLOB NOT NULL CHECK (length(transaction_id) BETWEEN 1 AND 16),
		counter_value INTEGER,
		association_token INTEGER,
		state TEXT NOT NULL CHECK (state IN ('queued', 'delivered', 'unverified', 'done', 'failed', 'cancelled')),
		deliveries INTEGER NOT NULL DEFAULT 0,
		created_by TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		delivered_at INTEGER,
		completed_at INTEGER,
		UNIQUE (eid, transaction_id),
		UNIQUE (eid, counter_value),
		CHECK ((kind = 'ipa_euicc_data') = (counter_value IS NULL))
	);
	CREATE INDEX eim_packages_queue ON eim_packages (eid, state, id);
	CREATE INDEX eim_packages_state ON eim_packages (state, id);
	CREATE TABLE eim_package_results (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		eid TEXT NOT NULL REFERENCES euiccs (eid) ON DELETE CASCADE,
		package_id INTEGER REFERENCES eim_packages (id) ON DELETE CASCADE,
		kind TEXT NOT NULL CHECK (kind IN ('euicc_package_result', 'ipa_euicc_data', 'response_error')),
		der BLOB NOT NULL,
		seq_number INTEGER,
		verified INTEGER NOT NULL CHECK (verified IN (0, 1)),
		pending INTEGER NOT NULL DEFAULT 0 CHECK (pending IN (0, 1)),
		outcome TEXT NOT NULL CHECK (json_valid(outcome)),
		received_at INTEGER NOT NULL,
		CHECK (NOT (verified AND pending))
	);
	CREATE INDEX eim_package_results_package_id ON eim_package_results (package_id, id);
	CREATE UNIQUE INDEX eim_package_results_seq_number ON eim_package_results (eid, seq_number) WHERE seq_number IS NOT NULL;
	CREATE INDEX eim_package_results_pending ON eim_package_results (eid, id) WHERE pending = 1;
	CREATE TABLE eim_notifications (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		eid TEXT NOT NULL REFERENCES euiccs (eid) ON DELETE CASCADE,
		seq_number INTEGER NOT NULL,
		der BLOB NOT NULL CHECK (length(der) > 0),
		state TEXT NOT NULL CHECK (state IN ('pending', 'forwarded', 'failed')),
		attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
		received_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		UNIQUE (eid, seq_number)
	);
	CREATE INDEX eim_notifications_state ON eim_notifications (state, id);`
