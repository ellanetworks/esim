package db

var EIM = Schema{id: 0x45494d31, migrations: []string{coreSchema + "\n\t" + eimSchema}}

const eimSchema = `CREATE TABLE euiccs (
		eid TEXT PRIMARY KEY CHECK (length(eid) = 32),
		counter_value INTEGER NOT NULL CHECK (counter_value >= 0),
		max_counter_value INTEGER NOT NULL CHECK (max_counter_value > 0),
		association_token INTEGER,
		proposed_token INTEGER,
		has_proposed_token INTEGER NOT NULL DEFAULT 0 CHECK (has_proposed_token IN (0, 1)),
		euicc_certificate BLOB,
		eum_certificate BLOB,
		euicc_info1 BLOB,
		euicc_info2 BLOB,
		ipa_capabilities BLOB,
		device_info BLOB,
		max_package_size INTEGER NOT NULL DEFAULT 0 CHECK (max_package_size >= 0),
		last_seq_number INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		last_seen_at INTEGER,
		profiles_listed_at INTEGER,
		profiles_listed_seq INTEGER,
		rollback_package_id INTEGER,
		rollback_iccid TEXT,
		disassociated_at INTEGER,
		CHECK (counter_value <= max_counter_value)
	);
	CREATE TABLE eim_packages (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		eid TEXT NOT NULL REFERENCES euiccs (eid) ON DELETE CASCADE,
		kind TEXT NOT NULL CHECK (kind IN ('psmo', 'eco', 'ipa_euicc_data', 'download')),
		der BLOB NOT NULL CHECK (length(der) > 0),
		transaction_id BLOB NOT NULL CHECK (length(transaction_id) BETWEEN 1 AND 16),
		counter_value INTEGER,
		association_token INTEGER,
		signed_tokens TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(signed_tokens)),
		unsigned_failure INTEGER NOT NULL DEFAULT 0 CHECK (unsigned_failure IN (0, 1)),
		state TEXT NOT NULL CHECK (state IN ('queued', 'delivered', 'running', 'unverified', 'done', 'failed', 'cancelled')),
		reason TEXT CHECK (reason IN ('rolled_back', 'disassociated', 'cancelled_after_delivery', 'delivery_limit')),
		deliveries INTEGER NOT NULL DEFAULT 0,
		created_by TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		delivered_at INTEGER,
		completed_at INTEGER,
		UNIQUE (eid, transaction_id),
		UNIQUE (eid, counter_value),
		CHECK ((kind IN ('ipa_euicc_data', 'download')) = (counter_value IS NULL))
	);
	CREATE INDEX eim_packages_queue ON eim_packages (eid, state, id);
	CREATE INDEX eim_packages_state ON eim_packages (state, id);
	CREATE TABLE eim_package_results (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		eid TEXT NOT NULL REFERENCES euiccs (eid) ON DELETE CASCADE,
		package_id INTEGER REFERENCES eim_packages (id) ON DELETE CASCADE,
		kind TEXT NOT NULL CHECK (kind IN ('euicc_package_result', 'ipa_euicc_data', 'response_error', 'download_result')),
		der BLOB NOT NULL,
		seq_number INTEGER,
		verified INTEGER NOT NULL CHECK (verified IN (0, 1)),
		pending INTEGER NOT NULL DEFAULT 0 CHECK (pending IN (0, 1)),
		outcome TEXT NOT NULL CHECK (json_valid(outcome)),
		received_at INTEGER NOT NULL,
		CHECK (NOT (verified AND pending))
	);
	CREATE INDEX eim_package_results_package_id ON eim_package_results (package_id, id);
	CREATE UNIQUE INDEX eim_package_results_seq_number ON eim_package_results (eid, seq_number) WHERE seq_number IS NOT NULL AND verified = 1;
	CREATE INDEX eim_package_results_pending ON eim_package_results (eid, id) WHERE pending = 1;
	CREATE TABLE eim_notifications (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		eid TEXT REFERENCES euiccs (eid) ON DELETE CASCADE,
		seq_number INTEGER NOT NULL,
		der BLOB NOT NULL CHECK (length(der) > 0),
		destination TEXT NOT NULL,
		state TEXT NOT NULL CHECK (state IN ('pending', 'forwarded', 'failed')),
		attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
		next_attempt_at INTEGER NOT NULL,
		last_error TEXT NOT NULL DEFAULT '',
		received_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		UNIQUE (eid, seq_number, der),
		CHECK (state = 'failed' OR destination != '')
	);
	CREATE INDEX eim_notifications_outbox ON eim_notifications (state, destination, eid, seq_number, id);
	CREATE TABLE eim_rsp_sessions (
		transaction_id BLOB PRIMARY KEY CHECK (length(transaction_id) BETWEEN 1 AND 16),
		package_id INTEGER REFERENCES eim_packages (id) ON DELETE SET NULL,
		eid TEXT REFERENCES euiccs (eid) ON DELETE CASCADE,
		smdp_address TEXT NOT NULL CHECK (smdp_address != ''),
		state TEXT NOT NULL CHECK (state IN ('initiated', 'authenticated', 'bound', 'installed', 'failed', 'cancelled')),
		server_signed1 BLOB NOT NULL,
		server_certificate BLOB NOT NULL,
		ctx_params1 BLOB,
		smdp_signed2 BLOB,
		smdp_certificate BLOB,
		hash_cc BLOB,
		profile_metadata BLOB,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		expires_at INTEGER NOT NULL,
		retain_until INTEGER NOT NULL,
		CHECK (retain_until >= expires_at)
	);
	CREATE TABLE eim_profiles (
		eid TEXT NOT NULL REFERENCES euiccs (eid) ON DELETE CASCADE,
		iccid TEXT NOT NULL CHECK (iccid != ''),
		isdp_aid BLOB,
		state TEXT CHECK (state IN ('enabled', 'disabled')),
		name TEXT,
		service_provider_name TEXT,
		nickname TEXT,
		class INTEGER,
		fallback_attribute INTEGER CHECK (fallback_attribute IN (0, 1)),
		fallback_allowed INTEGER CHECK (fallback_allowed IN (0, 1)),
		ecall_indication INTEGER CHECK (ecall_indication IN (0, 1)),
		deleted INTEGER NOT NULL DEFAULT 0 CHECK (deleted IN (0, 1)),
		source TEXT NOT NULL CHECK (source IN ('list', 'result', 'download')),
		source_package_id INTEGER REFERENCES eim_packages (id) ON DELETE SET NULL,
		source_seq INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		PRIMARY KEY (eid, iccid)
	);
	CREATE INDEX eim_profiles_source_package_id ON eim_profiles (source_package_id);
	CREATE INDEX eim_rsp_sessions_package_id ON eim_rsp_sessions (package_id);
	CREATE INDEX eim_rsp_sessions_expires_at ON eim_rsp_sessions (expires_at);
	CREATE INDEX eim_rsp_sessions_retain_until ON eim_rsp_sessions (retain_until);`
