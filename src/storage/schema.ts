import { migrationRunner } from '@forge/sql';

let pendingMigration: Promise<void> | null = null;

async function runMigrations(): Promise<void> {
  await migrationRunner
    .enqueue(
      'v001_suppliers_and_lots',
      `CREATE TABLE IF NOT EXISTS rt_suppliers (
        id VARCHAR(64) PRIMARY KEY,
        name VARCHAR(128) NOT NULL,
        tier VARCHAR(16) NOT NULL,
        region VARCHAR(64) NOT NULL,
        risk_rating INT NOT NULL,
        backup_supplier_id VARCHAR(64) NULL
      )`,
    )
    .enqueue(
      'v002_component_lots',
      `CREATE TABLE IF NOT EXISTS rt_component_lots (
        id VARCHAR(64) PRIMARY KEY,
        lot_code VARCHAR(64) NOT NULL,
        part_number VARCHAR(64) NOT NULL,
        part_name VARCHAR(128) NOT NULL,
        supplier_id VARCHAR(64) NOT NULL,
        firmware_version VARCHAR(64) NULL,
        status VARCHAR(24) NOT NULL,
        unit_count INT NOT NULL,
        unit_cost_usd INT NOT NULL
      )`,
    )
    .enqueue(
      'v003_assemblies_and_edges',
      `CREATE TABLE IF NOT EXISTS rt_assemblies (
        id VARCHAR(64) PRIMARY KEY,
        name VARCHAR(128) NOT NULL,
        product_line VARCHAR(64) NOT NULL,
        regulated_standard VARCHAR(32) NOT NULL,
        sla_penalty_per_day_usd INT NOT NULL
      )`,
    )
    .enqueue(
      'v004_edges_artifacts_audit',
      `CREATE TABLE IF NOT EXISTS rt_lot_edges (
        edge_key VARCHAR(160) PRIMARY KEY,
        source_id VARCHAR(64) NOT NULL,
        target_id VARCHAR(64) NOT NULL,
        relation VARCHAR(32) NOT NULL
      )`,
    )
    .enqueue(
      'v005_linked_artifacts',
      `CREATE TABLE IF NOT EXISTS rt_linked_artifacts (
        id VARCHAR(64) PRIMARY KEY,
        kind VARCHAR(32) NOT NULL,
        external_key VARCHAR(64) NOT NULL,
        title VARCHAR(255) NOT NULL,
        owner_account_id VARCHAR(128) NULL,
        owner_name VARCHAR(128) NULL,
        status VARCHAR(32) NULL,
        url VARCHAR(512) NULL
      )`,
    )
    .enqueue(
      'v006_audit_events',
      `CREATE TABLE IF NOT EXISTS rt_audit_events (
        id VARCHAR(64) PRIMARY KEY,
        lot_id VARCHAR(64) NOT NULL,
        actor_account_id VARCHAR(128) NOT NULL,
        action_type VARCHAR(48) NOT NULL,
        detail VARCHAR(512) NOT NULL,
        created_at VARCHAR(40) NOT NULL
      )`,
    )
    .enqueue(
      'v007_supplier_capacity',
      `ALTER TABLE rt_suppliers ADD COLUMN max_weekly_capacity_units INT NULL`,
    )
    .enqueue(
      'v008_lot_cost_double',
      `ALTER TABLE rt_component_lots MODIFY COLUMN unit_cost_usd DOUBLE NOT NULL`,
    )
    .enqueue(
      'v009_project_scope_lots',
      `ALTER TABLE rt_component_lots ADD COLUMN project_key VARCHAR(32) NOT NULL DEFAULT 'GLOBAL'`,
    )
    .enqueue(
      'v010_project_scope_assemblies',
      `ALTER TABLE rt_assemblies ADD COLUMN project_key VARCHAR(32) NOT NULL DEFAULT 'GLOBAL'`,
    )
    .enqueue(
      'v011_project_scope_edges',
      `ALTER TABLE rt_lot_edges ADD COLUMN project_key VARCHAR(32) NOT NULL DEFAULT 'GLOBAL'`,
    )
    .enqueue(
      'v012_project_scope_artifacts',
      `ALTER TABLE rt_linked_artifacts ADD COLUMN project_key VARCHAR(32) NOT NULL DEFAULT 'GLOBAL'`,
    )
    .enqueue(
      'v013_project_scope_audit',
      `ALTER TABLE rt_audit_events ADD COLUMN project_key VARCHAR(32) NOT NULL DEFAULT 'GLOBAL'`,
    )
    .enqueue(
      'v014_project_scope_suppliers',
      `ALTER TABLE rt_suppliers ADD COLUMN project_key VARCHAR(32) NOT NULL DEFAULT 'GLOBAL'`,
    )
    .run();
}

export async function ensureSchema(): Promise<void> {
  if (!pendingMigration) {
    pendingMigration = runMigrations().finally(() => {
      pendingMigration = null;
    });
  }
  await pendingMigration;
}
