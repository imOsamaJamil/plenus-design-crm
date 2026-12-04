CREATE TABLE IF NOT EXISTS users (
  id CHAR(36) PRIMARY KEY,
  name VARCHAR(160) NOT NULL,
  email VARCHAR(254) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  role ENUM('owner','admin','manager','designer','production','finance','viewer') NOT NULL DEFAULT 'viewer',
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS workspace_state (
  user_id CHAR(36) NOT NULL,
  state_key VARCHAR(100) NOT NULL,
  state_json JSON NOT NULL,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id,state_key),
  CONSTRAINT fk_workspace_state_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS clients (
  id CHAR(36) PRIMARY KEY,
  name VARCHAR(200) NOT NULL,
  contact_name VARCHAR(160),
  email VARCHAR(254),
  phone VARCHAR(40),
  billing_address JSON,
  notes TEXT,
  status ENUM('active','on_hold','inactive') NOT NULL DEFAULT 'active',
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_clients_name(name),
  CONSTRAINT fk_clients_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS email_marketing_campaigns (
  id CHAR(36) PRIMARY KEY,
  campaign_name VARCHAR(180) NOT NULL,
  subject VARCHAR(200) NOT NULL,
  body MEDIUMTEXT NOT NULL,
  status ENUM('sending','sent','partial','failed') NOT NULL DEFAULT 'sending',
  recipient_count INT UNSIGNED NOT NULL DEFAULT 0,
  sent_count INT UNSIGNED NOT NULL DEFAULT 0,
  failed_count INT UNSIGNED NOT NULL DEFAULT 0,
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_marketing_campaign_created(created_at),
  CONSTRAINT fk_marketing_campaign_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS email_marketing_recipients (
  id CHAR(36) PRIMARY KEY,
  campaign_id CHAR(36) NOT NULL,
  client_id CHAR(36),
  client_name VARCHAR(200) NOT NULL,
  recipient_email VARCHAR(254) NOT NULL,
  status ENUM('sent','failed','suppressed') NOT NULL,
  error_message VARCHAR(1000),
  sent_at TIMESTAMP NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_marketing_recipients_campaign(campaign_id),
  INDEX idx_marketing_recipients_email(recipient_email),
  CONSTRAINT fk_marketing_recipient_campaign FOREIGN KEY(campaign_id) REFERENCES email_marketing_campaigns(id) ON DELETE CASCADE,
  CONSTRAINT fk_marketing_recipient_client FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS email_marketing_unsubscribes (
  email VARCHAR(254) PRIMARY KEY,
  token CHAR(36) NOT NULL UNIQUE,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS projects (
  id CHAR(36) PRIMARY KEY,
  client_id CHAR(36) NOT NULL,
  name VARCHAR(220) NOT NULL,
  status ENUM('planning','in_progress','at_risk','on_hold','completed') NOT NULL DEFAULT 'planning',
  progress TINYINT UNSIGNED NOT NULL DEFAULT 0,
  due_date DATE,
  contract_value DECIMAL(13,2) NOT NULL DEFAULT 0,
  category VARCHAR(100),
  owner_id CHAR(36),
  notes TEXT,
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_projects_client(client_id), INDEX idx_projects_status(status),
  CONSTRAINT fk_projects_client FOREIGN KEY(client_id) REFERENCES clients(id),
  CONSTRAINT fk_projects_owner FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE SET NULL,
  CONSTRAINT fk_projects_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS project_notes (
  id CHAR(36) PRIMARY KEY,
  project_id CHAR(36) NOT NULL,
  author_id CHAR(36),
  body TEXT NOT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_project_notes_project(project_id,created_at),
  CONSTRAINT fk_project_notes_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
  CONSTRAINT fk_project_notes_author FOREIGN KEY(author_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS workspace_notes (
  id CHAR(36) PRIMARY KEY,
  client_id CHAR(36),
  project_id CHAR(36),
  title VARCHAR(220) NOT NULL,
  body TEXT NOT NULL,
  visibility ENUM('internal','client') NOT NULL DEFAULT 'internal',
  author_id CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_workspace_notes_project(project_id), INDEX idx_workspace_notes_client(client_id),
  CONSTRAINT fk_workspace_notes_client FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE,
  CONSTRAINT fk_workspace_notes_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
  CONSTRAINT fk_workspace_notes_author FOREIGN KEY(author_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS proposals (
  id CHAR(36) PRIMARY KEY,
  proposal_number VARCHAR(40) NOT NULL UNIQUE,
  client_id CHAR(36) NOT NULL,
  project_id CHAR(36),
  title VARCHAR(220) NOT NULL,
  status ENUM('draft','sent','viewed','accepted','declined','expired') NOT NULL DEFAULT 'draft',
  valid_until DATE,
  subtotal DECIMAL(13,2) NOT NULL DEFAULT 0,
  discount_total DECIMAL(13,2) NOT NULL DEFAULT 0,
  total DECIMAL(13,2) NOT NULL DEFAULT 0,
  notes TEXT,
  terms TEXT,
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_proposals_client(client_id), INDEX idx_proposals_status(status),
  CONSTRAINT fk_proposals_client FOREIGN KEY(client_id) REFERENCES clients(id),
  CONSTRAINT fk_proposals_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE SET NULL,
  CONSTRAINT fk_proposals_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS proposal_items (
  id CHAR(36) PRIMARY KEY,
  proposal_id CHAR(36) NOT NULL,
  description VARCHAR(500) NOT NULL,
  quantity DECIMAL(12,3) NOT NULL DEFAULT 1,
  unit_price DECIMAL(13,2) NOT NULL DEFAULT 0,
  discount_per_unit DECIMAL(13,2) NOT NULL DEFAULT 0,
  line_total DECIMAL(13,2) NOT NULL DEFAULT 0,
  position SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  CONSTRAINT fk_proposal_items_proposal FOREIGN KEY(proposal_id) REFERENCES proposals(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS invoices (
  id CHAR(36) PRIMARY KEY,
  invoice_number VARCHAR(40) NOT NULL UNIQUE,
  client_id CHAR(36) NOT NULL,
  project_id CHAR(36),
  proposal_id CHAR(36),
  title VARCHAR(220) NOT NULL,
  status ENUM('draft','sent','partially_paid','paid','overdue','void') NOT NULL DEFAULT 'draft',
  issue_date DATE NOT NULL,
  due_date DATE,
  subtotal DECIMAL(13,2) NOT NULL DEFAULT 0,
  discount_total DECIMAL(13,2) NOT NULL DEFAULT 0,
  tax_total DECIMAL(13,2) NOT NULL DEFAULT 0,
  total DECIMAL(13,2) NOT NULL DEFAULT 0,
  deposit_amount DECIMAL(13,2) NOT NULL DEFAULT 0,
  paid_total DECIMAL(13,2) NOT NULL DEFAULT 0,
  notes TEXT,
  stripe_checkout_session_id VARCHAR(255),
  stripe_payment_url TEXT,
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_invoices_client(client_id), INDEX idx_invoices_project(project_id), INDEX idx_invoices_status(status),
  CONSTRAINT fk_invoices_client FOREIGN KEY(client_id) REFERENCES clients(id),
  CONSTRAINT fk_invoices_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE SET NULL,
  CONSTRAINT fk_invoices_proposal FOREIGN KEY(proposal_id) REFERENCES proposals(id) ON DELETE SET NULL,
  CONSTRAINT fk_invoices_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS invoice_items (
  id CHAR(36) PRIMARY KEY,
  invoice_id CHAR(36) NOT NULL,
  description VARCHAR(500) NOT NULL,
  quantity DECIMAL(12,3) NOT NULL DEFAULT 1,
  unit_price DECIMAL(13,2) NOT NULL DEFAULT 0,
  discount_per_unit DECIMAL(13,2) NOT NULL DEFAULT 0,
  line_total DECIMAL(13,2) NOT NULL DEFAULT 0,
  position SMALLINT UNSIGNED NOT NULL DEFAULT 0,
  CONSTRAINT fk_invoice_items_invoice FOREIGN KEY(invoice_id) REFERENCES invoices(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS payments (
  id CHAR(36) PRIMARY KEY,
  invoice_id CHAR(36) NOT NULL,
  amount DECIMAL(13,2) NOT NULL,
  currency CHAR(3) NOT NULL DEFAULT 'USD',
  method ENUM('stripe','bank_transfer','cash','check','other') NOT NULL DEFAULT 'stripe',
  status ENUM('pending','succeeded','failed','refunded') NOT NULL DEFAULT 'pending',
  provider_reference VARCHAR(255),
  paid_at TIMESTAMP NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_payment_provider_reference(provider_reference), INDEX idx_payments_invoice(invoice_id),
  CONSTRAINT fk_payments_invoice FOREIGN KEY(invoice_id) REFERENCES invoices(id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS tasks (
  id CHAR(36) PRIMARY KEY,
  project_id CHAR(36),
  title VARCHAR(220) NOT NULL,
  description TEXT,
  status ENUM('todo','in_progress','in_review','done','blocked') NOT NULL DEFAULT 'todo',
  priority ENUM('low','medium','high','urgent') NOT NULL DEFAULT 'medium',
  due_date DATE,
  assigned_to CHAR(36),
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_tasks_project(project_id), INDEX idx_tasks_assignee(assigned_to), INDEX idx_tasks_status(status),
  CONSTRAINT fk_tasks_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE SET NULL,
  CONSTRAINT fk_tasks_assignee FOREIGN KEY(assigned_to) REFERENCES users(id) ON DELETE SET NULL,
  CONSTRAINT fk_tasks_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS schedule_events (
  id CHAR(36) PRIMARY KEY,
  project_id CHAR(36),
  title VARCHAR(220) NOT NULL,
  event_type VARCHAR(80) NOT NULL DEFAULT 'event',
  starts_at DATETIME NOT NULL,
  ends_at DATETIME,
  location VARCHAR(255),
  notes TEXT,
  assigned_to CHAR(36),
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_schedule_starts(starts_at),
  CONSTRAINT fk_schedule_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE SET NULL,
  CONSTRAINT fk_schedule_assignee FOREIGN KEY(assigned_to) REFERENCES users(id) ON DELETE SET NULL,
  CONSTRAINT fk_schedule_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS daily_logs (
  id CHAR(36) PRIMARY KEY,
  project_id CHAR(36) NOT NULL,
  log_date DATE NOT NULL,
  title VARCHAR(220) NOT NULL,
  body TEXT NOT NULL,
  weather VARCHAR(100),
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_daily_logs_project_date(project_id,log_date),
  CONSTRAINT fk_daily_logs_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
  CONSTRAINT fk_daily_logs_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS change_orders (
  id CHAR(36) PRIMARY KEY,
  change_number VARCHAR(40) NOT NULL UNIQUE,
  project_id CHAR(36) NOT NULL,
  title VARCHAR(220) NOT NULL,
  description TEXT,
  amount DECIMAL(13,2) NOT NULL DEFAULT 0,
  status ENUM('draft','submitted','approved','declined') NOT NULL DEFAULT 'draft',
  schedule_impact_days SMALLINT NOT NULL DEFAULT 0,
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_change_orders_project(project_id),
  CONSTRAINT fk_change_orders_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
  CONSTRAINT fk_change_orders_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS job_costs (
  id CHAR(36) PRIMARY KEY,
  project_id CHAR(36) NOT NULL,
  title VARCHAR(220) NOT NULL,
  category ENUM('labor','materials','equipment','travel','subcontractor','other') NOT NULL DEFAULT 'other',
  vendor VARCHAR(220),
  amount DECIMAL(13,2) NOT NULL,
  incurred_at DATE NOT NULL,
  notes TEXT,
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_job_costs_project(project_id), INDEX idx_job_costs_date(incurred_at),
  CONSTRAINT fk_job_costs_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
  CONSTRAINT fk_job_costs_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS vendors (
  id CHAR(36) PRIMARY KEY,
  name VARCHAR(220) NOT NULL,
  vendor_type ENUM('vendor','subcontractor') NOT NULL DEFAULT 'vendor',
  contact_name VARCHAR(160),
  email VARCHAR(254),
  phone VARCHAR(40),
  address JSON,
  tax_id VARCHAR(100),
  notes TEXT,
  status ENUM('active','inactive') NOT NULL DEFAULT 'active',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_vendors_type(vendor_type), INDEX idx_vendors_name(name)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS purchase_orders (
  id CHAR(36) PRIMARY KEY,
  po_number VARCHAR(40) NOT NULL UNIQUE,
  vendor_id CHAR(36) NOT NULL,
  project_id CHAR(36),
  status ENUM('draft','ordered','in_transit','received','cancelled') NOT NULL DEFAULT 'draft',
  ordered_at DATE,
  expected_at DATE,
  total DECIMAL(13,2) NOT NULL DEFAULT 0,
  notes TEXT,
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_po_vendor(vendor_id), INDEX idx_po_project(project_id), INDEX idx_po_status(status),
  CONSTRAINT fk_po_vendor FOREIGN KEY(vendor_id) REFERENCES vendors(id),
  CONSTRAINT fk_po_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE SET NULL,
  CONSTRAINT fk_po_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS purchase_order_items (
  id CHAR(36) PRIMARY KEY,
  purchase_order_id CHAR(36) NOT NULL,
  description VARCHAR(500) NOT NULL,
  quantity DECIMAL(12,3) NOT NULL DEFAULT 1,
  unit_price DECIMAL(13,2) NOT NULL DEFAULT 0,
  line_total DECIMAL(13,2) NOT NULL DEFAULT 0,
  CONSTRAINT fk_po_items_order FOREIGN KEY(purchase_order_id) REFERENCES purchase_orders(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS folders (
  id CHAR(36) PRIMARY KEY,
  client_id CHAR(36),
  project_id CHAR(36),
  parent_id CHAR(36),
  name VARCHAR(220) NOT NULL,
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_folders_client FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE,
  CONSTRAINT fk_folders_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE,
  CONSTRAINT fk_folders_parent FOREIGN KEY(parent_id) REFERENCES folders(id) ON DELETE CASCADE,
  CONSTRAINT fk_folders_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS files (
  id CHAR(36) PRIMARY KEY,
  folder_id CHAR(36),
  client_id CHAR(36),
  project_id CHAR(36),
  name VARCHAR(255) NOT NULL,
  storage_key VARCHAR(1024) NOT NULL,
  mime_type VARCHAR(160) NOT NULL,
  size_bytes BIGINT UNSIGNED NOT NULL DEFAULT 0,
  visibility ENUM('internal','client') NOT NULL DEFAULT 'internal',
  uploaded_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_files_project(project_id), INDEX idx_files_client(client_id),
  CONSTRAINT fk_files_folder FOREIGN KEY(folder_id) REFERENCES folders(id) ON DELETE SET NULL,
  CONSTRAINT fk_files_client FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE SET NULL,
  CONSTRAINT fk_files_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE SET NULL,
  CONSTRAINT fk_files_uploader FOREIGN KEY(uploaded_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS conversations (
  id CHAR(36) PRIMARY KEY,
  client_id CHAR(36),
  project_id CHAR(36),
  subject VARCHAR(220) NOT NULL,
  channel ENUM('internal','email','portal') NOT NULL DEFAULT 'internal',
  created_by CHAR(36),
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  CONSTRAINT fk_conversations_client FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE SET NULL,
  CONSTRAINT fk_conversations_project FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE SET NULL,
  CONSTRAINT fk_conversations_creator FOREIGN KEY(created_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS messages (
  id CHAR(36) PRIMARY KEY,
  conversation_id CHAR(36) NOT NULL,
  sender_id CHAR(36),
  body TEXT NOT NULL,
  sent_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_messages_conversation(conversation_id,sent_at),
  CONSTRAINT fk_messages_conversation FOREIGN KEY(conversation_id) REFERENCES conversations(id) ON DELETE CASCADE,
  CONSTRAINT fk_messages_sender FOREIGN KEY(sender_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS audit_log (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
  actor_id CHAR(36),
  action VARCHAR(100) NOT NULL,
  entity_type VARCHAR(80) NOT NULL,
  entity_id CHAR(36),
  details JSON,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_audit_entity(entity_type,entity_id), INDEX idx_audit_created(created_at),
  CONSTRAINT fk_audit_actor FOREIGN KEY(actor_id) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB;
