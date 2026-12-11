-- Stage 11: an inbound speaks VLESS or Trojan.
ALTER TABLE inbounds ADD COLUMN protocol TEXT NOT NULL DEFAULT 'vless' CHECK (protocol IN ('vless', 'trojan'));
