-- DV-VPN получает собственное пространство попыток и отдельный source cooldown.
-- NULL client сохраняет прежнюю общую модель для DVCloud/DVMail без изменения поведения.
ALTER TABLE attempts ADD COLUMN client text;

-- Старые subject counters уже содержат client id в key; переносим их в изолированное пространство.
UPDATE attempts SET client = 'dv-vpn' WHERE key LIKE 's:dv-vpn:%';

CREATE INDEX attempts_client_ip_at_idx ON attempts (client, ip, at) WHERE client IS NOT NULL;
CREATE INDEX attempts_client_at_idx ON attempts (client, at) WHERE client IS NOT NULL;

CREATE TABLE source_throttles (
  client       text NOT NULL,
  source       text NOT NULL,
  locked_until timestamptz NOT NULL,
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (client, source)
);
